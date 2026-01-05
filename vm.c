#define _GNU_SOURCE
#include "vm.h"

#include <assert.h>
#include <dirent.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

static size_t get_process_path(pid_t pid, char* pathbuf, size_t pathsize)
{
        char exe_path[1028] = {0};

        assert(pid != (int)VM_BAD_PID && pathbuf != 0 && pathsize > 0);

        snprintf(exe_path, sizeof(exe_path), "/proc/%d/cmdline", pid);

        int fd = open(exe_path, O_RDONLY);
        if (!fd) {
                return 0;
        }

        int len = read(fd, pathbuf, pathsize - 1);
        close(fd);
        return len;
}

static size_t get_name_from_path(char* path, char* namebuf, size_t namesize)
{
        char* last_separator;
        char* name;
        size_t namelen;

        assert(path != NULL && namebuf != NULL && namesize > 0);

        last_separator = strrchr(path, '/');
        // if forwardslash wasn't found, check for a windows path
        if (last_separator == NULL) {
                last_separator = strrchr(path, '\\');
        }

        if (last_separator == NULL) {
                name = path;
        } else {
                name = &last_separator[1];
        }
        namelen = strlen(name);

        if (namelen >= namesize) {
                namelen = namesize - 1;
        }

        memcpy(namebuf, name, namelen);
        namebuf[namelen] = '\0';

        return namelen;
}

vm_bool_t vm_find_process(const char* process_name,
                          struct vm_process* process_out)
{
        struct dirent* dir_ent;
        DIR* dir;
        struct vm_process process;

        dir = opendir("/proc");
        if (!dir) {
                return VM_FALSE;
        }

        while ((dir_ent = readdir(dir))) {
                process.pid = atoi(dir_ent->d_name);

                if (process.pid == 0 && strcmp(dir_ent->d_name, "0")) continue;

                if (get_process_path(process.pid, process.path,
                                     sizeof(process.path)) == 0)
                        continue;

                if (get_name_from_path(process.path, process.name,
                                       sizeof(process.name)) == 0)
                        continue;

                if (!strcmp(process.name, process_name)) {
                        *process_out = process;
                        break;
                }
        }

        closedir(dir);
        return VM_TRUE;
}

size_t vm_read(pid_t pid, void* src, void* dst, size_t size)
{
        struct iovec io_src;
        struct iovec io_dst;
        ssize_t read_size;

        if (!pid || !src || !dst || size == 0) return 0;

        io_dst.iov_base = dst;
        io_dst.iov_len  = size;
        io_src.iov_base = src;
        io_src.iov_len  = size;

        read_size       = process_vm_readv(pid, &io_dst, 1, &io_src, 1, 0);

        if (read_size == -1) return -1;

        return read_size;
}

size_t vm_write(pid_t pid, void* src, void* dst, size_t size)
{
        struct iovec io_src;
        struct iovec io_dst;
        ssize_t write_size;

        if (!pid || !src || !dst || size == 0) return 0;

        io_dst.iov_base = dst;
        io_dst.iov_len  = size;
        io_src.iov_base = src;
        io_src.iov_len  = size;

        write_size      = process_vm_writev(pid, &io_src, 1, &io_dst, 1, 0);

        if (write_size == -1) return 0;

        return write_size;
}

static vm_bool_t sig_to_pattern(const char* signature, uint8_t** pattern_out,
                                char** mask_out)
{
        uint8_t* pattern = NULL;
        char* mask       = NULL;
        char* ptr        = NULL;
        size_t bytecount = 0;
        void* alloc      = NULL;
        char* endptr     = NULL;

        if (!signature || pattern_out || mask_out) return VM_FALSE;

        for (ptr = (char*)signature; ptr && *ptr; ptr = endptr, ++bytecount) {
                if ((alloc =
                         realloc(pattern, (bytecount + 1) * sizeof(uint8_t)))) {
                        pattern = (uint8_t*)alloc;
                } else {
                        free(pattern);
                        if (mask) {
                                free(mask);
                        }
                        return VM_FALSE;
                }

                if ((alloc = realloc(mask, (bytecount + 2) * sizeof(char)))) {
                        mask = (char*)alloc;
                } else {
                        free(mask);
                        free(pattern);
                        return VM_FALSE;
                }

                pattern[bytecount] = strtol(ptr, &endptr, 16);
                if (pattern[bytecount] == 0 && ptr == endptr) {
                        endptr              = strchr(&ptr[1], ' ');
                        mask[bytecount]     = '?';
                        mask[bytecount + 1] = '\0';
                } else {
                        mask[bytecount]     = 'x';
                        mask[bytecount + 1] = '\0';
                }
        }

        if (bytecount == 0) return VM_FALSE;

        *pattern_out = pattern;
        *mask_out    = mask;
        return VM_TRUE;
}

static void* pattern_scan(uint8_t* pattern, const char* mask, void* address,
                          size_t scansize)
{
        void* match    = NULL;
        size_t masklen = 0;
        uint8_t* ptr   = NULL;
        size_t i;

        if (!pattern || !mask || !address) return match;

        masklen = strlen(mask);
        if (masklen == 0 || scansize < masklen) return match;

        for (ptr = (uint8_t*)address;
             ptr != (uint8_t*)(address + scansize - masklen); ptr = &ptr[1]) {
                for (i = 0; i < masklen; ++i) {
                        if (mask[i] != '?' && pattern[i] != ptr[i]) {
                                break;
                        }
                }

                if (i == masklen) {
                        match = ptr;
                        break;
                }
        }

        return match;
}

void* vm_sigscan(pid_t pid, const char* signature, void* address,
                 size_t scansize)
{
        void* match      = NULL;
        uint8_t* pattern = NULL;
        char* mask       = NULL;
        void* scanbuf    = NULL;

        if (pid == (int)VM_BAD_PID || !signature || !address || scansize == 0)
                return match;

        scanbuf = malloc(scansize);
        if (!scanbuf) return match;

        if (!vm_read(pid, address, scanbuf, scansize)) {
                free(scanbuf);
                return match;
        }

        if (!sig_to_pattern(signature, &pattern, &mask)) return match;

        match = pattern_scan(pattern, mask, scanbuf, scansize);
        if (!match) {
                match -= (uintptr_t)scanbuf;
                match += (uintptr_t)address;
        }

        free(scanbuf);
        return match;
}

vm_bool_t vm_find_module(pid_t pid, char* module_name,
                         struct vm_module* module_out)
{
        char path[VM_PATH_MAX];
        char module_path[VM_PATH_MAX];
        DIR* map_files;
        struct dirent* dir_ent;
        unsigned long long base;
        unsigned long long end;
        size_t len;
        struct vm_module module;
        vm_bool_t result = VM_FALSE;

        if (!pid) return result;

        snprintf(path, sizeof(path), "/proc/%d/map_files", pid);
        map_files = opendir(path);
        if (!map_files) return result;

        module.base = (void*)-1;

        while ((dir_ent = readdir(map_files))) {
                if (sscanf(dir_ent->d_name, "%llx-%llx", &base, &end) != 2)
                        continue;

                snprintf(path, sizeof(path), "/proc/%d/map_files/%s", pid,
                         dir_ent->d_name);

                len = readlink(path, module_path, sizeof(module_path) - 1);

                if (len == (size_t)-1) {
                        closedir(map_files);
                        return result;
                }

                module_path[len] = '\0';

                snprintf(path, sizeof(path), "/proc/%d/root%s", pid,
                         module_path);
                snprintf(module_path, sizeof(module_path), "%s", path);

                if (module.base == (void*)-1) {
                        module.base = (void*)base;
                        module.end  = (void*)end;
                        snprintf(module.path, sizeof(module.path), "%s",
                                 module_path);
                        if (get_name_from_path(module.path, module.name,
                                               sizeof(module.name)) <= 0) {
                                closedir(map_files);
                                return result;
                        }
                        continue;
                }

                if ((void*)base == module.end &&
                    !strcmp(module_path, module.path)) {
                        module.end = (void*)end;
                } else {
                        module.size = module.end - module.base;
                        if (!strcmp(module.name, module_name)) {
                                result      = VM_TRUE;
                                *module_out = module;
                                closedir(map_files);
                                return result;
                        }

                        module.base = (void*)base;
                        module.end  = (void*)end;
                        snprintf(module.path, sizeof(module.path), "%s",
                                 module_path);
                        if (get_name_from_path(module.path, module.name,
                                               sizeof(module.name)) <= 0) {
                                closedir(map_files);
                                return result;
                        }
                }
        }

        result = VM_TRUE;
        closedir(map_files);
        return result;
}
