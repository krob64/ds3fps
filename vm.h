#pragma once
#include <stdint.h>
#include <sys/mman.h>
#include <sys/types.h>

#define VM_NAME_MAX 256
#define VM_BAD_PID  (uint32_t)-1
#define VM_PATH_MAX 1028

typedef enum { VM_FALSE = 0, VM_TRUE = 1 } vm_bool_t;

struct vm_process {
        char name[VM_NAME_MAX];
        char path[VM_PATH_MAX];
        pid_t pid;
};

struct vm_module {
        void* base;
        void* end;
        size_t size;
        char path[VM_PATH_MAX];
        char name[VM_NAME_MAX];
};

typedef enum {
        VM_PROT_NONE = PROT_NONE,

        VM_PROT_R    = PROT_READ,
        VM_PROT_W    = PROT_WRITE,
        VM_PROT_X    = PROT_EXEC,

        VM_PROT_RX   = VM_PROT_R | VM_PROT_X,
        VM_PROT_WX   = VM_PROT_W | VM_PROT_X,
        VM_PROT_RW   = VM_PROT_R | VM_PROT_W,
        VM_PROT_RWX  = VM_PROT_R | VM_PROT_W | VM_PROT_X
} vm_prot_t;

/**
 * \brief Find a running process.
 *
 * Compares process_name with /proc/<pid>/cmdline to find the process.
 *
 * \param process_name Name of the process you want to find. (Name of the
 * executable for proton games)
 * \param process_out Populated when process has been found.
 * \return Returns VM_TRUE if process has been found, VM_FALSE otherwise.
 */
vm_bool_t vm_find_process(const char* process_name,
                          struct vm_process* process_out);

/**
 * \brief Reads data from target process' memory.
 *
 * \param pid pid of the process you want to read memory from.
 * \param src Address of the memory you want to read.
 * \param dst Read data will be written into here.
 * \param size how many bytes to read.
 * \return returns the amount of bytes read.
 */
size_t vm_read(pid_t pid, void* src, void* dst, size_t size);

/**
 * \brief Writes data into target process' memory.
 *
 * \param pid pid of the process you want to read memory from.
 * \param src Data that you want to write into the target process.
 * \param dst Address of the memory you want to write to.
 * \param size how many bytes to write.
 * \return returns the amount of bytes written.
 */
size_t vm_write(pid_t pid, void* src, void* dst, size_t size);

/**
 * \brief Reads n bytes starting from <address> in order to find the array of
 * bytes provided by <signature>
 *
 * \param pid pid of the process you want to find the array of bytes in.
 * \param signature The array of bytes you want to find. Supports wildcards.
 * f.e. "9b 66 ca ?? 01 5f ??".
 * \param address The starting address to start the scan from.
 * \param scansize How many bytes to read and scan.
 * \return returns the address of the signature, or NULL if it has not been
 * found.
 * */
void* vm_sigscan(pid_t pid, const char* signature, void* address,
                 size_t scansize);

int vm_protect(pid_t pid, void* address, size_t size, vm_prot_t prot,
               vm_prot_t* old_prot_out);

vm_bool_t vm_find_module(pid_t pid, char* module_name,
                         struct vm_module* module_out);
