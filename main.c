#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "vm.h"

int main(int argc, char* argv[]) {
    struct vm_process ds3;
    struct vm_module ds3_module;
    uint64_t sprj_flipper;
    vm_bool_t result;
    size_t bytes_read;
    size_t bytes_written;
    float fps;
    char debug_mode = 1;

    if (argc < 2) {
        printf(
            "dark souls 3 fps unlocker.\n"
            "usage: %s <fps>\n"
            "example: %s 240\n",
            argv[0], argv[0]);
        goto terminate;
    }

    fps = atof(argv[1]);
    if (fps <= 0 || fps > 1000) {
        fprintf(stderr, "fps must be between 1 and 1000\n");
        goto terminate;
    }

    result = vm_find_process("DarkSoulsIII.exe", &ds3);
    if (!result) {
        printf("[ERROR] dark souls 3 process not found.\n");
        goto terminate;
    }
    printf("dark souls 3 process found! pid: %d\n", ds3.pid);

    result = vm_find_module(ds3.pid, "DarkSoulsIII.exe", &ds3_module);
    if (!result) {
        printf("[ERROR] dark souls 3 module not found.\n");
        goto terminate;
    }
    printf("dark souls 3 module found! base: %p\n", ds3_module.base);

    sprj_flipper = (uint64_t)ds3_module.base + 0x489DD10;

    bytes_read = vm_read(ds3.pid, (void*)sprj_flipper, &sprj_flipper,
                         sizeof(sprj_flipper));
    if (bytes_read != sizeof(sprj_flipper)) {
        printf("[ERROR] failed to read memory.\n");
        goto terminate;
    }
    printf("sprj_flipper flipper read. 0x%lx\n", sprj_flipper);

    bytes_written =
        vm_write(ds3.pid, &fps, (void*)(sprj_flipper + 0x354), sizeof(float));
    if (bytes_written != sizeof(uint32_t)) {
        printf("[ERROR] failed to write fps value into game's memory.\n");
        goto terminate;
    }
    printf("fps written. %lu bytes.\n", bytes_written);

    bytes_written = vm_write(ds3.pid, &debug_mode,
                             (void*)(sprj_flipper + 0x358), sizeof(char));
    if (bytes_written != sizeof(char)) {
        printf("[ERROR] failed to write debug_mode into game's memory.\n");
        goto terminate;
    }
    printf("debug_mode written. %lu bytes.\n", bytes_written);

terminate:
    return 0;
}
