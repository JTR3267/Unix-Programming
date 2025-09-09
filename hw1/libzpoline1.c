#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sys/mman.h>

void zpoline_print()
{
    printf("Hello from trampoline!\n\n");
}

__attribute__((constructor)) void setup_zpoline()
{
    void *addr = mmap(0x0, 0x1000,
                      PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED,
                      -1, 0);
    if (addr == MAP_FAILED)
    {
        perror("mmap failed");
        return;
    }

    memset(addr, 0x90, 512);

    uint8_t *tramp = (uint8_t *)addr + 512;
    // movabs [64-bit addr (8-byte)], %r11
    tramp[0] = 0x49;
    tramp[1] = 0xbb;
    tramp[2] = ((uint64_t)zpoline_print >> (8 * 0)) & 0xff;
    tramp[3] = ((uint64_t)zpoline_print >> (8 * 1)) & 0xff;
    tramp[4] = ((uint64_t)zpoline_print >> (8 * 2)) & 0xff;
    tramp[5] = ((uint64_t)zpoline_print >> (8 * 3)) & 0xff;
    tramp[6] = ((uint64_t)zpoline_print >> (8 * 4)) & 0xff;
    tramp[7] = ((uint64_t)zpoline_print >> (8 * 5)) & 0xff;
    tramp[8] = ((uint64_t)zpoline_print >> (8 * 6)) & 0xff;
    tramp[9] = ((uint64_t)zpoline_print >> (8 * 7)) & 0xff;
    // jmp *%r11
    tramp[10] = 0x41;
    tramp[11] = 0xff;
    tramp[12] = 0xe3;

    mprotect(0, 0x1000, PROT_READ | PROT_EXEC);
}
