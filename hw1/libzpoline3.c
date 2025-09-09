#define _GNU_SOURCE
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <assert.h>
#include <dlfcn.h>
#include <sys/syscall.h>
#include <sched.h>
#include <capstone/capstone.h>

typedef int64_t (*syscall_hook_fn_t)(int64_t, int64_t, int64_t, int64_t,
                                     int64_t, int64_t, int64_t);

extern void entry_point(void);
extern int64_t trigger_syscall(int64_t, int64_t, int64_t, int64_t,
                               int64_t, int64_t, int64_t);
extern void syscall_addr(void);
extern void vfork_syscall_addr(void);

static syscall_hook_fn_t hooked_syscall = trigger_syscall;

void __raw_asm()
{
    asm volatile(
        ".globl entry_point \n\t"
        "entry_point: \n\t"

        "cmpq $58, %rax \n\t"
        "je do_vfork \n\t"

        "push %rbp \n\t"
        "mov %rsp, %rbp \n\t"
        "and $-16, %rsp \n\t"

        "push %rcx \n\t"
        "push %rdx \n\t"
        "push %rsi \n\t"
        "push %rdi \n\t"
        "push %r8 \n\t"
        "push %r9 \n\t"
        "push %r10 \n\t"
        "push %r11 \n\t"

        "mov %r10, %rcx \n\t"

        "push 8(%rbp) \n\t"
        "push %rax \n\t"

        "call handler \n\t"

        "add $16, %rsp \n\t"

        "pop %r11 \n\t"
        "pop %r10 \n\t"
        "pop %r9 \n\t"
        "pop %r8 \n\t"
        "pop %rdi \n\t"
        "pop %rsi \n\t"
        "pop %rdx \n\t"
        "pop %rcx \n\t"

        "mov %rbp, %rsp \n\t"
        "pop %rbp \n\t"

        "ret \n\t"
        
        "do_vfork: \n\t"
        "popq %rsi \n\t"
        ".globl vfork_syscall_addr \n\t"
        "vfork_syscall_addr: \n\t"
        "syscall \n\t"
        "push %rsi \n\t"
        "ret \n\t");

    asm volatile(
        ".globl trigger_syscall \n\t"
        "trigger_syscall: \n\t"

        "mov 8(%rsp), %rax \n\t"
        "mov %rcx, %r10 \n\t"

        ".globl syscall_addr \n\t"
        "syscall_addr: \n\t"
        "syscall \n\t"

        "ret \n\t");
}

int64_t handler(int64_t rdi, int64_t rsi, int64_t rdx,
                int64_t r10_as_rcx, int64_t r8, int64_t r9,
                int64_t syscall_num, int64_t retptr)
{
    if (syscall_num == SYS_clone)
    {
        if (rdi & CLONE_VM)
        {
            rsi -= sizeof(uint64_t);
            *((uint64_t *)rsi) = retptr;
        }
    }
    else if (syscall_num == SYS_clone3)
    {
        uint64_t *ca = (uint64_t *)rdi;
        if (ca[0] & CLONE_VM)
        {
            ca[6] -= sizeof(uint64_t);
            *((uint64_t *)(ca[5] + ca[6])) = retptr;
        }
    }
    return hooked_syscall(rdi, rsi, rdx, r10_as_rcx, r8, r9, syscall_num);
}

static void disassemble_and_rewrite(uint64_t code, size_t code_size)
{
    csh handle;
    cs_insn *insn;
    size_t count;

    assert(cs_open(CS_ARCH_X86, CS_MODE_64, &handle) == CS_ERR_OK);
    cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_ON);
    count = cs_disasm(handle, (uint8_t *)code, code_size, code, 0, &insn);

    for (size_t i = 0; i < count; i++)
    {
        if (!strncmp(insn[i].mnemonic, "syscall", 7))
        {
            uint8_t *ptr = (uint8_t *)(insn[i].address);
            if ((uintptr_t)ptr != (uintptr_t)syscall_addr && (uintptr_t)ptr != (uintptr_t)vfork_syscall_addr)
            {
                ptr[0] = 0xff; // callq
                ptr[1] = 0xd0; // *%rax
            }
        }
    }

    cs_free(insn, count);
    cs_close(&handle);
}

static void rewrite_code(void)
{
    FILE *maps_file;
    assert((maps_file = fopen("/proc/self/maps", "r")) != NULL);

    char line[1024];
    char perms[5];
    unsigned long start_addr, end_addr;

    while (fgets(line, sizeof(line), maps_file))
    {
        assert(sscanf(line, "%lx-%lx %4s", &start_addr, &end_addr, perms) == 3);

        char *last_space = strrchr(line, ' ');
        if (last_space != NULL)
        {
            char *suffix = last_space + 1;
            if (perms[2] == 'x' && start_addr != 0 && !(strcmp(suffix, "[stack]\n") == 0 || strcmp(suffix, "[vsyscall]\n") == 0 || strcmp(suffix, "[vdso]\n") == 0))
            {
                unsigned long protect_start = start_addr & ~(getpagesize() - 1);
                unsigned long protect_len = end_addr - protect_start;
                unsigned long protect_end_aligned = (end_addr + getpagesize() - 1) & ~(getpagesize() - 1);
                protect_len = protect_end_aligned - protect_start;

                int mem_prot = 0;
                if (perms[0] == 'r')
                    mem_prot |= PROT_READ;
                if (perms[1] == 'w')
                    mem_prot |= PROT_WRITE;
                if (perms[2] == 'x')
                    mem_prot |= PROT_EXEC;

                assert(!mprotect((void *)protect_start, protect_len, PROT_READ | PROT_WRITE | PROT_EXEC));
                disassemble_and_rewrite(start_addr, (size_t)end_addr - start_addr);
                assert(!mprotect((void *)protect_start, protect_len, mem_prot));
            }
        }
    }

    fclose(maps_file);
}

static void load_hook_lib(void)
{
    const char *filename;
    filename = getenv("LIBZPHOOK");
    if (!filename)
    {
        fprintf(stderr, "env LIBZPHOOK is empty, so skip to load a hook library\n");
        return;
    }

    void *handle = dlmopen(LM_ID_NEWLM, filename, RTLD_NOW | RTLD_LOCAL);
    if (!handle)
    {
        fprintf(stderr, "dlmopen failed: %s\n\n", dlerror());
        exit(1);
    }

    void (*hook_init)(const syscall_hook_fn_t, syscall_hook_fn_t *) = dlsym(handle, "__hook_init");
    assert(hook_init);
    hook_init(trigger_syscall, &hooked_syscall);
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
    tramp[2] = ((uint64_t)entry_point >> (8 * 0)) & 0xff;
    tramp[3] = ((uint64_t)entry_point >> (8 * 1)) & 0xff;
    tramp[4] = ((uint64_t)entry_point >> (8 * 2)) & 0xff;
    tramp[5] = ((uint64_t)entry_point >> (8 * 3)) & 0xff;
    tramp[6] = ((uint64_t)entry_point >> (8 * 4)) & 0xff;
    tramp[7] = ((uint64_t)entry_point >> (8 * 5)) & 0xff;
    tramp[8] = ((uint64_t)entry_point >> (8 * 6)) & 0xff;
    tramp[9] = ((uint64_t)entry_point >> (8 * 7)) & 0xff;
    // jmp *%r11
    tramp[10] = 0x41;
    tramp[11] = 0xff;
    tramp[12] = 0xe3;

    mprotect(0, 0x1000, PROT_READ | PROT_EXEC);

    rewrite_code();

    load_hook_lib();
}
