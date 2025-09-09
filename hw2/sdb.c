#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <errno.h>
#include <capstone/capstone.h>
#include <elf.h>
#include <limits.h>
#include <stdint.h>
#include <signal.h>
#include <ctype.h>

int pie_enabled = 0;
pid_t child_pid = -1;
int program_loaded = 0;
char *program_path = NULL;
static int inside_syscall = 0;
unsigned long long load_base = 0;
unsigned long long entry_point = 0;
unsigned long long current_rip = 0;

#define DISASM_INSTRUCTION_COUNT 5
#define MAX_INSTRUCTION_BYTES_BUFFER (15 * DISASM_INSTRUCTION_COUNT + 16)
#define MAX_USER_BREAKPOINTS 100
#define MAX_PATCH_BYTES 1024

typedef struct
{
    unsigned long long start;
    unsigned long long end;
} ExecutableRegion;
ExecutableRegion g_exec_regions[100];
int num_exec_regions = 0;

typedef struct
{
    unsigned long long addr;
    long original_data;
    int active;
} LoadTimeBreakpoint;
LoadTimeBreakpoint load_time_bp = {0, 0, 0};

typedef struct
{
    unsigned long long addr;
    uint8_t original_byte;
    int is_enabled;
} UserBreakpoint;
UserBreakpoint g_user_breakpoints[MAX_USER_BREAKPOINTS];
int user_breakpoint_count = 0;

uint8_t ptrace_peek_byte(pid_t pid, unsigned long long addr)
{
    unsigned long long aligned_addr = addr & ~(sizeof(long) - 1);
    long word_data;
    word_data = ptrace(PTRACE_PEEKTEXT, pid, aligned_addr, NULL);

    int offset_in_word = addr % sizeof(long);
    return ((unsigned char *)&word_data)[offset_in_word];
}

int ptrace_poke_byte(pid_t pid, unsigned long long addr, uint8_t byte_val)
{
    unsigned long long aligned_addr = addr & ~(sizeof(long) - 1);
    long word_data;
    errno = 0;
    word_data = ptrace(PTRACE_PEEKTEXT, pid, aligned_addr, NULL);
    if (errno != 0)
    {
        return -1;
    }

    int offset_in_word = addr % sizeof(long);
    ((unsigned char *)&word_data)[offset_in_word] = byte_val;
    errno = 0;
    if (ptrace(PTRACE_POKETEXT, pid, aligned_addr, word_data) != 0)
    {
        return -1;
    }
    return 0;
}

void load_executable_regions(pid_t pid)
{
    char maps_path[256];
    FILE *fp;
    num_exec_regions = 0;
    sprintf(maps_path, "/proc/%d/maps", pid);
    fp = fopen(maps_path, "r");
    if (fp == NULL)
    {
        return;
    }

    char line_buffer[1024];
    while (fgets(line_buffer, sizeof(line_buffer), fp) != NULL && num_exec_regions < 100)
    {
        unsigned long long start, end;
        char perms[5];

        if (sscanf(line_buffer, "%llx-%llx %4s", &start, &end, perms) == 3)
        {
            if (perms[2] == 'x')
            {
                g_exec_regions[num_exec_regions].start = start;
                g_exec_regions[num_exec_regions].end = end;
                num_exec_regions++;
            }
        }
    }
    fclose(fp);
}

int is_mem_range_executable(unsigned long long addr, size_t len)
{
    if (num_exec_regions == 0 && len > 0)
    {
        return 0;
    }
    if (len == 0)
        return 1;

    unsigned long long range_end_addr = addr + len;

    for (int i = 0; i < num_exec_regions; ++i)
    {
        if (addr >= g_exec_regions[i].start && range_end_addr <= g_exec_regions[i].end)
        {
            return 1;
        }
    }
    return 0;
}

UserBreakpoint *find_active_user_breakpoint_at(unsigned long long addr)
{
    for (int i = 0; i < user_breakpoint_count; ++i)
    {
        if (g_user_breakpoints[i].is_enabled && g_user_breakpoints[i].addr == addr)
        {
            return &g_user_breakpoints[i];
        }
    }
    return NULL;
}

void disassemble_and_print(pid_t pid, int num_insns_to_display)
{
    if (num_exec_regions == 0 && program_loaded)
    {
        load_executable_regions(pid);
    }

    csh cs_handle;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs_handle) != CS_ERR_OK)
    {
        fprintf(stderr, "** Error: Capstone initialization failed.\n");
        return;
    }
    cs_option(cs_handle, CS_OPT_SKIPDATA, CS_OPT_ON);

    unsigned char instruction_bytes_buffer[MAX_INSTRUCTION_BYTES_BUFFER];
    size_t total_bytes_read_for_disasm = 0;
    unsigned long long mem_ptr = current_rip & ~(sizeof(long) - 1);

    for (size_t i = 0; i < (sizeof(instruction_bytes_buffer) / sizeof(long)) + 1; ++i)
    {
        if (total_bytes_read_for_disasm >= sizeof(instruction_bytes_buffer) - sizeof(long))
            break;

        errno = 0;
        long data_word = ptrace(PTRACE_PEEKTEXT, pid, mem_ptr, NULL);
        if (errno != 0)
            break;

        for (size_t byte_offset = 0; byte_offset < sizeof(long); ++byte_offset)
        {
            if (total_bytes_read_for_disasm >= sizeof(instruction_bytes_buffer))
                break;

            unsigned long long current_byte_addr = mem_ptr + byte_offset;
            if (current_byte_addr >= current_rip)
            {
                uint8_t byte_from_mem = ((uint8_t *)&data_word)[byte_offset];
                UserBreakpoint *user_bp = find_active_user_breakpoint_at(current_byte_addr);
                if (user_bp && byte_from_mem == 0xCC)
                {
                    instruction_bytes_buffer[total_bytes_read_for_disasm++] = user_bp->original_byte;
                }
                else
                {
                    instruction_bytes_buffer[total_bytes_read_for_disasm++] = byte_from_mem;
                }
            }
        }
        mem_ptr += sizeof(long);
    }

    if (total_bytes_read_for_disasm == 0)
    {
        printf("** the address is out of the range of the executable region.\n");
        cs_close(&cs_handle);
        return;
    }

    cs_insn *capstone_insns_ptr;
    size_t num_actually_disassembled = cs_disasm(cs_handle, instruction_bytes_buffer, total_bytes_read_for_disasm,
                                                 current_rip, 0, &capstone_insns_ptr);
    int instructions_printed_count = 0;

    if (num_actually_disassembled > 0)
    {
        for (size_t i = 0; i < num_actually_disassembled; ++i)
        {
            if (instructions_printed_count >= num_insns_to_display)
                break;

            if (!is_mem_range_executable(capstone_insns_ptr[i].address, capstone_insns_ptr[i].size))
                break;

            char bytes_str[48] = {0};
            for (size_t k = 0; k < capstone_insns_ptr[i].size; ++k)
            {
                char byte_hex[4];
                sprintf(byte_hex, "%02x ", capstone_insns_ptr[i].bytes[k]);
                strcat(bytes_str, byte_hex);
            }
            if (strlen(bytes_str) > 0 && bytes_str[strlen(bytes_str) - 1] == ' ')
            {
                bytes_str[strlen(bytes_str) - 1] = '\0';
            }
            printf("      %llx: %-32s %-9s %s\n",
                   (unsigned long long)capstone_insns_ptr[i].address, bytes_str,
                   capstone_insns_ptr[i].mnemonic, capstone_insns_ptr[i].op_str);
            instructions_printed_count++;
        }
    }

    if (instructions_printed_count < num_insns_to_display)
        printf("** the address is out of the range of the executable region.\n");

    if (num_actually_disassembled > 0)
        cs_free(capstone_insns_ptr, num_actually_disassembled);
    cs_close(&cs_handle);
}

int read_elf_info(const char *path, unsigned long long *elf_entry_offset)
{
    FILE *f = fopen(path, "rb");
    if (!f)
    {
        perror(path);
        return -1;
    }

    Elf64_Ehdr ehdr;
    if (fread(&ehdr, sizeof(ehdr), 1, f) != 1)
    {
        fclose(f);
        fprintf(stderr, "** Error reading ELF header from %s\n", path);
        return -1;
    }

    fclose(f);

    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0)
    {
        fprintf(stderr, "** %s is not a valid ELF file.\n", path);
        return -1;
    }

    *elf_entry_offset = ehdr.e_entry;
    pie_enabled = (ehdr.e_type == ET_DYN);
    return 0;
}

unsigned long long get_load_base(pid_t pid, const char *target_exe_path)
{
    char maps_path[256];
    sprintf(maps_path, "/proc/%d/maps", pid);
    FILE *maps_file = fopen(maps_path, "r");
    if (!maps_file)
        return 0;

    char line_buffer[1024];
    unsigned long long lowest_start_addr = ULLONG_MAX;
    int found = 0;
    char resolved_target_exe_path[PATH_MAX];
    if (!realpath(target_exe_path, resolved_target_exe_path))
    {
        strncpy(resolved_target_exe_path, target_exe_path, PATH_MAX - 1);
        resolved_target_exe_path[PATH_MAX - 1] = '\0';
    }

    while (fgets(line_buffer, sizeof(line_buffer), maps_file))
    {
        unsigned long start_addr, offset_in_file;
        char perms_str[5];
        char current_mapped_path[PATH_MAX] = "";
        if (sscanf(line_buffer, "%lx-%*lx %4s %lx %*s %*s %s", &start_addr, perms_str, &offset_in_file, current_mapped_path) == 4 ||
            sscanf(line_buffer, "%lx-%*lx %4s %lx %*s %*s", &start_addr, perms_str, &offset_in_file) == 3)
        {
            if (offset_in_file == 0 && strlen(current_mapped_path) > 0 && strcmp(current_mapped_path, resolved_target_exe_path) == 0)
            {
                if (start_addr < lowest_start_addr)
                    lowest_start_addr = start_addr;
                found = 1;
            }
        }
    }

    fclose(maps_file);
    return found ? lowest_start_addr : 0;
}

int set_load_time_breakpoint(pid_t pid, unsigned long long addr)
{
    errno = 0;
    long original_data = ptrace(PTRACE_PEEKTEXT, pid, addr, NULL);
    if (errno != 0)
    {
        perror("PTRACE_PEEKTEXT for temp BP");
        return -1;
    }

    long trap_data = (original_data & ~0xFFL) | 0xCCL;
    if (ptrace(PTRACE_POKETEXT, pid, addr, trap_data) != 0)
    {
        perror("PTRACE_POKETEXT for temp BP");
        return -1;
    }

    load_time_bp.addr = addr;
    load_time_bp.original_data = original_data;
    load_time_bp.active = 1;
    return 0;
}

int restore_load_time_breakpoint(pid_t pid)
{
    if (!load_time_bp.active)
        return 0;

    if (ptrace(PTRACE_POKETEXT, pid, load_time_bp.addr, load_time_bp.original_data) != 0)
    {
        perror("PTRACE_POKETEXT restore temp BP");
        return -1;
    }

    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) != 0)
    {
        perror("PTRACE_GETREGS restore temp BP");
        load_time_bp.active = 0;
        return -1;
    }

    // 執行到 0xCC
    if (regs.rip == load_time_bp.addr + 1)
        regs.rip--;
    else
        regs.rip = load_time_bp.addr;

    if (ptrace(PTRACE_SETREGS, pid, NULL, &regs) != 0)
    {
        perror("PTRACE_SETREGS restore temp BP");
        load_time_bp.active = 0;
        return -1;
    }

    load_time_bp.active = 0;
    return 0;
}

void cleanup_child_resource()
{
    if (child_pid != -1)
    {
        ptrace(PTRACE_DETACH, child_pid, NULL, NULL);
        kill(child_pid, SIGTERM);
    }
    child_pid = -1;
    if (program_path)
    {
        free(program_path);
        program_path = NULL;
    }
    entry_point = 0;
    current_rip = 0;
    program_loaded = 0;
    pie_enabled = 0;
    if (load_time_bp.active)
        load_time_bp.active = 0;
    num_exec_regions = 0;
    user_breakpoint_count = 0;
    inside_syscall = 0;
    load_base = 0;
}

void handle_load(const char *path)
{
    program_path = strdup(path);
    unsigned long long elf_entry_offset;
    if (read_elf_info(program_path, &elf_entry_offset) != 0)
        return;

    child_pid = fork();
    if (child_pid == 0)
    { // Child
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        kill(getpid(), SIGSTOP);
        char *arg0 = strrchr(program_path, '/');
        arg0 = arg0 ? arg0 + 1 : program_path;
        execl(program_path, arg0, (char *)NULL);
        perror("execl child");
        exit(EXIT_FAILURE);
    }
    else
    { // Parent
        int status;
        unsigned long long actual_addr;
        waitpid(child_pid, &status, 0);
        if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP)
        {
            cleanup_child_resource();
            return;
        }

        long ptrace_options = PTRACE_O_TRACEEXEC | PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL;
        if (ptrace(PTRACE_SETOPTIONS, child_pid, 0, ptrace_options) < 0)
        {
            perror("PTRACE_SETOPTIONS (TRACEEXEC | TRACESYSGOOD)");
        }

        ptrace(PTRACE_CONT, child_pid, NULL, NULL);
        waitpid(child_pid, &status, 0);

        if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP)
        {
            if (WIFEXITED(status))
                fprintf(stderr, "** Child exited (status %d) after exec attempt for '%s'.\n", WEXITSTATUS(status), program_path);
            else
                fprintf(stderr, "** Child did not SIGTRAP as expected after exec for '%s'. Status: 0x%x, Signal: %d\n", program_path, status, WSTOPSIG(status));
            cleanup_child_resource();
            return;
        }

        load_base = get_load_base(child_pid, program_path);
        if (pie_enabled)
        {
            if (load_base == 0)
            {
                fprintf(stderr, "** Could not get load base for PIE program %s\n", program_path);
                cleanup_child_resource();
                return;
            }
            actual_addr = load_base + elf_entry_offset;
        }
        else
        {
            actual_addr = elf_entry_offset;
        }

        struct user_regs_struct regs;
        if (ptrace(PTRACE_GETREGS, child_pid, NULL, &regs) != 0)
        {
            perror("PTRACE_GETREGS after exec SIGTRAP");
            cleanup_child_resource();
            return;
        }

        if (regs.rip == actual_addr)
        {
            current_rip = actual_addr;
        }
        else
        {
            if (set_load_time_breakpoint(child_pid, actual_addr) != 0)
            {
                cleanup_child_resource();
                return;
            }
            ptrace(PTRACE_CONT, child_pid, NULL, NULL);
            waitpid(child_pid, &status, 0);
            if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP)
            {
                restore_load_time_breakpoint(child_pid);
                if (ptrace(PTRACE_GETREGS, child_pid, NULL, &regs) == 0)
                {
                    current_rip = regs.rip;
                }
                else
                {
                    perror("PTRACE_GETREGS after temp BP for load");
                    current_rip = actual_addr;
                }
            }
            else
            {
                cleanup_child_resource();
                return;
            }
        }

        entry_point = actual_addr;
        printf("** program '%s' loaded. entry point: 0x%llx.\n", program_path, entry_point);
        program_loaded = 1;
        load_executable_regions(child_pid);
        disassemble_and_print(child_pid, DISASM_INSTRUCTION_COUNT);
    }
}

void set_breakpoint(unsigned long long addr)
{
    if (num_exec_regions == 0 && program_loaded)
    {
        load_executable_regions(child_pid);
    }

    if (!is_mem_range_executable(addr, 1))
    {
        printf("** the target address is not valid.\n");
        return;
    }

    if (user_breakpoint_count >= MAX_USER_BREAKPOINTS)
    {
        printf("** too many breakpoints.\n");
        return;
    }

    for (int i = 0; i < user_breakpoint_count; ++i)
    {
        if (g_user_breakpoints[i].addr == addr && g_user_breakpoints[i].is_enabled)
        {
            printf("** breakpoint already set at 0x%llx.\n", addr);
            return;
        }
    }

    uint8_t original_byte = ptrace_peek_byte(child_pid, addr);
    ptrace_poke_byte(child_pid, addr, 0xCC);

    g_user_breakpoints[user_breakpoint_count].addr = addr;
    g_user_breakpoints[user_breakpoint_count].original_byte = original_byte;
    g_user_breakpoints[user_breakpoint_count].is_enabled = 1;
    user_breakpoint_count++;
    printf("** set a breakpoint at 0x%llx.\n", addr);
}

void handle_break(char *addr_str)
{
    if (!program_loaded)
    {
        printf("** please load a program first.\n");
        return;
    }
    if (addr_str == NULL)
    {
        printf("** Usage: break <address>\n");
        return;
    }
    unsigned long long addr = strtoull(addr_str, NULL, 16);
    set_breakpoint(addr);
}

void handle_breakrva(char *offset_str)
{
    if (!program_loaded)
    {
        printf("** please load a program first.\n");
        return;
    }
    if (offset_str == NULL)
    {
        printf("** Usage: breakrva <hex_offset>\n");
        return;
    }
    unsigned long long offset = strtoull(offset_str, NULL, 16);
    set_breakpoint(load_base + offset);
}

void handle_si()
{
    if (!program_loaded)
    {
        printf("** please load a program first.\n");
        return;
    }

    struct user_regs_struct regs;

    UserBreakpoint *bp_on_current_step = find_active_user_breakpoint_at(current_rip);
    int stepped_over_bp_flag = 0;

    if (bp_on_current_step)
    {
        if (ptrace_poke_byte(child_pid, bp_on_current_step->addr, bp_on_current_step->original_byte) != 0)
        {
            fprintf(stderr, "** Failed to temp disable BP at 0x%llx for si.\n", bp_on_current_step->addr);
            return;
        }
        stepped_over_bp_flag = 1;
    }

    int status;
    while (true)
    {
        if (ptrace(PTRACE_SINGLESTEP, child_pid, NULL, NULL) != 0)
        {
            perror("** ptrace SINGLESTEP failed");
            if (stepped_over_bp_flag && bp_on_current_step)
                ptrace_poke_byte(child_pid, bp_on_current_step->addr, 0xCC);
            return;
        }
        waitpid(child_pid, &status, 0);

        if (ptrace(PTRACE_GETREGS, child_pid, NULL, &regs) != 0)
        {
            perror("** ptrace GETREGS after si");
            return;
        }
        if (current_rip != regs.rip)
        {
            current_rip = regs.rip;
            break;
        }
    }

    if (stepped_over_bp_flag && bp_on_current_step)
    {
        if (ptrace_poke_byte(child_pid, bp_on_current_step->addr, 0xCC) != 0)
        {
            fprintf(stderr, "** Failed to re-enable BP at 0x%llx after si.\n", bp_on_current_step->addr);
        }
    }

    if (WIFEXITED(status))
    {
        printf("** the target program terminated.\n");
        cleanup_child_resource();
        exit(0);
    }
    if (WIFSIGNALED(status))
    {
        printf("** the target program terminated by signal %d (%s).\n", WTERMSIG(status), strsignal(WTERMSIG(status)));
        cleanup_child_resource();
        exit(0);
    }

    UserBreakpoint *bp_at_new_rip = find_active_user_breakpoint_at(current_rip);
    if (bp_at_new_rip)
        printf("** hit a breakpoint at 0x%llx.\n", bp_at_new_rip->addr);

    inside_syscall = 0;
    load_executable_regions(child_pid);
    disassemble_and_print(child_pid, DISASM_INSTRUCTION_COUNT);
}

void handle_cont()
{
    if (!program_loaded)
    {
        printf("** please load a program first.\n");
        return;
    }

    struct user_regs_struct regs;

    UserBreakpoint *bp_on_current_step = find_active_user_breakpoint_at(current_rip);

    if (bp_on_current_step)
    {
        if (ptrace_poke_byte(child_pid, bp_on_current_step->addr, bp_on_current_step->original_byte) != 0)
        {
            fprintf(stderr, "** Failed to temporarily disable breakpoint at 0x%llx for cont.\n", bp_on_current_step->addr);
            return;
        }

        int status;

        if (ptrace(PTRACE_SINGLESTEP, child_pid, NULL, NULL) != 0)
        {
            perror("** ptrace SINGLESTEP failed while stepping over BP for cont");
            ptrace_poke_byte(child_pid, bp_on_current_step->addr, 0xCC);
            return;
        }
        waitpid(child_pid, &status, 0);

        if (WIFEXITED(status))
        {
            printf("** the target program terminated.\n");
            cleanup_child_resource();
            exit(0);
        }
        if (WIFSIGNALED(status))
        {
            printf("** the target program terminated by signal %d (%s).\n", WTERMSIG(status), strsignal(WTERMSIG(status)));
            cleanup_child_resource();
            exit(0);
        }

        if (ptrace(PTRACE_GETREGS, child_pid, NULL, &regs) != 0)
        {
            perror("** ptrace GETREGS after stepping over BP for cont");
            return;
        }

        current_rip = regs.rip;

        if (ptrace_poke_byte(child_pid, bp_on_current_step->addr, 0xCC) != 0)
        {
            fprintf(stderr, "** Warning: Failed to re-enable breakpoint at 0x%llx after stepping over for cont. It might be missed.\n", bp_on_current_step->addr);
        }
    }

    if (ptrace(PTRACE_CONT, child_pid, NULL, NULL) != 0)
    {
        perror("** ptrace CONT failed");
        return;
    }

    int status;
    waitpid(child_pid, &status, 0);

    if (WIFEXITED(status))
    {
        printf("** the target program terminated.\n");
        cleanup_child_resource();
        exit(0);
    }
    if (WIFSIGNALED(status))
    {
        printf("** the target program terminated by signal %d (%s).\n", WTERMSIG(status), strsignal(WTERMSIG(status)));
        cleanup_child_resource();
        exit(0);
    }
    if (WIFSTOPPED(status))
    {
        if (ptrace(PTRACE_GETREGS, child_pid, NULL, &regs) != 0)
        {
            perror("** ptrace GETREGS after cont failed");
            return;
        }
        current_rip = regs.rip;

        if (WSTOPSIG(status) == SIGTRAP)
        {
            UserBreakpoint *bp_hit = find_active_user_breakpoint_at(current_rip - 1);
            if (bp_hit)
            {
                printf("** hit a breakpoint at 0x%llx.\n", bp_hit->addr);
                regs.rip = bp_hit->addr;
                current_rip = regs.rip;
                if (ptrace(PTRACE_SETREGS, child_pid, NULL, &regs) != 0)
                {
                    perror("** PTRACE_SETREGS failed after hitting breakpoint in cont");
                }
            }
        }

        inside_syscall = 0;
        load_executable_regions(child_pid);
        disassemble_and_print(child_pid, DISASM_INSTRUCTION_COUNT);
    }
}

void handle_syscall()
{
    if (!program_loaded)
    {
        printf("** please load a program first.\n");
        return;
    }

    struct user_regs_struct regs;
    UserBreakpoint *bp = find_active_user_breakpoint_at(current_rip);

    if (bp)
    {
        ptrace_poke_byte(child_pid, bp->addr, bp->original_byte);
        ptrace(PTRACE_SINGLESTEP, child_pid, NULL, NULL);
        int status;
        waitpid(child_pid, &status, 0);
        ptrace_poke_byte(child_pid, bp->addr, 0xCC);

        if (WIFEXITED(status) || WIFSIGNALED(status))
        {
            printf("** the target program terminated.\n");
            cleanup_child_resource();
            exit(0);
        }
        if (ptrace(PTRACE_GETREGS, child_pid, NULL, &regs) != 0)
        {
            perror("GETREGS after stepping over BP for syscall cmd");
            inside_syscall = 0;
            return;
        }
        current_rip = regs.rip;

        UserBreakpoint *bp_after_step = find_active_user_breakpoint_at(current_rip);
        if (bp_after_step)
        {
            printf("** hit a breakpoint at 0x%llx.\n", bp_after_step->addr);
            inside_syscall = 0;
            load_executable_regions(child_pid);
            disassemble_and_print(child_pid, DISASM_INSTRUCTION_COUNT);
            return;
        }
    }

    if (ptrace(PTRACE_SYSCALL, child_pid, NULL, NULL) != 0)
    {
        perror("** ptrace SYSCALL failed");
        inside_syscall = 0;
        return;
    }

    int status;
    waitpid(child_pid, &status, 0);

    if (WIFEXITED(status))
    {
        printf("** the target program terminated.\n");
        cleanup_child_resource();
        exit(0);
    }
    if (WIFSIGNALED(status))
    {
        printf("** the target program terminated by signal %d (%s).\n", WTERMSIG(status), strsignal(WTERMSIG(status)));
        cleanup_child_resource();
        exit(0);
    }

    if (WIFSTOPPED(status))
    {
        if (ptrace(PTRACE_GETREGS, child_pid, NULL, &regs) != 0)
        {
            perror("GETREGS after SYSCALL stop");
            inside_syscall = 0;
            return;
        }
        current_rip = regs.rip;

        int stop_sig = WSTOPSIG(status);

        if (stop_sig == (SIGTRAP | 0x80))
        {
            current_rip -= 2;

            if (inside_syscall)
            {
                printf("** leave a syscall(%ld) = %lld at 0x%llx.\n",
                       (long)regs.orig_rax, (long long)regs.rax, current_rip);
                inside_syscall = 0;
            }
            else
            {
                printf("** enter a syscall(%ld) at 0x%llx.\n",
                       (long)regs.orig_rax, current_rip);
                inside_syscall = 1;
            }
        }
        else if (stop_sig == SIGTRAP)
        {
            UserBreakpoint *bp_hit = find_active_user_breakpoint_at(current_rip - 1);
            printf("** hit a breakpoint at 0x%llx.\n", bp_hit->addr);
            current_rip = bp_hit->addr;
            regs.rip = current_rip;
            ptrace(PTRACE_SETREGS, child_pid, NULL, &regs);
            inside_syscall = 0;
        }

        load_executable_regions(child_pid);
        disassemble_and_print(child_pid, DISASM_INSTRUCTION_COUNT);
    }
}

void handle_info_reg()
{
    if (!program_loaded)
    {
        printf("** please load a program first.\n");
        return;
    }

    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, child_pid, NULL, &regs) != 0)
    {
        perror("** ptrace GETREGS for info reg failed");
        return;
    }

    const char *reg_names[] = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi",
        "rbp", "rsp", "r8", "r9", "r10", "r11",
        "r12", "r13", "r14", "r15", "rip", "eflags"};
    unsigned long long reg_values[] = {
        regs.rax, regs.rbx, regs.rcx, regs.rdx, regs.rsi, regs.rdi,
        regs.rbp, regs.rsp, regs.r8, regs.r9, regs.r10, regs.r11,
        regs.r12, regs.r13, regs.r14, regs.r15, regs.rip, regs.eflags};

    int num_registers = sizeof(reg_values) / sizeof(reg_values[0]);
    for (int i = 0; i < num_registers; ++i)
    {
        printf("$%-3s 0x%016llx", reg_names[i], reg_values[i]);
        if ((i + 1) % 3 == 0)
        {
            printf("\n");
        }
        else if (i < num_registers - 1)
        {
            printf("    ");
        }
    }
}

void handle_info_break()
{
    int enabled_bp_count = 0;
    for (int i = 0; i < user_breakpoint_count; ++i)
    {
        if (g_user_breakpoints[i].is_enabled)
        {
            enabled_bp_count++;
        }
    }

    if (enabled_bp_count == 0)
    {
        printf("** no breakpoints.\n");
        return;
    }

    printf("Num     Address\n");
    for (int i = 0; i < user_breakpoint_count; ++i)
    {
        if (g_user_breakpoints[i].is_enabled)
        {
            printf("%-7d 0x%llx\n", i, g_user_breakpoints[i].addr);
        }
    }
}

void handle_delete(char *index_str)
{
    if (!program_loaded && user_breakpoint_count == 0)
    {
        printf("** no breakpoints to delete.\n");
        return;
    }
    if (!program_loaded && user_breakpoint_count > 0)
    {
        printf("** please load a program first to properly restore memory for breakpoint deletion.\n");
        return;
    }

    if (index_str == NULL)
    {
        printf("** Usage: delete <breakpoint_index>\n");
        return;
    }

    char *endptr;
    long val = strtol(index_str, &endptr, 10);

    if (endptr == index_str || *endptr != '\0' || val < 0 || val >= user_breakpoint_count)
    {
        printf("** breakpoint %s does not exist.\n", index_str);
        return;
    }

    int index_to_delete = (int)val;
    if (!g_user_breakpoints[index_to_delete].is_enabled)
    {
        printf("** breakpoint %s does not exist.\n", index_str);
        return;
    }

    if (program_loaded && child_pid != -1)
    {
        if (ptrace_poke_byte(child_pid, g_user_breakpoints[index_to_delete].addr, g_user_breakpoints[index_to_delete].original_byte) != 0)
        {
            fprintf(stderr, "** Error restoring original byte at 0x%llx for breakpoint %d. Marking as deleted anyway.\n",
                    g_user_breakpoints[index_to_delete].addr, index_to_delete);
        }
    }
    else if (user_breakpoint_count > 0 && !program_loaded)
    {
        fprintf(stderr, "** Warning: Program not loaded. Cannot restore memory for breakpoint %d. Marking as deleted.\n", index_to_delete);
    }

    g_user_breakpoints[index_to_delete].is_enabled = 0;
    printf("** delete breakpoint %d.\n", index_to_delete);
}

int parse_hex_string_to_bytes(const char *hex_str, uint8_t *out_bytes, size_t max_out_bytes)
{
    size_t num_bytes = strlen(hex_str) / 2;
    if (num_bytes > max_out_bytes)
    {
        return -1;
    }

    for (size_t i = 0; i < num_bytes; ++i)
    {
        char byte_substr[3];
        byte_substr[0] = hex_str[i * 2];
        byte_substr[1] = hex_str[i * 2 + 1];
        byte_substr[2] = '\0';

        if (!isxdigit(byte_substr[0]) || !isxdigit(byte_substr[1]))
        {
            return -1;
        }

        out_bytes[i] = (uint8_t)strtoul(byte_substr, NULL, 16);
    }
    return num_bytes;
}

void handle_patch(char *addr_str, char *hex_data_str)
{
    if (!program_loaded)
    {
        printf("** please load a program first.\n");
        return;
    }
    if (addr_str == NULL || hex_data_str == NULL)
    {
        printf("** Usage: patch <hex_address> <hex_string>\n");
        return;
    }

    unsigned long long target_addr = strtoull(addr_str, NULL, 16);

    uint8_t patch_bytes[MAX_PATCH_BYTES];
    int num_bytes_to_patch = parse_hex_string_to_bytes(hex_data_str, patch_bytes, MAX_PATCH_BYTES);

    if (num_bytes_to_patch <= 0)
    {
        printf("** invalid hex string for patch data.\n");
        return;
    }
    if (num_bytes_to_patch > MAX_PATCH_BYTES)
    {
        printf("** patch data too long (max %d bytes).\n", MAX_PATCH_BYTES);
        return;
    }

    if (num_exec_regions == 0)
        load_executable_regions(child_pid);

    if (!is_mem_range_executable(target_addr, num_bytes_to_patch))
    {
        printf("** the target address is not valid.\n");
        return;
    }

    for (int i = 0; i < num_bytes_to_patch; ++i)
    {
        unsigned long long current_patch_byte_addr = target_addr + i;
        uint8_t byte_to_patch = patch_bytes[i];

        UserBreakpoint *bp = find_active_user_breakpoint_at(current_patch_byte_addr);
        if (bp)
        {
            bp->original_byte = byte_to_patch;
        }
        else
        {
            if (ptrace_poke_byte(child_pid, current_patch_byte_addr, byte_to_patch) != 0)
            {
                fprintf(stderr, "** Error patching memory at 0x%llx with byte 0x%02x.\n",
                        current_patch_byte_addr, byte_to_patch);
            }
        }
    }

    printf("** patched memory at 0x%llx.\n", target_addr);
}

int main(int argc, char *argv[])
{
    char command_line[100];
    char *token, *cmd_arg1, *cmd_arg2;

    if (argc == 2)
        handle_load(argv[1]);

    while (true)
    {
        printf("%s", "(sdb) ");
        fflush(stdout);

        if (fgets(command_line, sizeof(command_line), stdin) == NULL)
        {
            // Ctrl+D
            printf("\n");
            break;
        }

        command_line[strcspn(command_line, "\n")] = 0;
        if (strlen(command_line) == 0) // Empty input
            continue;

        token = strtok(command_line, " \t");
        cmd_arg1 = strtok(NULL, " \t");
        cmd_arg2 = strtok(NULL, " \t");

        if (strcmp(token, "load") == 0)
        {
            handle_load(cmd_arg1);
        }
        else if (strcmp(token, "break") == 0)
        {
            handle_break(cmd_arg1);
        }
        else if (strcmp(token, "breakrva") == 0)
        {
            handle_breakrva(cmd_arg1);
        }
        else if (strcmp(token, "delete") == 0)
        {
            handle_delete(cmd_arg1);
        }
        else if (strcmp(token, "patch") == 0)
        {
            handle_patch(cmd_arg1, cmd_arg2);
        }
        else if (strcmp(token, "si") == 0)
        {
            handle_si();
        }
        else if (strcmp(token, "cont") == 0)
        {
            handle_cont();
        }
        else if (strcmp(token, "syscall") == 0)
        {
            handle_syscall();
        }
        else if (strcmp(token, "info") == 0)
        {
            if (strcmp(cmd_arg1, "reg") == 0)
            {
                handle_info_reg();
            }
            else if (strcmp(cmd_arg1, "break") == 0)
            {
                handle_info_break();
            }
        }
    }

    cleanup_child_resource();
    return EXIT_SUCCESS;
}
