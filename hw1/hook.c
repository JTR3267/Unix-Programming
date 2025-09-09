#define _GNU_SOURCE
#include <stdio.h>
#include <ctype.h>
#include <arpa/inet.h>
#include <sys/un.h>
#include <sys/syscall.h>

typedef int64_t (*syscall_hook_fn_t)(int64_t, int64_t, int64_t, int64_t,
                                     int64_t, int64_t, int64_t);

static syscall_hook_fn_t original_syscall = NULL;

static void parse_content(const char *buf, size_t len)
{
    fputc('"', stderr);
    for (size_t i = 0; i < len; ++i)
    {
        unsigned char c = buf[i];
        switch (c)
        {
        case '\t':
            fputs("\\t", stderr);
            break;
        case '\n':
            fputs("\\n", stderr);
            break;
        case '\r':
            fputs("\\r", stderr);
            break;
        default:
            if (isprint(c))
                fputc(c, stderr);
            else
                fprintf(stderr, "\\x%02x", c);
            break;
        }
    }
    fputc('"', stderr);
}

static int64_t syscall_hook_fn(int64_t rdi, int64_t rsi, int64_t rdx,
                               int64_t r10, int64_t r8, int64_t r9,
                               int64_t rax)
{
    if (rax == SYS_openat)
    {
        int dirfd = (int)rdi;
        const char *pathname = (const char *)rsi;
        int flags = (int)rdx;
        int mode = (int)r10;

        int64_t ret = original_syscall(rdi, rsi, rdx, r10, r8, r9, rax);

        if (dirfd != -100)
        {
            fprintf(stderr,
                    "[logger] openat(%ld, \"%s\", 0x%x, %#o) = %ld\n",
                    dirfd,
                    pathname,
                    flags,
                    mode,
                    ret);
        }
        else
        {
            fprintf(stderr,
                    "[logger] openat(%s, \"%s\", 0x%x, %#o) = %ld\n",
                    "AT_FDCWD",
                    pathname,
                    flags,
                    mode,
                    ret);
        }

        return ret;
    }
    else if (rax == SYS_read || rax == SYS_write)
    {
        int fd = (int)rdi;
        char *buf = (char *)rsi;
        size_t count = (size_t)rdx;

        int64_t ret = original_syscall(rdi, rsi, rdx, r10, r8, r9, rax);

        fprintf(stderr, "[logger] %s(%d, ", (rax == SYS_read ? "read" : "write"), fd);
        if (ret > 0)
        {
            size_t to_print = ret > 32 ? 32 : ret;
            parse_content(buf, to_print);
            if (ret > 32)
                fputs("...", stderr);
        }
        else
        {
            fputs("\"\"", stderr);
        }
        fprintf(stderr, ", %ld) = %ld\n", count, ret);

        return ret;
    }
    else if (rax == SYS_connect)
    {
        int fd = (int)rdi;
        struct sockaddr *addr = (struct sockaddr *)rsi;
        socklen_t addrlen = (socklen_t)rdx;
        char addr_str[256] = {0};

        int64_t ret = original_syscall(rdi, rsi, rdx, r10, r8, r9, rax);

        if (addr->sa_family == AF_INET)
        {
            // IPv4
            struct sockaddr_in *in = (struct sockaddr_in *)addr;
            char ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &(in->sin_addr), ip, sizeof(ip));
            int port = ntohs(in->sin_port);
            if (port != 0)
                snprintf(addr_str, sizeof(addr_str), "%s:%d", ip, port);
            else
                snprintf(addr_str, sizeof(addr_str), "%s:-", ip);
        }
        else if (addr->sa_family == AF_INET6)
        {
            // IPv6
            struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)addr;
            char ip[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &(in6->sin6_addr), ip, sizeof(ip));
            int port = ntohs(in6->sin6_port);
            if (port != 0)
                snprintf(addr_str, sizeof(addr_str), "%s:%d", ip, port);
            else
                snprintf(addr_str, sizeof(addr_str), "%s:-", ip);
        }
        else if (addr->sa_family == AF_UNIX)
        {
            // UNIX Domain Socket
            struct sockaddr_un *un = (struct sockaddr_un *)addr;
            snprintf(addr_str, sizeof(addr_str), "UNIX:%s", un->sun_path);
        }
        else
        {
            snprintf(addr_str, sizeof(addr_str), "UNKNOWN:-");
        }

        fprintf(stderr, "[logger] connect(%d, \"%s\", %d) = %ld\n", fd, addr_str, addrlen, ret);

        return ret;
    }
    else if (rax == SYS_execve)
    {
        const char *filename = (const char *)rdi;
        void *argv_ptr = (void *)rsi;
        void *envp_ptr = (void *)rdx;

        fprintf(stderr, "[logger] execve(\"%s\", %p, %p)\n", filename, argv_ptr, envp_ptr);
    }

    return original_syscall(rdi, rsi, rdx, r10, r8, r9, rax);
}

void __hook_init(const syscall_hook_fn_t trigger_syscall,
                 syscall_hook_fn_t *hooked_syscall)
{
    original_syscall = trigger_syscall;
    *hooked_syscall = syscall_hook_fn;
}
