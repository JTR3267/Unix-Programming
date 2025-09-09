section .data
    seed dq 0

section .text
    global time:function
time:
    mov rax, 201
    syscall
    ret

    global srand:function
srand:
    mov rax, rdi
    dec rax
    mov [rel seed], rax
    ret

    global grand:function
grand:
    mov rax, [rel seed]
    ret

    global rand:function
rand:
    mov rax, [rel seed]
    mov rcx, 6364136223846793005
    mul rcx
    add rax, 1
    mov [rel seed], rax
    shr rax, 33
    ret

    global sigemptyset:function
sigemptyset:
    mov QWORD [rdi], 0
    xor rax, rax
    ret

    global sigfillset:function
sigfillset:
    mov QWORD [rdi], ~0
    xor rax, rax
    ret

    global sigaddset:function
sigaddset:
    cmp esi, 1
    jl .error
    cmp esi, 32
    jg .error

    mov ecx, esi
    dec ecx
    mov rax, 1
    shl rax, cl
    or [rdi], rax
    xor rax, rax
    ret
.error:
    mov rax, -1
    ret

    global sigdelset:function
sigdelset:
    cmp esi, 1
    jl .error
    cmp esi, 32
    jg .error

    mov ecx, esi
    dec ecx
    mov rax, 1
    shl rax, cl
    not rax
    and [rdi], rax
    xor rax, rax
    ret
.error:
    mov rax, -1
    ret

    global sigismember:function
sigismember:
    cmp esi, 1
    jl .error
    cmp esi, 32
    jg .error

    mov ecx, esi
    dec ecx
    mov rax, [rdi]
    shr rax, cl
    and rax, 1
    ret
.error:
    mov rax, -1
    ret

    global sigprocmask:function
sigprocmask:
    mov r10, 8
    mov rax, 14
    syscall
    ret

    global setjmp
setjmp:
    mov [rdi], rbx
    mov [rdi+8], rbp
    mov [rdi+16], rsp
    mov [rdi+24], r12
    mov [rdi+32], r13
    mov [rdi+40], r14
    mov [rdi+48], r15
    mov rax, [rsp]
    mov [rdi+56], rax

    lea rdx, [rdi + 64]
    xor edi, edi
    xor rsi, rsi
    mov r10, 8
    mov rax, 14
    syscall

    xor rax, rax
    ret

    global longjmp:function
longjmp:
    push rdi
    push rsi
    lea rsi, [rdi + 64]
    mov edi, 2
    xor rdx, rdx
    mov r10, 8
    mov rax, 14
    syscall
    pop rsi
    pop rdi

    mov rbx, [rdi + 0]
    mov rbp, [rdi + 8]
    mov rsp, [rdi + 16]
    mov r12, [rdi + 24]
    mov r13, [rdi + 32]
    mov r14, [rdi + 40]
    mov r15, [rdi + 48]

    mov rax, rsi
    test rax, rax
    jne .ret
    mov rax, 1
.ret:
    mov rdx, [rdi + 56]
    jmp rdx