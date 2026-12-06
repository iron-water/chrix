; Win64 caller verifies nonvolatile registers across the compiler-generated ABI bridge.
EXTERN g0_bridge:PROC
PUBLIC g0_canaries
.code
g0_canaries PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 48
    .allocstack 48
    movdqa [rsp+32], xmm6
    .savexmm128 xmm6, 32
    .endprolog
    mov rbx, rdx
    mov esi, 13579bdfh
    mov edi, 2468ace0h
    pcmpeqd xmm6, xmm6
    call g0_bridge
    mov [rbx], rax
    xor eax, eax
    cmp rsi, 13579bdfh
    jne finished
    cmp rdi, 2468ace0h
    jne finished
    pcmpeqd xmm0, xmm0
    pcmpeqb xmm6, xmm0
    pmovmskb edx, xmm6
    cmp edx, 0ffffh
    jne finished
    inc eax
finished:
    movdqa xmm6, [rsp+32]
    add rsp, 48
    pop rdi
    pop rsi
    pop rbx
    ret
g0_canaries ENDP
END
