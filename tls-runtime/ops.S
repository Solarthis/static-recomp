/* Hand-written leaf functions: every supported and every trapping kind of TEB, TLS array and TLS block access. */
    .intel_syntax noprefix
    .text
.macro FN name
    .globl \name
    .section .drectve,"yn"
    .ascii " /EXPORT:\name"
    .text
    .p2align 4
\name:
.endm
.macro BLOCK reg
    mov \reg, qword ptr gs:[0x58]
    mov \reg, qword ptr [\reg]
.endm

FN op_teb_read
    mov rax, qword ptr gs:[0x30]
    mov rax, qword ptr [rax + rcx]
    ret
FN op_teb_read32
    mov rax, qword ptr gs:[0x30]
    mov eax, dword ptr [rax + rcx]
    ret
FN op_teb_read128
    mov rax, qword ptr gs:[0x30]
    movups xmm0, xmmword ptr [rax + rcx]
    ret
FN op_teb_write
    mov rax, qword ptr gs:[0x30]
    mov qword ptr [rax + rcx], rdx
    ret
FN op_teb_chain
    mov rax, qword ptr gs:[0x30]
    mov rcx, qword ptr [rax + 0x58]
    mov rax, qword ptr [rcx]
    ret
FN op_teb_self_chain
    mov rax, qword ptr gs:[0x30]
    mov rax, qword ptr [rax + 0x30]
    mov rax, qword ptr [rax + 0x30]
    mov rax, qword ptr [rax + 0x48]
    ret
FN op_slot_read
    mov rax, qword ptr gs:[0x58]
    mov rax, qword ptr [rax + rcx]
    ret
FN op_slot_write
    mov rax, qword ptr gs:[0x58]
    mov qword ptr [rax + rcx], rdx
    ret
FN op_by_index
    mov ecx, dword ptr [rip + _tls_index]
    mov rax, qword ptr gs:[0x58]
    mov rax, qword ptr [rax + 8*rcx]
    ret
FN op_index
    mov eax, dword ptr [rip + _tls_index]
    ret
FN op_beside_index
    mov eax, dword ptr [rip + beside_index]
    mov dword ptr [rip + beside_index], ecx
    ret
.macro RW bits, ptr, a, d
FN op_read\bits
    BLOCK r8
    xor eax, eax
    mov \a, \ptr ptr [r8 + rcx]
    ret
FN op_write\bits
    BLOCK r8
    mov \ptr ptr [r8 + rcx], \d
    ret
FN op_xadd\bits
    BLOCK r8
    xor eax, eax
    lock xadd \ptr ptr [r8 + rcx], \d
    mov \a, \d
    ret
FN op_xchg\bits
    BLOCK r8
    xor eax, eax
    xchg \ptr ptr [r8 + rcx], \d
    mov \a, \d
    ret
.endm
RW 8, byte, al, dl
RW 16, word, ax, dx
RW 32, dword, eax, edx
RW 64, qword, rax, rdx
FN op_cmpxchg64
    BLOCK r9
    mov rax, r8
    lock cmpxchg qword ptr [r9 + rcx], rdx
    ret
FN op_lock_inc
    BLOCK r9
    lock inc qword ptr [r9 + rcx]
    ret
FN op_lock_dec
    BLOCK r9
    lock dec qword ptr [r9 + rcx]
    ret
FN op_lock_add
    BLOCK r9
    lock add qword ptr [r9 + rcx], rdx
    ret
FN op_lock_or
    BLOCK r9
    lock or qword ptr [r9 + rcx], rdx
    ret
FN op_lock_and
    BLOCK r9
    lock and qword ptr [r9 + rcx], rdx
    ret
FN op_read256
    BLOCK r8
    vmovups ymm0, ymmword ptr [r8 + rcx]
    vmovups ymmword ptr [rdx], ymm0
    vzeroupper
    ret
/* any guest address */
FN op_load_at
    mov rax, qword ptr [rcx]
    ret
FN op_store_at
    mov qword ptr [rcx], rdx
    ret
FN op_xadd_at
    lock xadd qword ptr [rcx], rdx
    mov rax, rdx
    ret
/* a load from the TEB keeps the flags and a compare before it */
FN op_flags
    cmp rcx, rdx
    mov r8, qword ptr gs:[0x58]
    mov r9, qword ptr gs:[0x48]
    setb al
    movzx eax, al
    ret
FN op_carry
    add rcx, rdx
    mov r8, qword ptr gs:[0x10]
    mov eax, 0
    adc rax, 0
    ret
/* 1 when StackLimit <= rsp < StackBase */
FN op_on_stack
    lea rcx, [rsp + 8]
    xor eax, eax
    mov r8, qword ptr gs:[0x08]
    mov r9, qword ptr gs:[0x10]
    cmp rcx, r8
    jae 1f
    cmp rcx, r9
    jb 1f
    mov eax, 1
1:  ret
