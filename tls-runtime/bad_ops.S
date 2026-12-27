/* Every function here must be refused, although the image has a valid TLS directory. */
    .intel_syntax noprefix
    .text
.macro BAD name, code:vararg
    .globl \name
    .section .drectve,"yn"
    .ascii " /EXPORT:\name"
    .text
    .p2align 4
\name:
    \code
    ret
.endm
BAD gs_00, mov rax, qword ptr gs:[0]
BAD gs_09, mov rax, qword ptr gs:[9]
BAD gs_0c, mov rax, qword ptr gs:[0x0c]
BAD gs_18, mov rax, qword ptr gs:[0x18]
BAD gs_20, mov rax, qword ptr gs:[0x20]
BAD gs_28, mov rax, qword ptr gs:[0x28]
BAD gs_38, mov rax, qword ptr gs:[0x38]
BAD gs_40, mov rax, qword ptr gs:[0x40]
BAD gs_50, mov rax, qword ptr gs:[0x50]
BAD gs_57, mov rax, qword ptr gs:[0x57]
BAD gs_60, mov rax, qword ptr gs:[0x60]
BAD gs_68, mov rax, qword ptr gs:[0x68]
BAD gs_1478, mov rax, qword ptr gs:[0x1478]
BAD gs_minus, mov rax, qword ptr gs:[-8]
BAD fs_00, mov rax, qword ptr fs:[0]
BAD fs_10, mov rax, qword ptr fs:[0x10]
BAD fs_30, mov rax, qword ptr fs:[0x30]
BAD fs_58, mov rax, qword ptr fs:[0x58]
BAD gs_eax, mov eax, dword ptr gs:[0x58]
BAD gs_tid32, mov eax, dword ptr gs:[0x48]
BAD gs_r9d, mov r9d, dword ptr gs:[0x30]
BAD gs_ax, mov ax, word ptr gs:[0x58]
BAD gs_al, mov al, byte ptr gs:[0x58]
BAD gs_movzx, movzx eax, byte ptr gs:[0x58]
BAD gs_movsxd, movsxd rax, dword ptr gs:[0x48]
BAD gs_rsp, mov rsp, qword ptr gs:[0x58]
BAD gs_rsp_10, mov rsp, qword ptr gs:[0x10]
BAD gs_based, mov rax, qword ptr gs:[rcx + 0x58]
BAD gs_based0, mov rax, qword ptr gs:[rcx]
BAD gs_indexed, mov rax, qword ptr gs:[8*rcx + 0x58]
BAD gs_both, mov rax, qword ptr gs:[rcx + 8*rdx + 0x30]
BAD gs_rip, mov rax, qword ptr gs:[rip + 0x58]
BAD gs_write_58, mov qword ptr gs:[0x58], rcx
BAD gs_write_30, mov qword ptr gs:[0x30], rcx
BAD gs_write_10, mov qword ptr gs:[0x10], rcx
BAD gs_write_48, mov qword ptr gs:[0x48], rcx
BAD gs_write_imm, mov qword ptr gs:[0x58], 0
BAD gs_write_08, mov dword ptr gs:[8], ecx
BAD gs_add, add rax, qword ptr gs:[0x10]
BAD gs_inc, inc qword ptr gs:[0x58]
BAD gs_cmp, cmp rsp, qword ptr gs:[0x10]
BAD gs_test, test qword ptr gs:[0x58], rcx
BAD gs_lea, lea rax, gs:[0x58]
BAD gs_push, push qword ptr gs:[0x58]
BAD gs_pop, pop qword ptr gs:[0x58]
BAD gs_cmov, cmove rax, qword ptr gs:[0x58]
BAD gs_popcnt, popcnt rax, qword ptr gs:[0x58]
BAD gs_bt, bt qword ptr gs:[0x58], 3
BAD gs_andn, andn rax, rcx, qword ptr gs:[0x58]
BAD gs_shlx, shlx rax, qword ptr gs:[0x58], rcx
BAD gs_xchg, xchg qword ptr gs:[0x58], rax
BAD gs_xadd, lock xadd qword ptr gs:[0x58], rax
BAD gs_cas, lock cmpxchg qword ptr gs:[0x58], rcx
BAD gs_movq, movq xmm0, qword ptr gs:[0x58]
BAD gs_movups, movups xmm0, xmmword ptr gs:[0x30]
BAD gs_vmovups, vmovups ymm0, ymmword ptr gs:[0x30]
BAD gs_vmaskmov, vpmaskmovd xmm0, xmm1, xmmword ptr gs:[0x58]
BAD gs_store_xmm, movups xmmword ptr gs:[0x30], xmm0
BAD gs_jmp, jmp qword ptr gs:[0x58]
/* the right meaning in another encoding */
BAD enc_moffs, .byte 0x65, 0x48, 0xA1, 0x58, 0, 0, 0, 0, 0, 0, 0
BAD enc_67, .byte 0x65, 0x67, 0x48, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0
BAD enc_67_first, .byte 0x67, 0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0
BAD enc_65_65, .byte 0x65, 0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0
BAD enc_64_65, .byte 0x64, 0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0
BAD enc_65_64, .byte 0x65, 0x64, 0x48, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0
BAD enc_66, .byte 0x65, 0x66, 0x48, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0
BAD enc_lock, .byte 0xF0, 0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0
BAD enc_lock_after, .byte 0x65, 0xF0, 0x48, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0
BAD enc_rep, .byte 0xF3, 0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0
BAD enc_repne, .byte 0x65, 0xF2, 0x48, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0
BAD enc_rex_b, .byte 0x65, 0x49, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0
BAD enc_rex_r_x, .byte 0x65, 0x4E, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0
BAD enc_sib_scale, .byte 0x65, 0x48, 0x8B, 0x04, 0x65, 0x58, 0, 0, 0
BAD enc_no_rexw, .byte 0x65, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0
/* a relocated 64-bit gs: address */
BAD gs_reloc, .byte 0x65, 0x48, 0xA1; .quad gs_00
/* call through gs: needs a frame */
    .globl gs_call
    .section .drectve,"yn"
    .ascii " /EXPORT:gs_call"
    .text
    .p2align 4
    .seh_proc gs_call
gs_call:
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    call qword ptr gs:[0x58]
    add rsp, 40
    ret
    .seh_endproc
