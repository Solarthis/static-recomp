/* Assembly helpers for fixture_unified.dll:
 *   - uf_isa_ops:  lzcnt, blsi, shld (cl), btc, lock btr, pause, vmovntps (128-bit)
 *   - uf_leaf_mix: verified Win64 leaf WITHOUT .pdata (16-byte aligned, 0xCC padded)
 *   - uf_pad_start: intentional padding bytes exported to test leaf rejection
 *   - bad_int3:    debug trap instruction (must be refused)
 *   - bad_gs_peb:  gs:[0x60] (unsupported TEB offset, must be refused)
 */
    .intel_syntax noprefix
    .text

    .p2align 4, 0xCC
    .globl uf_leaf_mix
uf_leaf_mix:
    /* Non-.pdata pure Win64 leaf: only volatile GPRs, no stack adjustment, ends in ret. */
    mov rax, rcx
    shl rdx, 7
    xor rax, rdx
    movabs r8, 0x9E3779B97F4A7C15
    imul rax, r8
    add rax, 17
    ret

    .p2align 4, 0xCC
    .globl uf_leaf_alt
uf_leaf_alt:
    /* Second distinct non-.pdata pure Win64 leaf so Clang cannot fold k_leaf_tbl[a&1]. */
    lea rax, [rcx + rdx*4 + 31]
    xor rax, rdx
    ret

    .p2align 4, 0xCC
    .globl uf_isa_ops
    .seh_proc uf_isa_ops
uf_isa_ops:
    /* rcx = a, rdx = b, r8 = float[4] (16-byte aligned) */
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    movabs rax, 0xFF00FF00FF00FF00
    mov qword ptr [rsp + 16], rax
    /* lzcnt r64 */
    lzcnt r9, rcx
    /* blsi r64 */
    blsi r10, rdx
    /* shld r64, r64, cl */
    mov rax, rcx
    mov rcx, 5
    shld rax, rdx, cl
    /* btc m64, imm8 */
    btc qword ptr [rsp + 16], 8
    /* lock btr m64, imm8 */
    lock btr qword ptr [rsp + 16], 9
    /* pause spin hint */
    pause
    /* vmovntps xmmword [r8], xmm0: build [float(r9+1), 0.0f, 0.0f, 0.0f] */
    lea r11d, [r9 + 1]
    vxorps xmm0, xmm0, xmm0
    vcvtsi2ss xmm0, xmm0, r11d
    vmovntps xmmword ptr [r8], xmm0
    /* combine outputs */
    xor rax, r10
    xor rax, qword ptr [rsp + 16]
    add rax, r9
    add rsp, 40
    ret
    .seh_endproc

    .p2align 4, 0xCC
    .globl uf_pad_start
uf_pad_start:
    nop
    nop
    mov eax, 1
    ret

    .p2align 4, 0xCC
    .globl bad_int3
bad_int3:
    int3
    ret

    .p2align 4, 0xCC
    .globl bad_gs_peb
bad_gs_peb:
    mov rax, qword ptr gs:[0x60]
    ret

    .p2align 4, 0xCC
    .globl uf_gs_only
uf_gs_only:
    mov rax, qword ptr gs:[0x48]
    ret
