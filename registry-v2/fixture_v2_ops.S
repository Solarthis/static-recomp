/* Assembly helpers for fixture_v2.dll:
 *   - v2_leaf_vmethod: non-.pdata verified Win64 leaf placed in relocated vtable k_leaf_vtable
 *   - v2_leaf_cb:      non-.pdata verified Win64 leaf taken via lea as callback
 *   - v2_leaf_alt:     second distinct non-.pdata verified Win64 leaf
 *   - v2_isa_ext_ops:  adcx, adox, lock cmpxchg16b (match & mismatch), pext, shrd (imm & cl),
 *                      xchg reg,reg, prefetchnta, plus lzcnt, blsi, pause
 *   - v2_call_any:     dispatches an arbitrary guest address through registry-v2
 *   - v2_idle_fn:      .pdata function whose address nothing in the file takes (for runtime trap)
 *   - v2_leaf_bad_pad: starts with nop padding (must be rejected by is_verified_leaf)
 *   - v2_bad_int3:     int3 (must be refused)
 *   - v2_bad_gs_peb:   gs:[0x60] (must be refused)
 */
    .intel_syntax noprefix
    .text

    .p2align 4, 0xCC
    .globl v2_leaf_vmethod
v2_leaf_vmethod:
    /* Non-.pdata pure Win64 leaf virtual method: (rcx=self_val, rdx=x, r8=y) */
    mov rax, rcx
    pext r9, rdx, r8
    xor rax, r9
    shrd rax, rdx, 9
    add rax, r8
    add rax, 0x55
    ret

    .p2align 4, 0xCC
    .globl v2_leaf_cb
v2_leaf_cb:
    /* Non-.pdata pure Win64 leaf callback: (rcx=a, rdx=b) */
    mov rax, rcx
    xchg eax, edx
    shl rax, 5
    xor rax, rdx
    add rax, rcx
    add rax, 0x33
    ret

    .p2align 4, 0xCC
    .globl v2_leaf_alt
v2_leaf_alt:
    /* Second distinct non-.pdata pure Win64 leaf callback: (rcx=a, rdx=b) */
    lea rax, [rcx + rdx*2 + 0x77]
    xor rax, rdx
    ret

    .p2align 4, 0xCC
    .globl v2_isa_ext_ops
    .seh_proc v2_isa_ext_ops
v2_isa_ext_ops:
    /* rcx = a, rdx = b, r8 = 16-byte aligned u64[2] cell */
    push rbx
    .seh_pushreg rbx
    sub rsp, 32
    .seh_stackalloc 32
    .seh_endprologue

    /* prefetchnta (hint, never faults) */
    prefetchnta [r8]

    /* Clear CF and OF, then chain adcx (CF only) and adox (OF only) */
    xor eax, eax
    mov r9, rcx
    mov r10, rdx
    adcx r9, rdx
    adox r10, rcx
    adcx r9, r10
    adox r10, r9

    /* xchg reg, reg (32-bit zero-extends both halves, 64-bit swaps) */
    xchg r9d, r10d
    xchg r9, r10

    /* pext r64, r64, r64 */
    mov r11, 0x5555555555555555
    pext r11, r9, r11

    /* shrd r64, r64, imm8 and cl */
    shrd r9, r10, 7
    mov rcx, 11
    shrd r10, r9, cl

    /* lock cmpxchg16b: first a deliberate mismatch (loads current cell into rdx:rax), then match! */
    xor eax, eax
    xor edx, edx
    mov rbx, r9
    mov rcx, r10
    lock cmpxchg16b xmmword ptr [r8]
    /* Now rdx:rax holds current value at [r8]; retry so it always succeeds */
    lock cmpxchg16b xmmword ptr [r8]
    setz al
    movzx eax, al

    /* Combine with lzcnt, blsi, pause (from isa-extra) */
    lzcnt r9, r9
    blsi r10, r10
    pause

    xor rax, r9
    xor rax, r10
    xor rax, r11
    add rax, qword ptr [r8]
    add rax, qword ptr [r8 + 8]

    add rsp, 32
    pop rbx
    ret
    .seh_endproc

    .p2align 4, 0xCC
    .globl v2_call_any
    .seh_proc v2_call_any
v2_call_any:
    /* rcx = fn_addr, rdx = a, r8 = b */
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    mov rax, rcx
    mov rcx, rdx
    mov rdx, r8
    call rax
    add rsp, 40
    ret
    .seh_endproc

    .p2align 4, 0xCC
    .globl v2_idle_fn
    .seh_proc v2_idle_fn
v2_idle_fn:
    .seh_endprologue
    lea rax, [rcx + rdx + 19]
    ret
    .seh_endproc

    .p2align 4, 0xCC
    .globl v2_leaf_bad_pad
v2_leaf_bad_pad:
    nop
    nop
    mov eax, 7
    ret

    .p2align 4, 0xCC
    .globl v2_bad_int3
v2_bad_int3:
    int3
    ret

    .p2align 4, 0xCC
    .globl v2_bad_gs_peb
v2_bad_gs_peb:
    mov rax, qword ptr gs:[0x60]
    ret
