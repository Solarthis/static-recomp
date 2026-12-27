    .section .rdata,"dr"
    .p2align 3
vtable_a:
    .quad m_a_op0
    .quad m_a_op1
vtable_b:
    .quad m_b_op0
    .quad m_b_op1

    .text

    # Virtual methods that themselves execute isa_extra instructions (exercises _RawIsaAnalyzer!)
    .p2align 4
m_a_op0:
    .seh_proc m_a_op0
    .seh_endprologue
    # rcx=this, rdx=val -> uses lzcnt + shld
    movq    8(%rcx), %rax
    lzcntq  %rdx, %r8
    shldq   $4, %rdx, %rax
    xorq    %r8, %rax
    ret
    .seh_endproc

    .p2align 4
m_a_op1:
    .seh_proc m_a_op1
    .seh_endprologue
    # rcx=this, rdx=val -> uses blsi + mutates field +8
    blsiq   %rdx, %r8
    addq    %r8, 8(%rcx)
    movq    8(%rcx), %rax
    ret
    .seh_endproc

    .p2align 4
m_b_op0:
    .seh_proc m_b_op0
    .seh_endprologue
    movq    8(%rcx), %rax
    blsiq   %rdx, %r8
    lzcntq  %rax, %r9
    addq    %r8, %rax
    xorq    %r9, %rax
    ret
    .seh_endproc

    .p2align 4
m_b_op1:
    .seh_proc m_b_op1
    .seh_endprologue
    movq    8(%rcx), %rax
    shldq   $3, %rax, %rdx
    movq    %rdx, 8(%rcx)
    movq    %rdx, %rax
    ret
    .seh_endproc

    # Helper that clobbers [rcx] with vmovntps (used by negative test)
    .p2align 4
helper_clobber_nt:
    .seh_proc helper_clobber_nt
    .seh_endprologue
    vpxor    %ymm0, %ymm0, %ymm0
    vmovntps %ymm0, (%rcx)
    ret
    .seh_endproc

    # Positive combined test 1: local object virtual dispatch + lzcnt + blsi + shld + vmovntps + btc/lock btr on non-overlapping slots
    # rcx=kind, rdx=x, r8=y
    .p2align 4
    .globl cs_combo_vtable
cs_combo_vtable:
    .seh_proc cs_combo_vtable
    subq    $0x68, %rsp
    .seh_stackalloc 0x68
    .seh_endprologue
    # [rsp+0x20]: local object { vtable, field } (16B)
    # [rsp+0x40]: separate 16B vmovntps scratch slot (16B-aligned)
    # [rsp+0x50]: separate 8B btc/lock btr flag slot
    leaq    vtable_a(%rip), %rax
    leaq    vtable_b(%rip), %r9
    testq   $1, %rcx
    cmovnzq %r9, %rax
    movq    %rax, 0x20(%rsp)
    movq    %rdx, 0x28(%rsp)

    # Separate vmovntps 128-bit write at [rsp+0x40] (does NOT touch [rsp+0x20]!)
    movq    %r8, 0x40(%rsp)
    movq    %rdx, 0x48(%rsp)
    vmovups 0x40(%rsp), %xmm0
    vmovntps %xmm0, 0x40(%rsp)

    # Separate btc imm & lock btr imm on [rsp+0x50] (does NOT touch [rsp+0x20]!)
    movq    %r8, 0x50(%rsp)
    btcq    $2, 0x50(%rsp)
    lock btrq $5, 0x50(%rsp)

    # Compute isa_extra mix into r10
    lzcntq  %rdx, %r10
    blsiq   %r8, %r11
    shldq   $5, %r8, %r10
    xorq    %r11, %r10
    movq    %r10, 0x58(%rsp)

    # First virtual call: op0(this, x)
    leaq    0x20(%rsp), %rcx
    movq    0x20(%rsp), %rax
    callq   *0(%rax)
    xorq    0x58(%rsp), %rax
    xorq    0x50(%rsp), %rax
    xorq    0x40(%rsp), %rax
    movq    %rax, 0x58(%rsp)

    # Second virtual call: op1(this, y)  (reload y from 0x40(%rsp) since r8 is volatile)
    leaq    0x20(%rsp), %rcx
    movq    0x40(%rsp), %rdx
    movq    0x20(%rsp), %rax
    callq   *8(%rax)
    addq    0x58(%rsp), %rax
    addq    $0x68, %rsp
    ret
    .seh_endproc

    # Positive combined test 2: local function pointer (via .rdata slot) + pause + callee using isa_extra
    .p2align 4
    .globl cs_combo_pause
cs_combo_pause:
    .seh_proc cs_combo_pause
    subq    $0x48, %rsp
    .seh_stackalloc 0x48
    .seh_endprologue
    movq    vtable_a(%rip), %rax
    movq    vtable_b(%rip), %r9
    testq   $1, %rcx
    cmovnzq %r9, %rax
    movq    %rax, 0x20(%rsp)
    movq    %rdx, 0x28(%rsp)
    pause
    leaq    0x20(%rsp), %rcx
    movq    %r8, %rdx
    callq   *0x20(%rsp)
    addq    $0x48, %rsp
    ret
    .seh_endproc

    # Negative 1: vmovntps 256-bit directly clobbers local object vtable slot
    .p2align 4
    .globl bad_vmovntps256_clobber
bad_vmovntps256_clobber:
    .seh_proc bad_vmovntps256_clobber
    subq    $0x48, %rsp
    .seh_stackalloc 0x48
    .seh_endprologue
    leaq    vtable_a(%rip), %rax
    movq    %rax, 0x20(%rsp)
    vpxor   %ymm0, %ymm0, %ymm0
    vmovntps %ymm0, 0x20(%rsp)
    leaq    0x20(%rsp), %rcx
    movq    0x20(%rsp), %rax
    callq   *0(%rax)
    addq    $0x48, %rsp
    ret
    .seh_endproc

    # Negative 2: vmovntps 128-bit starts at +0x18 and overlaps vtable at +0x20!
    .p2align 4
    .globl bad_vmovntps128_clobber
bad_vmovntps128_clobber:
    .seh_proc bad_vmovntps128_clobber
    subq    $0x48, %rsp
    .seh_stackalloc 0x48
    .seh_endprologue
    leaq    vtable_a(%rip), %rax
    movq    %rax, 0x20(%rsp)
    vpxor   %xmm0, %xmm0, %xmm0
    vmovntps %xmm0, 0x18(%rsp)
    leaq    0x20(%rsp), %rcx
    movq    0x20(%rsp), %rax
    callq   *0(%rax)
    addq    $0x48, %rsp
    ret
    .seh_endproc

    # Negative 3: shld mem targets local object vtable slot
    .p2align 4
    .globl bad_shld_mem_clobber
bad_shld_mem_clobber:
    .seh_proc bad_shld_mem_clobber
    subq    $0x48, %rsp
    .seh_stackalloc 0x48
    .seh_endprologue
    leaq    vtable_a(%rip), %rax
    movq    %rax, 0x20(%rsp)
    shldq   $4, %rdx, 0x20(%rsp)
    leaq    0x20(%rsp), %rcx
    movq    0x20(%rsp), %rax
    callq   *0(%rax)
    addq    $0x48, %rsp
    ret
    .seh_endproc

    # Negative 4: btc mem, imm targets local object vtable slot
    .p2align 4
    .globl bad_btc_mem_imm_clobber
bad_btc_mem_imm_clobber:
    .seh_proc bad_btc_mem_imm_clobber
    subq    $0x48, %rsp
    .seh_stackalloc 0x48
    .seh_endprologue
    leaq    vtable_a(%rip), %rax
    movq    %rax, 0x20(%rsp)
    btcq    $3, 0x20(%rsp)
    leaq    0x20(%rsp), %rcx
    movq    0x20(%rsp), %rax
    callq   *0(%rax)
    addq    $0x48, %rsp
    ret
    .seh_endproc

    # Negative 5: btc mem, reg with UNKNOWN rdx on neighboring slot (negative signed offset can hit vtable!)
    .p2align 4
    .globl bad_btc_mem_reg_neg_clobber
bad_btc_mem_reg_neg_clobber:
    .seh_proc bad_btc_mem_reg_neg_clobber
    subq    $0x48, %rsp
    .seh_stackalloc 0x48
    .seh_endprologue
    leaq    vtable_a(%rip), %rax
    movq    %rax, 0x20(%rsp)
    btcq    %rdx, 0x28(%rsp)
    leaq    0x20(%rsp), %rcx
    movq    0x20(%rsp), %rax
    callq   *0(%rax)
    addq    $0x48, %rsp
    ret
    .seh_endproc

    # Negative 6: lock btr mem, reg with UNKNOWN rdx on neighboring slot
    .p2align 4
    .globl bad_lock_btr_mem_reg_neg_clobber
bad_lock_btr_mem_reg_neg_clobber:
    .seh_proc bad_lock_btr_mem_reg_neg_clobber
    subq    $0x48, %rsp
    .seh_stackalloc 0x48
    .seh_endprologue
    leaq    vtable_a(%rip), %rax
    movq    %rax, 0x20(%rsp)
    lock btrq %rdx, 0x28(%rsp)
    leaq    0x20(%rsp), %rcx
    movq    0x20(%rsp), %rax
    callq   *0(%rax)
    addq    $0x48, %rsp
    ret
    .seh_endproc

    # Negative 7: lock btr mem, imm targets local object vtable slot
    .p2align 4
    .globl bad_lock_btr_mem_imm_clobber
bad_lock_btr_mem_imm_clobber:
    .seh_proc bad_lock_btr_mem_imm_clobber
    subq    $0x48, %rsp
    .seh_stackalloc 0x48
    .seh_endprologue
    leaq    vtable_a(%rip), %rax
    movq    %rax, 0x20(%rsp)
    lock btrq $5, 0x20(%rsp)
    leaq    0x20(%rsp), %rcx
    movq    0x20(%rsp), %rax
    callq   *0(%rax)
    addq    $0x48, %rsp
    ret
    .seh_endproc

    # Negative 8: btc mem, reg with KNOWN negative offset (-1) hitting [rsp+0x20] from [rsp+0x28]
    .p2align 4
    .globl bad_btc_mem_reg_known_neg
bad_btc_mem_reg_known_neg:
    .seh_proc bad_btc_mem_reg_known_neg
    subq    $0x48, %rsp
    .seh_stackalloc 0x48
    .seh_endprologue
    leaq    vtable_a(%rip), %rax
    movq    %rax, 0x20(%rsp)
    movq    $-1, %rdx
    btcq    %rdx, 0x28(%rsp)
    leaq    0x20(%rsp), %rcx
    movq    0x20(%rsp), %rax
    callq   *0(%rax)
    addq    $0x48, %rsp
    ret
    .seh_endproc

    # Negative 9: int3 inside combined function
    .p2align 4
    .globl bad_int3_combo
bad_int3_combo:
    .seh_proc bad_int3_combo
    subq    $0x48, %rsp
    .seh_stackalloc 0x48
    .seh_endprologue
    leaq    vtable_a(%rip), %rax
    movq    %rax, 0x20(%rsp)
    int3
    leaq    0x20(%rsp), %rcx
    movq    0x20(%rsp), %rax
    callq   *0(%rax)
    addq    $0x48, %rsp
    ret
    .seh_endproc

    # Negative 10: callee clobbers local object vtable via vmovntps
    .p2align 4
    .globl bad_callee_vmovntps_clobber
bad_callee_vmovntps_clobber:
    .seh_proc bad_callee_vmovntps_clobber
    subq    $0x48, %rsp
    .seh_stackalloc 0x48
    .seh_endprologue
    leaq    vtable_a(%rip), %rax
    movq    %rax, 0x20(%rsp)
    leaq    0x20(%rsp), %rcx
    callq   helper_clobber_nt
    leaq    0x20(%rsp), %rcx
    movq    0x20(%rsp), %rax
    callq   *0(%rax)
    addq    $0x48, %rsp
    ret
    .seh_endproc
