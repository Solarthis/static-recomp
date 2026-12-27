    .text

    .globl t_lzcnt64
t_lzcnt64:
    # rcx = val; returns (count << 8) | (cf << 1) | zf
    lzcntq %rcx, %rax
    setc   %r8b
    setz   %r9b
    movzbl %r8b, %r8d
    movzbl %r9b, %r9d
    shlq   $8, %rax
    shll   $1, %r8d
    orq    %r8, %rax
    orq    %r9, %rax
    ret

    .globl t_lzcnt32
t_lzcnt32:
    # zero-extends upper 32 bits of rax
    movq   $-1, %rax
    lzcntl %ecx, %eax
    setc   %r8b
    setz   %r9b
    movzbl %r8b, %r8d
    movzbl %r9b, %r9d
    shlq   $8, %rax
    shll   $1, %r8d
    orq    %r8, %rax
    orq    %r9, %rax
    ret

    .globl t_lzcnt16
t_lzcnt16:
    lzcntw %cx, %ax
    movzwl %ax, %eax
    setc   %r8b
    setz   %r9b
    movzbl %r8b, %r8d
    movzbl %r9b, %r9d
    shlq   $8, %rax
    shll   $1, %r8d
    orq    %r8, %rax
    orq    %r9, %rax
    ret

    .globl t_blsi64
t_blsi64:
    # returns rcx-isolated in [rdx] and flags in rax
    blsiq  %rcx, %rax
    movq   %rax, (%rdx)
    setc   %r8b
    setz   %r9b
    sets   %r10b
    seto   %r11b
    movzbl %r8b, %eax
    movzbl %r9b, %r9d
    movzbl %r10b, %r10d
    movzbl %r11b, %r11d
    shll   $1, %r9d
    shll   $2, %r10d
    shll   $3, %r11d
    orl    %r9d, %eax
    orl    %r10d, %eax
    orl    %r11d, %eax
    ret

    .globl t_blsi32
t_blsi32:
    blsil  %ecx, %eax
    movl   %eax, (%rdx)
    setc   %r8b
    setz   %r9b
    sets   %r10b
    seto   %r11b
    movzbl %r8b, %eax
    movzbl %r9b, %r9d
    movzbl %r10b, %r10d
    movzbl %r11b, %r11d
    shll   $1, %r9d
    shll   $2, %r10d
    shll   $3, %r11d
    orl    %r9d, %eax
    orl    %r10d, %eax
    orl    %r11d, %eax
    ret

    .globl t_shld64_cl
t_shld64_cl:
    # rcx=dst, rdx=src, r8=cnt -> *r9 = result, returns flags (cf|zf<<1|sf<<2|of<<3)
    # Use r10=dst so rcx can hold cnt
    movq   %rcx, %r10
    movq   %r8, %rcx
    # Clear flags deterministically so cnt==0 preserves them cleanly
    xorl   %eax, %eax
    shldq  %cl, %rdx, %r10
    movq   %r10, (%r9)
    setc   %r8b
    setz   %al
    sets   %r11b
    movzbl %r8b, %r8d
    movzbl %al, %eax
    movzbl %r11b, %r11d
    shll   $1, %eax
    shll   $2, %r11d
    orl    %r8d, %eax
    orl    %r11d, %eax
    ret

    .globl t_shld64_imm1
t_shld64_imm1:
    # rcx=dst, rdx=src -> *r8 = result, returns cf|zf<<1|sf<<2|of<<3
    shldq  $1, %rdx, %rcx
    movq   %rcx, (%r8)
    setc   %r9b
    setz   %r10b
    sets   %r11b
    seto   %al
    movzbl %r9b, %r9d
    movzbl %r10b, %r10d
    movzbl %r11b, %r11d
    movzbl %al, %eax
    shll   $1, %r10d
    shll   $2, %r11d
    shll   $3, %eax
    orl    %r9d, %eax
    orl    %r10d, %eax
    orl    %r11d, %eax
    ret

    .globl t_shld32_cl
t_shld32_cl:
    movl   %ecx, %r10d
    movl   %r8d, %ecx
    xorl   %eax, %eax
    shldl  %cl, %edx, %r10d
    movl   %r10d, (%r9)
    setc   %r8b
    setz   %al
    sets   %r11b
    movzbl %r8b, %r8d
    movzbl %al, %eax
    movzbl %r11b, %r11d
    shll   $1, %eax
    shll   $2, %r11d
    orl    %r8d, %eax
    orl    %r11d, %eax
    ret

    .globl t_btc64_reg
t_btc64_reg:
    # rcx=val, rdx=bit -> *r8 = result, returns cf
    btcq   %rdx, %rcx
    movq   %rcx, (%r8)
    setc   %al
    movzbl %al, %eax
    ret

    .globl t_btc64_mem_reg
t_btc64_mem_reg:
    # rcx=ptr, rdx=signed_bit -> flips bit in memory, returns old cf
    btcq   %rdx, (%rcx)
    setc   %al
    movzbl %al, %eax
    ret

    .globl t_lock_btr64_imm
t_lock_btr64_imm:
    # rcx=ptr (aligned 8B) -> clears bit 5 atomically, returns old cf
    lock btrq $5, (%rcx)
    setc   %al
    movzbl %al, %eax
    ret

    .globl t_lock_btr32_reg
t_lock_btr32_reg:
    # rcx=ptr (aligned 4B), edx=signed_bit -> clears bit atomically, returns old cf
    lock btrl %edx, (%rcx)
    setc   %al
    movzbl %al, %eax
    ret

    .globl t_lock_btr16_imm
t_lock_btr16_imm:
    lock btrw $13, (%rcx)
    setc   %al
    movzbl %al, %eax
    ret

    .globl t_vmovntps256
t_vmovntps256:
    # rcx=dst (32B aligned), rdx=src -> loads ymm0, non-temporal stores ymm0, preserves flags
    vmovups  (%rdx), %ymm0
    vmovntps %ymm0, (%rcx)
    movl     $42, %eax
    ret

    .globl t_vmovntps128
t_vmovntps128:
    vmovups  (%rdx), %xmm0
    vmovntps %xmm0, (%rcx)
    movl     $17, %eax
    ret

    .globl t_pause_spin
t_pause_spin:
    # preserves ZF/CF and GPRs across pause
    cmpq   %rdx, %rcx
    pause
    sete   %al
    movzbl %al, %eax
    ret

    .globl bad_int3
bad_int3:
    int3
    ret

    .globl bad_shld16_oob
bad_shld16_oob:
    shldw  $17, %dx, %cx
    movzwl %cx, %eax
    ret
