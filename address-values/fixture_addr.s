.intel_syntax noprefix
.text

/* Unexported local code labels NOT listed in .pdata (so dispatch.py refuses lea!). */
.p2align 4, 0x90
.globl local_label_a
local_label_a:
    nop
    nop
    nop
    ret

.p2align 4, 0x90
.globl local_label_b
local_label_b:
    nop
    nop
    nop
    nop
    ret

.p2align 4, 0x90
.globl local_label_c
local_label_c:
    nop
    ret

.p2align 4, 0x90
.globl av_eq_same_label
.def av_eq_same_label; .scl 2; .type 32; .endef
.seh_proc av_eq_same_label
av_eq_same_label:
    .seh_endprologue
    lea rax, [rip + local_label_a]
    lea rcx, [rip + local_label_a]
    xor edx, edx
    cmp rax, rcx
    sete dl
    mov eax, edx
    ret
.seh_endproc

.p2align 4, 0x90
.globl av_eq_diff_labels
.def av_eq_diff_labels; .scl 2; .type 32; .endef
.seh_proc av_eq_diff_labels
av_eq_diff_labels:
    .seh_endprologue
    lea rax, [rip + local_label_a]
    lea rcx, [rip + local_label_b]
    xor edx, edx
    cmp rax, rcx
    sete dl
    mov eax, edx
    ret
.seh_endproc

.p2align 4, 0x90
.globl av_ord_labels
.def av_ord_labels; .scl 2; .type 32; .endef
.seh_proc av_ord_labels
av_ord_labels:
    .seh_endprologue
    lea rax, [rip + local_label_a]
    lea rcx, [rip + local_label_b]
    xor edx, edx
    cmp rax, rcx
    setb dl
    mov eax, edx
    ret
.seh_endproc

.p2align 4, 0x90
.globl av_diff_labels
.def av_diff_labels; .scl 2; .type 32; .endef
.seh_proc av_diff_labels
av_diff_labels:
    .seh_endprologue
    lea rax, [rip + local_label_b]
    lea rcx, [rip + local_label_a]
    sub rax, rcx
    ret
.seh_endproc

.p2align 4, 0x90
.globl av_nonnull_label
.def av_nonnull_label; .scl 2; .type 32; .endef
.seh_proc av_nonnull_label
av_nonnull_label:
    .seh_endprologue
    lea rax, [rip + local_label_a]
    xor ecx, ecx
    test rax, rax
    setne cl
    mov eax, ecx
    ret
.seh_endproc

.p2align 4, 0x90
.globl av_cmov_select_diff
.def av_cmov_select_diff; .scl 2; .type 32; .endef
.seh_proc av_cmov_select_diff
av_cmov_select_diff:
    .seh_endprologue
    lea rax, [rip + local_label_a]
    lea rdx, [rip + local_label_c]
    lea r8,  [rip + local_label_a]
    test ecx, ecx
    cmovne rax, rdx
    sub rax, r8
    ret
.seh_endproc

.p2align 4, 0x90
.globl av_branch_copy_diff
.def av_branch_copy_diff; .scl 2; .type 32; .endef
.seh_proc av_branch_copy_diff
av_branch_copy_diff:
    .seh_endprologue
    test ecx, ecx
    je .L_use_b
    lea r8, [rip + local_label_c]
    jmp .L_merge
.L_use_b:
    lea r8, [rip + local_label_b]
.L_merge:
    mov rax, r8
    lea rcx, [rip + local_label_a]
    sub rax, rcx
    ret
.seh_endproc

.p2align 4, 0x90
.globl av_cmp_param
.def av_cmp_param; .scl 2; .type 32; .endef
.seh_proc av_cmp_param
av_cmp_param:
    .seh_endprologue
    lea rax, [rip + local_label_a]
    xor edx, edx
    cmp rcx, rax
    sete dl
    mov eax, edx
    ret
.seh_endproc

.p2align 4, 0x90
.globl av_self_sub_label
.def av_self_sub_label; .scl 2; .type 32; .endef
.seh_proc av_self_sub_label
av_self_sub_label:
    .seh_endprologue
    lea rax, [rip + local_label_a]
    sub rax, rax
    ret
.seh_endproc

.p2align 4, 0x90
.globl av_mixed_vec_addr
.def av_mixed_vec_addr; .scl 2; .type 32; .endef
.seh_proc av_mixed_vec_addr
av_mixed_vec_addr:
    .seh_endprologue
    vmovdqu xmm0, xmmword ptr [rcx]
    vmovdqu xmm1, xmmword ptr [rdx]
    vpsignb xmm2, xmm0, xmm1
    vmovdqu xmmword ptr [r8], xmm2
    vzeroupper
    lea rax, [rip + local_label_c]
    lea rcx, [rip + local_label_a]
    sub rax, rcx
    ret
.seh_endproc

.section .drectve
    .ascii " -export:av_eq_same_label"
    .ascii " -export:av_eq_diff_labels"
    .ascii " -export:av_ord_labels"
    .ascii " -export:av_diff_labels"
    .ascii " -export:av_nonnull_label"
    .ascii " -export:av_cmov_select_diff"
    .ascii " -export:av_branch_copy_diff"
    .ascii " -export:av_cmp_param"
    .ascii " -export:av_self_sub_label"
    .ascii " -export:av_mixed_vec_addr"
