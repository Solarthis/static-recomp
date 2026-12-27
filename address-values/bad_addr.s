.intel_syntax noprefix
.text

.p2align 4, 0x90
bad_local:
    nop
    nop
    ret

.p2align 4, 0x90
bad_local2:
    nop
    ret

.p2align 4, 0x90
av_dummy:
    xor eax, eax
    ret

/* Every export below MUST be refused by address_values.py! */

.p2align 4, 0x90
.globl bad_return_label
.def bad_return_label; .scl 2; .type 32; .endef
.seh_proc bad_return_label
bad_return_label:
    .seh_endprologue
    lea rax, [rip + bad_local]
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_store_label
.def bad_store_label; .scl 2; .type 32; .endef
.seh_proc bad_store_label
bad_store_label:
    .seh_endprologue
    lea rax, [rip + bad_local]
    mov qword ptr [rcx], rax
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_read_code_bytes
.def bad_read_code_bytes; .scl 2; .type 32; .endef
.seh_proc bad_read_code_bytes
bad_read_code_bytes:
    .seh_endprologue
    mov eax, dword ptr [rip + bad_local]
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_deref_label
.def bad_deref_label; .scl 2; .type 32; .endef
.seh_proc bad_deref_label
bad_deref_label:
    .seh_endprologue
    lea rax, [rip + bad_local]
    mov eax, dword ptr [rax]
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_call_label
.def bad_call_label; .scl 2; .type 32; .endef
.seh_proc bad_call_label
bad_call_label:
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    lea rax, [rip + bad_local]
    call rax
    add rsp, 40
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_jmp_label
.def bad_jmp_label; .scl 2; .type 32; .endef
.seh_proc bad_jmp_label
bad_jmp_label:
    .seh_endprologue
    lea rax, [rip + bad_local]
    jmp rax
.seh_endproc

.p2align 4, 0x90
.globl bad_add_label
.def bad_add_label; .scl 2; .type 32; .endef
.seh_proc bad_add_label
bad_add_label:
    .seh_endprologue
    lea rax, [rip + bad_local]
    add rax, 4
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_sub_clean
.def bad_sub_clean; .scl 2; .type 32; .endef
.seh_proc bad_sub_clean
bad_sub_clean:
    .seh_endprologue
    lea rax, [rip + bad_local]
    sub rax, rcx
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_sub_maybe
.def bad_sub_maybe; .scl 2; .type 32; .endef
.seh_proc bad_sub_maybe
bad_sub_maybe:
    .seh_endprologue
    lea rax, [rip + bad_local]
    test ecx, ecx
    cmove rax, rdx
    lea r8, [rip + bad_local2]
    sub rax, r8
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_push_label
.def bad_push_label; .scl 2; .type 32; .endef
.seh_proc bad_push_label
bad_push_label:
    .seh_endprologue
    lea rax, [rip + bad_local]
    push rax
    pop rax
    xor eax, eax
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_live_across_call
.def bad_live_across_call; .scl 2; .type 32; .endef
.seh_proc bad_live_across_call
bad_live_across_call:
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    lea r10, [rip + bad_local]
    call av_dummy
    xor eax, eax
    add rsp, 40
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_partial_slice
.def bad_partial_slice; .scl 2; .type 32; .endef
.seh_proc bad_partial_slice
bad_partial_slice:
    .seh_endprologue
    lea rax, [rip + bad_local]
    xor ecx, ecx
    test al, 1
    setne cl
    mov eax, ecx
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_cmp_nonzero_imm
.def bad_cmp_nonzero_imm; .scl 2; .type 32; .endef
.seh_proc bad_cmp_nonzero_imm
bad_cmp_nonzero_imm:
    .seh_endprologue
    lea rax, [rip + bad_local]
    xor ecx, ecx
    cmp rax, 0x1234
    sete cl
    mov eax, ecx
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_implicit_mul
.def bad_implicit_mul; .scl 2; .type 32; .endef
.seh_proc bad_implicit_mul
bad_implicit_mul:
    .seh_endprologue
    lea rax, [rip + bad_local]
    mov ecx, 2
    mul rcx
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_implicit_cdq
.def bad_implicit_cdq; .scl 2; .type 32; .endef
.seh_proc bad_implicit_cdq
bad_implicit_cdq:
    .seh_endprologue
    lea rax, [rip + bad_local]
    cdq
    xor eax, eax
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_implicit_cmpxchg
.def bad_implicit_cmpxchg; .scl 2; .type 32; .endef
.seh_proc bad_implicit_cmpxchg
bad_implicit_cmpxchg:
    .seh_endprologue
    lea rax, [rip + bad_local]
    lock cmpxchg qword ptr [rcx], rdx
    xor eax, eax
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_implicit_cl_shift
.def bad_implicit_cl_shift; .scl 2; .type 32; .endef
.seh_proc bad_implicit_cl_shift
bad_implicit_cl_shift:
    .seh_endprologue
    lea rcx, [rip + bad_local]
    mov eax, 1
    shl eax, cl
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_partial_lea16
.def bad_partial_lea16; .scl 2; .type 32; .endef
.seh_proc bad_partial_lea16
bad_partial_lea16:
    .seh_endprologue
    lea rax, [rip + bad_local]
    lea ax, [rcx]
    xor eax, eax
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_partial_pop16
.def bad_partial_pop16; .scl 2; .type 32; .endef
.seh_proc bad_partial_pop16
bad_partial_pop16:
    .seh_endprologue
    lea rax, [rip + bad_local]
    pop ax
    xor eax, eax
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_setcc_alone
.def bad_setcc_alone; .scl 2; .type 32; .endef
.seh_proc bad_setcc_alone
bad_setcc_alone:
    .seh_endprologue
    lea rax, [rip + bad_local]
    test rax, rax
    setne al
    ret
.seh_endproc

.p2align 4, 0x90
.globl bad_cond_ext_exit
.def bad_cond_ext_exit; .scl 2; .type 32; .endef
.seh_proc bad_cond_ext_exit
bad_cond_ext_exit:
    .seh_endprologue
    lea rcx, [rip + bad_local]
    test edx, edx
    je av_dummy
    xor eax, eax
    ret
.seh_endproc

.section .drectve
    .ascii " -export:bad_return_label"
    .ascii " -export:bad_store_label"
    .ascii " -export:bad_read_code_bytes"
    .ascii " -export:bad_deref_label"
    .ascii " -export:bad_call_label"
    .ascii " -export:bad_jmp_label"
    .ascii " -export:bad_add_label"
    .ascii " -export:bad_sub_clean"
    .ascii " -export:bad_sub_maybe"
    .ascii " -export:bad_push_label"
    .ascii " -export:bad_live_across_call"
    .ascii " -export:bad_partial_slice"
    .ascii " -export:bad_cmp_nonzero_imm"
    .ascii " -export:bad_implicit_mul"
    .ascii " -export:bad_implicit_cdq"
    .ascii " -export:bad_implicit_cmpxchg"
    .ascii " -export:bad_implicit_cl_shift"
    .ascii " -export:bad_partial_lea16"
    .ascii " -export:bad_partial_pop16"
    .ascii " -export:bad_setcc_alone"
    .ascii " -export:bad_cond_ext_exit"
