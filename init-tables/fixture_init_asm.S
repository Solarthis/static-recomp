/* Original Win64 GAS fixture covering exact init-table loop idioms and negative cases. */
.intel_syntax noprefix
.text

.macro EXPORT name
    .globl \name
    .def \name; .scl 2; .type 32; .endef
\name:
.endm

/* Leaf target functions with proper SEH entries so .pdata records every start */
EXPORT asm_init_1
    .seh_proc asm_init_1
    .seh_endprologue
    imul eax, dword ptr [rcx], 33
    add eax, 3
    mov dword ptr [rcx], eax
    ret
    .seh_endproc

EXPORT asm_init_2
    .seh_proc asm_init_2
    .seh_endprologue
    imul eax, dword ptr [rcx], 33
    add eax, 5
    mov dword ptr [rcx], eax
    ret
    .seh_endproc

/* Function with interior label for bad_asm_mid_func_target */
EXPORT asm_init_with_interior
    .seh_proc asm_init_with_interior
    .seh_endprologue
    mov eax, dword ptr [rcx]
.Linterior:
    add eax, 9
    mov dword ptr [rcx], eax
    ret
    .seh_endproc

/* uint32_t it_asm_byte_off_loop(uint32_t seed) */
EXPORT it_asm_byte_off_loop
    .seh_proc it_asm_byte_off_loop
    push rbx
    .seh_pushreg rbx
    push rsi
    .seh_pushreg rsi
    push rdi
    .seh_pushreg rdi
    sub rsp, 48
    .seh_stackalloc 48
    .seh_endprologue
    mov dword ptr [rsp + 32], ecx
    lea rbx, [rip + asm_tbl_nulls]
    xor esi, esi
.Lbyte_loop:
    mov rax, qword ptr [rbx + rsi]
    test rax, rax
    je .Lbyte_skip
    lea rcx, [rsp + 32]
    call rax
.Lbyte_skip:
    add rsi, 8
    cmp rsi, 24
    jb .Lbyte_loop
    mov eax, dword ptr [rsp + 32]
    add rsp, 48
    pop rdi
    pop rsi
    pop rbx
    ret
    .seh_endproc

/* uint32_t it_asm_mem_nullcheck_call(uint32_t seed)
 * Direct `cmp qword ptr [rbx], 0; je skip; call qword ptr [rbx]`. */
EXPORT it_asm_mem_nullcheck_call
    .seh_proc it_asm_mem_nullcheck_call
    push rbx
    .seh_pushreg rbx
    push rdi
    .seh_pushreg rdi
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    mov dword ptr [rsp + 32], ecx
    lea rbx, [rip + asm_tbl_nulls]
    lea rdi, [rip + asm_tbl_nulls_end]
.Lmem_loop:
    cmp qword ptr [rbx], 0
    je .Lmem_skip
    lea rcx, [rsp + 32]
    call qword ptr [rbx]
.Lmem_skip:
    add rbx, 8
    cmp rbx, rdi
    jb .Lmem_loop
    mov eax, dword ptr [rsp + 32]
    add rsp, 40
    pop rdi
    pop rbx
    ret
    .seh_endproc

/* uint32_t it_asm_reverse_ptr_loop(uint32_t seed) */
EXPORT it_asm_reverse_ptr_loop
    .seh_proc it_asm_reverse_ptr_loop
    push rbx
    .seh_pushreg rbx
    push rdi
    .seh_pushreg rdi
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    mov dword ptr [rsp + 32], ecx
    lea rbx, [rip + asm_tbl_nulls_end - 8]
    lea rdi, [rip + asm_tbl_nulls]
.Lrev_loop:
    mov rax, qword ptr [rbx]
    test rax, rax
    je .Lrev_skip
    lea rcx, [rsp + 32]
    call rax
.Lrev_skip:
    sub rbx, 8
    cmp rbx, rdi
    jae .Lrev_loop
    mov eax, dword ptr [rsp + 32]
    add rsp, 40
    pop rdi
    pop rbx
    ret
    .seh_endproc

/* Negative: bad_asm_mid_func_target (table points to .Linterior inside a function!) */
EXPORT bad_asm_mid_func_target
    .seh_proc bad_asm_mid_func_target
    push rbx
    .seh_pushreg rbx
    push rdi
    .seh_pushreg rdi
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    mov dword ptr [rsp + 32], ecx
    lea rbx, [rip + asm_tbl_mid]
    lea rdi, [rip + asm_tbl_mid_end]
.Lmid_loop:
    mov rax, qword ptr [rbx]
    test rax, rax
    je .Lmid_skip
    lea rcx, [rsp + 32]
    call rax
.Lmid_skip:
    add rbx, 8
    cmp rbx, rdi
    jb .Lmid_loop
    mov eax, dword ptr [rsp + 32]
    add rsp, 40
    pop rdi
    pop rbx
    ret
    .seh_endproc

/* Negative: bad_asm_misaligned_stride (cursor steps by 4 bytes!) */
EXPORT bad_asm_misaligned_stride
    .seh_proc bad_asm_misaligned_stride
    push rbx
    .seh_pushreg rbx
    push rdi
    .seh_pushreg rdi
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    mov dword ptr [rsp + 32], ecx
    lea rbx, [rip + asm_tbl_nulls]
    lea rdi, [rip + asm_tbl_nulls_end]
.Lbad_loop:
    mov rax, qword ptr [rbx]
    test rax, rax
    je .Lbad_skip
    lea rcx, [rsp + 32]
    call rax
.Lbad_skip:
    add rbx, 4
    cmp rbx, rdi
    jb .Lbad_loop
    mov eax, dword ptr [rsp + 32]
    add rsp, 40
    pop rdi
    pop rbx
    ret
    .seh_endproc

/* Negative: bad_data_target (immutable table contains pointer to .rdata instead of code!) */
EXPORT bad_data_target
    .seh_proc bad_data_target
    push rbx
    .seh_pushreg rbx
    push rdi
    .seh_pushreg rdi
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    mov dword ptr [rsp + 32], ecx
    lea rbx, [rip + asm_tbl_data]
    lea rdi, [rip + asm_tbl_data_end]
.Ldata_loop:
    mov rax, qword ptr [rbx]
    test rax, rax
    je .Ldata_skip
    lea rcx, [rsp + 32]
    call rax
.Ldata_skip:
    add rbx, 8
    cmp rbx, rdi
    jb .Ldata_loop
    mov eax, dword ptr [rsp + 32]
    add rsp, 40
    pop rdi
    pop rbx
    ret
    .seh_endproc

.section .rdata,"dr"
.p2align 3
asm_not_code:
    .long 0x12345678
    .long 0

.p2align 3
asm_tbl_data:
    .quad asm_init_1
    .quad asm_not_code
asm_tbl_data_end:

.p2align 3
asm_tbl_nulls:
    .quad asm_init_1
    .quad 0
    .quad asm_init_2
asm_tbl_nulls_end:

.p2align 3
asm_tbl_mid:
    .quad asm_init_1
    .quad .Linterior
asm_tbl_mid_end:
