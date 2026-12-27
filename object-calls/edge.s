# Original edge cases for object_calls.py: single instructions that do (no_*) or do not (ok_*) touch a function pointer in the
# frame. Every function differs from ok_plain in one step only.
    .intel_syntax noprefix
    .text
    .globl ok_plain
    .def ok_plain; .scl 2; .type 32; .endef
    .seh_proc ok_plain
ok_plain:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl ok_beside
    .def ok_beside; .scl 2; .type 32; .endef
    .seh_proc ok_beside
ok_beside:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    mov [rsp + 0x28], rcx
    mov [rsp + 0x38], rcx
    mov dword ptr [rsp + 0x2c], ecx
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl ok_either
    .def ok_either; .scl 2; .type 32; .endef
    .seh_proc ok_either
ok_either:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    mov [rsp + 0x40], rax
    lea rax, [rip + as_two]
    lea r8, [rsp + 0x30]
    lea r9, [rsp + 0x40]
    test rcx, rcx
    cmove r8, r9
    mov [r8], rax
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl ok_index
    .def ok_index; .scl 2; .type 32; .endef
    .seh_proc ok_index
ok_index:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    and ecx, 3
    mov [rsp + rcx*8 + 0x38], rdx
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl ok_vector
    .def ok_vector; .scl 2; .type 32; .endef
    .seh_proc ok_vector
ok_vector:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    movq xmm0, rcx
    movq xmm1, rax
    punpcklqdq xmm0, xmm1
    movups [rsp + 0x28], xmm0
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl ok_below
    .def ok_below; .scl 2; .type 32; .endef
    .seh_proc ok_below
ok_below:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    call as_junk
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl ok_callee
    .def ok_callee; .scl 2; .type 32; .endef
    .seh_proc ok_callee
ok_callee:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    lea rcx, [rsp + 0x38]
    call as_poke
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl ok_global
    .def ok_global; .scl 2; .type 32; .endef
    .seh_proc ok_global
ok_global:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    mov [rip + as_word], rcx
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_xchg
    .def no_xchg; .scl 2; .type 32; .endef
    .seh_proc no_xchg
no_xchg:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    xchg [rsp + 0x30], rcx
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_lock
    .def no_lock; .scl 2; .type 32; .endef
    .seh_proc no_lock
no_lock:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    lock add [rsp + 0x30], rcx
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_add
    .def no_add; .scl 2; .type 32; .endef
    .seh_proc no_add
no_add:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    add qword ptr [rsp + 0x30], 16
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_low
    .def no_low; .scl 2; .type 32; .endef
    .seh_proc no_low
no_low:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    mov dword ptr [rsp + 0x30], ecx
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_straddle
    .def no_straddle; .scl 2; .type 32; .endef
    .seh_proc no_straddle
no_straddle:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    mov [rsp + 0x34], rcx
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_straddle2
    .def no_straddle2; .scl 2; .type 32; .endef
    .seh_proc no_straddle2
no_straddle2:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    mov [rsp + 0x2c], rcx
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_either
    .def no_either; .scl 2; .type 32; .endef
    .seh_proc no_either
no_either:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    mov [rsp + 0x40], rax
    lea r8, [rsp + 0x30]
    lea r9, [rsp + 0x40]
    test rcx, rcx
    cmove r8, r9
    mov [r8], rcx
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_index
    .def no_index; .scl 2; .type 32; .endef
    .seh_proc no_index
no_index:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    and ecx, 3
    mov [rsp + rcx*8 + 0x28], rdx
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_vector
    .def no_vector; .scl 2; .type 32; .endef
    .seh_proc no_vector
no_vector:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    movups [rsp + 0x28], xmm0
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_high
    .def no_high; .scl 2; .type 32; .endef
    .seh_proc no_high
no_high:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    movhps [rsp + 0x30], xmm0
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_byte
    .def no_byte; .scl 2; .type 32; .endef
    .seh_proc no_byte
no_byte:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    test rcx, rcx
    sete byte ptr [rsp + 0x37]
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_unknown
    .def no_unknown; .scl 2; .type 32; .endef
    .seh_proc no_unknown
no_unknown:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    mov [rcx], rdx
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_callee
    .def no_callee; .scl 2; .type 32; .endef
    .seh_proc no_callee
no_callee:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    lea rcx, [rsp + 0x30]
    call as_poke
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_below
    .def no_below; .scl 2; .type 32; .endef
    .seh_proc no_below
no_below:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp - 0x18], rax
    call as_junk
    call [rsp - 0x18]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_return
    .def no_return; .scl 2; .type 32; .endef
    .seh_proc no_return
no_return:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp - 8], rax
    call as_leaf
    call [rsp - 8]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_publish
    .def no_publish; .scl 2; .type 32; .endef
    .seh_proc no_publish
no_publish:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    lea rax, [rsp + 0x30]
    mov [rip + as_word], rax
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_launder
    .def no_launder; .scl 2; .type 32; .endef
    .seh_proc no_launder
no_launder:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    lea rax, [rsp + 0x30]
    not rax
    mov [rip + as_word], rax
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_spill
    .def no_spill; .scl 2; .type 32; .endef
    .seh_proc no_spill
no_spill:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    lea rax, [rsp + 0x31]
    mov [rsp + 0x48], rax
    add dword ptr [rsp + 0x48], 1
    mov rax, [rsp + 0x48]
    mov [rip + as_word], rax
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_moved
    .def no_moved; .scl 2; .type 32; .endef
    .seh_proc no_moved
no_moved:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    mov rdx, rsp
    mov [rdx + rcx], rcx
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_path
    .def no_path; .scl 2; .type 32; .endef
    .seh_proc no_path
no_path:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    test rcx, rcx
    je 1f
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    1:
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_loop
    .def no_loop; .scl 2; .type 32; .endef
    .seh_proc no_loop
no_loop:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    1:
    call [rsp + 0x30]
    mov [rsp + 0x30], rax
    sub rsi, 1
    jne 1b
    add rsp, 104
    ret
    .seh_endproc

    .globl no_stack
    .def no_stack; .scl 2; .type 32; .endef
    .seh_proc no_stack
no_stack:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rsp + 0x30]
    mov [rsp + 0x30], rax
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_data
    .def no_data; .scl 2; .type 32; .endef
    .seh_proc no_data
no_data:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_const]
    mov [rsp + 0x30], rax
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl no_high32
    .def no_high32; .scl 2; .type 32; .endef
    .seh_proc no_high32
no_high32:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov [rsp + 0x30], rax
    mov eax, [rsp + 0x30]
    call rax
    add rsp, 104
    ret
    .seh_endproc

    .globl no_halves
    .def no_halves; .scl 2; .type 32; .endef
    .seh_proc no_halves
no_halves:
    sub rsp, 104
    .seh_stackalloc 104
    .seh_endprologue
    lea rax, [rip + as_one]
    mov dword ptr [rsp + 0x30], eax
    shr rax, 32
    mov dword ptr [rsp + 0x34], eax
    call [rsp + 0x30]
    add rsp, 104
    ret
    .seh_endproc

    .globl as_junk
    .def as_junk; .scl 2; .type 32; .endef
    .seh_proc as_junk
as_junk:
    sub rsp, 64
    .seh_stackalloc 64
    .seh_endprologue
    mov [rsp + 0x20], rcx
    mov [rsp + 0x28], rcx
    mov [rsp + 0x30], rcx
    mov [rsp + 0x38], rcx
    add rsp, 64
    ret
    .seh_endproc

as_one:
    lea rax, [rcx + 1]
    ret
as_two:
    lea rax, [rcx + rcx*2]
    ret
as_poke:
    mov [rcx], rdx
    ret
as_leaf:
    ret
    .globl as_one, as_two, as_poke, as_leaf, as_junk
    .section .rdata,"dr"
as_const:
    .quad 0x1122334455667788
    .data
as_word:
    .quad 0
    .section .drectve,"yn"
    .ascii " -export:ok_plain"
    .ascii " -export:ok_beside"
    .ascii " -export:ok_either"
    .ascii " -export:ok_index"
    .ascii " -export:ok_vector"
    .ascii " -export:ok_below"
    .ascii " -export:ok_callee"
    .ascii " -export:ok_global"
    .ascii " -export:no_xchg"
    .ascii " -export:no_lock"
    .ascii " -export:no_add"
    .ascii " -export:no_low"
    .ascii " -export:no_straddle"
    .ascii " -export:no_straddle2"
    .ascii " -export:no_either"
    .ascii " -export:no_index"
    .ascii " -export:no_vector"
    .ascii " -export:no_high"
    .ascii " -export:no_byte"
    .ascii " -export:no_unknown"
    .ascii " -export:no_callee"
    .ascii " -export:no_below"
    .ascii " -export:no_return"
    .ascii " -export:no_publish"
    .ascii " -export:no_launder"
    .ascii " -export:no_spill"
    .ascii " -export:no_moved"
    .ascii " -export:no_path"
    .ascii " -export:no_loop"
    .ascii " -export:no_stack"
    .ascii " -export:no_data"
    .ascii " -export:no_high32"
    .ascii " -export:no_halves"
    .ascii " -export:as_one"
    .ascii " -export:as_two"
    .ascii " -export:as_poke"
    .ascii " -export:as_leaf"
    .ascii " -export:as_junk"
