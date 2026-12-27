# Original edge cases for leaf_entries.py. Every exported ok_* or no_* function with .pdata takes the address of one label l_* or
# n_* that has none, and stores it, calls it or reads it from a table. Generated layout matters: padding bytes are written out.
    .intel_syntax noprefix
    .text
# l_first: the first byte of the section
l_first:
    lea rax, [rcx + rdx]
    ret

    .macro begin name                    # a function with .pdata, exported
    .globl \name
    .def \name; .scl 2; .type 32; .endef
    .seh_proc \name
\name:
    .endm
    .macro store name, label             # no padding in front and behind: what follows starts at the end of a .pdata range
    .p2align 4, 0xCC
    begin \name
    .seh_endprologue
    lea rax, [rip + \label]
    mov [rcx], rax
    ret
    .seh_endproc
    .endm
    .macro frame name
    .p2align 4, 0xCC
    begin \name
    sub rsp, 56
    .seh_stackalloc 56
    .seh_endprologue
    .endm
    .macro done
    add rsp, 56
    ret
    .seh_endproc
    .endm
    .macro through name, label           # calls the label through its frame
    frame \name
    lea rax, [rip + \label]
    mov [rsp + 0x28], rax
    call [rsp + 0x28]
    done
    .endm
    .macro pad byte                      # at least one byte of padding, then aligned
    .byte \byte
    .p2align 4, \byte
    .endm

    store ok_store, l_cc
# ---- leaves
    pad 0xCC
l_cc:
    lea rax, [rcx + 2*rdx]
    ret
    pad 0x90
l_90:
    lea rax, [rcx + 4*rdx]
    ret
    .byte 0xCC
    .p2align 4, 0xCC
    .fill 7, 1, 0x90
    .byte 0x66, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0
l_nops:                                  # the multi-byte nop ends in zeros
    lea rax, [rcx + 8*rdx]
    ret
    store ok_first, l_first
    store ok_90, l_90
    store ok_nops, l_nops
    store ok_behind, l_behind
l_behind:                                # directly behind a .pdata range, not aligned, no padding
    lea rax, [rcx + rdx + 1]
    ret
    store ok_tail, l_tail
    pad 0xCC
l_tail:                                  # a jump to a function with .pdata
    add rcx, 1
    jmp ok_heavy
    store ok_tail_leaf, l_tail_leaf
    pad 0xCC
l_tail_leaf:                             # a jump to another leaf
    add rcx, 2
    jmp l_cc
    store ok_getter, l_getter
    pad 0xCC
l_getter:                                # takes the address of another leaf
    lea rax, [rip + l_90]
    ret
    store ok_home, l_home
    pad 0xCC
l_home:                                  # its caller's shadow space belongs to the callee
    mov [rsp + 8], rcx
    mov rax, [rsp + 8]
    ret
    store ok_loop, l_loop
    pad 0xCC
l_loop:                                  # an aligned loop inside
    xor eax, eax
    and ecx, 15
    pad 0x90
1:  lea rax, [rax + 2*rax + 1]
    dec ecx
    jns 1b
    ret
    frame ok_heavy
    call l_cc
    done
    through ok_call, l_cc
    frame ok_checked                     # if (f == a || f == b) f();
    lea rax, [rip + l_cc]
    cmp rcx, rax
    je 1f
    lea rax, [rip + l_90]
    cmp rcx, rax
    je 1f
    xor eax, eax
    add rsp, 56
    ret
1:  call rcx
    add rsp, 56
    ret
    .seh_endproc
    .p2align 4, 0xCC
    begin ok_mixed                       # difference of a leaf and a label that is no leaf
    .seh_endprologue
    lea rax, [rip + l_cc]
    lea rcx, [rip + n_mid_90]
    sub rax, rcx
    ret
    .seh_endproc
    .p2align 4, 0xCC
    begin ok_jump                        # a tail jump through a read-only table of leaves
    .seh_endprologue
    and ecx, 1
    lea rax, [rip + t_good]
    jmp [rax + rcx*8]
    .seh_endproc

# ---- (b) labels inside a function that has .pdata
    .p2align 4, 0xCC
    begin no_own_mid                     # its own label
    .seh_endprologue
    lea rax, [rip + n_own]
    mov [rcx], rax
    ret
    pad 0xCC
n_own:
    mov eax, 1
    ret
    .seh_endproc
    .p2align 4, 0xCC
    begin ok_host
    .seh_endprologue
    test ecx, ecx
    je n_mid_90
    js n_mid_cc
    xor eax, eax
    ret
    pad 0xCC
n_mid_cc:
    mov eax, 1
    ret
    pad 0x90
n_mid_90:
    mov eax, 2
    ret
    .seh_endproc
    store no_mid_cc, n_mid_cc
    store no_mid_90, n_mid_90
    through no_call_mid, n_mid_90

# ---- (c), (d) labels inside a leaf
    store no_in_leaf_cc, n_in_leaf_cc
    pad 0xCC
x_in_leaf_cc:
    test ecx, ecx
    je n_in_leaf_cc
    xor eax, eax
    ret
    pad 0xCC
n_in_leaf_cc:
    mov eax, 1
    ret
    store no_in_leaf_90, n_in_leaf_90
    pad 0xCC
x_in_leaf_90:
    test ecx, ecx
    je n_in_leaf_90
    xor eax, eax
    ret
    pad 0x90
n_in_leaf_90:
    mov eax, 1
    ret
    store no_in_loop, n_in_loop
    pad 0xCC
x_in_loop:
    xor eax, eax
    and ecx, 15
    pad 0x90
n_in_loop:
    lea rax, [rax + 2*rax + 1]
    dec ecx
    jns n_in_loop
    ret
    store no_in_unaligned, n_in_unaligned
    pad 0xCC
x_in_unaligned:
    xor eax, eax
n_in_unaligned:
    mov eax, 1
    ret
    store no_in_unsupported, n_in_unsupported
    pad 0xCC
x_in_unsupported:                        # the surrounding code has no .pdata and is not supported
    mov r8d, ecx
    cpuid
    test r8d, r8d
    je n_in_unsupported
    ret
    pad 0xCC
n_in_unsupported:
    mov eax, 1
    ret
    store no_in_nonleaf, n_in_nonleaf
    pad 0xCC
x_in_nonleaf:                            # a loop of code that should have .pdata
    push rbx
    xor eax, eax
    pop rbx
    pad 0x90
n_in_nonleaf:
    dec ecx
    jns n_in_nonleaf
    ret
    store no_computed, n_computed
    pad 0xCC
x_computed:                              # nothing jumps to the label, but the code in front of it takes its address
    lea rax, [rip + n_computed]
    mov [rcx], rax
    ret
    pad 0xCC
n_computed:
    mov eax, 1
    ret
    store ok_gap_cc, l_cc
    pad 0xCC
    .globl no_self_cc
no_self_cc:                              # a leaf without .pdata that takes the address of its own label
    lea rax, [rip + n_self_cc]
    mov [rcx], rax
    ret
    pad 0xCC
n_self_cc:
    mov eax, 1
    ret
    store ok_gap_90, l_cc
    pad 0xCC
    .globl no_self_90
no_self_90:                              # a leaf without .pdata that takes the address of its own label
    lea rax, [rip + n_self_90]
    mov [rcx], rax
    ret
    pad 0x90
n_self_90:
    mov eax, 1
    ret

# ---- (e) not a leaf
    store no_rsp, n_rsp
    pad 0xCC
n_rsp:
    sub rsp, 8
    add rsp, 8
    ret
    store no_push, n_push
    pad 0xCC
n_push:
    push rbx
    mov ebx, ecx
    mov eax, ebx
    pop rbx
    ret
    store no_rbx, n_rbx
    pad 0xCC
n_rbx:
    mov ebx, ecx
    mov eax, ebx
    ret
    store no_xmm6, n_xmm6
    pad 0xCC
n_xmm6:
    movaps xmm6, xmm0
    movaps xmm0, xmm6
    ret
    store no_call, n_call
    pad 0xCC
n_call:
    sub rsp, 40
    call l_cc
    add rsp, 40
    ret
    store no_call_bare, n_call_bare
    pad 0xCC
n_call_bare:
    call l_cc
    ret
    store no_leave, n_leave
    pad 0xCC
n_leave:
    mov rax, rsp
    mov rsp, rcx
    mov rsp, rax
    ret

# ---- (f) not understood, or not code
    store no_cpuid, n_cpuid
    pad 0xCC
n_cpuid:
    cpuid
    ret
    store no_runs_off, n_runs_off
    pad 0xCC
n_runs_off:                              # straight into the next function
    mov eax, 1
    .fill 11, 1, 0x90
    store no_data, n_data
    pad 0xCC
n_data:
    .byte 0x06, 0x07, 0x0e, 0x16, 0x17, 0x1e, 0x1f, 0x27
    store no_text, n_text
    pad 0xCC
n_text:
    .ascii "leaf entries\0"
    store no_numbers, n_numbers
    pad 0xCC
n_numbers:
    .long 1, 2, 3, 5, 8, 13, 21, 34
    store no_forever, n_forever
    pad 0xCC
n_forever:
1:  inc eax
    jmp 1b
    store no_ret_n, n_ret_n
    pad 0xCC
n_ret_n:
    mov eax, 1
    ret 8
    store no_reads_code, n_reads_code
    pad 0xCC
n_reads_code:
    mov eax, [rip + l_cc]
    ret
    store no_jmp_reg, n_jmp_reg
    pad 0xCC
n_jmp_reg:
    jmp rcx
    store no_jmp_middle, n_jmp_middle
    pad 0xCC
n_jmp_middle:
    jmp ok_heavy + 4
    store no_jmp_label, n_jmp_label
    pad 0xCC
n_jmp_label:
    jmp n_mid_90
    store no_below_rsp, n_below_rsp
    pad 0xCC
n_below_rsp:
    mov [rsp - 8], rcx
    ret
    store no_over_ra, n_over_ra
    pad 0xCC
n_over_ra:
    mov [rsp], rcx
    ret

# ---- (g) no clean boundary
    store no_unpadded, n_unpadded
    pad 0xCC
x_unpadded:                              # exactly 16 bytes
    lea rax, [rcx + rdx + 0x1234567]
    xor rax, 0x12345
    nop
    ret
n_unpadded:
    mov eax, 1
    ret
    store no_unaligned_padded, n_unaligned_padded
    pad 0xCC
x_unaligned_padded:
    xor eax, eax
    ret
    int3
    int3
n_unaligned_padded:
    mov eax, 1
    ret
    store no_padding, n_padding
    pad 0xCC
n_padding:                               # still padding: a function would start behind it
    nop
    mov eax, 1
    ret

# ---- leaves that need each other, or something refused
    store no_cycle_a, n_cycle_a
    pad 0xCC
n_cycle_a:
    dec ecx
    jmp n_cycle_b
    store no_cycle_b, n_cycle_b
    pad 0xCC
n_cycle_b:
    dec ecx
    jmp n_cycle_a
    store no_into_cycle, n_into_cycle
    pad 0xCC
n_into_cycle:
    dec ecx
    jmp n_cycle_a
    store no_mutual_a, n_mutual_a
    pad 0xCC
n_mutual_a:
    lea rax, [rip + n_mutual_b]
    ret
    store no_mutual_b, n_mutual_b
    pad 0xCC
n_mutual_b:
    lea rax, [rip + n_mutual_a]
    ret
    store no_tail_push, n_tail_push
    pad 0xCC
n_tail_push:
    inc ecx
    jmp n_push
    store no_takes_push, n_takes_push
    pad 0xCC
n_takes_push:
    lea rax, [rip + n_push]
    ret
    store no_late, n_late
    pad 0xCC
n_late:                                  # takes a leaf that follows in the same gap: could be its own label
    lea rax, [rip + n_late_target]
    ret
    pad 0xCC
n_late_target:
    mov eax, 1
    ret

# ---- calls
    through no_call_push, n_push
    through no_call_padding, n_padding
    frame no_call_table                  # one entry is no leaf
    and ecx, 1
    lea rax, [rip + t_bad]
    call [rax + rcx*8]
    done
    frame ok_call_table
    and ecx, 1
    lea rax, [rip + t_good]
    call [rax + rcx*8]
    done
    .section .rdata, "dr"
    .p2align 3
t_good:
    .quad l_cc, l_90
t_bad:
    .quad l_cc, n_push
    .section .drectve
    .ascii " -export:ok_store"
    .ascii " -export:ok_first"
    .ascii " -export:ok_90"
    .ascii " -export:ok_nops"
    .ascii " -export:ok_behind"
    .ascii " -export:ok_tail"
    .ascii " -export:ok_tail_leaf"
    .ascii " -export:ok_getter"
    .ascii " -export:ok_home"
    .ascii " -export:ok_loop"
    .ascii " -export:ok_heavy"
    .ascii " -export:ok_call"
    .ascii " -export:ok_checked"
    .ascii " -export:ok_mixed"
    .ascii " -export:ok_jump"
    .ascii " -export:no_own_mid"
    .ascii " -export:ok_host"
    .ascii " -export:no_mid_cc"
    .ascii " -export:no_mid_90"
    .ascii " -export:no_call_mid"
    .ascii " -export:no_in_leaf_cc"
    .ascii " -export:no_in_leaf_90"
    .ascii " -export:no_in_loop"
    .ascii " -export:no_in_unaligned"
    .ascii " -export:no_in_unsupported"
    .ascii " -export:no_in_nonleaf"
    .ascii " -export:no_computed"
    .ascii " -export:ok_gap_cc"
    .ascii " -export:ok_gap_90"
    .ascii " -export:no_rsp"
    .ascii " -export:no_push"
    .ascii " -export:no_rbx"
    .ascii " -export:no_xmm6"
    .ascii " -export:no_call"
    .ascii " -export:no_call_bare"
    .ascii " -export:no_leave"
    .ascii " -export:no_cpuid"
    .ascii " -export:no_runs_off"
    .ascii " -export:no_data"
    .ascii " -export:no_text"
    .ascii " -export:no_numbers"
    .ascii " -export:no_forever"
    .ascii " -export:no_ret_n"
    .ascii " -export:no_reads_code"
    .ascii " -export:no_jmp_reg"
    .ascii " -export:no_jmp_middle"
    .ascii " -export:no_jmp_label"
    .ascii " -export:no_below_rsp"
    .ascii " -export:no_over_ra"
    .ascii " -export:no_unpadded"
    .ascii " -export:no_unaligned_padded"
    .ascii " -export:no_padding"
    .ascii " -export:no_cycle_a"
    .ascii " -export:no_cycle_b"
    .ascii " -export:no_into_cycle"
    .ascii " -export:no_mutual_a"
    .ascii " -export:no_mutual_b"
    .ascii " -export:no_tail_push"
    .ascii " -export:no_takes_push"
    .ascii " -export:no_late"
    .ascii " -export:no_call_push"
    .ascii " -export:no_call_padding"
    .ascii " -export:no_call_table"
    .ascii " -export:ok_call_table"
    .ascii " -export:no_self_cc"
    .ascii " -export:no_self_90"
