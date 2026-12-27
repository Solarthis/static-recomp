# Frame idioms, written for this test. u64 f(u64 *m, u64 a, u64 b, u64 c); the results are recomputed in harness.c.
# "ok_" functions must translate, "no_" functions must be refused, "tr_" functions translate and stop at run time.
        .intel_syntax noprefix
        .text
.macro FUNC name
        .globl \name
        .p2align 4
        .def \name; .scl 2; .type 32; .endef
        .seh_proc \name
\name:
        .seh_endprologue
.endm
.macro LEAF name
        .globl \name
        .p2align 4
        .def \name; .scl 2; .type 32; .endef
\name:
.endm
.macro END
        .seh_endproc
.endm

        .globl start
start:  ret

# callee: a*3 + b, and a home space that is overwritten, as Win64 allows; keeps rbp in use itself
FUNC callee
        mov [rsp+8], rcx
        mov [rsp+16], rdx
        mov [rsp+24], r8
        mov [rsp+32], r9
        push rbp
        mov rbp, rsp
        lea rax, [rcx+rcx*2]
        add rax, [rbp+24]
        mov rcx, -1
        mov r8, -1
        mov r9, -1
        mov r10, -1
        mov r11, -1
        pop rbp
        ret
END

# ---- frame pointers, exact depth
FUNC ok_leave
        push rbp
        mov rbp, rsp
        sub rsp, 48
        mov [rbp+16], rcx
        mov [rbp-8], r8
        mov [rbp-16], r9
        mov rcx, rdx
        mov rdx, r8
        call callee
        add rax, [rbp-8]
        xor rax, [rbp-16]
        mov rcx, [rbp+16]
        mov [rcx], rax
        leave
        ret
END
FUNC ok_mov
        push rbp
        push rbx
        mov rbp, rsp
        sub rsp, 40
        mov rbx, r9
        mov rcx, rdx
        mov rdx, r8
        call callee
        add rax, rbx
        mov rsp, rbp
        pop rbx
        pop rbp
        ret
END
# MSVC: frame pointer inside the frame, lea epilogue, second exit
FUNC ok_lea
        push rbp
        push rsi
        push rdi
        sub rsp, 96
        lea rbp, [rsp+32]
        mov rsi, r8
        mov [rbp+40], r9
        test rdx, 1
        jne 1f
        mov rcx, rdx
        mov rdx, r8
        call callee
        sub rax, [rbp+40]
        lea rsp, [rbp+64]
        pop rdi
        pop rsi
        pop rbp
        ret
1:      lea rax, [rdx+rsi]
        lea rsp, [rbp+64]
        pop rdi
        pop rsi
        pop rbp
        ret
END
# MSVC: r11 in the epilogue
FUNC ok_r11
        mov [rsp+16], rbx
        push rdi
        sub rsp, 64
        mov rbx, r8
        mov rdi, r9
        mov rcx, rdx
        mov rdx, r8
        call callee
        add rax, rbx
        xor rax, rdi
        lea r11, [rsp+64]
        mov rbx, [r11+24]
        mov rsp, r11
        pop rdi
        ret
END
# MSVC: frame pointer from a copy of the entry rsp; add/sub on the copies
FUNC ok_rax
        mov rax, rsp
        mov [rax+8], rbx
        push rbp
        lea rbp, [rax-88]
        sub rsp, 112
        sub rax, 24
        mov [rax], r9
        mov rbx, r8
        mov rcx, rdx
        mov rdx, r8
        call callee
        add rax, rbx
        add rax, [rbp+64]
        mov rbx, [rbp+96]
        add rbp, 80
        mov rsp, rbp
        pop rbp
        ret
END
# no effect: rsp is a multiple of 8 anyway
FUNC ok_and8
        push rbx
        and rsp, -8
        lea rax, [rdx+r8]
        mov rbx, rax
        xor rax, r9
        pop rbx
        ret
END
# a 16-byte realignment is exact: the 8 bytes of padding are known
FUNC ok_and16
        push rbx
        push rsi
        mov rbx, rdx
        mov rsi, r9
        and rsp, -16
        sub rsp, 32
        mov rcx, rdx
        mov rdx, r8
        call callee
        add rax, rbx
        sub rax, rsi
        add rsp, 40
        pop rsi
        pop rbx
        ret
END

# ---- realigned frames
FUNC ok_and32
        push rbp
        mov rbp, rsp
        and rsp, -32
        sub rsp, 64
        mov [rsp+32], r8
        mov [rsp+40], r9
        mov rcx, rdx
        mov rdx, r8
        call callee
        add rax, [rsp+32]
        xor rax, [rsp+40]
        mov rcx, rsp
        and ecx, 31
        add rax, rcx
        leave
        ret
END
FUNC ok_and64
        push rbp
        mov rbp, rsp
        push rsi
        push rbx
        and rsp, -64
        sub rsp, 128
        mov rbx, r8
        mov rsi, r9
        vmovups ymm0, [rcx]
        vmovaps [rsp+64], ymm0
        vmovaps [rsp+96], ymm0
        vzeroupper
        mov rcx, rdx
        mov rdx, r8
        call callee
        add rax, [rsp+64]
        add rax, [rsp+120]
        xor rax, rsi
        add rax, rbx
        lea rcx, [rsp+63]
        and rcx, 63
        sub rcx, 63
        add rax, rcx
        lea rsp, [rbp-16]
        pop rbx
        pop rsi
        pop rbp
        ret
END
# Clang: offset frame pointer, realigned below it
FUNC ok_clang
        push rbp
        push rsi
        sub rsp, 104
        lea rbp, [rsp+96]
        and rsp, -32
        mov rsi, r8
        mov [rsp+32], r9
        mov rcx, rdx
        mov rdx, r8
        call callee
        add rax, rsi
        xor rax, [rsp+32]
        lea rsp, [rbp+8]
        pop rsi
        pop rbp
        ret
END
# push, pop, add and two depths that meet, all below a realigned rsp
FUNC ok_meet
        push rbp
        mov rbp, rsp
        and rsp, -64
        sub rsp, 32
        push r8
        push r9
        test rdx, 1
        jne 1f
        sub rsp, 64
        mov qword ptr [rsp+32], 7
        jmp 2f
1:      sub rsp, 32
        mov qword ptr [rsp+32], 5
2:      mov rax, [rsp+32]
        add rax, rdx
        mov r10, rax
        mov rcx, rax
        mov rdx, r8
        mov [rbp+16], r8
        call callee
        add rsp, 32
        pop r10
        add rax, [rbp+16]
        mov rsp, rbp
        pop rbp
        ret
END
# aligned frame -> aligned frame -> aligned frame
FUNC ok_nest
        push rbp
        mov rbp, rsp
        and rsp, -32
        sub rsp, 64
        mov [rsp+32], rdx
        mov [rsp+40], r9
        call ok_and64
        mov rdx, rax
        mov rcx, [rsp+40]
        mov r8, [rsp+32]
        mov r9, [rsp+40]
        call ok_and32
        add rax, [rsp+32]
        leave
        ret
END
# realigned twice
FUNC ok_twice
        push rbp
        mov rbp, rsp
        and rsp, -32
        sub rsp, 24
        and rsp, -64
        sub rsp, 32
        mov rcx, rdx
        mov rdx, r8
        call callee
        mov rcx, rsp
        and rcx, 31
        add rax, rcx
        leave
        ret
END

# ---- indexed writes, string fill
FUNC ok_index
        push rbp
        mov rbp, rsp
        sub rsp, 64
        and edx, 7
        xor eax, eax
        mov [rbp-64], r8
        mov [rbp-56], r8
        mov [rbp-48], r8
        mov [rbp-40], r8
        mov [rbp-32], r8
        mov [rbp-24], r8
        mov [rbp-16], r8
        mov [rbp-8], r8
        mov [rbp+rdx*8-64], r9
        mov [rdx+rbp-32], dl
        mov ecx, 8
1:      add rax, [rbp+rcx*8-72]
        rol rax, 5
        dec rcx
        jne 1b
        leave
        ret
END
FUNC ok_stos
        push rbp
        mov rbp, rsp
        push rdi
        sub rsp, 72
        lea rdi, [rbp-72]
        mov rax, r8
        mov ecx, 8
        rep stosq
        mov rax, [rbp-72]
        add rax, [rbp-16]
        add rax, rdx
        lea rsp, [rbp-8]
        pop rdi
        pop rbp
        ret
END

# ---- stack probes. The two __chkstk forms are the bytes of the published listing.
        .p2align 4
probe_msvc:
        .byte 0x48,0x83,0xec,0x10, 0x4c,0x89,0x14,0x24, 0x4c,0x89,0x5c,0x24,0x08, 0x4d,0x33,0xdb, 0x4c,0x8d,0x54,0x24,0x18
        .byte 0x4c,0x2b,0xd0, 0x4d,0x0f,0x42,0xd3, 0x65,0x4c,0x8b,0x1c,0x25,0x10,0,0,0, 0x4d,0x3b,0xd3, 0x73,0x16
        .byte 0x66,0x41,0x81,0xe2,0x00,0xf0, 0x4d,0x8d,0x9b,0x00,0xf0,0xff,0xff, 0x41,0xc6,0x03,0x00, 0x4d,0x3b,0xd3, 0x75,0xf0
        .byte 0x4c,0x8b,0x14,0x24, 0x4c,0x8b,0x5c,0x24,0x08, 0x48,0x83,0xc4,0x10, 0xc3
        .p2align 4
probe_bnd:
        .byte 0x48,0x83,0xec,0x10, 0x4c,0x89,0x14,0x24, 0x4c,0x89,0x5c,0x24,0x08, 0x4d,0x33,0xdb, 0x4c,0x8d,0x54,0x24,0x18
        .byte 0x4c,0x2b,0xd0, 0x4d,0x0f,0x42,0xd3, 0x65,0x4c,0x8b,0x1c,0x25,0x10,0,0,0, 0x4d,0x3b,0xd3, 0xf2,0x73,0x17
        .byte 0x66,0x41,0x81,0xe2,0x00,0xf0, 0x4d,0x8d,0x9b,0x00,0xf0,0xff,0xff, 0x41,0xc6,0x03,0x00, 0x4d,0x3b,0xd3, 0xf2,0x75,0xef
        .byte 0x4c,0x8b,0x14,0x24, 0x4c,0x8b,0x5c,0x24,0x08, 0x48,0x83,0xc4,0x10, 0xf2,0xc3
# one byte differs: the loop steps by 0x2000
        .p2align 4
probe_other:
        .byte 0x48,0x83,0xec,0x10, 0x4c,0x89,0x14,0x24, 0x4c,0x89,0x5c,0x24,0x08, 0x4d,0x33,0xdb, 0x4c,0x8d,0x54,0x24,0x18
        .byte 0x4c,0x2b,0xd0, 0x4d,0x0f,0x42,0xd3, 0x65,0x4c,0x8b,0x1c,0x25,0x10,0,0,0, 0x4d,0x3b,0xd3, 0x73,0x16
        .byte 0x66,0x41,0x81,0xe2,0x00,0xf0, 0x4d,0x8d,0x9b,0x00,0xe0,0xff,0xff, 0x41,0xc6,0x03,0x00, 0x4d,0x3b,0xd3, 0x75,0xf0
        .byte 0x4c,0x8b,0x14,0x24, 0x4c,0x8b,0x5c,0x24,0x08, 0x48,0x83,0xc4,0x10, 0xc3

.macro PROBED name, probe
FUNC \name
        push rbp
        mov eax, 0x3010
        mov r10, rcx
        mov r11, r9
        call \probe
        sub rsp, rax
        lea rbp, [rsp+128]
        add rax, rdx
        add rax, r11
        mov [rbp+0x2f80], rax
        mov [rsp+32], r8
        mov [rbp-88], r10
        mov rcx, rdx
        mov rdx, r8
        call callee
        add rax, [rbp+0x2f80]
        add rax, [rsp+32]
        mov rcx, [rbp-88]
        mov [rcx+8], rax
        lea rsp, [rbp+0x2f90]
        pop rbp
        ret
END
.endm
PROBED ok_probe_gnu, ___chkstk_ms
PROBED ok_probe_msvc, probe_msvc
PROBED ok_probe_bnd, probe_bnd
PROBED no_probe_other, probe_other
FUNC ok_probe_and
        push rbp
        mov rbp, rsp
        mov eax, 0x2000
        call ___chkstk_ms
        sub rsp, rax
        and rsp, -64
        mov [rsp+0x1ff8], r8
        mov rcx, rdx
        mov rdx, r9
        call callee
        add rax, [rsp+0x1ff8]
        leave
        ret
END

# ---- must be refused
FUNC no_and_ret                 # (a) never restored
        and rsp, -32
        ret
END
FUNC no_and_ret2
        push rbp
        mov rbp, rsp
        and rsp, -32
        pop rbp
        ret
END
FUNC no_and_tail
        and rsp, -32
        jmp callee
END
FUNC no_and_jcc_tail
        push rbp
        mov rbp, rsp
        and rsp, -32
        test rcx, rcx
        je callee
        leave
        ret
END
FUNC no_and_add                 # exact amounts back do not undo a realignment
        and rsp, -32
        sub rsp, 40
        add rsp, 40
        ret
END
FUNC no_misaligned              # (b)
        push rbp
        mov rbp, rsp
        and rsp, -32
        sub rsp, 40
        call callee
        leave
        ret
END
FUNC no_shadow                  # (c)
        push rbp
        mov rbp, rsp
        and rsp, -32
        call callee
        leave
        ret
END
FUNC no_shadow16
        push rbp
        mov rbp, rsp
        and rsp, -32
        sub rsp, 16
        call callee
        leave
        ret
END
FUNC no_and128                  # (d)
        push rbp
        mov rbp, rsp
        and rsp, -128
        leave
        ret
END
FUNC no_and4                    # clears nothing, but no compiler writes it
        push rbp
        mov rbp, rsp
        and rsp, -4
        leave
        ret
END
FUNC no_and_reg
        push rbp
        mov rbp, rsp
        mov rax, -32
        and rsp, rax
        leave
        ret
END
FUNC no_and_esp
        push rbp
        mov rbp, rsp
        and esp, -32
        leave
        ret
END
FUNC no_sub_reg
        push rbp
        mov rbp, rsp
        sub rsp, rdx
        leave
        ret
END
FUNC no_sub_const               # constant, but no probe
        push rbp
        mov rbp, rsp
        mov eax, 64
        sub rsp, rax
        leave
        ret
END
FUNC no_rbp_value               # (e)
        push rbp
        mov rbp, rsp
        sub rsp, 32
        mov rbp, rdx
        mov rsp, rbp
        pop rbp
        ret
END
FUNC no_rbp_leave
        push rbp
        mov rbp, rsp
        sub rsp, 32
        mov rbp, [rcx]
        leave
        ret
END
FUNC no_rbp_part
        push rbp
        mov rbp, rsp
        mov bpl, 0
        leave
        ret
END
FUNC no_rbp_ebp
        push rbp
        mov rbp, rsp
        mov ebp, ebp
        leave
        ret
END
FUNC no_rbp_xchg
        push rbp
        mov rbp, rsp
        xchg rbp, rdx
        leave
        ret
END
FUNC no_rbp_cmov
        push rbp
        mov rbp, rsp
        test rcx, rcx
        cmove rbp, rdx
        leave
        ret
END
FUNC no_rbp_caller              # the caller's rbp
        sub rsp, 8
        leave
        ret
END
FUNC no_rbp_popped
        push rbp
        mov rbp, rsp
        push rbp
        pop rbp
        leave
        ret
END
FUNC no_rax_cmpxchg             # cmpxchg changes rax without naming it
        push rbp
        mov rax, rsp
        lock cmpxchg [rcx], rdx
        mov rsp, rax
        pop rbp
        ret
END
FUNC no_r11_call                # volatile across a call
        push rbx
        sub rsp, 32
        lea r11, [rsp+32]
        call callee
        mov rsp, r11
        pop rbx
        ret
END
FUNC no_from_and                # a register made from a realigned rsp is not exact
        push rbp
        and rsp, -32
        mov rbp, rsp
        sub rsp, 32
        mov rsp, rbp
        pop rbp
        ret
END
FUNC no_leave16
        push rbp
        mov rbp, rsp
        .byte 0x66, 0xc9
        ret
END
FUNC no_pop_rsp
        push rsp
        pop rsp
        ret
END
FUNC no_xchg_rsp
        mov rax, rsp
        xchg rax, rsp
        ret
END
FUNC no_ret_addr                # (f)
        push rbp
        mov rbp, rsp
        mov [rbp+8], rcx
        pop rbp
        ret
END
FUNC no_ret_addr_byte
        push rbp
        mov rbp, rsp
        mov byte ptr [rbp+15], 1
        pop rbp
        ret
END
FUNC no_ret_addr_below          # 8 bytes that start 4 bytes below it
        push rbp
        mov rbp, rsp
        mov [rbp+4], rcx
        pop rbp
        ret
END
FUNC no_ret_addr_vec
        push rbp
        mov rbp, rsp
        vmovups [rbp-16], ymm0
        pop rbp
        ret
END
FUNC no_ret_addr_rax
        mov rax, rsp
        mov [rax], rcx
        ret
END
FUNC no_ret_addr_xadd
        push rbp
        mov rbp, rsp
        lock xadd [rbp+8], rcx
        pop rbp
        ret
END
FUNC no_ret_addr_and            # [rsp+24] is or is not the return address, depending on the padding
        push rbp
        mov rbp, rsp
        and rsp, -32
        mov [rsp+24], rcx
        leave
        ret
END
FUNC no_join                    # (g)
        push rbp
        mov rbp, rsp
        sub rsp, 32
        test rcx, rcx
        jne 2f
1:      mov rsp, rbp
        pop rbp
        ret
2:      lea rbp, [rbp-8]
        jmp 1b
END
FUNC no_join_leave
        push rbp
        mov rbp, rsp
        sub rsp, 32
        test rcx, rcx
        je 1f
        mov rbp, rdx
1:      leave
        ret
END
FUNC no_join_and                # exact and realigned paths meet
        push rbp
        mov rbp, rsp
        test rcx, rcx
        je 1f
        and rsp, -32
1:      leave
        ret
END
FUNC no_join_mod
        push rbp
        mov rbp, rsp
        and rsp, -32
        test rcx, rcx
        je 1f
        push rdx
1:      leave
        ret
END
FUNC no_loop                    # realigned stack that grows without bound
        push rbp
        mov rbp, rsp
        and rsp, -32
1:      sub rsp, 32
        dec rcx
        jne 1b
        leave
        ret
END
FUNC no_pop_above
        push rbp
        mov rbp, rsp
        and rsp, -32
        pop rax
        pop rax
        pop rax
        leave
        ret
END
FUNC no_below                   # rbp above the entry rsp
        push rbp
        lea rbp, [rsp+16]
        leave
        ret
END
FUNC no_deep
        push rbp
        mov rbp, rsp
        sub rsp, 0x7ff8
        and rsp, -64
        leave
        ret
END
FUNC no_probe_unknown
        push rbp
        mov rbp, rsp
        mov rax, rdx
        call ___chkstk_ms
        sub rsp, rax
        leave
        ret
END
FUNC no_probe_changed
        push rbp
        mov rbp, rsp
        mov eax, 0x2000
        call ___chkstk_ms
        add rax, 16
        sub rsp, rax
        leave
        ret
END
FUNC no_probe_paths
        push rbp
        mov rbp, rsp
        mov eax, 0x2000
        test rcx, rcx
        je 1f
        mov eax, 0x1000
1:      call ___chkstk_ms
        sub rsp, rax
        leave
        ret
END
FUNC no_probe_flags             # flags do not survive the probe
        push rbp
        mov rbp, rsp
        cmp rcx, 1
        mov eax, 0x1000
        call ___chkstk_ms
        jne 1f
        sub rsp, rax
1:      leave
        ret
END
# (h) no .pdata entry
LEAF no_leaf_rbp
        push rbp
        mov rbp, rsp
        lea rax, [rcx+rdx]
        pop rbp
        ret
LEAF no_leaf_leave
        push rbp
        mov rbp, rsp
        leave
        ret
LEAF no_leaf_and
        mov rax, rsp
        and rsp, -16
        mov rsp, rax
        ret
LEAF no_leaf_r11
        lea r11, [rsp-32]
        mov rsp, r11
        add rsp, 32
        ret
LEAF no_leaf_rbponly
        mov rbp, rcx
        ret
LEAF no_leaf_probe
        mov eax, 0x1000
        call ___chkstk_ms
        ret

# ---- the reach of arguments
.macro READS name, disp
FUNC \name
        push rbp
        mov rbp, rsp
        mov rax, [rbp+\disp]
        pop rbp
        ret
END
.endm
READS ar_8, 0x48                # argument 8: [E + 0x40]
READS ar_9, 0x50
READS ar_32, 0x108
READS ar_33, 0x110
FUNC ar_copy9                   # through a copy of rsp in rax
        mov rax, rsp
        mov rax, [rax+0x48]
        ret
END
FUNC ar_and9                    # through a realigned rsp; at most 24 bytes of padding are counted
        push rbp
        mov rbp, rsp
        and rsp, -32
        mov r10, [rbp+0x50]
        mov rax, r10
        leave
        ret
END
LEAF ar_leaf9
        lea rax, [rsp+8]
        mov rax, [rax+0x40]
        ret

# ---- translated, and stopped at run time
FUNC breaks_rbp                 # breaks the ABI on purpose
        mov rbp, rcx
        ret
END
.macro BROKEN name, restore, pop=1
FUNC \name
        push rbp
        mov rbp, rsp
        sub rsp, 32
        mov rcx, rdx
        add rcx, rbp
        call breaks_rbp
        xor eax, eax
        \restore
        .if \pop
        pop rbp
        .endif
        ret
END
.endm
BROKEN tr_leave, leave, 0
BROKEN tr_mov, "mov rsp, rbp"
BROKEN tr_lea, "lea rsp, [rbp]"
FUNC tr_index                   # [E + a - 32] = b
        push rbp
        mov rbp, rsp
        sub rsp, 32
        mov [rbp+rdx-24], r8
        xor eax, eax
        leave
        ret
END
FUNC tr_index_rsp
        sub rsp, 40
        mov [rsp+rdx+8], r8
        xor eax, eax
        add rsp, 40
        ret
END
FUNC tr_stos                    # a qwords from E - 32
        push rdi
        lea rdi, [rsp-24]
        mov rcx, rdx
        mov rax, r8
        rep stosq
        xor eax, eax
        pop rdi
        ret
END
FUNC tr_deep                    # recursion until the guest stack is used up
        push rbp
        mov rbp, rsp
        and rsp, -64
        sub rsp, 0x400
        test rdx, rdx
        je 1f
        dec rdx
        call tr_deep
1:      lea rax, [rdx+1]
        leave
        ret
END
