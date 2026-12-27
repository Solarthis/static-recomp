# Traps, handlers and split functions, written for this test. u64 f(u64 *m, u64 a, u64 b, u64 c); models are in model_asm.c.
# "tr_" needs trap_insns, "eh_" allow_eh_no_unwind, "ch_" chained_unwind, "ct_"/"ce_" both of two; "no_" is always refused;
# "fr_" are fragments. Unwind data of ch_/ct_/ce_/fr_ functions is written by hand.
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
.macro END
        .seh_endproc
.endm
.macro RF name                                  # one .pdata entry
        .section .pdata,"dr"
        .p2align 2
        .rva \name, \name\()_e, \name\()_x
        .section .xdata,"dr"
        .p2align 2
\name\()_x:
.endm
# a function with the prologue push rbx; sub rsp, 48
.macro HOT name
        .globl \name
        .p2align 4
\name:  push rbx
        sub rsp, 48
.endm
.macro HOTEND name, flags=0
\name\()_e:
        RF \name
        .byte 1 | \flags << 3, 5, 2, 0,  5, 0x52,  1, 0x30
        .if \flags
        .rva eh_handler
        .long 0
        .endif
        .text
.endm
.macro BARE name                                # no prologue
        .globl \name
        .p2align 4
\name:
.endm
.macro BAREEND name
\name\()_e:
        RF \name
        .byte 1, 0, 0, 0
        .text
.endm
.macro COLD name                                # not aligned, so that it can follow its function directly
        .globl \name
\name:
.endm
.macro COLDEND name, owner, flags=4
\name\()_e:
        RF \name
        .byte 1 | \flags << 3, 0, 0, 0
        .rva \owner, \owner\()_e, \owner\()_x
        .text
.endm
.macro OUT
        add rsp, 48
        pop rbx
        ret
.endm
.macro GARBAGE                                  # no instructions in 64-bit code
        .byte 0x06, 0x0e, 0xff, 0xff
.endm

        .globl start
start:  ret

FUNC callee                                     # a*3 + b; every volatile register is lost
        lea rax, [rcx+rcx*2]
        add rax, rdx
        mov rcx, -1
        mov rdx, -1
        mov r8, -1
        mov r9, -1
        mov r10, -1
        mov r11, -1
        ret
END
FUNC eh_handler                                 # must never run
        mov eax, 1
        ret
END

# ---------------------------------------------------------------- traps
FUNC tr_int3
        sub rsp, 40
        lea rax, [rdx+r8]
        cmp r9, 5
        je 1f
        xor rax, r9
        mov [rcx], rax
        add rsp, 40
        ret
1:      int3
        GARBAGE
END
FUNC tr_ud2                                     # code behind the garbage is reached by a jump
        sub rsp, 40
        test rdx, 1
        jne 2f
        cmp r8, r9
        ja 1f
        lea rax, [rdx+r8]
        add rsp, 40
        ret
1:      ud2
        GARBAGE
2:      mov rax, r9
        add rsp, 40
        ret
END
FUNC tr_leaf                                    # depth 0, last byte of the function
        mov rax, rdx
        sub rax, r8
        jb 1f
        ret
1:      int3
END
FUNC tr_rbp                                     # pushed registers and a frame pointer
        push rbp
        push rsi
        mov rbp, rsp
        sub rsp, 72
        mov rsi, r9
        mov [rbp-8], r8
        mov rcx, rdx
        mov rdx, r8
        call callee
        cmp rsi, 9
        jbe 1f
        add rax, [rbp-8]
        xor rax, rsi
        lea rsp, [rbp]
        pop rsi
        pop rbp
        ret
1:      push rax
        int3
        GARBAGE
END
FUNC tr_and64                                   # a realigned stack: the exact depth is not known
        push rbp
        mov rbp, rsp
        and rsp, -64
        sub rsp, 128
        mov [rsp+64], rdx
        mov [rsp+72], r8
        movaps xmm0, [rsp+64]
        movaps [rsp], xmm0
        test r9, 6
        je 1f
        mov rax, [rsp]
        add rax, [rsp+8]
        leave
        ret
1:      ud2
        GARBAGE
END
FUNC tr_shared                                  # one int3 for depth 0, depth 40 and a realigned stack
        cmp r9, 3
        je 9f
        push rbp
        mov rbp, rsp
        sub rsp, 32
        cmp r9, 4
        je 9f
        and rsp, -32
        cmp r9, 5
        je 9f
        lea rax, [rdx+r9]
        leave
        ret
9:      int3
        GARBAGE
END
FUNC tr_abort                                   # nothing but ud2
        ud2
        GARBAGE
END
FUNC tr_noreturn                                # the int3 compilers put behind a call that does not return
        sub rsp, 40
        test rdx, 3
        je 1f
        lea rax, [rdx+rdx*4]
        add rsp, 40
        ret
1:      call tr_abort
        int3
END
FUNC tr_switch                                  # trap blocks among the cases, and one for the values without a case
        cmp rdx, 7
        ja 9f
        lea r10, [rip+Lt1]
        movsxd rax, dword ptr [r10+rdx*4]
        add rax, r10
        jmp rax
1:      lea rax, [r8+r9]
        ret
2:      mov rax, r8
        xor rax, r9
        ret
3:      ud2
        GARBAGE
9:      int3
        GARBAGE
END
        .section .rdata,"dr"
        .p2align 2
Lt1:    .long 1b-Lt1, 2b-Lt1, 3b-Lt1, 1b-Lt1, 2b-Lt1, 1b-Lt1, 2b-Lt1, 9b-Lt1
        .text

.macro BYTES name, bytes:vararg                 # a branch to these bytes, then a normal end
FUNC \name
        mov rax, rdx
        test r8, 1
        je 1f
        .byte \bytes
1:      ret
END
.endm
BYTES no_66cc, 0x66, 0xcc
BYTES no_f3cc, 0xf3, 0xcc
BYTES no_f2cc, 0xf2, 0xcc
BYTES no_2ecc, 0x2e, 0xcc
BYTES no_48cc, 0x48, 0xcc
BYTES no_67cc, 0x67, 0xcc
BYTES no_f0cc, 0xf0, 0xcc
BYTES no_lock_ud2, 0xf0, 0x0f, 0x0b
BYTES no_rep_ud2, 0xf3, 0x0f, 0x0b
BYTES no_66_ud2, 0x66, 0x0f, 0x0b
BYTES no_48_ud2, 0x48, 0x0f, 0x0b
BYTES no_int_3, 0xcd, 0x03
BYTES no_int1, 0xf1
BYTES no_ud1, 0x0f, 0xb9, 0xc0
BYTES no_fastfail, 0xcd, 0x29
BYTES no_hlt, 0xf4
FUNC no_first
        int3
        mov rax, rdx
        ret
END
FUNC no_nopfirst
        nop
        .byte 0x66, 0x90
        int3
        mov rax, rdx
        ret
END

# ---------------------------------------------------------------- exception and unwind handlers
.macro HANDLED name, kinds:vararg
        .globl \name
        .p2align 4
        .seh_proc \name
        .seh_handler eh_handler, \kinds
\name:  push rbx
        .seh_pushreg rbx
        sub rsp, 32
        .seh_stackalloc 32
        .seh_endprologue
        mov rbx, r9
        mov rcx, rdx
        mov rdx, r8
        call callee
        add rax, rbx
        add rsp, 32
        pop rbx
        ret
        .seh_handlerdata
        .long 1, 2, 3
        .text
        .seh_endproc
.endm
HANDLED eh_e, @except
HANDLED eh_u, @unwind
HANDLED eh_eu, @unwind, @except
        .globl eh_and                           # a handler, a frame pointer and a realigned stack
        .p2align 4
        .seh_proc eh_and
        .seh_handler eh_handler, @unwind, @except
eh_and: push rbp
        .seh_pushreg rbp
        sub rsp, 112
        .seh_stackalloc 112
        lea rbp, [rsp+112]
        .seh_setframe rbp, 112
        .seh_endprologue
        and rsp, -32
        mov [rsp+32], r8
        mov [rsp+40], r9
        movaps xmm0, [rsp+32]
        movaps [rsp+48], xmm0
        mov rcx, rdx
        mov rdx, [rsp+48]
        call callee
        xor rax, [rsp+56]
        lea rsp, [rbp]
        pop rbp
        ret
        .seh_endproc

# ---------------------------------------------------------------- split functions
HOT ch_ret                                      # the fragment returns
        mov rbx, rcx
        lea rax, [rdx+r8]
        test rdx, 1
        jne fr_ret
        xor rax, r9
        mov [rbx], rax
        OUT
HOTEND ch_ret
HOT ch_back                                     # the fragment calls and jumps back; two ways in
        mov rbx, rcx
        mov rax, r8
        test rdx, 1
        jne fr_back
        test rdx, 2
        jne Lback2
Lback:  add rax, r9
        mov [rbx+16], rax
        OUT
HOTEND ch_back
        .p2align 4
COLD fr_low                                     # in front of its function
        imul rax, r9
        mov [rcx+24], rax
        jmp Llow
COLDEND fr_low, ch_low
HOT ch_low
        lea rax, [rdx+7]
        test r8, 1
        jne fr_low
Llow:   xor rax, r8
        OUT
HOTEND ch_low
        .p2align 4
COLD fr_lownop
        inc rax
        ret
COLDEND fr_lownop, ch_lownop
BARE ch_lownop                                  # starts with a nop, which generated code does not show
        nop
        .byte 0x66, 0x90
        mov rax, rdx
        test r8, 1
        jne fr_lownop
        ret
BAREEND ch_lownop
        .p2align 4
COLD fr_lowloop                                 # back to the first instruction
        add r8, r9
        shr rdx, 1
        jmp ch_lowloop
COLDEND fr_lowloop, ch_lowloop
BARE ch_lowloop
        test rdx, rdx
        jne fr_lowloop
        mov rax, r8
        ret
BAREEND ch_lowloop
HOT ch_fall                                     # runs into its fragment, as code with late register saves does
        lea rax, [rdx+rdx*2]
        cmp r8, r9
        je Lfall
ch_fall_e:
COLD fr_fall
        add rax, r8
Lfall:  xor rax, r9
        OUT
COLDEND fr_fall, ch_fall
        RF ch_fall
        .byte 1, 5, 2, 0,  5, 0x52,  1, 0x30
        .text
HOT ch_two                                      # a fragment of a fragment, and jumps between all three
        mov rax, rdx
        test r8, 1
        jne fr_two1
Ltwo:   add rax, 3
        OUT
HOTEND ch_two
HOT ch_loop                                     # a loop through both parts, entered at depth 56
        mov rbx, rcx
        xor eax, eax
        and edx, 15
Lloop:  add rax, r8
        dec rdx
        jns fr_loop
        OUT
HOTEND ch_loop
        .globl ch_and                           # a realigned stack across the split; the fragment uses leave
        .p2align 4
ch_and: push rbp
        mov rbp, rsp
        and rsp, -64
        sub rsp, 128
        mov [rsp+64], rdx
        mov [rsp+72], r8
        test r9, 1
        jne fr_and
        mov rax, [rsp+64]
        leave
        ret
ch_and_e:
        RF ch_and
        .byte 1, 4, 2, 5,  4, 3,  1, 0x50
        .text
HOT ch_switch                                   # case labels at the start and in the middle of the fragment
        and edx, 3
        lea r10, [rip+Lt2]
        movsxd rax, dword ptr [r10+rdx*4]
        add rax, r10
        jmp rax
1:      lea rax, [r8+r9]
        OUT
2:      mov rax, r8
        OUT
HOTEND ch_switch
        .section .rdata,"dr"
        .p2align 2
Lt2:    .long 1b-Lt2, fr_switch-Lt2, 2b-Lt2, Lswitch-Lt2
        .text
HOT ch_deep                                     # 16 links from the last fragment to the function
        mov rax, rdx
        jmp fr_d1
HOTEND ch_deep
HOT ce_eh                                       # the function has a handler
        mov rbx, r9
        mov rcx, rdx
        mov rdx, r8
        call callee
        test rbx, 1
        jne fr_eh
        OUT
HOTEND ce_eh, 3
HOT wd_sum16                                    # 16 arguments, half of them read by the fragment; a7 = 7 stops
        lea rax, [rcx+rdx*2]
        add rax, r8
        xor rax, r9
        .irp n, 4, 5, 6, 7
        add rax, [rsp+96+(\n-4)*8]
        .endr
        cmp qword ptr [rsp+120], 7
        je 1f
        jmp fr_sum16
1:      int3
HOTEND wd_sum16, 3
HOT ct_trap                                     # the fragment stops
        lea rax, [rdx+r8]
        cmp r9, 5
        jbe fr_trap
        OUT
HOTEND ct_trap

        .section .text.cold,"x"                 # behind everything else
COLD fr_ret
        imul rax, r9
        mov [rbx+8], rax
        add rax, 7
        OUT
COLDEND fr_ret, ch_ret
        .section .text.cold,"x"
COLD fr_back
        mov [rsp+32], r9
        mov rcx, rdx
        mov rdx, r8
        call callee
        mov r9, [rsp+32]
Lback2: xor rax, 0x55
        jmp Lback
COLDEND fr_back, ch_back
        .section .text.cold,"x"
COLD fr_two1
        add rax, r9
        test r8, 2
        jne fr_two2
        jmp Ltwo
COLDEND fr_two1, ch_two
        .section .text.cold,"x"
        ud2                                     # nothing leads here
COLD fr_two2
        shl rax, 2
        test r8, 4
        jne Ltwo
        OUT
COLDEND fr_two2, fr_two1
        .section .text.cold,"x"
COLD fr_loop
        xor rax, r9
        add [rbx], rax
        jmp Lloop
COLDEND fr_loop, ch_loop
        .section .text.cold,"x"
COLD fr_and
        movaps xmm0, [rsp+64]
        movaps [rsp+32], xmm0
        mov rax, [rsp+40]
        add rax, r9
        leave
        ret
COLDEND fr_and, ch_and
        .section .text.cold,"x"
COLD fr_switch
        add r8, 5
Lswitch:
        mov rax, r9
        sub rax, r8
        OUT
COLDEND fr_switch, ch_switch
        .section .text.cold,"x"
COLD fr_sum16
        .irp n, 8, 9, 10, 11, 12, 13, 14, 15
        lea rax, [rax+rax*2]
        add rax, [rsp+96+(\n-4)*8]
        .endr
        OUT
COLDEND fr_sum16, wd_sum16
        .section .text.cold,"x"
COLD fr_eh
        sub rax, rbx
        OUT
COLDEND fr_eh, ce_eh
        .section .text.cold,"x"
COLD fr_trap
        jne 1f
        int3
        GARBAGE
1:      ud2
        GARBAGE
COLDEND fr_trap, ct_trap
.macro DEEP n, next, owner
        .section .text.cold,"x"
COLD fr_d\n
        add rax, \n
        jmp fr_d\next
COLDEND fr_d\n, \owner
.endm
DEEP 1, 2, ch_deep
DEEP 2, 3, fr_d1
DEEP 3, 4, fr_d2
DEEP 4, 5, fr_d3
DEEP 5, 6, fr_d4
DEEP 6, 7, fr_d5
DEEP 7, 8, fr_d6
DEEP 8, 9, fr_d7
DEEP 9, 10, fr_d8
DEEP 10, 11, fr_d9
DEEP 11, 12, fr_d10
DEEP 12, 13, fr_d11
DEEP 13, 14, fr_d12
DEEP 14, 15, fr_d13
DEEP 15, 16, fr_d14
        .section .text.cold,"x"
COLD fr_d16
        xor rax, r8
        OUT
COLDEND fr_d16, fr_d15
        .section .text.cold,"x"
COLD fr_d17                                     # one link too many
        OUT
COLDEND fr_d17, fr_d16
        .text

# ---------------------------------------------------------------- split functions that must be refused
FUNC no_call_frag                               # a fragment is not a function
        sub rsp, 40
        call fr_ret
        add rsp, 40
        ret
END
FUNC no_tail_frag
        jmp fr_lownop
END
FUNC no_ptr_frag
        sub rsp, 40
        lea rax, [rip+fr_lownop]
        call rax
        add rsp, 40
        ret
END
FUNC no_ptr_jump
        lea rax, [rip+fr_lownop]
        jmp rax
END
HOT no_other                                    # right depth, wrong function
        mov rbx, rcx
        lea rax, [rdx+r8]
        test rdx, 1
        jne fr_ret
        OUT
HOTEND no_other
HOT no_other_mid
        mov rbx, rcx
        test rdx, 1
        jne Lback2
        OUT
HOTEND no_other_mid
HOT no_cycle1                                   # chained to itself
        test rdx, 1
        jne fr_cycle1
        OUT
HOTEND no_cycle1
COLD fr_cycle1
        OUT
COLDEND fr_cycle1, fr_cycle1
HOT no_cycle2                                   # chained to each other
        test rdx, 1
        jne fr_cycle2
        OUT
HOTEND no_cycle2
COLD fr_cycle2
        OUT
COLDEND fr_cycle2, fr_cycle3
COLD fr_cycle3
        OUT
COLDEND fr_cycle3, fr_cycle2
HOT no_missing                                  # chained to something that .pdata does not list
        test rdx, 1
        jne fr_missing
        OUT
HOTEND no_missing
COLD fr_missing
        OUT
fr_missing_e:
        RF fr_missing
        .byte 0x21, 0, 0, 0
        .rva no_missing + 1, no_missing_e, no_missing_x
        .text
HOT no_wrongend
        test rdx, 1
        jne fr_wrongend
        OUT
HOTEND no_wrongend
COLD fr_wrongend
        OUT
fr_wrongend_e:
        RF fr_wrongend
        .byte 0x21, 0, 0, 0
        .rva no_wrongend, no_wrongend_e + 1, no_wrongend_x
        .text
HOT no_both                                     # CHAININFO together with EHANDLER is not defined
        test rdx, 1
        jne fr_both
        OUT
HOTEND no_both
COLD fr_both
        OUT
COLDEND fr_both, no_both, 5
HOT no_depth                                    # comes back with another depth
        test rdx, 1
        jne fr_depth
Ldepth: OUT
HOTEND no_depth
COLD fr_depth
        sub rsp, 16
        jmp Ldepth
COLDEND fr_depth, no_depth
HOT no_ret                                      # returns with the frame still on the stack
        test rdx, 1
        jne fr_noret
        OUT
HOTEND no_ret
COLD fr_noret
        ret
COLDEND fr_noret, no_ret
        .globl no_rbp                           # the fragment replaces the frame pointer
        .p2align 4
no_rbp: push rbp
        mov rbp, rsp
        sub rsp, 32
        test rdx, 1
        jne fr_rbp
Lrbp:   leave
        ret
no_rbp_e:
        RF no_rbp
        .byte 1, 8, 3, 5,  8, 0x32,  4, 3,  1, 0x50,  0, 0
        .text
COLD fr_rbp
        mov rbp, rdx
        jmp Lrbp
COLDEND fr_rbp, no_rbp
BARE no_flags                                   # flags are not defined on the way into the fragment
        jmp fr_flags
BAREEND no_flags
COLD fr_flags
        adc rax, rdx
        ret
COLDEND fr_flags, no_flags
HOT no_runoff                                   # behind the fragment is another function
        jmp fr_runoff
HOTEND no_runoff
COLD fr_runoff
        inc rax
COLDEND fr_runoff, no_runoff
FUNC no_neighbour                               # runs into a fragment of another function
        jmp 1f
        .p2align 4, 0x90
1:      inc rax
END
COLD fr_neighbour
        ret
COLDEND fr_neighbour, ch_lownop
        .p2align 4
COLD fr_into                                    # runs into the start of its function
        inc rdx
COLDEND fr_into, no_into
        .globl no_into
no_into:
        dec r8
        jne fr_into
        ret
BAREEND no_into
