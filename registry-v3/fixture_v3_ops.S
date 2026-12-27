# Assembly part of fixture_v3.dll: leaves without .pdata, split functions with hand-written unwind data, the TLS directory, and
# functions that must be refused. Models are in ref_v3.cpp.
        .intel_syntax noprefix
        .text
.macro BARE name                                        # no .pdata, 16-byte aligned behind int3
        .p2align 4, 0xCC
        .globl \name
\name:
.endm
BARE v3_leaf_method
        mov rax, rcx
        pext r9, rdx, r8
        xor rax, r9
        add rax, r8
        ret
BARE v3_leaf_cb
        lea rax, [rcx+rdx*4+0x21]
        xor rax, rdx
        ret
BARE v3_leaf_cb2
        mov rax, rcx
        shrd rax, rdx, 9
        add rax, rdx
        ret
BARE v3_leaf_check                                      # a leaf only with trap_insns
        mov eax, ecx
        and eax, 63
        cmp eax, 13
        je 1f
        lea rax, [rcx+rdx]
        ret
1:      ud2
BARE v3_leaf_tid
        mov rax, qword ptr gs:[0x48]
        ret
        .p2align 4, 0xCC

.macro RF name                                          # one .pdata entry
        .section .pdata,"dr"
        .p2align 2
        .rva \name, \name\()_e, \name\()_x
        .section .xdata,"dr"
        .p2align 2
\name\()_x:
.endm
.macro COLD name                                        # a CHAININFO fragment, away from its function
        .section .text$zz,"xr"
\name:
.endm
.macro COLDEND name, owner
\name\()_e:
        RF \name
        .byte 0x21, 0, 0, 0
        .rva \owner, \owner\()_e, \owner\()_x
        .text
.endm

        .p2align 4, 0xCC
        .globl v3_isa
        .seh_proc v3_isa
v3_isa: push rbx
        .seh_pushreg rbx
        .seh_endprologue
        mov r9, rcx
        mov r10, rdx
        xor eax, eax                                    # CF = OF = 0
        adcx r9, rdx
        adox r10, r9
        xchg r9, r10
        pext r11, r9, r10
        prefetchnta [r8]
        mov rax, [r8]
        mov rdx, [r8+8]
        mov rbx, r9
        mov rcx, r11
        lock cmpxchg16b xmmword ptr [r8]
        setz al
        movzx eax, al
        lzcnt r9, r9
        add rax, r9
        xor rax, r10
        pop rbx
        ret
        .seh_endproc

        .p2align 4, 0xCC
        .globl v3_split                                 # push rbx; sub rsp, 48
v3_split:
        push rbx
        sub rsp, 48
        mov rbx, rcx
        lea rax, [rdx+r8*2]
        test r9, 1
        jne v3_split_1
        xor rax, r9
Lback:  add [rbx+8], rax
        add rsp, 48
        pop rbx
        ret
v3_split_e:
        RF v3_split
        .byte 1, 5, 2, 0,  5, 0x52,  1, 0x30
        .text
COLD v3_split_1                                         # calls a leaf, then returns or jumps back
        mov [rsp+32], rax
        mov rcx, rax
        call v3_leaf_cb
        xor rax, [rsp+32]
        test al, 2
        jne Lback
        mov [rbx+16], rax
        add rsp, 48
        pop rbx
        ret
COLDEND v3_split_1, v3_split

        .p2align 4, 0xCC
        .globl v3_split_all                             # rbp frame, realigned, handler, traps in the second fragment
v3_split_all:
        push rbp
        push rbx
        sub rsp, 88
        lea rbp, [rsp+80]
        and rsp, -32
        mov rbx, rcx
        vmovdqu ymm0, [rcx]
        vmovdqa [rsp+32], ymm0
        lea rax, [rdx+r8]
        cmp r9b, 200
        ja v3_split_all_1
Lall:   add rax, [rsp+40]
        vzeroupper
        lea rsp, [rbp+8]
        pop rbx
        pop rbp
        ret
v3_split_all_e:
        RF v3_split_all
        .byte 1 | 3 << 3, 6, 3, 0,  6, 0xA2,  2, 0x30,  1, 0x50,  0, 0
        .rva v3_handler
        .long 0
        .text
COLD v3_split_all_1
        cmp r9b, 220
        ja v3_split_all_2
        xor [rbx+24], rax
        jmp Lall
COLDEND v3_split_all_1, v3_split_all
COLD v3_split_all_2                                     # chained to the first fragment
        cmp r9b, 240
        jae 1f
        imul rax, r9
        jmp Lall
1:      jne 2f
        ud2
        .byte 0x06, 0x0e
2:      int3
        .byte 0xff, 0xff
COLDEND v3_split_all_2, v3_split_all_1

        .p2align 4, 0xCC
        .globl v3_handler
        .seh_proc v3_handler
v3_handler:                                             # must never run
        .seh_endprologue
        mov eax, 1
        ret
        .seh_endproc
        .p2align 4, 0xCC
        .globl v3_call_any
        .seh_proc v3_call_any
v3_call_any:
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
        .globl v3_idle                                  # nothing takes its address
        .seh_proc v3_idle
v3_idle:
        .seh_endprologue
        lea rax, [rcx+rdx+19]
        ret
        .seh_endproc

        .p2align 4, 0xCC
        .globl __chkstk                                 # the probe that frame-stack knows, byte by byte
__chkstk:
        .byte 0x48,0x83,0xec,0x10, 0x4c,0x89,0x14,0x24, 0x4c,0x89,0x5c,0x24,0x08, 0x4d,0x33,0xdb, 0x4c,0x8d,0x54,0x24,0x18
        .byte 0x4c,0x2b,0xd0, 0x4d,0x0f,0x42,0xd3, 0x65,0x4c,0x8b,0x1c,0x25,0x10,0,0,0, 0x4d,0x3b,0xd3, 0x73,0x16
        .byte 0x66,0x41,0x81,0xe2,0x00,0xf0, 0x4d,0x8d,0x9b,0x00,0xf0,0xff,0xff, 0x41,0xc6,0x03,0x00, 0x4d,0x3b,0xd3, 0x75,0xf0
        .byte 0x4c,0x8b,0x14,0x24, 0x4c,0x8b,0x5c,0x24,0x08, 0x48,0x83,0xc4,0x10, 0xc3

# ---- only with an extra ISA layer: u64 f(u64 *m, u64 a, u64 b, u64 c)
.macro FUNC name
        .p2align 4, 0xCC
        .globl \name
        .seh_proc \name
\name:
        .seh_endprologue
.endm
.macro AES
        movdqu xmm0, [rcx]
        movdqu xmm1, [rcx+16]
        movq xmm2, r8
        aesenc xmm0, xmm1
        aesenclast xmm0, xmm2
        pclmulqdq xmm1, xmm0, 0x10
        pxor xmm0, xmm1
        movdqu [rcx+32], xmm0
        movq rax, xmm0
        add rax, rdx
        jc 1f                                           # flags of the add
        xor rax, r9
1:
.endm
FUNC v3_aes
        AES
        ret
        .seh_endproc
FUNC v3_aes_flush
        AES
        clwb [rcx+32]
        clflushopt [rcx]
        ret
        .seh_endproc
FUNC v3_crc                                             # for demo_isa.py
        mov rax, rdx
        crc32 rax, r8
        cmp r9, 7
        crc32 rax, r9
        jne 1f
        inc rax
1:      ret
        .seh_endproc

# ---- refused with every option
FUNC v3_bad_peb
        mov rax, qword ptr gs:[0x60]
        ret
        .seh_endproc
FUNC v3_bad_first                                       # may be padding
        int3
        ret
        .seh_endproc
FUNC v3_bad_prefix
        test rcx, rcx
        jne 1f
        ret
1:      .byte 0xF3, 0xCC
        .seh_endproc
FUNC v3_fragment_address                                # a number, until something in the program calls addresses
        lea rax, [rip+v3_split_1]
        ret
        .seh_endproc
FUNC v3_bad_foreign                                     # a jump into the fragment of another function
        jmp v3_split_1
        .seh_endproc
        .p2align 4, 0xCC
        .globl v3_bad_unwind                            # EHANDLER, but unwind version 5
v3_bad_unwind:
        lea rax, [rcx+1]
        ret
v3_bad_unwind_e:
        RF v3_bad_unwind
        .byte 5 | 1 << 3, 0, 0, 0
        .rva v3_handler
        .long 0
        .text
        .p2align 4, 0xCC
        .globl v3_bad_hidden                            # jmp rax next to a fragment that nothing explains: maybe a switch
v3_bad_hidden:
        mov rax, rcx
        jmp rax
v3_bad_hidden_e:
        RF v3_bad_hidden
        .byte 1, 0, 0, 0
        .text
COLD v3_bad_hidden_1
        mov eax, 3
        ret
COLDEND v3_bad_hidden_1, v3_bad_hidden
FUNC v3_tail_any                                        # the same without a fragment is a dispatched tail call
        mov rax, rcx
        jmp rax
        .seh_endproc

# ---- TLS directory
        .section .tls,"dw"
        .p2align 4
tls_start:
        .quad 0x3356
        .section .tls$ZZZ,"dw"
tls_end:
        .data
        .globl _tls_index
        .p2align 2
_tls_index:
        .long 0
        .section .rdata,"dr"
        .p2align 3
callbacks:
        .quad v3_callback, 0
        .globl _tls_used
_tls_used:
        .quad tls_start, tls_end, _tls_index, callbacks
        .long 0, 0x00500000
