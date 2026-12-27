/* One image per CASE with a wrong callback list; the exports themselves are fine. CASE 0, 6 and 7 are valid. */
    .intel_syntax noprefix
    .text
    .p2align 4
    .seh_proc cb_ok
cb_ok:                                  /* first in .text: 0x180001000 */
    push rbx
    .seh_pushreg rbx
    sub rsp, 32
    .seh_stackalloc 32
    .seh_endprologue
    mov ebx, edx
#if CASE == 20
    cpuid
#elif CASE == 21
    call helper
#elif CASE == 22
    mov rax, qword ptr gs:[0x60]
#elif CASE == 23
    mov rax, qword ptr [rsp + 80]       /* a fifth argument, which callbacks do not have */
#elif CASE == 24
    call qword ptr [rip + pointer]
#endif
    add rsp, 32
    pop rbx
    ret
    .seh_endproc
    .p2align 4
    .seh_proc helper
helper:
    push rbx
    .seh_pushreg rbx
    .seh_endprologue
    cpuid
    pop rbx
    ret
    .seh_endproc
    .p2align 4
cb_leaf:                                /* neither .pdata nor export */
    ret
    .p2align 4
    .globl plain
plain:
    lea rax, [rcx + rdx]
    ret
    .p2align 4
    .globl uses_tls
uses_tls:
    mov rax, qword ptr gs:[0x58]
    ret
    .section .drectve,"yn"
    .ascii " /EXPORT:plain /EXPORT:uses_tls"

#if CASE == 1
    .data                               /* the list can be written */
#elif CASE == 8
    .section .cbs,"dr"                  /* the list ends with its section */
#else
    .section .CRT$XLA,"dr"
#endif
    .p2align 3
callbacks:
#if CASE == 2
    .quad 0x180001000                   /* the right address, not relocated */
#elif CASE == 3
    .quad cb_ok + 1                     /* inside a function */
#elif CASE == 4
    .quad _tls_used                     /* data */
#elif CASE == 5
    .quad cb_ok + 0x10000000            /* outside the image */
#elif CASE == 6
    .rept 64
    .quad cb_ok
    .endr
#elif CASE == 7
    .quad cb_ok, plain, cb_ok           /* an export without .pdata, and a repeated entry */
#elif CASE == 8
    .quad cb_ok, cb_ok
#elif CASE == 9
    .rept 65
    .quad cb_ok
    .endr
#elif CASE == 10
    .quad cb_leaf
#elif CASE == 11
    .quad cb_ok, cb_ok + 4              /* the second entry counts as much as the first */
#elif CASE == 12
    .quad cb_ok - 0x10000000            /* below the image */
#else
    .quad cb_ok
#endif
#if CASE != 8
    .quad 0
#endif
    .data
    .p2align 3
pointer: .quad 0
_tls_index: .long 0
    .section .tls,"dw"
_tls_start: .quad 1
_tls_end:
    .section .rdata,"dr"
    .p2align 3
    .globl _tls_used
_tls_used:
    .quad _tls_start, _tls_end, _tls_index, callbacks
    .long 0, 0
