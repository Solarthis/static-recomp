/* The TLS directory a C runtime would supply. CALLBACKS: the list as .quad operands. _tls_index holds the value linkers
 * leave before loading and shares its page with a writable variable. */
#ifndef ZERO_FILL
#define ZERO_FILL 0
#endif
    .section .tls,"dw"
    .p2align 4
_tls_start:
    .quad 0x5441545344415453
    .section .tls$ZZZ,"dw"
_tls_end:
    .data
    .globl _tls_index
    .p2align 2
_tls_index: .long 0xFFFFFFFF
    .globl beside_index
beside_index: .long 0x77
    .section .CRT$XLA,"dr"
    .p2align 3
callbacks:
#ifdef CALLBACKS
    .quad CALLBACKS
#endif
    .quad 0
    .section .rdata,"dr"
    .p2align 3
    .globl _tls_used
_tls_used:
    .quad _tls_start, _tls_end, _tls_index, callbacks
    .long ZERO_FILL, 0x00500000
