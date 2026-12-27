/* Valid IMAGE_TLS_DIRECTORY64 for fixture_unified.dll with cb_unified callback. */
    .section .tls,"dw"
    .p2align 4
_tls_start:
    .quad 0x554E4946544C5300
    .section .tls$ZZZ,"dw"
_tls_end:
    .data
    .globl _tls_index
    .p2align 2
_tls_index:
    .long 0
    .section .CRT$XLA,"dr"
    .p2align 3
callbacks:
    .quad cb_unified
    .quad 0
    .section .rdata,"dr"
    .p2align 3
    .globl _tls_used
_tls_used:
    .quad _tls_start, _tls_end, _tls_index, callbacks
    .long 0, 0x00500000
