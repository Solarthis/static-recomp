/* Original Win64 x86-64 fixture for AES-NI, VAES, PCLMULQDQ, VPCLMULQDQ, and cache hints.
 * Compiled with: x86_64-w64-mingw32-gcc -c fixture_crypto.S -o build/fixture_crypto.o
 * All negative/refusal functions are prefixed bad_.
 */
.intel_syntax noprefix
.text

.macro EXPORT name
    .globl \name
    .def \name; .scl 2; .type 32; .endef
\name:
.endm

/* Helper macro: aes128 keygen round step for rcon.
 * xmm1 = current round key, xmm2 = aeskeygenassist result -> computes next round key in xmm1.
 * Clobbers xmm3. */
.macro AES128_KEYSTEP rcon
    aeskeygenassist xmm2, xmm1, \rcon
    pshufd xmm2, xmm2, 0xFF
    movdqa xmm3, xmm1
    pslldq xmm3, 4
    pxor xmm1, xmm3
    pslldq xmm3, 4
    pxor xmm1, xmm3
    pslldq xmm3, 4
    pxor xmm1, xmm3
    pxor xmm1, xmm2
.endm

/* Helper macros for AES-256 key expansion (two helpers alternating). */
.macro AES256_ASSIST_1
    pshufd xmm2, xmm2, 0xFF
    movdqa xmm4, xmm1
    pslldq xmm4, 4
    pxor xmm1, xmm4
    pslldq xmm4, 4
    pxor xmm1, xmm4
    pslldq xmm4, 4
    pxor xmm1, xmm4
    pxor xmm1, xmm2
.endm

.macro AES256_ASSIST_2
    aeskeygenassist xmm4, xmm1, 0x00
    pshufd xmm2, xmm4, 0xAA
    movdqa xmm4, xmm3
    pslldq xmm4, 4
    pxor xmm3, xmm4
    pslldq xmm4, 4
    pxor xmm3, xmm4
    pslldq xmm4, 4
    pxor xmm3, xmm4
    pxor xmm3, xmm2
.endm

/* void cr_aes128_enc_sse(const uint8_t *pt, const uint8_t *key, uint8_t *out) */
EXPORT cr_aes128_enc_sse
    movdqu xmm0, [rcx]
    movdqu xmm1, [rdx]
    pxor xmm0, xmm1
    AES128_KEYSTEP 0x01
    aesenc xmm0, xmm1
    AES128_KEYSTEP 0x02
    aesenc xmm0, xmm1
    AES128_KEYSTEP 0x04
    aesenc xmm0, xmm1
    AES128_KEYSTEP 0x08
    aesenc xmm0, xmm1
    AES128_KEYSTEP 0x10
    aesenc xmm0, xmm1
    AES128_KEYSTEP 0x20
    aesenc xmm0, xmm1
    AES128_KEYSTEP 0x40
    aesenc xmm0, xmm1
    AES128_KEYSTEP 0x80
    aesenc xmm0, xmm1
    AES128_KEYSTEP 0x1B
    aesenc xmm0, xmm1
    AES128_KEYSTEP 0x36
    aesenclast xmm0, xmm1
    movdqu [r8], xmm0
    ret

/* void cr_aes128_dec_sse(const uint8_t *ct, const uint8_t *key, uint8_t *out) */
EXPORT cr_aes128_dec_sse
    .seh_proc cr_aes128_dec_sse
    sub rsp, 184
    .seh_stackalloc 184
    .seh_endprologue
    movdqu xmm1, [rdx]
    movdqu [rsp + 0x00], xmm1
    AES128_KEYSTEP 0x01
    movdqu [rsp + 0x10], xmm1
    AES128_KEYSTEP 0x02
    movdqu [rsp + 0x20], xmm1
    AES128_KEYSTEP 0x04
    movdqu [rsp + 0x30], xmm1
    AES128_KEYSTEP 0x08
    movdqu [rsp + 0x40], xmm1
    AES128_KEYSTEP 0x10
    movdqu [rsp + 0x50], xmm1
    AES128_KEYSTEP 0x20
    movdqu [rsp + 0x60], xmm1
    AES128_KEYSTEP 0x40
    movdqu [rsp + 0x70], xmm1
    AES128_KEYSTEP 0x80
    movdqu [rsp + 0x80], xmm1
    AES128_KEYSTEP 0x1B
    movdqu [rsp + 0x90], xmm1
    AES128_KEYSTEP 0x36
    movdqu [rsp + 0xA0], xmm1

    movdqu xmm0, [rcx]
    pxor xmm0, [rsp + 0xA0]
    movdqu xmm1, [rsp + 0x90]
    aesimc xmm1, xmm1
    aesdec xmm0, xmm1
    movdqu xmm1, [rsp + 0x80]
    aesimc xmm1, xmm1
    aesdec xmm0, xmm1
    movdqu xmm1, [rsp + 0x70]
    aesimc xmm1, xmm1
    aesdec xmm0, xmm1
    movdqu xmm1, [rsp + 0x60]
    aesimc xmm1, xmm1
    aesdec xmm0, xmm1
    movdqu xmm1, [rsp + 0x50]
    aesimc xmm1, xmm1
    aesdec xmm0, xmm1
    movdqu xmm1, [rsp + 0x40]
    aesimc xmm1, xmm1
    aesdec xmm0, xmm1
    movdqu xmm1, [rsp + 0x30]
    aesimc xmm1, xmm1
    aesdec xmm0, xmm1
    movdqu xmm1, [rsp + 0x20]
    aesimc xmm1, xmm1
    aesdec xmm0, xmm1
    movdqu xmm1, [rsp + 0x10]
    aesimc xmm1, xmm1
    aesdec xmm0, xmm1
    aesdeclast xmm0, [rsp + 0x00]
    movdqu [r8], xmm0
    add rsp, 184
    ret
    .seh_endproc

/* void cr_aes256_enc_sse(const uint8_t *pt, const uint8_t *key, uint8_t *out) */
EXPORT cr_aes256_enc_sse
    movdqu xmm0, [rcx]
    movdqu xmm1, [rdx]
    movdqu xmm3, [rdx + 16]
    pxor xmm0, xmm1
    aesenc xmm0, xmm3

    aeskeygenassist xmm2, xmm3, 0x01
    AES256_ASSIST_1
    aesenc xmm0, xmm1
    AES256_ASSIST_2
    aesenc xmm0, xmm3

    aeskeygenassist xmm2, xmm3, 0x02
    AES256_ASSIST_1
    aesenc xmm0, xmm1
    AES256_ASSIST_2
    aesenc xmm0, xmm3

    aeskeygenassist xmm2, xmm3, 0x04
    AES256_ASSIST_1
    aesenc xmm0, xmm1
    AES256_ASSIST_2
    aesenc xmm0, xmm3

    aeskeygenassist xmm2, xmm3, 0x08
    AES256_ASSIST_1
    aesenc xmm0, xmm1
    AES256_ASSIST_2
    aesenc xmm0, xmm3

    aeskeygenassist xmm2, xmm3, 0x10
    AES256_ASSIST_1
    aesenc xmm0, xmm1
    AES256_ASSIST_2
    aesenc xmm0, xmm3

    aeskeygenassist xmm2, xmm3, 0x20
    AES256_ASSIST_1
    aesenc xmm0, xmm1
    AES256_ASSIST_2
    aesenc xmm0, xmm3

    aeskeygenassist xmm2, xmm3, 0x40
    AES256_ASSIST_1
    aesenclast xmm0, xmm1
    movdqu [r8], xmm0
    ret

/* void cr_aes256_dec_sse(const uint8_t *ct, const uint8_t *key, uint8_t *out) */
EXPORT cr_aes256_dec_sse
    .seh_proc cr_aes256_dec_sse
    sub rsp, 248
    .seh_stackalloc 248
    .seh_endprologue
    movdqu xmm1, [rdx]
    movdqu xmm3, [rdx + 16]
    movdqu [rsp + 0x00], xmm1
    movdqu [rsp + 0x10], xmm3

    aeskeygenassist xmm2, xmm3, 0x01
    AES256_ASSIST_1
    movdqu [rsp + 0x20], xmm1
    AES256_ASSIST_2
    movdqu [rsp + 0x30], xmm3

    aeskeygenassist xmm2, xmm3, 0x02
    AES256_ASSIST_1
    movdqu [rsp + 0x40], xmm1
    AES256_ASSIST_2
    movdqu [rsp + 0x50], xmm3

    aeskeygenassist xmm2, xmm3, 0x04
    AES256_ASSIST_1
    movdqu [rsp + 0x60], xmm1
    AES256_ASSIST_2
    movdqu [rsp + 0x70], xmm3

    aeskeygenassist xmm2, xmm3, 0x08
    AES256_ASSIST_1
    movdqu [rsp + 0x80], xmm1
    AES256_ASSIST_2
    movdqu [rsp + 0x90], xmm3

    aeskeygenassist xmm2, xmm3, 0x10
    AES256_ASSIST_1
    movdqu [rsp + 0xA0], xmm1
    AES256_ASSIST_2
    movdqu [rsp + 0xB0], xmm3

    aeskeygenassist xmm2, xmm3, 0x20
    AES256_ASSIST_1
    movdqu [rsp + 0xC0], xmm1
    AES256_ASSIST_2
    movdqu [rsp + 0xD0], xmm3

    aeskeygenassist xmm2, xmm3, 0x40
    AES256_ASSIST_1
    movdqu [rsp + 0xE0], xmm1

    movdqu xmm0, [rcx]
    pxor xmm0, [rsp + 0xE0]
    aesimc xmm1, [rsp + 0xD0]
    aesdec xmm0, xmm1
    aesimc xmm1, [rsp + 0xC0]
    aesdec xmm0, xmm1
    aesimc xmm1, [rsp + 0xB0]
    aesdec xmm0, xmm1
    aesimc xmm1, [rsp + 0xA0]
    aesdec xmm0, xmm1
    aesimc xmm1, [rsp + 0x90]
    aesdec xmm0, xmm1
    aesimc xmm1, [rsp + 0x80]
    aesdec xmm0, xmm1
    aesimc xmm1, [rsp + 0x70]
    aesdec xmm0, xmm1
    aesimc xmm1, [rsp + 0x60]
    aesdec xmm0, xmm1
    aesimc xmm1, [rsp + 0x50]
    aesdec xmm0, xmm1
    aesimc xmm1, [rsp + 0x40]
    aesdec xmm0, xmm1
    aesimc xmm1, [rsp + 0x30]
    aesdec xmm0, xmm1
    aesimc xmm1, [rsp + 0x20]
    aesdec xmm0, xmm1
    aesimc xmm1, [rsp + 0x10]
    aesdec xmm0, xmm1
    aesdeclast xmm0, [rsp + 0x00]
    movdqu [r8], xmm0
    add rsp, 248
    ret
    .seh_endproc

/* void cr_aes128_enc_mem_sse(const uint8_t *pt, const uint8_t *rk11, uint8_t *out)
 * Uses memory operands for aesenc/aesenclast (requires 16B alignment). */
EXPORT cr_aes128_enc_mem_sse
    movdqu xmm0, [rcx]
    pxor xmm0, [rdx]
    aesenc xmm0, [rdx + 0x10]
    aesenc xmm0, [rdx + 0x20]
    aesenc xmm0, [rdx + 0x30]
    aesenc xmm0, [rdx + 0x40]
    aesenc xmm0, [rdx + 0x50]
    aesenc xmm0, [rdx + 0x60]
    aesenc xmm0, [rdx + 0x70]
    aesenc xmm0, [rdx + 0x80]
    aesenc xmm0, [rdx + 0x90]
    aesenclast xmm0, [rdx + 0xA0]
    movdqu [r8], xmm0
    ret

/* void cr_aes128_dec_mem_sse(const uint8_t *ct, const uint8_t *rk11, uint8_t *out)
 * Uses memory operands for aesimc/aesdec/aesdeclast. */
EXPORT cr_aes128_dec_mem_sse
    movdqu xmm0, [rcx]
    pxor xmm0, [rdx + 0xA0]
    aesimc xmm1, [rdx + 0x90]
    aesdec xmm0, xmm1
    aesimc xmm1, [rdx + 0x80]
    aesdec xmm0, xmm1
    aesimc xmm1, [rdx + 0x70]
    aesdec xmm0, xmm1
    aesimc xmm1, [rdx + 0x60]
    aesdec xmm0, xmm1
    aesimc xmm1, [rdx + 0x50]
    aesdec xmm0, xmm1
    aesimc xmm1, [rdx + 0x40]
    aesdec xmm0, xmm1
    aesimc xmm1, [rdx + 0x30]
    aesdec xmm0, xmm1
    aesimc xmm1, [rdx + 0x20]
    aesdec xmm0, xmm1
    aesimc xmm1, [rdx + 0x10]
    aesdec xmm0, xmm1
    aesdeclast xmm0, [rdx + 0x00]
    movdqu [r8], xmm0
    ret

/* void cr_vaes128_enc_dec_round(const uint8_t *pt, const uint8_t *rk11, uint8_t *ct_out, uint8_t *pt_out)
 * Exercises VEX 128-bit vaesenc, vaesenclast, vaesimc, vaesdec, vaesdeclast, vaeskeygenassist. */
EXPORT cr_vaes128_enc_dec_round
    vmovdqu xmm0, [rcx]
    vpxor xmm0, xmm0, [rdx]
    vaesenc xmm0, xmm0, [rdx + 0x10]
    vaesenc xmm0, xmm0, [rdx + 0x20]
    vaesenc xmm0, xmm0, [rdx + 0x30]
    vaesenc xmm0, xmm0, [rdx + 0x40]
    vaesenc xmm0, xmm0, [rdx + 0x50]
    vaesenc xmm0, xmm0, [rdx + 0x60]
    vaesenc xmm0, xmm0, [rdx + 0x70]
    vaesenc xmm0, xmm0, [rdx + 0x80]
    vaesenc xmm0, xmm0, [rdx + 0x90]
    vaesenclast xmm0, xmm0, [rdx + 0xA0]
    vmovdqu [r8], xmm0

    vpxor xmm0, xmm0, [rdx + 0xA0]
    vaesimc xmm1, [rdx + 0x90]
    vaesdec xmm0, xmm0, xmm1
    vaesimc xmm1, [rdx + 0x80]
    vaesdec xmm0, xmm0, xmm1
    vaesimc xmm1, [rdx + 0x70]
    vaesdec xmm0, xmm0, xmm1
    vaesimc xmm1, [rdx + 0x60]
    vaesdec xmm0, xmm0, xmm1
    vaesimc xmm1, [rdx + 0x50]
    vaesdec xmm0, xmm0, xmm1
    vaesimc xmm1, [rdx + 0x40]
    vaesdec xmm0, xmm0, xmm1
    vaesimc xmm1, [rdx + 0x30]
    vaesdec xmm0, xmm0, xmm1
    vaesimc xmm1, [rdx + 0x20]
    vaesdec xmm0, xmm0, xmm1
    vaesimc xmm1, [rdx + 0x10]
    vaesdec xmm0, xmm0, xmm1
    vaesdeclast xmm0, xmm0, [rdx + 0x00]
    vmovdqu [r9], xmm0
    ret

/* void cr_vaeskeygen_128(const uint8_t *src, uint8_t *out)
 * Tests VEX vaeskeygenassist xmm1, xmm0, 0x1b (and memory form with rcon 0x36). */
EXPORT cr_vaeskeygen_128
    vmovdqu xmm0, [rcx]
    vaeskeygenassist xmm1, xmm0, 0x1b
    vmovdqu [rdx], xmm1
    vaeskeygenassist xmm2, [rcx], 0x36
    vmovdqu [rdx + 16], xmm2
    ret

/* void cr_aes128_enc2_vaes256(const uint8_t *pt2, const uint8_t *rk2, uint8_t *out2)
 * Raw VEX 256-bit encodings: C4 E2 7D DC/DD (vvvv=xmm0/ymm0, L=1, pp=1, mmmm=2, W=0). */
EXPORT cr_aes128_enc2_vaes256
    vmovdqu ymm0, [rcx]
    vpxor ymm0, ymm0, [rdx]
    /* vaesenc ymm0, ymm0, [rdx + 0x20 * i] = C4 E2 7D DC 42 disp8 (or 82 disp32) */
    .byte 0xC4, 0xE2, 0x7D, 0xDC, 0x42, 0x20
    .byte 0xC4, 0xE2, 0x7D, 0xDC, 0x42, 0x40
    .byte 0xC4, 0xE2, 0x7D, 0xDC, 0x42, 0x60
    .byte 0xC4, 0xE2, 0x7D, 0xDC, 0x82, 0x80, 0x00, 0x00, 0x00
    .byte 0xC4, 0xE2, 0x7D, 0xDC, 0x82, 0xA0, 0x00, 0x00, 0x00
    .byte 0xC4, 0xE2, 0x7D, 0xDC, 0x82, 0xC0, 0x00, 0x00, 0x00
    .byte 0xC4, 0xE2, 0x7D, 0xDC, 0x82, 0xE0, 0x00, 0x00, 0x00
    .byte 0xC4, 0xE2, 0x7D, 0xDC, 0x82, 0x00, 0x01, 0x00, 0x00
    /* vaesenc ymm0, ymm0, ymm1 after loading */
    vmovdqu ymm1, [rdx + 0x120]
    .byte 0xC4, 0xE2, 0x7D, 0xDC, 0xC1
    /* vaesenclast ymm0, ymm0, [rdx + 0x140] */
    .byte 0xC4, 0xE2, 0x7D, 0xDD, 0x82, 0x40, 0x01, 0x00, 0x00
    vmovdqu [r8], ymm0
    ret

/* void cr_aes128_dec2_vaes256(const uint8_t *ct2, const uint8_t *rk2_inv, uint8_t *out2)
 * Raw VEX 256-bit encodings: C4 E2 7D DE/DF. */
EXPORT cr_aes128_dec2_vaes256
    vmovdqu ymm0, [rcx]
    vpxor ymm0, ymm0, [rdx + 0x140]
    .byte 0xC4, 0xE2, 0x7D, 0xDE, 0x82, 0x20, 0x01, 0x00, 0x00
    .byte 0xC4, 0xE2, 0x7D, 0xDE, 0x82, 0x00, 0x01, 0x00, 0x00
    .byte 0xC4, 0xE2, 0x7D, 0xDE, 0x82, 0xE0, 0x00, 0x00, 0x00
    .byte 0xC4, 0xE2, 0x7D, 0xDE, 0x82, 0xC0, 0x00, 0x00, 0x00
    .byte 0xC4, 0xE2, 0x7D, 0xDE, 0x82, 0xA0, 0x00, 0x00, 0x00
    .byte 0xC4, 0xE2, 0x7D, 0xDE, 0x82, 0x80, 0x00, 0x00, 0x00
    .byte 0xC4, 0xE2, 0x7D, 0xDE, 0x42, 0x60
    .byte 0xC4, 0xE2, 0x7D, 0xDE, 0x42, 0x40
    vmovdqu ymm1, [rdx + 0x20]
    .byte 0xC4, 0xE2, 0x7D, 0xDE, 0xC1
    /* vaesdeclast ymm0, ymm0, [rdx + 0x00] */
    .byte 0xC4, 0xE2, 0x7D, 0xDF, 0x02
    vmovdqu [r8], ymm0
    ret

/* void cr_vaes_unaligned(const uint8_t *pt, const uint8_t *rk_unaligned, uint8_t *out)
 * Tests unaligned memory operands on VEX 128-bit and 256-bit vaesenc / vpclmulqdq (MUST succeed!). */
EXPORT cr_vaes_unaligned
    vmovdqu xmm0, [rcx]
    vaesenc xmm0, xmm0, [rdx]
    vmovdqu [r8], xmm0
    vmovdqu ymm1, [rcx]
    /* vaesenc ymm1, ymm1, [rdx] : vvvv=1 -> ~1=0xE -> (0xE<<3)|4|1 = 0x75 */
    .byte 0xC4, 0xE2, 0x75, 0xDC, 0x0A
    vmovdqu [r8 + 16], ymm1
    vmovdqu xmm2, [rcx]
    vpclmulqdq xmm2, xmm2, [rdx], 0x11
    vmovdqu [r8 + 48], xmm2
    vmovdqu ymm3, [rcx]
    /* vpclmulqdq ymm3, ymm3, [rdx], 0x10 : vvvv=3 -> ~3=0xC -> (0xC<<3)|4|1 = 0x65 */
    .byte 0xC4, 0xE3, 0x65, 0x44, 0x1A, 0x10
    vmovdqu [r8 + 64], ymm3
    ret

/* void cr_pclmul_all_sse(const uint8_t *a, const uint8_t *b, uint8_t *out)
 * 9 x 16B outputs: 0x00, 0x01, 0x10, 0x11, 0x22, 0x0F, 0xFE, 0xFF, mem 0x11. */
EXPORT cr_pclmul_all_sse
    movdqu xmm1, [rdx]

    movdqu xmm0, [rcx]
    pclmulqdq xmm0, xmm1, 0x00
    movdqu [r8 + 0x00], xmm0

    movdqu xmm0, [rcx]
    pclmulqdq xmm0, xmm1, 0x01
    movdqu [r8 + 0x10], xmm0

    movdqu xmm0, [rcx]
    pclmulqdq xmm0, xmm1, 0x10
    movdqu [r8 + 0x20], xmm0

    movdqu xmm0, [rcx]
    pclmulqdq xmm0, xmm1, 0x11
    movdqu [r8 + 0x30], xmm0

    movdqu xmm0, [rcx]
    pclmulqdq xmm0, xmm1, 0x22
    movdqu [r8 + 0x40], xmm0

    movdqu xmm0, [rcx]
    pclmulqdq xmm0, xmm1, 0x0F
    movdqu [r8 + 0x50], xmm0

    movdqu xmm0, [rcx]
    pclmulqdq xmm0, xmm1, 0xFE
    movdqu [r8 + 0x60], xmm0

    movdqu xmm0, [rcx]
    pclmulqdq xmm0, xmm1, 0xFF
    movdqu [r8 + 0x70], xmm0

    movdqu xmm0, [rcx]
    pclmulqdq xmm0, [rdx], 0x11
    movdqu [r8 + 0x80], xmm0
    ret

/* void cr_vpclmul128_all(const uint8_t *a, const uint8_t *b, uint8_t *out)
 * 5 x 16B outputs: 0x00, 0x01, 0x10, 0x11, 0xEF. */
EXPORT cr_vpclmul128_all
    vmovdqu xmm1, [rcx]
    vmovdqu xmm2, [rdx]
    vpclmulqdq xmm0, xmm1, xmm2, 0x00
    vmovdqu [r8 + 0x00], xmm0
    vpclmulqdq xmm0, xmm1, xmm2, 0x01
    vmovdqu [r8 + 0x10], xmm0
    vpclmulqdq xmm0, xmm1, xmm2, 0x10
    vmovdqu [r8 + 0x20], xmm0
    vpclmulqdq xmm0, xmm1, xmm2, 0x11
    vmovdqu [r8 + 0x30], xmm0
    vpclmulqdq xmm0, xmm1, xmm2, 0xEF
    vmovdqu [r8 + 0x40], xmm0
    ret

/* void cr_vpclmul256_all(const uint8_t *a2, const uint8_t *b2, uint8_t *out2)
 * 5 x 32B outputs: 0x00, 0x01, 0x10, 0x11, 0xEF (reg form + mem form for 0x11). */
EXPORT cr_vpclmul256_all
    vmovdqu ymm1, [rcx]
    vmovdqu ymm2, [rdx]
    /* vpclmulqdq ymm0, ymm1, ymm2, imm8 : C4 E3 75 44 C2 imm8 */
    .byte 0xC4, 0xE3, 0x75, 0x44, 0xC2, 0x00
    vmovdqu [r8 + 0x00], ymm0
    .byte 0xC4, 0xE3, 0x75, 0x44, 0xC2, 0x01
    vmovdqu [r8 + 0x20], ymm0
    .byte 0xC4, 0xE3, 0x75, 0x44, 0xC2, 0x10
    vmovdqu [r8 + 0x40], ymm0
    /* mem form [rdx] for 0x11 */
    .byte 0xC4, 0xE3, 0x75, 0x44, 0x02, 0x11
    vmovdqu [r8 + 0x60], ymm0
    .byte 0xC4, 0xE3, 0x75, 0x44, 0xC2, 0xEF
    vmovdqu [r8 + 0x80], ymm0
    ret

/* void cr_sse_vs_vex_upper(const uint8_t *a_ymm, const uint8_t *b_xmm, uint8_t *out_sse, uint8_t *out_vex)
 * out_sse receives 7 x 32B YMMs (legacy SSE must preserve upper 128 bits!).
 * out_vex receives 7 x 32B YMMs (VEX 128-bit must ZERO upper 128 bits!). */
EXPORT cr_sse_vs_vex_upper
    vmovdqu ymm4, [rcx]
    vmovdqu xmm5, [rdx]

    vmovdqu ymm0, ymm4
    aesenc xmm0, xmm5
    vmovdqu [r8 + 0x00], ymm0

    vmovdqu ymm0, ymm4
    aesenclast xmm0, xmm5
    vmovdqu [r8 + 0x20], ymm0

    vmovdqu ymm0, ymm4
    aesdec xmm0, xmm5
    vmovdqu [r8 + 0x40], ymm0

    vmovdqu ymm0, ymm4
    aesdeclast xmm0, xmm5
    vmovdqu [r8 + 0x60], ymm0

    vmovdqu ymm0, ymm4
    aesimc xmm0, xmm5
    vmovdqu [r8 + 0x80], ymm0

    vmovdqu ymm0, ymm4
    aeskeygenassist xmm0, xmm5, 0x1b
    vmovdqu [r8 + 0xA0], ymm0

    vmovdqu ymm0, ymm4
    pclmulqdq xmm0, xmm5, 0x10
    vmovdqu [r8 + 0xC0], ymm0

    /* Now VEX 128-bit: upper 128 MUST be zeroed in every case! */
    vmovdqu ymm0, ymm4
    vaesenc xmm0, xmm0, xmm5
    vmovdqu [r9 + 0x00], ymm0

    vmovdqu ymm0, ymm4
    vaesenclast xmm0, xmm0, xmm5
    vmovdqu [r9 + 0x20], ymm0

    vmovdqu ymm0, ymm4
    vaesdec xmm0, xmm0, xmm5
    vmovdqu [r9 + 0x40], ymm0

    vmovdqu ymm0, ymm4
    vaesdeclast xmm0, xmm0, xmm5
    vmovdqu [r9 + 0x60], ymm0

    vmovdqu ymm0, ymm4
    vaesimc xmm0, xmm5
    vmovdqu [r9 + 0x80], ymm0

    vmovdqu ymm0, ymm4
    vaeskeygenassist xmm0, xmm5, 0x1b
    vmovdqu [r9 + 0xA0], ymm0

    vmovdqu ymm0, ymm4
    vpclmulqdq xmm0, xmm0, xmm5, 0x10
    vmovdqu [r9 + 0xC0], ymm0
    ret

/* uint64_t cr_flags_preserved(uint64_t a, uint64_t b, uint64_t *mem)
 * Computes flags from (a + b) using add rax, rdx, runs EVERY crypto + cache instruction,
 * then captures CF(0), PF(2), ZF(6), SF(7), OF(11) into return bitmask. */
EXPORT cr_flags_preserved
    movdqu xmm0, [r8]
    movdqu xmm1, [r8 + 16]
    mov rax, rcx
    add al, dl
    /* Run every supported instruction while flags are live! */
    aesenc xmm0, xmm1
    aesenclast xmm0, xmm1
    aesdec xmm0, xmm1
    aesdeclast xmm0, xmm1
    aesimc xmm2, xmm1
    aeskeygenassist xmm3, xmm1, 0x04
    pclmulqdq xmm0, xmm1, 0x01
    vaesenc xmm0, xmm0, xmm1
    vaesenclast xmm0, xmm0, xmm1
    vaesdec xmm0, xmm0, xmm1
    vaesdeclast xmm0, xmm0, xmm1
    vaesimc xmm2, xmm1
    vaeskeygenassist xmm3, xmm1, 0x08
    vpclmulqdq xmm0, xmm0, xmm1, 0x10
    .byte 0xC4, 0xE2, 0x7D, 0xDC, 0xC1
    .byte 0xC4, 0xE3, 0x75, 0x44, 0xC1, 0x11
    clwb [r8]
    clflush [r8]
    clflushopt [r8]
    /* Capture flags BEFORE any flag-modifying instruction! (mov/shl/or preserve nothing -> capture all via setcc first) */
    setc r9b
    setp r10b
    setz r11b
    sets cl
    seto dl
    movzx eax, r9b
    movzx r10d, r10b
    shl r10d, 2
    or eax, r10d
    movzx r11d, r11b
    shl r11d, 6
    or eax, r11d
    movzx ecx, cl
    shl ecx, 7
    or eax, ecx
    movzx edx, dl
    shl edx, 11
    or eax, edx
    ret

/* void cr_sse_aligned_trap(const uint8_t *a, const uint8_t *b, uint8_t *out)
 * Traps at runtime when rdx is NOT 16-byte aligned. */
EXPORT cr_sse_aligned_trap
    movdqu xmm0, [rcx]
    aesenc xmm0, [rdx]
    movdqu [r8], xmm0
    ret

/* void cr_pclmul_aligned_trap(const uint8_t *a, const uint8_t *b, uint8_t *out)
 * Traps at runtime when rdx is NOT 16-byte aligned. */
EXPORT cr_pclmul_aligned_trap
    movdqu xmm0, [rcx]
    pclmulqdq xmm0, [rdx], 0x00
    movdqu [r8], xmm0
    ret

/* uint64_t cr_cache_hints(uint8_t *ptr, uint64_t a, uint64_t b) */
EXPORT cr_cache_hints
    mov rax, rdx
    add rax, r8
    clwb [rcx]
    clflush [rcx]
    clflushopt [rcx]
    clwb [rip + aligned_const]
    clflush [rip + aligned_const]
    clflushopt [rip + aligned_const]
    clwb [rsp + 8]
    ret

/* void cr_rip_rel_aligned(uint8_t *out) */
EXPORT cr_rip_rel_aligned
    movdqu xmm0, [rip + aligned_const]
    aesenc xmm0, [rip + aligned_const]
    pclmulqdq xmm0, [rip + aligned_const], 0x11
    movdqu [rcx], xmm0
    ret

/* ---------------- negative / refused functions ---------------- */
EXPORT bad_evex_vaesenc
    .byte 0x62, 0xF2, 0x75, 0x48, 0xDC, 0xC2
    ret

EXPORT bad_evex_vaesenc_256
    .byte 0x62, 0xF2, 0x75, 0x28, 0xDC, 0xC2
    ret

EXPORT bad_evex_vpclmul
    .byte 0x62, 0xF3, 0x75, 0x48, 0x44, 0xC2, 0x00
    ret

EXPORT bad_xop_prefix
    .byte 0x8F, 0x78, 0x71, 0xDC, 0xC2
    ret

EXPORT bad_66_before_vex
    .byte 0x66, 0xC4, 0xE2, 0x71, 0xDC, 0xC2
    ret

EXPORT bad_dup66_aesenc
    .byte 0x66, 0x66, 0x0F, 0x38, 0xDC, 0xC1
    ret

EXPORT bad_rex_before_66_aesenc
    .byte 0x40, 0x66, 0x0F, 0x38, 0xDC, 0xC1
    ret

EXPORT bad_seg_aesenc
    .byte 0x64, 0x66, 0x0F, 0x38, 0xDC, 0x01
    ret

EXPORT bad_67_aesenc
    .byte 0x67, 0x66, 0x0F, 0x38, 0xDC, 0x01
    ret

EXPORT bad_abs_aesenc
    .byte 0x66, 0x0F, 0x38, 0xDC, 0x04, 0x25, 0x00, 0x10, 0x00, 0x00
    ret

EXPORT bad_lock_clwb
    .byte 0xF0, 0x66, 0x0F, 0xAE, 0x31
    ret

EXPORT bad_rep_clflush
    .byte 0xF3, 0x0F, 0xAE, 0x39
    ret

EXPORT bad_seg_clwb
    .byte 0x64, 0x66, 0x0F, 0xAE, 0x31
    ret

EXPORT bad_67_clwb
    .byte 0x67, 0x66, 0x0F, 0xAE, 0x31
    ret

EXPORT bad_abs_clwb
    .byte 0x66, 0x0F, 0xAE, 0x34, 0x25, 0x00, 0x10, 0x00, 0x00
    ret

EXPORT bad_nonmem_clwb
    .byte 0x66, 0x0F, 0xAE, 0xF1
    ret

EXPORT bad_vaesimc_256
    .byte 0xC4, 0xE2, 0x7D, 0xDB, 0xC1
    ret

EXPORT bad_vaesimc_vvvv
    .byte 0xC4, 0xE2, 0x71, 0xDB, 0xC1
    ret

EXPORT bad_vaeskeygen_256
    .byte 0xC4, 0xE3, 0x7D, 0xDF, 0xC1, 0x01
    ret

EXPORT bad_rip_unaligned_aesenc
    aesenc xmm0, [rip + unaligned_const]
    ret

EXPORT bad_rip_unaligned_pclmul
    pclmulqdq xmm0, [rip + unaligned_const], 0x00
    ret

.section .rdata,"dr"
.p2align 4
aligned_const:
    .byte 0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6
    .byte 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
    .byte 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
unaligned_const = aligned_const + 1
