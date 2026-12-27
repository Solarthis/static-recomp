/* Self-contained original Win64 GAS fixture for synthetic FH4 (__CxxFrameHandler4) cleanup validation.
 * NOTE: The FH4 metadata tables (FuncInfo4, UWMap4, IPtoStateMap4) live in reserved immutable .rdata
 * slots and are populated by test_eh4_model.py using eh4_model.encode_unsigned() per Microsoft ehdata4_export.h.
 * All validation using this fixture is SYNTHETIC metadata validation (no MSVC compiler on host).
 */
.intel_syntax noprefix
.text

.macro EXPORT name
    .globl \name
    .def \name; .scl 2; .type 32; .endef
\name:
.endm

/* Standalone import thunks (FF 25 rip-rel) so EhIndex.handler_name sees exact DLL!name */
EXPORT __fh4_handler_thunk
    jmp qword ptr [rip + __imp___CxxFrameHandler4]

EXPORT __throw_thunk
    jmp qword ptr [rip + __imp__CxxThrowException]

.macro EXPORT_DATA name
    .globl \name
    .def \name; .scl 2; .endef
\name:
.endm

/* Helper: void record_event(uint32_t *log, uint32_t tag)
 * log[0] is count; appends tag to log[1 + count] and increments log[0]. */
EXPORT record_event
    .seh_proc record_event
    .seh_endprologue
    mov eax, dword ptr [rcx]
    mov dword ptr [rcx + rax*4 + 4], edx
    inc eax
    mov dword ptr [rcx], eax
    ret
    .seh_endproc

/* DtorWithObj target: rcx = &{ uint64_t log_ptr; uint32_t tag; uint32_t pad; } */
EXPORT dtor_obj_a
    .seh_proc dtor_obj_a
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    mov edx, dword ptr [rcx + 8]
    mov rcx, qword ptr [rcx]
    call record_event
    add rsp, 40
    ret
    .seh_endproc

/* DtorWithPtrToObj target: rcx = &{ uint64_t log_ptr; uint32_t tag; uint32_t pad; } */
EXPORT dtor_ptr_b
    .seh_proc dtor_ptr_b
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    mov edx, dword ptr [rcx + 8]
    mov rcx, qword ptr [rcx]
    call record_event
    add rsp, 40
    ret
    .seh_endproc

/* RVA cleanup funclet: rdx = establisher frame; reads { uint64_t log_ptr; uint32_t tag; } at [rdx + 0x48] */
EXPORT cleanup_rva_c
    .seh_proc cleanup_rva_c
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    mov rcx, qword ptr [rdx + 0x48]
    mov edx, dword ptr [rdx + 0x50]
    call record_event
    add rsp, 40
    ret
    .seh_endproc

/* Cleanup funclet that throws inside a cleanup -> must trigger std::terminate trap! */
EXPORT cleanup_throws
    .seh_proc cleanup_throws
    sub rsp, 56
    .seh_stackalloc 56
    .seh_endprologue
    mov dword ptr [rsp + 32], 0x99
    lea rcx, [rsp + 32]
    lea rdx, [rip + synth_throw_info]
    call __throw_thunk
    int3
    .seh_endproc

/* Helper that throws an int value passed in ecx */
EXPORT do_throw_int
    .seh_proc do_throw_int
    sub rsp, 56
    .seh_stackalloc 56
    .seh_endprologue
    mov dword ptr [rsp + 32], ecx
    lea rcx, [rsp + 32]
    lea rdx, [rip + synth_throw_info]
    call __throw_thunk
    int3
    .seh_endproc

/* int fh4_demo(uint32_t *log, uint32_t do_throw)
 * Frame layout (fixed depth = 0x68 = 104, +8 entry = 112 -> 16B aligned):
 *   [rsp + 0x20]: obj_a { log_ptr (8), tag=0x101 (4), pad (4) }    -> DtorWithObj(0x20)
 *   [rsp + 0x30]: ptr_b (8) -> &obj_b                              -> DtorWithPtrToObj(0x30)
 *   [rsp + 0x38]: obj_b { log_ptr (8), tag=0x202 (4), pad (4) }
 *   [rsp + 0x48]: obj_c { log_ptr (8), tag=0x303 (4), pad (4) }    -> RVA cleanup_rva_c
 *   [rsp + 0x58]: thrown int temp (4)
 */
EXPORT fh4_demo
    .seh_proc fh4_demo
    .seh_handler __fh4_handler_thunk, @unwind
    sub rsp, 0x68
    .seh_stackalloc 0x68
    .seh_endprologue
    /* State 0 (NoUW) */
    mov qword ptr [rsp + 0x20], rcx
    mov dword ptr [rsp + 0x28], 0x101
    /* State 1 (DtorWithObj 0x20) */
    lea rax, [rsp + 0x38]
    mov qword ptr [rsp + 0x30], rax
    mov qword ptr [rsp + 0x38], rcx
    mov dword ptr [rsp + 0x40], 0x202
    /* State 2 (DtorWithPtrToObj 0x30) */
    mov qword ptr [rsp + 0x48], rcx
    mov dword ptr [rsp + 0x50], 0x303
    /* State 3 (RVA cleanup_rva_c) */
    EXPORT_DATA fh4_demo_state0_ip
    nop
    EXPORT_DATA fh4_demo_state3_ip
    test edx, edx
    jz .Lno_throw
    mov ecx, 0x42
    call do_throw_int
    EXPORT_DATA fh4_demo_after_call
    int3
.Lno_throw:
    mov eax, 0x1234
    add rsp, 0x68
    ret
    .seh_handlerdata
    .long 0x00000000    /* patched by test_eh4_model.py to point to synth_fi4_demo in .rdata */
    .text
    .seh_endproc

/* void fh4_null_ptr_dtor(uint32_t *log) -> sets ptr slot at [rsp+0x20] to NULL and throws */
EXPORT fh4_null_ptr_dtor
    .seh_proc fh4_null_ptr_dtor
    .seh_handler __fh4_handler_thunk, @unwind
    sub rsp, 0x38
    .seh_stackalloc 0x38
    .seh_endprologue
    mov qword ptr [rsp + 0x20], 0
    EXPORT_DATA fh4_null_ip
    mov ecx, 7
    call do_throw_int
    EXPORT_DATA fh4_null_after_call
    int3
    .seh_handlerdata
    .long 0x00000000    /* patched by test_eh4_model.py to point to synth_fi4_null in .rdata */
    .text
    .seh_endproc

/* void fh4_throw_in_cleanup(uint32_t *log) -> throws into cleanup_throws -> std::terminate */
EXPORT fh4_throw_in_cleanup
    .seh_proc fh4_throw_in_cleanup
    .seh_handler __fh4_handler_thunk, @unwind
    sub rsp, 0x38
    .seh_stackalloc 0x38
    .seh_endprologue
    EXPORT_DATA fh4_tinc_ip
    mov ecx, 9
    call do_throw_int
    EXPORT_DATA fh4_tinc_after_call
    int3
    .seh_handlerdata
    .long 0x00000000    /* patched by test_eh4_model.py to point to synth_fi4_tinc in .rdata */
    .text
    .seh_endproc

/* int fh4_noexcept_callee(uint32_t *log, uint32_t mode)
 * FH4 noexcept function WITHOUT an unwind map (NoExcept=1, UnwindMap=0, EHs=1).
 *   mode == 0: returns 0x5566 normally
 *   mode == 1: throws directly via do_throw_int(0x77) -> must terminate at noexcept boundary
 *   mode == 2: calls fh4_demo(log, 1) (nested callee with FH4 cleanups) -> must terminate at noexcept boundary */
EXPORT fh4_noexcept_callee
    .seh_proc fh4_noexcept_callee
    .seh_handler __fh4_handler_thunk, @unwind
    sub rsp, 0x38
    .seh_stackalloc 0x38
    .seh_endprologue
    EXPORT_DATA fh4_ne_ip
    cmp edx, 1
    je .Lne_direct
    cmp edx, 2
    je .Lne_nested
    mov eax, 0x5566
    add rsp, 0x38
    ret
.Lne_direct:
    mov ecx, 0x77
    call do_throw_int
    int3
.Lne_nested:
    mov edx, 1
    call fh4_demo
    int3
    .seh_handlerdata
    .long 0x00000000    /* patched by test_eh4_model.py to point to synth_fi4_ne in .rdata */
    .text
    .seh_endproc

/* int fh4_outer_calls_noexcept(uint32_t *log, uint32_t mode)
 * Outer FH4 function with RVA cleanup (tag 0x909) calling fh4_noexcept_callee.
 * On mode != 0, fh4_noexcept_callee MUST terminate BEFORE outer cleanup 0x909 or host catch runs! */
EXPORT fh4_outer_calls_noexcept
    .seh_proc fh4_outer_calls_noexcept
    .seh_handler __fh4_handler_thunk, @unwind
    sub rsp, 0x68
    .seh_stackalloc 0x68
    .seh_endprologue
    mov qword ptr [rsp + 0x48], rcx
    mov dword ptr [rsp + 0x50], 0x909
    EXPORT_DATA fh4_outer_ip
    call fh4_noexcept_callee
    EXPORT_DATA fh4_outer_after_call
    add rsp, 0x68
    ret
    .seh_handlerdata
    .long 0x00000000    /* patched by test_eh4_model.py to point to synth_fi4_outer in .rdata */
    .text
    .seh_endproc

/* Synthetic FH4 metadata pool in immutable .rdata (384 zero bytes, patched in Python before translation) */
.section .rdata,"dr"
.p2align 4
EXPORT_DATA synth_fh4_pool
    .space 384, 0

/* Synthetic MSVC ThrowInfo for `int` (".H", 4 bytes, no dtor, no copy ctor) */
.p2align 4
.globl synth_throw_info
synth_throw_info:
    .long 0                         /* attributes */
    .long 0                         /* pmfnUnwind (0 = no dtor) */
    .long 0                         /* pForwardCompat */
    .rva  synth_catchable_array     /* pCatchableTypeArray */

.p2align 4
synth_catchable_array:
    .long 1                         /* nCatchableTypes */
    .rva  synth_catchable_int

.p2align 4
synth_catchable_int:
    .long 0                         /* properties */
    .rva  synth_type_desc_int       /* pType */
    .long 0                         /* mdisp */
    .long -1                        /* pdisp */
    .long 0                         /* vdisp */
    .long 4                         /* sizeOrOffset */
    .long 0                         /* copyFunction (0 = none) */

.p2align 4
synth_type_desc_int:
    .quad 0                         /* pVFTable */
    .quad 0                         /* spare */
    .asciz ".H"
