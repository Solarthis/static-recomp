#include <stdint.h>

#ifdef _WIN32
#define API __declspec(dllexport)
#define IMP __declspec(dllimport)
#else
#define API
#define IMP
#endif

IMP double sin(double);
IMP int toupper(int);

typedef uint64_t (*BinOp)(uint64_t, uint64_t);
typedef double (*DblOp)(double);

__attribute__((noinline)) static uint64_t op_add(uint64_t a, uint64_t b) { return a + b; }
__attribute__((noinline)) static uint64_t op_mul(uint64_t a, uint64_t b) { return a * b + 1ULL; }
__attribute__((noinline)) static uint64_t op_sub(uint64_t a, uint64_t b) { return a - b; }
__attribute__((noinline)) static uint64_t op_xor(uint64_t a, uint64_t b) { return (a ^ b) + 3ULL; }

__attribute__((noinline)) static double dop_half(double x) { return x * 0.5 + 1.0; }
__attribute__((noinline)) static double dop_sq(double x) { return x * x + 0.25; }

/* Internal helper receiving proven callback from callers. */
__attribute__((noinline)) static uint64_t apply_op(BinOp fn, uint64_t a, uint64_t b) {
    return fn(a, b) + 7ULL;
}

/* Shared internal helper called from two distinct roots. */
__attribute__((noinline)) static uint64_t apply_shared(BinOp fn, uint64_t a, uint64_t b) {
    return fn(a, b) ^ 0x55ULL;
}

/* Internal tail-call helper (indirect tail jump). */
__attribute__((noinline)) static uint64_t tail_apply(BinOp fn, uint64_t a, uint64_t b) {
    return fn(a, b);
}

/* Internal recursive helper widening fn from {op_add} to {op_add, op_xor}. */
__attribute__((noinline)) static uint64_t rec_apply(uint64_t depth, BinOp fn, uint64_t acc, uint64_t x) {
    uint64_t next = fn(acc, x);
    if (depth == 0) {
        return next;
    }
    BinOp next_fn = (depth & 1ULL) ? op_xor : fn;
    return rec_apply(depth - 1ULL, next_fn, next, x + depth);
}

/* Internal helper combining proven indirect callback + supported CRT import (sin). */
__attribute__((noinline)) static double apply_with_sin(DblOp fn, double x) {
    double s = sin(x);
    return fn(s) + 2.0;
}

/* Internal helper called from a 12-argument wide root. */
__attribute__((noinline)) static uint64_t apply_wide(
    BinOp fn, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11)
{
    uint64_t sum = a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + a10 + a11;
    return fn(sum, a11);
}

/* Internal helper receiving a mix of constant and unknown caller inputs (MUST be refused). */
__attribute__((noinline)) static uint64_t apply_mixed(BinOp fn, uint64_t a, uint64_t b) {
    return fn(a, b) + 11ULL;
}

/* ---- Positive externally callable roots ---- */
API uint64_t cc_direct_arg(uint32_t kind, uint64_t a, uint64_t b) {
    return apply_op((kind & 1u) ? op_add : op_mul, a, b);
}

API uint64_t cc_two_roots_a(uint64_t a, uint64_t b) {
    return apply_shared(op_add, a, b) + 1ULL;
}

API uint64_t cc_two_roots_b(uint64_t a, uint64_t b) {
    return apply_shared(op_sub, a, b) + 2ULL;
}

API uint64_t cc_tail_arg(uint32_t kind, uint64_t a, uint64_t b) {
    return tail_apply((kind & 1u) ? op_mul : op_sub, a, b);
}

API uint64_t cc_recurse_arg(uint64_t depth, uint64_t acc, uint64_t x) {
    return rec_apply(depth, op_add, acc, x);
}

API double cc_with_import(uint32_t kind, double x) {
    return apply_with_sin((kind & 1u) ? dop_half : dop_sq, x);
}

API uint64_t cc_wide_12(
    uint32_t kind, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11)
{
    return apply_wide((kind & 1u) ? op_add : op_xor, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11);
}

/* ---- Negative roots (MUST be refused by closed-calls planner) ---- */
API uint64_t neg_root_param(BinOp fn, uint64_t a, uint64_t b) {
    return fn(a, b);
}

API uint64_t neg_mixed_caller(uint32_t k, BinOp ext, uint64_t a, uint64_t b) {
    if (k & 1u) {
        return apply_mixed(op_add, a, b);
    }
    return apply_mixed(ext, a, b);
}

API int neg_unknown_import(int c) {
    return toupper(c);
}

/* Helper export returning raw function pointer to force apply_op exposure in widened-root test. */
API uint64_t exposed_apply_alias(BinOp fn, uint64_t a, uint64_t b) {
    return apply_op(fn, a, b);
}
