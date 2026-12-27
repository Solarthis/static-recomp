# Conservative Opaque Code-Label Value Support (`static-recomp/address-values/`)

Layers a strict, intraprocedural CFG fixed-point use proof for `code_address`
(`lea r64, [rip + disp]` targeting non-`.pdata` executable addresses) read-only
on top of frozen `../vector-extra/vector_extra.py`. Compatible with
`../modules`, `../imports`, `dispatch`/scanner APIs, and `cb.CombinedAnalyzer`
subclassing. Lives solely in `static-recomp/address-values/`; zero sibling files
modified.

## Reproduce

```bash
nice -n 15 ./static-recomp/address-values/run.sh
```

## Proven Use Rules (v1.1 — 3-State Forward Lattice: `CLEAN`, `CODE`, `MAYBE`)

Candidate `lea r64, [rip + disp]` (pure 64-bit non-`rsp`, no index/segment/`0x67`/
`DIR_BASERELOC`, target inside an executable PE section) is allowed **only** when
every reachable use inside the function satisfies:
- **Exact CFG & reachability**: successor map uses exact fallthrough
  (`rva + insn.size`), handles `fn.switches` and `fn.pointer_tails`, refuses
  incomplete control flow or unproven indirect jumps, starts strictly at
  `fn.rva`, and rejects any candidate not reached in `visited`.
- **Equality / ordering comparison**: 64-bit `cmp`/`test` against another 64-bit
  GPR or immediate `0` (flags only; never escapes).
- **Relocation-invariant pointer difference**: 64-bit `sub r_a, r_b` where
  **both** operands are strictly proven `CODE` in this image (or self-sub
  `sub r, r`) → yields pure `CLEAN` integer offset.
- **Pure 64-bit copy / select**: `mov` / `cmov*` propagating lattice state.
- **Full overwrite / self-cancel**: `xor r, r` (`>= 32`-bit), `mov`/`lea`
  (`>= 32`-bit), `pop` (`64`-bit only), or compiler-emitted
  `setcc r8b; movzx r32/r64, r8b` (same base GPR, exact unbranched fallthrough,
  excludes `ah`/`bh`/`ch`/`dh`).
- **Implicit GPR defense**: catch-all instructions query Capstone
  `insn.regs_access()` (failing closed if it raises) unioned with explicit
  operands and a defense-in-depth implicit-GPR table (`mul`/`imul`/`div`/`idiv`,
  `cmpxchg`/`8b`/`16b`, `cbw`/`cwde`/`cdqe`/`cwd`/`cdq`/`cqo`, `cpuid`,
  `rdtsc`/`rdtscp`, `xlat`/`xlatb`, string ops).
- **Win64 ABI exits**: at `ret`, `rax` and all nonvolatile GPRs
  (`rbx, rbp, rsi, rdi, r12..r15`) must be `CLEAN`. At `call`, tail `jmp`,
  switch/pointer-tail external exits, and conditional external `jcc`, **all 16
  GPRs** must be `CLEAN`.
- **No callable-entry widening**: target RVAs are **never** added to
  `fn.function_addresses` or accepted callable entry sets.

## Still Strictly Refused (Fail Closed)

- Reading code bytes (`mov eax, [rip + label]`) or dereferencing/indexing via a code value.
- Indirect `call` / `jmp` through a code value, or incomplete/unproven CFG edges.
- Escapes: returning in `rax`, storing to memory, `push`, live across `call`,
  tail `jmp`, or conditional external `jcc`.
- Implicit consumers of tainted GPRs (`mul`, `cdq`, `lock cmpxchg`, `shl ..., cl`, etc.).
- Arbitrary arithmetic (`add`, `sub code, clean`, `sub maybe, code`, shifts, `and`, `or`, non-self `xor`).
- Partial-width reads or writes of tainted 64-bit GPRs (`test al, 1`, `lea ax, ...`,
  `pop ax`, standalone `setcc` into tainted reg).
- Comparing a code value against a non-zero immediate.
- Unreachable candidates, non-`lea` `code_address` issues, `DIR_BASERELOC`.

## Integration API

```python
import sys
sys.path.insert(0, "static-recomp/address-values")
import address_values as av   # API_VERSION = "1.1"

# Drop-in backend for modules.Program, imports.Program, and scanners:
prog = md.Program("x.dll", backend="static-recomp/address-values/address_values.py")
iprog = imp.Program("x.dll", backend="static-recomp/address-values/address_values.py")
```

## Results (`nice -n 15 ./static-recomp/address-values/run.sh`)

- **Positive assembly fixture (`build/fixture_addr.dll`)**: 10 exports
  referencing 3 unexported non-`.pdata` local code labels (`local_label_a/b/c`):
  - Frozen `vector-extra/` refuses with `code_address`.
  - `address_values.py` accepts all 10 exports without widening `function_addresses`.
- **Positive compiler-built C fixture (`fixture_c_addr.c` → `build/fixture_c_addr.dll`)**:
  GCC computed-goto labels-as-values (`c_label_diff`, `c_label_cmp`):
  - Frozen `vector-extra/` refuses with `code_address`.
  - `address_values.py` v1.1 accepts and translates both exports (including
    real GCC `cmovne` + `cmp` + `sete al; movzx eax, al`).
- **Differential native ARM64 tests (`-O2 -Wall -Wextra -Werror`)**: `15 / 15`
  passed (`0` failed) — covers equality, ordering, `b-a` diff, non-null, self-sub,
  `cmov` select+diff, branch-join copy+diff, `cmp` against parameter, and mixed
  `vpsignb` + diff.
- **ASan + UBSan**: `15 / 15` passed (`0` failed).
- **Verification & regressions (`test_address_values.py`)**: `39 / 39` passed (`0` failed):
  - All `21` negative exports in `bad_addr.dll` refused with `code_address`
    (`bad_add_label`, `bad_call_label`, `bad_cmp_nonzero_imm`,
    `bad_cond_ext_exit`, `bad_deref_label`, `bad_implicit_cdq`,
    `bad_implicit_cl_shift`, `bad_implicit_cmpxchg`, `bad_implicit_mul`,
    `bad_jmp_label`, `bad_live_across_call`, `bad_partial_lea16`,
    `bad_partial_pop16`, `bad_partial_slice`, `bad_push_label`,
    `bad_read_code_bytes`, `bad_return_label`, `bad_setcc_alone`,
    `bad_store_label`, `bad_sub_clean`, `bad_sub_maybe`).
  - Synthetic unreachable candidate (`0x9999`) rejected by `_prove_code_values`.
  - `modules.Program` & `imports.Program` both compile, link, and pass all 15 checks.
  - Read-only regressions on frozen `vector-extra/` (`39` ops) and `atomics/` (`38` ops).

## Limitations & Unresolved Concerns

- Comparing a code value against an external `CLEAN` parameter assumes the image
  is mapped at its preferred `image_base` (same assumption as `dispatch.py`).
- Intraprocedural only: code values live across `call` / tail `jmp` /
  conditional external `jcc` or spilled to stack/memory are conservatively refused.
  Checking all 16 GPRs at conditional external `jcc` is slightly stricter than
  needed when the callee ignores scratch registers, which is sound.
- Dedicated handlers (`cmp`/`test`/`sub`/`xor`/`mov`/`cmov*`/`lea`/`setcc`/
  `push`/`pop`) rely on explicit operands directly rather than calling
  `regs_access()`; those mnemonics have no hidden GPR reads/writes, and every
  other mnemonic falls through to `_all_gpr_access()`.
- `is_full_setcc_movzx` relies on exact `branch_targets` from `fn.insns` (any
  incomplete indirect branch already aborts CFG construction beforehand).
- `fixture_c_addr.c` is verified for refusal/acceptance/translation (2 entries);
  only `fixture_addr.dll` is executed differentially on M5 ARM64.
- In `fixture_c_addr.c`, GCC folded `lbl_a`/`lbl_b` together because there is no
  memory barrier between them, so `c_label_diff` exercises `lea`+`sub` with a branch.
- All-or-nothing per function: if any candidate `lea` in a function fails the use
  proof, candidates in that function stay refused with diagnostic detail.
- Original local fixtures executed on ARM64 M5 only (no x86-64 execution).
