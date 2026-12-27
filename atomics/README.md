# Atomic Memory Instruction Support (`static-recomp/atomics/`)

Layers atomic memory instructions and memory fences read-only on top of
`../dispatch/dispatch.py` (`API_VERSION = "1.1"`). The previous verified v1.0
source is preserved as `atomics_v1_0.py`. Lives solely in `static-recomp/atomics/`;
zero sibling files modified.

## Reproduce

```bash
nice -n 15 ./static-recomp/atomics/run.sh
```

## Supported Forms (8 / 16 / 32 / 64-bit, Memory Operand Required for RMW)

| Mnemonic | Flags & Width Rules | ARM64 Lowering |
|---|---|---|
| `lock cmpxchg mem, reg` | Sets all 6 flags as `CMP acc, old`. On **success** (`acc == old`), `al/ax/eax/rax` is untouched — including **32-bit `CMPXCHG` preserving nonzero upper 32 bits of `RAX`** per Intel SDM / AMD64 APM. On mismatch loads `old` (8/16 keep upper bits; 32 zero-extends to 64). | `__atomic_compare_exchange_n(..., __ATOMIC_SEQ_CST)` → `casalb`/`casalh`/`casal` |
| `lock inc mem`, `lock dec mem` | **Preserves `CF`**; defines `OF, SF, ZF, AF, PF`. | `__atomic_fetch_add/sub(..., 1, __ATOMIC_SEQ_CST)` → `ldaddalb`/`ldaddalh`/`ldaddal` |
| `xchg mem, reg` / `xchg reg, mem` / `lock xchg` | Implicit `LOCK#` on x86. Preserves **all** flags & pending fused compare. 8-bit handles `ah`/`bh`/`ch`/`dh`; 16-bit preserves upper 48; 32-bit zero-extends to 64. | `__atomic_exchange_n(..., __ATOMIC_SEQ_CST)` → `swpalb`/`swpalh`/`swpal` |
| `lock xadd mem, reg` | Captures `addr` and `src` before RMW (safe for aliasing like `lock xadd [rcx], ecx`). Computes `old + src` with exact `ADD` flags (`OF, SF, ZF, AF, PF, CF`); writes `old` to `reg` (8/16 keep upper bits, incl. `ah`; 32 zero-extends to 64). | `__atomic_fetch_add(..., __ATOMIC_SEQ_CST)` → `ldaddalb`/`ldaddalh`/`ldaddal` |
| `lock add mem, reg/imm` | Exact `ADD` flags (`OF, SF, ZF, AF, PF, CF`). `imm8`/`imm32` sign-extended to operand width (verified via Capstone `op.imm`). | `__atomic_fetch_add(..., __ATOMIC_SEQ_CST)` → `ldaddal*` |
| `lock or mem, reg/imm`, `lock and mem, reg/imm` | Clears `OF=0, CF=0`; defines `SF, ZF, PF`; marks **`AF` undefined** (propagated to `linked._flag_step`). `imm8`/`imm32` sign-extended to operand width. | `__atomic_fetch_or/and(..., __ATOMIC_SEQ_CST)` → `ldsetal*`/`ldclral*` |
| `mfence`, `sfence`, `lfence` | Preserves **all** flags & pending fused compare. | `__atomic_thread_fence(__ATOMIC_SEQ_CST / RELEASE / ACQUIRE)` → `dmb ish` (adjacent fences coalesce under `-O2`) |

## Integration API (Drop-in for `static-recomp/dispatch/`)

```python
import sys
sys.path.insert(0, "static-recomp/atomics")
import atomics as at

# Strict measurement (preserves cb.CombinedAnalyzer subclassing & dispatch proofs):
reps = at.check_ranges(img, ranges)
opps = at.opportunities(img, ranges, strict=MySubAnalyzer(img))
res  = at.translate(img, exports=["f"])   # or at.build(...)
# Also exposes check, find_calls, translate_conditional, check_conditional,
# build_conditional, entry_point, set_estimates, Analyzer, ProbeAnalyzer.
```

CLI matches `dispatch.py`: `python3 static-recomp/atomics/atomics.py x.dll --check|--calls|--output out.c|--build out/app harness.c`.

## Memory Model & Limitations

- **Sequentially consistent on stable storage**: guest stack (`st->mem`) and
  sparse mutable `.data`/`.bss` 4 KiB pages (`x64_mut_ensure_page`).
- **Slice-relative page & host alignment guards**: `x64a_writable_ptr` traps at
  runtime on guest misalignment (`addr & (n - 1) != 0`), page-boundary crossing
  (`p_off + n > X64_MUT_PAGE_SIZE`), and host pointer misalignment
  (`((uintptr_t)ptr & (n - 1)) != 0`) so unaligned carved slices cannot produce
  torn/UB atomics.
- **NO guest multithreading claim**: `X64MutInstance` is single-instance-per-
  thread (`x64_mut_ensure_page` is not locked), and `IntegratedCall.buffer` is
  copied-in/copied-out scratch inside `st->mem`, NOT shared guest heap memory.
- **Fence caveat**: `lfence` emits an acquire thread fence only; x86
  speculation-serialization semantics are not modeled.
- **Explicit rejections (fail closed)**: `cmpxchg` without `lock`, `xchg reg, reg`,
  `lock` on other opcodes (`sub`/`xor`/`cmpxchg8b`/`cmpxchg16b`/etc.),
  `rep`/`repne`, segment overrides, 32-bit addr size, absolute addr, `.rdata`
  writes (`data_write`), loader/`DIR_BASERELOC` slots, unaligned RIP-relative
  targets (`misaligned_data`), and unaligned/page-crossing/OOB computed
  addresses (runtime trap).
- Native ARM64 (M5) reference only; x86-64 binaries were not executed.

## Results (`nice -n 15 ./static-recomp/atomics/run.sh`)

- **Fixture (`build/fixture_atomics.dll`)**: `36` functions, `508` instructions,
  `38` atomic/fence sites (`3` fences: `mfence`/`sfence`/`lfence`, `35` RMWs:
  `lock xadd`: 6, `xchg`: 6, `lock cmpxchg`: 5, `lock dec`: 5, `lock inc`: 5,
  `lock add`: 3, `lock and`: 2, `lock or`: 2, `lock xchg`: 1).
- **Emitted ARM64 atomics & barriers** (`objdump -d`): `ldaddal` (12),
  `ldaddalb` (4), `ldaddalh` (3), `swpal` (4), `swpalb` (2), `swpalh` (1),
  `casal` (3), `casalb` (1), `casalh` (1), `ldsetal` (2), `ldclral` (2),
  `dmb` (1, `dmb ish`).
- **Differential, flag & isolation tests**: `4,033 / 4,033` passed (`0` failed)
  under `-O2 -Wall -Wextra -Werror` **and** `4,033 / 4,033` under ASan+UBSan
  (includes explicit 32-bit `CMPXCHG` upper-`RAX` preservation on success &
  zero-extension on mismatch, `lock xadd [rcx], ecx` aliasing, `ah`, sign-extended
  `imm8`/`imm32`, and `cmp -> mfence/sfence/lfence -> setl`).
- **Verification & regression (`test_atomics.py`)**: `35 / 35` passed (`0` failed):
  `api_version == "1.1"`, `dispatch/` unmodified (rejects `fixture_atomics.dll`),
  all 6 ARM64 opcode classes (`cas`/`ldadd`/`swp`/`ldset`/`ldclr`/`dmb`), 4
  runtime traps (unaligned `cas64`/`inc32`/`xchg16`, OOB), 10 `bad_atomics.dll`
  rejections (now `bad_lock_sub` / `bad_lock_xor` instead of `add`/`xadd`),
  `AF` undefined check for `lock or`/`lock and`, page-cross & host-alignment
  guard checks, `cb.CombinedAnalyzer` subclassing/`check_ranges`/`opportunities`/`find_calls`,
  and read-only regression on `dispatch/build/clang_O1.exe` (`21` strict exports
  & identical `find_calls()` proofs).
