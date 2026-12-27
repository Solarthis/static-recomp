# Wide Host-Call Entry ABI (`static-recomp/wide-entry/`)

Opt-in adapter on top of `../heap/heap.py` v1.0 + `../vector-extra/vector_extra.py` v1.0 providing a tested wide host-call wrapper (`IntegratedWideCall`) for `8..64` Win64 argument slots (default `32`) while keeping standard 8-argument `IntegratedCall` entries completely intact and strictly capped at `72 B`.

Lives solely inside `static-recomp/wide-entry/`; zero sibling files modified. Original source-built fixtures only; zero game/title/launcher access.

## Usage

```python
import sys
sys.path.insert(0, "static-recomp/wide-entry")
import wide_entry as we

prog = we.Program("fixture.exe", max_args=32)          # default backend: vector-extra v1.0
plan = prog.plan(["std_sum8", "wide_sum32"])
objs = prog.compile_each(plan.units.values(), "out/units")
prog.link(
    objs, "out/app",
    entries=["std_sum8"],                              # standard 8-arg IntegratedCall (<= 72 B)
    wide_entries=["std_sum8", "wide_sum32"],           # opt-in IntegratedWideCall (<= 264 B)
    c_files=["harness.c"],
    prefix="we_",                                      # generates we_<name> and we_wide_<name>
)
```

## Layout & Invariants

- `wide_arg_limit = 0x28 + (max_args - 4) * 8` (`8 -> 72 B`, `16 -> 136 B`, `32 -> 264 B`, `64 -> 520 B`).
- `entry_off_wide = ((0xef00 - wide_arg_limit - 0xc0 - 0x8) & ~0xf) + 0x8` (`0xed38` for `max_args=32`):
  - Guarantees Win64 entry stack alignment **`RSP % 16 == 8`**.
  - Reserves full **`32`-byte Win64 shadow space** at `[rsp + 0x08 .. rsp + 0x28)`.
  - Preserves at least **`192` bytes (`0xc0`) of `0xC3` canary guard** between `arg[max_args-1]` and `INTEGRATED_BUFFER` (`0x7ff00000ef00`).
- `arg[0..3]` -> `rcx, rdx, r8, r9`; `ymm[0..5]` -> `xmm/ymm 0..5`; `arg[4..N-1]` -> `[rsp + 0x28 + (k - 4) * 8]` (raw 64-bit bits).
- `max_args` and layout are hashed into `self.tag` so objects/support files built for different `max_args` cannot mix at link time.
- **Upper limit enforced at link time:** `requirements()` and `link()` follow tail-jump closures and raise `LinkError` whenever `reach > wide_arg_limit` (or `reach > 72` for standard `entries`). Excess arguments are never silently dropped.
- **Runtime traps:** `arg_count > max_args` (including `(uint32_t)-1`), `buffer_size > 4096`, `buffer == NULL` with `buffer_size > 0`, `call == NULL`, `inst == NULL` or freed `inst`, canary writes before/after `INTEGRATED_BUFFER`, and Win64 nonvolatile GPR/XMM clobbers.

## Run Tests

```bash
./static-recomp/wide-entry/run.sh
```

Latest result (`nice -n 15`, silent, single worker, original `x86_64-w64-mingw32-gcc` fixtures vs native ARM64):
- **`47 passed, 0 failed`**
  - `gcc_O2`: **`2,252 / 2,252`** checks (`250` rounds)
  - `gcc_O1`: **`902 / 902`** checks (`100` rounds)
  - `gcc_O0`: **`902 / 902`** checks (`100` rounds)
  - `gcc_O2_san` (ASan + UBSan): **`902 / 902`** checks (`100` rounds)
  - Covers `std_sum8` (both standard & wide wrappers), `wide_sum16`, `wide_sum32` (exact `264 B` boundary, `arg_count=0` and `arg_count=32`), `wide_mix16` (mixed int/double/float across regs and stack), `wide_shadow_align` (`RSP % 16 == 8` and `32`-byte shadow space across `-O0`/`-O1`/`-O2`), `wide_recurse` (16-arg recursion up to depth `19`), `wide_buffer_mix` (20-arg reg+stack pointers into `INTEGRATED_BUFFER`), `wide_tail_20` (tail-jump reach), `buffer_size=4096`, `buffer=NULL`/`buffer_size=0`, partial `arg_count=8` poison check (`0xC3C3C3C3C3C3C3C3`), standard 8-arg refusals on all 8 wide entries, `max_args=32` refusing `wide_over33`, `max_args=16` refusing `wide_tail_20`/`wide_buffer_mix`/`wide_sum32`/`wide_over33`, tag mismatch refusal, standard `heap.Program` compatibility, and all `9` runtime trap modes.

## Limits

- `HARD_MAX_ARGS = 64` (keeps guest entry offset well above half of the 64 KiB stack).
- `INTEGRATED_BUFFER_SIZE` remains `4096` bytes at `0x7ff00000ef00`.
- `max_args` changes `self.tag`, so objects compiled for `wide_entry.Program(..., max_args=N)` cannot be mixed with objects compiled for a different `max_args` or plain `heap.Program`.
- No game/title coverage measurement or linking was performed in this milestone.
