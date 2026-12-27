# Bounded x86-64 → ARM64 Static Recompilation Pilot

Offline proof of concept that decodes real x86-64 machine code (compiled from
original small integer C functions with Apple Clang `-target x86_64-apple-darwin`)
using Capstone 5.0.7, lifts supported instructions to self-contained C11 with
explicit register/flag/bounded-stack state, compiles to native `arm64` Mach-O,
and differentially verifies output against native reference functions.

All files live inside `static-recomp/pilot/`. No game code, external binaries,
user data, or other workspace directories are used or modified.

## Environment & Tools Used

- Host: Apple Silicon Mac (M5, `arm64-apple-darwin27.3.0`)
- Compiler: Apple `clang` 21.0.0 (`-target x86_64-apple-darwin` for input, `-arch arm64` for output)
- Decoder: Python 3.9.6 + `capstone` 5.0.7 (`CS_ARCH_X86`, `CS_MODE_64`, Intel syntax, detail mode)
- Mach-O parser: Pure Python `struct` (`MH_MAGIC_64`, `CPU_TYPE_X86_64`, `MH_OBJECT`, `LC_SEGMENT_64`, `LC_SYMTAB`, `__TEXT,__text` relocations)

## Exact Reproducible Commands

```bash
cd static-recomp/pilot
./run_pilot.sh
```

Individual steps inside `run_pilot.sh`:

```bash
# 1. Compile original integer test functions to x86-64 Mach-O object
clang -target x86_64-apple-darwin -march=x86-64 -O2 \
  -fno-asynchronous-unwind-tables -fno-stack-protector -mno-red-zone \
  -fno-vectorize -fno-slp-vectorize \
  -c test_funcs.c -o build/test_funcs_x86_64.o

# 2. Probe instruction coverage & lift x86-64 -> C + header + JSON manifest
python3 lift_x86_64.py --probe --input build/test_funcs_x86_64.o
python3 lift_x86_64.py \
  --input build/test_funcs_x86_64.o \
  --output build/lifted_x86_64.c \
  --header build/lifted_x86_64.h \
  --manifest build/lift_manifest.json

# 3. Compile lifted C + native reference + test harness to arm64 Mach-O (-Wall -Wextra -Werror)
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror -c build/lifted_x86_64.c -o build/lifted_arm64.o
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror -c test_funcs.c -o build/test_funcs_ref_arm64.o
clang -arch arm64 -O2 -std=c11 -Wall -Wextra -Werror harness.c build/lifted_arm64.o build/test_funcs_ref_arm64.o -o build/pilot_harness

# 4. Run differential tests (edge cases + 10,000 random trials per function)
./build/pilot_harness

# 5. Run negative & importable-API tests
python3 test_negative.py

# 6. Run sign-condition regression tests (jns/setns/cmovns and js/sets/cmovs)
python3 test_sign_conditions.py
```

## Reuse Interface (Next-Stage Coverage Testing)

### CLI

```text
python3 lift_x86_64.py --input <x86_64.o> --output <out.c> [--header <out.h>] [--manifest <out.json>] [--functions a,b] [--prefix lifted_] [--json]
python3 lift_x86_64.py --raw-hex "<bytes>" --name <fn> --output <out.c> [--header <out.h>] [--manifest <out.json>] [--prefix lifted_] [--json]
python3 lift_x86_64.py --probe --input <x86_64.o> [--functions a,b] [--json]
python3 lift_x86_64.py --probe --raw-hex "<bytes>" --name <fn> [--json]
python3 lift_x86_64.py --list-supported [--json]
```

- Strict lifting exits `0` on success, `1` on `LiftError` / `UnsupportedInstructionError` / `MachOParseError` (writing **no** output file), and `2` on invalid CLI arguments.
- `--probe` scans every selected function without stopping on the first error and emits per-function `{function, address, size, supported, instruction_count, opcode_counts, errors}` reports. Exits `0` if all probed functions are supported, `1` otherwise.
- `--json` emits structured JSON for `--probe`, `--list-supported`, lift manifests, and stderr errors.

### Importable Python API (`lift_x86_64.py`, `API_VERSION = "1.0"`)

```python
import sys
sys.path.insert(0, "static-recomp/pilot")
import lift_x86_64 as lifter

# Inspect a Mach-O object without aborting on unsupported instructions:
reports = lifter.probe_macho("path/to/x86_64.o")  # -> list[ProbeReport]

# Probe or lift a standalone raw x86-64 byte buffer:
rep = lifter.probe_bytes(code_bytes, "my_fn", base_address=0)  # -> ProbeReport
fn_res = lifter.lift_bytes(code_bytes, "my_fn", base_address=0, prefix="lifted_")  # -> FunctionLiftResult

# Parse & lift a Mach-O 64-bit x86-64 MH_OBJECT (with intra-object call closure):
funcs, relocs = lifter.parse_macho64_x86_64("path/to/x86_64.o")
res = lifter.lift_macho("path/to/x86_64.o", functions=["nested_eval"], prefix="lifted_")  # -> LiftResult

# Exceptions:
#   lifter.LiftError (base, .to_dict())
#   lifter.MachOParseError(LiftError)
#   lifter.UnsupportedInstructionError(LiftError) (.function, .address, .raw_bytes, .mnemonic, .op_str, .reason, .to_dict())

# Introspection:
lifter.SUPPORTED_MNEMONICS  # frozenset[str] (131 mnemonic names incl. cc aliases)
```

## Supported Instructions & Addressing Modes

- **Data movement / address calc**: `mov`, `movabs`, `movzx`, `movsx`, `movsxd`, `lea`, `cmovcc` (all 16 condition codes + aliases), `setcc` (all 16 + aliases)
- **Sign extension**: `cbw`, `cwde`, `cdqe`, `cwd`, `cdq`, `cqo`
- **Arithmetic**: `add`, `adc`, `sub`, `sbb`, `inc`, `dec`, `neg`, `cmp`, `imul` (1/2/3-op), `mul`, `div`, `idiv`
- **Bitwise & shifts/rotates**: `and`, `or`, `xor`, `not`, `test`, `shl`, `sal`, `shr`, `sar`, `rol`, `ror`
- **Stack & control flow**: `push` (64-bit), `pop` (64-bit), `ret` (no immediate), `jmp` (direct intra-function), `jcc` (direct intra-function, all 16 + aliases), `call` (direct intra-object with `X86_64_RELOC_BRANCH`)
- **Other**: `nop` (including multi-byte alignment padding)
- **Registers**: all 16 GPRs at 64-bit, 32-bit (writes zero-extend to 64-bit), 16-bit, low 8-bit (`al`..`r15b`), and high 8-bit (`ah`, `ch`, `dh`, `bh`).
- **Memory addressing**: `[base + index*scale + disp]` (8/16/32/64-bit little-endian) inside a bounds-checked 64 KiB `X64State.mem` buffer.
- **Flags**: explicit `cf`, `pf`, `af`, `zf`, `sf`, `of` (shift-by-0 preserves flags; `inc`/`dec` preserve `cf`; 32-bit `cmovcc` zero-extends destination even when predicate is false).

## Generated ABI & Known Limitations

- **Wrapper signature**: `uint64_t <prefix><name>(uint64_t a0, a1, a2, a3, a4, a5)` maps to SysV AMD64 integer arguments `rdi, rsi, rdx, rcx, r8, r9` and returns `rax`. Callers must match SysV AMD64 argument sign/zero extension for narrow types (e.g., `int16_t` sign-extended to 32 bits before passing).
- **No floating-point / SIMD / system ops**: x87, MMX, SSE, AVX, BMI, `syscall`, `cpuid`, `rdtsc`, `int3`, `lock`/`rep`/`repne` prefixes, and segment overrides (`fs:`/`gs:`) are rejected cleanly.
- **No indirect control flow or external calls**: indirect `jmp`/`call`, `ret imm16`, tail-call external `jmp`, jump tables, and unresolved external relocations are rejected cleanly.
- **No RIP-relative data or global memory**: only stack-local/bounds-checked `X64State.mem` (64 KiB) is modeled; RIP-relative loads/stores and pointer arguments referencing host memory are not supported.
- **Input format**: only x86-64 64-bit Mach-O `MH_OBJECT` (`.o`) files and raw byte buffers are accepted (no PE/COFF, ELF, or linked Mach-O executables).
- **Runtime traps**: division by zero, `div`/`idiv` overflow, out-of-bounds memory access, unexpected return address, or falling off end without `ret` prints a diagnostic to `stderr` and calls `abort()`.
- **Exactness note**: `mul`, `imul1`, `rol`, `ror`, `adc`, `sbb`, `dec`, `setcc` (other than `sete`), and 8/16-bit memory ops are implemented in the runtime and accepted by the lifter, but only the 36 distinct opcodes emitted by Clang `-O2 -march=x86-64` for `test_funcs.c` were exercised in the differential harness (`build/lift_manifest.json`). Add targeted tests in the next stage before relying on unexercised opcode forms.
- **Verification scope**: reference behavior is compiled from the same `test_funcs.c` directly to native `arm64`, not executed under Rosetta or native x86-64 hardware.

## Pilot Results

- **Lifted**: 14 functions, 259 instructions, 793 bytes, 36 distinct opcodes
- **Differential tests**: `146,366 / 146,366` passed (`0` failed) across edge cases and 10,000 random trials per function
- **Negative & API tests**: `27 / 27` passed (`0` failed) covering unsupported instructions, invalid/truncated bytes, bad branches, unresolved external relocation, wrong-arch/non-Mach-O inputs, `--probe`, `--list-supported`, `--raw-hex`, and callee closure lifting.
- **Sign-condition tests**: `5,184 / 5,184` passed: `jns`/`setns`/`cmovns` and `js`/`sets`/`cmovs` after `cmp`, `add` and `test`, on zero, positive, negative and overflow-boundary operands

## Fixed Defects

- **2026-12-26, inverted `ns` condition**: `_COND_CODES` mapped `ns` to `s`, so `jns`, `setns` and `cmovns` behaved as `js`, `sets` and `cmovs`. C generated before this fix from code containing those opcodes is wrong and must be regenerated. Which instructions are accepted did not change.
