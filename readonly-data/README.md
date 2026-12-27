# Automatic Windows x64 COFF Read-Only Data Resolver

Reusable offline tool and test harness under `static-recomp/readonly-data/` that resolves x86-64 RIP-relative read-only data references strictly via COFF `IMAGE_REL_AMD64_REL32` relocations with **zero hand-specified addresses**, emits native Apple Silicon ARM64 assembly, and rejects unsupported or out-of-bounds accesses.

## Reproduce
```bash
./static-recomp/readonly-data/run.sh
```

## Components
- `fixture.c` — Windows x64 source fixture (`k_weights[8]` in `.rdata`, `table_score(idx, bias)`).
- `bad_fixtures.c` — negative fixtures (writable `.data` reference, unsupported opcode).
- `resolve_and_translate.py` — pure-stdlib COFF reader + Capstone decoder + relocation/bounds validator + ARM64 emitter + JSON manifest (`build/manifest.json`).
- `diff_test.c` — native ARM64 differential test (`120 cases, 0 mismatches`).
- `test_negative.py` — 7 negative rejection tests (`7/7 passed`).

## Compatibility / Boundaries vs `static-recomp/pilot/`
- `pilot/` targets SysV Mach-O x86-64 objects and lifts to C11.
- `readonly-data/` targets **Windows x64 COFF `.obj` files** (Win64 ABI `%rcx/%rdx` → AAPCS64 `w0/w1`), validates `IMAGE_REL_AMD64_REL32` against read-only section flags/bounds, and emits ARM64 `.s` + JSON manifest.
- Out of scope: non-`REL32` relocations, writable/BSS targets, linked PE `.edata`/imports/Win64 calls, dynamic runtime bounds checks on indexed array accesses (caller bounds check is translated as-is), and opcodes outside the small integer subset.
