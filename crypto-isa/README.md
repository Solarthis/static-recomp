# AES-NI, VAES, PCLMULQDQ, VPCLMULQDQ, and cache hints (`static-recomp/crypto-isa/`)

[crypto_isa.py](crypto_isa.py) (API 1.0) layers read-only on top of a private copy of `../frame-stack/frame_stack.py` v1.0. No sibling folder is modified. It preserves the full `frame_stack` API (`API_VERSION = "1.0"`, `Unproven`, `set_pause`, `pause_enabled`, `check`, `check_ranges`, `translate`, `build`, and `*_conditional`) and works as a drop-in `backend=` for `modules`, `imports`, `heap`, `wide_entry`, and `win32_imports`.

All translated helpers use the `x64cr_` prefix and pure portable C11 (zero UB, zero host-endian assumptions, zero optional ISA flags required). Every instruction in this layer leaves all flags and fused compares untouched and has an empty `gpr_writes` set.

## Commands

```bash
./run.sh                                     # all 7 parts, nice -n 15, single worker (sequential)
python3 test_crypto_isa.py fixtures          # then any single part:
python3 test_crypto_isa.py crypto_o2         # -O2 -Wall -Wextra -Werror + runtime alignment traps
python3 test_crypto_isa.py crypto_san        # ASan + UBSan + runtime alignment traps
python3 test_crypto_isa.py refusals          # invalid encodings, DIR_BASERELOC, misaligned RIP-rel
python3 test_crypto_isa.py flags             # flag/fused-compare preservation, gpr_writes, API v1.0
python3 test_crypto_isa.py programs          # wide_entry.Program and win32_imports.Program
python3 test_crypto_isa.py regress_fs        # frame-stack asm.exe regression check
```

```python
import crypto_isa as ci
issues = ci.check("x.dll", exports=["f"])    # [] = translate() succeeds
res    = ci.translate("x.dll", exports=["f"])
win32_imports.Program("x.exe", backend=".../crypto-isa/crypto_isa.py")
```

## Supported instructions (17 mnemonics)

| Group | Instructions | Encoding | YMM upper 128 | Memory alignment |
|---|---|---|---|---|
| Legacy SSE AES-NI | `aesenc`, `aesenclast`, `aesdec`, `aesdeclast`, `aesimc` | exact `66 0F 38 DB..DF` | preserved | 16-byte required (static `misaligned_data` on RIP-rel; runtime trap otherwise) |
| Legacy SSE AES-NI | `aeskeygenassist` | exact `66 0F 3A DF /r ib` | preserved | 16-byte required |
| Legacy SSE PCLMUL | `pclmulqdq` | exact `66 0F 3A 44 /r ib` | preserved | 16-byte required |
| Pure VEX VAES (128/256) | `vaesenc`, `vaesenclast`, `vaesdec`, `vaesdeclast` | 3-byte `0xC4`, map 2, `pp=1`, `L=0\|1` | zeroed on `L=0`; dual-lane on `L=1` | unaligned allowed |
| Pure VEX VAES (128) | `vaesimc`, `vaeskeygenassist` | 3-byte `0xC4`, map 2/3, `pp=1`, `L=0`, `vvvv=1111b` | zeroed | unaligned allowed |
| Pure VEX VPCLMUL (128/256) | `vpclmulqdq` | 3-byte `0xC4`, map 3, `pp=1`, `L=0\|1` | zeroed on `L=0`; dual-lane on `L=1` | unaligned allowed |
| Cache hints (no-op) | `clwb`, `clflush`, `clflushopt` | `66 0F AE /6`, `0F AE /7`, `66 0F AE /7`, `mod != 3` | n/a | unaligned allowed; architectural no-op after strict memory syntax check |

Fail-closed refusals: EVEX (`0x62`), XOP (`0x8F`), REX2 (`0xD5`), 2-byte VEX (`0xC5`), missing/duplicate/extra/post-REX legacy prefixes, `lock` (`0xF0`), `rep`/`repne` (`0xF2`/`0xF3`), segment overrides, `0x67` address-size override, 32-bit base/index, absolute memory operands, `DIR_BASERELOC`-patched instructions, unaligned RIP-relative legacy SSE `m128`, non-memory cache hints, and `L=1` or `vvvv != 1111b` on `vaesimc`/`vaeskeygenassist`.

## Verification results

`./run.sh` (2026-12-27, sequential, `nice -n 15`, one worker, original fixtures only): **323 passed, 0 failed, 7 parts** (11 s).

| Part | Passed / Failed | Coverage |
|---|---|---|
| `fixtures` | 3 / 0 | Builds original Win64 assembly (`fixture_crypto.S`, 20 positive + 21 negative exports), GCC `-O2 -maes -mpclmul -mavx2` C fixture (`fixture_crypto_c.c`, 2 exports), and `fixture_prog.c` |
| `crypto_o2` | 8 / 0 | `-O2 -Wall -Wextra -Werror`; 47/47 in-harness checks (284 crypto/cache insns translated across all 17 mnemonics): NIST FIPS-197 Appendix B (AES-128), C.1 (AES-128, asm & GCC C), C.3 (AES-256) encrypt/decrypt; memory-operand SSE & VEX 128; `vaeskeygenassist`; 2-block parallel VEX 256 `vaes*`; unaligned VEX `vaesenc`/`vpclmulqdq` 128 & 256; `pclmulqdq`/`vpclmulqdq` 128 & 256 across `0x00, 0x01, 0x10, 0x11` + ignored bits + 32 random trials + Karatsuba fold; YMM upper-128 preserve (SSE) vs zero (VEX 128) for all 7 ops; `CF/PF/ZF/SF/OF` runtime preservation; `clwb`/`clflush`/`clflushopt` no-fault + reg preservation; runtime trap on unaligned legacy SSE `aesenc` and `pclmulqdq` |
| `crypto_san` | 8 / 0 | Same 47/47 in-harness checks and 2 runtime alignment trap checks compiled with `-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined` |
| `refusals` | 38 / 0 | 21 exported bad forms (EVEX, XOP, `66` before VEX, duplicate `66`, REX before `66`, segment override, `0x67`, absolute addr, `lock`/`rep` on cache hints, non-memory `clwb`, `vaesimc`/`vaeskeygenassist` `L=1`/`vvvv`, unaligned RIP-rel legacy SSE), synthetic `DIR_BASERELOC` injection (`absolute_address`), and 11 raw Capstone encodings |
| `flags` | 261 / 0 | Exact `(undef, kind)` preservation (including fused compares) and empty `gpr_writes` across all 17 mnemonics; `API_VERSION == "1.0"` and `set_pause`/`pause_enabled` exports |
| `programs` | 2 / 0 | Separate compilation and execution via `wide_entry.Program` and `win32_imports.Program` with `backend=crypto_isa.py` |
| `regress_fs` | 3 / 0 | `frame-stack` `asm.exe`: 26 `ok_`/`tr_` exports clean & executed, 54/54 `no_` exports refused |

## Limitations

- Differential tests run against official NIST FIPS-197 test vectors, independent C GF(2^8)/GF(2^128) reference models, and the original GCC-compiled Win64 fixtures on ARM64; nothing was executed on physical x86-64 hardware.
- `AF` (auxiliary carry flag) has no direct `setcc` instruction on x86-64; preservation of `AF` is verified statically through `linked._flag_step` rather than at runtime.
- `clwb`, `clflush`, and `clflushopt` are modeled as architectural no-ops `(void)0;` after static syntax validation (no runtime fault injection on unmapped hint addresses, consistent with `isa_extended`'s prefetch hints).
- Portable C11 table-based AES and bit-loop carry-less multiply prioritize zero-UB bit-exactness over peak throughput; no ARM64 Crypto Extensions (`-march=armv8-a+crypto`) fast path is used.
- `VAES` and `VPCLMULQDQ` are pure 3-byte VEX (128-bit and 256-bit) only; 512-bit / EVEX forms are refused.
