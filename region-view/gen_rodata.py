#!/usr/bin/env python3
"""Generate an original deterministic >8 MiB read-only data blob (8.5 MiB).

Uses non-repeating position-dependent uint32 words so any offset error or wrong
backing file immediately produces different values.
"""
import pathlib
import struct
import sys

SIZE_BYTES = 8 * 1024 * 1024 + 512 * 1024  # 8.5 MiB = 8,912,896 bytes (> 8 MiB cap)


def main() -> int:
    out = pathlib.Path(sys.argv[1])
    out.parent.mkdir(parents=True, exist_ok=True)
    n_words = SIZE_BYTES // 4
    # Fast vectorized generation using simple LCG/mix in bytearray via memoryview
    buf = bytearray(SIZE_BYTES)
    pack = struct.Struct("<I").pack_into
    state = 0x517CC1B7
    for i in range(n_words):
        state = (state * 1664525 + 1013904223) & 0xFFFFFFFF
        val = (state ^ ((i * 0x9E3779B1) & 0xFFFFFFFF)) & 0xFFFFFFFF
        pack(buf, i * 4, val)
    out.write_bytes(buf)
    print(f"Wrote {out} ({len(buf)} bytes = {len(buf) / (1024*1024):.1f} MiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
