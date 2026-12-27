#!/usr/bin/env python3
"""Negative tests proving unsupported or out-of-bounds COFF references are rejected."""
from __future__ import annotations

import struct
import sys
from pathlib import Path

from resolve_and_translate import (
    CoffObject,
    IMAGE_REL_AMD64_REL32,
    ResolutionError,
    translate_function,
)


def expect_reject(name: str, fn, must_contain: str) -> None:
    try:
        fn()
    except ResolutionError as exc:
        msg = str(exc)
        if must_contain.lower() not in msg.lower():
            raise AssertionError(f"{name}: expected '{must_contain}' in error '{msg}'")
        print(f"PASS reject [{name}]: {msg}")
        return
    raise AssertionError(f"{name}: unexpectedly succeeded")


def patch_reloc_type(raw: bytes, func_name: str, new_type: int) -> bytes:
    buf = bytearray(raw)
    obj = CoffObject(bytes(buf), "patched-type")
    sec, start, end = obj.find_function(func_name)
    for r_idx, (r_vaddr, _, _) in enumerate(sec.relocs):
        if start <= r_vaddr < end:
            off = sec.reloc_ptr + r_idx * 10 + 8
            struct.pack_into("<H", buf, off, new_type)
            return bytes(buf)
    raise AssertionError("No reloc found to patch")


def patch_disp_addend(raw: bytes, func_name: str, addend: int) -> bytes:
    buf = bytearray(raw)
    obj = CoffObject(bytes(buf), "patched-addend")
    sec, start, end = obj.find_function(func_name)
    for r_vaddr, _, r_type in sec.relocs:
        if start <= r_vaddr < end and r_type == IMAGE_REL_AMD64_REL32:
            struct.pack_into("<i", buf, sec.raw_ptr + r_vaddr, addend)
            return bytes(buf)
    raise AssertionError("No REL32 reloc found to patch")


def drop_relocs(raw: bytes, func_name: str) -> bytes:
    buf = bytearray(raw)
    obj = CoffObject(bytes(buf), "dropped-relocs")
    sec, _, _ = obj.find_function(func_name)
    # Zero out num_relocs in the section header (offset 20 + (idx-1)*40 + 32).
    struct.pack_into("<H", buf, 20 + (sec.index - 1) * 40 + 32, 0)
    return bytes(buf)


def main() -> int:
    build = Path(__file__).resolve().parent / "build"
    good_raw = (build / "fixture.obj").read_bytes()
    bad_raw = (build / "bad_fixtures.obj").read_bytes()

    expect_reject(
        "writable-section",
        lambda: translate_function(CoffObject(bad_raw, "bad.obj"), "writable_ref"),
        "writable",
    )
    expect_reject(
        "unsupported-opcode",
        lambda: translate_function(CoffObject(bad_raw, "bad.obj"), "unsupported_op"),
        "unsupported instruction",
    )
    expect_reject(
        "missing-symbol",
        lambda: translate_function(CoffObject(good_raw, "good.obj"), "no_such_func"),
        "not found",
    )
    expect_reject(
        "unsupported-reloc-type",
        lambda: translate_function(
            CoffObject(patch_reloc_type(good_raw, "table_score", 0x0001), "bad-reloc.obj"),
            "table_score",
        ),
        "unsupported",
    )
    expect_reject(
        "oob-addend-past-end",
        lambda: translate_function(
            CoffObject(patch_disp_addend(good_raw, "table_score", 0x100), "oob-hi.obj"),
            "table_score",
        ),
        "out-of-bounds",
    )
    expect_reject(
        "oob-addend-negative",
        lambda: translate_function(
            CoffObject(patch_disp_addend(good_raw, "table_score", -4), "oob-lo.obj"),
            "table_score",
        ),
        "out-of-bounds",
    )
    expect_reject(
        "missing-reloc",
        lambda: translate_function(
            CoffObject(drop_relocs(good_raw, "table_score"), "no-reloc.obj"),
            "table_score",
        ),
        "missing coff relocation",
    )
    print("Negative tests: 7/7 passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
