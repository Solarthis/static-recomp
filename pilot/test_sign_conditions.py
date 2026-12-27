#!/usr/bin/env python3
"""Regression: jns/setns/cmovns must test SF == 0, and js/sets/cmovs SF == 1.

"ns" was once mapped to "s". Real x86-64 encodings are lifted, compiled for arm64 and run on zero,
positive, negative and overflow-boundary operands. Expected values come from Python integers."""

import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lift_x86_64 as lifter  # noqa: E402

# SysV: rdi = a, rsi = b. Each body returns 1 when the condition holds, else 0.
FLAGS = {  # name: (encoding, width, result whose sign is tested)
    "cmp8": ("40 38 f7", 8, lambda a, b: a - b), "cmp16": ("66 39 f7", 16, lambda a, b: a - b),
    "cmp32": ("39 f7", 32, lambda a, b: a - b), "cmp64": ("48 39 f7", 64, lambda a, b: a - b),
    "add32": ("01 f7", 32, lambda a, b: a + b), "add64": ("48 01 f7", 64, lambda a, b: a + b),
    "test32": ("85 ff", 32, lambda a, b: a), "test64": ("48 85 ff", 64, lambda a, b: a),
}
USES = {  # name: (before the flag setter, after it, condition is "ns")
    "jns": ("b8 01 00 00 00", "79 02 31 c0 c3", True),            # mov eax,1; <flags>; jns ret; xor eax,eax; ret
    "js": ("b8 01 00 00 00", "78 02 31 c0 c3", False),
    "setns": ("31 c0", "0f 99 c0 c3", True),
    "sets": ("31 c0", "0f 98 c0 c3", False),
    "cmovns32": ("31 c0 b9 01 00 00 00", "0f 49 c1 c3", True),    # xor eax,eax; mov ecx,1; <flags>; cmovns eax,ecx
    "cmovs32": ("31 c0 b9 01 00 00 00", "0f 48 c1 c3", False),
    "cmovns64": ("31 c0 b9 01 00 00 00", "48 0f 49 c1 c3", True),
    "cmovs64": ("31 c0 b9 01 00 00 00", "48 0f 48 c1 c3", False),
}


def main() -> int:
    lifted, table, cases = [], [], []
    for fname, (setter, bits, result) in FLAGS.items():
        top, mask = 1 << (bits - 1), (1 << bits) - 1
        # zero, positive, negative, and both sides of signed overflow
        values = [0, 1, 2, top - 2, top - 1, top, top + 1, mask - 1, mask]
        for uname, (before, after, is_ns) in USES.items():
            fn = lifter.lift_bytes(bytes.fromhex(before + setter + after), f"{uname}_{fname}")
            index = len(lifted)
            lifted.append(fn)
            table.append(f'{{"{uname} after {fname}", {fn.c_name}}}')
            for a in values:
                for b in values:
                    negative = bool(result(a, b) & top)
                    cases.append(f"{{{index}, 0x{a:x}ULL, 0x{b:x}ULL, {int(negative != is_ns)}}}")
    unit = lifter.assemble_translation_unit(lifted, "sign conditions", "lifted_")
    main_c = f"""
typedef uint64_t (*fn_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
static const struct {{ const char *name; fn_t fn; }} fns[] = {{ {", ".join(table)} }};
static const struct {{ int fn; uint64_t a, b, want; }} cases[] = {{ {", ".join(cases)} }};
int main(void) {{
    int bad[{len(table)}] = {{0}}, failed = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++)
        if (fns[cases[i].fn].fn(cases[i].a, cases[i].b, 0, 0, 0, 0) != cases[i].want) {{ bad[cases[i].fn]++; failed++; }}
    for (int i = 0; i < {len(table)}; i++) if (bad[i]) printf("  FAIL %s: %d wrong\\n", fns[i].name, bad[i]);
    printf("sign conditions: %d/{len(cases)} passed\\n", {len(cases)} - failed);
    return failed != 0;
}}
"""
    with tempfile.TemporaryDirectory() as tmp:
        src, exe = pathlib.Path(tmp, "t.c"), pathlib.Path(tmp, "t")
        src.write_text(unit.c_source.replace(f'#include "{"lifted_x86_64.h"}"\n', "") + main_c)
        subprocess.run(["clang", "-arch", "arm64", "-O1", "-std=c11", "-w", str(src), "-o", str(exe)], check=True)
        return subprocess.run([str(exe)]).returncode


if __name__ == "__main__":
    raise SystemExit(main())
