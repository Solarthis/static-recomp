# leaf-entries: Win64 leaf functions without `.pdata` as function entries

Opt-in backend on top of `object-calls/` (and so `address-values/` 1.1). Win64 compilers may leave leaf functions out of
`.pdata`. The layers below translate such a function when it is called directly, but refuse its address (`code_address`)
and calls through a pointer or method table. Here a proven leaf counts as a function entry. No other folder is changed.

    ./run.sh                                    # builds the fixtures, runs all tests, two jobs (about a minute and a half)
    python3 -B test_leaf_entries.py edges       # one part: edges order patched chain broken addressvalues
                                                #           unaligned clang_O1 clang_O2 gcc_O2 objectcalls

    import leaf_entries as le
    prog = le.program("x.exe")                  # wide_entry.Program; le.closed_program for closed_calls.Program
    modules.Program("x.exe", backend=".../leaf-entries/leaf_entries.py")      # also imports, heap, wide-entry
    le.why_not_leaf("x.exe", 0x1230)            # None, or the reason; le.is_verified_leaf gives True or False

## When an address is an entry

All must hold. The answer depends only on the image, the address and the function using it, not on analysis order.

1. **Place**: file-backed, in an executable, non-writable section, and in no `.pdata` range.
2. **Start**: the section start, the end of a `.pdata` range, or 16-byte aligned right behind `int3`, `nop` or a multi-byte nop.
3. **Not padding itself**: the first instruction is no nop or `int3` (see below).
4. **Leaf**: at most 4096 bytes, passes decoding, flow, translation and `_check_leaf` of the layers below without any issue.
   Also refused: xmm6-xmm15 writes, `ret n`, code that never returns.
5. **Refers only to functions**: tail jumps and taken addresses lead to known entries or other verified leaves, at most 63,
   without a cycle.
6. **Not a label**: not inside the range of the function that uses it, and not part of the code, or an address taken by the
   code, of any possible function start up to 4096 bytes in front of it in the same `.pdata` gap. Starts are tried whether
   or not anything refers to them, and also count if they are not valid leaves.

`_entries()` then answers `in` for these addresses, so `lea`, constant, table, checked and object calls accept them, and the
leaf becomes a unit of its own. Iterating over `_entries()` still gives only the recorded entries.

### Rule 3 is an addition to the task

`bad_local` in `address-values/bad_addr.s` is `nop; nop; ret` at the start of the section. By the other rules it is a valid
leaf, and most of the 21 negative cases would have been accepted. An address that is still padding is not where a function
starts, so it is refused, and all 21 stay refused with `code_address`. With a real leaf (`xor eax, eax; ret`) in its place,
18 of the 21 are accepted: they then use a function address, as the layers below always allowed for functions with
`.pdata`. Reading code through such an address is not refused in advance but stops the program at run time (tested).

## Results

`./run.sh` on 2026-12-27: all 363 checks passed (216 in the first job, 26 of its own in the second, 121 of the object-calls suite).

- **Compiled C++** (`fixture.cpp`, `leaves.cpp`; Clang O1 and O2, GCC O2): 14 leaves that the linker map or symbol table shows
  outside `.pdata`: callbacks, virtual methods, thunks that jump to a function with `.pdata`. Clang leaves them out by itself;
  GCC never does, so for GCC `leaves.cpp` is built without unwind tables.
  - All 12 programs that use them are refused by `object-calls` and accepted here, with exactly the expected targets.
  - `program()` and `closed_program()`: 30 and 32 objects, 13 of them leaves, equal native arm64 on 300,000 and 320,000
    calls per build, and also with address and undefined-behaviour sanitizers (3,000 and 3,200 calls). The normal build
    uses `-O2 -Wall -Wextra -Werror`. `modules`, `imports`, `heap` and whole-image `translate()` pass as well.
  - A missing leaf object stops the link. Over all code bytes, only starts of functions without `.pdata` are entries.
- **Assembly** (`edge.s`): 44 labels are refused, each for the expected reason, and 47 programs that use them; 19
  counterparts are proven and give the expected values, also with sanitizers. Of 2,224 code bytes, exactly the 16 real leaves
  are entries.
- **Order**: five images analyzed forward, backward, shuffled and one function at a time give the same results; so does every
  single code address.
- **Changed files**: writable code section, covering `.pdata` range, no padding, `int3` start and cut-off section are refused.
- **Broken on purpose**: without any one of five rules, wrong entries appear in `edge.s`.
- **Regressions**: all 21 `address-values` negative cases refused with `code_address`; its positive fixtures pass, with
  unchanged code; the complete object-calls test program passes on this backend, and nothing it accepts is lost or changed.

## What remains refused

- Leaves that are **not aligned** and not directly behind a `.pdata` range, such as those of GCC `-O1`.
- A leaf whose address is taken by an **earlier leaf in the same gap**, or that such a leaf jumps forward to. It looks the
  same as a label inside that leaf.
- Leaves that start with a nop (hot-patch or patchable entries), jump to an import, or need a proof of `object-calls`.
- Functions without `.pdata` that are not leaves.

## Limits

- Bytes cannot prove intent: aligned, padded data in a code section that happens to be a complete valid leaf is accepted. A
  wrong guess cannot change results, because the address is exact and reading or calling it is still checked.
- `opportunities()` does not know these leaves, and `registry/` copies the recorded entries only, so it does not gain them.
- `object_calls.translate()` (and `dispatch._closed` in general) ends in a `KeyError` if one call combines a root with an
  `object` proof and a root that needs argument propagation. That is avoided here, not fixed there.
- Only original fixtures were used, and none was run as x86-64 code; the reference is the same source built for arm64.
  The gain for any other program was not measured.
