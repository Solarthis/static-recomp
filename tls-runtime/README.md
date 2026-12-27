# tls-runtime: static TLS, TLS callbacks and a small read-only TEB

`tls_runtime.py` (API 1.0) adds three things on top of `../address-values` 1.1, which it only reads:

- reads of five TEB fields through `gs:`
- the image's static TLS block, one per `X64MutInstance`, including atomic instructions on it
- TLS startup callbacks, translated and run by the host in table order

Test it with `./run.sh`. It needs about 30 seconds, uses at most two compilers at low priority and runs only fixtures built here.

## Use

```python
import tls_runtime as tr
tr.check("x.dll")                                   # [] or every reason for refusal
tr.build("x.dll", ["main.c"], "out/app")            # whole image, prefix tr_
prog = tr.program("x.exe", max_args=16)             # wide_entry.Program: separate objects, imports, heap, wide entries
plan = prog.plan(["start"])                         # contains the TLS callbacks and what they call
prog.link(prog.compile_each(plan.units.values(), "out/units"), "out/app", entries=["start"], c_files=["main.c"], prefix="tr_")
```

It also works as `backend=` (path or module) of `modules`, `imports`, `heap` and `wide_entry.Program`.
Command line: `tls_runtime.py IMAGE --check | --calls | --tls | --output F.c | --build EXE F.c`.

The host runs the callbacks:

```c
tr_instance_init_file(&inst, "x.dll", err, sizeof err);
x64tls_attach_process(&inst);        /* reason 1; before this every guest entry traps if the image has callbacks */
x64tls_attach_thread(&inst);         /* reason 2, optional */
x64tls_detach_thread(&inst);         /* reason 3 */
x64tls_detach_process(&inst);        /* reason 0; entries trap again until tr_instance_reset() */
```

Each returns 0, -1 (no live instance) or -2 (wrong order). A callback gets `(image base, reason, 0)`.
`tr_instance_reset()` restores the TLS block and goes back to the state before `x64tls_attach_process`.

## What is accepted

`mov r64, qword ptr gs:[offset]`, matched on its exact nine bytes, into any register except `rsp`:

| offset | value |
|---|---|
| `0x08`, `0x10` | end and start of the guest stack |
| `0x30` | synthetic TEB, `0x7ff100008000` |
| `0x48` | thread id: `0x1000` + number of the instance, in order of creation; a reset keeps it |
| `0x58` | synthetic TLS array, `0x7ff100000000`; slot 0 holds the block address `0x7ff100010000`; needs a TLS directory |

Through the TEB address the same five fields can be read as whole qwords. Any other read there, any write to the TEB or the
array, another array slot, and any access outside the block trap. All other `gs:` and `fs:` forms are refused.
The guest never sees a host address.

**TLS directory.** Bounds, order, alignment, the 1 MiB template and 16 MiB block limits, and an aligned, writable, unrelocated
`_tls_index` are checked. The guest reads the index as 0. One fault refuses every function of the image.

**Callback list.** At most 64 entries plus the end mark, all in read-only file data. Each entry must be one relocated 8-byte
pointer to a `.pdata` start or an export in read-only code. A callback may not use stack arguments.

**Strict by default.** Every translated function requires all callbacks, so a plan, build or link without a translatable callback
fails. In separate objects this is an undefined symbol, so the plain linker refuses too.

**`allow_callbacks_deferred=True`** is for analysis only: `check`, `check_ranges`, `find_calls`, `opportunities`,
`check_conditional`, `get_tls_info` (status `deferred`) and planning or compiling units with `program()`. `translate`, `build`,
`runtime_source`, `support` and `link` refuse it, and its objects carry another tag. A malformed list is refused even then.
For the other `Program` classes pass `analyzer_class=tr.DeferredAnalyzer`; they cannot link without the callbacks either.

## Results (2026-12-27, `./run.sh`)

| part | tests | failed |
|---|---|---|
| `whole`: whole-image builds, traps, host-address scan | 242 | 0 |
| `refuse`: 76 instruction forms, 25 directories, 10 lists, 5 callbacks, deferred mode | 579 | 0 |
| `programs`: modules, imports, heap, wide-entry, `program()` | 193 | 0 |
| `regress`: fixtures of the layers below | 64 | 0 |

- **Comparison with native arm64 code**, including four threads with their own instances: 282,978 checks for the image without
  callbacks and 505,859 for each of the two with callbacks at `-O2 -Wall -Wextra -Werror -pthread`, none failed. ASan+UBSan,
  ThreadSanitizer and unoptimized output also pass, with fewer rounds.
- **All layers together:** a callback that calls `malloc`, an atomic on that block and an entry with ten arguments pass, also
  under ASan+UBSan.
- **Layers below:** the `address-values` (15 checks) and `thread-local` (41) harnesses pass, also under ASan+UBSan. One fixture
  each of `modules`, `imports`, `heap` and `wide-entry` passes on this backend. Of the forms that `thread-local` refuses, only
  `gs:[0x30]` is newly accepted.

## Limits

- One instance is one guest thread. `x64tls_attach_thread` runs the callbacks but does not give the thread a fresh TLS block.
- One module: index 0 only. No `TlsAlloc`, no other TEB fields, no PEB, no `fs:`.
- A callback that is a leaf without `.pdata` and not exported is refused, because nothing proves where it starts.
- A vector load of two neighbouring TEB fields (`0x08` and `0x10`) works, since it is done as two qwords.
- The `x64tls_*` functions have no prefix, so one native program can hold only one image with a TLS directory.
- With the plain `Program` classes, an entry before `x64tls_attach_process` traps with the general "NULL or freed instance" text.
- `../closed-calls` with a callback image is not supported. It was not tested; its symbol tag differs, so linking should fail.
- Tested on these fixtures only, not on any other program.
