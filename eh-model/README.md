# eh-model: C++ cleanups for registry-v3

`registry_v3.Program` refuses functions with an exception handler, or accepts them on the promise that nothing is thrown. With
`eh_model=True` a throw really leaves the translated functions and destroys their objects, in the order given by the tables of the file.
Off by default; without it everything is identical to registry-v3 (tested: header, runtime, tag, units, refusals).

    prog = Program("x.dll", eh_model=True)                # plan, compile, link as in registry-v3
    X64EhException e;
    if (md_try_name(&inst, &call, &e)) …                  // 1: left by an exception; e.type, e.bytes, e.size, e.cleanups
    md_name(&inst, &call);                                // an exception stops the program: "unhandled guest exception"

    python3 eh_model.py FILE                              # its exception tables, checked, with the reason for each refusal (JSON)
    ./run.sh [metadata refused default damaged diff dynamic sanitize weak]

## Supported
- Tables of `vcruntime140.dll!__CxxFrameHandler3` (kind 0x19930522, flags 1) with cleanups only: unwind map, address map, cleanup funclets.
- `_CxxThrowException` for objects of 1 to 64 bytes without destructor and copy constructor. `__std_terminate` stops the program.
- A normal exit runs the destructors that are in the function's own code; tables are not involved.
- A throw: (1) is there a host that catches? If not, stop before any cleanup. (2) After every call, a frame that was left by an exception looks
  up its state by return address, runs the cleanups down to state -1 and is left too. Frames without tables are only left.
- A cleanup gets its frame in rdx, runs below the throw (the exception object is above) and must keep the nonvolatile registers; all
  other registers hold junk. Memory accesses in it have the usual checks.
- Dynamic calls, virtual functions, constructors that throw, arrays, bases and members.

## Refused or stopped
| What | When |
|---|---|
| Functions with `try` blocks (so the guest itself never catches), and everything that needs them | `eh_unsupported` |
| SEH (`__C_specific_handler`), `__CxxFrameHandler4`, any other handler, flags other than 1 (noexcept, asynchronous), exception specifications | `eh_unsupported` |
| Cleanups with a handler of their own, split functions with cleanups | `eh_unsupported` |
| rsp or frame register at a call is not what the unwind data says; alloca, realigned stack | `eh_unsupported`, `dynamic_stack` |
| Tables that are damaged, out of range, relocated, writable, or lead from a state to itself or a later one | `bad_unwind` |
| `throw;`, exception objects with destructor or copy constructor, over 64 bytes | stops at the throw |
| A throw during a cleanup (C++: `std::terminate`) | stops |
| `allow_eh_no_unwind`, `trap_insns=False`, `optimize=False`, `enable_tls=False`, deferred callbacks, `noop_hints`, rules, own analyzer, ISA layers, v3-fast | `ValueError` or not available |

## Verified
`fixture_eh.cpp` is original code. It is built for Win64 by clang/lld (O2, O1, O0) and, as reference, for ARM64, where Apple's C++ runtime decides
the order. Compared: return value, thrown type and bytes, and 64 words with a hash of all events and the last 48 of them.
`./run.sh`: 1819 checks passed, 0 failed, 69 s.
- Tables of 55 functions (three builds) equal those in the compiler's assembly output.
- 180,000 calls per build, 60,000 with dynamic calls and 18,000 with ASan and UBSan are equal. In each build of the 180,000, 108,774 calls were left
  by an exception and 222,049 (O0: 252,044) cleanups ran, up to 6 (O0: 7) per throw.
- `std::terminate` cases end the native and the translated program; the host that does not catch gets a stop before any cleanup.
- Damaged tables are refused, field by field and at random, without another kind of error.
- 11 faults put into a copy of the model (wrong order, one cleanup missing, wrong state, wrong frame, …) are each noticed by the comparison.

## Limits
- Tested only with clang's tables. MSVC's follow the same format, but no file made by MSVC was tried.
- Where C++ leaves the time of destruction to the ABI (objects passed by value), Win64 and ARM64 differ, so the fixture avoids it.
- When the host catches, the guest's registers are put back to those at the entry; no guest code continues after a catch.
- Only the ordinary entries have a `try_` version, not wide entries. A throw in a TLS callback stops the program; this has no test.
- Hardware faults are not C++ exceptions here: they stop the program without cleanups.
- Speed was not measured; every call has one more test of a flag.
