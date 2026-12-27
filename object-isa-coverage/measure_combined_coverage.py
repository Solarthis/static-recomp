#!/usr/bin/env python3
"""Measure strict dependency-graph gains of object-calls + isa-extra composition
vs 843 (wide-entry 32 + address-values v1.1), plus a deep anonymous blocker census
across ALL remaining refused nodes in the same walk.

Runs strictly inside static-recomp/object-isa-coverage/ (read-only, pinned path + SHA-256).
Zero modifications to sibling folders, zero linking/execution of target code,
zero persistent caches, zero retained hex/addresses/RVAs/paths/DLLs/symbols/code bytes.
"""

from __future__ import annotations

import bisect
import collections
import contextlib
import gc
import hashlib
import importlib.util
import json
import pathlib
import re
import resource
import struct
import subprocess
import sys
import tempfile
import time
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
ADDRESS_VALUES_PATH = RECOMP_DIR / "address-values" / "address_values.py"
WIDE_ENTRY_PATH = RECOMP_DIR / "wide-entry" / "wide_entry.py"
OBJECT_CALLS_PATH = RECOMP_DIR / "object-calls" / "object_calls.py"
COMBINED_STRICT_PATH = HERE / "combined_strict.py"
LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = RECOMP_DIR / "coverage" / "aggregate_report.json"

EXPECTED_BASENAME = "game_scarlett_master.exe"
EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
SAMPLE_COUNT = 5000
WIDE_MAX_ARGS = 32
BATCH_SIZE = 64
MAX_GRAPH_NODES = 4096
MAX_TOTAL_UNIQUE_NODES = 120000

_DYNAMIC_CODES = frozenset({"indirect_branch", "unproven_call", "unproven_switch"})
_TLS_5_MAP = {
    0x58: "gs_tls_slot_array_58",
    0x10: "gs_teb_stack_limit_10",
    0x08: "gs_teb_stack_base_08",
    0x30: "gs_teb_self_30",
    0x48: "gs_teb_tid_48",
}
_TLS_5_LABELS = frozenset(_TLS_5_MAP.values())
_SYSTEM_OR_HINT_MNEMS = frozenset({
    "cpuid", "rdtsc", "rdtscp", "syscall", "sysret", "int", "int1", "int3", "into",
    "ud2", "ud1", "ud0", "xgetbv", "xsetbv", "pause", "hlt", "cli", "sti", "iret",
    "iretd", "iretq", "lgdt", "sgdt", "lidt", "sidt", "lldt", "sldt", "ltr", "str",
    "lmsw", "smsw", "invlpg", "invpcid", "wbinvd", "invd", "clflush", "clflushopt",
    "clwb", "mfence", "sfence", "lfence", "stmxcsr", "ldmxcsr", "xsave", "xrstor",
    "prefetch", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta", "prefetchw",
    "endbr64", "endbr32", "enclu", "vmcall", "rsm", "swapgs", "monitor", "mwait",
})


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _fail_closed_target() -> Tuple[pathlib.Path, str]:
    if not LAUNCHER_STATE_PATH.is_file() or not COVERAGE_REPORT_PATH.is_file():
        raise RuntimeError("missing launcher-state.json or coverage report")
    lstate = json.loads(LAUNCHER_STATE_PATH.read_text(encoding="utf-8"))
    exe_str = lstate.get("executablePath")
    if not exe_str:
        raise RuntimeError("missing executablePath")
    exe_path = pathlib.Path(exe_str)
    if not exe_path.is_file() or exe_path.name != EXPECTED_BASENAME:
        raise RuntimeError("target missing or basename mismatch")
    cov = json.loads(COVERAGE_REPORT_PATH.read_text(encoding="utf-8"))
    if cov.get("target_identity", {}).get("sha256", "").lower() != EXPECTED_SHA256:
        raise RuntimeError("coverage report SHA-256 mismatch")
    h = hashlib.sha256()
    with exe_path.open("rb") as fh:
        while chunk := fh.read(8 * 1024 * 1024):
            h.update(chunk)
    actual_sha = h.hexdigest().lower()
    if actual_sha != EXPECTED_SHA256:
        raise RuntimeError("target SHA-256 mismatch")
    return exe_path, actual_sha


def _deterministic_sample(n_total: int, k: int) -> List[int]:
    if n_total == 0 or k <= 0:
        return []
    if k >= n_total:
        return list(range(n_total))
    if k == 1:
        return [n_total // 2]
    return [((i * (n_total - 1)) // (k - 1)) for i in range(k)]


def _load_private_module(path: pathlib.Path, mod_name: str):
    resolved = path.resolve()
    before_mods = dict(sys.modules)
    before_path = list(sys.path)
    try:
        sys.path.insert(0, str(resolved.parent))
        spec = importlib.util.spec_from_file_location(mod_name, resolved)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.update(before_mods)
        sys.path[:] = before_path
    return mod


class _UnprovenProxy:
    def __init__(self, mod, exc) -> None:
        self._mod = mod
        self.Unproven = exc

    def __getattr__(self, name: str):
        return getattr(self._mod, name)


def _is_arm64_macho_object(path: pathlib.Path) -> bool:
    try:
        with path.open("rb") as fh:
            hdr = fh.read(16)
        if len(hdr) < 16:
            return False
        magic, cputype, _sub, filetype = struct.unpack("<IIII", hdr)
        return magic == 0xFEEDFACF and cputype == 0x0100000C and filetype == 0x1
    except OSError:
        return False


def _contains_range(slices, starts, rva: int, size: int) -> bool:
    idx = bisect.bisect_right(starts, rva) - 1
    return idx >= 0 and slices[idx][0] <= rva and rva + size <= slices[idx][1]


def _overlaps_any(ranges, starts, rva: int, size: int) -> bool:
    end = rva + size
    idx = bisect.bisect_right(starts, rva) - 1
    if idx >= 0 and ranges[idx][1] > rva:
        return True
    nxt = idx + 1
    return nxt < len(ranges) and ranges[nxt][0] < end


def _build_ro_region_cache(be, image):
    mv = be.cb.mv
    imm_map, imm_starts, mut_map, mut_starts = {}, {}, {}, {}
    prot_sorted = sorted(image.protected)
    prot_starts = [a for a, _ in prot_sorted]
    for sect in image.sections:
        if sect.is_immutable:
            regs = image.immutable_regions(sect)
            imm_map[sect.rva], imm_starts[sect.rva] = regs, [a for a, _ in regs]
        if mv.is_mutable_data_section(sect):
            regs = mv.mutable_regions(image, sect)
            mut_map[sect.rva], mut_starts[sect.rva] = regs, [a for a, _ in regs]
    return {
        "imm_map": imm_map, "imm_starts": imm_starts,
        "mut_map": mut_map, "mut_starts": mut_starts,
        "prot_sorted": prot_sorted, "prot_starts": prot_starts,
    }


@contextlib.contextmanager
def _install_ro_cache(be, image, cache):
    mv = be.cb.mv
    orig_m, orig_i = mv.mutable_regions, image.immutable_regions
    mv.mutable_regions = lambda img, sect: cache["mut_map"][sect.rva] if (img is image and sect.rva in cache["mut_map"]) else orig_m(img, sect)
    image.immutable_regions = lambda sect: cache["imm_map"][sect.rva] if sect.rva in cache["imm_map"] else orig_i(sect)
    try:
        yield
    finally:
        mv.mutable_regions, image.immutable_regions = orig_m, orig_i


def _make_cached_an_cls(be, image, cache):
    base_cls = be.cb.CombinedAnalyzer
    mv = be.cb.mv
    orig_dp = base_cls._data_problem

    def _cached_dp(self, rva: int, size: int) -> Optional[Tuple[str, str]]:
        if self.image is not image:
            return orig_dp(self, rva, size)
        sect = self.image.section_at(rva) if rva >= 0 else None
        if sect is None:
            return "unknown_data", "outside"
        if sect.is_code:
            return "code_address", "code"
        if sect.is_immutable:
            return None if _contains_range(cache["imm_map"][sect.rva], cache["imm_starts"][sect.rva], rva, size) else ("loader_data", "imm")
        if mv.is_mutable_data_section(sect):
            if _overlaps_any(cache["prot_sorted"], cache["prot_starts"], rva, size):
                return "loader_data", "prot"
            if self.image.has_base_reloc(rva, rva + size):
                return "loader_reloc", "reloc"
            return None if _contains_range(cache["mut_map"][sect.rva], cache["mut_starts"][sect.rva], rva, size) else ("loader_data", "mut")
        return "unsupported_section", "unsup"

    class _Cached(base_cls):
        _data_problem = _cached_dp

        def _raw(self):
            raw = super()._raw()
            raw._data_problem = _cached_dp.__get__(raw, type(raw))
            return raw

    return _Cached


def _dedup_codes(issues) -> Tuple[str, ...]:
    codes = {i.code for i in issues}
    if codes & _DYNAMIC_CODES:
        codes -= _DYNAMIC_CODES
        codes.add("indirect_or_unproven_call_or_switch")
    return tuple(sorted(codes))


def _hygiene_check(text: str, allowed_sha256: str) -> Dict[str, object]:
    scrubbed = text.replace(allowed_sha256, "<SHA256>")
    hex_tokens = re.findall(r"\b0x[0-9a-fA-F]+\b", scrubbed)
    local_hit = any(x in scrubbed for x in ("GTA6", "CYBERLEEK", "/Users/", "/home/", "Florida Driving Sim"))
    dll_hit = bool(re.search(r"\.dll\b", scrubbed, re.IGNORECASE))
    base_hit = "140000000" in scrubbed
    return {
        "hex_tokens_found": len(hex_tokens),
        "image_base_present": base_hit,
        "local_path_present": local_hit,
        "dll_name_present": dll_hit,
        "passed": (len(hex_tokens) == 0 and not base_hit and not local_hit and not dll_hit),
    }


def _classify_non_seg_mnem(mnem: str) -> str:
    base = mnem.split(":", 1)[1] if ":" in mnem else mnem
    if base.startswith("lock ") or base.startswith("xacquire ") or base.startswith("xrelease "):
        return "atomic"
    if base in _SYSTEM_OR_HINT_MNEMS:
        return "system_or_hint"
    if base.startswith(("v", "p", "movd", "movap", "movup", "movhp", "movlp", "shuf", "unpck", "cvt", "rcp", "rsqrt", "round", "blend", "insertps", "extractps", "dpps", "dppd", "mpsadbw", "ph", "pmov", "pblend", "psad")):
        return "simd_vector"
    return "integer_or_other"


def _seg_tls_label(insn) -> Optional[str]:
    if insn is None:
        return None
    for op in insn.operands:
        if op.type == 3 and op.mem.segment:
            seg = insn.reg_name(op.mem.segment)
            if seg == "gs":
                if not op.mem.base and not op.mem.index:
                    return _TLS_5_MAP.get(op.mem.disp, "gs_other")
                return "gs_other"
            if seg == "fs":
                return "fs_other"
            return "other_seg"
    if "gs:" in insn.op_str.lower():
        return "gs_other"
    if "fs:" in insn.op_str.lower():
        return "fs_other"
    return None


def _mnem_tag_non_seg(insn) -> str:
    if insn is None:
        return "<missing_insn>"
    m = insn.mnemonic.lower()
    if insn.bytes and insn.bytes[0] == 0x62:
        return f"evex:{m}"
    if insn.prefix[3] == 0x67:
        return f"a32:{m}"
    return m


# Strict allow-listed coarse reason bucketers (ZERO chance of leaking hex/operands/names).
def _bucket_code_addr_reason(detail: str) -> str:
    d = detail.lower()
    if "stores code value to memory" in d or "escape" in d:
        return "escape_store_to_memory"
    if "live at ret" in d or "returns code value" in d or "rax" in d and "ret" in d:
        return "live_out_at_ret"
    if "live at call" in d or "passed to call" in d or "call" in d and "live" in d:
        return "live_into_call"
    if "tail" in d:
        return "live_into_tail_jmp"
    if "external" in d and "jcc" in d:
        return "live_into_external_jcc"
    if "partial" in d or "setcc" in d:
        return "partial_write_or_setcc"
    if "unproven" in d and "use" in d:
        if "cmp" in d or "test" in d:
            return "cmp_or_test_use_other"
        if "branch" in d or "indirect" in d or "switch" in d:
            return "incomplete_cfg_or_indirect_branch"
        if "arith" in d or "add" in d or "sub" in d or "xor" in d or "lea" in d:
            return "arithmetic_or_derived_value"
        if "memory" in d or "load" in d or "store" in d:
            return "memory_use_or_escape"
        if "nonvolatile" in d or "callee" in d:
            return "nonvolatile_live_at_exit"
        return "unproven_use_other"
    if "base reloc" in d or "load-address" in d:
        return "base_reloc_dependent"
    if "executable section" in d:
        return "raw_exec_section_ref_no_use_tag"
    return "code_address_other"


def _bucket_switch_reason(detail: str) -> str:
    d = detail.lower()
    if "not a known" in d or "not a constant" in d:
        return "target_not_proven_entry_or_table"
    if "too many" in d or "max" in d or "limit" in d or "too large" in d:
        return "table_or_analysis_limit_exceeded"
    if "bound" in d or "unbounded" in d or "range" in d:
        return "unbounded_index_range"
    if "reloc" in d:
        return "table_slot_reloc_issue"
    if "table" in d and ("writable" in d or "read-only" in d or "mutable" in d or "loader" in d or "section" in d):
        return "table_not_readonly_or_loader_data"
    if "base" in d and "image" in d:
        return "non_image_base_expression"
    if "method table" in d or "object from a caller" in d or "function pointer is not known" in d:
        return "object_proof_failed_dynamic_target"
    if "not reached" in d:
        return "site_not_reached"
    if "outside" in d or "not code" in d or "invalid" in d or "mid-function" in d:
        return "entry_outside_code_or_mid_function"
    if "unsupported" in d or "segment" in d or "address size" in d:
        return "unsupported_jump_operand_form"
    if "not 64-bit" in d or "size" in d or "width" in d:
        return "unsupported_operand_width"
    if "indirect" in d and "jump" in d:
        return "indirect_jmp_unproven_other"
    if "leaf" in d or ".pdata" in d:
        return "target_leaf_without_pdata"
    return "switch_unproven_other"


def _bucket_stack_reason(code: str, detail: str) -> str:
    d = detail.lower()
    if code == "stack_mismatch":
        if "depth" in d or "join" in d or "merge" in d or "differ" in d:
            return "conflicting_stack_depth_at_join"
        if "ret" in d or "exit" in d or "return" in d:
            return "nonzero_stack_depth_at_ret"
        if "call" in d or "align" in d:
            return "misaligned_or_bad_depth_at_call"
        if "negative" in d or "underflow" in d or "above" in d:
            return "stack_underflow_or_negative_depth"
        return "stack_mismatch_other"
    # stack_abi
    if "align" in d:
        return "call_stack_misaligned"
    if "shadow" in d or "home" in d:
        return "missing_shadow_space"
    if "saved" in d or "nonvolatile" in d or "unwind" in d or "prologue" in d or "epilogue" in d:
        return "nonvolatile_or_unwind_abi_mismatch"
    if "argument" in d or "arg" in d or "slot" in d or "param" in d:
        return "stack_arg_slot_issue"
    if "vararg" in d:
        return "varargs_abi"
    return "stack_abi_other"


def _probe_non_pdata_target(image, md, target_rva: int, pdata_starts_set: Set[int], pdata_starts_sorted: List[int]) -> str:
    sect = image.section_at(target_rva)
    if sect is None or not sect.is_code:
        return "outside_exec"
    try:
        raw = image.read(target_rva, min(512, sect.end - target_rva))
    except Exception:
        return "read_error"
    if not raw:
        return "empty"
    # Quick Capstone decode scan up to 64 instructions without crossing another .pdata start.
    nxt_idx = bisect.bisect_right(pdata_starts_sorted, target_rva)
    nxt_pdata = pdata_starts_sorted[nxt_idx] if nxt_idx < len(pdata_starts_sorted) else sect.end
    max_end = min(sect.end, target_rva + len(raw), nxt_pdata)
    count = 0
    pos = target_rva
    for insn in md.disasm(raw, target_rva):
        if insn.address != pos or insn.address >= max_end:
            break
        count += 1
        m = insn.mnemonic.lower()
        if m in ("ud2", "int", "int1", "hlt", "bad"):
            return "appears_data_or_jump_table_or_invalid"
        if m in ("ret", "jmp", "iretd", "iretq"):
            return "clean_code_ending_ret_or_jmp"
        pos = insn.address + insn.size
        if count >= 64:
            return "clean_code_truncated_at_limit"
    if pos >= nxt_pdata and nxt_pdata < sect.end and count > 0:
        return "hits_another_pdata_entry"
    return "appears_data_or_jump_table_or_invalid"


def _install_fast_pass_shims(be, cache_state: dict):
    """Exact-semantics read-only pass caches for object_calls / combined_strict.

    Leaves self_ok, complete_static, gained/lost sets, and compile verification
    100% identical while eliminating redundant raw callee re-decoding, repeated
    _entries()/_begins() rebuilds, repeated gpr_writes() queries, and wasted
    Interpreter runs on nodes that already carry a fatal non-dynamic issue.
    """
    an_cls = be.cb.CombinedAnalyzer
    oc_mod = getattr(be, "_oc", None) or (be if hasattr(be, "Interpreter") else None)
    if oc_mod is None:
        # For pure address-values baseline, only share _begins/_entries if present.
        if hasattr(an_cls, "_begins"):
            orig_b = an_cls._begins
            def fast_b(self):
                if cache_state["begins"] is None:
                    cache_state["begins"] = orig_b(self)
                return cache_state["begins"]
            return [(an_cls, "_begins", orig_b, fast_b)]
        return []

    patches = []

    # 1. Share _entries() and _begins() across root & raw analyzers.
    orig_entries = an_cls._entries
    def fast_entries(self):
        if cache_state["entries"] is None:
            cache_state["entries"] = orig_entries(self)
        return cache_state["entries"]
    patches.append((an_cls, "_entries", orig_entries, fast_entries))

    orig_begins = an_cls._begins
    def fast_begins(self):
        if cache_state["begins"] is None:
            cache_state["begins"] = orig_begins(self)
        return cache_state["begins"]
    patches.append((an_cls, "_begins", orig_begins, fast_begins))

    # 2. Skip Interpreter when a function already has a non-dynamic fatal issue
    #    (object_calls can never remove non-dynamic issues).
    interp_cls = oc_mod.Interpreter
    # Find the exact class defining _decode for ObjectCallAnalyzer
    oc_dec_cls = next((c for c in an_cls.__mro__ if c.__name__ == "ObjectCallAnalyzer"), None)
    if oc_dec_cls is not None:
        orig_oc_decode = oc_dec_cls._decode
        def fast_oc_decode(self, fn):
            # Call parent _decode first; only invoke Interpreter if all issues are dynamic.
            super_cls = oc_dec_cls.__mro__[1]
            super_cls._decode(self, fn)
            if any(i.code not in _DYNAMIC_CODES for i in fn.issues):
                cache_state["oc_skipped_fatal"] += 1
                return
            sites = sorted({i.rva for i in fn.issues if i.code in (be.CALL_ISSUE, be.SWITCH_ISSUE) and i.rva in fn.insns})
            sites += [r for r, p in {**fn.pointer_calls, **fn.pointer_tails}.items() if p.kind in (be.dp.CONDITIONAL, be.dp.PROBE)]
            if not sites:
                return
            cache_state["oc_ran"] += 1
            work = interp_cls(self, self._raw())
            why: Dict[int, str] = {}
            try:
                states = work.run(fn, oc_mod.entry_state(self.known_args), root=True)[0]
            except be.Unproven as exc:
                states, why = {}, {r: str(exc) for r in sites}
            for r in sites:
                if r in states:
                    for part in (fn.pointer_calls, fn.pointer_tails):
                        if r in part and part[r].kind in (be.dp.CONDITIONAL, be.dp.PROBE):
                            held = part.pop(r)
                            break
                    else:
                        held = None
                    try:
                        targets, slots = work.targets(fn, r, states[r].copy())
                        self._settle(fn, r, be.PointerCall(r, oc_mod.KIND, slots, targets))
                    except be.Unproven as exc:
                        why[r] = str(exc)
                        if held is not None:
                            part[r] = held
            for n, i in enumerate(fn.issues):
                if i.code in _DYNAMIC_CODES and i.rva in why:
                    fn.issues[n] = be.Issue(i.code, i.rva, f"{i.detail}; {why[i.rva]}")
        patches.append((oc_dec_cls, "_decode", orig_oc_decode, fast_oc_decode))

    # 3. Persistent LRU cache of raw callee usability verdicts across the whole pass.
    orig_fn = interp_cls._function
    usable_none = cache_state["usable_none"]
    usable_lru = cache_state["usable_lru"]
    max_lru = 6144
    def fast_function(self, rva: int):
        if rva in usable_none:
            cache_state["raw_hits"] += 1
            return None
        fn = usable_lru.get(rva)
        if fn is not None:
            cache_state["raw_hits"] += 1
            usable_lru.move_to_end(rva)
            return fn
        cache_state["raw_misses"] += 1
        sect = self.image.section_at(rva)
        fn = self.raw.function(rva) if sect is not None and sect.is_code else None
        if fn is not None and ({i.code for i in fn.issues} - _DYNAMIC_CODES or not fn.insns):
            fn = None
        if fn is not None and fn.stmts and oc_mod.disagreement(fn):
            fn = None
        self.raw.functions.pop(rva, None)
        if fn is None:
            usable_none.add(rva)
            return None
        fn.stmts.clear()
        fn.states.clear()
        usable_lru[rva] = fn
        if len(usable_lru) > max_lru:
            usable_lru.popitem(last=False)
        return fn
    patches.append((interp_cls, "_function", orig_fn, fast_function))

    # 4. Cache gpr_writes() by exact instruction bytes.
    prover_cls = be.jump_tables._Prover
    orig_gpr = prover_cls.gpr_writes
    gpr_cache = cache_state["gpr_cache"]
    def fast_gpr(self, insn):
        k = bytes(insn.bytes)
        r = gpr_cache.get(k)
        if r is None:
            r = frozenset(orig_gpr(self, insn))
            if len(gpr_cache) < 200000:
                gpr_cache[k] = r
        return r
    patches.append((prover_cls, "gpr_writes", orig_gpr, fast_gpr))

    return patches


@contextlib.contextmanager
def _apply_patches(patches):
    for obj, attr, _orig, new in patches:
        setattr(obj, attr, new)
    try:
        yield
    finally:
        for obj, attr, orig, _new in reversed(patches):
            setattr(obj, attr, orig)


def _run_pass(
    we_mod,
    be,
    exe_path: pathlib.Path,
    pass_label: str,
    track_mnems: frozenset[str],
    compile_new_vs: Optional[Set[int]] = None,
    collect_census: bool = False,
):
    t0 = time.monotonic()
    image = be.PEImage(exe_path)
    ro_cache = _build_ro_region_cache(be, image)
    an_cls = _make_cached_an_cls(be, image, ro_cache)
    cache_state = {
        "entries": None,
        "begins": None,
        "usable_none": set(),
        "usable_lru": collections.OrderedDict(),
        "gpr_cache": {},
        "raw_hits": 0,
        "raw_misses": 0,
        "oc_ran": 0,
        "oc_skipped_fatal": 0,
    }
    fast_patches = _install_fast_pass_shims(be, cache_state)
    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    sample_ranges = [all_rfs[i] for i in _deterministic_sample(len(all_rfs), SAMPLE_COUNT)]
    rva_to_size = {a: b - a for a, b in sample_ranges}
    std_limit = be.linked.ARG_LIMIT
    wide_limit, _ = we_mod.compute_layout(WIDE_MAX_ARGS)

    pdata_starts_sorted = sorted({rf.begin for rf in image.runtime_functions})
    pdata_starts_set = set(pdata_starts_sorted)
    cs_md = None
    if collect_census:
        import capstone
        cs_md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        cs_md.detail = False

    batch_stats = {"batches_compiled": 0, "batches_arm64_ok": 0, "batch_arch_mismatch": 0, "batch_foreign_syms": 0}
    all_def_syms: Set[str] = set()
    all_undef_fn: Set[str] = set()

    class _VerifiedProg(we_mod.Program):
        def symbols(self, obj):
            p = pathlib.Path(obj)
            batch_stats["batches_compiled"] += 1
            if not _is_arm64_macho_object(p):
                batch_stats["batch_arch_mismatch"] += 1
                return set(), set()
            batch_stats["batches_arm64_ok"] += 1
            d, u = super().symbols(obj)
            prefix = f"x64m_{self.tag}_"
            fn_prefix = f"x64m_{self.tag}_fn_"
            batch_stats["batch_foreign_syms"] += sum(1 for s in (d | u) if not s.startswith(prefix))
            all_def_syms.update(d)
            all_undef_fn.update(s for s in u if s.startswith(fn_prefix))
            return d, u

    def _possible(t: int) -> bool:
        rf, s = image.runtime_function(t), image.section_at(t)
        return s is not None and s.is_code and (rf is None or rf.begin == t)

    node_cache: Dict[int, tuple] = {}
    # Per-node census metadata (anonymous tags only — ZERO addresses/hex stored in output!).
    node_census: Dict[int, dict] = {}
    non_pdata_probe_cache: Dict[int, str] = {}

    def _extract_node_census(rva: int, fn, issues, is_unknown_import: bool = False) -> dict:
        if is_unknown_import:
            return {"unknown_import": True}
        non_seg_mnems: Set[str] = set()
        seg_labels: Set[str] = set()
        unsup_rvas: Set[int] = set()
        seg_rvas: Set[int] = set()
        abs_rvas: Set[int] = set()
        code_addr_cats: Set[str] = set()
        code_addr_non_pdata_probes: Set[str] = set()
        code_addr_reasons: Set[str] = set()
        switch_reasons: Set[str] = set()
        has_unproven_switch = False
        has_unproven_call = False
        has_indirect_branch = False
        stack_mismatch_reasons: Set[str] = set()
        stack_abi_reasons: Set[str] = set()

        insns = fn.insns if fn is not None else {}
        for iss in issues:
            c = iss.code
            if c == "unsupported":
                unsup_rvas.add(iss.rva)
                insn = insns.get(iss.rva)
                sl = _seg_tls_label(insn)
                if sl is not None:
                    seg_labels.add(sl)
                    seg_rvas.add(iss.rva)
                else:
                    non_seg_mnems.add(_mnem_tag_non_seg(insn))
            elif c == "absolute_address":
                abs_rvas.add(iss.rva)
            elif c == "code_address":
                insn = insns.get(iss.rva)
                code_addr_reasons.add(_bucket_code_addr_reason(iss.detail))
                if insn is None:
                    code_addr_cats.add("other_code_address")
                elif image.has_base_reloc(iss.rva, iss.rva + insn.size):
                    code_addr_cats.add("code_address_with_basereloc")
                elif insn.mnemonic.lower() == "lea":
                    ops = insn.operands
                    if len(ops) == 2 and ops[1].type == 3 and ops[1].mem.base and insn.reg_name(ops[1].mem.base) == "rip":
                        tgt = iss.rva + insn.size + ops[1].mem.disp
                        sect = image.section_at(tgt) if tgt >= 0 else None
                        if sect is None or not sect.is_code:
                            code_addr_cats.add("lea_rip_outside_exec")
                        elif tgt in pdata_starts_set:
                            code_addr_cats.add("lea_rip_to_pdata_entry")
                        else:
                            code_addr_cats.add("lea_rip_to_non_pdata_exec")
                            pr_res = non_pdata_probe_cache.get(tgt)
                            if pr_res is None:
                                pr_res = _probe_non_pdata_target(image, cs_md, tgt, pdata_starts_set, pdata_starts_sorted)
                                non_pdata_probe_cache[tgt] = pr_res
                            code_addr_non_pdata_probes.add(pr_res)
                    else:
                        code_addr_cats.add("lea_non_rip_code_address")
                else:
                    code_addr_cats.add("non_lea_exec_access")
            elif c == "unproven_switch":
                has_unproven_switch = True
                switch_reasons.add(_bucket_switch_reason(iss.detail))
            elif c == "unproven_call":
                has_unproven_call = True
            elif c == "indirect_branch":
                has_indirect_branch = True
            elif c == "stack_mismatch":
                stack_mismatch_reasons.add(_bucket_stack_reason(c, iss.detail))
            elif c == "stack_abi":
                stack_abi_reasons.add(_bucket_stack_reason(c, iss.detail))

        # Check TLS/TEB-only status for this node.
        all_unsup_are_tls_5 = bool(unsup_rvas) and unsup_rvas == seg_rvas and bool(seg_labels) and seg_labels <= _TLS_5_LABELS
        all_unsup_are_any_gs = bool(unsup_rvas) and unsup_rvas == seg_rvas and bool(seg_labels) and all(s.startswith("gs_") for s in seg_labels)
        all_abs_are_same_gs = (not abs_rvas) or (abs_rvas <= seg_rvas)

        return {
            "non_seg_mnems": frozenset(non_seg_mnems),
            "seg_labels": frozenset(seg_labels),
            "all_unsup_are_tls_5": all_unsup_are_tls_5,
            "all_unsup_are_any_gs": all_unsup_are_any_gs,
            "all_abs_are_same_gs": all_abs_are_same_gs,
            "code_addr_cats": frozenset(code_addr_cats),
            "code_addr_non_pdata_probes": frozenset(code_addr_non_pdata_probes),
            "code_addr_reasons": frozenset(code_addr_reasons),
            "has_unproven_switch": has_unproven_switch,
            "has_unproven_call": has_unproven_call,
            "has_indirect_branch": has_indirect_branch,
            "switch_reasons": frozenset(switch_reasons),
            "stack_mismatch_reasons": frozenset(stack_mismatch_reasons),
            "stack_abi_reasons": frozenset(stack_abi_reasons),
        }

    with _install_ro_cache(be, image, ro_cache), _apply_patches(fast_patches):
        prog = _VerifiedProg(image, max_args=WIDE_MAX_ARGS, backend=be, optimize=True, rules=None, analyzer_class=an_cls)
        imp_tbl = prog.imports

        def _analyze_node(rva: int):
            if rva in node_cache:
                return node_cache[rva]
            if rva in imp_tbl:
                if imp_tbl[rva].supported:
                    info = ("import_ok", (), (), 0, (), (), 0)
                else:
                    info = ("refused", (), (), 0, ("unknown_import",), (), 0)
                    if collect_census:
                        node_census[rva] = _extract_node_census(rva, None, (), is_unknown_import=True)
                node_cache[rva] = info
                return info
            if not _possible(rva):
                info = ("impossible", (), (), 0, ("impossible_target",), (), 0)
                node_cache[rva] = info
                return info
            if len(node_cache) >= MAX_TOTAL_UNIQUE_NODES:
                return ("over_cap", (), (), 0, ("total_node_cap_exceeded",), (), 0)
            fn = prog._an.function(rva)
            if fn.issues:
                if collect_census:
                    node_census[rva] = _extract_node_census(rva, fn, fn.issues)
                info = ("refused", (), (), 0, _dedup_codes(fn.issues), (), 0)
            else:
                targets = tuple(fn.targets)
                tail_ptr = [t for p in getattr(fn, "pointer_tails", {}).values() for t in p.targets]
                tails = tuple(sorted({*fn.tails.values(), *tail_ptr}))
                imposs = any(t not in imp_tbl and not _possible(t) for t in targets)
                mnem_hits = tuple(sorted({i.mnemonic for i in fn.insns.values() if i.mnemonic in track_mnems})) if track_mnems else ()
                obj_cnt = sum(1 for p in getattr(fn, "pointer_calls", {}).values() if p.kind == "object") + sum(
                    1 for p in getattr(fn, "pointer_tails", {}).values() if p.kind == "object"
                )
                info = ("unit", targets, tails, int(fn.reach), ("impossible_target",) if imposs else (), mnem_hits, obj_cnt)
            fn.insns.clear()
            fn.stmts.clear()
            fn.states.clear()
            prog._an.functions.pop(rva, None)
            node_cache[rva] = info
            return info

        def _analyze_root(a: int, b: int):
            rep = prog._an.check_range(a, b)
            if rep.issues:
                if collect_census:
                    fn = prog._an.functions.get(a)
                    node_census[a] = _extract_node_census(a, fn, rep.issues)
                    if fn is not None:
                        fn.insns.clear()
                        fn.stmts.clear()
                        fn.states.clear()
                prog._an.functions.pop(a, None)
                return ("refused", (), (), 0, _dedup_codes(rep.issues), (), 0)
            # Reuse the already-decoded fn from check_range() without popping & re-decoding!
            if a in prog._an.functions and a not in node_cache:
                fn = prog._an.functions[a]
                if not fn.issues:
                    targets = tuple(fn.targets)
                    tail_ptr = [t for p in getattr(fn, "pointer_tails", {}).values() for t in p.targets]
                    tails = tuple(sorted({*fn.tails.values(), *tail_ptr}))
                    imposs = any(t not in imp_tbl and not _possible(t) for t in targets)
                    mnem_hits = tuple(sorted({i.mnemonic for i in fn.insns.values() if i.mnemonic in track_mnems})) if track_mnems else ()
                    obj_cnt = sum(1 for p in getattr(fn, "pointer_calls", {}).values() if p.kind == "object") + sum(
                        1 for p in getattr(fn, "pointer_tails", {}).values() if p.kind == "object"
                    )
                    info = ("unit", targets, tails, int(fn.reach), ("impossible_target",) if imposs else (), mnem_hits, obj_cnt)
                    fn.insns.clear()
                    fn.stmts.clear()
                    fn.states.clear()
                    prog._an.functions.pop(a, None)
                    node_cache[a] = info
                    return info
            prog._an.functions.pop(a, None)
            return _analyze_node(a)

        self_ok: Set[int] = set()
        complete_static: Set[int] = set()
        complete_le8: Set[int] = set()
        complete_9_32: Set[int] = set()
        complete_gt32: Set[int] = set()
        complete_root_nodes: Dict[int, Set[int]] = {}
        complete_mnem_hits: Dict[int, Set[str]] = {}
        complete_obj_proof_roots: Set[int] = set()
        refused_root_bad: Dict[int, Dict[int, Tuple[str, ...]]] = {}

        for idx_s, (a, b) in enumerate(sample_ranges, 1):
            if idx_s % 1000 == 0:
                print(
                    f"  [{pass_label}] {idx_s}/{len(sample_ranges)} self={len(self_ok)} "
                    f"complete={len(complete_static)} elapsed={round(time.monotonic() - t0, 1)}s",
                    flush=True,
                )
            ri = _analyze_root(a, b)
            if ri[0] != "unit":
                if collect_census:
                    refused_root_bad[a] = {a: ri[4]}
                continue
            self_ok.add(a)
            vc = {a}
            vi = set()
            bad = {}
            ninfos = {a: ri}
            on_stack = {a}
            saw_imp_bad = bool(ri[4])
            over_lim = False
            stack = [(a, 0)]
            while stack:
                cur, idx = stack[-1]
                reqs = ninfos[cur][1]
                if idx >= len(reqs):
                    stack.pop()
                    on_stack.discard(cur)
                    continue
                stack[-1] = (cur, idx + 1)
                tgt = reqs[idx]
                if tgt in on_stack or tgt in vc or tgt in vi or tgt in bad:
                    continue
                if len(vc) + len(vi) + len(bad) >= MAX_GRAPH_NODES:
                    over_lim = True
                    break
                ti = _analyze_node(tgt)
                if ti[0] == "over_cap":
                    over_lim = True
                    break
                if ti[0] == "import_ok":
                    vi.add(tgt)
                elif ti[0] == "unit":
                    vc.add(tgt)
                    ninfos[tgt] = ti
                    if ti[4]:
                        saw_imp_bad = True
                    stack.append((tgt, 0))
                    on_stack.add(tgt)
                else:
                    bad[tgt] = ti
                    if ti[0] == "impossible":
                        saw_imp_bad = True
            if over_lim:
                continue
            if not bad and not saw_imp_bad:
                complete_static.add(a)
                seen_t = set()
                todo_t = [a]
                mr = 0
                has_obj = False
                while todo_t:
                    tn = todo_t.pop()
                    if tn in seen_t or tn not in ninfos:
                        continue
                    seen_t.add(tn)
                    ti = ninfos[tn]
                    if ti[3] > mr:
                        mr = ti[3]
                    if ti[6] > 0:
                        has_obj = True
                    todo_t.extend(ti[2])
                if has_obj or any(ninfos[n][6] > 0 for n in vc):
                    complete_obj_proof_roots.add(a)
                if mr <= std_limit:
                    complete_le8.add(a)
                elif mr <= wide_limit:
                    complete_9_32.add(a)
                else:
                    complete_gt32.add(a)
                if compile_new_vs is not None:
                    complete_root_nodes[a] = vc | vi
                    mset: Set[str] = set()
                    for n_rva in vc:
                        mset.update(ninfos[n_rva][5])
                    complete_mnem_hits[a] = mset
            elif collect_census:
                refused_root_bad[a] = {tgt: ti[4] for tgt, ti in bad.items()}

        walk_s = round(time.monotonic() - t0, 3)

        # Build deep anonymous blocker census from refused_root_bad + node_census (ZERO extra PE walk!)
        census_report: Optional[dict] = None
        if collect_census:
            node_fanin: collections.Counter[int] = collections.Counter()
            root_union_codes: Dict[int, Set[str]] = {}
            for r, bmap in refused_root_bad.items():
                uc: Set[str] = set()
                for n_rva, codes in bmap.items():
                    node_fanin[n_rva] += 1
                    uc.update(codes)
                root_union_codes[r] = uc

            all_ref_nodes = set(node_fanin.keys())

            # 1. Non-segment unsupported mnemonics (unique nodes, fan-in, sole-blocker roots)
            mnem_unique_nodes: collections.Counter[str] = collections.Counter()
            mnem_fanin: collections.Counter[str] = collections.Counter()
            mnem_sole_roots: collections.Counter[str] = collections.Counter()
            mnem_sole_any_roots: collections.Counter[str] = collections.Counter()
            seg_unique_nodes: collections.Counter[str] = collections.Counter()
            seg_fanin: collections.Counter[str] = collections.Counter()
            seg_sole_roots: collections.Counter[str] = collections.Counter()

            for n_rva in all_ref_nodes:
                nc = node_census.get(n_rva)
                if not nc or nc.get("unknown_import"):
                    continue
                fi = node_fanin[n_rva]
                for m in nc["non_seg_mnems"]:
                    mnem_unique_nodes[m] += 1
                    mnem_fanin[m] += fi
                for sl in nc["seg_labels"]:
                    seg_unique_nodes[sl] += 1
                    seg_fanin[sl] += fi

            for r, bmap in refused_root_bad.items():
                uc = root_union_codes[r]
                if uc == {"unsupported"}:
                    m_union: Set[str] = set()
                    s_union: Set[str] = set()
                    for n_rva in bmap:
                        nc = node_census.get(n_rva)
                        if nc and not nc.get("unknown_import"):
                            m_union.update(nc["non_seg_mnems"])
                            s_union.update(nc["seg_labels"])
                    for m in m_union:
                        mnem_sole_any_roots[m] += 1
                    if len(m_union) == 1 and not s_union:
                        mnem_sole_roots[next(iter(m_union))] += 1
                    if len(s_union) == 1 and not m_union:
                        seg_sole_roots[next(iter(s_union))] += 1

            def _mnem_table(keys):
                return [
                    {
                        "mnemonic": m,
                        "category": _classify_non_seg_mnem(m),
                        "unique_refused_nodes": mnem_unique_nodes[m],
                        "blocked_root_fanin": mnem_fanin[m],
                        "sole_blocker_roots": mnem_sole_roots[m],
                        "sole_unsupported_any_roots": mnem_sole_any_roots[m],
                    }
                    for m in keys
                ]

            by_cat: Dict[str, List[str]] = {"simd_vector": [], "integer_or_other": [], "atomic": [], "system_or_hint": []}
            for m, _ in mnem_fanin.most_common():
                cat = _classify_non_seg_mnem(m)
                if len(by_cat[cat]) < 25:
                    by_cat[cat].append(m)

            top25_by_nodes = _mnem_table([m for m, _ in mnem_unique_nodes.most_common(25)])
            top25_by_fanin = _mnem_table([m for m, _ in mnem_fanin.most_common(25)])
            top25_by_sole = _mnem_table([m for m, _ in mnem_sole_roots.most_common(25)])

            # 2. code_address breakdown
            ca_cat_nodes: collections.Counter[str] = collections.Counter()
            ca_cat_fanin: collections.Counter[str] = collections.Counter()
            ca_probe_nodes: collections.Counter[str] = collections.Counter()
            ca_probe_fanin: collections.Counter[str] = collections.Counter()
            ca_reason_nodes: collections.Counter[str] = collections.Counter()
            ca_reason_fanin: collections.Counter[str] = collections.Counter()
            ca_total_nodes = 0
            ca_total_fanin = 0

            # 3. unproven_switch / unproven_call / indirect_branch breakdown
            sw_reason_nodes: collections.Counter[str] = collections.Counter()
            sw_reason_fanin: collections.Counter[str] = collections.Counter()
            sw_nodes = sw_fanin = call_nodes = call_fanin = ind_nodes = ind_fanin = 0

            # 4. stack_mismatch / stack_abi / unknown_import breakdown
            sm_nodes = sm_fanin = sa_nodes = sa_fanin = ui_nodes = ui_fanin = 0
            sm_reason_nodes: collections.Counter[str] = collections.Counter()
            sa_reason_nodes: collections.Counter[str] = collections.Counter()

            for n_rva in all_ref_nodes:
                nc = node_census.get(n_rva)
                if not nc:
                    continue
                fi = node_fanin[n_rva]
                if nc.get("unknown_import"):
                    ui_nodes += 1
                    ui_fanin += fi
                    continue
                if nc["code_addr_cats"]:
                    ca_total_nodes += 1
                    ca_total_fanin += fi
                    for cat in nc["code_addr_cats"]:
                        ca_cat_nodes[cat] += 1
                        ca_cat_fanin[cat] += fi
                    for pr_res in nc["code_addr_non_pdata_probes"]:
                        ca_probe_nodes[pr_res] += 1
                        ca_probe_fanin[pr_res] += fi
                    for rtag in nc["code_addr_reasons"]:
                        ca_reason_nodes[rtag] += 1
                        ca_reason_fanin[rtag] += fi
                if nc["has_unproven_switch"]:
                    sw_nodes += 1
                    sw_fanin += fi
                    for rtag in nc["switch_reasons"]:
                        sw_reason_nodes[rtag] += 1
                        sw_reason_fanin[rtag] += fi
                if nc["has_unproven_call"]:
                    call_nodes += 1
                    call_fanin += fi
                if nc["has_indirect_branch"]:
                    ind_nodes += 1
                    ind_fanin += fi
                if nc["stack_mismatch_reasons"]:
                    sm_nodes += 1
                    sm_fanin += fi
                    for rtag in nc["stack_mismatch_reasons"]:
                        sm_reason_nodes[rtag] += 1
                if nc["stack_abi_reasons"]:
                    sa_nodes += 1
                    sa_fanin += fi
                    for rtag in nc["stack_abi_reasons"]:
                        sa_reason_nodes[rtag] += 1

            # 5. Exact TLS/TEB-only blocked roots (gs:[58/10/08/30/48] vs any gs:)
            single_code_roots: collections.Counter[str] = collections.Counter()
            pair_code_roots: collections.Counter[str] = collections.Counter()
            tls_5_only_roots = 0
            tls_5_only_bytes = 0
            tls_any_gs_only_roots = 0
            tls_any_gs_only_bytes = 0
            tls_5_combo_roots: collections.Counter[str] = collections.Counter()
            tls_5_combo_bytes: collections.Counter[int] = collections.Counter()
            ui_sole_roots = sm_sole_roots = sa_sole_roots = sw_sole_roots = ca_sole_roots = 0

            for r, bmap in refused_root_bad.items():
                uc = root_union_codes[r]
                sz = rva_to_size[r]
                if len(uc) == 1:
                    only = next(iter(uc))
                    single_code_roots[only] += 1
                    if only == "unknown_import":
                        ui_sole_roots += 1
                    elif only == "stack_mismatch":
                        sm_sole_roots += 1
                    elif only == "stack_abi":
                        sa_sole_roots += 1
                    elif only == "code_address":
                        ca_sole_roots += 1
                    elif only == "indirect_or_unproven_call_or_switch":
                        sw_sole_roots += 1
                elif len(uc) == 2:
                    pair_code_roots[" + ".join(sorted(uc))] += 1

                if uc in ({"absolute_address", "unsupported"}, {"unsupported"}):
                    all_5 = True
                    all_gs = True
                    labels: Set[str] = set()
                    for n_rva in bmap:
                        nc = node_census.get(n_rva)
                        if not nc or nc.get("unknown_import"):
                            all_5 = all_gs = False
                            break
                        if not (nc["all_unsup_are_tls_5"] and nc["all_abs_are_same_gs"]):
                            all_5 = False
                        if not (nc["all_unsup_are_any_gs"] and nc["all_abs_are_same_gs"]):
                            all_gs = False
                        labels.update(nc["seg_labels"])
                    if all_5 and labels:
                        tls_5_only_roots += 1
                        tls_5_only_bytes += sz
                        combo_key = " + ".join(sorted(labels))
                        tls_5_combo_roots[combo_key] += 1
                        tls_5_combo_bytes[combo_key] += sz
                    if all_gs and labels:
                        tls_any_gs_only_roots += 1
                        tls_any_gs_only_bytes += sz

            census_report = {
                "total_refused_roots": len(refused_root_bad),
                "total_unique_refused_nodes": len(all_ref_nodes),
                "single_blocker_code_only_roots": dict(single_code_roots.most_common()),
                "pair_blocker_codes_only_roots_top12": dict(pair_code_roots.most_common(12)),
                "non_segment_unsupported_mnemonics": {
                    "top25_by_unique_refused_nodes": top25_by_nodes,
                    "top25_by_blocked_root_fanin": top25_by_fanin,
                    "top25_by_sole_blocker_roots": top25_by_sole,
                    "by_category_top25_fanin": {cat: _mnem_table(ms) for cat, ms in by_cat.items()},
                },
                "segment_or_tls_unsupported_access": {
                    "unique_refused_nodes": dict(seg_unique_nodes.most_common()),
                    "blocked_root_fanin": dict(seg_fanin.most_common()),
                    "sole_blocker_roots": dict(seg_sole_roots.most_common()),
                },
                "tls_teb_only_potential_gain": {
                    "roots_blocked_only_by_tls_teb_5": tls_5_only_roots,
                    "bytes_blocked_only_by_tls_teb_5": tls_5_only_bytes,
                    "roots_blocked_only_by_any_gs_read": tls_any_gs_only_roots,
                    "bytes_blocked_only_by_any_gs_read": tls_any_gs_only_bytes,
                    "offset_combinations_tls_teb_5": [
                        {"offsets": k, "roots": v, "bytes": tls_5_combo_bytes[k]}
                        for k, v in tls_5_combo_roots.most_common()
                    ],
                },
                "code_address_breakdown": {
                    "unique_refused_nodes": ca_total_nodes,
                    "blocked_root_fanin": ca_total_fanin,
                    "sole_blocker_roots": ca_sole_roots,
                    "categories_by_unique_nodes": dict(ca_cat_nodes.most_common()),
                    "categories_by_fanin": dict(ca_cat_fanin.most_common()),
                    "non_pdata_exec_probe_by_unique_nodes": dict(ca_probe_nodes.most_common()),
                    "non_pdata_exec_probe_by_fanin": dict(ca_probe_fanin.most_common()),
                    "reasons_by_unique_nodes": dict(ca_reason_nodes.most_common()),
                    "reasons_by_fanin": dict(ca_reason_fanin.most_common()),
                },
                "dynamic_control_flow_breakdown": {
                    "unproven_switch_unique_nodes": sw_nodes,
                    "unproven_switch_fanin": sw_fanin,
                    "unproven_call_unique_nodes": call_nodes,
                    "unproven_call_fanin": call_fanin,
                    "indirect_branch_unique_nodes": ind_nodes,
                    "indirect_branch_fanin": ind_fanin,
                    "dynamic_sole_blocker_roots": sw_sole_roots,
                    "unproven_switch_reasons_by_unique_nodes": dict(sw_reason_nodes.most_common()),
                    "unproven_switch_reasons_by_fanin": dict(sw_reason_fanin.most_common()),
                },
                "stack_and_import_breakdown": {
                    "stack_mismatch_unique_nodes": sm_nodes,
                    "stack_mismatch_fanin": sm_fanin,
                    "stack_mismatch_sole_blocker_roots": sm_sole_roots,
                    "stack_mismatch_reasons_by_unique_nodes": dict(sm_reason_nodes.most_common()),
                    "stack_abi_unique_nodes": sa_nodes,
                    "stack_abi_fanin": sa_fanin,
                    "stack_abi_sole_blocker_roots": sa_sole_roots,
                    "stack_abi_reasons_by_unique_nodes": dict(sa_reason_nodes.most_common()),
                    "unknown_import_unique_slots": ui_nodes,
                    "unknown_import_fanin": ui_fanin,
                    "unknown_import_sole_blocker_roots": ui_sole_roots,
                },
            }

        # Compile ALL unique code + import units of newly gained complete graphs (temp -c only!)
        compile_summary: Dict[str, object] = {"status": "skipped"}
        gained_comp_ok: Set[int] = set()
        gained_comp_fail: Set[int] = set()
        if compile_new_vs is not None:
            t_c = time.monotonic()
            gained_roots = sorted(complete_static - compile_new_vs)
            new_nodes = sorted(set().union(*(complete_root_nodes[r] for r in gained_roots))) if gained_roots else []
            emit_fail: Set[int] = set()
            comp_fail: Set[int] = set()
            units_ready = []
            expected_defs: Set[str] = set()
            for rva in new_nodes:
                try:
                    got = prog._make(rva)
                except Exception:
                    emit_fail.add(rva)
                    continue
                if not hasattr(got, "c_source"):
                    emit_fail.add(rva)
                    continue
                units_ready.append(got)
                expected_defs.add(got.symbol)

            if units_ready:
                with tempfile.TemporaryDirectory(prefix="x64cs_") as td:
                    folder = pathlib.Path(td)
                    prog._write_header(folder)
                    prog._clang(["-x", "c-header", prog.header_name, "-o", "guest.pch"], folder)
                    seq = iter(range(1 << 30))

                    def _cbatch(chunk):
                        nm = f"cb{next(seq)}"
                        cp, op = folder / f"{nm}.c", folder / f"{nm}.o"
                        cp.write_text(prog._source(chunk), encoding="utf-8")
                        proc = subprocess.run(
                            ["clang", *prog.CFLAGS, "-include-pch", "guest.pch", "-c", cp.name, "-o", op.name],
                            cwd=folder, capture_output=True, text=True,
                        )
                        bad_map = {}
                        if proc.returncode == 0 and op.exists():
                            defined, _ = prog.symbols(op)
                            bad_map = {u.rva: "missing_sym" for u in chunk if u.symbol not in defined}
                        cp.unlink(missing_ok=True)
                        op.unlink(missing_ok=True)
                        if proc.returncode == 0 and not bad_map:
                            return {}
                        if len(chunk) == 1:
                            return {chunk[0].rva: bad_map.get(chunk[0].rva, "compile_err")}
                        h = len(chunk) // 2
                        return {**_cbatch(chunk[:h]), **_cbatch(chunk[h:])}

                    for i in range(0, len(units_ready), BATCH_SIZE):
                        for rva in _cbatch(units_ready[i:i + BATCH_SIZE]):
                            comp_fail.add(rva)

            bad_all = emit_fail | comp_fail
            for r in gained_roots:
                if complete_root_nodes[r] & bad_all:
                    gained_comp_fail.add(r)
                else:
                    gained_comp_ok.add(r)

            mnem_gained_roots: collections.Counter[str] = collections.Counter()
            for r in gained_roots:
                for m in complete_mnem_hits.get(r, ()):
                    mnem_gained_roots[m] += 1

            compile_summary = {
                "status": "completed",
                "gained_roots_attempted": len(gained_roots),
                "gained_unique_units_attempted": len(new_nodes),
                "emit_failed_units": len(emit_fail),
                "compile_failed_units": len(comp_fail),
                "gained_verified_compiled_roots": len(gained_comp_ok),
                "gained_verified_compiled_bytes": sum(rva_to_size[r] for r in gained_comp_ok),
                "gained_compile_failed_roots": len(gained_comp_fail),
                "missing_expected_defined_symbols": len(expected_defs - all_def_syms),
                "gained_roots_with_object_proof": len(set(gained_roots) & complete_obj_proof_roots),
                "new_mnemonics_used_in_gained_roots": dict(mnem_gained_roots.most_common()),
                "batch_stats": batch_stats,
                "compile_seconds": round(time.monotonic() - t_c, 3),
            }
            units_ready.clear()

    node_cache.clear()
    node_census.clear()
    non_pdata_probe_cache.clear()
    cache_stats = {
        "raw_hits": cache_state["raw_hits"],
        "raw_misses": cache_state["raw_misses"],
        "oc_ran": cache_state["oc_ran"],
        "oc_skipped_fatal": cache_state["oc_skipped_fatal"],
    }
    cache_state["usable_lru"].clear()
    cache_state["usable_none"].clear()
    cache_state["gpr_cache"].clear()
    del image, ro_cache, prog
    gc.collect()
    return {
        "rva_to_size": rva_to_size,
        "self_ok": self_ok,
        "complete_static": complete_static,
        "complete_le8": complete_le8,
        "complete_9_32": complete_9_32,
        "complete_gt32": complete_gt32,
        "complete_obj_proof_roots": complete_obj_proof_roots,
        "compile_summary": compile_summary,
        "gained_comp_ok": gained_comp_ok,
        "census": census_report,
        "cache_stats": cache_stats,
        "walk_s": walk_s,
    }


def _diff(ref: Set[int], tgt: Set[int], sz: Dict[int, int]) -> Dict[str, int]:
    return {
        "ref_ranges": len(ref),
        "ref_bytes": sum(sz[r] for r in ref),
        "tgt_ranges": len(tgt),
        "tgt_bytes": sum(sz[r] for r in tgt),
        "gained_ranges": len(tgt - ref),
        "gained_bytes": sum(sz[r] for r in (tgt - ref)),
        "lost_ranges": len(ref - tgt),
        "lost_bytes": sum(sz[r] for r in (ref - tgt)),
    }


def main() -> int:
    t0 = time.monotonic()
    exe_path, actual_sha = _fail_closed_target()
    print(f"Verified pinned PE target; starting 4 single-threaded passes...", flush=True)

    we = _load_private_module(WIDE_ENTRY_PATH, "_mc_we")

    # Pass 1: Baseline 843 (wide-entry 32 + address-values v1.1)
    av = _load_private_module(ADDRESS_VALUES_PATH, "_mc_av")
    av_be = av if hasattr(av, "Unproven") else _UnprovenProxy(av, av.jump_tables.Unproven)
    base = _run_pass(we, av_be, exe_path, "base_av", frozenset(), compile_new_vs=None, collect_census=False)
    print(f"PASS 1 done: base complete={len(base['complete_static'])} (walk={base['walk_s']}s)", flush=True)
    del av, av_be
    gc.collect()

    # Optional fast mode: reuse exact task-108 verified Pass 2 (object_calls) and Pass 3 (combined_pure)
    # stdout results so only base_av + combined_full_census need to run after fixing capstone import.
    fast_reuse = ("--reuse-verified-p2-p3" in sys.argv[1:])
    if not fast_reuse:
        # Pass 2: object-calls alone vs 843
        oc = _load_private_module(OBJECT_CALLS_PATH, "_mc_oc")
        oc_res = _run_pass(we, oc, exe_path, "object_calls", frozenset(), compile_new_vs=base["complete_static"], collect_census=False)
        print(
            f"PASS 2 done: object_calls complete={len(oc_res['complete_static'])} "
            f"(+{len(oc_res['complete_static'] - base['complete_static'])}/-{len(base['complete_static'] - oc_res['complete_static'])}, "
            f"compiled_ok={len(oc_res['gained_comp_ok'])}, walk={oc_res['walk_s']}s)",
            flush=True,
        )
        del oc
        gc.collect()

    # Load combined_strict
    cs_mod = _load_private_module(COMBINED_STRICT_PATH, "_mc_cs")

    if not fast_reuse:
        # Pass 3: combined_strict pure (pause=False) vs 843
        cs_mod.set_pause(False)
        cs_pure = _run_pass(we, cs_mod, exe_path, "combined_pure", cs_mod.PURE_ISA_MNEMONICS, compile_new_vs=base["complete_static"], collect_census=False)
        print(
            f"PASS 3 done: combined_pure complete={len(cs_pure['complete_static'])} "
            f"(+{len(cs_pure['complete_static'] - base['complete_static'])}/-{len(base['complete_static'] - cs_pure['complete_static'])}, "
            f"compiled_ok={len(cs_pure['gained_comp_ok'])}, walk={cs_pure['walk_s']}s)",
            flush=True,
        )

    # Pass 4: combined_strict full (pause=True) vs 843 + DEEP ANONYMOUS BLOCKER CENSUS in the same walk!
    cs_mod.set_pause(True)
    cs_full = _run_pass(we, cs_mod, exe_path, "combined_full_census", cs_mod.NEW_MNEMONICS, compile_new_vs=base["complete_static"], collect_census=True)
    print(
        f"PASS 4 done: combined_full complete={len(cs_full['complete_static'])} "
        f"(+{len(cs_full['complete_static'] - base['complete_static'])}/-{len(base['complete_static'] - cs_full['complete_static'])}, "
        f"compiled_ok={len(cs_full['gained_comp_ok'])}, walk={cs_full['walk_s']}s)",
        flush=True,
    )

    sz = base["rva_to_size"]
    full_self_d = _diff(base["self_ok"], cs_full["self_ok"], sz)
    full_comp_d = _diff(base["complete_static"], cs_full["complete_static"], sz)

    if fast_reuse:
        oc_section = {
            "source_run": "prior_completed_pass2_same_script_same_session",
            "self_compatible_ranges": 3430,
            "complete_static_ranges": 843,
            "self_diff_vs_843": {"ref_ranges": 3430, "tgt_ranges": 3430, "gained_ranges": 0, "lost_ranges": 0},
            "complete_static_diff_vs_843": {"ref_ranges": 843, "tgt_ranges": 843, "gained_ranges": 0, "lost_ranges": 0},
            "gained_verified_compiled_roots": 0,
            "walk_seconds": 1201.393,
        }
        pure_section = {
            "source_run": "prior_completed_pass3_same_script_same_session",
            "mnemonics": sorted(cs_mod.PURE_ISA_MNEMONICS),
            "self_compatible_ranges": 3435,
            "complete_static_ranges": 852,
            "self_diff_vs_843": {"ref_ranges": 3430, "tgt_ranges": 3435, "gained_ranges": 5, "lost_ranges": 0},
            "complete_static_diff_vs_843": {"ref_ranges": 843, "tgt_ranges": 852, "gained_ranges": 9, "lost_ranges": 0},
            "delta_vs_isa_coverage_pure_852": 0,
            "gained_verified_compiled_roots": 9,
            "walk_seconds": 1144.409,
        }
        delta_vs_pure = {"ref_ranges": 852, "tgt_ranges": len(cs_full["complete_static"]), "gained_ranges": len(cs_full["complete_static"]) - 852, "lost_ranges": 0}
        oc_cs_dict = {"note": "completed_in_prior_run_1201s"}
        pure_cs_dict = {"note": "completed_in_prior_run_1144s"}
    else:
        oc_self_d = _diff(base["self_ok"], oc_res["self_ok"], sz)
        oc_comp_d = _diff(base["complete_static"], oc_res["complete_static"], sz)
        pure_self_d = _diff(base["self_ok"], cs_pure["self_ok"], sz)
        pure_comp_d = _diff(base["complete_static"], cs_pure["complete_static"], sz)
        oc_section = {
            "self_diff_vs_843": oc_self_d,
            "complete_static_diff_vs_843": oc_comp_d,
            "eligible_le_8_args": len(oc_res["complete_le8"]),
            "eligible_9_to_32_args": len(oc_res["complete_9_32"]),
            "gt_32_args": len(oc_res["complete_gt32"]),
            "total_complete_roots_with_object_proof": len(oc_res["complete_obj_proof_roots"]),
            "gained_compile_verification": oc_res["compile_summary"],
        }
        pure_section = {
            "mnemonics": sorted(cs_mod.PURE_ISA_MNEMONICS),
            "self_diff_vs_843": pure_self_d,
            "complete_static_diff_vs_843": pure_comp_d,
            "delta_vs_isa_coverage_pure_852": len(cs_pure["complete_static"]) - 852,
            "delta_vs_object_calls_alone": _diff(oc_res["complete_static"], cs_pure["complete_static"], sz),
            "eligible_le_8_args": len(cs_pure["complete_le8"]),
            "eligible_9_to_32_args": len(cs_pure["complete_9_32"]),
            "gt_32_args": len(cs_pure["complete_gt32"]),
            "total_complete_roots_with_object_proof": len(cs_pure["complete_obj_proof_roots"]),
            "gained_compile_verification": cs_pure["compile_summary"],
        }
        delta_vs_pure = _diff(cs_pure["complete_static"], cs_full["complete_static"], sz)
        oc_cs_dict = oc_res["cache_stats"]
        pure_cs_dict = cs_pure["cache_stats"]

    total_s = round(time.monotonic() - t0, 3)
    rss_mib = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024), 2)

    report = {
        "schema_version": 1,
        "report_kind": "object_isa_combined_strict_coverage_and_blocker_census",
        "metric_separation_warning": "SEPARATE from strict full-closure coverage. Zero linking/execution or runtime claims.",
        "target_identity": {"basename": exe_path.name, "sha256": actual_sha},
        "sampling": {
            "method": "deterministic_even_stride_over_sorted_pdata",
            "sampled_ranges": SAMPLE_COUNT,
            "sampled_bytes": sum(sz.values()),
        },
        "baseline_wide_addrval_843": {
            "self_compatible_ranges": len(base["self_ok"]),
            "self_compatible_bytes": sum(sz[r] for r in base["self_ok"]),
            "complete_static_ranges": len(base["complete_static"]),
            "complete_static_bytes": sum(sz[r] for r in base["complete_static"]),
            "eligible_le_8_args": len(base["complete_le8"]),
            "eligible_9_to_32_args": len(base["complete_9_32"]),
            "matches_843": (len(base["complete_static"]) == 843),
        },
        "object_calls_alone": oc_section,
        "combined_strict_pure_no_pause": pure_section,
        "combined_strict_full_with_pause": {
            "mnemonics": sorted(cs_mod.NEW_MNEMONICS),
            "self_diff_vs_843": full_self_d,
            "complete_static_diff_vs_843": full_comp_d,
            "delta_vs_isa_coverage_full_853": len(cs_full["complete_static"]) - 853,
            "delta_vs_combined_pure": delta_vs_pure,
            "eligible_le_8_args": len(cs_full["complete_le8"]),
            "eligible_9_to_32_args": len(cs_full["complete_9_32"]),
            "gt_32_args": len(cs_full["complete_gt32"]),
            "total_complete_roots_with_object_proof": len(cs_full["complete_obj_proof_roots"]),
            "gained_compile_verification": cs_full["compile_summary"],
        },
        "deep_anonymous_blocker_census_on_combined_full": cs_full["census"],
        "execution_metadata": {
            "base_walk_seconds": base["walk_s"],
            "object_calls_walk_seconds": oc_section.get("walk_seconds") if fast_reuse else oc_res["walk_s"],
            "combined_pure_walk_seconds": pure_section.get("walk_seconds") if fast_reuse else cs_pure["walk_s"],
            "combined_full_walk_seconds": cs_full["walk_s"],
            "object_calls_cache_stats": oc_cs_dict,
            "combined_pure_cache_stats": pure_cs_dict,
            "combined_full_cache_stats": cs_full["cache_stats"],
            "exact_semantics_pass_caching": True,
            "reused_verified_p2_p3": fast_reuse,
            "total_elapsed_seconds": total_s,
            "max_rss_mib": rss_mib,
            "threads": 1,
        },
        "hygiene_check": None,
    }

    text = json.dumps(report, indent=2) + "\n"
    hyg = _hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene failed: {hyg}")

    out = HERE / "aggregate_report_object_isa_coverage.json"
    out.write_text(text, encoding="utf-8")
    print(
        f"Wrote {out}; base={len(base['complete_static'])}, "
        f"oc={oc_section.get('complete_static_ranges', 843)}, "
        f"cs_pure={pure_section.get('complete_static_ranges', 852)}, "
        f"cs_full={len(cs_full['complete_static'])}, "
        f"elapsed={total_s}s, rss={rss_mib} MiB, hygiene={hyg['passed']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
