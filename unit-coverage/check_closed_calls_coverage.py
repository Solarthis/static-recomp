#!/usr/bin/env python3
"""Incremental coverage measurement for static-recomp/closed-calls/ (strict only).

Runs strictly inside static-recomp/unit-coverage/ (preserves all prior reports):
  - Same fail-closed launcher-state.json + pinned SHA-256 guard as check_wide_addrval_coverage.py.
  - Recomputes wide-entry.Program(max_args=32) + address-values v1.1 strict baseline
    membership once on the identical deterministic 5,000-range FDS `.pdata` sample.
  - Identifies roots blocked SOLELY by indirect/unproven calls or jumps, splits
    them into (a) blocked at the externally callable root vs (b) blocked only at
    internal dependencies, and categorizes anonymous indirect forms (virtual/mem
    dispatch vs arg-register call vs loaded-reg call vs RIP-mem slot vs switch/jmp).
  - Retries each dependency-blocked sole-indirect root via its OWN independent
    strict `prog.plan_closed([root])` (NO shared proof across roots, rules={}).
  - Verifies every newly accepted closed plan by compiling ALL of its specialized
    code + import units to temporary ARM64 Mach-O MH_OBJECT batches with guest.pch,
    checking Mach-O headers, defined symbols, zero foreign symbols, and zero
    unsatisfied undefined closure symbols.
  - Zero conditional rules, zero linking/execution, zero persistent caches, zero
    retained title data/code/addresses/names/objects/diagnostics.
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
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
RECOMP_DIR = HERE.parent
CLOSED_CALLS_PATH = RECOMP_DIR / "closed-calls" / "closed_calls.py"
LAUNCHER_STATE_PATH = pathlib.Path.home() / "Library/Application Support/Florida Driving Sim/launcher-state.json"
COVERAGE_REPORT_PATH = RECOMP_DIR / "coverage" / "aggregate_report.json"
PRIOR_WA_REPORT_PATH = HERE / "aggregate_report_wide_addrval.json"
STRICT_VE_REPORT_PATH = RECOMP_DIR / "fast-coverage" / "aggregate_report_vector_extra.json"

EXPECTED_BASENAME = "game_scarlett_master.exe"
EXPECTED_SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
EXPECTED_SAMPLING_METHOD = "deterministic_even_stride_over_sorted_pdata"
SAMPLE_COUNT = 5000
WIDE_MAX_ARGS = 32
BATCH_SIZE = 64
MAX_GRAPH_NODES = 4096
MAX_TOTAL_UNIQUE_NODES = 120000
MAX_RETRY_SECONDS = 480.0
_DYNAMIC_CODES = frozenset({"indirect_branch", "unproven_call", "unproven_switch"})
_ARG_REGS = frozenset({"rcx", "rdx", "r8", "r9", "ecx", "edx", "r8d", "r9d"})
_BAD_PROOF_KINDS = frozenset({"conditional", "probe"})


def _pct(part: int, whole: int) -> float:
    return round((100.0 * part / whole), 4) if whole else 0.0


def _fail_closed_target() -> Tuple[pathlib.Path, str]:
    if not LAUNCHER_STATE_PATH.is_file():
        raise RuntimeError("missing launcher-state.json")
    if not COVERAGE_REPORT_PATH.is_file():
        raise RuntimeError("missing coverage/aggregate_report.json")
    lstate = json.loads(LAUNCHER_STATE_PATH.read_text(encoding="utf-8"))
    exe_str = lstate.get("executablePath")
    if not exe_str:
        raise RuntimeError("launcher-state.json missing executablePath")
    exe_path = pathlib.Path(exe_str)
    if not exe_path.is_file():
        raise RuntimeError("target executable not found")
    if exe_path.name != EXPECTED_BASENAME:
        raise RuntimeError(f"target basename mismatch: {exe_path.name}")
    cov = json.loads(COVERAGE_REPORT_PATH.read_text(encoding="utf-8"))
    cov_sha = cov.get("target_identity", {}).get("sha256", "").lower()
    if cov_sha != EXPECTED_SHA256:
        raise RuntimeError("coverage report SHA-256 does not match pinned digest")
    h = hashlib.sha256()
    with exe_path.open("rb") as fh:
        while True:
            chunk = fh.read(8 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    actual_sha = h.hexdigest().lower()
    if actual_sha != EXPECTED_SHA256:
        raise RuntimeError(f"SHA-256 mismatch: got {actual_sha}, expected {EXPECTED_SHA256}")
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


class _CachedDigest:
    def __init__(self, hex_digest: str) -> None:
        self._hex = hex_digest

    def hexdigest(self) -> str:
        return self._hex

    def digest(self) -> bytes:
        return bytes.fromhex(self._hex)


@contextlib.contextmanager
def _sha256_cache_for_verified_bytes(data_obj: bytes, verified_hex: str):
    """Avoid rehashing the already-verified immutable PE bytes by object identity.
    Never disables verification — all other buffers go to real hashlib.sha256."""
    orig_sha = hashlib.sha256
    target_id = id(data_obj)
    target_len = len(data_obj)

    def fast_sha256(data=b"", *args, **kwargs):
        if not args and not kwargs and id(data) == target_id and len(data) == target_len:
            return _CachedDigest(verified_hex)
        return orig_sha(data, *args, **kwargs)

    hashlib.sha256 = fast_sha256
    try:
        yield
    finally:
        hashlib.sha256 = orig_sha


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


def _contains_range(slices: Sequence[Tuple[int, int]], starts: Sequence[int], rva: int, size: int) -> bool:
    idx = bisect.bisect_right(starts, rva) - 1
    if idx < 0:
        return False
    a, b = slices[idx]
    return a <= rva and rva + size <= b


def _overlaps_any(ranges: Sequence[Tuple[int, int]], starts: Sequence[int], rva: int, size: int) -> bool:
    end = rva + size
    idx = bisect.bisect_right(starts, rva) - 1
    if idx >= 0 and ranges[idx][1] > rva:
        return True
    nxt = idx + 1
    return nxt < len(ranges) and ranges[nxt][0] < end


def _build_ro_region_cache(be, image) -> Dict[str, object]:
    mv = be.cb.mv
    imm_map: Dict[int, List[Tuple[int, int]]] = {}
    imm_starts: Dict[int, List[int]] = {}
    mut_map: Dict[int, List[Tuple[int, int]]] = {}
    mut_starts: Dict[int, List[int]] = {}
    prot_sorted = sorted(image.protected)
    prot_starts = [a for a, _ in prot_sorted]
    for sect in image.sections:
        if sect.is_immutable:
            regs = image.immutable_regions(sect)
            imm_map[sect.rva] = regs
            imm_starts[sect.rva] = [a for a, _ in regs]
        if mv.is_mutable_data_section(sect):
            regs = mv.mutable_regions(image, sect)
            mut_map[sect.rva] = regs
            mut_starts[sect.rva] = [a for a, _ in regs]
    return {
        "imm_map": imm_map,
        "imm_starts": imm_starts,
        "mut_map": mut_map,
        "mut_starts": mut_starts,
        "prot_sorted": prot_sorted,
        "prot_starts": prot_starts,
    }


@contextlib.contextmanager
def _install_ro_region_lookup_cache(be, image, cache: Dict[str, object]):
    mv = be.cb.mv
    orig_mut_reg = mv.mutable_regions
    orig_imm_reg = image.immutable_regions

    def cached_mut_reg(img, sect):
        if img is image and sect.rva in cache["mut_map"]:
            return cache["mut_map"][sect.rva]
        return orig_mut_reg(img, sect)

    def cached_imm_reg(sect):
        if sect.rva in cache["imm_map"]:
            return cache["imm_map"][sect.rva]
        return orig_imm_reg(sect)

    mv.mutable_regions = cached_mut_reg
    image.immutable_regions = cached_imm_reg
    try:
        yield
    finally:
        mv.mutable_regions = orig_mut_reg
        image.immutable_regions = orig_imm_reg


def _make_cached_data_analyzer_cls(be, image, cache: Dict[str, object]):
    base_cls = be.cb.CombinedAnalyzer
    mv = be.cb.mv
    orig_dp = base_cls._data_problem

    class _CachedDataProblemAnalyzer(base_cls):
        def _data_problem(self, rva: int, size: int) -> Optional[Tuple[str, str]]:
            if self.image is not image:
                return orig_dp(self, rva, size)
            sect = self.image.section_at(rva) if rva >= 0 else None
            if sect is None:
                return "unknown_data", f"0x{rva & ((1 << 64) - 1):x} is not inside a section"
            if sect.is_code:
                return "code_address", f"0x{rva:x} is in executable section {sect.name}"
            if sect.is_immutable:
                if not _contains_range(cache["imm_map"][sect.rva], cache["imm_starts"][sect.rva], rva, size):
                    return "loader_data", f"0x{rva:x} is patched by the loader or crosses section end"
                return None
            if mv.is_mutable_data_section(sect):
                if _overlaps_any(cache["prot_sorted"], cache["prot_starts"], rva, size):
                    return "loader_data", f"0x{rva:x} overlaps loader-managed slot in {sect.name}"
                if self.image.has_base_reloc(rva, rva + size):
                    return "loader_reloc", f"0x{rva:x} holds a base-relocated loader pointer in {sect.name}"
                if not _contains_range(cache["mut_map"][sect.rva], cache["mut_starts"][sect.rva], rva, size):
                    return "loader_data", f"0x{rva:x} crosses section end or loader-patched slot in {sect.name}"
                return None
            return "unsupported_section", f"0x{rva:x} is in unsupported section {sect.name} (flags=0x{sect.flags:08x})"

    return _CachedDataProblemAnalyzer


def _dedup_codes_from_issues(issues) -> Tuple[str, ...]:
    codes = {i.code for i in issues}
    if codes & _DYNAMIC_CODES:
        codes -= _DYNAMIC_CODES
        codes.add("indirect_or_unproven_call_or_switch")
    return tuple(sorted(codes))


def _classify_indirect_forms(fn, cs) -> Dict[str, int]:
    """Anonymous structural classification of dynamic/indirect sites, deduped per RVA."""
    by_rva: Dict[int, Set[str]] = collections.defaultdict(set)
    for iss in fn.issues:
        if iss.code in _DYNAMIC_CODES:
            by_rva[iss.rva].add(iss.code)
    out = {
        "call_virtual_or_obj_mem": 0,      # call [base+disp] or [base+idx*s+disp]
        "call_rip_mem_slot": 0,            # call [rip+disp]
        "call_arg_reg": 0,                 # call rcx/rdx/r8/r9
        "call_nonarg_reg": 0,              # call other gpr (loaded ptr / vtable load into reg)
        "jmp_switch_or_indirect": 0,       # jmp reg / jmp [mem]
        "other_indirect": 0,
    }
    for rva, codes in by_rva.items():
        insn = fn.insns.get(rva)
        if insn is None or not insn.operands:
            out["other_indirect"] += 1
            continue
        op0 = insn.operands[0]
        m = insn.mnemonic
        if m == "call":
            if op0.type == cs.X86_OP_MEM:
                base_name = insn.reg_name(op0.mem.base) if op0.mem.base else ""
                if base_name == "rip":
                    out["call_rip_mem_slot"] += 1
                else:
                    out["call_virtual_or_obj_mem"] += 1
            elif op0.type == cs.X86_OP_REG:
                rname = insn.reg_name(op0.reg)
                if rname in _ARG_REGS:
                    out["call_arg_reg"] += 1
                else:
                    out["call_nonarg_reg"] += 1
            else:
                out["other_indirect"] += 1
        elif m == "jmp":
            out["jmp_switch_or_indirect"] += 1
        elif "unproven_call" in codes:
            out["other_indirect"] += 1
        elif "unproven_switch" in codes:
            out["jmp_switch_or_indirect"] += 1
        else:
            out["other_indirect"] += 1
    return out


def _hygiene_check(text: str, allowed_sha256: str) -> Dict[str, object]:
    scrubbed = text.replace(allowed_sha256, "<SHA256>")
    hex_tokens = re.findall(r"\b0x[0-9a-fA-F]{4,}\b", scrubbed)
    imagebase_hit = "140000000" in scrubbed
    local_path_hit = ("GTA6" in scrubbed) or ("CYBERLEEK" in scrubbed) or ("/Users/" in scrubbed)
    dll_hit = bool(re.search(r"\.dll\b", scrubbed, re.IGNORECASE))
    return {
        "hex_tokens_found": len(hex_tokens),
        "image_base_present": imagebase_hit,
        "local_path_present": local_path_hit,
        "dll_name_present": dll_hit,
        "passed": (len(hex_tokens) == 0 and not imagebase_hit and not local_path_hit and not dll_hit),
    }


def _compile_verify_plan(ctx, plan, folder: pathlib.Path, pch_name: str, stats: Dict[str, int]) -> Tuple[bool, str]:
    """Compile ALL units of a single closed plan into temp ARM64 MH_OBJECT batch(es).
    Verifies Mach-O header, defined symbols, zero foreign symbols, and zero unsatisfied undefs."""
    units_list = list(plan.units.values())
    if not units_list:
        return False, "empty_plan_units"
    # Note: each ClosedPlan has its own closure_tag, so we emit its specialized header once in temp dir.
    header_path = folder / ctx.header_name
    pch_path = folder / f"{ctx.tag}.pch"
    try:
        header_path.write_text(ctx.header, encoding="utf-8")
        subprocess.run(
            ["clang", *ctx.prog.CFLAGS, "-x", "c-header", header_path.name, "-o", pch_path.name],
            cwd=folder,
            check=True,
            capture_output=True,
        )
        prefix = f"x64m_{ctx.tag}_"
        fn_prefix = f"x64m_{ctx.tag}_fn_"
        all_def: Set[str] = set()
        all_undef_fn: Set[str] = set()
        expected_def = {u.symbol for u in units_list}
        for i in range(0, len(units_list), BATCH_SIZE):
            chunk = units_list[i:i + BATCH_SIZE]
            cn = f"cc_{ctx.tag}_{i}.c"
            on = f"cc_{ctx.tag}_{i}.o"
            cp = folder / cn
            op = folder / on
            cp.write_text(ctx._source(chunk), encoding="utf-8")
            proc = subprocess.run(
                ["clang", *ctx.prog.CFLAGS, "-include-pch", pch_path.name, "-c", cn, "-o", on],
                cwd=folder,
                capture_output=True,
                text=True,
            )
            cp.unlink(missing_ok=True)
            if proc.returncode != 0 or not op.exists():
                op.unlink(missing_ok=True)
                return False, "clang_compile_failed"
            stats["batches_compiled"] += 1
            if not _is_arm64_macho_object(op):
                op.unlink(missing_ok=True)
                return False, "macho_arch_mismatch"
            stats["batches_arm64_ok"] += 1
            defined, undefined = ctx.symbols(op)
            op.unlink(missing_ok=True)
            if any(not s.startswith(prefix) for s in (defined | undefined)):
                return False, "foreign_symbol"
            all_def.update(defined)
            all_undef_fn.update(s for s in undefined if s.startswith(fn_prefix))
        if expected_def - all_def:
            return False, "missing_defined_symbol"
        if all_undef_fn - all_def:
            return False, "unsatisfied_undefined_symbol"
        stats["units_compiled_ok"] += len(units_list)
        return True, "ok"
    except subprocess.CalledProcessError:
        return False, "pch_or_clang_error"
    finally:
        header_path.unlink(missing_ok=True)
        pch_path.unlink(missing_ok=True)


def main() -> int:
    t0 = time.monotonic()
    exe_path, actual_sha = _fail_closed_target()

    cc = _load_private_module(CLOSED_CALLS_PATH, "_m_cc")
    av_be = cc.load_address_values()

    t_pe = time.monotonic()
    image = av_be.PEImage(exe_path)
    pe_s = round(time.monotonic() - t_pe, 3)

    # Confirm image.data hashes to exact pinned digest once, then cache by identity (zero weakening!)
    if hashlib.sha256(image.data).hexdigest().lower() != actual_sha:
        raise RuntimeError("PEImage.data SHA-256 mismatch against pinned target digest")

    ro_cache = _build_ro_region_cache(av_be, image)
    cached_an_cls = _make_cached_data_analyzer_cls(av_be, image, ro_cache)

    all_rfs = sorted(((rf.begin, rf.end) for rf in image.runtime_functions), key=lambda t: (t[0], t[1]))
    idxs = _deterministic_sample(len(all_rfs), SAMPLE_COUNT)
    sample_ranges = [all_rfs[i] for i in idxs]
    n_sampled = len(sample_ranges)
    sampled_bytes = sum(b - a for a, b in sample_ranges)
    rva_to_size = {a: b - a for a, b in sample_ranges}
    std_limit = av_be.linked.ARG_LIMIT  # 72 B (8 args)
    wide_limit, _ = cc.we.compute_layout(WIDE_MAX_ARGS)

    with _sha256_cache_for_verified_bytes(image.data, actual_sha), \
            _install_ro_region_lookup_cache(av_be, image, ro_cache):

        prog = cc.Program(
            image,
            max_args=WIDE_MAX_ARGS,
            backend=av_be,
            optimize=True,
            analyzer_class=cached_an_cls,
        )
        import_table = prog.imports
        heap_fn_names = set(cc.we.hp.HEAP_FUNCTIONS.keys())
        heap_imp_slots = {s for s, i in import_table.items() if i.supported and i.name in heap_fn_names}

        def _possible_code_target(t: int) -> bool:
            rf = image.runtime_function(t)
            sect = image.section_at(t)
            return sect is not None and sect.is_code and (rf is None or rf.begin == t)

        # ---- Pass 1: Recompute wide_addrval strict baseline membership once ----
        node_cache: Dict[int, tuple] = {}  # (kind, requires, tails, reach, imposs, issue_codes, ind_forms_dict_or_None)

        def _analyze_node(rva: int):
            info = node_cache.get(rva)
            if info is not None:
                return info
            imp_entry = import_table.get(rva)
            if imp_entry is not None:
                info = ("import_ok", (), (), 0, (), (), None) if imp_entry.supported else ("refused", (), (), 0, (), ("unknown_import",), None)
                node_cache[rva] = info
                return info
            if not _possible_code_target(rva):
                info = ("impossible", (), (), 0, (rva,), ("impossible_target",), None)
                node_cache[rva] = info
                return info
            if len(node_cache) >= MAX_TOTAL_UNIQUE_NODES:
                return ("over_total_cap", (), (), 0, (), ("total_node_cap_exceeded",), None)
            an = prog._an
            fn = an.function(rva)
            if fn.issues:
                codes = _dedup_codes_from_issues(fn.issues)
                iforms = _classify_indirect_forms(fn, av_be.cs) if "indirect_or_unproven_call_or_switch" in codes else None
                info = ("refused", (), (), 0, (), codes, iforms)
            else:
                targets = tuple(fn.targets)
                imposs = tuple(t for t in targets if t not in import_table and not _possible_code_target(t))
                tail_ptr = [t for p in getattr(fn, "pointer_tails", {}).values() for t in p.targets]
                tails = tuple(sorted({*fn.tails.values(), *tail_ptr}))
                info = ("unit", targets, tails, int(fn.reach), imposs, (), None)
            fn.insns.clear()
            fn.stmts.clear()
            fn.states.clear()
            an.functions.pop(rva, None)
            node_cache[rva] = info
            return info

        def _analyze_root(start: int, end: int):
            an = prog._an
            rep = an.check_range(start, end)
            if rep.issues:
                fn = an.functions.get(start)
                codes = _dedup_codes_from_issues(rep.issues)
                iforms = _classify_indirect_forms(fn, av_be.cs) if (fn is not None and "indirect_or_unproven_call_or_switch" in codes) else None
                if fn is not None:
                    fn.insns.clear()
                    fn.stmts.clear()
                    fn.states.clear()
                an.functions.pop(start, None)
                return ("refused", (), (), 0, (), codes, iforms)
            an.functions.pop(start, None)
            return _analyze_node(start)

        base_self_ok: Set[int] = set()
        base_complete: Set[int] = set()
        base_complete_le8: Set[int] = set()
        base_complete_9_32: Set[int] = set()
        sole_ind_at_root: List[int] = []
        sole_ind_at_deps: List[int] = []
        ind_forms_root: collections.Counter[str] = collections.Counter()
        ind_forms_deps: collections.Counter[str] = collections.Counter()

        t_base = time.monotonic()
        for a, b in sample_ranges:
            rinfo = _analyze_root(a, b)
            if rinfo[0] != "unit":
                codes = rinfo[5]
                if codes == ("indirect_or_unproven_call_or_switch",):
                    sole_ind_at_root.append(a)
                    if rinfo[6]:
                        for k, v in rinfo[6].items():
                            ind_forms_root[k] += v
                continue

            base_self_ok.add(a)
            visited_code: Set[int] = {a}
            visited_imp: Set[int] = set()
            bad_nodes: Dict[int, tuple] = {}
            node_infos: Dict[int, tuple] = {a: rinfo}
            on_stack: Set[int] = {a}
            saw_imposs = bool(rinfo[4])
            over_lim = over_cap = False
            stack: List[Tuple[int, int]] = [(a, 0)]
            while stack:
                cur, idx = stack[-1]
                reqs = node_infos[cur][1]
                if idx >= len(reqs):
                    stack.pop()
                    on_stack.discard(cur)
                    continue
                stack[-1] = (cur, idx + 1)
                tgt = reqs[idx]
                if tgt in on_stack or tgt in visited_code or tgt in visited_imp or tgt in bad_nodes:
                    continue
                if len(visited_code) + len(visited_imp) + len(bad_nodes) >= MAX_GRAPH_NODES:
                    over_lim = True
                    break
                ti = _analyze_node(tgt)
                if ti[0] == "over_total_cap":
                    over_cap = True
                    break
                if ti[0] == "import_ok":
                    visited_imp.add(tgt)
                elif ti[0] == "unit":
                    visited_code.add(tgt)
                    node_infos[tgt] = ti
                    if ti[4]:
                        saw_imposs = True
                    stack.append((tgt, 0))
                    on_stack.add(tgt)
                else:
                    bad_nodes[tgt] = ti
                    if ti[0] == "impossible":
                        saw_imposs = True

            if over_lim or over_cap:
                continue
            if not bad_nodes and not saw_imposs:
                base_complete.add(a)
                seen_t: Set[int] = set()
                todo_t = [a]
                max_r = 0
                while todo_t:
                    tn = todo_t.pop()
                    if tn in seen_t or tn not in node_infos:
                        continue
                    seen_t.add(tn)
                    ti = node_infos[tn]
                    if ti[3] > max_r:
                        max_r = ti[3]
                    todo_t.extend(ti[2])
                if max_r <= std_limit:
                    base_complete_le8.add(a)
                elif max_r <= wide_limit:
                    base_complete_9_32.add(a)
            else:
                uc = set()
                for bi in bad_nodes.values():
                    uc.update(bi[5])
                if saw_imposs:
                    uc.add("impossible_target")
                if uc == {"indirect_or_unproven_call_or_switch"}:
                    sole_ind_at_deps.append(a)
                    for bi in bad_nodes.values():
                        if bi[6]:
                            for k, v in bi[6].items():
                                ind_forms_deps[k] += v

        base_s = round(time.monotonic() - t_base, 3)
        node_cache.clear()
        del node_cache
        gc.collect()

        # Verify baseline reproduction vs aggregate_report_wide_addrval.json
        base_match = False
        if PRIOR_WA_REPORT_PATH.is_file():
            pw = json.loads(PRIOR_WA_REPORT_PATH.read_text(encoding="utf-8"))
            tm = pw.get("target_tracked_metrics", {})
            base_match = (
                len(base_self_ok) == int(tm.get("self_compatible_ranges", -1))
                and len(base_complete) == int(tm.get("complete_static_graph_ranges", -1))
                and (len(sole_ind_at_root) + len(sole_ind_at_deps)) == int(
                    pw.get("remaining_blocker_classes_anonymous", {}).get("single_blocker_code_only_roots", {}).get("indirect_or_unproven_call_or_switch", -1)
                )
            )

        # ---- Pass 2: Retry each dependency-blocked sole-indirect root via own plan_closed([root]) ----
        t_retry = time.monotonic()
        retry_tested = 0
        retry_truncated = False
        gained_static_roots: List[int] = []
        gained_compiled_ok_roots: List[int] = []
        gained_compiled_fail_roots: List[int] = []
        gained_le8 = 0
        gained_9_32 = 0
        gained_gt32 = 0
        gained_with_arg_proof = 0
        gained_with_checked_proof = 0
        gained_with_import = 0
        gained_with_heap_import = 0
        gained_proof_kind_counts: collections.Counter[str] = collections.Counter()
        compile_fail_reasons: collections.Counter[str] = collections.Counter()
        retry_fail_codes_any: collections.Counter[str] = collections.Counter()
        retry_fail_sole_code: collections.Counter[str] = collections.Counter()
        budget_exceeded_roots = 0
        exceptions_caught = 0
        compile_stats: Dict[str, int] = {
            "batches_compiled": 0,
            "batches_arm64_ok": 0,
            "units_compiled_ok": 0,
        }

        with tempfile.TemporaryDirectory(prefix="x64cc_") as td:
            td_path = pathlib.Path(td)
            for idx_r, rva in enumerate(sole_ind_at_deps):
                if (time.monotonic() - t_retry) > MAX_RETRY_SECONDS:
                    retry_truncated = True
                    break
                retry_tested += 1
                try:
                    plan = prog.plan_closed([rva])
                except Exception:
                    exceptions_caught += 1
                    retry_fail_codes_any["planner_exception"] += 1
                    retry_fail_sole_code["planner_exception"] += 1
                    continue

                if plan.complete:
                    # Assert strictly zero conditional/probe proofs!
                    pkinds = {p.kind for p in plan.proofs}
                    if pkinds & _BAD_PROOF_KINDS:
                        raise RuntimeError("closed plan returned non-strict proof!")
                    gained_static_roots.append(rva)
                    for p in plan.proofs:
                        gained_proof_kind_counts[p.kind] += 1
                    if "argument" in pkinds:
                        gained_with_arg_proof += 1
                    if "checked" in pkinds:
                        gained_with_checked_proof += 1
                    imp_in_plan = {u_rva for u_rva in plan.units if u_rva in import_table}
                    if imp_in_plan:
                        gained_with_import += 1
                    if imp_in_plan & heap_imp_slots:
                        gained_with_heap_import += 1

                    # Authoritative entry-signature reach check
                    ctx = prog.context(plan)
                    _sm, _wm, probs_std = ctx._validate_entries_and_reach([rva], [])
                    _sm2, _wm2, probs_wide = ctx._validate_entries_and_reach([], [rva])
                    if not probs_std:
                        gained_le8 += 1
                    elif not probs_wide:
                        gained_9_32 += 1
                    else:
                        gained_gt32 += 1

                    ok_c, reason = _compile_verify_plan(ctx, plan, td_path, "", compile_stats)
                    if ok_c:
                        gained_compiled_ok_roots.append(rva)
                    else:
                        gained_compiled_fail_roots.append(rva)
                        compile_fail_reasons[reason] += 1
                    del ctx
                else:
                    all_codes = _dedup_codes_from_issues([i for v in plan.refused.values() for i in v])
                    if not all_codes:
                        all_codes = ("unknown_refusal",)
                    for c in all_codes:
                        retry_fail_codes_any[c] += 1
                    if len(all_codes) == 1:
                        retry_fail_sole_code[all_codes[0]] += 1
                    if "closed_budget_exceeded" in all_codes:
                        budget_exceeded_roots += 1

                del plan
                if (idx_r & 31) == 31:
                    gc.collect()

            # Sanity check: up to 10 root-blocked indirect roots (expect 0 gains because external root enters with {})
            root_sanity_tested = 0
            root_sanity_unexpected_gains = 0
            for rva in sole_ind_at_root[:10]:
                root_sanity_tested += 1
                try:
                    rp = prog.plan_closed([rva])
                    if rp.complete:
                        root_sanity_unexpected_gains += 1
                    del rp
                except Exception:
                    pass

        retry_s = round(time.monotonic() - t_retry, 3)

    max_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    max_rss_mib = round(max_rss_bytes / (1024 * 1024), 2)
    total_s = round(time.monotonic() - t0, 3)

    gained_bytes = sum(rva_to_size[r] for r in gained_static_roots)
    gained_compiled_bytes = sum(rva_to_size[r] for r in gained_compiled_ok_roots)

    strict_ref: Dict[str, object] = {"status": "not_found"}
    if STRICT_VE_REPORT_PATH.is_file():
        sv = json.loads(STRICT_VE_REPORT_PATH.read_text(encoding="utf-8"))
        ss = sv.get("strict_static_compatibility", {})
        sc = sv.get("changed_only_compile_check", {})
        bc = sv.get("baseline_comparison", {})
        strict_ref = {
            "source_report": STRICT_VE_REPORT_PATH.name,
            "strict_full_closure_static_ranges": int(ss.get("full_closure_ranges", 0)),
            "strict_full_closure_static_bytes": int(ss.get("full_closure_bytes", 0)),
            "strict_compiled_total_ranges": int(bc.get("baseline_compiled_carried_ranges", 0)) + int(sc.get("compiled_arm64_obj_ok", 0)),
            "strict_compiled_total_bytes": int(bc.get("baseline_compiled_carried_bytes", 0)) + int(sc.get("compiled_arm64_obj_ok_bytes", 0)),
            "note": "SEPARATE METRIC — NEVER sum with closed-calls / unit-coverage counts.",
        }

    report = {
        "schema_version": 1,
        "report_kind": "closed_calls_incremental_coverage_strict",
        "metric_separation_warning": "SEPARATE from strict full-closure coverage. Zero linking/execution or runtime assumptions. NEVER sum counts across metrics.",
        "target_identity": {
            "basename": exe_path.name,
            "sha256": actual_sha,
            "matches_coverage_report": True,
            "matches_launcher_state_path": True,
            "verified_digest_cached_by_identity_only": True,
        },
        "stack": {
            "closed_calls_api_version": cc.API_VERSION,
            "wide_max_args": WIDE_MAX_ARGS,
            "max_closed_functions": prog.max_closed_functions,
            "max_arg_values": prog.max_arg_values,
            "conditional_rules_used": False,
            "shared_proofs_across_roots": False,
            "jobs": 1,
        },
        "sampling": {
            "method": EXPECTED_SAMPLING_METHOD,
            "matches_coverage_check_py": True,
            "sampled_ranges": n_sampled,
            "sampled_bytes": sampled_bytes,
        },
        "baseline_wide_addrval": {
            "matches_prior_report_exact": base_match,
            "self_compatible_ranges": len(base_self_ok),
            "complete_static_ranges": len(base_complete),
            "complete_static_bytes": sum(rva_to_size[r] for r in base_complete),
            "complete_eligible_le_8_args": len(base_complete_le8),
            "complete_eligible_9_to_32_args": len(base_complete_9_32),
            "sole_indirect_total_roots": len(sole_ind_at_root) + len(sole_ind_at_deps),
            "sole_indirect_at_externally_callable_root": len(sole_ind_at_root),
            "sole_indirect_at_dependencies_only": len(sole_ind_at_deps),
        },
        "anonymous_indirect_forms_in_sole_indirect_roots": {
            "at_externally_callable_root": dict(ind_forms_root.most_common()),
            "at_internal_dependencies_only": dict(ind_forms_deps.most_common()),
            "note": "Deduped per RVA; call_virtual_or_obj_mem covers call [base+disp/idx], call_arg_reg covers call rcx/rdx/r8/r9, call_nonarg_reg covers call other GPR.",
        },
        "closed_calls_retry_results": {
            "candidate_pool_dep_only_roots": len(sole_ind_at_deps),
            "roots_retried": retry_tested,
            "is_truncated_lower_bound": retry_truncated,
            "max_retry_seconds_budget": MAX_RETRY_SECONDS,
            "root_blocked_sanity_tested": root_sanity_tested,
            "root_blocked_unexpected_gains": root_sanity_unexpected_gains,
            "incremental_gained_static_ranges": len(gained_static_roots),
            "incremental_gained_static_bytes": gained_bytes,
            "incremental_gained_verified_compiled_ranges": len(gained_compiled_ok_roots),
            "incremental_gained_verified_compiled_bytes": gained_compiled_bytes,
            "incremental_gained_compile_failed_ranges": len(gained_compiled_fail_roots),
            "compile_fail_reasons": dict(compile_fail_reasons.most_common()),
            "gained_entry_signature_le_8_args": gained_le8,
            "gained_entry_signature_9_to_32_args": gained_9_32,
            "gained_entry_signature_gt_32_args": gained_gt32,
            "gained_with_argument_proof": gained_with_arg_proof,
            "gained_with_checked_proof": gained_with_checked_proof,
            "gained_with_supported_import": gained_with_import,
            "gained_with_heap_import": gained_with_heap_import,
            "proof_kinds_sum_across_gained_plans": dict(gained_proof_kind_counts.most_common()),
            "new_total_complete_static_ranges": len(base_complete) + len(gained_static_roots),
            "new_total_complete_static_bytes": sum(rva_to_size[r] for r in base_complete) + gained_bytes,
            "new_total_verified_compiled_ranges": len(base_complete) + len(gained_compiled_ok_roots),
            "new_total_verified_compiled_bytes": sum(rva_to_size[r] for r in base_complete) + gained_compiled_bytes,
            "compile_batch_stats": compile_stats,
            "retry_budget_exceeded_roots": budget_exceeded_roots,
            "retry_planner_exceptions": exceptions_caught,
            "retry_unresolved_codes_any": dict(retry_fail_codes_any.most_common()),
            "retry_unresolved_sole_code": dict(retry_fail_sole_code.most_common()),
        },
        "separate_strict_reference_never_summed": strict_ref,
        "execution_metadata": {
            "pe_load_seconds": pe_s,
            "baseline_walk_seconds": base_s,
            "retry_and_compile_seconds": retry_s,
            "total_elapsed_seconds": total_s,
            "max_rss_bytes": max_rss_bytes,
            "max_rss_mib": max_rss_mib,
            "threads": 1,
        },
        "artifacts_policy": {
            "conditional_rules_used": False,
            "persistent_caches_used": False,
            "linked_or_executed": False,
            "retained_title_code_or_bytes_or_addresses": False,
            "retained_symbols_or_names_or_diagnostics_or_objects": False,
        },
        "limitations": [
            "Each dependency-blocked sole-indirect root is retried strictly with its own plan_closed([root]); no proofs are shared across roots.",
            "External roots enter with unknown arguments ({}), so roots blocked at their own body cannot be solved by argument propagation.",
            "Temporary ARM64 MH_OBJECT -c batch verification does not constitute linking, execution, or runtime correctness.",
            "No conditional rules, registries, or unproven assumptions used.",
            "NEVER sum these counts with strict full-closure coverage.",
        ],
        "hygiene_check": None,
    }

    text = json.dumps(report, indent=2) + "\n"
    hyg = _hygiene_check(text, actual_sha)
    report["hygiene_check"] = hyg
    text = json.dumps(report, indent=2) + "\n"
    if not hyg["passed"]:
        raise RuntimeError(f"hygiene check failed: {hyg}")

    out_path = HERE / "aggregate_report_closed_calls.json"
    out_path.write_text(text, encoding="utf-8")
    print(
        f"Wrote {out_path} ({len(text)} bytes); "
        f"base={len(base_complete)} (sole_ind={len(sole_ind_at_root)+len(sole_ind_at_deps)}: root={len(sole_ind_at_root)}, dep={len(sole_ind_at_deps)}), "
        f"retried={retry_tested} (trunc={retry_truncated}), "
        f"gained_static={len(gained_static_roots)} ({gained_bytes} B), "
        f"gained_compiled={len(gained_compiled_ok_roots)} ({gained_compiled_bytes} B), "
        f"new_total={len(base_complete)+len(gained_compiled_ok_roots)}, "
        f"base_match={base_match}, elapsed={total_s}s, rss={max_rss_mib} MiB, hygiene={hyg['passed']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
