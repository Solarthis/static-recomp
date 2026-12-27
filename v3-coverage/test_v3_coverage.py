#!/usr/bin/env python3
"""Lightweight synthetic unit tests for measure_v3_coverage.py.

NO game executable access, NO launcher-state.json access, NO heavy processes.
Exercises:
  - registry-v3 import, instance(isa=[crypto_isa_layer()]), and analyzer_class option preservation
  - read-only registry-v2 aggregate baseline loader (870 strict, 879 deferred, 1356/1379 dynamic)
  - anonymous callback status (counts/booleans only, linkable vs analysis_only, parse error)
  - conservative incomplete-graph handling (cycles, refused, impossible, over-limit, over-cap, REGISTRY=0)
  - mode separation & delta math against strict 870 baseline
  - hygiene guard (hex tokens, image base, local paths, DLL names)
  - temp -c PCH batch verification + Mach-O arm64 MH_OBJECT check + guaranteed cleanup (original synthetic C only)
  - fail-closed target pin (against missing temp paths only)
  - CLI --help and mode parsing
"""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import types
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import measure_v3_coverage as mv3  # noqa: E402


class TestRegistryV3Integration(unittest.TestCase):
    def test_import_and_crypto_instance(self) -> None:
        rv3 = mv3._load_registry_v3(with_crypto=False)
        self.assertEqual(rv3.API_VERSION, "1.0")
        self.assertEqual(rv3.ISA_LAYERS, ())
        for m in ("strict", "trap", "nonthrowing", "trap+nonthrowing", "dynamic", "dynamic+trap+nonthrowing"):
            self.assertIn(m, rv3.MODES)

        rv3c = mv3._load_registry_v3(with_crypto=True)
        self.assertEqual([i.name for i in rv3c.ISA_LAYERS], ["crypto_isa"])
        self.assertEqual(rv3.ISA_LAYERS, ())  # isolated copy did not mutate base instance

    def test_analyzer_subclass_preserves_rv3_options(self) -> None:
        rv3 = mv3._load_registry_v3(with_crypto=False)
        opts = rv3.Options(trap_insns=True, allow_eh_no_unwind=True, chained_unwind=True, noop_hints=False)
        with rv3._mode(opts), rv3.rv2._tls_mode(False, False):
            base_an_cls = rv3._analyzer_class(enable_tls=False, enable_leaves=True, allow_callbacks_deferred=False)
            self.assertTrue(issubclass(base_an_cls, rv3.Analyzer))
            self.assertEqual(base_an_cls.rv3_options, opts)
            sub_cls = type("SyntheticCached", (base_an_cls,), {"rv3_options": opts})
            self.assertTrue(issubclass(sub_cls, rv3.Analyzer))
            self.assertEqual(sub_cls.rv3_options, opts)


class TestBaselineAndCallbacks(unittest.TestCase):
    def test_load_v2_baseline(self) -> None:
        base = mv3._load_v2_baseline()
        self.assertEqual(base["sampled_ranges"], 5000)
        self.assertEqual(base["sampled_bytes"], 1687835)
        self.assertEqual(base["refs"]["strict_tier1c"]["complete_ranges"], 870)
        self.assertEqual(base["refs"]["strict_tier1c"]["complete_bytes"], 194695)
        self.assertEqual(base["refs"]["strict_tier1c"]["self_ranges"], 3665)
        self.assertEqual(base["refs"]["deferred_tls_tier2b"]["complete_ranges"], 879)
        self.assertEqual(base["refs"]["cond_dyn_notls"]["complete_ranges"], 1356)
        self.assertEqual(base["refs"]["cond_dyn_tls_def"]["complete_ranges"], 1379)
        self.assertEqual(base["tls_summary"]["tls_callback_count"], 2)

    def test_anonymous_callback_status(self) -> None:
        fake_tls = types.SimpleNamespace(raw_size=5248, zero_fill=0, total_size=5248, callbacks=(0x1234, 0x5678))
        s_off = mv3._anonymous_callback_status(fake_tls, enable_tls=False, allow_callbacks_deferred=False, dynamic_calls=False)
        self.assertEqual(s_off["tls_callback_count"], 2)
        self.assertTrue(s_off["callbacks_deferred"])
        self.assertEqual(s_off["deferred_callback_count"], 2)
        self.assertFalse(s_off["tls_linkable"])
        self.assertFalse(s_off["linkable"])
        self.assertTrue(s_off["analysis_only"])
        # Zero RVAs/addresses leaked in keys or values.
        dump = str(s_off)
        self.assertNotIn("4660", dump)
        self.assertNotIn("22136", dump)
        self.assertNotIn("0x", dump)

        s_def = mv3._anonymous_callback_status(fake_tls, enable_tls=True, allow_callbacks_deferred=True, dynamic_calls=False)
        self.assertTrue(s_def["analysis_only"])
        self.assertFalse(s_def["linkable"])

        s_ok = mv3._anonymous_callback_status(None, enable_tls=False, allow_callbacks_deferred=False, dynamic_calls=False)
        self.assertTrue(s_ok["tls_linkable"])
        self.assertTrue(s_ok["linkable"])
        self.assertFalse(s_ok["analysis_only"])

        s_err = mv3._anonymous_callback_status(RuntimeError("bad"), enable_tls=True, allow_callbacks_deferred=False, dynamic_calls=False)
        self.assertTrue(s_err["tls_parse_error"])
        self.assertFalse(s_err["tls_linkable"])
        self.assertFalse(s_err["linkable"])
        self.assertTrue(s_err["analysis_only"])


class TestGraphAndReport(unittest.TestCase):
    def test_conservative_incomplete_graph(self) -> None:
        # 10: clean -> 20 (cycle back to 10) + 30 (import_ok)
        # 40: clean -> 50 (trap feature) -> complete but NOT complete_strictly
        # 60: refused self
        # 70: clean -> 80 (refused callee)
        # 90: clean -> 100 (impossible callee)
        # 110: clean -> 120 -> 130 (exceeds max_graph_nodes=2)
        # 140: clean -> 150 (over_cap)
        # 160: clean -> REGISTRY(0) (skipped only when dynamic_calls=True)
        nodes = {
            0: ("refused", (), ("no_registry",), (), False, 0, 0, (), 0),
            10: ("unit", (20, 30), (), (), False, 0, 0, (), 0),
            20: ("unit", (10,), (), ("split_functions",), False, 0, 0, (), 0),
            30: ("import_ok", (), (), (), False, 0, 0, (), 0),
            40: ("unit", (50,), (), (), False, 0, 0, (), 0),
            50: ("unit", (), (), ("trap",), False, 0, 0, (), 0),
            60: ("refused", (), ("unsupported",), (), False, 0, 0, (), 0),
            70: ("unit", (80,), (), (), False, 0, 0, (), 0),
            80: ("refused", (), ("stack_abi",), (), False, 0, 0, (), 0),
            90: ("unit", (100,), (), (), False, 0, 0, (), 0),
            100: ("impossible", (), ("impossible_target",), (), False, 0, 0, (), 0),
            110: ("unit", (120,), (), (), False, 0, 0, (), 0),
            120: ("unit", (130,), (), (), False, 0, 0, (), 0),
            130: ("unit", (135,), (), (), False, 0, 0, (), 0),
            135: ("unit", (), (), (), False, 0, 0, (), 0),
            140: ("unit", (150,), (), (), False, 0, 0, (), 0),
            150: ("over_cap", (), ("over_total_node_cap",), (), False, 0, 0, (), 0),
            160: ("unit", (0,), (), ("dynamic",), True, 1, 0, (), 0),
        }
        ranges = [(10, 20), (40, 55), (60, 70), (70, 80), (90, 100), (110, 120), (140, 150), (160, 170)]

        res = mv3._evaluate_graph(
            ranges,
            lambda a, _b: nodes[a],
            lambda r: nodes[r],
            dynamic_calls=False,
            max_graph_nodes=3,
            collect_census=True,
        )
        self.assertEqual(res["complete"], {10, 40})
        self.assertEqual(res["complete_strictly"], {10})
        self.assertEqual(res["complete_using"]["split_functions"], 1)
        self.assertEqual(res["complete_using"]["trap"], 1)
        ig = res["incomplete_graph"]
        self.assertEqual(ig["cycle_complete_graphs"], 1)
        self.assertEqual(ig["refused_self_roots"], 1)
        self.assertEqual(ig["refused_dep_roots"], 2)  # 70->80 and 160->0 (not skipped in non-dynamic mode)
        self.assertEqual(ig["impossible_target_roots"], 1)
        self.assertEqual(ig["over_graph_node_limit_roots"], 1)
        self.assertEqual(ig["over_total_node_cap_roots"], 1)
        self.assertEqual(ig["incomplete_roots_total"], 6)

        res_dyn = mv3._evaluate_graph(
            [(160, 170)],
            lambda a, _b: nodes[a],
            lambda r: nodes[r],
            dynamic_calls=True,
            max_graph_nodes=4,
        )
        self.assertEqual(res_dyn["complete"], {160})
        self.assertEqual(res_dyn["complete_strictly"], set())
        self.assertEqual(res_dyn["complete_using"]["dynamic"], 1)

    def test_hygiene_and_report_separation(self) -> None:
        self.assertTrue(mv3._hygiene_check(f"sha {mv3.EXPECTED_SHA256} count 870", mv3.EXPECTED_SHA256)["passed"])
        self.assertFalse(mv3._hygiene_check("addr 0x1234", mv3.EXPECTED_SHA256)["passed"])
        self.assertFalse(mv3._hygiene_check("base 140000000", mv3.EXPECTED_SHA256)["passed"])
        self.assertFalse(mv3._hygiene_check("path /Users/foo", mv3.EXPECTED_SHA256)["passed"])
        self.assertFalse(mv3._hygiene_check("lib foo.dll", mv3.EXPECTED_SHA256)["passed"])

        base = mv3._load_v2_baseline()
        fake_cb = mv3._anonymous_callback_status(None, enable_tls=False, allow_callbacks_deferred=False, dynamic_calls=False)
        sample_mode = {
            "mode": "strict",
            "rv3_mode": "strict",
            "options": {"trap_insns": False, "allow_eh_no_unwind": False, "chained_unwind": True, "noop_hints": False},
            "isa_layers": [],
            "never_sum_across_modes": True,
            "strict_semantics": True,
            "dynamic_calls": False,
            "conditional_dynamic_calls": False,
            "registry_formed": False,
            "callback_status": fake_cb,
            "v2_ref_key": "strict_tier1c",
            "sampled_ranges": 5000,
            "sampled_bytes": 1687835,
            "self_compatible_ranges": 3665,
            "self_compatible_bytes": 839985,
            "self_compatible_pct": 73.3,
            "self_dispatching_units": 0,
            "self_dynamic_call_sites": 0,
            "self_dynamic_jump_sites": 0,
            "complete_ranges": 870,
            "complete_bytes": 194695,
            "complete_pct": 17.4,
            "complete_strictly_ranges": 870,
            "complete_strictly_bytes": 194695,
            "complete_using_ranges": {k: 0 for k in mv3.FEATURE_KEYS},
            "complete_using_bytes": {k: 0 for k in mv3.FEATURE_KEYS},
            "complete_isa_instruction_counts": {},
            "complete_noop_instruction_count": 0,
            "incomplete_graph": {"incomplete_roots_total": 4130, "reasons": {}},
            "functions_seen": 100,
            "compile_verification": {"status": "skipped"},
            "remaining_blocker_census": None,
            "walk_seconds": 0.1,
        }
        trap_mode = {
            **sample_mode,
            "mode": "trap",
            "rv3_mode": "trap",
            "strict_semantics": False,
            "complete_ranges": 900,
            "complete_bytes": 200000,
        }
        report = mv3._build_report(
            mode_results={"strict": sample_mode, "trap": trap_mode},
            v2_baseline=base,
            target_sha256=mv3.EXPECTED_SHA256,
            target_basename=mv3.EXPECTED_BASENAME,
            tls_summary={"has_tls_directory": True, "tls_parse_error": False, "tls_raw_size_bytes": 5248, "tls_zero_fill_bytes": 0, "tls_total_size_bytes": 5248, "tls_callback_count": 2},
            isa_layers=[],
            noop_hints=False,
            chained_unwind=True,
            total_elapsed_s=0.2,
            max_rss_mib=10.0,
        )
        self.assertTrue(report["never_sum_across_modes"])
        self.assertTrue(report["results_by_mode"]["strict"]["comparison_vs_v2_strict_870"]["matches_strict_870"])
        self.assertEqual(report["results_by_mode"]["trap"]["comparison_vs_v2_strict_870"]["delta_complete_ranges"], 30)
        self.assertFalse(report["results_by_mode"]["trap"]["comparison_vs_v2_strict_870"]["matches_strict_870"])
        import json
        self.assertTrue(mv3._hygiene_check(json.dumps(report), mv3.EXPECTED_SHA256)["passed"])


class TestTempCompileCleanupAndGuards(unittest.TestCase):
    def test_compile_verify_units_halving_and_cleanup(self) -> None:
        # Original tiny synthetic C snippets only — zero game bytes.
        u_ok = types.SimpleNamespace(rva=1, symbol="_x64m_test_fn_1", c_source="int x64m_test_fn_1(int a) { return a + 1; }\n")
        u_bad = types.SimpleNamespace(rva=2, symbol="_x64m_test_fn_2", c_source="int x64m_test_fn_2(void) { return UNDECLARED_SYNTH_IDENT; }\n")
        u_foreign = types.SimpleNamespace(rva=3, symbol="_x64m_test_fn_3", c_source="extern int synth_foreign_sym(void); int x64m_test_fn_3(void) { return synth_foreign_sym(); }\n")
        seen_folders = []

        def _write_hdr(folder: pathlib.Path) -> None:
            seen_folders.append(folder)
            (folder / "guest.h").write_text("#include <stdint.h>\n", encoding="utf-8")

        def _pch(folder: pathlib.Path) -> None:
            subprocess.run(
                ["clang", "-arch", "arm64", "-O1", "-x", "c-header", "guest.h", "-o", "guest.pch"],
                cwd=folder, check=True, capture_output=True, text=True,
            )

        def _syms(obj: pathlib.Path):
            out = subprocess.check_output(["nm", "-g", str(obj)], text=True)
            defined, undef = set(), set()
            for line in out.splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0] == "U":
                    undef.add(parts[1])
                elif len(parts) == 3 and parts[1] in ("T", "D", "B", "S", "C", "R"):
                    defined.add(parts[2])
            return defined, undef

        res = mv3._compile_verify_units(
            units=[u_ok, u_bad, u_foreign],
            write_header=_write_hdr,
            compile_pch=_pch,
            source_fn=lambda chunk: "".join(u.c_source for u in chunk),
            symbols_fn=_syms,
            cflags=("-arch", "arm64", "-O1"),
            symbol_prefix="_x64m_test_",
            batch_size=3,
            compile_budget_s=30.0,
        )
        self.assertEqual(res["compiled_ok"], {1})
        self.assertEqual(res["failed"].get(2), "compile_err")
        self.assertEqual(res["failed"].get(3), "foreign_sym")
        self.assertEqual(res["batch_stats"]["batch_foreign_undef_syms"], 1)
        self.assertGreaterEqual(res["batch_stats"]["batches_arm64_ok"], 2)
        self.assertEqual(res["batch_stats"]["batch_arch_mismatch"], 0)
        # Guaranteed temp directory cleanup.
        self.assertEqual(len(seen_folders), 1)
        self.assertFalse(seen_folders[0].exists())

    def test_fail_closed_target_missing_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            with self.assertRaises(RuntimeError):
                mv3._fail_closed_target(
                    launcher_state_path=p / "missing_launcher.json",
                    coverage_report_path=p / "missing_cov.json",
                )

    def test_cli_help_and_modes(self) -> None:
        self.assertEqual(mv3._parse_modes("strict_only"), ["strict"])
        self.assertEqual(mv3._parse_modes("strict,trap"), ["strict", "trap"])
        with self.assertRaises(ValueError):
            mv3._parse_modes("bogus_mode")
        proc = subprocess.run(
            [sys.executable, "-B", str(HERE / "measure_v3_coverage.py"), "--help"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("--modes", proc.stdout)
        self.assertIn("--compile-check", proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
