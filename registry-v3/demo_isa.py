"""The smallest ISA layer for registry_v3.IsaLayer: `crc32 r64, r64`. A test of the adapter and a template for real ones.

Rules: get the module below from one function without arguments, called once; take every name from that module; extend its stack
in _install(); publish API_VERSION, Analyzer and a constant with every new mnemonic. Used directly, this file loads its own stack."""
import importlib.util
import pathlib
import sys

API_VERSION = "1.0"
DEMO_MNEMONICS = frozenset({"crc32"})
_RUNTIME = r"""
X64_INLINE uint64_t x64demo_crc32(uint64_t crc, uint64_t v) {
    uint32_t c = (uint32_t)crc;
    for (int i = 0; i < 64; i++, v >>= 1) c = (c >> 1) ^ (0x82F63B78U & (0U - ((c ^ (uint32_t)v) & 1U)));
    return c;
}
"""


def _private_unwind_trap():
    path = pathlib.Path(__file__).resolve().parent.parent / "unwind-trap" / "unwind_trap.py"
    spec = importlib.util.spec_from_file_location("_demo_ut", path)
    mod = sys.modules[spec.name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ut = _private_unwind_trap()
linked, pilot, cs, Issue = ut.linked, ut.pilot, ut.cs, ut.Issue


def _install():
    parent = ut.Analyzer
    lift_below, flags_below, writes_below = pilot._lift_single_instruction, linked._flag_step, ut.dp._Prover.gpr_writes

    def lift_one(insn, fn_name, *rest):
        if insn.mnemonic != "crc32":
            return lift_below(insn, fn_name, *rest)
        a, b = (insn.reg_name(op.reg) for op in insn.operands)
        return [f"st->{a} = x64demo_crc32(st->{a}, st->{b});"]

    def flag_step(insn, undef, kind):                   # changes no flag
        return (undef, kind) if insn.mnemonic == "crc32" else flags_below(insn, undef, kind)

    def gpr_writes(self, insn):
        return {insn.reg_name(insn.operands[0].reg)} if insn.mnemonic == "crc32" else writes_below(self, insn)

    pilot.SUPPORTED_MNEMONICS = pilot.SUPPORTED_MNEMONICS | DEMO_MNEMONICS
    linked._RUNTIME_TAIL += _RUNTIME
    pilot._lift_single_instruction, linked._flag_step, ut.dp._Prover.gpr_writes = lift_one, flag_step, gpr_writes

    class DemoAnalyzer(parent):
        def _check_operands(self, fn, rva, insn):
            if insn.mnemonic != "crc32":
                return super()._check_operands(fn, rva, insn)
            b = bytes(insn.bytes)                       # F2 REX.W 0F 38 F1 /r with two registers, and nothing else
            if not (len(b) == 6 and b[0] == 0xF2 and b[1] & 0xF8 == 0x48 and b[2:5] == b"\x0f\x38\xf1" and b[5] >= 0xC0):
                fn.issues.append(Issue("unsupported", rva, "crc32: only r64, r64"))
            elif "rsp" in (insn.reg_name(insn.operands[0].reg), insn.reg_name(insn.operands[1].reg)):
                fn.issues.append(Issue("dynamic_stack", rva, "crc32: uses rsp"))

    return DemoAnalyzer


Analyzer = _install()
