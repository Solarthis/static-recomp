"""The assembly fixture as a table: one function per instruction form. Writes fixture.s, cases.h and the .def for a build folder.

Each positive case loads seven registers and all six flags from a context, runs one instruction, and stores the registers and
every flag that has a defined value then. The C side (harness.c) works out the same thing from the operand descriptions only."""
import pathlib

REGS = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8"]           # rsi always points at the test memory
NAMES = {}
for i, (q, d, w, b, h) in enumerate([("rax", "eax", "ax", "al", "ah"), ("rbx", "ebx", "bx", "bl", "bh"), ("rcx", "ecx", "cx", "cl", "ch"),
                                     ("rdx", "edx", "dx", "dl", "dh"), ("rsi", "esi", "si", "sil", None), ("rdi", "edi", "di", "dil", None),
                                     ("r8", "r8d", "r8w", "r8b", None)]):
    for bits, n in ((64, q), (32, d), (16, w), (8, b)):
        NAMES[n] = i, bits, 0
    if h:
        NAMES[h] = i, 8, 1
SUFFIX = {8: "b", 16: "w", 32: "l", 64: "q"}
MEM, RIP = "(%rsi)", "g(%rip)"
ALL = "CZSPOLB"             # setc setz sets setp seto, setl (SF, OF) and setbe (CF, ZF)
SET = {"C": "setc", "Z": "setz", "S": "sets", "P": "setp", "O": "seto", "L": "setl", "B": "setbe"}


def loc(text):
    if text in (MEM, RIP):
        return "{K_MEM, 0, 0, 0}"
    if text.startswith("$"):
        return f"{{K_IMM, 0, 0, {int(text[1:], 0) & (1 << 64) - 1:#x}ULL}}"
    i, _, hi = NAMES[text[1:]]
    return f"{{K_REG, {i}, {hi}, 0}}"


def build():
    out = []

    def case(name, op, bits, text, operands, flags=ALL):
        out.append((name, op, bits, text, [*operands, *["$0"] * (3 - len(operands))], flags))

    def reg(family, bits):
        return "%" + next(n for n, (i, b, h) in NAMES.items() if i == family and b == bits and not h)

    # adcx / adox: AT&T source first
    for m in ("adcx", "adox"):
        for bits in (32, 64):
            for tag, src, dst in (("rr", 3, 0), ("same", 1, 1), ("r8", 0, 6), ("mr", MEM, 2), ("rip", RIP, 6)):
                s = src if isinstance(src, str) else reg(src, bits)
                case(f"{m}{bits}_{tag}", m.upper(), bits, f"{m}{SUFFIX[bits]} {s}, {reg(dst, bits)}", [reg(dst, bits), s])
    # xchg reg, reg
    pairs = [("al", "bl"), ("al", "ah"), ("ah", "al"), ("bh", "ah"), ("ch", "dl"), ("dh", "dh"), ("sil", "al"), ("r8b", "cl"), ("bl", "bl"),
             ("ax", "bx"), ("cx", "r8w"), ("dx", "dx"), ("eax", "ebx"), ("ecx", "edx"), ("r8d", "eax"), ("edi", "r8d"), ("eax", "eax"),
             ("ebx", "ebx"), ("r8d", "r8d"), ("rax", "rbx"), ("rdx", "r8"), ("rcx", "rax"), ("rdi", "rbx"), ("rax", "rax")]
    for a, b in pairs:
        code = f"xchg %{b}, %{a}"
        if a == b == "eax":
            code = ".byte 0x87, 0xC0"                            # the assembler would write 0x90, which is nop
        if a == b == "rax":
            code = ".byte 0x48, 0x87, 0xC0"
        case(f"xchg_{a}_{b}", "XCHG", NAMES[a][1], code, [f"%{a}", f"%{b}"])
    for name, code in (("nop90", "0x90"), ("nop_w", "0x66,0x90"), ("nop_rexw", "0x48,0x90"), ("nop_rex", "0x40,0x90")):
        case(f"xchg_{name}", "NONE", 32, f".byte {code}", [])
    # cmpxchg16b / cmpxchg8b: ZF is written, everything else kept
    for lock in ("lock ", ""):
        for m, op, bits in (("cmpxchg16b", "CX16", 64), ("cmpxchg8b", "CX8", 32)):
            for tag, mem in (("m", MEM), ("rip", RIP)):
                case(f"{lock.strip()}{m}_{tag}", op, bits, f"{lock}{m} {mem}", [mem])
    # lock bts / btc
    for m in ("bts", "btc"):
        for bits in (16, 32, 64):
            for n in (0, bits - 1, bits // 2 + 3):
                case(f"lock_{m}{bits}_i{n}", m.upper(), bits, f"lock {m}{SUFFIX[bits]} ${n}, {MEM}", [MEM, f"${n}"], "CZ")
            case(f"lock_{m}{bits}_imm200", m.upper() + "I", bits, f"lock {m}{SUFFIX[bits]} $200, {MEM}", [MEM, "$200"], "CZ")
            case(f"lock_{m}{bits}_rip", m.upper(), bits, f"lock {m}{SUFFIX[bits]} $5, {RIP}", [MEM, "$5"], "CZ")
            for r in (0, 6):
                case(f"lock_{m}{bits}_r{r}", m.upper(), bits, f"lock {m}{SUFFIX[bits]} {reg(r, bits)}, {MEM}", [MEM, reg(r, bits)], "CZ")
    # lock sub / xor
    for m, flags in (("sub", ALL), ("xor", ALL)):
        for bits in (8, 16, 32, 64):
            top = {8: 0x7F, 16: 0x7FFF}.get(bits, 0x7FFFFFFF)
            for n, v in (("1", 1), ("m1", -1), ("top", top), ("min", -top - 1), ("0", 0)):
                case(f"lock_{m}{bits}_i{n}", m.upper(), bits, f"lock {m}{SUFFIX[bits]} ${v}, {MEM}", [MEM, f"${v}"], flags)
            for r in (0, 6):
                case(f"lock_{m}{bits}_r{r}", m.upper(), bits, f"lock {m}{SUFFIX[bits]} {reg(r, bits)}, {MEM}", [MEM, reg(r, bits)], flags)
            case(f"lock_{m}{bits}_rip", m.upper(), bits, f"lock {m}{SUFFIX[bits]} {reg(3, bits)}, {RIP}", [MEM, reg(3, bits)], flags)
        case(f"lock_{m}8_ah", m.upper(), 8, f"lock {m}b %ah, {MEM}", [MEM, "%ah"], flags)
    # pext / pdep: dst, src, mask. sarx: dst, src, count
    for bits in (32, 64):
        for m in ("pext", "pdep"):
            for tag, d, s, k in (("rr", 0, 1, 2), ("dstmask", 3, 0, 3), ("dstsrc", 6, 6, 1), ("mem", 0, 3, MEM), ("rip", 1, 2, RIP)):
                k = k if isinstance(k, str) else reg(k, bits)
                case(f"{m}{bits}_{tag}", m.upper(), bits, f"{m}{SUFFIX[bits]} {k}, {reg(s, bits)}, {reg(d, bits)}", [reg(d, bits), reg(s, bits), k])
        for tag, d, s, k in (("rr", 0, 1, 2), ("dstcnt", 2, 0, 2), ("r8", 6, 6, 3), ("mem", 0, MEM, 1), ("rip", 1, RIP, 2)):
            s = s if isinstance(s, str) else reg(s, bits)
            case(f"sarx{bits}_{tag}", "SARX", bits, f"sarx{SUFFIX[bits]} {reg(k, bits)}, {s}, {reg(d, bits)}", [reg(d, bits), s, reg(k, bits)])
    # shrd: every flag but AF is defined for a count of 1, all are kept for 0
    for bits in (16, 32, 64):
        x = SUFFIX[bits]
        for n in (0, 1, 2, 15, 16, 31, 32, 33, 48, 63, 64, 65, 128, 129):
            c = n & (63 if bits == 64 else 31)
            if bits == 16 and c > 16:
                continue
            fl = ALL if c < 2 else "CZSPB"
            case(f"shrd{bits}_i{n}", "SHRD", bits, f"shrd{x} ${n}, {reg(3, bits)}, {reg(0, bits)}", [reg(0, bits), reg(3, bits), f"${n}"], fl)
            if n in (0, 1, 16, 31, 63, 64, 65):
                case(f"shrd{bits}_m_i{n}", "SHRD", bits, f"shrd{x} ${n}, {reg(6, bits)}, {MEM}", [MEM, reg(6, bits), f"${n}"], fl)
        for tag, d, s in (("rr", 0, 3), ("same", 1, 1), ("dstcl", 2, 6), ("srccl", 6, 2), ("m", MEM, 3), ("rip", RIP, 0)):
            d = d if isinstance(d, str) else reg(d, bits)
            case(f"shrd{bits}_cl_{tag}", "SHRD", bits, f"shrd{x} %cl, {reg(s, bits)}, {d}", [d, reg(s, bits), "%cl"], "CZSPB")
    # hints: rdi is a wild pointer here
    for m in ("nta", "t0", "t1", "t2", "w"):
        case(f"prefetch{m}_wild", "NONE", 8, f"prefetch{m} -123(%rdi,%rcx,4)", [])
        case(f"prefetch{m}_code", "NONE", 8, f"prefetch{m} t_prefetch{m}_wild(%rip)", [])
    for m, bits in (("b", 8), ("w", 16), ("l", 32), ("q", 64)):
        case(f"rep_stos{bits}", "STOS", bits, f"rep stos{m}", [])
    return out


# ---- what must be refused: (name, code, expected issue code, part of the text)
def refusals():
    b = lambda s: ".byte " + ",".join("0x" + s[i:i + 2] for i in range(0, len(s), 2))  # noqa: E731
    un, sg, a32 = "unsupported", "segment override", "32-bit address size"
    r = [
        # prefixes
        ("seg_adcx", b("64660f38f601"), un, sg), ("seg_ss_adcx", b("36660f38f601"), un, sg), ("seg_pext", b("64c4e272f501"), un, sg),
        ("seg_cx16", b("65f0480fc709"), un, sg), ("seg_sub", b("64f02901"), un, sg), ("seg_bts", b("65f00fab01"), un, sg), ("seg_shrd", b("640fad11"), un, sg),
        ("seg_pre", b("650f1801"), un, sg), ("seg_ds_pre", b("3e0f1801"), un, sg), ("seg_stos", b("64f366ab"), un, sg), ("seg_xchg", b("2e87d8"), un, sg),
        ("a32_adcx", b("67660f38f601"), un, a32), ("a32_adox", b("67f30f38f601"), un, a32), ("a32_pext", b("67c4e272f501"), un, a32),
        ("a32_sarx", b("67c4e272f701"), un, a32), ("a32_cx16", b("67f0480fc709"), un, a32), ("a32_xor", b("67f03101"), un, a32), ("a32_btc", b("67f00fbb01"), un, a32),
        ("a32_shrd", b("670fad11"), un, a32), ("a32_pre", b("670f1801"), un, a32), ("a32_stos", b("67f366ab"), un, a32), ("a32_xchg", b("6787d8"), un, a32),
        ("pfx_adox66", b("66f30f38f6c1"), un, "prefixes"), ("pfx_adcx_twice", b("66660f38f6c1"), un, "prefixes"), ("pfx_repne_adcx", b("f2660f38f6c1"), "", ""),
        ("pfx_cx8_66", b("66f00fc709"), un, "prefixes"), ("pfx_xacq_cx16", b("f2f0480fc709"), un, ""), ("pfx_xrel_sub", b("f3f02901"), un, ""),
        ("pfx_xchg8_66", b("6686c3"), un, "prefixes"), ("pfx_xchg_rep", b("f387d8"), un, ""), ("pfx_xchg64_66", b("664887d8"), un, "prefixes"),
        ("pfx_shrd_rep", b("f30fad11"), un, ""), ("pfx_pre_rep", b("f30f1801"), un, "prefixes"), ("pfx_pre_66", b("660f1801"), un, "prefixes"),
        ("pfx_stos_lock", b("f0f3ab"), un, "prefixes"), ("pfx_stos_66q", b("66f348ab"), un, "prefixes"), ("pfx_stos_repne", b("f266ab"), un, ""),
        ("pfx_stos_f2f3", b("f2f3ab"), un, "prefixes"), ("pfx_vex_66", b("66c4e272f5c2"), "", ""), ("pfx_vex_lock", b("f0c4e272f5c2"), "", ""),
        # lock where it is not allowed
        ("lock_xchg32", b("f087d8"), "", ""), ("lock_xchg64", b("f04887d8"), "", ""), ("lock_xchg8", b("f086c4"), "", ""), ("lock_nop", b("f090"), "", ""),
        ("lock_sub_rr", b("f029c1"), "", ""), ("lock_sub_rm", b("f02b01"), un, "memory destination"), ("lock_xor_rm", b("f03301"), un, "memory destination"),
        ("lock_bts_rr", b("f00fabc1"), "", ""), ("lock_shrd", b("f00fac1105"), "", ""), ("lock_pre", b("f00f1801"), "", ""), ("lock_adcx", b("f0660f38f6c1"), "", ""),
        # encodings
        ("vex_l1", b("c4e276f5c2"), "", ""), ("evex_pext", b("62f2f508f5c2"), "", ""), ("xop", b("8fe97801c2"), "", ""), ("cx_reg", b("480fc7c9"), "", ""),
        ("vex_other_map", b("c4e176f5c2"), "", ""), ("shrd16_i17", "shrdw $17, %dx, %cx", un, "count > 16"), ("shrd16_i31", "shrdw $31, %dx, (%rcx)", un, "count > 16"),
        ("shrd16_i49", "shrdw $49, %dx, %cx", un, "count > 16"), ("stos_plain", "stosw", un, ""), ("std", "std", un, ""), ("popfq", "popfq", un, ""), ("lahf", "lahf", un, ""),
        ("int3", "int3", un, ""), ("ud2", "ud2", un, ""), ("bts_mem_reg", "btsl %edx, (%rcx)", un, ""), ("prefetchwt1", b("0f0d11"), un, ""), ("clflush", "clflush (%rcx)", un, ""),
        # addresses
        ("abs_adcx", "adcxl 0x1000, %eax", "absolute_address", ""), ("abs_cx16", "lock cmpxchg16b 0x1000", "absolute_address", ""), ("abs_sub", "lock subl $1, 0x1000", "absolute_address", ""),
        ("abs_pre", "prefetchnta 0x1000", "absolute_address", ""), ("abs_shrd", "shrdl $1, %edx, 0x1000", "absolute_address", ""), ("abs_pdep", b("c4e273f5042500100000"), "absolute_address", ""),
        ("ro_cx16", "lock cmpxchg16b ro(%rip)", "data_write", ""), ("ro_cx16n", "cmpxchg16b ro(%rip)", "data_write", ""), ("ro_cx8", "lock cmpxchg8b ro(%rip)", "data_write", ""),
        ("ro_bts", "lock btsl $1, ro(%rip)", "data_write", ""), ("ro_btc", "lock btcq %rax, ro(%rip)", "data_write", ""), ("ro_sub", "lock subb $1, ro(%rip)", "data_write", ""),
        ("ro_xor", "lock xorq %rax, ro(%rip)", "data_write", ""), ("ro_shrd", "shrdq $1, %rdx, ro(%rip)", "data_write", ""),
        ("odd_cx16", "lock cmpxchg16b g+8(%rip)", "misaligned_data", ""), ("odd_cx16n", "cmpxchg16b g+8(%rip)", "misaligned_data", ""), ("odd_cx8", "lock cmpxchg8b g+4(%rip)", "misaligned_data", ""),
        ("odd_bts16", "lock btsw $1, g+1(%rip)", "misaligned_data", ""), ("odd_btc32", "lock btcl %eax, g+2(%rip)", "misaligned_data", ""),
        ("odd_sub", "lock subq $1, g+4(%rip)", "misaligned_data", ""), ("odd_xor", "lock xorw $1, g+3(%rip)", "misaligned_data", ""),
        ("text_sub", "lock subl $1, start(%rip)", "code_address", ""), ("text_pext", "pextl start(%rip), %ecx, %eax", "code_address", ""),
        # flags without a defined value
        ("fl_adcx_div", "divq %rcx\nadcxq %rdx, %rax", "undefined_flags", "adcx"), ("fl_adox_shl", "shlq $5, %rcx\nadoxq %rdx, %rax", "undefined_flags", "adox"),
        ("fl_adcx_keeps", "mulq %rcx\nadcxq %rdx, %rax\nsetz %al", "undefined_flags", "sete"), ("fl_adox_keeps", "divq %rcx\nxorl %edx, %edx\ndivq %rcx\nadoxq %rdx, %rax", "undefined_flags", "adox"),
        ("fl_bts_s", "xorl %eax, %eax\nlock btsl $1, (%rcx)\nsets %al", "undefined_flags", "sets"), ("fl_btc_o", "xorl %eax, %eax\nlock btcl $1, (%rcx)\nseto %al", "undefined_flags", "seto"),
        ("fl_bts_p", "xorl %eax, %eax\nlock btsl %edx, (%rcx)\nsetp %al", "undefined_flags", "setp"), ("fl_bts_z", "mulq %rcx\nlock btsl $1, (%r8)\nsetz %al", "undefined_flags", "sete"),
        ("fl_cx_c", "divq %rcx\nlock cmpxchg16b (%r8)\nsetc %al", "undefined_flags", "setb"), ("fl_shrd_o", "xorl %eax, %eax\nshrdl $2, %edx, %ecx\nseto %al", "undefined_flags", "seto"),
        ("fl_shrd_cl_o", "xorl %eax, %eax\nshrdl %cl, %edx, %r8d\nseto %al", "undefined_flags", "seto"), ("fl_shrd_cl_z", "mulq %rcx\nshrdl %cl, %edx, %r8d\nsetz %al", "undefined_flags", "sete"),
        ("fl_shrd_0", "mulq %rcx\nshrdl $32, %edx, %r8d\nsetz %al", "undefined_flags", "sete"), ("fl_xchg", "mulq %rcx\nxchgq %rax, %rdx\nsetz %al", "undefined_flags", "sete"),
        ("fl_pext", "mulq %rcx\npextq %rax, %rdx, %rax\nsets %al", "undefined_flags", "sets"), ("fl_pre", "mulq %rcx\nprefetchnta (%rcx)\nsetz %al", "undefined_flags", "sete"),
        # corrections of the layers below
        ("fl_old_btr", "mulq %rdx\nlock btrl $3, (%r8)\nsetz %al", "undefined_flags", "sete"), ("fl_old_btc", "mulq %rdx\nbtcl $3, %r8d\nsetz %al", "undefined_flags", "sete"),
        ("fl_old_shld", "mulq %rdx\nshldq %cl, %r9, %r10\nsetz %al", "undefined_flags", "sete"),
        # registers
        ("rsp_xchg", "xchgq %rsp, %rax\nxchgq %rsp, %rax", "dynamic_stack", ""), ("rsp_xchg8", "xchgb %spl, %al", "dynamic_stack", ""), ("rsp_pext", "pextq %rax, %rcx, %rsp", "dynamic_stack", ""),
        ("nv_xchg", "xchgq %rbx, %rax", "no_unwind", ""), ("nv_xchg2", "xchgq %rax, %rbx", "no_unwind", ""), ("nv_stos", "rep stosw", "no_unwind", ""), ("nv_sarx", "sarxq %rcx, %rdx, %rdi", "no_unwind", ""),
    ]
    return r


# ---- functions for the trap and memory tests: rcx = address, rdx and r8 = values
SMALL = {
    "tr_cx16": "xorl %eax, %eax\nlock cmpxchg16b (%rcx)", "tr_cx16n": "xorl %eax, %eax\ncmpxchg16b (%rcx)", "tr_cx8": "xorl %eax, %eax\nlock cmpxchg8b (%rcx)", "tr_cx8n": "xorl %eax, %eax\ncmpxchg8b (%rcx)",
    "tr_bts16": "lock btsw $3, (%rcx)", "tr_bts32": "lock btsl $3, (%rcx)", "tr_bts64": "lock btsq $3, (%rcx)", "tr_btc16": "lock btcw $3, (%rcx)", "tr_btc64": "lock btcq $3, (%rcx)",
    "tr_bts64r": "lock btsq %rdx, (%rcx)", "tr_btc16r": "lock btcw %dx, (%rcx)", "tr_sub8": "lock subb $1, (%rcx)", "tr_sub16": "lock subw $1, (%rcx)", "tr_sub32": "lock subl %edx, (%rcx)", "tr_sub64": "lock subq $1, (%rcx)",
    "tr_xor8": "lock xorb $1, (%rcx)", "tr_xor16": "lock xorw %dx, (%rcx)", "tr_xor32": "lock xorl $1, (%rcx)", "tr_xor64": "lock xorq $1, (%rcx)",
    "tr_shrd16": "movq %rcx, %r9\nmovl %edx, %ecx\nshrdw %cl, %r8w, (%r9)", "tr_shrd16r": "movl %edx, %ecx\nshrdw %cl, %r8w, %ax", "tr_shrdm": "movq %rcx, %r9\nmovl %edx, %ecx\nshrdq %cl, %r8, (%r9)",
    "tr_adcx": "xorl %eax, %eax\nadcxq (%rcx), %rax", "tr_pdep": "pdepq (%rcx), %rdx, %rax",
    "tr_pre": "prefetchnta (%rcx)\nprefetcht0 (%rcx)\nprefetcht1 (%rcx)\nprefetcht2 (%rcx)\nprefetchw (%rcx)\nmovl $77, %eax",
    "peek": "movq (%rcx), %rax", "ro_address": "leaq ro(%rip), %rax", "g_address": "leaq g(%rip), %rax", "big_address": "leaq big(%rip), %rax", "cx_ret": "lock cmpxchgq %rdx, (%rcx)",
}
SLOTS = {"slot_imm": "lock btsq $1, 0x28(%rsp)", "slot_prefetch": "prefetchnta 0x28(%rsp)", "slot_bts": "lock btsq %rcx, 0x28(%rsp)", "slot_btc": "lock btcl %ecx, 0x28(%rsp)",
         "slot_old_btr": "lock btrq %rcx, 0x28(%rsp)", "slot_old_btc": "btcq %rcx, 0x28(%rsp)", "slot_cx8": "cmpxchg8b 0x20(%rsp)"}
STOS = {f"tr_stos{b}": f"rep stos{s}" for b, s in ((8, "b"), (16, "w"), (32, "l"), (64, "q"))}


def positive(name, text, flags):
    lines = [f".globl t_{name}", f".seh_proc t_{name}", f"t_{name}:"]
    for r in ("rbx", "rsi", "rdi"):
        lines += [f"pushq %{r}", f".seh_pushreg %{r}"]
    lines += [".seh_endprologue", "movq %rcx, %r11", "movq 0x30(%r11), %rsi"]
    rip = RIP in text
    if rip:
        lines += ["movq (%rsi), %r9", "movq %r9, g(%rip)", "movq 8(%rsi), %r9", "movq %r9, g+8(%rip)"]
    lines += ["movq (%r11), %r10", "cmpq 8(%r11), %r10"]
    lines += [f"movq {0x10 + 8 * i:#x}(%r11), %{r}" for i, r in enumerate(REGS)]
    lines += [text]
    lines += [f"movq %{r}, {0x48 + 8 * i:#x}(%r11)" for i, r in enumerate(REGS)]
    if rip:
        lines += ["movq 0x30(%r11), %rsi", "movq g(%rip), %r9", "movq %r9, (%rsi)", "movq g+8(%rip), %r9", "movq %r9, 8(%rsi)"]
    lines += [f"{SET[f]} {0x80 + ALL.index(f):#x}(%r11)" for f in flags]
    return lines + ["popq %rdi", "popq %rsi", "popq %rbx", "ret", ".seh_endproc"]


def write(folder):
    """Returns the names of all functions that must be translatable."""
    folder = pathlib.Path(folder)
    pos, neg = build(), refusals()
    s = [".text", ".globl start", ".seh_proc start", "start:", ".seh_endprologue", "ret", ".seh_endproc", ".balign 16"]
    for name, op, bits, text, operands, flags in pos:
        s += positive(name, text, flags) + [".balign 16"]
    for name, text in SMALL.items():
        s += [f".globl {name}", f"{name}:", text, "ret", ".balign 16"]
    for name, text in STOS.items():                 # rcx = address, rdx = count, r8 = value; returns rdi + rcx
        s += [f".globl {name}", f".seh_proc {name}", f"{name}:", "pushq %rdi", ".seh_pushreg %rdi", ".seh_endprologue", "movq %rcx, %rdi",
              "movq %rdx, %rcx", "movq %r8, %rax", text, "leaq (%rdi,%rcx), %rax", "popq %rdi", "ret", ".seh_endproc", ".balign 16"]
    for name, text in SLOTS.items():                # a function address in a stack slot, a bit instruction, then a call through the slot
        s += [f".globl {name}", f".seh_proc {name}", f"{name}:", "subq $0x38, %rsp", ".seh_stackalloc 0x38", ".seh_endprologue", "leaq start(%rip), %rax",
              "movq %rax, 0x20(%rsp)", text, "call *0x20(%rsp)", "addq $0x38, %rsp", "ret", ".seh_endproc", ".balign 16"]
    for name, text, _, _ in neg:
        s += [f".globl bad_{name}", f"bad_{name}:", text, "ret", ".balign 16"]
    s += [".data", ".balign 16", "g: .quad 0x1122334455667788, 0x99AABBCCDDEEFF00, 0, 0", ".bss", ".balign 16", "big: .space 16384",
          '.section .rdata,"dr"', ".balign 16", "ro: .quad 1, 2, 3, 4"]
    (folder / "fixture.s").write_text("\n".join(s) + "\n")
    c = ["/* generated by cases.py */", "static const Case k_cases[] = {"]
    for name, op, bits, text, operands, flags in pos:
        mask = sum(1 << ALL.index(f) for f in flags)
        c.append(f'    {{"{name}", CALL(t_{name}), OP_{op}, {bits}, {{{", ".join(map(loc, operands))}}}, {mask:#x}}},')
    c += ["};", "static const struct { const char *name; Guest fn; } k_small[] = {", *(f'    {{"{n}", CALL({n})}},' for n in [*SMALL, *STOS]), "};"]
    (folder / "cases.h").write_text("\n".join(c) + "\n")
    names = [*(f"t_{c[0]}" for c in pos), *SMALL, *STOS]
    (folder / "fixture.def").write_text("EXPORTS\n" + "\n".join([*names, *SLOTS, *(f"bad_{n[0]}" for n in neg)]) + "\n")
    return names
