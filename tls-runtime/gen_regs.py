"""Write regs.S and regs.h: one function per supported TEB offset and destination register."""
import pathlib
import sys

OFFSETS = (0x08, 0x10, 0x30, 0x48, 0x58)
VOLATILE = ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11")
SAVED = ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15")

asm, names = ["    .intel_syntax noprefix"], []
for off in OFFSETS:
    for reg in VOLATILE + SAVED:
        name, saved = f"tb_{reg}_{off:02x}", reg in SAVED
        names.append(f"X({name}, 0x{off:02x})")
        asm += ['    .section .drectve,"yn"', f'    .ascii " /EXPORT:{name}"', "    .text", "    .p2align 4", f"    .globl {name}"]
        asm += [f"    .seh_proc {name}"] * saved + [f"{name}:"]
        asm += [f"    push {reg}", f"    .seh_pushreg {reg}", "    .seh_endprologue"] * saved
        asm += [f"    mov {reg}, qword ptr gs:[0x{off:02x}]", f"    mov rax, {reg}"]
        asm += [f"    pop {reg}"] * saved + ["    ret"] + ["    .seh_endproc"] * saved
out = pathlib.Path(sys.argv[1])
(out / "regs.S").write_text("\n".join(asm) + "\n")
(out / "regs.h").write_text("#define TEB_LOADS(X) \\\n    " + " \\\n    ".join(names) + "\n")
