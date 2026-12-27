"""Random frame-memory programs for test_object_calls.py. Each ends with a call through a stack slot. Whatever the prover
accepts is run: the generated switch stops the program if the run-time target is not one of the proven ones."""
import random

SLOTS = [0x20 + 8 * i for i in range(8)]
REGS = ["rax", "rdx", "r8", "r9"]
TARGETS = 5


def function(name: str, rng: random.Random) -> str:
    out, label = [], [0]
    reg = lambda: rng.choice(REGS)  # noqa: E731
    slot = lambda: rng.choice(SLOTS)  # noqa: E731
    ptr = lambda: rng.choice(["r10", "r11"])  # noqa: E731

    def one() -> list:
        k = rng.randrange(25)
        if k < 5: return [f"lea rax, [rip + t{rng.randrange(TARGETS)}]", f"mov [rsp + {slot()}], rax"]
        if k == 5: return [f"lea {ptr()}, [rsp + {rng.choice(SLOTS[:-1])}]"]
        if k == 6: return [f"mov [{ptr()}], {reg()}"]
        if k == 7: return [f"mov {reg()}, [{ptr()}]"]
        if k == 8: return [f"mov {reg()}, [rsp + {slot()}]"]
        if k == 9: return [f"mov [rsp + {slot()}], {reg()}"]
        if k == 10: return [f"mov [rsp + {rng.choice(SLOTS[:-1]) + rng.choice([1, 4, 7])}], {reg()}"]
        if k == 11: return [f"mov dword ptr [rsp + {slot() + rng.choice([0, 4])}], ecx"]
        if k == 12: return [f"test cl, {1 << rng.randrange(4)}", f"cmove {reg()}, {reg()}"]
        if k == 13: return [f"test cl, {1 << rng.randrange(4)}", "cmovne r10, r11"]
        if k == 14: return [f"movups xmm{rng.randrange(2)}, [rsp + {rng.choice(SLOTS[:-1])}]"]
        if k == 15: return [f"movups [rsp + {rng.choice(SLOTS[:-1])}], xmm{rng.randrange(2)}"]
        if k == 16: return [f"movq xmm{rng.randrange(2)}, {reg()}", "punpcklqdq xmm0, xmm1"]
        if k == 17: return [f"movhps [rsp + {slot()}], xmm{rng.randrange(2)}"]
        if k == 18: return [f"xchg [rsp + {slot()}], {reg()}"]
        if k == 19: return ["mov rax, rcx", "and eax, 3", f"mov [rsp + rax*8 + {rng.choice(SLOTS[:5])}], {rng.choice(REGS[1:])}"]
        if k == 20: return ["mov rax, rcx", "and eax, 3", f"mov {reg()}, [rsp + rax*8 + {rng.choice(SLOTS[:5])}]"]
        if k == 21: return ["mov [rsp + 0x68], rcx", f"lea rcx, [rsp + {rng.choice(SLOTS[:-1])}]",
                            f"call {rng.choice(['p_store', 'p_swap', 'p_get', 'p_tail'])}", "mov rcx, [rsp + 0x68]"]
        if k == 22: return ["lea r10, [r11 + 0]"]
        if k == 23: return [f"add qword ptr [rsp + {slot()}], {rng.choice([0, 16])}"]
        return [f"mov {reg()}, {reg()}"]

    def block(n: int, deep: int) -> None:
        for _ in range(n):
            if deep and rng.random() < 0.2:
                label[0] += 1
                here = f".L{name}_{label[0]}"
                if rng.random() < 0.7:
                    out.extend([f"test cl, {1 << rng.randrange(4)}", f"je {here}"])
                    block(rng.randrange(1, 4), 0)
                    out.append(f"{here}:")
                else:
                    out.extend(["mov qword ptr [rsp + 0x60], 3", f"{here}:"])
                    block(rng.randrange(1, 4), 0)
                    out.extend(["sub qword ptr [rsp + 0x60], 1", f"jne {here}"])
            else:
                out.extend(one())

    for s in SLOTS:
        out += [f"lea rax, [rip + t{rng.randrange(TARGETS)}]", f"mov [rsp + {s}], rax"]
    out += ["xor edx, edx", "xor r8d, r8d", "mov r9, rcx", "lea r10, [rsp + 0x20]", "lea r11, [rsp + 0x28]",
            "movq xmm0, rcx", "movq xmm1, rax"]
    block(rng.randrange(3, 12), 1)
    out += rng.choice([[f"call [rsp + {slot()}]"], ["mov rax, [r10]", "call rax"],
                       ["and ecx, 3", f"call [rsp + rcx*8 + {rng.choice(SLOTS[:5])}]"]])
    return "\n".join([f".def {name}; .scl 2; .type 32; .endef", f".globl {name}", f".seh_proc {name}", f"{name}:", "sub rsp, 0x78",
                      ".seh_stackalloc 0x78", ".seh_endprologue", *out, "add rsp, 0x78", "ret", ".seh_endproc", ""])


def source(count: int, seed: int) -> str:
    rng = random.Random(seed)
    names = [f"f{i}" for i in range(count)]
    fixed = [f"t{i}" for i in range(TARGETS)]
    text = [".intel_syntax noprefix", ".text", *(function(n, rng) for n in names)]
    text += [f"{t}:\nmov [rsp + 8], rcx\nlea rax, [rcx + {i}]\nret" for i, t in enumerate(fixed)]
    text += ["p_store:\nmov [rcx], rdx\nret", "p_swap:\nmov rax, [rcx]\nmov rdx, [rcx + 8]\nmov [rcx + 8], rax\nmov [rcx], rdx\nret",
             "p_get:\nmov rax, [rcx]\nret", "p_tail:\nadd rcx, 8\njmp p_store"]
    text += [".globl " + ", ".join(fixed + ["p_store", "p_swap", "p_get", "p_tail"]), '.section .drectve,"yn"']
    text += [f'.ascii " -export:{n}"' for n in names + fixed + ["p_store", "p_swap", "p_get", "p_tail"]]
    return "\n".join(text) + "\n"


def harness(names) -> str:
    return "\n".join(['#include <signal.h>', '#include <stdio.h>', '#include <string.h>', '#include <unistd.h>', '#include TRANSLATED_H',
                      'typedef void (*Entry)(X64MutInstance *, IntegratedCall *);', 'static volatile int now;',
                      'static void stop(int s) { (void)s; char b[32]; int n = snprintf(b, sizeof b, "TRAP %d\\n", now); write(1, b, n); _exit(9); }',
                      'static const Entry k_all[] = {' + ", ".join(f"fz_{n}" for n in names) + '};',
                      'int main(int c, char **v) {', '    static X64MutInstance inst; char err[256]; (void)c;',
                      '    signal(SIGABRT, stop); signal(SIGTRAP, stop); signal(SIGILL, stop); signal(SIGSEGV, stop);',
                      '    if (fz_instance_init_file(&inst, v[1], err, sizeof err)) return 2;',
                      '    unsigned long n = 0;',
                      '    for (now = 0; now < (int)(sizeof k_all / sizeof *k_all); now++)',
                      '        for (uint64_t a = 0; a < 16; a++) { IntegratedCall k; memset(&k, 0, sizeof k); k.arg[0] = a; k_all[now](&inst, &k); n++; }',
                      '    printf("OK %lu\\n", n); return 0;', '}', ''])
