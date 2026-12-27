"""profile.py PROGRAM SAMPLES: share of CPU samples per function; system code is charged to its caller where that is known."""
import bisect
import collections
import subprocess
import sys

table = sorted((int(a, 16), n) for a, t, n in (ln.split()[:3] for ln in subprocess.run(["nm", "-n", sys.argv[1]], capture_output=True, text=True, check=True).stdout.splitlines()
                                               if len(ln.split()) == 3) if t in "tT")
starts, end = [a for a, _ in table], table[-1][0] + 0x4000


def name(a):
    return table[bisect.bisect(starts, a) - 1][1].lstrip("_") if starts[0] <= a < end else None


own = collections.Counter()
for ln in open(sys.argv[2]):
    pc, lr = (int(x, 16) for x in ln.split())
    own[name(pc) or (f"system code called by {name(lr)}" if name(lr) else "other system code")] += 1
total = sum(own.values())
for n, c in own.most_common(int(sys.argv[3]) if len(sys.argv) > 3 else 22):
    print(f"{100 * c / total:5.1f}% {n}")
print(f"{total} samples")
