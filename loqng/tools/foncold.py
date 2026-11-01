#!/usr/bin/env python3
"""What does it take to reach a block? For each address given, print the
branches into it with the few symbolised instructions before each.

`xtask fonprobe --xlate -v` (built with `--features fon-cover`) lists the
blocks random windows never enter; this says what they are waiting for.

Usage:  foncold.py <hex> [<hex> ...]
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fonlift import lift

SO = os.path.join(os.path.dirname(HERE), "engine", "lib", "LoqEnglish6.9.so")


def main():
    want = [int(a, 16) for a in sys.argv[1:]]
    recs, _labels, _names, _sl, _pool = lift(SO, 0x24680, 0x3172C)
    at = {r["addr"]: k for k, r in enumerate(recs)}
    into = {}
    for k, r in enumerate(recs):
        m = re.match(r"^#0x([0-9a-f]+)$", r["op"])
        if r["base"] == "b" and m:
            into.setdefault(int(m.group(1), 16), []).append(k)
    for w in want:
        print("0x%05x" % w)
        srcs = list(into.get(w, []))
        if w in at and at[w] > 0:
            prev = recs[at[w] - 1]
            if not (prev["base"] == "b" and not prev["cond"]):
                srcs.append(at[w] - 1)
        for k in srcs:
            for r in recs[max(0, k - 4):k + 1]:
                print("    %05x  %-8s %-26s %s"
                      % (r["addr"], r["mn"], r["op"], r["note"] or ""))
            print("    --")
    return 0


if __name__ == "__main__":
    sys.exit(main())
