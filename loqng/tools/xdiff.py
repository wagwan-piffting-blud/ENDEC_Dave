#!/usr/bin/env python3
"""Compare two translations of the same ARM function, block by block.

`fonxlate.py` emits one function at ELF vaddrs; `engxlate.py` emits the same
code rebased and split at call targets. Rebasing one onto the other and
diffing the block bodies says whether a disagreement is in the translated
code or in the data it reads.

Usage:  xdiff.py <a.rs> <b.rs> <b_base_hex> [--all]
"""
import os
import re
import sys

BLOCK = re.compile(r"^\s+0x([0-9a-f]+) => \{$")
END = re.compile(r"^\s+\}$")


def blocks(path):
    """{addr: [normalised body lines]} over every function in the file."""
    out, cur, body = {}, None, []
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        m = BLOCK.match(line)
        if m:
            if cur is not None:
                out[cur] = body
            cur, body = int(m.group(1), 16), []
            continue
        if cur is not None:
            if END.match(line) or line.startswith("pub fn ") or "=> {" in line:
                out[cur] = body
                cur, body = None, []
                continue
            body.append(line.strip())
    if cur is not None:
        out[cur] = body
    return out


def rebase(lines, base):
    """Subtract the load base from every address literal that carries it."""
    def sub(m):
        v = int(m.group(0), 16)
        return "0x%x" % (v - base) if base <= v < base + 0x100000 else m.group(0)
    return [re.sub(r"0x[0-9a-f]{5,8}", sub, l) for l in lines]


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    a = blocks(sys.argv[1])
    b = blocks(sys.argv[2])
    base = int(sys.argv[3], 16)
    show_all = "--all" in sys.argv

    b = {k - base: rebase(v, base) for k, v in b.items()
         if base <= k < base + 0x100000}

    common = sorted(set(a) & set(b))
    only_a = sorted(set(a) - set(b))
    only_b = sorted(set(b) - set(a))
    print("%d blocks in A, %d rebased from B, %d common"
          % (len(a), len(b), len(common)))

    bad = 0
    for k in common:
        # A tail call in B is a call plus return where A jumped; that is the
        # intended difference, not a defect.
        x = [l for l in a[k] if l]
        y = [l for l in b[k] if l]
        if x == y:
            continue
        if len(y) >= 2 and y[-1] == "return;" and y[-2].endswith("(c, m, h);") \
                and x and x[-1] == "continue;":
            continue
        bad += 1
        if bad <= 12 or show_all:
            print("\nblock 0x%05x" % k)
            for i in range(max(len(x), len(y))):
                p = x[i] if i < len(x) else ""
                q = y[i] if i < len(y) else ""
                if p != q:
                    print("  A  %s\n  B  %s" % (p, q))
    print("\n%d common blocks differ" % bad)
    if only_a:
        print("only in A: %d (first %s)"
              % (len(only_a), ["%05x" % v for v in only_a[:8]]))
    if only_b:
        print("only in B: %d (first %s)"
              % (len(only_b), ["%05x" % v for v in only_b[:8]]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
