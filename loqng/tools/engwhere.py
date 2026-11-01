#!/usr/bin/env python3
"""Name the addresses in a `loqng` fault report.

Translated code faults with a list of block addresses and nothing else. This
maps each one to `module + offset` and to the nearest exported symbol before
it, which is usually enough to say which engine function was running.

Reads the generated tables, so it always matches the build.

Usage:  engwhere.py <hex> [<hex> ...]
        engwhere.py < report.txt
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GEN = os.path.join(os.path.dirname(HERE), "crates", "loqng-eng", "src",
                   "image.rs")


def tables():
    mods, syms = [], []
    where = None
    for line in open(GEN, encoding="utf-8"):
        if "MODULES:" in line:
            where = "mod"
        elif "EXPORTS:" in line:
            where = "sym"
        elif "INIT:" in line:
            where = None
        m = re.match(r'\s*\("([^"]+)", (0x[0-9a-f]+)(?:, (0x[0-9a-f]+))?\),',
                     line)
        if not m:
            continue
        if where == "mod":
            mods.append((m.group(1), int(m.group(2), 16),
                         int(m.group(3), 16)))
        elif where == "sym":
            syms.append((int(m.group(2), 16), m.group(1)))
    syms.sort()
    return mods, syms


def name(a, mods, syms):
    mod = next((n for n, lo, hi in mods if lo <= a < hi), None)
    base = next((lo for n, lo, hi in mods if lo <= a < hi), 0)
    lo, hi = 0, len(syms) - 1
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        if syms[mid][0] <= a:
            best = syms[mid]
            lo = mid + 1
        else:
            hi = mid - 1
    if mod is None:
        return "0x%08x  (not in any module)" % a
    where = "%s+0x%05x" % (mod, a - base)
    if best and a - best[0] < 0x4000:
        return "0x%08x  %-28s %s+0x%x" % (a, where, best[1], a - best[0])
    return "0x%08x  %s" % (a, where)


def main():
    text = " ".join(sys.argv[1:]) if len(sys.argv) > 1 else sys.stdin.read()
    addrs = [int(t, 16) for t in re.findall(r"\b[0-9a-f]{8}\b", text)]
    if not addrs:
        print(__doc__)
        return 2
    mods, syms = tables()
    seen = []
    for a in addrs:
        line = name(a, mods, syms)
        if not seen or seen[-1] != line:
            print(line)
            seen.append(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
