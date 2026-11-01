#!/usr/bin/env python3
"""Can these functions be translated like `FonemaLargo2Stretto_US` was?

For each root and every function it calls directly, print the reachable code
size, the instruction forms, the calls out (PLT by name), and the two things
the translator has to be told about: coprocessor (FPA) instructions and
indirect control flow. Extents come from `armcfg.reach`, not from `reach.py`.

Usage:  armsurvey.py <file.so> <root_hex> [<root_hex> ...] [--forms]
"""
import collections
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from armdis import sections
from armcfg import reach

# FPA has no capstone decoder of its own; it shows as generic coprocessor ops.
COPROC = ("cdp", "ldc", "stc", "mcr", "mrc", "vmov", "vldr", "vstr", "vadd",
          "vmul", "vcvt", "vcmp", "vmrs")


def plt_names(data, secs):
    """PLT stub address -> symbol, from .rel.plt order."""
    rel = next((s for s in secs if s["name"] == ".rel.plt"), None)
    plt = next((s for s in secs if s["name"] == ".plt"), None)
    dynsym = next((s for s in secs if s["name"] == ".dynsym"), None)
    dynstr = next((s for s in secs if s["name"] == ".dynstr"), None)
    out = {}
    if not (rel and plt and dynsym and dynstr):
        return out
    for k in range(rel["size"] // 8):
        _off, info = struct.unpack_from("<II", data, rel["off"] + k * 8)
        so = dynsym["off"] + (info >> 8) * 16
        name_off = struct.unpack_from("<I", data, so)[0]
        p = dynstr["off"] + name_off
        name = data[p:data.index(b"\0", p)].decode()
        # 20-byte PLT header, then 12 bytes per entry.
        out[plt["addr"] + 20 + 12 * k] = name
    return out


def form(x):
    op = re.sub(r"#-?0x[0-9a-f]+|#-?\d+", "#", x.op_str)
    op = re.sub(r"\b(r\d+|sb|sl|fp|ip|lr)\b", "R", op)
    return "%s %s" % (x.mnemonic, op)


def main():
    path = sys.argv[1]
    roots = [int(a, 16) for a in sys.argv[2:] if not a.startswith("--")]
    data = open(path, "rb").read()
    secs = sections(data)
    plt = plt_names(data, secs)

    seen, work, order = set(), list(roots), []
    allforms = collections.Counter()
    libc = collections.Counter()
    ncop = 0
    while work:
        f = work.pop(0)
        if f in seen:
            continue
        seen.add(f)
        order.append(f)
        fn = reach(data, secs, f)
        forms = collections.Counter(form(x) for x in fn.ins)
        allforms.update(forms)
        co = [x for x in fn.ins if x.mnemonic.startswith(COPROC)]
        ncop += len(co)
        names = []
        for t in sorted(fn.calls):
            if t in plt:
                names.append(plt[t])
                libc[plt[t]] += 1
            else:
                names.append("0x%05x" % t)
                work.append(t)
        lo, hi = fn.ins[0].address, fn.ins[-1].address + 4
        print("0x%05x  %5d ins  %3d forms  span 0x%05x..0x%05x%s"
              % (f, len(fn.ins), len(forms), lo, hi,
                 "  %d jump table(s)" % len(fn.tables) if fn.tables else ""))
        if names:
            print("    calls: %s" % " ".join(names))
        if co:
            print("    COPROCESSOR x%d: %s" % (len(co), " ".join(
                sorted(set(x.mnemonic for x in co)))))
        for x in fn.indirect[:6]:
            print("    INDIRECT %05x %s %s" % (x.address, x.mnemonic, x.op_str))
    print("\n%d functions, %d instructions, %d distinct forms, %d coprocessor"
          % (len(order), sum(allforms.values()), len(allforms), ncop))
    print("libc/imports: %s" % dict(libc))
    if "--forms" in sys.argv:
        for fm, n in allforms.most_common():
            print("%6d  %s" % (n, fm))
    return 0


if __name__ == "__main__":
    sys.exit(main())
