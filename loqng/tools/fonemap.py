#!/usr/bin/env python3
"""Lift the phoneme literals out of a `FonemaLargo2Stretto*` mapper.

These functions are broad-to-narrow (allophonic) phoneme rewrites. The US one
is 53 KB of `cmp`/`beq` with only four calls out, all of them PLT thunks to
`strcmp`, `strncmp`, `strstr` and `strlen` -- so it compares **strings**, not
codes, and every comparison literal is a `.rodata` string reached through the
GOT:

```text
mov r0, <symbol under test>          ; prev, current or next phoneme
ldr r3, [pc, #..]   -> GOT offset
ldr r1, [sl, r3]    -> the literal's address, via R_ARM_RELATIVE
bl  strcmp
cmp r0, #0
beq <the matching arm>
```

`sl` is set up once in the prologue as `pc + literal`, and in the US mapper it
comes out at exactly the GOT base. This walks the disassembly, resolves every
such GOT load through the dynamic relocations, and reads the string.

The result is the mapper's **alphabet**: every phoneme symbol it can test for
or produce. That is the part worth having as data before any of the control
flow is transcribed.

Usage:  fonemap.py <file.so> <start_hex> <end_hex>

Addresses are ELF vaddrs (Ghidra shows them 0x10000 higher).
"""
import os
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from armdis import sections, vaddr_to_file

R_ARM_ABS32 = 2
R_ARM_GLOB_DAT = 21
R_ARM_RELATIVE = 23


def relocations(data, secs):
    """vaddr -> target vaddr, for every relocation that stores an address."""
    out = {}
    dynsym = next((s for s in secs if s["name"] == ".dynsym"), None)
    for name in (".rel.dyn", ".rel.plt"):
        s = next((x for x in secs if x["name"] == name), None)
        if not s:
            continue
        for i in range(s["size"] // 8):
            off, info = struct.unpack_from("<II", data, s["off"] + i * 8)
            rtype = info & 0xFF
            symi = info >> 8
            if rtype == R_ARM_RELATIVE:
                f = vaddr_to_file(secs, off)
                if f is None:
                    continue
                (addend,) = struct.unpack_from("<I", data, f)
                out[off] = addend
            elif rtype in (R_ARM_ABS32, R_ARM_GLOB_DAT) and dynsym:
                so = dynsym["off"] + symi * 16
                if so + 16 <= len(data):
                    _n, val, _sz, _info, _o, _shn = struct.unpack_from("<IIIBBH", data, so)
                    if val:
                        out[off] = val
    return out


def cstring(data, secs, va, limit=64):
    f = vaddr_to_file(secs, va)
    if f is None:
        return None
    end = data.find(b"\0", f, f + limit)
    if end < 0:
        return None
    try:
        return data[f:end].decode("latin-1")
    except Exception:
        return None


def disasm(path, start, end):
    """armdis.py output lines for [start, end)."""
    cmd = [sys.executable, os.path.join(HERE, "armdis.py"), path,
           "%x" % start, "+%d" % (end - start)]
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.stdout.splitlines()


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    path = sys.argv[1]
    start = int(sys.argv[2], 16)
    end = int(sys.argv[3], 16)

    data = open(path, "rb").read()
    secs = sections(data)
    relocs = relocations(data, secs)
    got = next((s for s in secs if s["name"] == ".got"), None)

    lines = disasm(path, start, end)
    print("disassembled %d instructions of 0x%05x..0x%05x" % (len(lines), start, end))

    # Resolve `sl`: `ldr sl, [pc, #x]` giving V, then `add sl, pc, sl` at A
    # means sl = (A + 8) + V.
    sl = None
    pend = None
    for l in lines:
        m = re.match(r"^([0-9a-f]+) .*?\)\s+(\S+)\s+(.*)$", l)
        if not m:
            continue
        at, op, rest = int(m.group(1), 16), m.group(2), m.group(3)
        if op == "ldr" and rest.startswith("sl, [pc"):
            mv = re.search(r"=\s*0x([0-9a-f]+)", l)
            if mv:
                pend = int(mv.group(1), 16)
        elif op == "add" and rest.startswith("sl, pc, sl") and pend is not None:
            sl = at + 8 + pend
            break
    if sl is None:
        print("could not resolve the GOT base (sl); is this PIC?")
        return 1
    print("GOT base (sl) = 0x%05x%s" % (sl, "  == .got start" if got and sl == got["addr"] else ""))

    # Literal-pool values, so `ldr rX, [pc, ...]` can be turned into a number.
    lit = {}
    for l in lines:
        m = re.match(r"^([0-9a-f]+) .*?\)\s+ldr\S*\s+(\w+), \[pc", l)
        mv = re.search(r"=\s*0x([0-9a-f]+)", l)
        if m and mv:
            lit[m.group(2)] = int(mv.group(1), 16)

        # `ldr rY, [sl, rX]` -- rX holds a GOT offset from the pool above.
        m2 = re.match(r"^([0-9a-f]+) .*?\)\s+ldr\S*\s+(\w+), \[sl, (\w+)\]", l)
        if m2:
            off = lit.get(m2.group(3))
            if off is None:
                continue
            slot = sl + off
            target = relocs.get(slot)
            if target is None:
                continue
            s = cstring(data, secs, target)
            key = (slot, target, s)
            hits.setdefault(key, 0)
            hits[key] += 1

    return report(hits, sl)


hits = {}


def report(hits, sl):
    strings = {}
    nonstr = []
    for (slot, target, s), n in hits.items():
        if s is not None and s != "" and all(32 <= ord(c) < 127 for c in s):
            strings.setdefault(s, [0, slot, target])
            strings[s][0] += n
        else:
            nonstr.append((slot, target, n))

    print()
    print("%d distinct string literals compared, %d non-string GOT loads"
          % (len(strings), len(nonstr)))
    print()
    print("  %-14s %5s  %-8s %s" % ("literal", "uses", "rodata", "got"))
    for s in sorted(strings, key=lambda k: (-strings[k][0], k)):
        n, slot, target = strings[s]
        print("  %-14s %5d  0x%05x  +0x%03x" % (repr(s), n, target, slot - sl))

    if nonstr:
        print()
        print("non-string GOT targets (tables, or data this tool did not decode):")
        for slot, target, n in sorted(nonstr, key=lambda x: -x[2])[:20]:
            print("  +0x%03x -> 0x%05x  %d uses" % (slot - sl, target, n))
    return 0


if __name__ == "__main__":
    sys.exit(main())
