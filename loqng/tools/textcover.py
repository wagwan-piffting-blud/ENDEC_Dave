#!/usr/bin/env python3
"""How much of each module's `.text` can a translator actually see?

Static reachability from the stage entries reaches 3.2% of `LoqTTS6.so`
(HANDOFF.md §2) because the engine dispatches through module tables and
vtables. So seed from everything that can name code: exported symbols,
relocation targets landing in `.text`, and GOT-relative computed addresses
(the `SigIniGlob` callback idiom, which never appears as a word). Then follow
control flow from there.

ARM32 is fixed-width, so a 4-byte-aligned linear sweep decodes every real
instruction correctly; literal pools decode as nonsense but are never reached.

Reports per module: instructions reached, `.text` covered, FPA (coprocessor)
instructions, indirect control transfers, and imports called.

Usage:  textcover.py [<module.so> ...]
"""
import collections
import os
import re
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from armdis import sections, vaddr_to_file, word_at
from armsurvey import plt_names
from fonemap import relocations

LIB = os.path.join(os.path.dirname(HERE), "engine", "lib")
MODULES = ["LoqTTS6.so", "LoqEnglish6.9.so", "loqmsx.so", "LoqAudioFile.so"]

COND = ("eq", "ne", "hs", "lo", "cs", "cc", "mi", "pl", "vs", "vc", "hi",
        "ls", "ge", "lt", "gt", "le")

COPROC = ("cdp", "ldc", "stc", "mcr", "mrc")


def sweep(data, secs):
    """{addr: insn} for every decodable word of .text."""
    text = next(s for s in secs if s["name"] == ".text")
    start, size = text["addr"], text["size"]
    code = data[text["off"]:text["off"] + size]
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = False
    out = {}
    pos = 0
    while pos < size:
        got = False
        for x in md.disasm(code[pos:], start + pos):
            out[x.address] = x
            pos = x.address - start + x.size
            got = True
        if not got:
            pos += 4
    return out, start, size


def func_symbols(data, secs):
    st = next((s for s in secs if s["name"] == ".dynsym"), None)
    out = set()
    if st is None:
        return out
    for k in range(st["size"] // 16):
        _n, val, _sz, info, _o, shn = struct.unpack_from(
            "<IIIBBH", data, st["off"] + k * 16)
        if (info & 0xF) == 2 and shn != 0 and val:
            out.add(val & ~1)
    return out


def got_computed(data, secs, ins, lo, hi):
    """Addresses formed as `ldr rX,[pc,#n]` + `add rX, sl, rX`.

    `SigIniGlob` passes two callbacks this way, so they exist as no word in
    the file and no relocation. Only the GOT base is needed, which every
    such function loads into `sl` in its own prologue.
    """
    got = next((s for s in secs if s["name"] == ".got"), None)
    if got is None:
        return set()
    out = set()
    lits = {}
    for a, x in ins.items():
        m = re.match(r"^(\w+), \[pc, #(-?\w+)\]$", x.op_str)
        if x.mnemonic == "ldr" and m:
            v = word_at(data, secs, a + 8 + int(m.group(2), 0))
            if v is not None:
                lits[(a, m.group(1))] = v
        m = re.match(r"^(\w+), sl, (\w+)$", x.op_str)
        if x.mnemonic == "add" and m and m.group(1) == m.group(2):
            for back in range(1, 12):
                v = lits.get((a - 4 * back, m.group(1)))
                if v is not None:
                    t = (got["addr"] + v) & 0xFFFFFFFF
                    if lo <= t < hi and t % 4 == 0:
                        out.add(t)
                    break
    return out


def walk(ins, seeds, lo, hi):
    """Instructions reachable from `seeds`, plus what they do."""
    seen = set()
    calls = set()
    indirect = []
    tables = 0
    work = [s for s in seeds]
    while work:
        a = work.pop()
        while True:
            if a in seen or not lo <= a < hi:
                break
            x = ins.get(a)
            if x is None:
                break
            seen.add(a)
            mn, op = x.mnemonic, x.op_str
            nxt = a + 4

            if mn == "bl" or (mn.startswith("bl") and mn[2:] in COND):
                t = int(op.lstrip("#"), 0)
                calls.add(t)
                if lo <= t < hi:
                    work.append(t)
                a = nxt
                continue
            if mn == "b" or (mn[0] == "b" and mn[1:] in COND and
                             not mn.startswith("bic")):
                t = int(op.lstrip("#"), 0)
                if lo <= t < hi:
                    work.append(t)
                if mn == "b":
                    break
                a = nxt
                continue
            if mn.startswith(("bx", "blx")):
                if op != "lr":
                    indirect.append(x)
                break
            if mn.startswith(("pop", "ldm")) and "pc" in op:
                if mn in ("pop", "ldm", "ldmia", "ldmib", "ldmda", "ldmdb"):
                    break
                a = nxt
                continue
            m = re.match(r"^pc, pc, (\w+), lsl #2$", op)
            if mn.startswith("add") and m:
                n = None
                for back in range(1, 6):
                    y = ins.get(a - 4 * back)
                    if y is None:
                        break
                    mm = re.match(r"^%s, #(\w+)$" % m.group(1), y.op_str)
                    if y.mnemonic == "cmp" and mm:
                        n = int(mm.group(1), 0)
                        break
                if n is not None and n < 512:
                    tables += 1
                    work.extend(a + 8 + 4 * k for k in range(n + 1))
                else:
                    indirect.append(x)
                break
            if re.match(r"^pc,", op):
                indirect.append(x)
                prev = ins.get(a - 4)
                # `mov lr, pc` makes it a call, which returns here. A
                # predicated transfer falls through when it does not fire, so
                # either way the next instruction is reachable.
                called = (prev is not None and prev.op_str == "lr, pc"
                          and prev.mnemonic.startswith("mov"))
                predicated = mn[-2:] in COND
                if not called and not predicated:
                    break
                a = nxt
                continue
            a = nxt
    return seen, calls, indirect, tables


def report(path):
    name = os.path.basename(path)
    data = open(path, "rb").read()
    secs = sections(data)
    ins, lo, size = sweep(data, secs)
    hi = lo + size
    plt = plt_names(data, secs)

    seeds = {a for a in func_symbols(data, secs) if lo <= a < hi}
    nsym = len(seeds)
    nrel = 0
    for t in relocations(data, secs).values():
        if lo <= t < hi and t % 4 == 0:
            seeds.add(t)
            nrel += 1
    computed = got_computed(data, secs, ins, lo, hi)
    seeds |= computed
    prologues = {a for a, x in ins.items()
                 if x.mnemonic.startswith("push") and "lr" in x.op_str}
    seeds |= prologues

    seen, calls, indirect, tables = walk(ins, seeds, lo, hi)
    co = [ins[a] for a in seen if ins[a].mnemonic.startswith(COPROC)]
    imports = sorted({plt[t] for t in calls if t in plt})

    print("%s  .text 0x%05x..0x%05x (%d B)" % (name, lo, hi, size))
    print("  seeds: %d exported, %d relocation targets, %d GOT-computed, "
          "%d prologues" % (nsym, nrel, len(computed), len(prologues)))
    print("  reached: %d instructions, %d B = %.1f%% of .text"
          % (len(seen), 4 * len(seen), 400.0 * len(seen) / size))
    print("  jump tables %d, indirect transfers %d, FPA instructions %d"
          % (tables, len(indirect), len(co)))
    if co:
        print("    FPA: %s" % " ".join(sorted({x.mnemonic for x in co})))
    print("  imports called: %d" % len(imports))
    print("    %s" % " ".join(imports))
    return len(seen), size


def main():
    args = sys.argv[1:] or [os.path.join(LIB, m) for m in MODULES]
    total_ins, total_text = 0, 0
    for p in args:
        n, s = report(p)
        total_ins += n
        total_text += s
        print()
    print("total: %d instructions reached, %d B of .text (%.1f%%)"
          % (total_ins, total_text, 400.0 * total_ins / total_text))
    return 0


if __name__ == "__main__":
    sys.exit(main())
