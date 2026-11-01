#!/usr/bin/env python3
"""Resolve ELF32 ARM dynamic relocations, and what they write into `.data`.

**Why this exists.** `findptr.py` searches the file for an address stored as a
word. In `LoqTTS6.so` that silently misses most function pointers: they are
stored through `R_ARM_ABS32` / `R_ARM_RELATIVE` relocations, so the word in the
file is **zero** and the address only appears once the loader has run. Five
separate mapping passes hit this independently -- the six-stage dispatch table
looks empty to any literal scan.

So: a negative result from `findptr.py` on this binary means nothing until it
has been checked here.

Usage:
    relocs.py <file.so>                      summary by relocation type
    relocs.py <file.so> <addr_hex> [n]       resolve n words from addr
    relocs.py <file.so> --to <name>          where is this symbol stored?
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from armdis import sections

# ARM32 relocation types that put an address somewhere.
R_ARM_ABS32 = 2
R_ARM_GLOB_DAT = 21
R_ARM_JUMP_SLOT = 22
R_ARM_RELATIVE = 23

TYPE_NAME = {
    R_ARM_ABS32: "ABS32",
    R_ARM_GLOB_DAT: "GLOB_DAT",
    R_ARM_JUMP_SLOT: "JUMP_SLOT",
    R_ARM_RELATIVE: "RELATIVE",
}


def dynsyms(data, secs):
    """All .dynsym entries in index order: (name, value, size, type)."""
    st = next((s for s in secs if s["name"] == ".dynsym"), None)
    strs = next((s for s in secs if s["name"] == ".dynstr"), None)
    if st is None or strs is None:
        return []
    sdata = data[strs["off"]:strs["off"] + strs["size"]]
    out = []
    for i in range(st["size"] // 16):
        off = st["off"] + i * 16
        st_name, st_value, st_size, st_info, _o, _sh = \
            struct.unpack_from("<IIIBBH", data, off)
        end = sdata.index(b"\0", st_name)
        out.append((sdata[st_name:end].decode("latin-1"), st_value,
                    st_size, st_info & 0xF))
    return out


def relocations(data, secs):
    """{target_vaddr: (type, symbol_name, addend)} across .rel.dyn and .rel.plt."""
    syms = dynsyms(data, secs)
    out = {}
    for name in (".rel.dyn", ".rel.plt"):
        s = next((x for x in secs if x["name"] == name), None)
        if s is None:
            continue
        for i in range(s["size"] // 8):
            r_offset, r_info = struct.unpack_from("<II", data, s["off"] + i * 8)
            rtype = r_info & 0xFF
            rsym = r_info >> 8
            sname = syms[rsym][0] if rsym < len(syms) else ""
            out[r_offset] = (rtype, sname, rsym)
    return out


def word_at(data, secs, va):
    for s in secs:
        if s["size"] and s["addr"] <= va < s["addr"] + s["size"]:
            off = s["off"] + (va - s["addr"])
            if off + 4 <= len(data):
                return struct.unpack_from("<I", data, off)[0]
    return None


def main():
    path = sys.argv[1]
    data = open(path, "rb").read()
    secs = sections(data)
    rels = relocations(data, secs)
    syms = dynsyms(data, secs)
    by_addr = {}
    for nm, val, _sz, typ in syms:
        if val and typ == 2:
            by_addr.setdefault(val, nm)

    if len(sys.argv) == 2:
        tally = {}
        for rtype, _n, _s in rels.values():
            tally[rtype] = tally.get(rtype, 0) + 1
        print("%s: %d dynamic relocations" % (os.path.basename(path), len(rels)))
        for t, n in sorted(tally.items(), key=lambda x: -x[1]):
            print("  %-10s %6d" % (TYPE_NAME.get(t, "type %d" % t), n))
        return

    if sys.argv[2] == "--to":
        want = sys.argv[3]
        hits = [(a, r) for a, r in rels.items() if r[1] == want]
        if not hits:
            print("no relocation references %s" % want)
        for a, (rtype, nm, _s) in sorted(hits):
            print("  stored at 0x%05x  via %s" % (a, TYPE_NAME.get(rtype, rtype)))
        return

    start = int(sys.argv[2], 16)
    n = int(sys.argv[3]) if len(sys.argv) > 3 else 16
    for i in range(n):
        va = start + i * 4
        raw = word_at(data, secs, va)
        rel = rels.get(va)
        if rel is None:
            note = "(no reloc)"
            if raw and raw in by_addr:
                note = "= %s" % by_addr[raw]
            print("  %05x  file=%08x  %s" % (va, raw or 0, note))
            continue
        rtype, nm, _s = rel
        if rtype == R_ARM_RELATIVE:
            tgt = raw or 0
            nm = by_addr.get(tgt, "")
            print("  %05x  file=%08x  RELATIVE -> 0x%05x %s" % (va, raw or 0, tgt, nm))
        else:
            print("  %05x  file=%08x  %-9s -> %s"
                  % (va, raw or 0, TYPE_NAME.get(rtype, str(rtype)), nm or "(no symbol)"))


if __name__ == "__main__":
    main()
