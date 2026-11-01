#!/usr/bin/env python3
"""Disassemble a range of a Loquendo ARM module, by ELF vaddr.

Ghidra will not decompile a region it has not made a function of, which is most
of `loqmsx.so` (one export, so auto-analysis finds little). This fills that gap.

Usage:
    armdis.py <file.so> <start_vaddr_hex> [end_vaddr_hex | +len]

Addresses printed are ELF vaddrs, with the Ghidra address (+0x10000) alongside.
Literal pool words are resolved for `ldr rN,[pc,#imm]` so the constants a
routine loads are visible without chasing them by hand.
"""
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

GHIDRA_BASE = 0x10000


def sections(data):
    e_shoff, = struct.unpack_from("<I", data, 32)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 46)
    out = []
    for i in range(e_shnum):
        v = struct.unpack_from("<10I", data, e_shoff + i * e_shentsize)
        out.append(dict(no=v[0], addr=v[3], off=v[4], size=v[5]))
    st = out[e_shstrndx]
    for s in out:
        p = st["off"] + s["no"]
        s["name"] = data[p:data.index(b"\0", p)].decode()
    return out


def vaddr_to_file(secs, va):
    """Map a vaddr to a file offset. Only the first LOAD segment has delta 0 --
    `.data` in loqmsx.so sits 0x8000 higher in vaddr than in the file."""
    for s in secs:
        if s["size"] and s["addr"] <= va < s["addr"] + s["size"]:
            return s["off"] + (va - s["addr"])
    return None


def word_at(data, secs, va):
    f = vaddr_to_file(secs, va)
    if f is None or f + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, f)[0]


def main():
    path = sys.argv[1]
    start = int(sys.argv[2], 16)
    if len(sys.argv) > 3:
        a = sys.argv[3]
        end = start + int(a[1:], 0) if a.startswith("+") else int(a, 16)
    else:
        end = start + 0x80

    data = open(path, "rb").read()
    secs = sections(data)
    off = vaddr_to_file(secs, start)
    if off is None:
        print("vaddr 0x%x is not in any section" % start)
        return
    code = data[off:off + (end - start)]

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = False

    # capstone's disasm() STOPS at the first word it cannot decode, and .text
    # is full of literal pools that are not instructions. Disassembling a whole
    # section in one call therefore truncates silently -- which is how a sweep
    # for callers of a function once came back empty and wrong. Resume one word
    # past every stop instead, printing the undecodable word as data.
    pos = 0
    while pos < len(code):
        advanced = False
        for ins in md.disasm(code[pos:], start + pos):
            advanced = True
            pos = ins.address - start + ins.size
            note = ""
            op = ins.op_str
            # Resolve a PC-relative literal load to the value it fetches.
            if ins.mnemonic.startswith("ldr") and "[pc, #" in op:
                try:
                    disp = int(op.split("[pc, #")[1].rstrip("]!"), 0)
                    lit = ins.address + 8 + disp
                    v = word_at(data, secs, lit)
                    if v is not None:
                        note = "   ; [0x%05x] = 0x%08x (%d)" % (lit, v, v)
                except (ValueError, IndexError):
                    pass
            print("%05x (g %05x)  %-8s %s%s"
                  % (ins.address, ins.address + GHIDRA_BASE,
                     ins.mnemonic, op, note))
        if not advanced:
            if pos + 4 > len(code):
                break
            w = struct.unpack_from("<I", code, pos)[0]
            print("%05x (g %05x)  %-8s 0x%08x"
                  % (start + pos, start + pos + GHIDRA_BASE, ".word", w))
            pos += 4


if __name__ == "__main__":
    main()
