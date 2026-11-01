#!/usr/bin/env python3
"""Check the claimed ELQGraInfoEnglish grapheme table.

Claim: OBJECT symbol at .rodata 0x351a8, st_size 2048 = 256 records of
8 bytes {u8 lower, u8 upper, u8 pad[2], u32 flags}, and the encoding is
Windows-1252 rather than Latin-1 -- 0x8a/0x9a pair as S-caron, 0x8c/0x9c as
OE ligature, 0x8e/0x9e as Z-caron, and 0x9f folds to 0xff.

Latin-1 has no letters at all in 0x80..0x9f, so if those bytes carry case
mappings the encoding cannot be Latin-1.
"""
import struct
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from armdis import sections, vaddr_to_file


def main():
    path = sys.argv[1]
    data = open(path, "rb").read()
    secs = sections(data)

    # Find the OBJECT symbol, not just FUNCs.
    st = next(s for s in secs if s["name"] == ".dynsym")
    strs = next(s for s in secs if s["name"] == ".dynstr")
    sd = data[strs["off"]:strs["off"] + strs["size"]]
    for i in range(st["size"] // 16):
        off = st["off"] + i * 16
        n, val, size, info, _o, shndx = struct.unpack_from("<IIIBBH", data, off)
        name = sd[n:sd.index(b"\0", n)].decode("latin-1")
        if name == "ELQGraInfoEnglish":
            print("symbol  ELQGraInfoEnglish  addr=0x%05x size=%d type=%d shndx=%d"
                  % (val, size, info & 0xF, shndx))
            print("        256 * 8 = %d  -> %s" % (256 * 8, "MATCH" if size == 2048 else "MISMATCH"))
            base = val
            break
    else:
        print("ELQGraInfoEnglish not found in .dynsym")
        return

    off = vaddr_to_file(secs, base)
    rec = lambda c: struct.unpack_from("<BBBBI", data, off + c * 8)

    print()
    print("  byte  lower upper  flags      (Latin-1 has NO letters in 0x80..0x9f)")
    for c in (0x41, 0x61, 0x8A, 0x9A, 0x8C, 0x9C, 0x8E, 0x9E, 0x9F, 0xFF, 0x59, 0x79):
        lo, up, _p1, _p2, fl = rec(c)
        print("  0x%02x   0x%02x  0x%02x   0x%08x" % (c, lo, up, fl))

    print()
    ok = True
    for lo_b, up_b in ((0x9A, 0x8A), (0x9C, 0x8C), (0x9E, 0x8E)):
        r_lo = rec(lo_b)
        r_up = rec(up_b)
        paired = (r_lo[1] == up_b) or (r_up[0] == lo_b)
        print("  0x%02x/0x%02x case pair: %s" % (up_b, lo_b, "YES" if paired else "no"))
        ok &= paired
    print()
    print("  verdict: %s" % ("Windows-1252 (letters live in 0x80..0x9f)" if ok
                             else "not confirmed as Windows-1252"))


if __name__ == "__main__":
    main()
