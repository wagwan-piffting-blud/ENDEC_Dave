#!/usr/bin/env python3
"""Dump a vaddr range as words, annotating anything that looks like a pointer.

Usage:  dumpwords.py <file.so> <start_vaddr_hex> <end_vaddr_hex> [stride_hex]

With a stride, each row is labelled with its offset inside the record, which is
what makes a table of structs readable. The loqmsx submode table reads as:

    dumpwords.py loqmsx.so 1d12c 1d1b0 38

Beware: a plain integer can land inside .text's address range and be annotated
as a pointer. `comb_gain` at +0x24 is 0x4ccd -- 0.6 in Q15, not a function.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from armdis import sections, vaddr_to_file


def where(secs, va):
    for s in secs:
        if s["size"] and s["addr"] <= va < s["addr"] + s["size"]:
            return s["name"]
    return None


def main():
    path = sys.argv[1]
    start = int(sys.argv[2], 16)
    end = int(sys.argv[3], 16)
    stride = int(sys.argv[4], 16) if len(sys.argv) > 4 else 0

    data = open(path, "rb").read()
    secs = sections(data)

    va = start
    while va < end:
        off = vaddr_to_file(secs, va)
        if off is None or off + 4 > len(data):
            print("%05x  <unmapped>" % va)
            va += 4
            continue
        w = struct.unpack_from("<I", data, off)[0]
        tag = ""
        sec = where(secs, w)
        if sec and w >= 0xc00:
            tag = "  -> %s?" % sec
        rec = ""
        if stride:
            rec = "[+%02x]" % ((va - start) % stride)
            if (va - start) % stride == 0:
                print("  --- record %d at 0x%05x ---"
                      % ((va - start) // stride, va))
        print("%05x %-6s %08x  %12d%s" % (va, rec, w, w, tag))
        va += 4


if __name__ == "__main__":
    main()
