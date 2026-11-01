#!/usr/bin/env python3
"""Find where a vaddr is stored as a word, to locate vtable entries.

A function with no `bl` callers is either dead or reached through a function
pointer. This tells the two apart by looking for its address stored somewhere.

## A NEGATIVE RESULT HERE PROVES NOTHING ON `LoqTTS6.so`

This searches the file for a literal word. That works on `loqmsx.so`, whose
tables are pre-filled. It **fails silently** on `LoqTTS6.so`, where function
pointers are written by `R_ARM_ABS32` relocations: the word in the file is
zero and the address only exists once the loader has run.

The six-stage dispatch table at `.data 0xb7cc0` is the case in point. All 18
of its entry pointers -- `TopRun`, `LesRun`, `FonRun`, `CatRun`, `SigRun`,
`AcuRun` and their `NeedInput`/`OutputReady` siblings -- are invisible to this
tool, and five independent mapping passes each concluded "no dispatch table
exists" before checking the relocations.

**Always confirm a negative with `relocs.py`**, which reads `.rel.dyn` and
`.rel.plt`. This script now says so on every empty result rather than leaving
the caller to infer absence.

How the loqmsx submode table was found: `split_cb_shape_sign_unquant`,
`pitch_unquant_3tap`, `nb_decode` and `sb_decode` have no `bl` caller anywhere
in `.text`. Running this over them turns up eight `.data` records at stride
0x38 -- the submode structs. `speex_rand` at 0x82c0, by contrast, has no
reference at all, so it really is unreachable in this build.

Usage:  findptr.py <file.so> <vaddr_hex> [vaddr_hex ...]
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from armdis import sections


def section_of(secs, va):
    for s in secs:
        if s["size"] and s["addr"] <= va < s["addr"] + s["size"]:
            return s["name"]
    return "?"


def file_to_vaddr(secs, off):
    for s in secs:
        if s["size"] and s["off"] <= off < s["off"] + s["size"]:
            return s["addr"] + (off - s["off"]), s["name"]
    return None, "?"


def main():
    path = sys.argv[1]
    data = open(path, "rb").read()
    secs = sections(data)

    for arg in sys.argv[2:]:
        va = int(arg, 16)
        needle = struct.pack("<I", va)
        hits = []
        start = 0
        while True:
            i = data.find(needle, start)
            if i < 0:
                break
            if i % 4 == 0:
                hits.append(i)
            start = i + 1

        print("0x%05x  in %s" % (va, section_of(secs, va)))
        if not hits:
            print("    no word-aligned reference anywhere in the file")
            print("    NOT a proof of absence -- check relocs.py before concluding")
            print("    anything: pointers stored via R_ARM_ABS32 are zero on disk.")
        for h in hits:
            hva, hsec = file_to_vaddr(secs, h)
            if hva is None:
                print("    file 0x%05x  (outside any section)" % h)
            else:
                print("    file 0x%05x  vaddr 0x%05x  in %s" % (h, hva, hsec))
        print()


if __name__ == "__main__":
    main()
