#!/usr/bin/env python3
"""Dump ELF32 section sizes and dynamic/static symbol counts for the Loquendo modules."""
import struct
import sys
import os

STT = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE"}


def read_elf(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF: " + path)
    (e_type, e_machine, _ver, _entry, _phoff, e_shoff, _flags,
     _ehsize, _phentsize, _phnum, e_shentsize, e_shnum, e_shstrndx) = \
        struct.unpack_from("<HHIIIIIHHHHHH", data, 16)

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
         sh_link, sh_info, sh_align, sh_entsize) = struct.unpack_from("<10I", data, off)
        sections.append(dict(name_off=sh_name, type=sh_type, addr=sh_addr,
                             offset=sh_offset, size=sh_size, link=sh_link,
                             entsize=sh_entsize))

    shstr = sections[e_shstrndx]
    strtab = data[shstr["offset"]:shstr["offset"] + shstr["size"]]
    for s in sections:
        end = strtab.index(b"\0", s["name_off"])
        s["name"] = strtab[s["name_off"]:end].decode()

    return data, e_machine, sections


def symbols(data, sections, symtab_name, strtab_name):
    st = next((s for s in sections if s["name"] == symtab_name), None)
    if st is None:
        return []
    strs = next(s for s in sections if s["name"] == strtab_name)
    sdata = data[strs["offset"]:strs["offset"] + strs["size"]]
    out = []
    n = st["size"] // 16
    for i in range(n):
        off = st["offset"] + i * 16
        st_name, st_value, st_size, st_info, st_other, st_shndx = \
            struct.unpack_from("<IIIBBH", data, off)
        end = sdata.index(b"\0", st_name)
        name = sdata[st_name:end].decode("latin-1")
        out.append((name, st_value, st_size, st_info & 0xF, st_shndx))
    return out


def main():
    for path in sys.argv[1:]:
        data, mach, sections = read_elf(path)
        print("=" * 78)
        print("%s  (machine=0x%x, %d bytes)" % (os.path.basename(path), mach, len(data)))
        for s in sections:
            if s["name"] in (".text", ".rodata", ".data", ".bss", ".plt", ".got"):
                print("  %-10s addr=0x%06x size=%7d (0x%x)" % (s["name"], s["addr"], s["size"], s["size"]))

        dyn = symbols(data, sections, ".dynsym", ".dynstr")
        sym = symbols(data, sections, ".symtab", ".strtab")
        dfunc = [s for s in dyn if s[3] == 2 and s[4] != 0]
        dimp = [s for s in dyn if s[4] == 0 and s[0]]
        sfunc = [s for s in sym if s[3] == 2 and s[4] != 0]
        print("  dynsym: %d  (exported FUNC %d, undefined/imports %d)" % (len(dyn), len(dfunc), len(dimp)))
        print("  symtab: %d  (local+global FUNC %d)" % (len(sym), len(sfunc)))

        allf = {}
        for nm, val, sz, _t, _sh in sfunc + dfunc:
            allf.setdefault(val, nm)
        print("  unique FUNC addresses with a name: %d" % len(allf))

        if os.environ.get("DUMP_EXPORTS"):
            print("  --- exported functions ---")
            for nm, val, sz, _t, _sh in sorted(dfunc, key=lambda x: x[1]):
                print("    %08x %6d %s" % (val, sz, nm))
        if os.environ.get("DUMP_IMPORTS"):
            print("  --- imports ---")
            print("    " + " ".join(sorted(s[0] for s in dimp)))


if __name__ == "__main__":
    main()
