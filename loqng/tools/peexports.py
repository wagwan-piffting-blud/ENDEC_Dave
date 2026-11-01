#!/usr/bin/env python3
"""List a PE's exports, with RVAs. The x86 counterpart to `elfsyms.py`.

The Windows Loquendo install at `C:\\Program Files (x86)\\Loquendo\\LTTS` ships
**the same engine version** as the ARM tree — `LoqEnglish6.9.dll` against
`LoqEnglish6.9.so` — so a question that static analysis of the `.so` cannot
settle can often be answered by instrumenting the DLL with Frida instead.
That only works if the function is exported, which is what this checks.

Usage:  peexports.py <file.dll> [name_substring]
"""
import sys

try:
    import pefile
except ImportError:
    print("pefile is not installed")
    sys.exit(2)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    path = sys.argv[1]
    want = sys.argv[2].lower() if len(sys.argv) > 2 else None

    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
    )
    base = pe.OPTIONAL_HEADER.ImageBase
    print("%s  machine=0x%04x  imagebase=0x%08x" % (path, pe.FILE_HEADER.Machine, base))

    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if not exp:
        print("no export directory")
        return 1

    rows = []
    for s in exp.symbols:
        name = s.name.decode("latin-1") if s.name else "@%d" % s.ordinal
        if want and want not in name.lower():
            continue
        rows.append((s.address, s.ordinal, name))
    rows.sort()

    print("%d exports%s" % (len(rows), " matching %r" % want if want else ""))
    for rva, ordinal, name in rows:
        print("  rva 0x%06x  ord %-5d %s" % (rva, ordinal, name))
    return 0


if __name__ == "__main__":
    sys.exit(main())
