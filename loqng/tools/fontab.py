#!/usr/bin/env python3
"""Dump a Loquendo phoneme symbol table: numeric code -> symbol string.

`ELQGetUSPhonemes` / `ELQGetUKPhonemes` / `ELQGetTEPhonemes` each return a
pointer to one of these. They are arrays of `char *` in `.data`, filled by
`R_ARM_RELATIVE` relocations, so the words read as **zero on disk** and a
literal dump shows nothing -- they have to be resolved through `.rel.dyn`.

This matters because `FonemaLargo2Stretto*` compares phonemes as small
integers (0..~85) while the rest of the engine, and the `stage-fon` dumps,
use symbols like `th`, `` `E ``, `Hr`. This table is the bridge.

Usage:  fontab.py <file.so> <table_vaddr_hex> [count] [stride]

## The US table: 87 records of 24 bytes at 0x7b86c

`ELQGetUSPhonemes` (`0x22a60`) returns `sl - 0x268` = **`0x7c094`**, where `sl`
is the GOT base `0x7c2fc`. That is not the table — it is a two-word descriptor
`{PhoneRec *base, int count}` = `{0x7b86c, 87}`, and the arithmetic confirms
it: `0x7c094 - 0x7b86c == 0x828 == 87 * 24`.

**The records are 24 bytes, not 4.** Reading the table as a plain `char *`
array finds one pointer, then zeros, and stops at "the table ends here" — the
zeros are the rest of record 0. `notes/eng-data.md` §3.3 has the layout:

```text
+0x00  char *symbol     (R_ARM_RELATIVE, so zero on disk)
+0x04  u32   id
+0x08  u32   feat       articulatory features, partially decoded
+0x0c  u32   narrow     semantics still open (note Q2)
+0x10  u32   +0x14 u32
```

Record 0 is a sentinel: empty symbol, id 0, `narrow` = 0xffffffff.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from armdis import sections, vaddr_to_file
from fonemap import relocations, cstring


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    path = sys.argv[1]
    base = int(sys.argv[2], 16)
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    stride = int(sys.argv[4]) if len(sys.argv) > 4 else 24

    data = open(path, "rb").read()
    secs = sections(data)
    relocs = relocations(data, secs)

    sec = next((s for s in secs if s["size"] and s["addr"] <= base < s["addr"] + s["size"]), None)
    if sec is None:
        print("0x%05x is not inside any section" % base)
        return 1
    limit = sec["addr"] + sec["size"]
    if count == 0:
        count = (limit - base) // stride
    print("table 0x%05x in %s, %d records of %d bytes"
          % (base, sec["name"], count, stride))
    print()

    def word(va):
        f = vaddr_to_file(secs, va)
        return int.from_bytes(data[f:f + 4], "little") if f is not None else 0

    rows = []
    for i in range(count):
        rec = base + i * stride
        if rec + stride > limit:
            break
        target = relocs.get(rec)
        s = cstring(data, secs, target) if target else None
        rows.append((i, target, s, [word(rec + 4 * k) for k in range(1, stride // 4)]))

    print("  %-4s %-8s %-10s %-10s %-10s %s"
          % ("idx", "symptr", "symbol", "id", "feat", "narrow +rest"))
    for i, target, s, ws in rows:
        show = repr(s) if s is not None else "-"
        print("  %-4d 0x%05x  %-10s %-10d 0x%08x  %s"
              % (i, target or 0, show, ws[0] if ws else 0,
                 ws[1] if len(ws) > 1 else 0,
                 " ".join("0x%08x" % w for w in ws[2:])))

    ok = [s for _i, _t, s, _w in rows if s]
    print()
    print("%d records, %d with a symbol" % (len(rows), len(ok)))
    if ok:
        print("alphabet (%d): %s" % (len(set(ok)), " ".join(sorted(set(ok)))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
