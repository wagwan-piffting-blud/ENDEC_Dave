#!/usr/bin/env python3
"""Characterise a large function's disassembly before trying to read it.

A 53 KB `cmp` cascade cannot be read top to bottom, but its *shape* answers
the questions that decide how to port it:

  * which constants it compares against -- for a phoneme mapper, the input
    alphabet;
  * whether it reads tables out of `.rodata`, which could be lifted as data
    instead of transcribed as code;
  * how much of it is one repeated idiom, which bounds the real complexity;
  * which functions it calls.

Input is the JSON array Ghidra's MCP `disassemble_function` writes when the
result is too large to return inline.

Usage:  shape.py <ghidra-disasm.json>
"""
import collections
import json
import re
import sys


def load(path):
    with open(path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    lines = []
    for item in doc:
        t = item.get("text", "") if isinstance(item, dict) else str(item)
        lines.extend(t.splitlines())
    return [l.strip() for l in lines if l.strip()]


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    lines = load(sys.argv[1])
    print("instructions: %d" % len(lines))

    # Ghidra prints "ADDR: MNEMONIC operands" (the exact prefix varies).
    mnem = collections.Counter()
    cmp_imm = collections.Counter()
    calls = collections.Counter()
    ldr_off = collections.Counter()
    addrs = []

    for l in lines:
        m = re.match(r"^([0-9a-fA-F]{4,8})\s*:?\s+(\S+)\s*(.*)$", l)
        if not m:
            m2 = re.match(r"^(\S+)\s*(.*)$", l)
            if not m2:
                continue
            op, rest = m2.group(1), m2.group(2)
        else:
            addrs.append(int(m.group(1), 16))
            op, rest = m.group(2), m.group(3)

        op = op.lower()
        mnem[op] += 1

        if op.startswith("cmp") or op.startswith("cmn"):
            for v in re.findall(r"#(-?(?:0x)?[0-9a-fA-F]+)", rest):
                try:
                    cmp_imm[int(v, 0)] += 1
                except ValueError:
                    pass
        if op.startswith("bl") and not op.startswith("blt") and not op.startswith("bls") \
                and not op.startswith("ble") and not op.startswith("blo"):
            for v in re.findall(r"(?:0x)?([0-9a-fA-F]{5,8})", rest):
                calls[int(v, 16)] += 1
        if op.startswith("ldr"):
            for v in re.findall(r"#(-?(?:0x)?[0-9a-fA-F]+)", rest):
                try:
                    ldr_off[int(v, 0)] += 1
                except ValueError:
                    pass

    if addrs:
        print("range: 0x%05x .. 0x%05x (%d bytes)"
              % (min(addrs), max(addrs), max(addrs) - min(addrs) + 4))

    print()
    print("top mnemonics:")
    for op, c in mnem.most_common(14):
        print("  %-10s %6d  %5.1f%%" % (op, c, 100.0 * c / len(lines)))

    print()
    print("distinct cmp immediates: %d over %d compares"
          % (len(cmp_imm), sum(cmp_imm.values())))
    vals = sorted(cmp_imm)
    if vals:
        print("  range %d .. %d" % (vals[0], vals[-1]))
        printable = [v for v in vals if 32 <= v < 127]
        print("  %d of them are printable ASCII: %s"
              % (len(printable), "".join(chr(v) for v in printable[:80])))
        print("  most compared:")
        for v, c in cmp_imm.most_common(12):
            ch = chr(v) if 32 <= v < 127 else "."
            print("    %5d 0x%04x '%s'  %d times" % (v, v, ch, c))

    print()
    print("calls out (%d distinct):" % len(calls))
    for a, c in calls.most_common(16):
        print("  0x%05x  %d times" % (a, c))

    print()
    print("most common ldr offsets (struct fields):")
    for v, c in ldr_off.most_common(14):
        print("  #0x%-5x %6d" % (v, c))
    return 0


if __name__ == "__main__":
    sys.exit(main())
