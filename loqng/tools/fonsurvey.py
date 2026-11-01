#!/usr/bin/env python3
"""Instruction census of the US mapper: which ARM forms a static translation
would have to cover, and which calls leave the function."""
import collections
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from armdis import sections
from fonlift import decode

SO = os.path.join(os.path.dirname(HERE), "engine", "lib", "LoqEnglish6.9.so")


def main():
    data = open(SO, "rb").read()
    secs = sections(data)
    ins, pool = decode(data, secs, 0x24680, 0x24680 + 53420)
    forms = collections.Counter()
    calls = collections.Counter()
    odd = []
    for x in ins:
        op = re.sub(r"#-?0x[0-9a-f]+|#-?\d+", "#", x.op_str)
        op = re.sub(r"\b(r\d+|sb|sl|fp|ip|lr)\b", "R", op)
        forms[(x.mnemonic, op)] += 1
        if x.mnemonic.startswith("bl"):
            calls[x.op_str] += 1
        if "pc" in x.op_str and not x.mnemonic.startswith("ldr"):
            odd.append("%x %s %s" % (x.address, x.mnemonic, x.op_str))
    print("%d instructions, %d pool words, %d distinct forms"
          % (len(ins), len(pool), len(forms)))
    for (mn, op), n in sorted(forms.items(), key=lambda t: -t[1]):
        print("%6d  %-8s %s" % (n, mn, op))
    print("\ncalls:")
    for t, n in calls.most_common():
        print("%6d  %s" % (n, t))
    print("\npc-relative non-loads:")
    for s in odd:
        print("  " + s)


if __name__ == "__main__":
    main()
