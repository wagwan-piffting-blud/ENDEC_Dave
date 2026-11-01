#!/usr/bin/env python3
"""Which instruction forms of the translated mapper has the fuzzer executed?

A block the random windows never enter is still translated by the same rule
as every other block, so what has to be proved is each *form*, not each block.
This reads `build/fon_cold.txt` (from `xtask fonprobe --xlate` built with
`--features fon-cover`) and lists every form that occurs only in cold blocks.

Usage:  fonforms.py
"""
import collections
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from armdis import sections
from fonlift import decode
from fonxlate import SO, START, END, jump_tables, split


def form(x):
    op = re.sub(r"#-?0x[0-9a-f]+|#-?\d+", "#", x.op_str)
    op = re.sub(r"\b(r\d+|sb|sl|fp|ip|lr)\b", "R", op)
    base, s, cond = split(x.mnemonic)
    # The condition is a separate proof (the flag expression), so a form is
    # the operation and its operand shape.
    return "%s%s %s" % (base, "s" if s else "", op), cond


def main():
    cold = set(int(l, 16) for l in
               open(os.path.join(ROOT, "build", "fon_cold.txt")) if l.strip())
    data = open(SO, "rb").read()
    ins, _pool = decode(data, sections(data), START, END)
    labels = {START} | jump_tables(ins)
    for x in ins:
        if split(x.mnemonic)[0] == "b":
            labels.add(int(x.op_str.lstrip("#"), 0))

    hot_forms, all_forms = collections.Counter(), collections.Counter()
    hot_conds, all_conds = set(), set()
    block = None
    for x in ins:
        if x.address in labels:
            block = x.address
        f, c = form(x)
        all_forms[f] += 1
        all_conds.add(c)
        if block not in cold:
            hot_forms[f] += 1
            hot_conds.add(c)

    print("%d forms, %d executed by the fuzzer" % (len(all_forms), len(hot_forms)))
    for f in sorted(all_forms):
        if f not in hot_forms:
            print("  only in cold blocks: %-30s x%d" % (f, all_forms[f]))
    print("conditions: %d used, %d executed; never: %s"
          % (len(all_conds), len(hot_conds),
             sorted(all_conds - hot_conds) or "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
