#!/usr/bin/env python3
"""Check a claimed raised-cosine window table in a Loquendo module.

The Sig agent claims SigCoseno[i] == round(32767 * (1 + cos(pi*i/628)) / 2)
for 628 entries of i16. That is exactly the sort of claim that is cheap to
falsify, so falsify it.
"""
import math
import struct
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from armdis import sections, vaddr_to_file


def dump(data, secs, va, n, label):
    off = vaddr_to_file(secs, va)
    if off is None:
        print("%s: vaddr 0x%x not mapped" % (label, va))
        return None
    vals = list(struct.unpack_from("<%dh" % n, data, off))
    print("%s @0x%05x  first 6: %s" % (label, va, vals[:6]))
    print("%s            last 6: %s" % (" " * len(label), vals[-6:]))
    return vals


def main():
    path = sys.argv[1]
    data = open(path, "rb").read()
    secs = sections(data)
    n = 628

    cos_v = dump(data, secs, 0x9923E, n, "SigCoseno ")
    cub_v = dump(data, secs, 0x98D56, n, "SigCosCubo")
    if cos_v is None:
        return

    worst = 0
    worst_i = -1
    for i, got in enumerate(cos_v):
        want = round(32767.0 * (1.0 + math.cos(math.pi * i / n)) / 2.0)
        d = abs(got - want)
        if d > worst:
            worst, worst_i = d, i
    print()
    print("raised cosine  round(32767*(1+cos(pi*i/%d))/2)" % n)
    print("  max abs error %d at i=%d   -> %s"
          % (worst, worst_i, "MATCH" if worst <= 1 else "MISMATCH"))

    if cub_v is not None:
        # Is CosCubo the cube of the same shape?
        worst = 0
        for i, got in enumerate(cub_v):
            c = (1.0 + math.cos(math.pi * i / n)) / 2.0
            want = round(32767.0 * c ** 3)
            worst = max(worst, abs(got - want))
        print("  CosCubo as cos^3: max abs error %d -> %s"
              % (worst, "MATCH" if worst <= 2 else "not this shape"))


if __name__ == "__main__":
    main()
