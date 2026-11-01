#!/usr/bin/env python3
"""Which Cat unit contains a given output sample, and was it a seek?"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from catunits import parse, confini

RATE = 16000
DOFF = 170
FRAME = 320

d = sys.argv[1]
target = int(sys.argv[2])

recs = parse(d + r"\stage-cat.txt")
out = 0
prev_end = None
for i, r in enumerate(recs):
    c = confini(r)
    if c is None:
        continue
    a, b = c
    sa = int(round(a * RATE))
    sb = int(round(b * RATE))
    n = sb - sa
    # The decoder actually reads from sa + DOFF.
    ra = sa + DOFF
    seek = prev_end is None or ra != prev_end
    mark = "  <-- SAMPLE %d IS HERE" % target if out <= target < out + n else ""
    if out <= target < out + n or abs(out - target) < 1400:
        print("unit %2d  out[%6d..%6d)  bank[%9d..%9d)  frame %6d..%-6d  %-14s %-5s %s%s"
              % (i, out, out + n, ra, ra + n, ra // FRAME, (ra + n - 1) // FRAME,
                 r.get("ALGO", "?"), r.get("FONEMA", "?"),
                 "SEEK" if seek else "cont", mark))
    out += n
    prev_end = ra + n

print()
print("total output %d samples" % out)
