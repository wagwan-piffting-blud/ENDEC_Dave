#!/usr/bin/env python3
"""Minimal `strings` with a regex filter, so it works without binutils on Windows."""
import re
import sys

path = sys.argv[1]
minlen = 4
pat = None
args = sys.argv[2:]
if args and args[0].isdigit():
    minlen = int(args.pop(0))
if args:
    pat = re.compile(args[0], re.I)

with open(path, "rb") as f:
    data = f.read()

rx = re.compile(rb"[\x20-\x7e]{%d,}" % minlen)
seen = set()
for m in rx.finditer(data):
    s = m.group().decode("latin-1")
    if pat and not pat.search(s):
        continue
    if s in seen:
        continue
    seen.add(s)
    print("%08x  %s" % (m.start(), s))
