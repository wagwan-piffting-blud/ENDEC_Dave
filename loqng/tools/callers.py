#!/usr/bin/env python3
"""Every `bl`/`b` to the given addresses, and the function each sits in.

`reach.py`'s call graph keys on `bl` only and sizes functions by the next
call target; this walks `.text` linearly (resuming past pool words) and
reports raw sites, which is what is needed to find a translation boundary.

Usage:  callers.py <file.so> <hex> [<hex> ...]
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from armdis import sections
from reach import function_map, enclosing_in, scan


def main():
    path = sys.argv[1]
    want = {int(a, 16) for a in sys.argv[2:]}
    data = open(path, "rb").read()
    secs = sections(data)
    _s, starts, _e, calls, branches, _i, _t = function_map(data, secs)
    for t in sorted(want):
        print("0x%05x" % t)
        for kind, table in (("bl", calls), ("b ", branches)):
            for site, targets in sorted(table.items()):
                if t in targets:
                    print("    %s from 0x%05x  (in 0x%05x)"
                          % (kind, site, enclosing_in(starts, site) or 0))
    return 0


if __name__ == "__main__":
    sys.exit(main())
