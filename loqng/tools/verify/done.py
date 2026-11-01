#!/usr/bin/env python3
"""Sum the extents of specific functions, to measure how much is ported.

Usage:  done.py <file.so> <addr_hex> [addr_hex ...]

**Pass every address you care about in ONE invocation.** A function's extent
runs to the next known start, and the addresses you pass are themselves seeded
as starts (they have to be -- a vtable-reached function has no `bl` caller and
would otherwise be invisible). So seeding fewer addresses makes the remaining
extents *larger*, and a per-address run gives a different, wrong answer.

Concretely, on `loqmsx.so`: `done.py loqmsx.so 14ac` reports 296 bytes for
`speex_bits_unpack_unsigned`, but with the full set of sixteen it reports 144
-- and 144 is correct, because `0x14ac + 144 == 0x153c`, the next real
function. The single-address run simply could not see `0x153c`.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from armdis import sections
from reach import function_map


def main():
    path = sys.argv[1]
    want = [int(a, 16) for a in sys.argv[2:]]

    data = open(path, "rb").read()
    secs = sections(data)
    _syms, _starts, extent, _c, _b, _i, _span = function_map(data, secs, want)

    total = 0
    for a in want:
        e = extent.get(a)
        if e is None:
            print("  %05x  NOT A KNOWN FUNCTION START" % a)
            continue
        total += e
        print("  %05x  %6d bytes" % (a, e))
    print("  ---------------------")
    print("  total   %6d bytes across %d functions" % (total, len(want)))


if __name__ == "__main__":
    main()
