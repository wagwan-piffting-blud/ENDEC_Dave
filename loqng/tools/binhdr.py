#!/usr/bin/env python3
"""Print the first N big-endian words of a Loquendo .bin bank header.

Usage:  binhdr.py <bank.bin> [words]
"""
import struct
import sys


def main():
    path = sys.argv[1]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 32
    with open(path, "rb") as f:
        raw = f.read(n * 4)
    for i in range(n):
        w = struct.unpack_from(">I", raw, i * 4)[0]
        print("word %2d  @0x%02x  %10d  0x%08x" % (i, i * 4, w, w))


if __name__ == "__main__":
    main()
