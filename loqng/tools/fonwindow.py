#!/usr/bin/env python3
"""Pull the windows where a given rule fired out of `build/fon_trace.txt`.

`xtask fon` names the rules the port gets wrong. To probe one of them the
harness needs a concrete input the engine is known to have fired it on: the
broad phones, the spellings, and which slot the rule wrote.

Prints them as Rust literals, ready to paste into `xtask/src/fonprobe.rs`.

Usage:  fonwindow.py <rule_vaddr_hex> [--trace FILE] [--max N]
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def phrases(path):
    # Collected, not yielded as they start: a phrase's records follow its `P`
    # line, so yielding there hands the caller an empty one.
    out = []
    cur, cap, text = None, "", ""
    for line in open(path, encoding="utf-8"):
        tag, _, rest = line.rstrip("\n").partition(" ")
        if tag == "C":
            cap = rest
        elif tag == "T":
            text = rest
        elif tag == "P":
            cur = {"cap": cap, "text": text, "words": [], "elem": [],
                   "broad": [], "narrow": [], "rules": []}
            out.append(cur)
        elif cur is None:
            continue
        elif tag == "W":
            _i, _, s = rest.partition(" ")
            cur["words"].append(s)
        elif tag == "E":
            cur["elem"].append(int(rest.split()[-1]))
        elif tag == "B":
            cur["broad"] = [tuple(int(x) for x in t.split(","))
                            for t in rest.split()]
        elif tag == "N":
            cur["narrow"] = [int(x, 16) for x in rest.split()]
        elif tag == "R":
            f = rest.split()
            cur["rules"].append((int(f[0]), int(f[1], 16), int(f[2], 16)))
    return out


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    want = int(sys.argv[1], 16)
    trace = os.path.join(ROOT, "build", "fon_trace.txt")
    if "--trace" in sys.argv:
        trace = sys.argv[sys.argv.index("--trace") + 1]
    cap = int(sys.argv[sys.argv.index("--max") + 1]) if "--max" in sys.argv else 4

    n = 0
    for p in phrases(trace):
        hits = [(s, c) for s, c, a in p["rules"] if a == want]
        if not hits:
            continue
        n += 1
        print("// %s  %r" % (p["cap"], p["text"]))
        print("//   slots %s wrote %s" %
              ([s for s, _c in hits], [hex(c) for _s, c in hits]))
        print('    ("%s",' % p["text"].replace('"', '\\"'))
        print("     &[%s]," % ", ".join('"%s"' % w for w in p["words"]))
        print("     &[%s]," % ", ".join("(%d, 0x%02X)" % (w, c)
                                        for w, c in p["broad"]))
        print("     &[%s]),"
              % ", ".join("0x%02X" % c for c in p["narrow"]))
        print()
        if n >= cap:
            break
    if not n:
        print("no phrase in the trace fired 0x%05x" % want)
    return 0


if __name__ == "__main__":
    sys.exit(main())
