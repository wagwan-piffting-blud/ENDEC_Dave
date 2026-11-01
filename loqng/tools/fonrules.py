#!/usr/bin/env python3
"""Group a `FonemaLargo2Stretto*` mapper's string tests into rules.

`fonemap.py` lifts *which* literals a mapper compares against. This lifts the
structure around them: the comparisons come in OR-groups that all branch to one
shared address, so a rule is `{set of spellings} -> one action`.

The idiom, from `0x2688c`:

```text
mov  r0, <subject>             ; prev / current / next entry string
ldr  r3, [pc, #..]  -> GOT off
ldr  r1, [sl, r3]              ; the literal, via R_ARM_RELATIVE
mov  r2, #4                    ; strncmp only: the length
bl   strcmp | strncmp
cmp  r0, #0
beq  <action>                  ; every alternative shares this target
```

So: walk the disassembly, and for every call to `strcmp`/`strncmp` pair the
literal that was just loaded with the branch target that follows. Group by
target.

Why it matters: `notes/eng-data.md` §6 concluded the mapper is "not
table-driven ... nothing to extract here as data". That is true of the
*actions*, but the **conditions** are data — a spelling set per rule — and
that is most of what a port needs to get right. This prints them.

Counts are reported per subject register too, because which of the three
window positions (previous, current, next entry) a rule tests is part of the
rule.

Usage:  fonrules.py <file.so> <start_hex> <end_hex> [--min N]

Addresses are ELF vaddrs. Ghidra shows them 0x10000 higher.
"""
import collections
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from armdis import sections
from fonemap import relocations, cstring, disasm

# PLT thunks in LoqEnglish6.9.so, from notes/eng-functions.md.
PLT = {0xDE44: "strcmp", 0xDDCC: "strncmp", 0xDDC0: "strstr", 0xDEC8: "strlen"}


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    path = sys.argv[1]
    start = int(sys.argv[2], 16)
    end = int(sys.argv[3], 16)
    minsize = 1
    if "--min" in sys.argv:
        minsize = int(sys.argv[sys.argv.index("--min") + 1])

    data = open(path, "rb").read()
    secs = sections(data)
    relocs = relocations(data, secs)
    lines = disasm(path, start, end)

    # sl, the GOT base.
    sl, pend = None, None
    for l in lines:
        m = re.match(r"^([0-9a-f]+) .*?\)\s+(\S+)\s+(.*)$", l)
        if not m:
            continue
        at, op, rest = int(m.group(1), 16), m.group(2), m.group(3)
        if op == "ldr" and rest.startswith("sl, [pc"):
            mv = re.search(r"=\s*0x([0-9a-f]+)", l)
            if mv:
                pend = int(mv.group(1), 16)
        elif op == "add" and rest.startswith("sl, pc, sl") and pend is not None:
            sl = at + 8 + pend
            break
    if sl is None:
        print("could not resolve the GOT base")
        return 1

    # Linear scan, carrying the most recent pc-relative literal per register,
    # the subject register moved into r0, and the pending literal for r1.
    lit, subject, pending, length = {}, None, None, None
    rules = collections.defaultdict(list)   # action -> [(literal, fn, subj, n)]
    order = []

    for l in lines:
        m = re.match(r"^([0-9a-f]+) .*?\)\s+(\S+)\s+(.*)$", l)
        if not m:
            continue
        op, rest = m.group(2), m.group(3)

        mv = re.search(r"=\s*0x([0-9a-f]+)", l)
        mreg = re.match(r"^ldr\S*$", op) and re.match(r"^(\w+), \[pc", rest)
        if mv and mreg:
            lit[mreg.group(1)] = int(mv.group(1), 16)
            continue

        m2 = re.match(r"^(\w+), \[sl, (\w+)\]", rest)
        if op.startswith("ldr") and m2:
            off = lit.get(m2.group(2))
            if off is not None:
                pending = relocs.get(sl + off)
            continue

        if op.startswith("mov") and rest.startswith("r0, "):
            subject = rest.split(",")[1].strip()
            continue
        if op.startswith("mov") and rest.startswith("r2, #"):
            try:
                length = int(rest.split("#")[1], 0)
            except ValueError:
                length = None
            continue

        if op == "bl":
            mt = re.search(r"#0x([0-9a-f]+)", rest)
            if not mt:
                continue
            fn = PLT.get(int(mt.group(1), 16))
            if fn and pending is not None:
                s = cstring(data, secs, pending)
                if s is not None:
                    order.append((s, fn, subject, length))
            pending = None
            continue

        # The branch that follows `cmp r0,#0` closes the pending test.
        if op in ("beq", "bne") and order:
            mt = re.search(r"#0x([0-9a-f]+)", rest)
            if not mt:
                continue
            target = int(mt.group(1), 16)
            s, fn, subj, n = order.pop()
            rules[target].append((s, fn, subj, n))
            order.clear()

    print("GOT base 0x%05x; %d distinct actions" % (sl, len(rules)))
    groups = sorted(rules.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    shown = sum(1 for _a, v in groups if len(v) >= minsize)
    print("%d rules with >= %d alternatives\n" % (shown, minsize))

    for action, alts in groups:
        if len(alts) < minsize:
            continue
        fns = sorted(set(a[1] for a in alts))
        subs = sorted(set(a[2] for a in alts if a[2]))
        ns = sorted(set(a[3] for a in alts if a[1] == "strncmp" and a[3]))
        print("action 0x%05x  %d alternative(s)  %s%s%s" % (
            action, len(alts), "/".join(fns),
            "  subj=" + ",".join(subs) if subs else "",
            "  n=" + ",".join(str(x) for x in ns) if ns else ""))
        print("    " + " ".join(repr(a[0]) for a in alts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
