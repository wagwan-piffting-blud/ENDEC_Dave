#!/usr/bin/env python3
"""Lift a `FonemaLargo2Stretto*` mapper into a readable, symbolised listing.

`fonemap.py` gives the string literals and `fonrules.py` groups them into
rules. Neither touches the **actions**, which are 13,134 instructions of
compiled decision tree in the US style-2/3 mapper alone. `notes/eng-data.md`
§6 called that "nothing to extract here as data", and for the actions that is
right -- but it is not arbitrary code either. It uses a handful of idioms over
a fixed register allocation, so it can be mechanically symbolised:

```text
26940  add   r1, r6, r4, lsl #3   ->  r1 = &ph[i]
26944  ldrb  r3, [r1, #0xc]       ->  r3 = ph[i+1].code
26948  cmp   r3, #0x18            ->  'HEh'
2696c  ldr   r3, [r1, #0x18]      ->  ph[i+3].word
26978  mov   r3, #0x34            ->  'HTh'
2697c  strb  r3, [r2, #6]         ->  out[j].narrow = 'HTh'
```

Which reads as: *the word ends in -ater/-eter/-itor..., the next two phones
are schwa + devoiced r, and that r ends the word -- so flap the t.*

The register allocation, established from the prologue at 0x24680 and stable
across the whole function (one `push`, no spills of these):

```text
r4   i      index into the broad phoneme array
r5   j      index into the narrow (output) array, initialised from *p4
r6   ph     ctx->[0x10], the broad array, 8-byte records {u32 word, u8 code}
r7   word   the current word's spelling
sb   out    ctx->[0x04], the narrow array, 16-byte records, code at +6
fp   ctx
sl   GOT base
```

`fonrules2.py` imports `lift()` from here and groups the result into rules.

Usage:
    fonlift.py <file.so> <start_hex> <end_hex> [-o out.txt]
        [--tab <vaddr_hex>] [--count N]

Addresses are ELF vaddrs. Ghidra shows `LoqEnglish6.9.so` 0x10000 higher.
"""
import os
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from armdis import sections, vaddr_to_file, word_at
from fonemap import relocations, cstring

PLT = {0xDE44: "strcmp", 0xDDCC: "strncmp", 0xDDC0: "strstr", 0xDEC8: "strlen"}

# Frame slots, from the prologue. `sp` never moves after the initial `sub`.
SLOT = {
    0x04: "len",        # strlen(word)
    0x08: "flag",       # 1 once a stage has failed to match
    0x0C: "cfg",        # ctx->[0x40]; the style is at +0x30c
    0x10: "entry8",
    0x14: "nextword",
    0x18: "prevword",
    0x1C: "phrase",
    0x20: "p4",
    0x24: "pos",        # position within the phrase
}

# Feature bits, read off the table in `fontab.py` output: bit 0 is set on
# every vowel and on nothing else, bit 2 on every consonant, bit 9 only on
# `OR:` and `` `OR:`` -- the two r-coloured vowels.
FEAT = {0x1: "VOWEL", 0x4: "CONS", 0x200: "RCOLOUR"}

COND = ("eq", "ne", "ls", "hi", "lt", "gt", "le", "ge", "cs", "cc", "hs",
        "lo", "vs", "vc", "mi", "pl")

# Live across the whole function; re-seeded at each label so a block entered
# by a branch still names its subjects.
INVARIANT = {"r7": ("slot", "word"), "fp": ("slot", "ctx")}


def phonetab(data, secs, relocs, tab, count):
    out = {}
    for i in range(count):
        t = relocs.get(tab + i * 24)
        s = cstring(data, secs, t) if t else None
        out[i] = s if s else ""
    return out


def phon(names, v):
    s = names.get(v)
    return "'%s'" % s if s else None


def decode(data, secs, start, end):
    """Instructions for [start,end), with literal pools held out.

    capstone will decode a pool word as an instruction, and this function has
    pools interleaved with code (0x2774c sits between two rules), so the
    pc-relative targets are collected first and excluded on a second pass.
    """
    off = vaddr_to_file(secs, start)
    code = data[off:off + (end - start)]
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = False

    pool = set()
    for _ in range(3):
        ins, pos, before = [], 0, len(pool)
        while pos < len(code):
            va = start + pos
            if va in pool:
                pos += 4
                continue
            got = False
            for x in md.disasm(code[pos:], va):
                if x.address in pool:
                    break
                got = True
                pos = x.address - start + x.size
                ins.append(x)
                m = re.search(r"\[pc, #(-?\w+)\]", x.op_str)
                if m and x.mnemonic.startswith("ldr"):
                    pool.add(x.address + 8 + int(m.group(1), 0))
            if not got:
                if pos + 4 > len(code):
                    break
                pool.add(start + pos)
                pos += 4
        if len(pool) == before:
            break
    return ins, pool


def lift(path, start, end, tab=0x7B86C, count=87):
    """[{addr, mn, cond, op, note, sem}], labels, names.

    `sem` is the structured reading of the instruction, or None:

        ("cmpcode", k, v)       ph[i+k].code compared against v
        ("cmpword", k1, k2)     ph[i+k1].word compared against ph[i+k2].word
        ("feat", mask)          feature-bit test on the current phone
        ("call", fn, subj, s)   strcmp/strncmp/strstr against literal s
        ("store", k, v)         out[j+k].narrow = v
        ("setcode", k, v)       ph[i+k].code = v (the aspiration prologue)
        ("addj", n)             j += n
        ("addi", n)             i += n
        ("flag", v)             the no-match flag
        ("br", cond, target)    branch
    """
    data = open(path, "rb").read()
    secs = sections(data)
    relocs = relocations(data, secs)
    names = phonetab(data, secs, relocs, tab, count)
    ins, pool = decode(data, secs, start, end)

    labels = set()
    for x in ins:
        if x.mnemonic[0] == "b" and not x.mnemonic.startswith("bic"):
            m = re.match(r"^#0x([0-9a-f]+)$", x.op_str)
            if m and start <= int(m.group(1), 16) < end:
                labels.add(int(m.group(1), 16))

    sl, v = None, 0
    for x in ins:
        m = re.match(r"^sl, \[pc, #(-?\w+)\]$", x.op_str)
        if x.mnemonic == "ldr" and m:
            v = word_at(data, secs, x.address + 8 + int(m.group(1), 0))
        elif x.mnemonic == "add" and x.op_str.startswith("sl, pc, sl"):
            sl = x.address + 8 + v
            break
    if sl is None:
        g = next((s for s in secs if s["name"] == ".got"), None)
        sl = g["addr"] if g else None

    # Stages 2 and 3 tail-merge their stores: a rule sets `r2 = &out[j]` and
    # `r3 = code`, then branches to ONE shared `strb r3, [r2, #6]`. Without
    # this, stage 3 reads as three rules in eleven kilobytes, and the `Dh` at
    # the head of "The quick brown fox" comes out unrewritten.
    shared = {}
    for x in ins:
        m = re.match(r"^(\w+), \[(\w+), #(\w+)\]$", x.op_str)
        if x.mnemonic == "strb" and m and x.address in labels:
            shared[x.address] = (m.group(1), m.group(2), int(m.group(3), 0))

    st = dict(INVARIANT)
    chars = {}          # subject -> {offset: byte}, for inlined strcmp
    chainbr = {}        # subject -> record indices branching out of a chain
    lastk = None        # phone index of the most recent PhoneRec lookup
    recs = []
    for xi, x in enumerate(ins):
        a, mn, op = x.address, x.mnemonic, x.op_str
        if a in labels:
            st = {k: v for k, v in st.items()
                  if v[0] in ("imm", "ptab", "char", "charcmp", "code")}
            st.update(INVARIANT)
        # A conditional branch is three characters (`bne`, `bhi`), so the
        # generic "suffix of a mnemonic longer than three" rule misses every
        # one of them -- which silently cost this tool every AND-chain
        # condition until it was found.
        if mn[0] == "b" and mn[1:] in COND:
            cond, base = mn[1:], "b"
        else:
            cond = mn[-2:] if len(mn) > 3 and mn[-2:] in COND else ""
            base = mn[:-2] if cond else mn
        note, sem = "", None

        m = re.match(r"^(\w+), \[pc, #(-?\w+)\]$", op)
        if base.startswith("ldr") and m:
            v = word_at(data, secs, a + 8 + int(m.group(2), 0))
            st[m.group(1)] = ("lit", v)
            note = "= 0x%x (%d)" % (v, v)

        m = re.match(r"^(\w+), \[sl, (\w+)\]$", op)
        if base.startswith("ldr") and m and st.get(m.group(2), ("",))[0] == "lit":
            v = st[m.group(2)][1]
            slot = sl + (v - 0x100000000 if v >= 0x80000000 else v)
            t = relocs.get(slot)
            s = cstring(data, secs, t) if t else None
            if s and all(32 <= ord(c) < 127 for c in s):
                st[m.group(1)] = ("str", s)
                note = "%r" % s
            else:
                st[m.group(1)] = ("ptr", t)
                note = "-> 0x%05x%s" % (t or 0, "  PHONETAB" if t == tab else "")

        # `add r8, r2, #0x18` re-bases an existing phone pointer three records
        # on; without it the `ldrb [r8,#4]` that follows reads as unknown.
        m = re.match(r"^(\w+), (\w+), #(\w+)$", op)
        if m and base in ("add", "sub", "adds", "subs"):
            src = st.get(m.group(2), ("",))
            n = int(m.group(3), 0)
            if src[0] == "ph" and src[1] is not None and n % 8 == 0:
                k = src[1] + (n // 8 if base.startswith("add") else -(n // 8))
                st[m.group(1)] = ("ph", k)
                note = "&ph[i]" if k == 0 else "&ph[i%+d]" % k

        m = re.match(r"^(\w+), r4, #(\w+)$", op)
        if m and base in ("add", "sub", "adds", "subs"):
            k = int(m.group(2), 0) * (1 if base.startswith("add") else -1)
            st[m.group(1)] = ("idx", k)
            note = "i%+d" % k

        # The same address in two spellings: `add rD, r6, r4, lsl #3` and
        # `lsl ip, r4, #3` / `add rD, ip, r6`. Missing the second cost
        # fourteen rules every one of their conditions.
        m = re.match(r"^(\w+), r4, #3$", op)
        if base == "lsl" and m:
            st[m.group(1)] = ("idxsh", 0)
            note = "i*8"
        m = re.match(r"^(\w+), (\w+), r6$", op)
        if base == "add" and m and st.get(m.group(2), ("",))[0] == "idxsh":
            k = st[m.group(2)][1]
            st[m.group(1)] = ("ph", k)
            note = "&ph[i]" if k == 0 else "&ph[i%+d]" % k
        m = re.match(r"^(\w+), \[(\w+), r6\]$", op)
        if base.startswith("ldr") and m and st.get(m.group(2), ("",))[0] == "idxsh":
            k = st[m.group(2)][1]
            st[m.group(1)] = ("word", k)
            note = "= ph[i%+d].word" % k

        m = re.match(r"^(\w+), r6, (\w+), lsl #3$", op)
        if base == "add" and m:
            src = st.get(m.group(2), ("",))
            k = 0 if m.group(2) == "r4" else (src[1] if src[0] == "idx" else None)
            st[m.group(1)] = ("ph", k)
            note = "&ph[i]" if k == 0 else ("&ph[i%+d]" % k if k is not None else "&ph[?]")

        m = re.match(r"^(\w+), sb, (\w+), lsl #4$", op)
        if base == "add" and m:
            k = 0 if m.group(2) == "r5" else None
            st[m.group(1)] = ("out", k)
            note = "&out[j]" if k == 0 else "&out[?]"

        m = re.match(r"^(\w+), \[(\w+), #(-?\w+)\]$", op)
        if base in ("ldrb", "ldr", "strb", "str") and m:
            d, p, o = m.group(1), m.group(2), int(m.group(3), 0)
            kind = st.get(p, ("",))
            if kind[0] == "ph" and kind[1] is not None:
                k, f = kind[1] + (o // 8), o % 8
                fld = {0: "word", 4: "code"}.get(f, "+%d" % f)
                ref = "ph[i].%s" % fld if k == 0 else "ph[i%+d].%s" % (k, fld)
                if base.startswith("ldr"):
                    st[d] = ("code", k) if f == 4 else ("word", k)
                    note = "= " + ref
                else:
                    sv = st.get(d, ("",))
                    nm = phon(names, sv[1]) if sv[0] == "imm" else None
                    note = "%s = %s" % (ref, nm or d)
                    if f == 4 and sv[0] == "imm":
                        sem = ("setcode", k, sv[1])
            elif kind[0] == "out":
                # An inserting rule writes out[j+1], out[j+2] as +0x16, +0x26
                # off one base pointer, then bumps r5.
                k, f = (kind[1] or 0) + (o // 16), o % 16
                fld = {0: "w0", 4: "w4", 6: "narrow", 0xC: "entry"}.get(f, "+%d" % f)
                ref = "out[j].%s" % fld if k == 0 else "out[j%+d].%s" % (k, fld)
                if base.startswith("ldr"):
                    st[d] = ("val", ref)
                    note = "= " + ref
                else:
                    sv = st.get(d, ("",))
                    nm = phon(names, sv[1]) if sv[0] == "imm" else None
                    note = "%s = %s" % (ref, nm or d)
                    if f == 6 and sv[0] == "imm":
                        sem = ("store", k, sv[1])
            elif kind[0] == "ptab":
                st[d] = ("feat", kind[1]) if o == 8 else ("val", "ptab+%d" % o)
                who = "?" if kind[1] is None else "ph[i%+d]" % kind[1]
                note = "= ptab[%s].%s" % (
                    who, {4: "id", 8: "feat", 12: "narrow"}.get(o, "+%d" % o))

        # `sub rX, rX, #B` on a phoneme code biases it for a jump table; the
        # `cmp` that follows is a range check on the table, not a code test.
        m = re.match(r"^(\w+), (\w+), #(\w+)$", op)
        if base == "sub" and m and st.get(m.group(2), ("",))[0] == "code":
            st[m.group(1)] = ("codeoff", st[m.group(2)][1], int(m.group(3), 0))
            note = "ph[i%+d].code - %d" % (st[m.group(2)][1], int(m.group(3), 0))

        if op.replace(" ", "") in ("pc,pc,r3,lsl#2", "pc,pc,r2,lsl#2"):
            reg = op.split(",")[2].strip()
            span = st.get("__span__", ("", 0))[1]
            info = st.get("__tab__")
            tgts = []
            for r2 in ins[xi + 2:]:
                if r2.mnemonic != "b" or not r2.op_str.startswith("#0x"):
                    break
                tgts.append(int(r2.op_str[3:], 16))
            if info and span:
                k, bias = info[1], info[2]
                sem = ("table", k, bias, tgts[:span + 1])
                note = "switch ph[i%+d].code, cases %d..%d" % (k, bias, bias + span)
            del reg

        # Slot 0 holds a spilled `i*8`; it is used once, at 0x27140.
        m = re.match(r"^(\w+), \[sp\]$", op)
        if base == "ldr" and m:
            st[m.group(1)] = ("idxsh", 0)
            note = "= i*8"

        m = re.match(r"^(\w+), \[sp, #(\w+)\]$", op)
        if m and base in ("ldr", "str"):
            nm = SLOT.get(int(m.group(2), 0))
            if nm:
                note = ("= " if base == "ldr" else "-> ") + nm
                if base == "ldr":
                    st[m.group(1)] = ("slot", nm)
                elif nm == "flag":
                    sv = st.get(m.group(1), ("",))
                    sem = ("flag", sv[1] if sv[0] == "imm" else "?")

        # `elem[pos]`: ctx->[0x2c] + 20 * (phrase[0x18] + pos). One rule's
        # only guard is a byte in this record.
        if base == "ldr" and re.match(r"^(\w+), \[fp, #0x2c\]$", op):
            st[op.split(",")[0]] = ("elembase",)
            note = "ctx->elems"
        m = re.match(r"^(\w+), (\w+), (\w+), lsl #2$", op)
        if base == "add" and m and st.get(m.group(2), ("",))[0] == "elembase":
            st[m.group(1)] = ("elem",)
            note = "&elem[pos]"
        m = re.match(r"^(\w+), \[(\w+), #(-?\w+)\]$", op)
        if base in ("ldr", "ldrb") and m and st.get(m.group(2), ("",))[0] == "elem":
            st[m.group(1)] = ("elemf", int(m.group(3), 0))
            note = "= elem[pos].+0x%x" % int(m.group(3), 0)

        # `add rX, rX, rX, lsl #1` then `lsl #3` is the 24-byte PhoneRec
        # stride. Carrying the phone index through it is what makes the
        # feature tests say *which* phone they are about.
        m = re.match(r"^(\w+), (\w+), (\w+), lsl #1$", op)
        if base == "add" and m and st.get(m.group(2), ("",))[0] == "code":
            st[m.group(1)] = ("code3", st[m.group(2)][1])
        m = re.match(r"^(\w+), (\w+), (\w+), lsl #3$", op)
        if base == "add" and m and st.get(m.group(2), ("",))[0] == "ptr":
            k = st.get(m.group(3), ("", None))[1]
            if k is not None:
                lastk = k
            st[m.group(1)] = ("ptab", k)
            note = "&ptab[ph[i%+d].code]" % k if k is not None else "&ptab[?]"
        m = re.match(r"^(\w+), (\w+), #0x18$", op)
        if base == "add" and m and st.get(m.group(2), ("",))[0] == "ptr":
            # The out-of-range arm of the same test: record 1 stands in for
            # the same phone, so it keeps that phone's index.
            st[m.group(1)] = ("ptab", lastk)
            note = "&ptab[1]  (the out-of-range fallback)"

        # A bare `mov rX, #N` is as often a strncmp length as a phoneme code,
        # so it is named at the store that consumes it, not here.
        m = re.match(r"^(\w+), #(\w+)$", op)
        if base == "mov" and m:
            st[m.group(1)] = ("imm", int(m.group(2), 0))

        m = re.match(r"^(\w+), (\w+)$", op)
        if base == "mov" and m and m.group(2) in st:
            st[m.group(1)] = st[m.group(2)]
            src = st[m.group(2)]
            note = "%r" % src[1] if src[0] == "str" else (
                src[1] if src[0] == "slot" else "")

        if base == "add" and re.match(r"^r5, r5, #(\w+)$", op):
            sem = ("addj", int(op.rsplit("#", 1)[1], 0))
            note = "j += %d" % sem[1]
        if base == "add" and re.match(r"^r4, r4, #(\w+)$", op):
            sem = ("addi", int(op.rsplit("#", 1)[1], 0))
            note = "i += %d" % sem[1]
        # A rule that consumes several broad phones re-seats `i` wholesale.
        m = re.match(r"^r4, (\w+)$", op)
        if base == "mov" and m and st.get(m.group(1), ("",))[0] == "idx":
            sem = ("seti", st[m.group(1)][1])
            note = "i = i%+d" % sem[1]

        m = re.match(r"^(\w+), #(\w+)$", op)
        if base == "cmp" and m:
            src, v = st.get(m.group(1), ("",)), int(m.group(2), 0)
            if src[0] == "code":
                nm = phon(names, v)
                ref = "ph[i]" if src[1] == 0 else "ph[i%+d]" % src[1]
                note = "%s == %s" % (ref, nm or v)
                sem = ("cmpcode", src[1], v)
            elif src[0] == "featand" and src[1] == v:
                bits = " ".join(FEAT.get(1 << b, "bit%d" % b)
                                for b in range(32) if v >> b & 1)
                note = "feat has all of {%s}" % bits
                sem = ("featall", v, src[2])
            elif src[0] == "slot" and src[1] == "len":
                # `cmp len, #(n-1)` / `bls` is the guard in front of every
                # suffix test: a word shorter than the literal never reaches
                # the compare.
                note = "len(word) vs %d" % v
                sem = ("cmplen", v)
            elif m.group(1) == "r4" and v in (0x3FF, 0x400):
                # A range check on `i` itself, not a rule condition.
                note = "i in range"
                sem = ("bounds", 0)
            elif m.group(1) == "r4":
                # `cmp r4, #0` is "this is the first phone of the phrase" --
                # a real condition, and the whole guard of several rules.
                note = "i vs %d" % v
                sem = ("cmpi", v)
            elif src[0] == "slot" and src[1] in ("word", "prevword", "nextword"):
                # The engine's stand-in for "no such word" is the empty string
                # the GOT holds at +0x698, but some entries carry a genuine
                # null; both mean the same thing to a rule.
                note = "%s is absent" % src[1]
                sem = ("cmpnull", src[1])
            elif src[0] == "elemf":
                note = "elem[pos].+0x%x == %d" % (src[1], v)
                sem = ("cmpelem", src[1], v)
            elif src[0] == "idx" and v in (0x3FF, 0x400):
                note = "i%+d in range" % src[1]
                sem = ("bounds", src[1])
            elif src[0] == "codeoff":
                # Either a jump-table range check or, with `ls` predication,
                # a contiguous "code is one of these" test.
                st["__tab__"] = src
                st["__span__"] = ("imm", v)
                lo = src[2]
                sem = ("cmprange", src[1], lo, lo + v)
                note = "ph[i%+d] in %d..%d" % (src[1], lo, lo + v)
        # `cmn rX, #k` is `cmp rX, -k`: the compiler's signed form of the same
        # index range guard the `#0x400` compares do.
        if base == "cmn" and m and st.get(m.group(1), ("",))[0] == "idx":
            note = "i%+d in range (signed)" % st[m.group(1)][1]
            sem = ("bounds", st[m.group(1)][1])
        if base == "cmn" and m and m.group(1) == "r4":
            note = "i in range (signed)"
            sem = ("bounds", 0)

        if base == "tst" and m:
            src, v = st.get(m.group(1), ("",)), int(m.group(2), 0)
            if src[0] == "feat":
                # `tst` sets Z when the bits are CLEAR, so a following `beq`
                # is the negative arm -- the opposite sense to `cmp`.
                who = "?" if src[1] is None else "ph[i%+d]" % src[1]
                note = "feat(%s) & %s" % (who, FEAT.get(v, "0x%x" % v))
                sem = ("feattst", v, src[1])

        # Two spellings of the same multi-bit feature test: the mask comes
        # from the literal pool for the wide ones and as an immediate for
        # masks an ARM rotation can encode.
        m = re.match(r"^(\w+), (\w+), (\w+)$", op)
        if base == "and" and m:
            f, l = st.get(m.group(2), ("",)), st.get(m.group(3), ("",))
            if f[0] == "feat" and l[0] == "lit":
                st[m.group(1)] = ("featand", l[1], f[1])
                note = "feat & 0x%x" % l[1]
        m = re.match(r"^(\w+), (\w+), #(\w+)$", op)
        if base == "and" and m and st.get(m.group(2), ("",))[0] == "feat":
            st[m.group(1)] = ("featand", int(m.group(3), 0), st[m.group(2)][1])
            note = "feat & 0x%x" % int(m.group(3), 0)

        m = re.match(r"^(\w+), (\w+)$", op)
        if base == "cmp" and m:
            a1, a2 = st.get(m.group(1), ("",)), st.get(m.group(2), ("",))
            if a1[0] == "featand" and a2[0] == "imm" and a1[1] == a2[1]:
                bits = " ".join(FEAT.get(1 << b, "bit%d" % b)
                                for b in range(32) if a1[1] >> b & 1)
                note = "feat has all of {%s}" % bits
                sem = ("featall", a1[1], a1[2])
            elif a1[0] == "featand" and a2[0] == "lit":
                bits = " ".join(FEAT.get(1 << b, "bit%d" % b)
                                for b in range(32) if a2[1] >> b & 1)
                note = "feat has all of {%s}" % bits
                sem = ("featall", a1[1], a1[2])
            elif a1[0] == "word" and a2[0] == "word":
                note = "ph[i%+d].word == ph[i%+d].word" % (a1[1], a2[1])
                sem = ("cmpword", a1[1], a2[1])
            elif a1[0] == "code" and a2[0] == "lit":
                note = "ph[i%+d].code == %d" % (a1[1], a2[1])
                sem = ("cmpcode", a1[1], a2[1])
            elif a1[0] == "slot" and a1[1] == "pos":
                # `cmp pos, phrase.count` in the prologue picks the empty
                # string for `nextword` at the last entry. It says nothing
                # about the phones, and `text()` already returns "" there --
                # but left unnamed it is an unreadable branch that every
                # pre-pass path inherits, which blocked all 92 of their arms.
                note = "pos vs the phrase's last entry"
                sem = ("bounds", 0)
            elif a1[0] == "idx" and a2[0] == "lit":
                # The 1024 range check. `Cond::Code` already treats an
                # out-of-range window as a failure, so this edge adds nothing
                # -- but it has to be *named*, or a path analysis cannot tell
                # it apart from a test it failed to read.
                note = "i%+d <= %d" % (a1[1], a2[1])
                sem = ("bounds", a1[1])

        m = re.match(r"^(\w+), r7, (\w+)$", op)
        if base == "add" and m and st.get(m.group(2), ("", ""))[1] == "len":
            st[m.group(1)] = ("wordend", 0)
            note = "word + len"
        m = re.match(r"^(\w+), (\w+), #(\w+)$", op)
        if base == "sub" and m and st.get(m.group(2), ("",))[0] == "wordend":
            k = int(m.group(3), 0)
            st[m.group(1)] = ("suffix", k)
            note = "last %d chars of word" % k

        # An inlined `strcmp` against a short literal: the compiler expanded
        # it to one `ldrb`/`subs` per character. Three rules -- including the
        # "dot it" -> I.T. expansion -- have no other guard.
        m = re.match(r"^(\w+), \[(\w+)(?:, #(\w+))?\]$", op)
        if base == "ldrb" and m:
            s = st.get(m.group(2), ("", ""))
            if s[0] == "slot" and s[1] in ("word", "prevword", "nextword"):
                k = int(m.group(3), 0) if m.group(3) else 0
                st[m.group(1)] = ("char", s[1], k)
                note = "%s[%d]" % (s[1], k)
        m = re.match(r"^(\w+), (\w+), #(\w+)$", op)
        if base == "subs" and m and st.get(m.group(2), ("",))[0] == "char":
            _c, subj, k = st[m.group(2)]
            if k == 0:
                chars[subj] = {}
            chars.setdefault(subj, {})[k] = int(m.group(3), 0)
            st[m.group(1)] = ("charcmp", subj)
            note = "%s[%d] == %r" % (subj, k, chr(int(m.group(3), 0)))
        m = re.match(r"^(\w+), #0$", op)
        if base == "cmp" and m and st.get(m.group(1), ("",))[0] == "char":
            subj = st[m.group(1)][1]
            got = chars.pop(subj, {})
            if got:
                lit = "".join(chr(got[k]) for k in sorted(got))
                sem = ("call", "strcmp", subj, lit, None)
                note = "inlined strcmp(%s, %r)" % (subj, lit)
                # The chain short-circuits: each branch out of it means the
                # string is NOT the literal. Leaving those edges unlabelled
                # makes a path-condition analysis think the comparison can be
                # skipped, and the rule then fires on anything.
                for idx in chainbr.pop(subj, []):
                    recs[idx]["sem"] = ("callskip", "strcmp", subj, lit)
                    recs[idx]["note"] = "not %r" % lit

        if base == "bl":
            mt = re.match(r"^#0x([0-9a-f]+)$", op)
            fn = PLT.get(int(mt.group(1), 16)) if mt else None
            if fn:
                sj = st.get("r0", ("",))
                ar = st.get("r1", ("",))
                who = {"suffix": lambda v: "word[-%d:]" % v,
                       "slot": lambda v: v,
                       "wordend": lambda v: "word+len",
                       "str": lambda v: repr(v)}.get(sj[0], lambda v: "r0")(
                           sj[1] if len(sj) > 1 else 0)
                what = ar[1] if ar[0] == "str" else None
                note = "%s(%s, %s)" % (fn, who, repr(what) if what else "r1")
                if what is not None:
                    n = st.get("r2", ("",))
                    sem = ("call", fn, who, what, n[1] if n[0] == "imm" else None)
            st.pop("r0", None)

        if base == "b" and re.match(r"^#0x([0-9a-f]+)$", op) and \
                int(op[3:], 16) in shared:
            vreg, preg, off = shared[int(op[3:], 16)]
            sv, pv = st.get(vreg, ("",)), st.get(preg, ("",))
            if sv[0] == "imm" and pv[0] == "out":
                rel, f = (pv[1] or 0) + (off // 16), off % 16
                if f == 6:
                    sem = ("store", rel, sv[1])
                    note = "-> shared store: out[j%+d].narrow = %s" % (
                        rel, phon(names, sv[1]) or sv[1])

        if base == "b" and cond and chars:
            for subj in chars:
                chainbr.setdefault(subj, []).append(len(recs))

        if base == "b" and not cond and re.match(r"^#0x([0-9a-f]+)$", op) and sem is None:
            sem = ("br", "", int(op[3:], 16))
        elif base == "b" and cond:
            sem = ("br", cond, int(op[3:], 16))

        recs.append(dict(addr=a, mn=mn, cond=cond, base=base, op=op,
                         note=note, sem=sem))
    return recs, labels, names, sl, pool


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    if len(args) < 3:
        print(__doc__)
        return 2
    path, start, end = args[0], int(args[1], 16), int(args[2], 16)
    tab, count, outpath = 0x7B86C, 87, None
    if "--tab" in sys.argv:
        tab = int(sys.argv[sys.argv.index("--tab") + 1], 16)
    if "--count" in sys.argv:
        count = int(sys.argv[sys.argv.index("--count") + 1])
    if "-o" in sys.argv:
        outpath = sys.argv[sys.argv.index("-o") + 1]

    recs, labels, _names, sl, pool = lift(path, start, end, tab, count)
    out = ["; %s  0x%05x..0x%05x   %d instructions, %d pool words"
           % (os.path.basename(path), start, end, len(recs), len(pool)),
           "; GOT base 0x%05x   phoneme table 0x%05x x%d" % (sl, tab, count),
           "; r4=i  r5=j  r6=ph[] (8B .word/.code)  r7=word  sb=out[] (16B)  fp=ctx",
           ""]
    for r in recs:
        if r["addr"] in labels:
            out.append("")
            out.append("L_%05x:" % r["addr"])
        out.append("  %05x  %-8s %-30s%s"
                   % (r["addr"], r["mn"], r["op"],
                      ("; " + r["note"]) if r["note"] else ""))
    text = "\n".join(out) + "\n"
    if outpath:
        open(outpath, "w", encoding="utf-8").write(text)
        print("wrote %s (%d lines, %d instructions, %d labels)"
              % (outpath, len(out), len(recs), len(labels)))
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
