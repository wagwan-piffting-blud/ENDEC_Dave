#!/usr/bin/env python3
"""Capture a broad-in / narrow-out oracle for `FonemaLargo2Stretto_US`.

`corpus/captures/*/stage-fon.txt` is the engine's own phone dump, but it is
written further downstream and is **not** this stage's output: for "Testing one
two three." the mapper writes code 46 `t` where `stage-fon` prints `d`. Five of
the six phones agree, so something after `Fon` remaps that one. Until that is
run down, the only sound oracle for this stage is the narrow array itself.

So: break inside the mapper and read the arrays out of guest memory.

```text
LoqEnglish6.9.so loads at 0x1D0000. Derived, not assumed: break at
LoqTTS6.so!FonCalcProsLabStandard and r3 holds 0x24c094, which is the GOT
phoneme descriptor at ELF vaddr 0x7c094.

  0x1f4774   = 0x24774, just past the prologue
               r0 = strlen(word), r4 = i, r5 = j, r6 = broad[], r7 = word,
               r9 = narrow[]
  0x2016ec   = 0x316ec, the epilogue, after every store for this call
  0x1f52ac   = 0x252ac, where r2 = &elem[pos], for the one rule that reads it
```

A phrase starts at the body break with `i == 0`; the broad array is pristine
there, before the aspiration rewrites. The narrow array is complete at the last
epilogue break of the phrase.

Usage:
    fontrace.py [--corpus DIR] [--out FILE] [--limit N]

Needs `loqrs` built: `cargo build --release -p loqdave`.
"""
import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LOQRS = os.path.join(ROOT, "loqrs")

BODY, EPILOGUE, ELEM = 0x1F4774, 0x2016EC, 0x1F52AC
BREAKS = ["1f4774", "2016ec", "1f52ac"]
DUMPS = ["r6:0x400", "r7:0x20", "r9:0x400", "r2:0x14"]

RE_BREAK = re.compile(r"^\[break\].*\[0x([0-9a-f]{8})\]")
RE_R0 = re.compile(r"^\s+r0-r3\s+(\w+) (\w+) (\w+) (\w+)")
RE_R4 = re.compile(r"^\s+r4-r7\s+(\w+) (\w+) (\w+) (\w+)")
RE_R8 = re.compile(r"^\s+r8-r11\s+(\w+) (\w+) (\w+) (\w+)")
RE_DUMP = re.compile(r"^\s+dump (\S+) @ 0x([0-9a-f]+):")
RE_HEX = re.compile(r"^\s+[0-9a-f]{8} ((?:[0-9a-f?]{2} )+)$")


def run(exe, lib, data, text, tmp):
    cmd = [exe, "--data", data, "--lib", lib]
    for b in BREAKS:
        cmd += ["--break", b]
    for d in DUMPS:
        cmd += ["--dump", d]
    cmd += [text, tmp]
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.stderr


def parse(stderr):
    """[{pc, regs{}, dumps{spec: bytes}}] in order."""
    events, cur, spec = [], None, None
    for line in stderr.splitlines():
        m = RE_BREAK.match(line)
        if m:
            cur = {"pc": int(m.group(1), 16), "regs": {}, "dumps": {},
                   "at": {}}
            events.append(cur)
            spec = None
            continue
        if cur is None:
            continue
        for rx, base in ((RE_R0, 0), (RE_R4, 4), (RE_R8, 8)):
            m = rx.match(line)
            if m:
                for k in range(4):
                    cur["regs"]["r%d" % (base + k)] = int(m.group(k + 1), 16)
        m = RE_DUMP.match(line)
        if m:
            spec = m.group(1)
            cur["dumps"][spec] = bytearray()
            cur["at"][spec] = int(m.group(2), 16)
            continue
        m = RE_HEX.match(line)
        if m and spec:
            for b in m.group(1).split():
                cur["dumps"][spec].append(0 if b == "??" else int(b, 16))
    return events


def phones(buf):
    """8-byte records {u32 word, u8 code} -> [[word, code], ...]."""
    out = []
    for k in range(0, len(buf) - 7, 8):
        out.append([int.from_bytes(buf[k:k + 4], "little"), buf[k + 4]])
    return out


def narrow(buf):
    """16-byte records, narrow code at +6."""
    return [buf[k + 6] for k in range(0, len(buf) - 15, 16)]


def cstr(buf):
    n = buf.find(b"\0") if isinstance(buf, bytes) else bytes(buf).find(b"\0")
    b = bytes(buf)[:n] if n >= 0 else bytes(buf)
    return b.decode("latin-1")


def phrases(events):
    """Split the event stream into phrases and pull each one's arrays out."""
    out, cur = [], None
    for e in events:
        if e["pc"] == BODY:
            i = e["regs"]["r4"]
            if i == 0 or cur is None:
                cur = {"broad": phones(e["dumps"].get("r6:0x400", b"")),
                       "words": {}, "elem12": {}, "narrow": [], "calls": []}
                out.append(cur)
            w = cur["broad"][i][0] if i < len(cur["broad"]) else 0
            cur["words"][w] = cstr(e["dumps"].get("r7:0x20", b""))
            cur["calls"].append({"i": i, "j": e["regs"]["r5"], "word": w})
        elif e["pc"] == ELEM and cur is not None and cur["calls"]:
            cur["elem12"][cur["calls"][-1]["word"]] = \
                e["dumps"].get("r2:0x14", b"\0" * 20)[0x12]
        elif e["pc"] == EPILOGUE and cur is not None:
            cur["narrow"] = narrow(e["dumps"].get("r9:0x400", b""))
            cur["nwritten"] = e["regs"]["r5"] + 1
    return out


MAPPER_LO, MAPPER_HI = 0x24680, 0x3172C
LOAD_BASE = 0x1D0000
RE_WATCH = re.compile(
    r"^\[watch\] 0x([0-9a-f]+) = 0x([0-9a-f]+) written at .*\[0x([0-9a-f]+)\]")


def which_rules(exe, lib, data, text, tmp, base, slots):
    """slot -> (code, rule vaddr), for the phones the mapper itself wrote.

    A breakpoint fires whether or not a predicated instruction executes, so a
    `strbne` store site cannot be read that way. A watchpoint reports the
    instruction that actually changed the word, which is the question.

    The same 16-byte record is written again further downstream --
    `FonCalcProsLabStandard` sets a byte, `FonGuadagno` the gain, and
    `FonStretta2Larga_US+0x224` rewrites `t` to `d`, which is why
    `stage-fon.txt` and this stage's output disagree on exactly that phone.
    Only writes from inside the mapper count here.
    """
    cmd = [exe, "--data", data, "--lib", lib]
    for k in range(slots):
        cmd += ["--watch", "%x" % (base + 16 * k + 4)]
    cmd += [text, tmp]
    err = subprocess.run(cmd, capture_output=True, text=True).stderr

    out, phrase, seen = [], {}, set()
    for line in err.splitlines():
        m = RE_WATCH.match(line)
        if not m:
            continue
        addr, val, pc = (int(m.group(i), 16) for i in (1, 2, 3))
        va = pc - LOAD_BASE
        if not (MAPPER_LO <= va < MAPPER_HI):
            continue
        slot = (addr - base) // 16
        # Slot 0 written again means the array was reused for a new phrase.
        if slot == 0 and 0 in seen:
            out.append(phrase)
            phrase, seen = {}, set()
        seen.add(slot)
        phrase[slot] = ((val >> 16) & 0xFF, va)
    if phrase:
        out.append(phrase)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=os.path.join(ROOT, "corpus", "captures"))
    ap.add_argument("--out", default=os.path.join(ROOT, "build", "fon_trace.txt"))
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--no-rules", action="store_true")
    ap.add_argument("--exe", default=os.path.join(LOQRS, "target", "release", "loqdave.exe"))
    ap.add_argument("--lib", default=os.path.join(ROOT, "engine", "lib"))
    ap.add_argument("--data", default=os.path.join(ROOT, "engine", "data"))
    a = ap.parse_args()

    if not os.path.isfile(a.exe):
        print("no loqdave at %s; cargo build --release -p loqdave" % a.exe)
        return 1

    caps = sorted(d for d in os.listdir(a.corpus)
                  if os.path.isfile(os.path.join(a.corpus, d, "text.txt")))
    if a.limit:
        caps = caps[:a.limit]

    tmp = os.path.join(ROOT, "build", "_fontrace.wav")
    os.makedirs(os.path.dirname(tmp), exist_ok=True)
    result = []
    for n, c in enumerate(caps, 1):
        text = open(os.path.join(a.corpus, c, "text.txt"), encoding="utf-8").read().strip()
        err = run(a.exe, a.lib, a.data, text, tmp)
        events = parse(err)
        ph = phrases(events)
        base = next((e["at"].get("r9:0x400") for e in events
                     if e["at"].get("r9:0x400")), None)
        rules = []
        if base and not a.no_rules:
            want = max((len(p["narrow"]) for p in ph), default=0) + 4
            rules = which_rules(a.exe, a.lib, a.data, text, tmp, base,
                                min(want, 128))
        for k, p in enumerate(ph):
            p["rules"] = rules[k] if k < len(rules) else {}
        # Trim each phrase's arrays to what it actually used; the dump is a
        # fixed window and the rest is whatever the heap held.
        for p in ph:
            n_broad = max((c["i"] for c in p["calls"]), default=-1) + 1
            p["nbroad"] = n_broad
            p["narrow"] = p["narrow"][:p.get("nwritten", 0)]
            p["words"] = [p["words"].get(k, "") for k in
                          range(max(p["words"], default=-1) + 1)]
            p["elem12"] = [p["elem12"].get(k, -1) for k in range(len(p["words"]))]
            del p["calls"]
        result.append({"capture": c, "text": text, "phrases": ph})
        print("  %3d/%d  %-20s %2d phrase(s), %3d narrow phones"
              % (n, len(caps), c, len(ph), sum(len(p["narrow"]) for p in ph)))

    # A line format, not JSON: `xtask` has no external dependencies and the
    # workspace keeps it that way, so the reader has to be trivial.
    #
    #   C <capture>              one per capture
    #   T <text>
    #   P                        one per phrase
    #   W <idx> <spelling>       spelling may be empty
    #   E <idx> <byte|-1>        LesElem +0x12, -1 when never observed
    #   B <word>,<code> ...      the broad array, from i = 0
    #   N <hex> ...              the narrow array the engine produced
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    lines = []
    for r in result:
        lines.append("C %s" % r["capture"])
        lines.append("T %s" % r["text"].replace("\n", " "))
        for p in r["phrases"]:
            lines.append("P")
            for k, w in enumerate(p["words"]):
                lines.append("W %d %s" % (k, w))
            for k, e in enumerate(p["elem12"]):
                lines.append("E %d %d" % (k, e))
            lines.append("B " + " ".join("%d,%d" % (w, c)
                                         for w, c in p["broad"][:p["nbroad"]]))
            lines.append("N " + " ".join("%02x" % c for c in p["narrow"]))
            for k in sorted(p.get("rules", {})):
                code, va = p["rules"][k]
                lines.append("R %d %02x %05x" % (k, code, va))
    with open(a.out, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("wrote %s (%d captures, %d phrases)"
          % (a.out, len(result), sum(len(r["phrases"]) for r in result)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
