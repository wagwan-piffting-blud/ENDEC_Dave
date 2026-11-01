#!/usr/bin/env python3
"""Work out how long a SEQUENS unit's output actually is.

For COPIA and CONCATENAZIONE the output length is the CONFINI duration, and
summing it reproduces the captured sample count exactly. For SEQUENS that
fails: several captures come out 1419 samples too long, repeatedly the same
number, so a SEQUENS unit's length must come from somewhere else.

`DURATA` is the obvious candidate -- it is non-zero only on SEQUENS units. This
tests, per capture:

    sum(non-SEQUENS CONFINI) + sum(SEQUENS length model) == audio.raw samples

against three models for the SEQUENS length: the CONFINI duration (the current
behaviour), `DURATA` milliseconds at the output rate, and `DURATA` scaled the
way a frame count would be.

Usage:  seqlen.py <capture_dir> [more ...]        (no args: the whole corpus)
"""
import glob
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from catunits import parse, confini

RATE = 16000
CORPUS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "corpus", "captures")


def samples(d):
    p = os.path.join(d, "audio.raw")
    return os.path.getsize(p) // 2 if os.path.isfile(p) else 0


def analyse(d):
    recs = parse(os.path.join(d, "stage-cat.txt"))
    want = samples(d)

    other = 0
    seq_confini = 0
    seq_durata_ms = 0
    seq = []
    for r in recs:
        c = confini(r)
        if c is None:
            continue
        n = int(round(c[1] * RATE)) - int(round(c[0] * RATE))
        if r.get("ALGO") == "SEQUENS":
            seq_confini += n
            dur = float(r.get("DURATA", "0") or 0)
            seq_durata_ms += dur
            seq.append((n, dur, r.get("F0", ""), r.get("FONEMA", "")))
        else:
            other += n

    models = {
        "CONFINI": other + seq_confini,
        "DURATA*rate/1000": other + int(round(seq_durata_ms * RATE / 1000.0)),
    }
    print("%s  audio %d" % (os.path.basename(d), want))
    for name, est in models.items():
        print("    %-18s %7d   delta %+d" % (name, est, est - want))
    for n, dur, f0, fon in seq:
        print("      SEQUENS %-4s confini %5d samples (%7.2f ms)  DURATA %6.1f ms -> %5d  F0 %s"
              % (fon, n, 1000.0 * n / RATE, dur, int(round(dur * RATE / 1000.0)), f0))
    return {k: v - want for k, v in models.items()}


def main():
    dirs = sys.argv[1:] or sorted(glob.glob(os.path.join(CORPUS, "*")))
    agg = {}
    exact = {}
    for d in dirs:
        if not os.path.isdir(d):
            continue
        deltas = analyse(d)
        print()
        for k, v in deltas.items():
            agg[k] = agg.get(k, 0) + abs(v)
            if v == 0:
                exact[k] = exact.get(k, 0) + 1
    n = len([d for d in dirs if os.path.isdir(d)])
    print("=" * 62)
    for k in agg:
        print("  %-18s exact on %2d/%d captures, total |delta| %d"
              % (k, exact.get(k, 0), n, agg[k]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
