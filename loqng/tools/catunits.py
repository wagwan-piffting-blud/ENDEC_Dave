#!/usr/bin/env python3
"""Parse a `stage-cat.txt` dump and test what CONFINI means.

The Cat stage emits one record per selected unit. The hypothesis under test is
that `CONFINI` is a pair of **times in seconds inside the voice bank**, so that
`round(t * rate)` gives a sample range to decode and concatenate.

Three things would confirm it:

  1. The summed unit durations match the captured `audio.raw` length.
  2. Every boundary lies inside the bank.
  3. Consecutive records chain -- record N's end equals record N+1's start --
     which is what "CONFINI" (boundaries) would mean for a copy-synthesis run.

Usage:  catunits.py <capture_dir> [more_dirs ...]
"""
import os
import re
import sys

RATE = 16000
BANK_FRAMES = 426582
BANK_FRAME_SAMPLES = 320


def parse(path):
    """Records as dicts, in order."""
    recs = []
    cur = None
    with open(path, "r", encoding="latin-1") as f:
        for line in f:
            line = line.strip()
            if line == "BEGIN":
                cur = {}
                continue
            if line == "END":
                if cur is not None:
                    recs.append(cur)
                cur = None
                continue
            if cur is None or "=" not in line:
                continue
            k, v = line.split("=", 1)
            cur[k.strip()] = v.strip()
    return recs


def confini(rec):
    parts = rec.get("CONFINI", "").split()
    if len(parts) != 2:
        return None
    return float(parts[0]), float(parts[1])


def analyse(d):
    cat = os.path.join(d, "stage-cat.txt")
    raw = os.path.join(d, "audio.raw")
    txt = os.path.join(d, "text.txt")
    if not os.path.isfile(cat):
        print("%s: no stage-cat.txt" % d)
        return

    recs = parse(cat)
    with open(txt, "r", encoding="latin-1") as f:
        text = f.read().strip()
    audio_samples = os.path.getsize(raw) // 2 if os.path.isfile(raw) else 0

    total = 0.0
    gaps = 0
    chained = 0
    outside = 0
    algos = {}
    prev_end = None
    bank_secs = BANK_FRAMES * BANK_FRAME_SAMPLES / RATE

    for r in recs:
        algos[r.get("ALGO", "?")] = algos.get(r.get("ALGO", "?"), 0) + 1
        c = confini(r)
        if c is None:
            continue
        a, b = c
        total += b - a
        if not (0.0 <= a <= bank_secs and 0.0 <= b <= bank_secs):
            outside += 1
        if prev_end is not None:
            if abs(a - prev_end) < 1e-6:
                chained += 1
            else:
                gaps += 1
        prev_end = b

    est = int(round(total * RATE))
    print("%s" % os.path.basename(d))
    print("  text            %r" % text[:58])
    print("  units           %d  %s" % (len(recs), algos))
    print("  summed CONFINI  %.4f s -> %d samples" % (total, est))
    print("  audio.raw       %d samples (%.4f s)" % (audio_samples, audio_samples / RATE))
    if audio_samples:
        print("  ratio           %.4f" % (est / audio_samples))
    print("  chained %d, gaps %d, outside bank %d" % (chained, gaps, outside))
    return est, audio_samples


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    tot_est = 0
    tot_aud = 0
    for d in sys.argv[1:]:
        r = analyse(d)
        if r:
            tot_est += r[0]
            tot_aud += r[1]
        print()
    if len(sys.argv) > 2 and tot_aud:
        print("ALL: %d estimated vs %d actual samples, ratio %.4f"
              % (tot_est, tot_aud, tot_est / tot_aud))
    return 0


if __name__ == "__main__":
    sys.exit(main())
