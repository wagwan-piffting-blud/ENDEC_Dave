#!/usr/bin/env python3
"""How much of a module's .text actually runs during synthesis.

Static reachability (`reach.py`) stalls almost immediately on this engine
because the stages dispatch through a 14-entry table and Speex through submode
vtables -- it reports ~3% and that number means nothing. This measures the
other way round: run a real synthesis under `loqdave --profile-raw`, take the
DISTINCT sample sites, and sum the sizes of the functions they land in.

    loqdave --no-native --profile-raw cov.txt --file text.txt out.wav
    coverage.py <file.so> <module-name> cov.txt

Read it as an estimate with error in both directions:

  * UNDER-counts, because sampling misses code that runs rarely -- one-time
    initialisation, error paths, constructs absent from the input text. A
    richer corpus narrows this.
  * OVER-counts, because a function is counted whole as soon as one sample
    lands in it, and much of it may never execute for this voice. The whole
    submode-parsing block in `nb_decode` is dead for Dave, for instance.

Both errors shrink with a longer, more varied corpus, but neither vanishes.
Treat the figure as a bound on the porting job, not a precise budget.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from armdis import sections
from reach import enclosing_in, function_map


def main():
    path, module, prof = sys.argv[1], sys.argv[2], sys.argv[3]
    data = open(path, "rb").read()
    secs = sections(data)
    syms, starts, extent, _calls, _branches, _ind, (tstart, tsize) = \
        function_map(data, secs)

    def enclosing(addr):
        return enclosing_in(starts, addr)

    hit = set()
    samples = 0
    total_count = 0
    for line in open(prof):
        line = line.strip()
        if not line or "+" not in line:
            continue
        where, _, cnt = line.partition(" ")
        mod, _, off = where.partition("+")
        if mod != module:
            continue
        samples += 1
        try:
            total_count += int(cnt)
            addr = int(off, 16)
        except ValueError:
            continue
        f = enclosing(addr)
        if f is not None:
            hit.add(f)

    covered = sum(extent.get(f, 0) for f in hit)
    named = sum(1 for f in hit if f in syms)
    print("%s   (%s)" % (os.path.basename(path), module))
    print("  .text                  %8d bytes" % tsize)
    print("  functions identified   %8d" % len(starts))
    print("  distinct sample sites  %8d   (%d samples)" % (samples, total_count))
    print("  functions executed     %8d   (%d of them exported by name)"
          % (len(hit), named))
    print("  executed code          %8d bytes  (%.1f%% of .text)"
          % (covered, 100.0 * covered / tsize))


if __name__ == "__main__":
    main()
