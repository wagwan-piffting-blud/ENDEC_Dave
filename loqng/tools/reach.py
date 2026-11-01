#!/usr/bin/env python3
"""Measure how much of a module's .text is reachable from given entry points.

Answers "how big is the port?" with evidence rather than a guess: walk the
static call graph from the synthesis entry points and sum the sizes of the
functions actually reached.

The number this prints is a FLOOR, for two reasons:

  * indirect calls are not followed. The engine dispatches stages through a
    14-entry table and Speex through submode vtables, so real coverage is
    higher. The count of indirect sites is reported so the gap is visible.
  * a function reached only through a function pointer stored in .data will be
    missed entirely.

It is also an over-count in one direction: a reached function may contain
branches that never execute for this voice (the whole submode-parsing block in
`nb_decode` is dead for Dave, for instance).

ACCURACY OF FUNCTION BOUNDARIES. Resuming past undecodable words means literal
pools get disassembled as instructions, and a data word can decode as a `bl`
to a plausible address. Those false targets become false function starts,
which inflates the function count and shrinks the extents around them. Totals
over many functions stay usable because the fragments tile contiguously, but
do not trust any single function's size from this tool -- check it against the
disassembly. `armdis.py` is the authority.

Usage:
    reach.py <file.so> <entry_hex> [entry_hex ...]
    reach.py <file.so> --all-exports
"""
import os
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from armdis import sections, vaddr_to_file


def dynsym_funcs(data, secs):
    """Exported FUNC symbols as {addr: (name, size)}."""
    st = next((s for s in secs if s["name"] == ".dynsym"), None)
    strs = next((s for s in secs if s["name"] == ".dynstr"), None)
    if st is None or strs is None:
        return {}
    sdata = data[strs["off"]:strs["off"] + strs["size"]]
    out = {}
    for i in range(st["size"] // 16):
        off = st["off"] + i * 16
        st_name, st_value, st_size, st_info, _other, st_shndx = \
            struct.unpack_from("<IIIBBH", data, off)
        if (st_info & 0xF) != 2 or st_shndx == 0 or st_value == 0:
            continue
        end = sdata.index(b"\0", st_name)
        out[st_value] = (sdata[st_name:end].decode("latin-1"), st_size)
    return out


def scan(data, secs):
    """Disassemble .text once; return (calls, branches, indirect, text_span).

    `calls[addr]` holds `bl` targets and `branches[addr]` holds plain `b`
    targets. **Keeping them apart matters**: a `b` is usually an intra-function
    loop or `if` label, so folding the two together splits every function into
    basic blocks and makes "function size" meaningless -- an early version of
    this tool reported `speex_bits_unpack_unsigned` as 72 bytes when it is 144.
    Function starts come from `calls` only; `branches` is for spotting tail
    calls.

    capstone stops at undecodable words (literal pools), so resume one word
    past every stall -- the same trap armdis.py hit.
    """
    text = next(s for s in secs if s["name"] == ".text")
    start, size = text["addr"], text["size"]
    code = data[text["off"]:text["off"] + size]

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = False

    calls = {}
    branches = {}
    indirect = 0
    pos = 0
    while pos < len(code):
        advanced = False
        for ins in md.disasm(code[pos:], start + pos):
            advanced = True
            pos = ins.address - start + ins.size
            m, op = ins.mnemonic, ins.op_str
            if m.startswith("blx") or (m.startswith("ldr") and op.startswith("pc,")) \
                    or (m.startswith("mov") and op.startswith("pc,")):
                indirect += 1
                continue
            if not op.startswith("#"):
                continue
            try:
                t = int(op[1:], 0)
            except ValueError:
                continue
            if m.startswith("bl"):
                calls.setdefault(ins.address, set()).add(t)
            elif m.startswith("b") and not m.startswith("bic"):
                branches.setdefault(ins.address, set()).add(t)
        if not advanced:
            pos += 4
    return calls, branches, indirect, (start, size)


def function_map(data, secs, extra_starts=()):
    """Function starts and extents, keyed on call targets and symbols.

    `extra_starts` seeds addresses that nothing ever `bl`s -- functions reached
    only through a vtable. In `loqmsx.so` that is `split_cb_shape_sign_unquant`,
    `pitch_unquant_3tap`, the four `lsp_unquant` variants, `nb_decode` and
    `sb_decode`: every one of them has zero direct callers, so without seeding
    they are invisible here. `findptr.py` is how they are located.
    """
    syms = dynsym_funcs(data, secs)
    calls, branches, indirect, (tstart, tsize) = scan(data, secs)

    starts = set(syms) | set(extra_starts)
    for s in calls.values():
        starts |= s
    starts = sorted(a for a in starts if tstart <= a < tstart + tsize)

    extent = {}
    for i, a in enumerate(starts):
        nxt = starts[i + 1] if i + 1 < len(starts) else tstart + tsize
        extent[a] = nxt - a

    return syms, starts, extent, calls, branches, indirect, (tstart, tsize)


def enclosing_in(starts, addr):
    lo, hi, best = 0, len(starts) - 1, None
    while lo <= hi:
        mid = (lo + hi) // 2
        if starts[mid] <= addr:
            best = starts[mid]
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def main():
    path = sys.argv[1]
    data = open(path, "rb").read()
    secs = sections(data)
    syms, starts, extent, calls, branches, indirect, (tstart, tsize) = \
        function_map(data, secs)

    if len(sys.argv) > 2 and sys.argv[2] == "--all-exports":
        entries = sorted(syms)
    else:
        entries = [int(a, 16) for a in sys.argv[2:]]

    def enclosing(addr):
        return enclosing_in(starts, addr)

    # Edges: every call, plus a `b` that lands exactly on another function
    # start (a tail call).
    graph = {}
    for src, dsts in calls.items():
        f = enclosing(src)
        if f is None:
            continue
        for d in dsts:
            if tstart <= d < tstart + tsize and d != f:
                graph.setdefault(f, set()).add(enclosing(d))
    known = set(starts)
    for src, dsts in branches.items():
        f = enclosing(src)
        if f is None:
            continue
        for d in dsts:
            if d in known and d != f:
                graph.setdefault(f, set()).add(d)

    seen = set()
    stack = [enclosing(e) for e in entries]
    while stack:
        f = stack.pop()
        if f is None or f in seen:
            continue
        seen.add(f)
        stack.extend(graph.get(f, ()))

    total = sum(extent.get(f, 0) for f in seen)
    print("%s" % os.path.basename(path))
    print("  .text                  %7d bytes" % tsize)
    print("  functions identified   %7d" % len(starts))
    print("  reached from entries   %7d" % len(seen))
    print("  reachable code         %7d bytes  (%.1f%% of .text)"
          % (total, 100.0 * total / tsize))
    print("  indirect call sites    %7d  (not followed -- this is a FLOOR)"
          % indirect)


if __name__ == "__main__":
    main()
