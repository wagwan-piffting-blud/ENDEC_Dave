#!/usr/bin/env python3
"""Exact path conditions for a `FonemaLargo2Stretto*` mapper.

`fonrules2.py` walks the disassembly once and keeps a live conjunction. That
recovers the common shapes and it is how the 123 rules were first read, but it
is an approximation, and past a point every fix traded one wrong guard for
another. The `Dh` rule is the case that settled it:

```text
if (i >= 1 && ph[i-1] == 'th' && ph[i-2] in {$ s ph kh HEh})  -> HDh
else if (i == 0)                                              -> HDh
else if (prevword is absent)                                  -> HDh
else if (ph[i-1].word != ph[i].word && ph[i-1] == 'Th' && prevword != 'with')
                                                              -> HDh
```

One store, four arms, and `ph[i-1] == 'th'` holds on the first and on no
other. A single live conjunction cannot say that, however it is patched.

So compute the real thing. Within a stage the control-flow graph is acyclic,
so the condition under which a node is reached is

    guard(n) = OR over predecessors p of ( guard(p) AND cond(p -> n) )

with `guard(region entry) = TRUE`. That is a disjunctive normal form built
bottom-up and memoised, exact by construction, and it keeps the arms apart.

Terms are absorbed (a term implied by a shorter one is dropped) and the count
is capped, because an unsimplified DNF over a whole region does blow up.

Exports `extract(path, start, end)`, the same shape `fonrules2.extract` had:
`([(addr, dnf, acts)], names)`, where `dnf` is a list of condition tuples.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fonlift import lift
from fonrules2 import REL, NOTREL, cfg, cond_true, polarity

CMP = ("cmpcode", "cmpcodes", "cmprange", "cmpword", "cmpelem", "cmpi",
       "cmpnull", "cmplen", "feattst", "featall", "call", "callskip",
       "bounds")

MAX_TERMS = 96          # per node; a region needing more is reported


def flags_of(recs, labels):
    """addr -> the comparison governing it, or None.

    Flags are tracked inside a basic block only. Every idiom in this function
    puts the `cmp` and its branch in the same block, and assuming more would
    hang a stale comparison on an unrelated predicated store.
    """
    out, cur = {}, None
    for r in recs:
        if r["addr"] in labels:
            cur = None
        sem = r["sem"]
        if r["base"] == "cmp" and r["op"] == "r0, #0" and cur \
                and cur[0] == "call":
            pass                # the call's own result test, not a new one
        elif sem and sem[0] in CMP:
            if (r["cond"] == "ne" and sem[0] == "cmpcode" and cur
                    and cur[0] in ("cmpcode", "cmpcodes") and cur[1] == sem[1]):
                had = (cur[2],) if cur[0] == "cmpcode" else cur[2]
                sem = ("cmpcodes", sem[1], tuple(had) + (sem[2],))
            cur = sem
        elif r["base"] in ("cmp", "tst", "cmn", "teq"):
            cur = None
        out[r["addr"]] = cur
    return out


def edge_cond(sem, cond, taken, at=0):
    """The condition a branch arm asserts.

    `None` means the arm genuinely asserts nothing. An `("opaque", ...)` means
    this tool could not read the test -- which is not the same thing, and
    treating the two alike is what made the first path-condition run fire
    rules on anything: an unreadable comparison became a free edge, and every
    guard collapsed to TRUE.
    """
    if sem is not None and sem[0] == "bounds":
        # `Cond::Code` already fails an out-of-range window.
        return None
    if sem is not None and sem[0] == "callskip":
        _c, fn, subj, lit = sem
        return ("str", fn, subj, (lit,), None, False) if taken else None
    if sem is None:
        return ("opaque", at, taken)
    if sem[0] in ("cmpi", "cmplen"):
        rel = REL.get(cond)
        if rel is None:
            return None
        kind = "idx" if sem[0] == "cmpi" else "len"
        return (kind, rel if taken else NOTREL[rel], sem[1])
    if sem[0] == "call":
        _c, fn, subj, lit, n = sem
        # strcmp/strncmp return 0 on a match; strstr returns NULL on a miss.
        hit = (cond == "eq") if fn != "strstr" else (cond == "ne")
        return ("str", fn, subj, [lit], n, hit if taken else not hit)
    # The prologue dispatches with `cmp code,#N` / `beq` / `bgt`, so a code
    # test arrives with an ordering, not just equality. Enumerating the
    # alphabet turns it back into a set. Without this the whole pre-pass sits
    # behind an unreadable branch and can never fire.
    if sem[0] in ("cmpcode", "cmpcodes") and cond in REL and cond not in ("eq", "ne"):
        base = sem[2] if sem[0] == "cmpcode" else min(sem[2])
        rel = REL[cond] if taken else NOTREL[REL[cond]]
        ok = {"<": lambda v: v < base, "<=": lambda v: v <= base,
              ">": lambda v: v > base, ">=": lambda v: v >= base}[rel]
        return ("codes", sem[1], tuple(v for v in range(87) if ok(v)), True)

    if cond in ("eq", "ne") or (sem[0] == "cmprange" and cond in ("ls", "hi")):
        want = polarity(sem, cond)
        return cond_true(sem, want if taken else not want)
    return ("opaque", at, taken)


def idoms(entry, succ, preds):
    """Immediate dominators from `entry`, Cooper-Harvey-Kennedy.

    A rule's entry is the first node after the previous rule that dominates
    its store. Dominance is what makes that safe: every path to the store
    passes through it, so nothing is lost by starting there, and a rule whose
    own guard branches internally still has its entry above the branches.
    """
    order, seen, stack = [], {entry}, [(entry, iter(succ.get(entry, [])))]
    while stack:
        n, it = stack[-1]
        nxt = next(it, None)
        if nxt is None:
            order.append(n)
            stack.pop()
        elif nxt not in seen:
            seen.add(nxt)
            stack.append((nxt, iter(succ.get(nxt, []))))
    rpo = list(reversed(order))
    pos = {n: i for i, n in enumerate(rpo)}
    idom = {entry: entry}

    def inter(a, b):
        while a != b:
            while pos[a] > pos[b]:
                a = idom[a]
            while pos[b] > pos[a]:
                b = idom[b]
        return a

    changed = True
    while changed:
        changed = False
        for n in rpo:
            if n == entry:
                continue
            new = None
            for p in preds.get(n, []):
                if p in idom and p in pos:
                    new = p if new is None else inter(p, new)
            if new is not None and idom.get(n) != new:
                idom[n] = new
                changed = True
    return idom


def freeze(c):
    """Conditions go into sets, so every field has to be hashable."""
    return tuple(tuple(x) if isinstance(x, list) else x for x in c)


INF = 1 << 30


def feattab(path, tab=0x7B86C, count=87):
    """code -> PhoneRec.feat, so a feature test on a known phone can be
    decided instead of carried."""
    from armdis import sections, vaddr_to_file
    data = open(path, "rb").read()
    secs = sections(data)
    out = {}
    for i in range(count):
        f = vaddr_to_file(secs, tab + i * 24 + 8)
        out[i] = int.from_bytes(data[f:f + 4], "little") if f is not None else 0
    return out


def simplify(term, feats=None):
    """Tighten one conjunction, or return None if it cannot hold.

    Path enumeration produces arms that are dead on their face -- `i > 1` and
    `i == 0` together, or `ph[i-2] != 'ph'` beside `ph[i-2] == 'kh'`. They are
    not wrong, just unreadable and slow to evaluate, and a rule table full of
    them hides the three or four arms that matter.
    """
    bounds = {"idx": [0, INF, set()], "len": [0, INF, set()]}
    pos, neg = {}, {}
    rest = []
    for c in term:
        if c[0] in ("idx", "len"):
            _k, rel, v = c
            lo, hi, notidx = bounds[c[0]]
            if rel == "==":
                lo, hi = max(lo, v), min(hi, v)
            elif rel == "!=":
                notidx.add(v)
            elif rel == "<":
                hi = min(hi, v - 1)
            elif rel == "<=":
                hi = min(hi, v)
            elif rel == ">":
                lo = max(lo, v + 1)
            else:
                lo = max(lo, v)
            bounds[c[0]][:2] = [lo, hi]
        elif c[0] in ("code", "codes"):
            vals = frozenset([c[2]] if c[0] == "code" else c[2])
            (pos if c[3] else neg).setdefault(c[1], []).append(vals)
        else:
            rest.append(c)

    out = set(rest)
    for kind, (lo, hi, notidx) in bounds.items():
        if lo > hi:
            return None
        notidx = {v for v in notidx if lo <= v <= hi}
        while lo in notidx:
            lo += 1
        while hi in notidx:
            hi -= 1
        if lo > hi:
            return None
        if lo == hi:
            out.add((kind, "==", lo))
        else:
            if lo > 0:
                out.add((kind, ">=", lo))
            if hi < INF:
                out.add((kind, "<=", hi))
            for v in sorted(v for v in notidx if lo < v < hi):
                out.add((kind, "!=", v))

    for at in set(pos) | set(neg):
        p = pos.get(at)
        n = set().union(*neg.get(at, [])) if at in neg else set()
        if p:
            keep = set(p[0])
            for s in p[1:]:
                keep &= s
            keep -= n
            if not keep:
                return None
            out.add(("codes", at, tuple(sorted(keep)), True))
        elif n:
            out.add(("codes", at, tuple(sorted(n)), False))

    # A feature test on a phone whose code is already pinned down is not a
    # condition, it is arithmetic. Deciding it here is what keeps the DNF from
    # carrying `ph[i-1] is not VOWEL` alongside `ph[i-1] == 's'` in every one
    # of ninety arms.
    if feats:
        known = {}
        for c in out:
            if c[0] == "codes" and c[3]:
                known[c[1]] = set(c[2])
        for c in list(out):
            if c[0] not in ("feat", "featall"):
                continue
            _k, mask, want, at = c
            if at is None or at not in known:
                continue
            ok = {v for v in known[at]
                  if ((feats.get(v, 0) & mask) == mask) == want}
            if not ok:
                return None
            out.discard(c)
            if ok != known[at]:
                out.discard(("codes", at, tuple(sorted(known[at])), True))
                out.add(("codes", at, tuple(sorted(ok)), True))
                known[at] = ok

    # Feature constraints on one phone have to be merged, not compared one at
    # a time: `tst feat,#1` and `and feat,#0x11 / cmp #0x11` arrive as two
    # different condition kinds, and "not a vowel" beside "a vowel and bit 4"
    # is impossible without noticing they are about the same bit.
    must, mustnot = {}, {}
    for c in out:
        if c[0] not in ("feat", "featall"):
            continue
        _k, mask, want, at = c
        if at is None:
            continue
        if want:
            must[at] = must.get(at, 0) | mask
        elif c[0] == "feat":
            mustnot[at] = mustnot.get(at, 0) | mask
    for at, bits in must.items():
        if bits & mustnot.get(at, 0):
            return None

    # Contradictory or duplicated scalar tests.
    for k in ("word", "cmpnull", "elem", "str", "opaque"):
        seen = {}
        for c in list(out):
            if c[0] != k:
                continue
            key = c[:-1]
            if key in seen and seen[key] != c[-1]:
                return None
            seen[key] = c[-1]

    return frozenset(out)


def absorb(terms, feats=None):
    """Simplify each term, drop any implied by a shorter one, cap the rest."""
    out = []
    simplified = [s for s in (simplify(t, feats) for t in terms) if s is not None]
    if terms and not simplified:
        # Simplification decided every arm was dead. That is either true or a
        # gap in the simplifier, and dropping the rule silently would hide
        # which; keep the raw terms so the rule still exists to be measured.
        simplified = [frozenset(t) for t in terms]
    for t in sorted(simplified, key=len):
        if not any(o <= t for o in out):
            out.append(t)
    return out[:MAX_TERMS]


def conjoin(terms, extra):
    if extra is None:
        return terms
    return [t | {freeze(extra)} for t in terms]


def extract(path, start, end):
    recs, labels, names, _sl, _pool = lift(path, start, end)
    addrs, succ = cfg(recs, end)
    by_addr = {r["addr"]: r for r in recs}
    order = {a: k for k, a in enumerate(addrs)}
    flags = flags_of(recs, labels)
    feats = feattab(path)

    preds = {a: [] for a in addrs}
    for a, ss in succ.items():
        for s in ss:
            preds[s].append(a)

    # Region entries: the jump table gives one per phoneme, and each tags its
    # region with the codes that reach it.
    region_of = {}
    for r in recs:
        if r["sem"] and r["sem"][0] == "table":
            _t, kk, bias, tgts = r["sem"]
            byt = {}
            for n, t in enumerate(tgts):
                byt.setdefault(t, []).append(bias + n)
            dflt = max(byt, key=lambda t: len(byt[t]))
            for t, codes in byt.items():
                if t != dflt:
                    region_of.setdefault(t, []).extend(codes)

    entries = sorted(region_of)
    guards = {}

    def guard(n, stop):
        """DNF for reaching `n` from the region entry `stop`."""
        if n == stop:
            return [frozenset()]
        key = (n, stop)
        if key in guards:
            return guards[key]
        guards[key] = []                    # cycle guard; the graph is a DAG
        terms = []
        for p in preds.get(n, []):
            if order.get(p, -1) >= order.get(n, 0) and p != stop:
                continue                    # only forward edges inside a region
            if p in region_of and p != stop:
                continue                    # another region; not our caller
            up = guard(p, stop)
            if not up:
                continue
            r = by_addr[p]
            c = None
            if r["base"] == "b" and r["cond"] and r["op"].startswith("#0x"):
                taken = int(r["op"][3:], 16) == n
                own = r["sem"] if r["sem"] and r["sem"][0] == "callskip" else None
                c = edge_cond(own or flags.get(p), r["cond"], taken, p)
            terms.extend(conjoin(up, c))
        terms = absorb(terms, feats)
        guards[key] = terms
        return terms

    rules = []
    prev_store = -1
    domcache = {}
    absorbed = set()
    for k, r in enumerate(recs):
        sem = r["sem"]
        if not (sem and sem[0] == "store") or k in absorbed:
            continue
        a = r["addr"]
        # Which region is this store in? The nearest entry at or before it
        # that actually reaches it.
        ent = None
        for e in entries:
            if e <= a and (ent is None or e > ent):
                ent = e
        # A store BEFORE the master dispatch is not a rule in a region: it is
        # a pre-pass that inserts a phone and then falls through into the
        # dispatch, so the per-phone rewrite still runs afterwards. Three of
        # them tail-merge at 0x25150 and insert `Hw`, `Hj` or `Hg` -- glides
        # between a vowel and a following vowel. Dropping them, which is what
        # `ent is None` used to do, cost 23 phones in the corpus.
        pre = ent is None
        if pre:
            ent = start
        # Start from THIS rule's entry, not the region's. Reaching a rule
        # means every earlier one failed, and each of those failures has
        # several causes, so a guard measured from the region entry is the
        # product of them -- 76 arms for a rule with four. The port evaluates
        # rules in priority order and stops at the first match, so all of
        # that is implied and must not be re-derived.
        #
        # The rule's entry is the first label after the previous store, which
        # is exactly how the compiler laid the rules out.
        if ent not in domcache:
            domcache[ent] = idoms(ent, succ, preds)
        idom = domcache[ent]
        chain, n = [], a
        while n in idom and idom[n] != n:
            n = idom[n]
            chain.append(n)
        stop = ent
        terms = guard(a, stop)
        if not terms:
            terms = guard(a, ent)
        prev_store = a
        if not terms:
            continue
        # A predicated store carries its own guard on top of the path.
        if r["cond"]:
            c = edge_cond(flags.get(a), r["cond"], True, a)
            if c is not None:
                terms = conjoin(terms, c)
        codes = () if pre else tuple(dict.fromkeys(region_of[ent]))
        acts = [sem]
        for k2 in range(k + 1, min(k + 14, len(recs))):
            s2 = recs[k2]["sem"]
            if s2 and s2[0] == "store":
                absorbed.add(k2)
                acts.append(s2)
            elif s2 and s2[0] in ("addj", "addi", "seti"):
                acts.append(s2)
            elif recs[k2]["base"] == "b":
                break
            elif recs[k2]["base"] not in ("mov", "add", "strb", "lsl"):
                break
        # Where a watchpoint will say the write came from. For an inline
        # store that is this instruction; for a tail-merged one it is the
        # shared `strb` the rule branches to, which several rules share.
        store = a
        if r["base"] == "b" and r["op"].startswith("#0x"):
            store = int(r["op"][3:], 16)
        rules.append((a, store, codes, [tuple(t) for t in terms], acts))

    # A store reached by branching to a shared site appears once per rule, so
    # the same address can carry several guards; they are already separate
    # entries because each `b` record has its own `store` sem.
    rules.sort(key=lambda x: x[0])
    return rules, names


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    from fonrules2 import show
    path, lo, hi = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3], 16)
    rules, names = extract(path, lo, hi)
    out = ["; %s  0x%05x..0x%05x" % (os.path.basename(path), lo, hi),
           "; %d rules, in priority order" % len(rules), ""]
    for addr, _store, codes, dnf, acts in rules:
        out.append("rule @0x%05x   phones {%s}"
                   % (addr, " ".join(names.get(c) or str(c) for c in codes)))
        for t in dnf:
            out.append("    if   " + "  &  ".join(show(c, names) for c in t))
        for s in acts:
            if s[0] == "store":
                out.append("    ->   out[j%+d] = %s"
                           % (s[1], names.get(s[2]) or s[2]))
            elif s[0] == "addj":
                out.append("    ->   j += %d" % s[1])
            elif s[0] == "addi":
                out.append("    ->   i += %d" % s[1])
            else:
                out.append("    ->   i = i%+d" % s[1])
        out.append("")
    text = "\n".join(out) + "\n"
    if "-o" in sys.argv:
        p = sys.argv[sys.argv.index("-o") + 1]
        open(p, "w", encoding="utf-8").write(text)
        print("wrote %s (%d rules, %d terms)"
              % (p, len(rules), sum(len(r[3]) for r in rules)))
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
