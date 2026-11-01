#!/usr/bin/env python3
"""Group a lifted `FonemaLargo2Stretto*` mapper into `{conditions} -> action`.

`fonrules.py` paired each string literal with the branch target that followed
it, which recovers the OR-groups but nothing else: it does not know what a
rule *does*, and its own docstring warns the multiplicities slip across basic
blocks. This works on `fonlift.lift()` instead, so every condition is already
symbolised, and it tracks which conditions are still live.

**Why a linear scan is sound here.** The compiler laid the rules out in source
order, and every rule has the same shape: a chain of tests that all branch to
one shared failure label -- the next rule's entry -- followed by the action.
Walking forward and dropping a condition when its failure label is reached
reproduces the conjunction without a dataflow pass.

Three idioms carry the conditions:

```text
AND-chain    cmp / b<cc> FAIL           every test shares FAIL
OR-group     strcmp / beq HIT   x N     every alternative shares HIT,
             strcmp / bne FAIL          the last one closes the group
predication  cmp / addne / movne / strbne / bne JOIN
```

The third is why an earlier version of this tool reported rules with no
conditions at all: the guard is the instruction's own condition code and
there is no branch to hang it on.

Rules print in address order, which is priority order -- the first match wins
and jumps to the stage join.

Usage:  fonrules2.py <file.so> <start_hex> <end_hex> [-o out.txt]
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fonlift import lift, phon, FEAT

CMP = ("cmpcode", "cmpcodes", "cmprange", "cmpword", "cmpelem", "cmpi",
       "cmpnull", "feattst", "featall")

# The relation a branch condition asserts about `cmp x, #n`, and its negation.
REL = {"eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">=",
       "ls": "<=", "hi": ">", "cs": ">=", "hs": ">=", "cc": "<", "lo": "<"}
NOTREL = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", "<=": ">", ">": "<="}


# `ls` is the true arm of a range test, `eq` of everything else.
def polarity(sem, cond):
    if sem[0] == "cmprange":
        return cond in ("ls", "lo", "cc", "eq")
    return cond == "eq"


def positive(c):
    """Is this condition an assertion rather than an earlier rule's negation?

    Only assertions can make up an OR-group; a shared failure label collects
    negations, and merging those invents a condition.
    """
    k = c[0]
    if k in ("code", "codes", "word", "elem"):
        return c[3] is True
    if k in ("feat", "featall", "unknown", "cmpnull"):
        return c[2] is True
    if k == "str":
        return c[5] is True
    if k == "idx":
        return c[1] != "!="
    if k == "any":
        return True
    return False


def cfg(recs, end):
    """addr -> [successor addrs], over single instructions.

    Jump tables (`addls pc, pc, r3, lsl #2`) are followed by a run of `b`
    entries; every one of them is a successor of the dispatch, not just the
    first, or the post-dominator comes out far too early.
    """
    addrs = [r["addr"] for r in recs]
    known = set(addrs)
    succ = {}
    for k, r in enumerate(recs):
        nxt = addrs[k + 1] if k + 1 < len(recs) else None
        s = []
        if r["base"] == "b" and r["op"].startswith("#0x"):
            t = int(r["op"][3:], 16)
            s = [t, nxt] if r["cond"] else [t]
        elif r["mn"].startswith("pop") or r["op"].startswith("pc, pc"):
            if r["op"].startswith("pc, pc"):
                s = [nxt]
                for k2 in range(k + 1, len(recs)):
                    if recs[k2]["base"] != "b" or recs[k2]["cond"]:
                        break
                    s.append(int(recs[k2]["op"][3:], 16))
        else:
            s = [nxt]
        succ[r["addr"]] = [x for x in s if x is not None and x in known]
    return addrs, succ


def postdom(addrs, succ):
    """addr -> immediate post-dominator, by Cooper-Harvey-Kennedy on the
    reversed CFG. A node with no successors is an exit."""
    preds = {a: [] for a in addrs}
    for a, ss in succ.items():
        for s in ss:
            preds[s].append(a)
    EXIT = -1
    rsucc = dict(preds)                      # successors in the reversed CFG
    rsucc[EXIT] = [a for a in addrs if not succ[a]]

    order, seen, stack = [], {EXIT}, [(EXIT, iter(rsucc.get(EXIT, [])))]
    while stack:
        n, it = stack[-1]
        nxt = next(it, None)
        if nxt is None:
            order.append(n)
            stack.pop()
        elif nxt not in seen:
            seen.add(nxt)
            stack.append((nxt, iter(rsucc.get(nxt, []))))
    rpo = list(reversed(order))
    pos = {n: i for i, n in enumerate(rpo)}

    idom = {EXIT: EXIT}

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
            if n == EXIT:
                continue
            new = None
            for p in (succ.get(n, []) if n != EXIT else []):
                if p in idom:
                    new = p if new is None else inter(p, new)
            if not succ.get(n) and EXIT in idom:
                new = EXIT if new is None else inter(EXIT, new)
            if new is not None and idom.get(n) != new:
                idom[n] = new
                changed = True
    return idom


def cond_true(sem, want):
    if sem[0] == "unknown":
        return ("unknown", sem[1], want)
    if sem[0] == "call":
        _c, fn, subj, lit, n = sem
        return ("str", fn, subj, [lit], n, want)
    if sem[0] == "cmpcodes":
        return ("codes", sem[1], sem[2], want)
    if sem[0] == "cmprange":
        return ("codes", sem[1], tuple(range(sem[2], sem[3] + 1)), want)
    if sem[0] == "cmpelem":
        return ("elem", sem[1], sem[2], want)
    if sem[0] == "cmpnull":
        return ("cmpnull", sem[1], want)
    if sem[0] == "cmpcode":
        return ("code", sem[1], sem[2], want)
    if sem[0] == "cmpword":
        return ("word", sem[1], sem[2], want)
    if sem[0] == "feattst":
        # Z is set when the masked bits are CLEAR: `beq` is the negative arm.
        return ("feat", sem[1], not want, sem[2])
    return ("featall", sem[1], want, sem[2])


def show(c, names):
    if c[0] == "unknown":
        return "UNREAD guard, the `cmp` at 0x%05x  (%s)" % (
            c[1], "taken" if c[2] else "not taken")
    if c[0] == "code":
        _k, idx, v, want = c
        return "ph[i%+d] %s %s" % (idx, "==" if want else "!=",
                                   phon(names, v) or v)
    if c[0] == "elem":
        return "elem[pos].+0x%x %s %d" % (c[1], "==" if c[3] else "!=", c[2])
    if c[0] == "idx":
        return "i %s %d" % (c[1], c[2])
    if c[0] == "cmpnull":
        return "%s is %s" % (c[1], "absent" if c[2] else "present")
    if c[0] == "all":
        return "all of [ %s ]" % " & ".join(show(x, names) for x in c[1])
    if c[0] == "any":
        return "any of [ %s ]" % " | ".join(show(x, names) for x in c[1])
    if c[0] == "codes":
        _k, idx, codes, want = c
        ref = "ph[i]" if idx == 0 else "ph[i%+d]" % idx
        if len(codes) == 1:
            return "%s %s %s" % (ref, "==" if want else "!=",
                                 phon(names, codes[0]) or codes[0])
        return "%s %sin {%s}" % (ref, "" if want else "not ",
                                 " ".join(phon(names, x) or str(x) for x in codes))
    if c[0] == "word":
        _k, a, b, want = c
        return "ph[i%+d].word %s ph[i%+d].word" % (a, "==" if want else "!=", b)
    if c[0] == "feat":
        _k, mask, want, idx = c
        who = "ph[?]" if idx is None else "ph[i%+d]" % idx
        return "%s %s %s" % (who, "is" if want else "is not",
                             FEAT.get(mask, "0x%x" % mask))
    if c[0] == "featall":
        _k, mask, want, idx = c
        who = "ph[?]" if idx is None else "ph[i%+d]" % idx
        bits = " ".join(FEAT.get(1 << b, "bit%d" % b)
                        for b in range(32) if mask >> b & 1)
        return "%s %s {%s}" % (who, "is all of" if want else "is not all of", bits)
    if c[0] == "str":
        _k, fn, subj, alts, n, want = c
        # `strncmp` against a suffix pointer is a suffix test; against the
        # word itself it is a PREFIX test, and printing both as `==` conflated
        # eight rules with whole-word matches.
        if fn == "strstr":
            op = "contains"
        elif fn == "strncmp" and not subj.startswith("word["):
            op = "starts with"
        else:
            op = "=="
        if len(alts) == 1:
            return "%s %s%s %r" % (subj, "" if want else "not ", op, alts[0])
        return "%s %s%s {%s}" % (subj, "" if want else "not ",
                                 "in" if op == "==" else op + " one of",
                                 ", ".join(repr(x) for x in alts))
    return repr(c)


def extract(path, start, end):
    recs, _labels, names, _sl, _pool = lift(path, start, end)
    addrs, succ = cfg(recs, end)
    ipdom = postdom(addrs, succ)
    npred = {a: 0 for a in addrs}
    for ss in succ.values():
        for s in ss:
            npred[s] += 1

    # Region starts from every jump table: entering a new phoneme's region
    # invalidates everything the previous region established.
    starts = set()
    for r in recs:
        if r["sem"] and r["sem"][0] == "table":
            tg = r["sem"][3]
            byt = {}
            for n, t in enumerate(tg):
                byt.setdefault(t, []).append(n)
            dflt = max(byt, key=lambda t: len(byt[t]))
            starts.update(t for t in byt if t != dflt)

    def record(target, cond, exp, live):
        """Note that a branch to `target` asserts `cond`.

        The live conjunction is snapshotted the first time, so that on arrival
        the conditions added *since* -- which hold only on the fallthrough arm
        -- can be separated out. Without that they are ANDed onto a rule the
        other arms reach without them, and the rule never fires.
        """
        d = disj.setdefault(target, {"c": [], "base": None})
        if d["base"] is None:
            d["base"] = list(live)
        d["c"].append((cond, exp))

    def arrive(target, live):
        """What the branches into `target` establish there, if anything.

        One predecessor: the condition simply holds.

        Several: an OR-group only if **every** incoming edge is a positive
        test of the same phone slot. That is the distinction that matters --
        a chain of `cmp/beq T` that skips a rule looks identical branch by
        branch, but its target is also reachable by a fallthrough that
        establishes nothing, and treating that as a disjunction invents a
        condition the original does not have.

        The closing alternative reaches `target` by falling through rather
        than branching, so its condition is the last thing pushed onto the
        live conjunction; it is taken back out and folded into the group.
        """
        d = disj.pop(target, None)
        if d is None:
            return []
        got = d["c"]
        n = npred.get(target, 0)
        if len(got) == 1 and n <= 1:
            return got
        # Every branch in must be an assertion, or this is a failure label.
        if not all(positive(c) for c, _e in got):
            return []
        if len(got) == n - 1:
            base = {id(x) for x in d["base"]}
            extra = [x for x in live if id(x) not in base]
            if not extra:
                return []
            for x in extra:
                live.remove(x)
            inner = tuple(c for c, _e in extra)
            got.append(((inner[0] if len(inner) == 1 else ("all", inner)),
                        frozenset().union(*(e for _c, e in extra))))
        elif len(got) != n:
            return []
        exp = frozenset().union(*(e for _c, e in got))
        conds = [c for c, _e in got]
        # A disjunction over one phone slot collapses to a set test; anything
        # else has to stay an explicit "any of these".
        if all(c[0] in ("code", "codes") for c in conds) and \
                len({c[1] for c in conds}) == 1 and all(c[3] for c in conds):
            vals = []
            for c in conds:
                vals.extend([c[2]] if c[0] == "code" else list(c[2]))
            return [(("codes", conds[0][1], tuple(dict.fromkeys(vals)), True), exp)]
        return [(("any", tuple(conds)), exp)]

    pending = []        # [(cond, {expiry addrs})] -- live conjunction
    disj = {}           # target -> [(cond, expiry)] branching there
    deferred = {}       # addr -> [(cond, fail_addr)] pushed on arrival
    group = []          # OR-group alternatives so far: (fn, subj, lit, n, hit)
    last = None         # comparison awaiting its branch
    lastcmp = None      # comparison still governing predicated instructions
    rules = []
    absorbed = set()

    for k, r in enumerate(recs):
        a, sem, cond, base = r["addr"], r["sem"], r["cond"], r["base"]

        if a in starts:
            pending = []
            last, lastcmp, group = None, None, []
            disj.clear()
        pending = [(c, f) for (c, f) in pending if a not in f]
        pending.extend(deferred.pop(a, []))
        pending.extend(arrive(a, pending))

        if sem and sem[0] == "table":
            # The master dispatch: `switch (ph[i].code)`, one region per
            # phoneme. Without this every rule below reads as unconditional.
            _t, kk, bias, tgts = sem
            groups_by_t = {}
            for n, t in enumerate(tgts):
                groups_by_t.setdefault(t, []).append(bias + n)
            default = max(groups_by_t, key=lambda t: len(groups_by_t[t]))
            join = ipdom.get(a)
            regions = sorted(t for t in groups_by_t if t != default)
            for n, t in enumerate(regions):
                # A region runs until the next region starts; without that
                # bound the first region's phoneme tags every later rule.
                exp = set(regions[n + 1:n + 2])
                if join is not None:
                    exp.add(join)
                deferred.setdefault(t, []).append(
                    (("codes", kk, tuple(groups_by_t[t]), True), frozenset(exp)))
            last, lastcmp = None, None
            continue

        if sem and sem[0] in CMP:
            # `cmp rX,#A` / `cmpne rX,#B` is one test: rX is A or B.
            if (cond == "ne" and sem[0] == "cmpcode" and lastcmp
                    and lastcmp[0] in ("cmpcode", "cmpcodes")
                    and lastcmp[1] == sem[1]):
                had = (lastcmp[2],) if lastcmp[0] == "cmpcode" else lastcmp[2]
                sem = ("cmpcodes", sem[1], tuple(had) + (sem[2],))
            last, lastcmp = sem, sem
            continue
        # `cmp r0, #0` right after a string call is that call's result, not an
        # unreadable comparison.
        if base == "cmp" and r["op"] == "r0, #0" and last and last[0] == "call":
            lastcmp = last
            continue
        # A comparison this tool cannot read still clobbers the flags. Leaving
        # `lastcmp` alone would hang the *previous* comparison on the next
        # predicated store, which is worse than admitting the gap.
        if base in ("cmp", "tst", "cmn", "teq") and sem is None:
            last, lastcmp = None, ("unknown", a)
            continue
        if sem and sem[0] == "call":
            last = sem
            continue

        if sem and sem[0] == "store" and k not in absorbed:
            conds = list(pending)
            if cond and lastcmp is not None:
                conds.append((cond_true(lastcmp, polarity(lastcmp, cond)),
                              frozenset()))
            # Steps stay in program order: an expansion writes out[j], bumps
            # j, then writes out[j] again, so collecting stores and advances
            # into separate lists reorders the output.
            act = [sem]
            for k2 in range(k + 1, min(k + 14, len(recs))):
                s2 = recs[k2]["sem"]
                if s2 and s2[0] == "store":
                    act.append(s2)
                    absorbed.add(k2)
                elif s2 and s2[0] in ("addj", "addi", "seti"):
                    act.append(s2)
                elif recs[k2]["base"] == "b":
                    break
                elif recs[k2]["base"] not in ("mov", "add", "strb", "lsl"):
                    break
            rules.append((a, conds, act))
            continue

        if base == "b" and cond and r["op"].startswith("#0x"):
            target = int(r["op"][3:], 16)
            fall = recs[k + 1]["addr"] if k + 1 < len(recs) else end

            if last is not None and last[0] == "call":
                _c, fn, subj, lit, n = last
                if fn == "strstr":
                    # strstr returns NULL when absent, so `beq` is the
                    # not-found arm -- the opposite sense to strcmp.
                    join = ipdom.get(a)
                    jset = frozenset([join]) if join is not None else frozenset()
                    pending.append((("str", fn, subj, [lit], n, cond == "eq"),
                                    jset | frozenset([target])))
                    last = None
                    continue
                if cond == "eq":
                    group.append((fn, subj, lit, n, target))
                    last = None
                    continue
                alts = [g[2] for g in group if g[4] == fall] + [lit]
                group = [g for g in group if g[4] != fall]
                join = ipdom.get(a)
                exp = frozenset(x for x in (target, join) if x is not None)
                pending.append((("str", fn, subj, alts, n, True), exp))
                last = None
                continue

            # An index test carries a relation, not just a polarity.
            if last is not None and last[0] == "cmpi" and cond in REL:
                join = ipdom.get(a)
                jset = frozenset([join]) if join is not None else frozenset()
                rel = REL[cond]
                pending.append((("idx", NOTREL[rel], last[1]),
                                jset | frozenset([target])))
                record(target, ("idx", rel, last[1]), jset, pending)
                last = None
                continue

            ok = cond in ("eq", "ne") or (
                last is not None and last[0] == "cmprange" and cond in ("ls", "hi"))
            if last is not None and ok:
                want = polarity(last, cond)
                join = ipdom.get(a)
                jset = frozenset([join]) if join is not None else frozenset()
                pending.append((cond_true(last, not want),
                                jset | frozenset([target])))
                # Everything that branches TO `target` is collected and
                # resolved on arrival. A target with one predecessor is a
                # plain arm; one with several is either an OR-group over
                # phoneme codes -- `cmp/beq T` repeated, which is how the
                # `Dh` and `h` regions are written -- or a shared failure
                # label, where the incoming conditions contradict each other
                # and none of them holds. `arrive()` tells them apart.
                record(target, cond_true(last, want), jset, pending)
            last = None
            continue

        # A group whose alternatives all jump to HIT and whose fallthrough is
        # the failure path: the condition belongs to the block at HIT.
        if group and base not in ("mov", "ldr", "ldrb", "bl", "cmp", "add", "sub"):
            hits = {}
            for fn, subj, lit, n, hit in group:
                hits.setdefault(hit, []).append((fn, subj, lit, n))
            for hit, alts in hits.items():
                fn, subj, _l, n = alts[0]
                join = ipdom.get(hit)
                exp = frozenset([join]) if join is not None else frozenset()
                deferred.setdefault(hit, []).append(
                    (("str", fn, subj, [x[2] for x in alts], n, True), exp))
            group = []

    return rules, names


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    if len(args) < 3:
        print(__doc__)
        return 2
    path, start, end = args[0], int(args[1], 16), int(args[2], 16)
    outpath = sys.argv[sys.argv.index("-o") + 1] if "-o" in sys.argv else None

    full = "--full" in sys.argv
    rules, names = extract(path, start, end)
    lines = ["; %s  0x%05x..0x%05x" % (os.path.basename(path), start, end),
             "; %d rules, in priority order -- the first match wins, so every"
             % len(rules),
             "; earlier rule's negation is implied and is not repeated here.",
             "; `context:` is the enclosing test a whole run of rules sits under.",
             ""]
    for r, (addr, conds, act) in enumerate(rules):
        nxt = rules[r + 1][0] if r + 1 < len(rules) else end
        own, ctx = [], []
        for c, exp in conds:
            if not exp:                     # from predication: always local
                own.append(c)
                continue
            near = min((e for e in exp if e >= addr), default=None)
            (own if near is not None and near <= nxt else ctx).append(c)
        lines.append("rule @0x%05x" % addr)
        for c in ctx:
            if not full and not positive(c):
                continue        # an earlier rule's negation; implied by order
            lines.append("    context: %s" % show(c, names))
        for c in own:
            lines.append("    if  %s" % show(c, names))
        for s in act:
            if s[0] == "store":
                lines.append("    ->  out[j%+d] = %s"
                             % (s[1], phon(names, s[2]) or s[2]))
            elif s[0] == "addj":
                lines.append("    ->  j += %d" % s[1])
            elif s[0] == "addi":
                lines.append("    ->  i += %d" % s[1])
            else:
                lines.append("    ->  i = i%+d  (consumes %d broad phones)"
                             % (s[1], s[1]))
        lines.append("")
    text = "\n".join(lines) + "\n"
    if outpath:
        open(outpath, "w", encoding="utf-8").write(text)
        print("wrote %s (%d rules)" % (outpath, len(rules)))
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
