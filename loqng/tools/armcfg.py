#!/usr/bin/env python3
"""The code a function can actually execute, by recursive descent.

`reach.py` sizes a function as "up to the next call target", which is wrong
whenever a function contains a `bl` target of its own or is followed by a
literal pool: it put `sub_4bd38` at 824 bytes and hid three of its callees.
Following branches from the entry instead gives exactly the instructions a
translation has to cover, and never decodes a pool word as code.

    reach(data, secs, entry) -> Func(entry, ins, calls, tails, tables, indirect)
"""
import re
from collections import namedtuple

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

from armdis import vaddr_to_file

Func = namedtuple("Func", "entry ins calls tables indirect")

COND = ("eq", "ne", "hs", "lo", "cs", "cc", "mi", "pl", "vs", "vc", "hi",
        "ls", "ge", "lt", "gt", "le")

_md = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def cond_of(mn, base):
    rest = mn[len(base):]
    if rest.startswith("s") and rest[1:] in COND + ("",):
        rest = rest[1:]
    return rest if rest in COND else ""


def one(data, secs, a):
    f = vaddr_to_file(secs, a)
    if f is None:
        return None
    for x in _md.disasm(data[f:f + 4], a, 1):
        return x
    return None


def reach(data, secs, entry):
    ins, calls, tables, indirect = {}, set(), {}, []
    work = [entry]
    while work:
        a = work.pop()
        while a not in ins:
            x = one(data, secs, a)
            if x is None:
                raise ValueError("undecodable word at 0x%x (from 0x%x)"
                                 % (a, entry))
            ins[a] = x
            mn, op = x.mnemonic, x.op_str
            nxt = a + 4

            if mn == "bl" or (mn.startswith("bl") and mn[2:] in COND):
                calls.add(int(op.lstrip("#"), 0))
                a = nxt
                continue
            if mn == "b" or (mn[0] == "b" and mn[1:] in COND):
                work.append(int(op.lstrip("#"), 0))
                if mn == "b":
                    break
                a = nxt
                continue
            if mn.startswith(("bx", "blx")):
                if op != "lr":
                    indirect.append(x)
                if mn in ("bx", "blx") and op == "lr":
                    break
                if mn.startswith("bx") and cond_of(mn, "bx") == "":
                    break
                a = nxt
                continue
            if mn.startswith(("pop", "ldm")) and "pc" in op:
                if mn in ("pop", "ldm", "ldmia", "ldmib", "ldmda", "ldmdb"):
                    break
                a = nxt
                continue
            if re.match(r"^pc, ", op):
                m = re.match(r"^pc, pc, (\w+), lsl #2$", op)
                if mn.startswith("add") and m:
                    # A jump table: entries follow `pc+8`, bounded by the
                    # nearest preceding `cmp <reg>, #n`.
                    n = None
                    for back in range(1, 6):
                        y = ins.get(a - 4 * back) or one(data, secs, a - 4 * back)
                        mm = re.match(r"^%s, #(\w+)$" % m.group(1), y.op_str)
                        if y.mnemonic == "cmp" and mm:
                            n = int(mm.group(1), 0)
                            break
                    if n is None:
                        raise ValueError("unbounded jump table at 0x%x" % a)
                    tables[a] = [a + 8 + 4 * k for k in range(n + 1)]
                    work.extend(tables[a])
                else:
                    indirect.append(x)
                prev = ins.get(a - 4)
                called = (mn == "ldr" and prev is not None
                          and prev.mnemonic == "mov" and prev.op_str == "lr, pc")
                if mn in ("add", "mov", "ldr") and not called:
                    break
                a = nxt
                continue
            a = nxt
    return Func(entry, [ins[k] for k in sorted(ins)], calls, tables, indirect)
