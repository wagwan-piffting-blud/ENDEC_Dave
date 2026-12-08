#!/usr/bin/env python3
"""Translate a tree of ARM functions, instruction for instruction, into Rust.

The general form of `fonxlate.py`. That one handles a single leaf function;
this handles a root and everything it calls, where each function becomes

    pub fn f_XXXXX(c: &mut Cpu, m: &mut Mem, h: &mut dyn Host)

over the shared register file in `c`, so a `bl` is a Rust call and a return is
a Rust `return` -- the calling convention needs no modelling, because the
callee sees exactly the registers and stack the ARM callee would. Imports go
to `xrt` (`memcpy`, `memset`, ...) or to the `Host`; so does an indirect call.

Every function reached is found by `armcfg.reach` (recursive descent), so the
translation covers exactly the executable code and never a literal pool.

Usage:
    armxlate.py <file.so> <out.rs> <root_hex>[=name] [<root_hex>[=name] ...]

Writes <out.rs> and <out>_image.rs (the module data the code can read).
"""
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from armdis import sections, vaddr_to_file, word_at
from armcfg import reach
from armsurvey import plt_names
from fonemap import relocations

REG = {"r%d" % k: k for k in range(13)}
REG.update({"sb": 9, "sl": 10, "fp": 11, "ip": 12, "sp": 13, "lr": 14,
            "pc": 15})

COND = {
    "eq": "c.f.z", "ne": "!c.f.z", "hs": "c.f.c", "cs": "c.f.c",
    "lo": "!c.f.c", "cc": "!c.f.c", "mi": "c.f.n", "pl": "!c.f.n",
    "vs": "c.f.v", "vc": "!c.f.v", "hi": "(c.f.c && !c.f.z)",
    "ls": "(!c.f.c || c.f.z)", "ge": "(c.f.n == c.f.v)",
    "lt": "(c.f.n != c.f.v)", "gt": "(!c.f.z && c.f.n == c.f.v)",
    "le": "(c.f.z || c.f.n != c.f.v)",
}

BASES = ("umull", "smull", "ldrsh", "ldrsb", "ldmib", "ldmia", "ldmda",
         "ldmdb", "stmib", "stmia", "stmda", "stmdb", "ldrh", "ldrb", "strh",
         "strb", "push", "pop", "ldm", "stm", "mla", "mul", "mvn", "orr",
         "eor", "bic", "and", "add", "adc", "sub", "sbc", "rsb", "rsc", "cmp",
         "cmn", "tst", "teq", "mov", "lsl", "lsr", "asr", "ror", "ldr", "str",
         "svc")

ARITH = ("add", "adc", "sub", "sbc", "rsb", "rsc")
LOGIC = ("and", "orr", "eor", "bic", "mov", "mvn", "lsl", "lsr", "asr", "ror")

# Only these take the `s` suffix. Without this restriction `ldrhs` -- a load
# predicated on HS -- parses as `ldrh` plus `s`, which turns a conditional
# word load into an unconditional halfword load. It reads the wrong width,
# ignores the condition, and the damage surfaces far away as a bad pointer.
SETS_FLAGS = ARITH + LOGIC + ("mul", "mla", "umull", "smull")

# Imports `xrt` implements natively; everything else goes to the `Host`.
NATIVE = ("memcpy", "memmove", "memset", "strlen", "strcmp", "strncmp",
          "strstr", "strcpy", "strncpy")


class Unsupported(Exception):
    pass


def is_call_preamble(prev):
    """Is `prev` the `mov lr, pc` that turns the next pc write into a call?

    It carries the same condition as the transfer it precedes, so
    `movne lr, pc` / `movne pc, r3` is a conditional call, not a tail call.
    """
    return (prev is not None and prev.op_str == "lr, pc"
            and split(prev.mnemonic)[0] == "mov")


# FPA11 shows up as generic coprocessor ops. `L` may sit either side of the
# condition depending on capstone's spelling, and the real operands are read
# out of the instruction word, so only the class is taken from the mnemonic.
COPROC = ("cdp", "ldc", "stc", "mcr", "mrc")


def split(mn):
    """(base, set_flags, cond)."""
    for b in COPROC:
        if mn.startswith(b):
            rest = mn[len(b):]
            for cand in (rest, rest[1:] if rest.startswith("l") else None,
                         rest[:-1] if rest.endswith("l") else None):
                if cand is not None and (cand == "" or cand in COND):
                    return b, False, cand
            raise Unsupported(mn)
    if mn[0] == "b" and (mn == "b" or mn[1:] in COND):
        return "b", False, mn[1:]
    if mn.startswith("bl") and (mn == "bl" or mn[2:] in COND):
        return "bl", False, mn[2:]
    if mn.startswith("bx"):
        return "bx", False, mn[2:]
    for b in BASES:
        if mn.startswith(b):
            rest = mn[len(b):]
            s = False
            if b in SETS_FLAGS and rest.startswith("s") \
                    and (rest[1:] in COND or rest == "s"):
                s, rest = True, rest[1:]
            if rest and rest not in COND:
                continue
            return b, s, rest
    raise Unsupported(mn)


def operands(op):
    out, depth, cur = [], 0, ""
    for ch in op:
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def num(t):
    return int(t.lstrip("#"), 0)


def hexu(v):
    return "0x%x_u32" % (v & 0xFFFFFFFF)


class Fn:
    """Translation of one instruction at a time, for one function."""

    def __init__(self, data, secs, plt, known, entries=(), resolve=None):
        self.data, self.secs, self.plt, self.known = data, secs, plt, known
        # Function entries, so a `b` to one is emitted as a tail call rather
        # than pulling that function's body into this one. Without it a whole
        # module collapses into a few enormous functions.
        self.entries = set(entries)
        # name -> Rust call, for imports resolved to another engine module.
        self.resolve = resolve or (lambda name: None)
        # Load address. Addresses in the listing are already rebased, so a
        # literal pool read has to come back to a file offset.
        self.base = 0
        self.fmt = "f_%05x"
        # The instruction before the one being translated, which is what
        # distinguishes an indirect call from an indirect tail call.
        self.prev = None

    def callee(self, t):
        return (self.fmt + "(c, m, h);") % t

    def plt_call(self, t):
        """Statements for a call through a PLT stub.

        An import another engine module defines becomes a direct call to that
        module's translated function; the rest go to the runtime.
        """
        name = self.plt[t]
        fixed = self.resolve(name)
        if fixed is not None:
            return [fixed]
        if name in NATIVE:
            return ["xrt::%s(c, m);" % name]
        return ['h.import("%s", c, m);' % name]

    def reg(self, t, a):
        k = REG[t]
        return hexu(a + 8) if k == 15 else "c.r[%d]" % k

    def dst(self, t, a):
        k = REG[t]
        if k == 15:
            raise Unsupported("write to pc at %x" % a)
        return "c.r[%d]" % k

    def shift(self, e, kind, k):
        """(value, carry-out) of `e <kind> #k`; carry None = unchanged."""
        if kind == "lsl":
            if k == 0:
                return e, None
            return "(%s << %d)" % (e, k), "((%s >> %d) & 1 != 0)" % (e, 32 - k)
        if kind == "lsr":
            if k == 32:
                return "0u32", "(%s >> 31 != 0)" % e
            return "(%s >> %d)" % (e, k), "((%s >> %d) & 1 != 0)" % (e, k - 1)
        if kind == "asr":
            if k == 32:
                return ("((%s as i32) >> 31) as u32" % e,
                        "(%s >> 31 != 0)" % e)
            return ("(((%s as i32) >> %d) as u32)" % (e, k),
                    "((%s >> %d) & 1 != 0)" % (e, k - 1))
        if kind == "ror":
            return ("%s.rotate_right(%d)" % (e, k),
                    "((%s >> %d) & 1 != 0)" % (e, k - 1))
        raise Unsupported("shift %s" % kind)

    def op2(self, parts, a, raw):
        """Operand 2 as (value, carry-out or None)."""
        if parts[0].startswith("#"):
            v = num(parts[0]) & 0xFFFFFFFF
            carry = None
            if (raw >> 25) & 1 and (raw >> 8) & 0xF:
                carry = "true" if v >> 31 else "false"
            return hexu(v), carry
        e = self.reg(parts[0], a)
        if len(parts) == 1:
            return e, None
        m = re.match(r"^(lsl|lsr|asr|ror) #(\w+)$", parts[1])
        if m:
            return self.shift(e, m.group(1), num(m.group(2)))
        m = re.match(r"^(lsl|lsr|asr|ror) (\w+)$", parts[1])
        if m and m.group(2) in REG:
            # Shift by a register: the amount is only known at run time, so
            # the value and the carry both come from one helper. It is pure,
            # so naming it twice costs nothing but a repeated call.
            k = ("lsl", "lsr", "asr", "ror").index(m.group(1))
            call = "xrt::shift_reg(%d, %s, %s, c.f.c)" \
                % (k, e, self.reg(m.group(2), a))
            return call + ".0", call + ".1"
        raise Unsupported("operand %s at %x" % (parts[1], a))

    def address(self, ops, a):
        """(effective address, writeback value or None, base register index).

        `ops` is everything after the transfer register: `[..]` or `[..]!`,
        and for post-index a further offset operand.
        """
        t = ops[0]
        wb = t.endswith("!")
        inner = operands(t.rstrip("!").strip("[]"))
        base = self.reg(inner[0], a)
        bidx = REG[inner[0]]

        def offset(parts):
            if parts[0].startswith("#"):
                d = num(parts[0])
                if d == 0:
                    return None
                return ("wrapping_sub", "0x%x" % -d) if d < 0 else \
                    ("wrapping_add", "0x%x" % d)
            neg = parts[0].startswith("-")
            r = self.reg(parts[0].lstrip("-"), a)
            if len(parts) > 1:
                m = re.match(r"^(lsl|lsr|asr|ror) #(\w+)$", parts[1])
                if not m:
                    raise Unsupported("index %s at %x" % (parts[1], a))
                r, _c = self.shift(r, m.group(1), num(m.group(2)))
            return ("wrapping_sub" if neg else "wrapping_add", r)

        if len(ops) > 1:
            # Post-index: access at base, then base += offset.
            if len(inner) != 1 or wb:
                raise Unsupported("post-index form at %x" % a)
            o = offset(ops[1:])
            return base, "%s.%s(%s)" % (base, o[0], o[1]), bidx
        if len(inner) == 1:
            return base, (base if wb else None), bidx
        o = offset(inner[1:])
        ea = base if o is None else "%s.%s(%s)" % (base, o[0], o[1])
        return ea, (ea if wb else None), bidx

    def translate(self, x):
        """(Rust statements, whether control leaves unconditionally)."""
        a, mn, op = x.address, x.mnemonic, x.op_str
        raw = struct.unpack("<I", bytes(x.bytes))[0]
        base, s, cond = split(mn)
        ops = operands(op)
        body, leaves = [], False

        if base == "b":
            t = num(ops[0])
            if t in self.entries:
                body = [self.callee(t), "return;"]
            elif t in self.plt:
                # A tail call to an import: `lr` still points at our caller,
                # so calling it and returning is exactly right. Setting `lr`
                # here would be wrong.
                body = self.plt_call(t) + ["return;"]
            else:
                body = ["pc = 0x%x;" % t, "continue;"]
            leaves = True
        elif base == "bl":
            t = num(ops[0])
            body = ["c.r[14] = 0x%x;" % (a + 4)]
            if t in self.plt:
                body += self.plt_call(t)
            elif t in self.known:
                body.append(self.callee(t))
            else:
                raise Unsupported("call to untranslated 0x%x at %x" % (t, a))
        elif base == "bx":
            if ops[0] != "lr":
                raise Unsupported("bx %s at %x" % (ops[0], a))
            body = ["return;"]
            leaves = True
        elif base == "svc":
            body = ['panic!("svc {:#x} at 0x%05x (a divide by zero?)", %s);'
                    % (a, hexu(num(ops[0])))]
        elif base in ("cmp", "cmn", "tst", "teq"):
            lhs = self.reg(ops[0], a)
            rhs, carry = self.op2(ops[1:], a, raw)
            if base == "cmp":
                body = ["c.f = Flags::sub(%s, %s).1;" % (lhs, rhs)]
            elif base == "cmn":
                body = ["c.f = Flags::add(%s, %s).1;" % (lhs, rhs)]
            else:
                o = "&" if base == "tst" else "^"
                body = ["c.f = c.f.logic(%s %s %s, %s);"
                        % (lhs, o, rhs, carry or "c.f.c")]
        elif base in ("mov", "mvn", "lsl", "lsr", "asr", "ror"):
            if base in ("lsl", "lsr", "asr", "ror"):
                parts = [ops[1], "%s %s" % (base, ops[2])]
            else:
                parts = ops[1:]
            if REG[ops[0]] == 15:
                if base == "mov" and ops[1] == "lr":
                    body, leaves = ["return;"], True
                elif base == "mov" and ops[1] in REG:
                    # `mov{cond} lr, pc` first makes this a call; on its own
                    # it is a tail call, where `lr` still points at our own
                    # caller, so dispatching and returning is exactly it.
                    body = ["h.indirect(%s, c, m);" % self.reg(ops[1], a)]
                    if not is_call_preamble(self.prev):
                        body.append("return;")
                        leaves = True
                else:
                    raise Unsupported("mov pc, %s at %x" % (ops[1], a))
            else:
                v, carry = self.op2(parts, a, raw)
                if base == "mvn":
                    v = "!%s" % v
                d = self.dst(ops[0], a)
                if s:
                    body = ["{ let v = %s; c.f = c.f.logic(v, %s); %s = v; }"
                            % (v, carry or "c.f.c", d)]
                else:
                    body = ["%s = %s;" % (d, v)]
        elif base in ARITH + ("and", "orr", "eor", "bic"):
            if REG[ops[0]] == 15:
                m = re.match(r"^pc, pc, (\w+), lsl #2$", op)
                if not (base == "add" and m):
                    raise Unsupported("write to pc at %x" % a)
                body = ["pc = %s.wrapping_add(%s << 2);"
                        % (hexu(a + 8), self.reg(m.group(1), a)), "continue;"]
                leaves = True
            else:
                lhs = self.reg(ops[1], a)
                rhs, carry = self.op2(ops[2:], a, raw)
                d = self.dst(ops[0], a)
                if base in ARITH:
                    x_, y_ = (rhs, lhs) if base in ("rsb", "rsc") else (lhs, rhs)
                    fn = {"add": "add", "sub": "sub", "rsb": "sub",
                          "adc": "adc", "sbc": "sbc", "rsc": "sbc"}[base]
                    if fn in ("adc", "sbc"):
                        expr = "Flags::%s(%s, %s, c.f.c)" % (fn, x_, y_)
                    else:
                        expr = "Flags::%s(%s, %s)" % (fn, x_, y_)
                    if s:
                        body = ["{ let (v, g) = %s; c.f = g; %s = v; }"
                                % (expr, d)]
                    else:
                        body = ["%s = %s.0;" % (d, expr)]
                else:
                    v = {"and": "%s & %s", "orr": "%s | %s",
                         "eor": "%s ^ %s", "bic": "%s & !%s"}[base] % (lhs, rhs)
                    if s:
                        body = ["{ let v = %s; c.f = c.f.logic(v, %s); %s = v; }"
                                % (v, carry or "c.f.c", d)]
                    else:
                        body = ["%s = %s;" % (d, v)]
        elif base in ("mul", "mla"):
            v = "%s.wrapping_mul(%s)" % (self.reg(ops[1], a), self.reg(ops[2], a))
            if base == "mla":
                v = "%s.wrapping_add(%s)" % (v, self.reg(ops[3], a))
            d = self.dst(ops[0], a)
            if s:
                # MULS sets N and Z from the result; C is architecturally
                # unpredictable here, so it is left alone.
                body = ["{ let v = %s; c.f = c.f.logic(v, c.f.c); %s = v; }"
                        % (v, d)]
            else:
                body = ["%s = %s;" % (d, v)]
        elif base in ("umull", "smull"):
            if s:
                raise Unsupported("%ss at %x" % (base, a))
            lo, hi = self.dst(ops[0], a), self.dst(ops[1], a)
            p, q = self.reg(ops[2], a), self.reg(ops[3], a)
            if base == "umull":
                prod = "(%s as u64).wrapping_mul(%s as u64)" % (p, q)
            else:
                prod = "((%s as i32 as i64).wrapping_mul(%s as i32 as i64)) as u64" \
                    % (p, q)
            body = ["{ let p = %s; %s = p as u32; %s = (p >> 32) as u32; }"
                    % (prod, lo, hi)]
        elif base in ("ldr", "ldrb", "ldrh", "ldrsh", "ldrsb",
                      "str", "strb", "strh"):
            rt = ops[0]
            if ops[1].startswith("[pc"):
                if not base.startswith("ldr") or len(ops) > 2 \
                        or ops[1].endswith("!"):
                    raise Unsupported("pc-relative %s at %x" % (base, a))
                inner = operands(ops[1].strip("[]"))
                lit = a + 8 + (num(inner[1]) if len(inner) > 1 else 0)
                f = vaddr_to_file(self.secs, lit - self.base)
                if f is None:
                    raise Unsupported("literal outside the module at %x" % a)
                size = {"ldr": 4, "ldrh": 2, "ldrsh": 2, "ldrb": 1,
                        "ldrsb": 1}[base]
                w = int.from_bytes(self.data[f:f + size], "little")
                if base == "ldrsh" and w & 0x8000:
                    w -= 0x10000
                if base == "ldrsb" and w & 0x80:
                    w -= 0x100
                body = ["%s = %s;" % (self.dst(rt, a), hexu(w))]
            else:
                ea, wb, bidx = self.address(ops[1:], a)
                body = ["let ea = %s;" % ea]
                if base.startswith("ldr") and REG[rt] == 15:
                    # `mov lr, pc; ldr pc, [..]` is a call; the same load on
                    # its own is a tail call, so it dispatches and returns.
                    if wb is not None:
                        raise Unsupported("ldr pc with writeback at %x" % a)
                    call = is_call_preamble(self.prev)
                    body.append("h.indirect(m.r32(ea), c, m);")
                    if not call:
                        body.append("return;")
                    body = ["{"] + ["    " + b for b in body] + ["}"]
                    return self.wrap(body, cond, not call and not cond)
                if base.startswith("ldr") and wb is not None and REG[rt] == bidx:
                    raise Unsupported("load into the writeback base at %x" % a)
                load = {"ldr": "m.r32(ea)", "ldrb": "m.r8(ea) as u32",
                        "ldrh": "m.r16(ea) as u32",
                        "ldrsh": "m.r16(ea) as i16 as i32 as u32",
                        "ldrsb": "m.r8(ea) as i8 as i32 as u32"}
                store = {"str": "m.w32(ea, %s);", "strb": "m.w8(ea, %s as u8);",
                         "strh": "m.w16(ea, %s as u16);"}
                if base in load:
                    if wb is not None:
                        # The new base is computed from the old one before
                        # the load writes rt (which is not the base).
                        body = ["let ea = %s;" % ea,
                                "let nb = %s;" % wb,
                                "%s = %s;" % (self.dst(rt, a), load[base]),
                                "c.r[%d] = nb;" % bidx]
                    else:
                        body.append("%s = %s;" % (self.dst(rt, a), load[base]))
                else:
                    if wb is not None:
                        body = ["let ea = %s;" % ea,
                                "let nb = %s;" % wb,
                                store[base] % self.reg(rt, a),
                                "c.r[%d] = nb;" % bidx]
                    else:
                        body.append(store[base] % self.reg(rt, a))
                body = ["{"] + ["    " + b for b in body] + ["}"]
        elif base in ("push", "pop", "ldm", "ldmia", "ldmib", "ldmda", "ldmdb",
                      "stm", "stmia", "stmib", "stmda", "stmdb"):
            if base == "push":
                rb, wb, mode, load = "sp", True, "db", False
                regs = ops[0]
            elif base == "pop":
                rb, wb, mode, load = "sp", True, "ia", True
                regs = ops[0]
            else:
                rb = ops[0].rstrip("!")
                wb = ops[0].endswith("!")
                mode = base[3:] or "ia"
                load = base.startswith("ldm")
                regs = ops[1]
            lst = sorted(REG[r.strip()] for r in regs.strip("{}").split(","))
            n = len(lst)
            b = self.reg(rb, a)
            first = {"ia": 0, "ib": 4, "da": -4 * (n - 1), "db": -4 * n}[mode]
            step = 4 * n if mode in ("ia", "ib") else -4 * n
            body = ["let b = %s;" % b]
            ret = False
            for k, r in enumerate(lst):
                off = first + 4 * k
                ea = "b.wrapping_add(0x%x)" % (off & 0xFFFFFFFF)
                if load:
                    if r == 15:
                        ret = True
                    elif wb and r == REG[rb]:
                        raise Unsupported("ldm loads its writeback base at %x" % a)
                    else:
                        body.append("c.r[%d] = m.r32(%s);" % (r, ea))
                else:
                    body.append("m.w32(%s, c.r[%d]);" % (ea, r))
            if wb:
                body.append("c.r[%d] = b.wrapping_add(0x%x);"
                            % (REG[rb], step & 0xFFFFFFFF))
            if ret:
                body.append("return;")
                leaves = True
            body = ["{"] + ["    " + q for q in body] + ["}"]
        elif base in COPROC:
            body = self.fpa(base, raw, a)
        else:
            raise Unsupported("%s at %x" % (mn, a))
        return self.wrap(body, cond, leaves)

    def fpa(self, base, raw, a):
        """FPA11 as GCC emits it for ARM OABI; fields straight off the word.

        Mirrors `loqrs` `crates/armemu/src/fpa.rs`, which is proved against
        the ARM oracle. Doubles are word-swapped in memory (most significant
        word first) and LFM/SFM move 12 bytes per register.
        """
        cp = (raw >> 8) & 0xF
        if base in ("ldc", "stc"):
            if cp not in (1, 2):
                raise Unsupported("coprocessor %d at %x" % (cp, a))
            pre = raw & 0x0100_0000 != 0
            up = raw & 0x0080_0000 != 0
            wb = raw & 0x0020_0000 != 0
            load = raw & 0x0010_0000 != 0
            rn = (raw >> 16) & 0xF
            fd = (raw >> 12) & 7
            sel = (((raw >> 22) & 1) << 1) | ((raw >> 15) & 1)
            off = (raw & 0xFF) * 4
            # FPA constants are loaded from the literal pool with `pc` as the
            # base, and `pc` reads as the instruction address plus eight. It
            # is never a register here, so without this every floating-point
            # constant in the engine comes out as whatever is at zero.
            base = hexu(a + 8) if rn == 15 else "c.r[%d]" % rn
            out = ["let b = %s;" % base,
                   "let o = b.wrapping_%s(0x%x);"
                   % ("add" if up else "sub", off),
                   "let ea = %s;" % ("o" if pre else "b")]
            if cp == 1:
                fn = "fpa_ldf" if load else "fpa_stf"
                out.append("xrt::%s(c, m, %d, %d, ea);" % (fn, fd, sel))
            else:
                fn = "fpa_lfm" if load else "fpa_sfm"
                out.append("xrt::%s(c, m, %d, %d, ea);"
                           % (fn, fd, 4 if sel == 0 else sel))
            if (not pre or wb) and rn != 15:
                out.append("c.r[%d] = o;" % rn)
            return ["{"] + ["    " + q for q in out] + ["}"]

        if cp != 1:
            raise Unsupported("coprocessor %d at %x" % (cp, a))

        if base == "cdp":
            prec = (((raw >> 19) & 1) << 1) | ((raw >> 7) & 1)
            if prec == 3:
                raise Unsupported("bad FPA precision at %x" % a)
            fd = (raw >> 12) & 7
            fnr = (raw >> 16) & 7
            konst = (raw & 7) if raw & 8 else -1
            fm = raw & 7
            sel = (raw >> 20) & 0xF
            monadic = raw & 0x8000 != 0
            return ["xrt::fpa_do(c, %d, %d, %d, %d, %d, %s, %d);"
                    % (fd, fnr, fm, konst, sel, "true" if monadic else "false",
                       prec)]

        # mcr / mrc: transfers and comparisons.
        sel = (raw >> 20) & 0xF
        rd = (raw >> 12) & 0xF
        if sel == 0x0:
            prec = (((raw >> 19) & 1) << 1) | ((raw >> 7) & 1)
            return ["xrt::fpa_flt(c, %d, c.r[%d], %d);"
                    % ((raw >> 16) & 7, rd, prec)]
        if sel == 0x1:
            if rd == 15:
                raise Unsupported("FIX into pc at %x" % a)
            return ["c.r[%d] = xrt::fpa_fix(c, %d, %d);"
                    % (rd, raw & 7, (raw >> 5) & 3)]
        if sel == 0x2:
            return ["c.fpsr = c.r[%d];" % rd]
        if sel == 0x3:
            return ["c.r[%d] = c.fpsr;" % rd] if rd != 15 else []
        if sel in (0x4, 0x5):
            return ["c.r[%d] = 0;" % rd] if sel == 0x5 and rd != 15 else []
        if sel in (0x9, 0xB, 0xD, 0xF):
            konst = (raw & 7) if raw & 8 else -1
            return ["xrt::fpa_cmp(c, %d, %d, %d, %s);"
                    % ((raw >> 16) & 7, raw & 7, konst,
                       "true" if sel in (0xB, 0xF) else "false")]
        raise Unsupported("FPA transfer %x at %x" % (sel, a))

    def wrap(self, body, cond, leaves):
        if cond:
            return (["if %s {" % COND[cond]] + ["    " + q for q in body]
                    + ["}"], False)
        return body, leaves


def emit_function(tr, fn, name, pieces_of=None):
    """`pieces_of` is `(over, size)`: a function whose blocks come to more than
    `over` lines is emitted as pieces of about `size` lines each, behind a
    dispatcher. rustc's borrow checker costs blocks x assignments per body,
    so one 37,000-line function took 33 s of a 77 s build."""
    have = {x.address for x in fn.ins}
    labels = {fn.entry}
    for x in fn.ins:
        b, _s, _c = split(x.mnemonic)
        if b == "b":
            labels.add(num(x.op_str))
    for entries in fn.tables.values():
        labels.update(entries)
    # A `b` to another function is a tail call, so its target is not a label
    # here and no instruction of ours sits at it.
    labels &= have

    arms, cur, live, prev, prev_ins = [], None, False, None, None
    for x in fn.ins:
        a = x.address
        if a in labels:
            if live:
                cur.append("pc = 0x%x;" % a)
            cur = []
            arms.append((a, cur))
            live = True
        elif not live:
            raise Unsupported("0x%x is reachable but starts no block" % a)
        elif prev is not None and a != prev + 4:
            raise Unsupported("gap before 0x%x inside a block" % a)
        tr.prev = prev_ins
        body, leaves = tr.translate(x)
        cur += body
        prev, prev_ins = a, x
        if leaves:
            live, prev, prev_ins = False, None, None
    if live:
        raise Unsupported(("" + tr.fmt + " runs off its end") % fn.entry)

    me = tr.fmt % fn.entry
    out = []
    if name:
        out.append("/// `%s`" % name)
    out += [
        "pub fn %s(c: &mut Cpu, m: &mut Mem, h: &mut dyn Host) {" % me,
        "    %s_at(c, m, h, 0x%x)" % (me, fn.entry),
        "}",
        "",
        "/// Enter at any of this function's blocks. The engine takes the",
        "/// address of code that is not a function start, so an indirect",
        "/// call has to be able to land mid-function.",
        "pub fn %s_at(c: &mut Cpu, m: &mut Mem, h: &mut dyn Host, start: u32) {"
        % me,
    ]
    nowhere = '_ => unreachable!("%s: no block at {pc:#x}"),' % me
    if pieces_of is None or sum(len(b) for _a, b in arms) <= pieces_of[0]:
        out += localise_flags(
            ["    let mut pc: u32 = start;",
             "    loop {",
             "        #[cfg(feature = \"cover\")]",
             "        xrt::hit(pc, &c.r);",
             "        match pc {"]
            + match_arms(arms, False)
            + ["            " + nowhere,
               "        }",
               "    }",
               "}",
               ""])
        return out, sorted(labels)

    pieces = cut_pieces(arms, pieces_of[1])
    end = max(have)
    spans = [(p[0][0], (pieces[k + 1][0][0] if k + 1 < len(pieces) else end + 4) - 1)
             for k, p in enumerate(pieces)]
    out += ["    let mut pc: u32 = start;",
            "    loop {",
            "        pc = match pc {"]
    for k, (lo, hi) in enumerate(spans):
        out.append("            0x%x..=0x%x => %s_p%d(c, m, h, pc)," % (lo, hi, me, k))
    out += ["            xrt::RETURN => return,",
            "            " + nowhere,
            "        };",
            "    }",
            "}",
            ""]
    for k, (p, (lo, hi)) in enumerate(zip(pieces, spans)):
        out += ["fn %s_p%d(c: &mut Cpu, m: &mut Mem, h: &mut dyn Host, start: u32) -> u32 {"
                % (me, k)]
        out += localise_flags(
            ["    let mut pc: u32 = start;",
             "    loop {",
             "        if pc.wrapping_sub(0x%x) > 0x%x {" % (lo, hi - lo),
             "            return pc;",
             "        }",
             "        #[cfg(feature = \"cover\")]",
             "        xrt::hit(pc, &c.r);",
             "        match pc {"]
            + match_arms(p, True)
            + ["            " + nowhere,
               "        }",
               "    }",
               "}",
               ""])
    return out, sorted(labels)


def match_arms(arms, piece):
    out = []
    for a, body in arms:
        out.append("            0x%x => {" % a)
        for q in body:
            if piece and q.strip() == "return;":
                q = q.replace("return;", "return xrt::RETURN;")
            out.append("                " + q)
        out.append("            }")
    return out


JUMP = re.compile(r"\bpc = 0x([0-9a-f]+);")


def cut_pieces(arms, size):
    """Cut the blocks, in address order, into runs of about `size` lines,
    each cut placed where the fewest direct jumps cross it: crossing costs a
    return to the dispatcher and a call into the next piece."""
    index = {a: k for k, (a, _b) in enumerate(arms)}
    # cross[j]: jumps between arms[:j] and arms[j:].
    cross = [0] * (len(arms) + 1)
    for k, (_a, body) in enumerate(arms):
        for q in body:
            for t in JUMP.findall(q):
                j = index.get(int(t, 16))
                if j is not None and j != k:
                    lo, hi = min(j, k), max(j, k)
                    cross[lo + 1] += 1
                    cross[hi + 1] -= 1
    for j in range(1, len(cross)):
        cross[j] += cross[j - 1]

    pieces, start, lines = [], 0, 0
    for k, (_a, body) in enumerate(arms):
        lines += len(body) + 2
        if lines < size * 3 // 4:
            continue
        if lines >= size * 5 // 4 or k == len(arms) - 1:
            window = range(start + 1, k + 2)
            sizes, acc = {}, 0
            for j in range(start, k + 1):
                acc += len(arms[j][1]) + 2
                sizes[j + 1] = acc
            best = min((j for j in window if sizes[j] >= size * 3 // 4),
                       key=lambda j: (cross[j] if j < len(arms) else 0, abs(sizes[j] - size)))
            pieces.append(arms[start:best])
            start = best
            lines = sum(len(b) + 2 for _a, b in arms[start:k + 1])
    if start < len(arms):
        pieces.append(arms[start:])
    return pieces


# A statement that can reach other translated code, an import, or the FPA
# helpers -- anything that can look at or change `Cpu::f` behind our back.
CALLS = re.compile(r"c, m\b|xrt::fpa_")


def localise_flags(out):
    """Hold the condition flags in a local for the body of a function.

    `c.f` is a field behind a `&mut Cpu`, so LLVM cannot promote it across
    the block dispatch: every `cmp` stores four bytes and every test loads
    them back, whether or not anything reads them. A local is an `alloca`,
    which SROA does promote, so a flag nothing uses costs nothing at all --
    a third of the instructions in the hot loops were N, Z, C and V being
    computed and stored for one consumer.

    The copy is written back before anything that can see `Cpu`, and read
    back after, which is the whole of the correctness argument.
    """
    done, live = [], False
    for line in out:
        pad = line[:len(line) - len(line.lstrip())]
        body = line.strip()
        # The one-line wrapper in front of `_at` calls it with `c` and must
        # be left alone; the local does not exist until `_at` declares it.
        if not live:
            done.append(line)
            if body == "let mut pc: u32 = start;":
                done.append(pad + "let mut f = c.f;")
                live = True
            continue
        if CALLS.search(body):
            done.append(pad + "c.f = f;")
            done.append(line.replace("c.f", "f"))
            done.append(pad + "f = c.f;")
        elif body == "return;" or body.startswith("return "):
            done.append(pad + "c.f = f;")
            done.append(line)
        else:
            done.append(line.replace("c.f", "f"))
    return done


def symbol_sizes(data, secs):
    st = next(s for s in secs if s["name"] == ".dynsym")
    out = {}
    for k in range(st["size"] // 16):
        _n, val, size, info, _o, _shn = struct.unpack_from(
            "<IIIBBH", data, st["off"] + k * 16)
        if size and (info & 0xF) == 1:        # STT_OBJECT
            out[val] = size
    return out


def image(data, secs, funcs):
    """Module bytes the translated code can read, relocated at base 0."""
    sec = {s["name"]: s for s in secs}
    relocs = relocations(data, secs)
    sizes = symbol_sizes(data, secs)
    got = sec[".got"]

    want = [(got["addr"], got["addr"] + got["size"]),
            (sec[".data"]["addr"], sec[".data"]["addr"] + sec[".data"]["size"])]
    seen, work = set(), []
    for fn in funcs:
        for x in fn.ins:
            m = re.search(r"\[pc, #(-?\w+)\]", x.op_str)
            if m and x.mnemonic.startswith("ldr"):
                v = word_at(data, secs, x.address + 8 + int(m.group(1), 0))
                if v is None:
                    continue
                t = (got["addr"] + v) & 0xFFFFFFFF
                work.append(t)
                if got["addr"] <= t < got["addr"] + got["size"] and t in relocs:
                    work.append(relocs[t])
    ro = sec[".rodata"]
    while work:
        t = work.pop()
        if t in seen:
            continue
        seen.add(t)
        if not ro["addr"] <= t < ro["addr"] + ro["size"]:
            continue
        if t in sizes:
            hi = t + sizes[t]
        else:
            f = vaddr_to_file(secs, t)
            e = data.find(b"\0", f, f + 256)
            hi = t + ((e - f + 1) if e >= 0 else 256)
        want.append((t, min(hi, ro["addr"] + ro["size"])))
        for r in range(t & ~3, hi, 4):
            if r in relocs:
                work.append(relocs[r])

    want.sort()
    merged = []
    for lo, hi in want:
        if merged and lo <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    out = []
    for lo, hi in merged:
        f = vaddr_to_file(secs, lo)
        buf = bytearray(data[f:f + (hi - lo)])
        for r in range(lo & ~3, hi, 4):
            if r in relocs and lo <= r and r + 4 <= hi:
                struct.pack_into("<I", buf, r - lo, relocs[r])
        out.append((lo, bytes(buf)))
    bss = sec.get(".bss")
    if bss and bss["size"]:
        out.append((bss["addr"], bytes(bss["size"])))
    return out


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    path, out_rs = sys.argv[1], sys.argv[2]
    roots, names = [], {}
    for a in sys.argv[3:]:
        h, _, n = a.partition("=")
        roots.append(int(h, 16))
        if n:
            names[int(h, 16)] = n
    data = open(path, "rb").read()
    secs = sections(data)
    plt = plt_names(data, secs)

    funcs, seen, work = [], set(), list(roots)
    while work:
        f = work.pop(0)
        if f in seen or f in plt:
            continue
        seen.add(f)
        fn = reach(data, secs, f)
        funcs.append(fn)
        work.extend(t for t in sorted(fn.calls) if t not in plt)

    tr = Fn(data, secs, plt, seen)
    mod = os.path.splitext(os.path.basename(out_rs))[0]
    lines = [
        "//! Generated by `tools/armxlate.py` -- do not edit.",
        "//!",
        "//! `%s`: %s, one Rust statement per ARM instruction."
        % (os.path.basename(path),
           ", ".join("`%s`" % names.get(r, "0x%05x" % r) for r in roots)),
        "",
        "#![allow(clippy::all, unused_assignments, unused_mut, unused_parens,",
        "         unused_braces, unreachable_code, unused_variables)]",
        "",
        "use loqng_xrt::{self as xrt, Cpu, Flags, Host, Mem};",
        "",
        "pub use super::%s_image::IMAGE;" % mod,
        "",
    ]
    total = 0
    blocks = []
    for fn in sorted(funcs, key=lambda f: f.entry):
        body, labels = emit_function(tr, fn, names.get(fn.entry))
        blocks += labels
        lines += body
        total += len(fn.ins)
    lines.append("/// `(function, block entries)`, for `xrt-cover` to report against.")
    lines.append("pub static BLOCKS: &[(u32, &[u32])] = &[")
    for fn in sorted(funcs, key=lambda f: f.entry):
        mine = sorted(b for b in blocks
                      if b in {x.address for x in fn.ins})
        lines.append("    (0x%05x, &[%s])," % (fn.entry, ", ".join(
            "0x%05x" % b for b in mine)))
    lines += ["];", ""]
    with open(out_rs, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))

    regions = image(data, secs, funcs)
    img = [
        "//! Generated by `tools/armxlate.py` -- do not edit.",
        "//!",
        "//! The bytes of `%s` the code in `%s.rs` can read, at their ELF"
        % (os.path.basename(path), mod),
        "//! vaddrs with relocations applied at load base 0.",
        "",
        "pub static IMAGE: &[(u32, &[u8])] = &[",
    ]
    nbytes = 0
    for lo, buf in regions:
        nbytes += len(buf)
        img.append("    (0x%05x, &[" % lo)
        for k in range(0, len(buf), 16):
            img.append("        " + ", ".join("0x%02x" % b
                                               for b in buf[k:k + 16]) + ",")
        img.append("    ]),")
    img += ["];", ""]
    out_img = os.path.join(os.path.dirname(out_rs), mod + "_image.rs")
    with open(out_img, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(img))

    print("%d functions, %d instructions -> %s" % (len(funcs), total, out_rs))
    print("image: %d regions, %d bytes -> %s" % (len(regions), nbytes, out_img))
    imports = sorted({plt[t] for fn in funcs for t in fn.calls if t in plt})
    print("imports: %s" % ", ".join(
        "%s%s" % (i, "" if i in NATIVE else " (host)") for i in imports))
    ind = [x for fn in funcs for x in fn.indirect]
    for x in ind:
        print("indirect: %05x %s %s" % (x.address, x.mnemonic, x.op_str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
