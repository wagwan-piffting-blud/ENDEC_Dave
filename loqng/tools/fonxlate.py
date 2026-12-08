#!/usr/bin/env python3
"""Translate `FonemaLargo2Stretto_US` instruction for instruction into Rust.

The rule-table route (`fonguard.py`, then the measured guards) reads the
function's *meaning*, and every reading so far has been partial. This does not
read meaning at all. The function is 13,134 instructions in 70 forms, calls
nothing but `strcmp`/`strncmp`/`strstr`/`strlen`, and has three jump tables,
so each instruction becomes one Rust statement over sixteen `u32` locals and
the four flags. The result is exact by construction; `xtask fonprobe --xlate`
checks that it is exact in fact.

The data it reads -- GOT slots, string literals, the phone table -- is copied
out of the module with relocations applied at load base 0, which is also the
base the translated code assumes for `sl`.

Writes:
    crates/loqng/src/fon/fonema_us.rs         the translated function
    crates/loqng/src/fon/fonema_us_image.rs   the data it reads
    crates/loqng/src/fon/fonema_us_blocks.rs  block entries, for `fon-cover`

Usage:  fonxlate.py
"""
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from armdis import sections, vaddr_to_file, word_at
from armxlate import cut_pieces
from fonemap import relocations, cstring
from fonlift import decode, PLT

SO = os.path.join(ROOT, "engine", "lib", "LoqEnglish6.9.so")
START = 0x24680
END = START + 53420
OUT_CODE = os.path.join(ROOT, "crates", "loqng-gen", "src", "fon", "fonema_us.rs")
OUT_IMAGE = os.path.join(ROOT, "crates", "loqng-gen", "src", "fon",
                         "fonema_us_image.rs")
OUT_BLOCKS = os.path.join(ROOT, "crates", "loqng-gen", "src", "fon",
                          "fonema_us_blocks.rs")
# Lines per piece of the translated function.
PIECE = 2500

REG = {"r%d" % k: k for k in range(13)}
REG.update({"sb": 9, "sl": 10, "fp": 11, "ip": 12, "sp": 13, "lr": 14,
            "pc": 15})

COND = {
    "eq": "f.z", "ne": "!f.z", "hs": "f.c", "cs": "f.c", "lo": "!f.c",
    "cc": "!f.c", "mi": "f.n", "pl": "!f.n", "vs": "f.v", "vc": "!f.v",
    "hi": "(f.c && !f.z)", "ls": "(!f.c || f.z)", "ge": "(f.n == f.v)",
    "lt": "(f.n != f.v)", "gt": "(!f.z && f.n == f.v)",
    "le": "(f.z || f.n != f.v)",
}

BASES = ("ldrb", "strb", "push", "pop", "cmp", "cmn", "tst", "ldr", "str",
         "add", "sub", "rsb", "mov", "and", "lsl")


class Unsupported(Exception):
    pass


def split(mn):
    """(base, set_flags, cond) for a capstone mnemonic."""
    if mn == "bl":
        return "bl", False, ""
    if mn == "b" or (mn[0] == "b" and mn[1:] in COND):
        return "b", False, mn[1:]
    for b in BASES:
        if mn.startswith(b):
            rest = mn[len(b):]
            s = False
            if rest.startswith("s") and rest[1:] in COND or rest == "s":
                s, rest = True, rest[1:]
            if rest and rest not in COND:
                continue
            return b, s, rest
    raise Unsupported(mn)


def imm(t):
    return int(t.lstrip("#"), 0) & 0xFFFFFFFF


def reg(t, addr):
    """A register read as a Rust expression; `pc` reads as addr + 8."""
    k = REG[t]
    return "0x%x_u32" % (addr + 8) if k == 15 else "r[%d]" % k


def op2(parts, addr):
    """Operand 2 as (expr, carry_expr_or_None)."""
    if parts[0].startswith("#"):
        return "0x%x" % imm(parts[0]), None
    e = reg(parts[0], addr)
    if len(parts) == 1:
        return e, None
    m = re.match(r"^lsl #(\w+)$", parts[1])
    if not m:
        raise Unsupported("shift %s" % parts[1])
    k = int(m.group(1), 0)
    if k == 0:
        return e, None
    return "(%s << %d)" % (e, k), "((%s >> %d) & 1 != 0)" % (e, 32 - k)


def operands(op):
    """Split an operand string on top-level commas."""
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


def mem_addr(t, addr, data, secs):
    """(address expr, constant) for `[b, #d]` / `[b, i]` / `[b]`."""
    inner = [p.strip() for p in t.strip("[]").split(",")]
    if t.endswith("!"):
        raise Unsupported("writeback")
    base = inner[0]
    if base == "pc":
        lit = addr + 8 + (int(inner[1].lstrip("#"), 0) if len(inner) > 1 else 0)
        return None, lit
    b = reg(base, addr)
    if len(inner) == 1:
        return b, None
    if inner[1].startswith("#"):
        d = int(inner[1].lstrip("#"), 0)
        if d == 0:
            return b, None
        if d < 0:
            return "%s.wrapping_sub(0x%x)" % (b, -d), None
        return "%s.wrapping_add(0x%x)" % (b, d), None
    if len(inner) > 2:
        raise Unsupported("scaled index %s" % t)
    return "%s.wrapping_add(%s)" % (b, reg(inner[1], addr)), None


def reglist(t):
    out = []
    for p in t.strip("{}").split(","):
        out.append(REG[p.strip()])
    return sorted(out)


def translate(x, data, secs, labels):
    """Rust statements for one instruction, and whether control leaves."""
    a, mn, op = x.address, x.mnemonic, x.op_str
    base, s, cond = split(mn)
    ops = operands(op)
    raw = struct.unpack("<I", bytes(x.bytes))[0]
    body, leaves = [], False

    def dst(t):
        k = REG[t]
        if k == 15:
            raise Unsupported("write to pc: %x %s %s" % (a, mn, op))
        return "r[%d]" % k

    if base == "b":
        t = int(ops[0].lstrip("#"), 0)
        if not START <= t < END:
            raise Unsupported("branch out of the function at %x" % a)
        body = ["pc = 0x%x;" % t, "continue;"]
        leaves = not cond
    elif base == "bl":
        t = int(ops[0].lstrip("#"), 0)
        fn = PLT.get(t)
        if fn is None:
            raise Unsupported("call to %x at %x" % (t, a))
        args = {"strcmp": "r[0], r[1]", "strncmp": "r[0], r[1], r[2]",
                "strstr": "r[0], r[1]", "strlen": "r[0]"}[fn]
        body = ["r[0] = m.%s(%s);" % (fn, args), "r[14] = 0x%x;" % (a + 4)]
    elif base in ("cmp", "cmn", "tst"):
        lhs = reg(ops[0], a)
        rhs, carry = op2(ops[1:], a)
        if base == "cmp":
            body = ["f = Flags::sub(%s, %s).1;" % (lhs, rhs)]
        elif base == "cmn":
            body = ["f = Flags::add(%s, %s).1;" % (lhs, rhs)]
        else:
            if carry is None and ops[1].startswith("#") and (raw >> 8) & 0xF:
                carry = "true" if imm(ops[1]) >> 31 else "false"
            body = ["f = Flags::logic(%s & %s, %s, f.v);"
                    % (lhs, rhs, carry or "f.c")]
    elif base in ("mov", "lsl"):
        if base == "lsl":
            v, _c = op2([ops[1], "lsl " + ops[2]], a)
        else:
            v, _c = op2(ops[1:], a)
        if s:
            raise Unsupported("movs")
        body = ["%s = %s;" % (dst(ops[0]), v)]
    elif base in ("add", "sub", "rsb", "and"):
        if REG[ops[0]] == 15:
            # `addls pc, pc, rN, lsl #2`: the three jump tables.
            v, _c = op2(ops[2:], a)
            body = ["pc = 0x%x_u32.wrapping_add(%s);" % (a + 8, v),
                    "continue;"]
            leaves = not cond
        else:
            lhs = reg(ops[1], a)
            rhs, carry = op2(ops[2:], a)
            d = dst(ops[0])
            if base == "and":
                if s:
                    raise Unsupported("ands")
                body = ["%s = %s & %s;" % (d, lhs, rhs)]
            elif base == "rsb":
                if s:
                    raise Unsupported("rsbs")
                body = ["%s = %s.wrapping_sub(%s);" % (d, rhs, lhs)]
            else:
                fn = "add" if base == "add" else "sub"
                if s:
                    body = ["{ let (v, g) = Flags::%s(%s, %s); %s = v; f = g; }"
                            % (fn, lhs, rhs, d)]
                else:
                    body = ["%s = %s.wrapping_%s(%s);" % (d, lhs, fn, rhs)]
    elif base in ("ldr", "ldrb", "str", "strb"):
        e, lit = mem_addr(ops[1], a, data, secs)
        if len(ops) > 2:
            raise Unsupported("post-index at %x" % a)
        if lit is not None:
            if base != "ldr":
                raise Unsupported("pc-relative %s" % base)
            w = word_at(data, secs, lit)
            if w is None:
                raise Unsupported("literal at %x for %x %s %s is outside the "
                                  "module" % (lit, a, mn, op))
            body = ["%s = 0x%x;" % (dst(ops[0]), w)]
        elif base == "ldr":
            body = ["%s = m.r32(%s);" % (dst(ops[0]), e)]
        elif base == "ldrb":
            body = ["%s = m.r8(%s) as u32;" % (dst(ops[0]), e)]
        elif base == "str":
            body = ["m.w32(%s, %s);" % (e, reg(ops[0], a))]
        else:
            body = ["m.w8(%s, %s as u8);" % (e, reg(ops[0], a))]
    elif base == "push":
        regs = reglist(op)
        body = ["r[13] = r[13].wrapping_sub(%d);" % (4 * len(regs))]
        for n, k in enumerate(regs):
            body.append("m.w32(r[13].wrapping_add(%d), r[%d]);" % (4 * n, k))
    elif base == "pop":
        regs = reglist(op)
        for n, k in enumerate(regs):
            if k != 15:
                body.append("r[%d] = m.r32(r[13].wrapping_add(%d));"
                            % (k, 4 * n))
        body.append("r[13] = r[13].wrapping_add(%d);" % (4 * len(regs)))
        if 15 in regs:
            body.append("return r[0];")
            leaves = not cond
    else:
        raise Unsupported(mn)

    if cond:
        return ["if %s {" % COND[cond]] + ["    " + b for b in body] + ["}"], \
            False
    return body, leaves


def jump_tables(ins):
    """Entry addresses of every `addls pc, pc, rN, lsl #2` table."""
    out = set()
    for k, x in enumerate(ins):
        if x.mnemonic.startswith("add") and x.op_str.startswith("pc, pc"):
            n = None
            for y in reversed(ins[max(0, k - 4):k]):
                m = re.match(r"^\w+, #(\w+)$", y.op_str)
                if y.mnemonic == "cmp" and m:
                    n = int(m.group(1), 0)
                    break
            if n is None:
                raise Unsupported("jump table at %x has no bound" % x.address)
            for e in range(n + 1):
                out.add(x.address + 8 + 4 * e)
    return out


def image(data, secs, ins, sl, relocs):
    """Byte ranges the function can read, relocated at base 0."""
    sec = {s["name"]: s for s in secs}

    def within(name, t):
        s = sec[name]
        return s["addr"] <= t < s["addr"] + s["size"]

    want = []
    seen = set()
    work = []
    for x in ins:
        m = re.search(r"\[pc, #(-?\w+)\]", x.op_str)
        if m and x.mnemonic.startswith("ldr"):
            v = word_at(data, secs, x.address + 8 + int(m.group(1), 0))
            work.append((v + sl) & 0xFFFFFFFF)
    while work:
        t = work.pop()
        if t in seen:
            continue
        seen.add(t)
        if within(".got", t):
            lo, hi = t & ~3, (t & ~3) + 4
        elif within(".data", t):
            s = sec[".data"]
            lo, hi = t, min(t + 0x1000, s["addr"] + s["size"])
        elif within(".rodata", t):
            f = vaddr_to_file(secs, t)
            e = data.find(b"\0", f, f + 256)
            lo, hi = t, t + ((e - f + 1) if e >= 0 else 256)
        else:
            continue
        want.append((lo, hi))
        for r in range(lo & ~3, hi, 4):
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
    return out


def emit_image(regions):
    lines = [
        "//! Generated by `tools/fonxlate.py` -- do not edit.",
        "//!",
        "//! The bytes of `LoqEnglish6.9.so` that `FonemaLargo2Stretto_US` can "
        "read,",
        "//! at their ELF vaddrs with relocations applied at load base 0.",
        "",
        "pub static IMAGE: &[(u32, &[u8])] = &[",
    ]
    total = 0
    for lo, buf in regions:
        total += len(buf)
        lines.append("    (0x%05x, &[" % lo)
        for k in range(0, len(buf), 16):
            lines.append("        " + ", ".join("0x%02x" % b
                                               for b in buf[k:k + 16]) + ",")
        lines.append("    ]),")
    lines.append("];")
    lines.append("")
    return "\n".join(lines), total


def main():
    data = open(SO, "rb").read()
    secs = sections(data)
    relocs = relocations(data, secs)
    ins, _pool = decode(data, secs, START, END)

    sl = None
    v = 0
    for x in ins:
        m = re.match(r"^sl, \[pc, #(-?\w+)\]$", x.op_str)
        if x.mnemonic == "ldr" and m:
            v = word_at(data, secs, x.address + 8 + int(m.group(1), 0))
        elif x.mnemonic == "add" and x.op_str.startswith("sl, pc, sl"):
            sl = (x.address + 8 + v) & 0xFFFFFFFF
            break

    labels = {START} | jump_tables(ins)
    for x in ins:
        base, _s, _c = split(x.mnemonic)
        if base == "b":
            labels.add(int(x.op_str.lstrip("#"), 0))

    arms, cur, live, count = [], None, False, 0
    for x in ins:
        if x.address in labels:
            if live:
                cur.append("pc = 0x%x;" % x.address)
            cur = []
            arms.append((x.address, cur))
            live = True
        if not live:
            continue
        body, leaves = translate(x, data, secs, labels)
        count += 1
        cur += body
        if leaves:
            live = False
    if live:
        raise Unsupported("the function runs off its end")

    # In pieces, for the reason `armxlate.emit_function` gives: as one body
    # this took rustc 28 s to borrow-check and LLVM 13 s to emit.
    pieces = cut_pieces(arms, PIECE)
    spans = [(p[0][0], (pieces[k + 1][0][0] if k + 1 < len(pieces) else END) - 1)
             for k, p in enumerate(pieces)]
    lines = [
        "//! Generated by `tools/fonxlate.py` -- do not edit.",
        "//!",
        "//! `FonemaLargo2Stretto_US` (`LoqEnglish6.9.so` +0x%05x), one Rust"
        % START,
        "//! statement per ARM instruction, in pieces that hand the next block's",
        "//! address back to the loop in `fonema_largo2stretto_us`. See",
        "//! `fon::exact`.",
        "",
        "#![allow(clippy::all, unused_assignments, unused_mut, unused_parens)]",
        "",
        "use super::exact::{Flags, Mem};",
        "",
        "/// What a piece hands back when the function returns. No block is here.",
        "const RETURNED: u32 = u32::MAX;",
        "",
        "pub fn fonema_largo2stretto_us(m: &mut Mem, args: [u32; 4]) -> u32 {",
        "    let mut r = [0u32; 16];",
        "    r[..4].copy_from_slice(&args);",
        "    r[13] = m.sp();",
        "    let mut st = (r, Flags::default());",
        "    let mut pc: u32 = 0x%x;" % START,
        "    loop {",
        "        pc = match pc {",
    ]
    for k, (lo, hi) in enumerate(spans):
        lines.append("            0x%x..=0x%x => piece_%d(m, &mut st, pc)," % (lo, hi, k))
    lines += [
        "            RETURNED => return st.0[0],",
        "            _ => unreachable!(\"no block at 0x{pc:05x}\"),",
        "        };",
        "    }",
        "}",
        "",
    ]
    for k, (p, (lo, hi)) in enumerate(zip(pieces, spans)):
        lines += [
            "#[inline(never)]",
            "fn piece_%d(m: &mut Mem, st: &mut ([u32; 16], Flags), start: u32) -> u32 {" % k,
            "    let (mut r, mut f) = *st;",
            "    let mut pc: u32 = start;",
            "    loop {",
            "        if pc.wrapping_sub(0x%x) > 0x%x {" % (lo, hi - lo),
            "            *st = (r, f);",
            "            return pc;",
            "        }",
            "        #[cfg(feature = \"fon-cover\")]",
            "        super::exact::hit(pc);",
            "        #[cfg(feature = \"cover\")]",
            "        loqng_xrt::hit(pc, &r);",
            "        match pc {",
        ]
        for a, body in p:
            lines.append("            0x%x => {" % a)
            for b in body:
                b = b.replace("return r[0];", "{ *st = (r, f); return RETURNED; }")
                lines.append("                " + b)
            lines.append("            }")
        lines += [
            "            _ => unreachable!(\"no block at 0x{pc:05x}\"),",
            "        }",
            "    }",
            "}",
            "",
        ]
    with open(OUT_CODE, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))

    regions = image(data, secs, ins, sl, relocs)
    text, total = emit_image(regions)
    with open(OUT_IMAGE, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)

    lines = [
        "//! Generated by `tools/fonxlate.py` -- do not edit.",
        "",
        "/// Every block entry, for `fon-cover` to report against.",
        "pub static BLOCKS: &[u32] = &[",
    ]
    ordered = sorted(labels)
    for k in range(0, len(ordered), 8):
        lines.append("    " + ", ".join("0x%05x" % b for b in ordered[k:k + 8])
                     + ",")
    lines += ["];", ""]
    with open(OUT_BLOCKS, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))

    print("%d instructions translated (%d unreachable skipped), %d blocks"
          % (count, len(ins) - count, len(labels)))
    print("image: %d regions, %d bytes; sl = 0x%x" % (len(regions), total, sl))
    print("wrote %s" % OUT_CODE)
    print("wrote %s" % OUT_IMAGE)


if __name__ == "__main__":
    main()
