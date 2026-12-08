#!/usr/bin/env python3
"""Translate whole engine modules into Rust, with their loaded memory image.

`armxlate.py` translates a call tree from a named root. That is not enough for
the engine: it dispatches through module tables and vtables, so static
reachability from the stage entries sees 3.2% of `LoqTTS6.so`. This instead
translates *everything* a module can reach from any entry it exposes --
exported symbols, relocation targets in `.text`, and GOT-relative computed
addresses -- and resolves the ~780 indirect transfers at run time through an
address-to-function table.

Modules are laid out at the same bases the `loqrs` loader uses, so a
translated address and an oracle address are the same number, and the image is
relocated at build time. Nothing here needs an ELF loader at run time.

    engxlate.py <out_dir> [<module.so> ...]

Writes, under <out_dir>:
    lib.rs          the re-exports of every part
    dispatch.rs     `call_addr`, for indirect transfers
    image.rs        region table, plus `include_bytes!("image.bin")`
    image.bin       every module's loaded image, relocated
and beside it, under ../parts/p<k>/ (see PARTS):
    Cargo.toml      the crate `loqng-eng-p<k>`
    src/lib.rs      its files, and the other parts' functions it calls
    src/<mod>_<n>.rs  the translated functions, in chunks
"""
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from armdis import sections, vaddr_to_file
from armsurvey import plt_names
from armxlate import (Fn, Unsupported, emit_function, is_call_preamble, num,
                      split)
from fonemap import relocations
from textcover import func_symbols, walk

LIB = os.path.join(os.path.dirname(HERE), "engine", "lib")
DEFAULT = ["LoqTTS6.so", "LoqEnglish6.9.so", "loqmsx.so", "LoqAudioFile.so"]

# Where the oracle puts each module, so a translated address and an oracle
# address are the same number and every differential test compares directly.
# Printed by `xtask modbases`; taken rather than re-derived, because the
# `loqrs` allocator leaves gaps this does not need to model.
BASES = {
    "LoqTTS6.so": 0x0010_0000,
    "LoqEnglish6.9.so": 0x001D_0000,
    "loqmsx.so": 0x0026_0000,
    "LoqAudioFile.so": 0x0029_0000,
}
PAGE = 0x1000
# Storage for symbols no module defines (`stdin`, ...), matching loqrs.
HOSTDATA_BASE = 0xD000_0000

PT_LOAD = 1
R_ARM_ABS32 = 2
R_ARM_REL32 = 3
R_ARM_COPY = 20
R_ARM_GLOB_DAT = 21
R_ARM_JUMP_SLOT = 22
R_ARM_RELATIVE = 23

FUNCS_PER_FILE = 700

# Bugs in the original, fixed in its bytes before anything is disassembled:
# (module, vaddr, original word, replacement word).
PATCHES = [
    # SigIniChan sizes Sig's output buffer at 0x800 bytes, and SigRun wants a
    # whole period plus 200 samples of headroom in it. At 32 kHz and above a
    # period stretched by \speed does not fit even in an empty buffer, so
    # SigRun flushes, retries the same period and spins forever -- the ARM
    # engine hangs identically. 0x4000 fits any period at any rate, and the
    # audio is byte-identical wherever 0x800 already worked.
    ("LoqTTS6.so", 0x507ec, 0xE3A03B02, 0xE3A03901),  # mov r3, #0x800 -> #0x4000
    # SigRun's headroom check reserves the clamped period (rate/40), but the
    # plain-stretch body in sub_4bd38 writes srcLen-20 samples, srcLen being
    # the epoch gap -- 1480 samples in the unvoiced "s" of "sigma". Slow
    # \speed routes more frames down that path, and when one lands with the
    # buffer near full it runs off the end of chan[8] into the next heap
    # block: loqdave segfaults, the ARM engine dies in strcmp. 0x15067c
    # allocates chan[8] with this register and then stores the unpadded size
    # in chan[0xb08], so the check is unchanged and the 256 KB of slack is
    # only ever touched by a write that used to corrupt the heap.
    ("LoqTTS6.so", 0x50720, 0xE1A01005, 0xE2851701),  # mov r1, r5 -> add r1, r5, #0x40000
]


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


class Mod:
    def __init__(self, path, base):
        self.path = path
        self.name = os.path.basename(path)
        self.stem = re.sub(r"[^a-z0-9]", "_", self.name.lower())
        self.data = open(path, "rb").read()
        self.secs = sections(self.data)
        self.base = base
        self.segments = []
        lo, hi = None, 0
        e_phoff, e_phentsize, e_phnum = (u32(self.data, 28),
                                         u16(self.data, 42), u16(self.data, 44))
        for i in range(e_phnum):
            p = e_phoff + i * e_phentsize
            if u32(self.data, p) != PT_LOAD:
                continue
            off, va = u32(self.data, p + 4), u32(self.data, p + 8)
            filesz, memsz = u32(self.data, p + 16), u32(self.data, p + 20)
            self.segments.append((off, va, filesz, memsz))
            lo = va if lo is None else min(lo, va)
            hi = max(hi, va + memsz)
        self.lo, self.hi = lo, hi
        self.span = (hi - lo + PAGE - 1) // PAGE * PAGE + PAGE
        self.patch()

    def patch(self):
        self.data = bytearray(self.data)
        for name, va, old, new in PATCHES:
            if name != self.name:
                continue
            fo = next(off + va - sva for off, sva, filesz, _m in self.segments
                      if sva <= va < sva + filesz)
            got = u32(self.data, fo)
            if got != old:
                raise SystemExit("%s+0x%x is 0x%08x, not 0x%08x: wrong build?"
                                 % (name, va, got, old))
            struct.pack_into("<I", self.data, fo, new)
            print("patched %s+0x%x: 0x%08x -> 0x%08x" % (name, va, old, new))

    def sym_table(self):
        """Exported name -> rebased address, and the raw symbol list."""
        st = next(s for s in self.secs if s["name"] == ".dynsym")
        strs = next(s for s in self.secs if s["name"] == ".dynstr")
        out, syms = {}, []
        for k in range(st["size"] // 16):
            name, val, size, info, _o, shn = struct.unpack_from(
                "<IIIBBH", self.data, st["off"] + k * 16)
            p = strs["off"] + name
            nm = self.data[p:self.data.index(b"\0", p)].decode("latin-1")
            syms.append((nm, val, size, info, shn))
            if shn != 0 and nm:
                out.setdefault(nm, self.base + val)
        return out, syms

    def dynamic(self):
        """`{tag: value}` from PT_DYNAMIC, for DT_INIT and friends."""
        out = {}
        e_phoff, e_phentsize, e_phnum = (u32(self.data, 28),
                                         u16(self.data, 42), u16(self.data, 44))
        for i in range(e_phnum):
            p = e_phoff + i * e_phentsize
            if u32(self.data, p) != 2:          # PT_DYNAMIC
                continue
            off = u32(self.data, p + 4)
            while True:
                tag, val = u32(self.data, off), u32(self.data, off + 4)
                if tag == 0:
                    break
                out.setdefault(tag, val)
                off += 8
        return out

    def initialisers(self, img):
        """Every constructor this module wants run, in order."""
        d = self.dynamic()
        out = []
        if 12 in d:                             # DT_INIT
            out.append(self.base + d[12])
        arr, size = d.get(25), d.get(27, 0)     # DT_INIT_ARRAY, _ARRAYSZ
        if arr:
            for k in range(size // 4):
                v = img.r32(self.base + arr + k * 4)
                if v not in (None, 0, 0xFFFFFFFF):
                    out.append(v)
        return out

    def rels(self):
        out = []
        for sec in (".rel.dyn", ".rel.plt"):
            s = next((x for x in self.secs if x["name"] == sec), None)
            if not s:
                continue
            for k in range(s["size"] // 8):
                off, info = struct.unpack_from("<II", self.data,
                                               s["off"] + k * 8)
                out.append((off, info >> 8, info & 0xFF))
        return out


class Image:
    """The loaded, relocated memory of every module."""

    def __init__(self):
        self.regions = []

    def map(self, base, data):
        self.regions.append([base, bytearray(data)])

    def find(self, a):
        for r in self.regions:
            if r[0] <= a < r[0] + len(r[1]):
                return r, a - r[0]
        return None, 0

    def r32(self, a):
        r, o = self.find(a)
        return struct.unpack_from("<I", r[1], o)[0] if r else None

    def w32(self, a, v):
        r, o = self.find(a)
        if r:
            struct.pack_into("<I", r[1], o, v & 0xFFFFFFFF)
            return True
        return False


def load(mods):
    img = Image()
    for m in mods:
        buf = bytearray(m.span)
        for off, va, filesz, memsz in m.segments:
            at = va - m.lo
            buf[at:at + filesz] = m.data[off:off + filesz]
        img.map(m.base + m.lo, buf)
    return img


def relocate(mods, img, exports):
    """Apply relocations; return (host data symbols, unresolved names)."""
    hostdata, unresolved = {}, {}
    nxt = HOSTDATA_BASE
    order = []
    for m in mods:
        table, syms = m.sym_table()
        order.append((m, syms))
    for m, syms in order:
        for off, si, kind in m.rels():
            p = m.base + off
            nm, val, size, info, shn = (syms[si] if si < len(syms)
                                        else ("", 0, 0, 0, 0))
            if kind == R_ARM_RELATIVE:
                a = img.r32(p)
                if a is not None:
                    img.w32(p, m.base + a)
                continue
            if kind == R_ARM_COPY:
                continue
            if shn != 0 and nm:
                s = m.base + val
            elif nm and nm in exports:
                s = exports[nm]
            elif nm:
                if nm not in hostdata:
                    hostdata[nm] = nxt
                    nxt += 8
                s = hostdata[nm]
                unresolved[nm] = unresolved.get(nm, 0) + 1
            else:
                s = 0
            if kind in (R_ARM_GLOB_DAT, R_ARM_JUMP_SLOT):
                img.w32(p, s)
            elif kind == R_ARM_ABS32:
                a = img.r32(p)
                if a is not None:
                    img.w32(p, s + a)
            elif kind == R_ARM_REL32:
                a = img.r32(p)
                if a is not None:
                    img.w32(p, (s + a - p) & 0xFFFFFFFF)
    if hostdata:
        top = max(hostdata.values()) + 8
        img.map(HOSTDATA_BASE, bytes(top - HOSTDATA_BASE))
    return hostdata, unresolved


def body(ins, entry, entries, lo, hi):
    """The instructions of one function, and its jump tables."""
    seen, tables = set(), {}
    work = [entry]
    while work:
        a = work.pop()
        while True:
            if a in seen or not lo <= a < hi:
                break
            x = ins.get(a)
            if x is None:
                break
            seen.add(a)
            mn, op = x.mnemonic, x.op_str
            nxt = a + 4
            base, _s, cond = split(mn)
            if base == "bl":
                a = nxt
                continue
            if base == "b":
                t = num(op)
                if t not in entries and lo <= t < hi:
                    work.append(t)
                if not cond:
                    break
                a = nxt
                continue
            if base == "bx":
                break
            if base.startswith(("pop", "ldm")) and "pc" in op:
                if mn in ("pop", "ldm", "ldmia", "ldmib", "ldmda", "ldmdb"):
                    break
                a = nxt
                continue
            m = re.match(r"^pc, pc, (\w+), lsl #2$", op)
            if mn.startswith("add") and m:
                n = None
                for back in range(1, 6):
                    y = ins.get(a - 4 * back)
                    if y is None:
                        break
                    mm = re.match(r"^%s, #(\w+)$" % m.group(1), y.op_str)
                    if y.mnemonic == "cmp" and mm:
                        n = int(mm.group(1), 0)
                        break
                if n is None or n >= 512:
                    raise Unsupported("unbounded jump table at %x" % a)
                tables[a] = [a + 8 + 4 * k for k in range(n + 1)]
                work.extend(tables[a])
                # The dispatch is predicated on the bound check, so when the
                # index is out of range control falls through to the default
                # arm. Stopping here would drop it.
                if not cond:
                    break
                a = nxt
                continue
            if re.match(r"^pc,", op):
                if not is_call_preamble(ins.get(a - 4)) and not cond:
                    break
                a = nxt
                continue
            a = nxt
    return [ins[k] for k in sorted(seen)], tables


class Func:
    def __init__(self, entry, ins, tables):
        self.entry, self.ins, self.tables = entry, ins, tables


# The functions are compiled as this many crates that depend on nothing but
# `loqng-xrt`, so rustc type- and borrow-checks them on that many cores at
# once; as one crate that was 14 s on one thread. A call into another part
# goes through an `extern "Rust"` declaration of the callee's `_at`, which the
# callee exports unmangled. The linker pulls every part in because the
# dispatch table in `loqng-eng` names every `_at`. Changing this means
# changing the part list in `crates/loqng-eng/Cargo.toml` to match.
PARTS = 8

DEFINES = re.compile(r"^pub fn (f_[0-9a-f]{8})\(", re.M)
CALLS_FN = re.compile(r"\b(f_([0-9a-f]{8}))\(c, m, h\)")
ENTERS = re.compile(r"^pub fn (f_[0-9a-f]{8})_at\(")

FILE_HEAD = ["//! Generated by `tools/engxlate.py` -- do not edit.", "",
             "#![allow(clippy::all, unused_assignments, unused_mut,",
             "         unused_parens, unused_braces, unreachable_code,",
             "         unused_variables, non_snake_case, unused_imports)]", "",
             "use super::*;",
             "use loqng_xrt::{self as xrt, Cpu, Flags, Host, Mem};", ""]


def parts_root(out_dir):
    return os.path.join(os.path.dirname(os.path.abspath(out_dir)), "parts")


def linear_partition(sizes, n):
    """`n` contiguous runs of `sizes`, the largest as small as it can be."""
    pre = [0]
    for s in sizes:
        pre.append(pre[-1] + s)
    inf = float("inf")
    best = [[inf] * (n + 1) for _ in range(len(sizes) + 1)]
    cut = [[0] * (n + 1) for _ in range(len(sizes) + 1)]
    best[0][0] = 0
    for i in range(1, len(sizes) + 1):
        for j in range(1, min(i, n) + 1):
            for k in range(j - 1, i):
                cost = max(best[k][j - 1], pre[i] - pre[k])
                if cost < best[i][j]:
                    best[i][j], cut[i][j] = cost, k
    runs, i = [], len(sizes)
    for j in range(n, 0, -1):
        runs.append((cut[i][j], i))
        i = cut[i][j]
    return runs[::-1]


def write_parts(out_dir, files):
    """Write the translated files as PARTS crates under `parts/`, and return
    the files in each."""
    runs = linear_partition([len(c) for _m, _k, c in files], PARTS)
    groups = [files[a:b] for a, b in runs]
    owner = {}
    for p, g in enumerate(groups):
        for _m, _k, chunk in g:
            for name in DEFINES.findall("\n".join(chunk)):
                owner[name] = p

    wanted = [set() for _ in groups]
    for p, g in enumerate(groups):
        for _m, _k, chunk in g:
            for line in chunk:
                for name, _a in CALLS_FN.findall(line):
                    if owner.get(name, p) != p:
                        wanted[p].add(name)
    exported = set().union(*wanted)

    def outside(p):
        def sub(mo):
            if owner.get(mo.group(1), p) == p:
                return mo.group(0)
            return "%s_at(c, m, h, 0x%x)" % (mo.group(1), int(mo.group(2), 16))
        return sub

    # Generated files from an earlier layout, which nothing would list now.
    for f in os.listdir(out_dir):
        if re.match(r"loq\w+_\d+\.rs$", f):
            os.remove(os.path.join(out_dir, f))
    root = parts_root(out_dir)
    for p, g in enumerate(groups):
        crate = os.path.join(root, "p%d" % p)
        src = os.path.join(crate, "src")
        os.makedirs(src, exist_ok=True)
        for f in os.listdir(src):
            if f.endswith(".rs"):
                os.remove(os.path.join(src, f))

        mods = []
        for m, k, chunk in g:
            text = []
            for line in chunk:
                hit = ENTERS.match(line)
                if hit and hit.group(1) in exported:
                    text.append("#[no_mangle]")
                text.append(CALLS_FN.sub(outside(p), line))
            mods.append("%s_%d" % (m.stem, k))
            with open(os.path.join(src, mods[-1] + ".rs"), "w", encoding="utf-8",
                      newline="\n") as fh:
                fh.write("\n".join(FILE_HEAD + text))

        lib = ["//! Generated by `tools/engxlate.py` -- do not edit.",
               "//!",
               "//! Part %d of the translated engine. The parts depend on nothing" % p,
               "//! but `loqng-xrt`, so rustc compiles them side by side;",
               "//! `loqng-eng` puts them back together.", ""]
        lib += ["mod %s;" % w for w in mods] + [""]
        lib += ["pub use %s::*;" % w for w in mods] + [""]
        if wanted[p]:
            lib += ["use loqng_xrt::{Cpu, Host, Mem};", "",
                    "// In the other parts, exported unmangled.",
                    'unsafe extern "Rust" {']
            lib += ["    safe fn %s_at(c: &mut Cpu, m: &mut Mem, h: &mut dyn Host, start: u32);"
                    % name for name in sorted(wanted[p])]
            lib += ["}", ""]
        with open(os.path.join(src, "lib.rs"), "w", encoding="utf-8",
                  newline="\n") as fh:
            fh.write("\n".join(lib))

        with open(os.path.join(crate, "Cargo.toml"), "w", encoding="utf-8",
                  newline="\n") as fh:
            fh.write("\n".join([
                "# Generated by `tools/engxlate.py` -- do not edit.",
                "[package]",
                'name = "loqng-eng-p%d"' % p,
                "version.workspace = true",
                "edition.workspace = true",
                "rust-version.workspace = true",
                "license.workspace = true",
                'description = "Part %d of the translated Loquendo TTS 6 engine"' % p,
                "",
                "[dependencies]",
                "loqng-xrt = { workspace = true }",
                "",
                "[features]",
                'cover = ["loqng-xrt/cover"]',
                'prof = ["cover", "loqng-xrt/prof"]',
                ""]))
    return groups


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    out_dir = sys.argv[1]
    names = sys.argv[2:] or DEFAULT
    os.makedirs(out_dir, exist_ok=True)

    mods = [Mod(os.path.join(LIB, n), BASES[n]) for n in DEFAULT
            if n in names or not sys.argv[2:]]

    exports = {}
    for m in mods:
        table, _syms = m.sym_table()
        for k, v in table.items():
            exports.setdefault(k, v)

    img = load(mods)
    hostdata, unresolved = relocate(mods, img, exports)

    # Where each exported name lives, so a PLT call becomes a direct call.
    all_entries = set()
    per_mod = []
    for m in mods:
        text = next(s for s in m.secs if s["name"] == ".text")
        lo = m.base + text["addr"]
        hi = lo + text["size"]
        ins, _s, _n = sweep_rebased(m)
        seeds = {m.base + a for a in func_symbols(m.data, m.secs)}
        seeds |= {m.base + t for t in relocations(m.data, m.secs).values()}
        seeds |= got_computed_rebased(m, ins, lo, hi)
        # Functions whose address the engine computes at run time are named
        # by nothing static. Every `push {..., lr}` is a prologue, so seed
        # them all: a false one from a literal pool is dead code at worst.
        seeds |= {a for a, x in ins.items()
                  if x.mnemonic.startswith("push") and "lr" in x.op_str}
        seeds = {a for a in seeds if lo <= a < hi and a % 4 == 0}
        seen, calls, indirect, tables = walk(ins, seeds, lo, hi)
        entries = (seeds | {t for t in calls if lo <= t < hi}) & seen
        all_entries |= entries
        per_mod.append((m, ins, lo, hi, seen, entries, indirect))

    print("%d modules, %d functions, %d instructions"
          % (len(mods), len(all_entries),
             sum(len(p[4]) for p in per_mod)))
    if unresolved:
        print("host symbols: %s"
              % " ".join("%s(%d)" % (k, v) for k, v in
                         sorted(unresolved.items())))

    # Every block, and the function that can start at it. The engine takes
    # the address of code that is not a function start, so an indirect call
    # has to be able to land anywhere.
    blocks = {}
    parts, stubs, done = [], 0, 0
    for m, ins, lo, hi, seen, entries, indirect in per_mod:
        plt = {m.base + k: v for k, v in plt_names(m.data, m.secs).items()}

        def resolve(name, m=m):
            t = exports.get(name)
            return "f_%08x(c, m, h);" % t if t in all_entries else None

        tr = Fn(m.data, m.secs, plt, all_entries, all_entries, resolve)
        tr.base = m.base
        tr.fmt = "f_%08x"
        chunk, files = [], 0
        for e in sorted(entries):
            try:
                bins, tabs = body(ins, e, all_entries, lo, hi)
                text, labels = emit_function(tr, Func(e, bins, tabs), None,
                                             pieces_of=(4000, 2500))
                for b in labels:
                    blocks.setdefault(b, e)
                done += 1
            except (Unsupported, KeyError, ValueError) as err:
                s = str(err).replace('"', "'")
                text = ["pub fn f_%08x(c: &mut Cpu, m: &mut Mem, h: &mut dyn Host) {" % e,
                        "    let _ = (c, m, h);",
                        '    panic!("f_%08x is not translated: %s");' % (e, s),
                        "}", ""]
                stubs += 1
            chunk += text
            if len(chunk) > 20000:
                parts.append((m, files, chunk))
                chunk, files = [], files + 1
        if chunk:
            parts.append((m, files, chunk))

    groups = write_parts(out_dir, parts)

    with open(os.path.join(out_dir, "lib.rs"), "w", encoding="utf-8",
              newline="\n") as fh:
        fh.write("\n".join(
            ["//! Generated by `tools/engxlate.py` -- do not edit.",
             "//!",
             "//! The Loquendo TTS 6 engine: every function of every module,",
             "//! one Rust statement per ARM instruction, with the loaded",
             "//! memory image beside it. See `HANDOFF.md` §4. The functions",
             "//! are in the `loqng-eng-p*` crates under `parts/`.", ""]
            + ["pub use loqng_eng_p%d::*;" % p for p in range(len(groups))]
            + ["", "mod dispatch;",
               "pub use dispatch::{blocks, call_addr};",
               "mod image;",
               "pub use image::{regions, EXPORTS, HOSTDATA, INIT, MODULES};",
               ""]))

    disp = ["//! Generated by `tools/engxlate.py` -- do not edit.",
            "//!",
            "//! The engine reaches most of itself through module tables and",
            "//! vtables, so an indirect transfer resolves here. Every block",
            "//! is listed, not just every function: the engine takes the",
            "//! address of code that is not a function start, and a",
            "//! translated function can be entered at any of its blocks.",
            "",
            "use loqng_xrt::{Cpu, Host, Mem};", "",
            "type Enter = fn(&mut Cpu, &mut Mem, &mut dyn Host, u32);", "",
            "/// `(block, the function that can start there)`, sorted.",
            "static BLOCKS: &[(u32, Enter)] = &["]
    for b in sorted(blocks):
        disp.append("    (0x%08x, super::f_%08x_at)," % (b, blocks[b]))
    disp += ["];", "",
             "/// Run the code at a guest address. `false` if there is none.",
             "pub fn call_addr(a: u32, c: &mut Cpu, m: &mut Mem,",
             "                 h: &mut dyn Host) -> bool {",
             "    match BLOCKS.binary_search_by_key(&a, |e| e.0) {",
             "        Ok(k) => {",
             "            BLOCKS[k].1(c, m, h, a);",
             "            true",
             "        }",
             "        Err(_) => false,",
             "    }",
             "}",
             "",
             "/// Every block, ascending, with an identifier for the function",
             "/// it belongs to. The gap to the next block is this one's",
             "/// length, which is what turns a count of block entries into a",
             "/// count of instructions; the identifier is what groups them",
             "/// back into functions. Both are for `xtask engprof`.",
             "pub fn blocks() -> impl Iterator<Item = (u32, usize)> {",
             "    BLOCKS.iter().map(|e| (e.0, e.1 as usize))",
             "}",
             ""]
    with open(os.path.join(out_dir, "dispatch.rs"), "w", encoding="utf-8",
              newline="\n") as fh:
        fh.write("\n".join(disp))

    blob, table, off = bytearray(), [], 0
    for b, buf in img.regions:
        table.append((b, off, len(buf)))
        blob += buf
        off += len(buf)
    with open(os.path.join(out_dir, "image.bin"), "wb") as fh:
        fh.write(blob)
    im = ["//! Generated by `tools/engxlate.py` -- do not edit.",
          "//!",
          "//! Every module's loaded image, relocated at the same bases the",
          "//! `loqrs` loader uses, so an address here equals an oracle one.",
          "",
          "static BLOB: &[u8] = include_bytes!(\"image.bin\");", "",
          "/// `(guest base, offset into BLOB, length)`.",
          "pub static IMAGE: &[(u32, usize, usize)] = &["]
    for b, o, n in table:
        im.append("    (0x%08x, %d, %d)," % (b, o, n))
    im += ["];", "",
           "/// The image as the runtime maps it.",
           "pub fn regions() -> Vec<(u32, &'static [u8])> {",
           "    IMAGE.iter().map(|&(b, o, n)| (b, &BLOB[o..o + n])).collect()",
           "}", "",
           "/// Symbols no module defines; the runtime fills these in.",
           "pub static HOSTDATA: &[(&str, u32)] = &["]
    for k, v in sorted(hostdata.items()):
        im.append('    ("%s", 0x%08x),' % (k, v))
    im += ["];", "",
           "/// `(name, base, end)`, in load order, for `dlopen`.",
           "pub static MODULES: &[(&str, u32, u32)] = &["]
    for m in mods:
        im.append('    ("%s", 0x%08x, 0x%08x),'
                  % (m.name, m.base, m.base + m.span))
    im += ["];", "",
           "/// Every exported symbol, for `dlsym` and `ELQGetProc`.",
           "pub static EXPORTS: &[(&str, u32)] = &["]
    for k, v in sorted(exports.items()):
        im.append('    ("%s", 0x%08x),' % (k, v))
    im += ["];", "",
           "/// Module constructors, in the order they must run.",
           "pub static INIT: &[u32] = &["]
    for m in mods:
        for a in m.initialisers(img):
            im.append("    0x%08x," % a)
    im += ["];", ""]
    with open(os.path.join(out_dir, "image.rs"), "w", encoding="utf-8",
              newline="\n") as fh:
        fh.write("\n".join(im))

    files = [os.path.join(out_dir, f) for f in os.listdir(out_dir) if f.endswith(".rs")]
    for p in range(len(groups)):
        src = os.path.join(parts_root(out_dir), "p%d" % p, "src")
        files += [os.path.join(src, f) for f in os.listdir(src)]
    total = sum(os.path.getsize(f) for f in files)
    print("%d translated, %d stubbed; %d files in %d crates, %.1f MB of Rust, %d KB image"
          % (done, stubs, len(files), len(groups) + 1, total / 1e6, len(blob) // 1024))
    for p, g in enumerate(groups):
        print("  p%d  %s" % (p, " ".join("%s_%d" % (m.stem, k) for m, k, _c in g)))
    for m in mods:
        print("  0x%08x..0x%08x  %s" % (m.base, m.base + m.span, m.name))
    return 0


def sweep_rebased(m):
    """`sweep`, with every address already at the module's load base."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    text = next(s for s in m.secs if s["name"] == ".text")
    start, size = m.base + text["addr"], text["size"]
    code = m.data[text["off"]:text["off"] + size]
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = False
    out, pos = {}, 0
    while pos < size:
        got = False
        for x in md.disasm(code[pos:], start + pos):
            out[x.address] = x
            pos = x.address - start + x.size
            got = True
        if not got:
            pos += 4
    return out, start, size


def got_computed_rebased(m, ins, lo, hi):
    from armdis import word_at
    got = next((s for s in m.secs if s["name"] == ".got"), None)
    if got is None:
        return set()
    out, lits = set(), {}
    for a, x in ins.items():
        mm = re.match(r"^(\w+), \[pc, #(-?\w+)\]$", x.op_str)
        if x.mnemonic == "ldr" and mm:
            v = word_at(m.data, m.secs, a + 8 + int(mm.group(2), 0) - m.base)
            if v is not None:
                lits[(a, mm.group(1))] = v
        mm = re.match(r"^(\w+), sl, (\w+)$", x.op_str)
        if x.mnemonic == "add" and mm and mm.group(1) == mm.group(2):
            for back in range(1, 12):
                v = lits.get((a - 4 * back, mm.group(1)))
                if v is not None:
                    t = (m.base + got["addr"] + v) & 0xFFFFFFFF
                    if lo <= t < hi and t % 4 == 0:
                        out.add(t)
                    break
    return out


if __name__ == "__main__":
    sys.exit(main())
