#!/usr/bin/env python3
"""Attribute raw loqdave profile samples to the enclosing loqmsx function.

`PORTING.md` warns against deriving extents by pairing push/pop, which merges
neighbours. These starts come from Ghidra's own function list, so each sample
lands in the function that really contains it.

Usage: attribute.py <prof.txt> [module]
"""
import re
import sys
from collections import defaultdict

# loqmsx.so function starts, as ELF vaddrs (Ghidra address - 0x10000).
STARTS = [
    0xdd8, 0xdec, 0xe20, 0xef4, 0x1038, 0x114c, 0x1280, 0x1320, 0x13e0,
    0x1460, 0x14ac, 0x153c, 0x16fc, 0x1764, 0x1c88, 0x1d90, 0x1f2c, 0x1fb0,
    0x215c, 0x22c4, 0x240c, 0x2550, 0x2654, 0x26f8, 0x2794, 0x2998, 0x2c44,
    0x2f00, 0x3118, 0x3be4, 0x3c98, 0x3cd0, 0x3dd8, 0x3e30, 0x3eb0, 0x3ec8,
    0x4150, 0x4670, 0x4684, 0x46c0, 0x46dc, 0x470c, 0x4800, 0x4990, 0x4bd8,
    0x4c50, 0x5718, 0x5b38, 0x5df4, 0x5ef8, 0x6500, 0x69bc, 0x6a70, 0x6bd4,
    0x6c40, 0x6c88, 0x708c, 0x7414, 0x75f4, 0x7748, 0x77d0, 0x7fb8, 0x80a8,
    0x814c, 0x81d4, 0x81dc, 0x81e4, 0x81ec, 0x8204, 0x8244, 0x8280, 0x8314,
    0x835c, 0x864c, 0x8690, 0x9990, 0x9a6c, 0xadd8, 0xaecc, 0xb610, 0xb914,
    0xbb7c, 0xbda0, 0xbe50, 0xbf64, 0xc0e0, 0xc1f4, 0xc308, 0xc518, 0xc5bc,
    0xd0e0, 0xd5f4, 0xd62c, 0xd664, 0xd6b8, 0xd8cc, 0xdaec, 0xdd9c, 0xdf6c,
    0xe4f8, 0xf1ec, 0xf3e8, 0xf660, 0xfa98, 0x1076c, 0x10790, 0x107b8,
    0x107cc, 0x10920, 0x10934, 0x10948, 0x1095c, 0x109c8, 0x10b60, 0x10b94,
    0x10bc8, 0x10bfc, 0x10c30, 0x10c64, 0x10cdc, 0x10d04, 0x10e24, 0x10f04,
    0x1103c,
]

# What has been identified so far, by vaddr.
NAMES = {
    0x14ac: "speex_bits_unpack_unsigned (ported)",
    0x153c: "split_cb_shape_sign_unquant (ported)",
    0x1d90: "compute_rms16 (ported)",
    0x22c4: "iir_mem 32-bit (ported)",
    0x2c44: "fir2x / QMF synthesis (ported)",
    0x3c98: "signal_mul (ported)",
    0x3cd0: "iir_mem 16-bit (ported)",
    0x4800: "loqmsx export / dispatch",
    0x48d0: "Decode",
    0x4990: "Open",
    0x4bd8: "Close",
    0x5718: "frame (per-frame decode core)",
    0x6500: "lsp_to_lpc (ported)",
    0x69bc: "lsp_enforce_margin (ported)",
    0x6a70: "lsp_interpolate (ported)",
    0x7414: "pitch_unquant_3tap (ported)",
    0x7fb8: "spx_sqrt (ported)",
    0x864c: "DESTRUCTOR (7 frees) -- takes ZERO samples",
    0x8690: "nb_decode",
    0xc5bc: "sb_decode",
    # 0x107b8 is 20 bytes: it is the mode->dec dispatcher, NOT nb_decode.
    # An earlier note had it the other way round.
    0x107b8: "mode->dec dispatcher",
    0x10920: "speex_decode_int",
    0x10948: "speex_decoder_ctl",
    0x1076c: "speex_decoder_init",
}


def main():
    path = sys.argv[1]
    module = sys.argv[2] if len(sys.argv) > 2 else "loqmsx.so"
    starts = sorted(STARTS)

    buckets = defaultdict(int)
    total = 0
    grand = 0
    rx = re.compile(r"^(\S+)\+0x([0-9a-fA-F]+)\s+(\d+)")
    for line in open(path):
        m = rx.match(line)
        if not m:
            continue
        mod, addr, n = m.group(1), int(m.group(2), 16), int(m.group(3))
        grand += n
        if mod != module:
            continue
        total += n
        # Enclosing function: the greatest start <= addr.
        lo, hi = 0, len(starts) - 1
        best = None
        while lo <= hi:
            mid = (lo + hi) // 2
            if starts[mid] <= addr:
                best = starts[mid]
                lo = mid + 1
            else:
                hi = mid - 1
        buckets[best] += n

    print("%s: %d samples of %d total (%.1f%%)"
          % (module, total, grand, 100.0 * total / grand if grand else 0))
    print()
    print("%-10s %12s %7s %7s  %s" % ("vaddr", "samples", "%mod", "%all", "what"))
    print("-" * 72)
    for start, n in sorted(buckets.items(), key=lambda kv: -kv[1])[:14]:
        if start is None:
            continue
        print("%-10s %12d %6.1f%% %6.1f%%  %s"
              % ("0x%x" % start, n, 100.0 * n / total, 100.0 * n / grand,
                 NAMES.get(start, "")))


if __name__ == "__main__":
    main()
