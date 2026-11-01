#!/usr/bin/env python3
"""Decide whether a WAV is speech or noise, without listening to it.

A codec port that is subtly wrong still produces a waveform with a plausible
RMS, so "it is not silent" proves very little. Three properties separate voiced
speech from the noise a broken codebook produces, and all three are cheap:

  1. **Periodicity.** Voiced frames autocorrelate strongly at a lag in the
     human pitch range. Noise does not, at any lag.
  2. **A stable pitch track.** Real speech holds a pitch for tens of
     milliseconds and moves smoothly. A spurious correlation peak jumps at
     random between frames.
  3. **Spectral tilt.** Speech has far more energy below 1 kHz than above
     3 kHz. Broken fixed-codebook output is close to flat.

A decoder with the wrong LSP ladder still passes (1) -- pitch comes from the
adaptive codebook -- but fails (3), because the synthesis filter is what shapes
the spectrum. Together the three separate the failure modes seen so far.

Usage:  isspeech.py <file.wav> [more.wav ...]
"""
import struct
import sys
import wave


def read_wav(path):
    with wave.open(path, "rb") as w:
        if w.getsampwidth() != 2 or w.getnchannels() != 1:
            raise SystemExit("%s: expected 16-bit mono" % path)
        rate = w.getframerate()
        n = w.getnframes()
        raw = w.readframes(n)
    return rate, list(struct.unpack("<%dh" % n, raw))


def autocorr_pitch(x, rate, lo_hz=60.0, hi_hz=320.0):
    """Best lag by normalised autocorrelation, and its strength in 0..1."""
    lo = int(rate / hi_hz)
    hi = min(int(rate / lo_hz), len(x) - 1)
    if hi <= lo:
        return 0, 0.0
    energy = sum(v * v for v in x)
    if energy <= 0:
        return 0, 0.0

    best_lag, best = 0, 0.0
    for lag in range(lo, hi):
        num = 0
        den_b = 0
        for i in range(len(x) - lag):
            num += x[i] * x[i + lag]
            den_b += x[i + lag] * x[i + lag]
        if den_b <= 0:
            continue
        # Normalise by both windows so loud frames do not dominate.
        den_a = sum(x[i] * x[i] for i in range(len(x) - lag))
        if den_a <= 0:
            continue
        r = num / ((den_a * den_b) ** 0.5)
        if r > best:
            best, best_lag = r, lag
    return best_lag, best


def goertzel(x, rate, freq):
    """Energy at one frequency, without pulling in a full FFT dependency."""
    n = len(x)
    k = int(0.5 + (n * freq) / rate)
    w = (2.0 * 3.141592653589793 * k) / n
    cw = 2.0 * __import__("math").cos(w)
    s0 = s1 = s2 = 0.0
    for v in x:
        s0 = v + cw * s1 - s2
        s2, s1 = s1, s0
    return s1 * s1 + s2 * s2 - cw * s1 * s2


def band_energy(x, rate, lo, hi, steps=8):
    total = 0.0
    for i in range(steps):
        f = lo + (hi - lo) * (i + 0.5) / steps
        total += goertzel(x, rate, f)
    return total / steps


def analyse(path):
    rate, x = read_wav(path)
    win = int(rate * 0.030)          # 30 ms
    hop = int(rate * 0.015)
    peak = max(abs(v) for v in x) if x else 0
    rms = (sum(v * v for v in x) / len(x)) ** 0.5 if x else 0.0

    pitches = []
    strengths = []
    low_e = 0.0
    high_e = 0.0
    frames = 0
    for start in range(0, len(x) - win, hop):
        f = x[start:start + win]
        fr = (sum(v * v for v in f) / win) ** 0.5
        if fr < rms * 0.35:          # skip silence and unvoiced frames
            continue
        lag, r = autocorr_pitch(f, rate)
        if lag:
            pitches.append(rate / lag)
            strengths.append(r)
        low_e += band_energy(f, rate, 200.0, 1000.0)
        high_e += band_energy(f, rate, 3000.0, 7000.0)
        frames += 1
        if frames >= 60:             # 60 windows is plenty and keeps this fast
            break

    voiced = [p for p, s in zip(pitches, strengths) if s > 0.5]
    med = sorted(voiced)[len(voiced) // 2] if voiced else 0.0
    strong = sum(1 for s in strengths if s > 0.5)
    frac = strong / len(strengths) if strengths else 0.0
    tilt = low_e / high_e if high_e > 0 else 0.0

    # Frame-to-frame pitch jitter among voiced frames: speech is smooth.
    jumps = 0
    for a, b in zip(voiced, voiced[1:]):
        if b > 0 and abs(a - b) / b > 0.25:
            jumps += 1
    jitter = jumps / max(1, len(voiced) - 1)

    print(path)
    print("  %d samples at %d Hz (%.2fs), peak %d, rms %.0f"
          % (len(x), rate, len(x) / rate, peak, rms))
    print("  voiced frames      %.0f%% (periodicity > 0.5)" % (100 * frac))
    print("  median pitch       %.0f Hz" % med)
    print("  pitch jitter       %.0f%% of voiced frames jump > 25%%" % (100 * jitter))
    print("  spectral tilt      %.1fx more energy at 200-1000 Hz than 3-7 kHz" % tilt)

    verdict = []
    if frac < 0.25:
        verdict.append("little periodicity -- looks like noise")
    if voiced and not (60 <= med <= 320):
        verdict.append("median pitch %.0f Hz is outside the human range" % med)
    if jitter > 0.5:
        verdict.append("pitch track is unstable")
    if tilt < 2.0:
        verdict.append("spectrum is too flat for speech")
    if verdict:
        print("  VERDICT: suspect -- " + "; ".join(verdict))
        return 1
    print("  VERDICT: speech-like on all three measures")
    return 0


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    bad = 0
    for p in sys.argv[1:]:
        bad |= analyse(p)
        print()
    return bad


if __name__ == "__main__":
    sys.exit(main())
