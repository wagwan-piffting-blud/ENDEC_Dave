//! Sample-rate conversion, for every rate the voice data does not have.
//!
//! Integer arithmetic only, so the bytes are the same on every platform:
//! the kernel is a committed table (`resample_table.rs`), every position is
//! an exact rational, and the one division per tap truncates the same way
//! everywhere.
//!
//! Output sample `n` sits at input time `t = n * from / to`. It is the sum of
//! `x[k] * rho * h((t - k) * rho)` over the taps in reach, where `h` is the
//! windowed sinc and `rho` scales its cutoff to 95% of the lower Nyquist.
//! The kernel is symmetric, so there is no delay to compensate.

use crate::resample_table::{KERNEL, PHASES, ZEROS};

const ROLL_N: i64 = 19;
const ROLL_D: i64 = 20;

/// Little-endian 16-bit mono at `from` Hz, to the same at `to` Hz.
pub fn resample(pcm: &[u8], from: u32, to: u32) -> Vec<u8> {
    if from == to {
        return pcm.to_vec();
    }
    let x: Vec<i64> = pcm
        .chunks_exact(2)
        .map(|b| i16::from_le_bytes([b[0], b[1]]) as i64)
        .collect();
    let (fi, fo) = (from as i64, to as i64);
    let (rho_n, rho_d) = if fo < fi {
        (ROLL_N * fo, ROLL_D * fi)
    } else {
        (ROLL_N, ROLL_D)
    };
    // Input samples either side of `t` that the kernel reaches.
    let reach = (ZEROS as i64 * rho_d + rho_n - 1) / rho_n + 1;
    let last = (ZEROS * PHASES) as i64;
    let den = fo * rho_d;
    let scale = (rho_d as i128) << 30;

    let n_out = (x.len() as i64 * fo + fi / 2) / fi;
    let mut out = Vec::with_capacity(n_out as usize * 2);
    for n in 0..n_out {
        let t = n * fi;
        let centre = t / fo;
        let lo = (centre - reach).max(0);
        let hi = (centre + reach).min(x.len() as i64 - 1);
        let mut acc: i64 = 0;
        for k in lo..=hi {
            let pos = (t - k * fo).abs() * rho_n * PHASES as i64;
            let idx = pos / den;
            if idx >= last {
                continue;
            }
            let frac = ((pos % den) << 16) / den;
            let a = KERNEL[idx as usize] as i64;
            let b = KERNEL[idx as usize + 1] as i64;
            acc += x[k as usize] * (a + (((b - a) * frac) >> 16));
        }
        let num = acc as i128 * rho_n as i128;
        let y = (2 * num + scale).div_euclid(2 * scale);
        let y = y.clamp(i16::MIN as i128, i16::MAX as i128) as i16;
        out.extend_from_slice(&y.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pcm(v: &[i16]) -> Vec<u8> {
        v.iter().flat_map(|s| s.to_le_bytes()).collect()
    }

    fn samples(b: &[u8]) -> Vec<i16> {
        b.chunks_exact(2).map(|c| i16::from_le_bytes([c[0], c[1]])).collect()
    }

    #[test]
    fn same_rate_is_untouched() {
        let x = pcm(&[1, -2, 3, i16::MAX, i16::MIN]);
        assert_eq!(resample(&x, 16000, 16000), x);
    }

    #[test]
    fn length_follows_the_ratio() {
        let x = pcm(&vec![0; 16000]);
        for to in [11025, 22050, 32000, 44100, 48000] {
            assert_eq!(resample(&x, 16000, to).len() / 2, to as usize);
        }
    }

    #[test]
    fn dc_survives_away_from_the_edges() {
        let x = pcm(&vec![10000; 4000]);
        for to in [11025, 22050, 44100] {
            let y = samples(&resample(&x, 16000, to));
            let mid = &y[y.len() / 4..3 * y.len() / 4];
            assert!(mid.iter().all(|&s| (s - 10000).abs() <= 2), "{to}: {:?}", &mid[..8]);
        }
    }

    /// A 1 kHz tone keeps its frequency: zero crossings per second, at the
    /// new rate, stay at 2000.
    #[test]
    fn a_tone_keeps_its_pitch() {
        let x: Vec<i16> = (0..16000)
            .map(|n| {
                // Integer triangle wave at 1 kHz: 16 samples a period.
                let p = (n % 16) as i32;
                let tri = if p < 8 { p * 2 - 8 } else { 24 - p * 2 };
                (tri * 2000) as i16
            })
            .collect();
        for to in [22050, 44100] {
            let y = samples(&resample(&pcm(&x), 16000, to));
            let crossings = y.windows(2).filter(|w| (w[0] < 0) != (w[1] < 0)).count();
            assert!((1990..=2010).contains(&crossings), "{to}: {crossings}");
        }
    }
}
