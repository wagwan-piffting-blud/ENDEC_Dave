//! `xtask oraclesay` — one utterance through the ARM engine, at any rate.
//!
//! ```text
//! xtask oraclesay --rate 44100 -o arm.raw "\speed=70 Hello there."
//! ```
//!
//! The corpus is all 16 kHz, so this is how another rate, or a control tag,
//! gets an authority to compare `loqdave --raw` against. Raw 16-bit
//! little-endian mono, the same bytes `loqdave --raw` writes.
//!
//! ```text
//! xtask oraclesay --fon "The \fE-n-d-`E-kh is ready." "The endec is ready."
//! ```
//!
//! `--fon` instead prints the phones the Fon stage chose for each text, one
//! line per text: what a tag or a transcription actually did.

use loqng::Stage;
use loqng_oracle::{Oracle, OracleConfig};

use crate::{flag, Paths};

pub fn run(p: &Paths, args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--fon") {
        return fon(p, args);
    }
    let rate = flag(args, "--rate")
        .map(|s| s.parse::<u32>().map_err(|e| format!("--rate: {e}")))
        .transpose()?
        .unwrap_or(16000);
    let out = flag(args, "-o").ok_or("-o <file> is required")?;
    let text = args
        .last()
        .filter(|t| !t.starts_with('-') && **t != out)
        .ok_or("no text")?;

    // loqdave's rule: the engine emits nothing until it sees a sentence end.
    let mut say = text.clone();
    if !say.trim_end().ends_with(['.', '!', '?', ';', ':']) {
        say.push('.');
    }

    let mut cfg = OracleConfig::new(&p.lib_dir, &p.data_dir);
    cfg.sample_rate = rate;
    let mut oracle = Oracle::open(&cfg)?;
    let c = oracle.capture(&say)?;
    std::fs::write(&out, &c.audio).map_err(|e| format!("{out}: {e}"))?;
    eprintln!("{} samples at {rate} Hz", c.samples());
    Ok(())
}

fn fon(p: &Paths, args: &[String]) -> Result<(), String> {
    let cfg = OracleConfig::new(&p.lib_dir, &p.data_dir).with_stage_dump(Stage::Fon);
    let mut oracle = Oracle::open(&cfg)?;
    for text in args.iter().filter(|a| *a != "--fon") {
        let mut say = text.clone();
        if !say.trim_end().ends_with(['.', '!', '?', ';', ':']) {
            say.push('.');
        }
        let c = oracle.capture(&say)?;
        let phones: Vec<&str> = c
            .stage(Stage::Fon)
            .unwrap_or("")
            .lines()
            .filter_map(|l| l.split('\t').next())
            .filter(|s| !s.is_empty())
            .collect();
        println!("{text}\t{}", phones.join(" "));
    }
    Ok(())
}
