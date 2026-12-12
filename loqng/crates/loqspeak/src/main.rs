//! `loqspeak` — the Loquendo TTS 6 engine as one native binary.
//!
//! No ARM, no interpreter, no emulator, and — when the voice tree is built
//! in — no files beside the executable. The engine is 180,590 ARM
//! instructions translated to Rust; its output is byte-identical to the
//! original on every capture in the corpus.
//!
//! ```text
//! loqdave "Hello there."
//! loqdave --voice DaveMSX --rate 3 "Hello there." hello.wav
//! loqdave --file script.txt -o out.wav
//! type script.txt | loqdave --file - -o - > out.wav
//! loqdave --serve < requests.tsv
//! ```

#[path = "../../../ttsbuild/ttsvoice/cli.rs"]
mod cli;
#[path = "../../../ttsbuild/calver/calver.rs"]
mod calver;
#[path = "../../../ttsbuild/calver/update.rs"]
mod update;

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use loqdave::voices;
use loqdave::wav;
use loqdave::{Engine, Source};

const USAGE: &str = "\
loqspeak — Loquendo TTS 6, natively

USAGE:
    loqdave [options] [text ...] [out.wav]
    loqdave [options] --file <path>|- [out.wav]
    loqdave --serve
    loqdave --ttsvoice voices|speak|serve ...
                         The system-voice protocol, for the SAPI 5, macOS
                         and speech-dispatcher front ends

With no output file the speech plays.

OPTIONS:
    -o, --out <path>     WAV output, as is a last word ending in .wav;
                         `-` is standard output
    -f, --file <path>    Read the text from a file; `-` is standard input
        --voice <name>   Dave, or a voice found on disk (DaveMSX ...)  [Dave]
        --rate <r>       Speed, -10 to 10; 10 is three times as fast,
                         within what the voice allows             [0]
        --pitch <p>      Pitch, -10 to 10                         [0]
        --volume <v>     Volume, 0 to 100                         [100]
        --sample-rate <hz>
                         8000 to 96000; the voice is 16 kHz, so any
                         rate but 8000 and 16000 is resampled from
                         16000. --rate takes it too, from 8000 up [16000]
        --voices <dir>   Also look for voices in <dir>
        --raw            Write headerless 16-bit mono PCM instead of a WAV
        --serve          One request per line on standard input:
                         `<out path><TAB><text>`, one status line per reply
        --lib <dir>      Engine modules, instead of the built-in tree
        --data <dir>     Voice tree, instead of the built-in tree
    -q, --quiet          Only errors
    -h, --help           This
        --version        Version and what is built in
        --check-update   Whether a newer release is out
        --update         Replace this binary with the newest release

Text is read as Latin-1, not UTF-8: the engine is driven with
`InputTextCoding=ansi`, which is one byte per character.
";

fn main() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().collect();
    // --version is run()'s own, which says what is built in too
    if argv.get(1).is_some_and(|a| a != "--version") {
        if let Some(code) = update::handle("loqdave") {
            return ExitCode::from(code as u8);
        }
    }
    loqdave::ttsvoice::set_version(calver::VERSION);
    if argv.get(1).is_some_and(|a| a == "--ttsvoice") {
        return ExitCode::from(loqdave::ttsvoice::run(&argv[2..]) as u8);
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("loqspeak: {e}");
            ExitCode::FAILURE
        }
    }
}

struct Args {
    words: Vec<String>,
    file: Option<String>,
    out: Option<String>,
    raw: bool,
    voice: String,
    /// The sample rate; None is the voice's own.
    hz: Option<u32>,
    /// The protocol's -10..10 speed and pitch, and 0..100 volume.
    speed: f64,
    pitch: f64,
    volume: f64,
    dirs: Vec<PathBuf>,
    serve: bool,
    lib: Option<PathBuf>,
    data: Option<PathBuf>,
    quiet: bool,
}

fn run() -> Result<(), String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return Ok(());
    }
    if argv.iter().any(|a| a == "--version") {
        println!("loqdave {}", calver::VERSION);
        println!(
            "engine: {} modules, {} exports, translated from ARM",
            loqng::eng::MODULES.len(),
            loqng::eng::EXPORTS.len()
        );
        if loqng_voice::present() {
            println!(
                "voice tree: {} files, {:.1} MB built in",
                loqng_voice::FILES.len(),
                loqng_voice::bytes() as f64 / (1024.0 * 1024.0)
            );
        } else {
            println!("voice tree: none built in — pass --lib and --data");
        }
        return Ok(());
    }

    let mut a = parse(&argv)?;

    if a.serve {
        let src = source(&a)?;
        return serve(&src, &a);
    }
    if a.out.is_none() {
        a.out = cli::trailing_out(&mut a.words, a.file.is_some());
    }

    let text = read_text(&a)?;
    if text.trim().is_empty() {
        return Err("no text to speak (try --help)".into());
    }

    // --lib/--data name the tree; otherwise the voice is Dave or one found on
    // disk, by id or name, as --ttsvoice lists them.
    let (src, stem, voice) = if a.lib.is_some() || a.data.is_some() {
        (source(&a)?, a.voice.clone(), None)
    } else {
        let (vs, _) = voices::find(&a.dirs);
        let names: Vec<String> = vs.iter().map(|v| v.name.clone()).collect();
        let v = vs
            .into_iter()
            .find(|v| v.id.eq_ignore_ascii_case(&a.voice) || v.name.eq_ignore_ascii_case(&a.voice))
            .ok_or_else(|| format!("no voice {}; the voices are {}", a.voice, names.join(", ")))?;
        (v.source(), v.stem.clone(), Some(v))
    };
    let hz = a.hz.unwrap_or_else(|| voice.as_ref().map_or(16000, |v| v.rate));
    let text = match &voice {
        Some(v) if a.speed != 0.0 || a.pitch != 0.0 => loqdave::ttsvoice::tagged(v, &text, a.speed, a.pitch),
        None if a.speed != 0.0 || a.pitch != 0.0 => {
            return Err("--rate -10..10 and --pitch need a voice found by --voice, not --lib/--data".into())
        }
        _ => text,
    };

    let t0 = std::time::Instant::now();
    let mut eng = Engine::open(&src, &stem, hz)?;
    let load = t0.elapsed().as_secs_f64();

    let t1 = std::time::Instant::now();
    let mut pcm = eng.say(&text)?;
    let spoke = t1.elapsed().as_secs_f64();
    loqdave::ttsvoice::gain(&mut pcm, a.volume);
    if pcm.is_empty() {
        let log = eng.log();
        return Err(format!(
            "the engine produced no audio{}",
            if log.is_empty() {
                String::new()
            } else {
                format!("\n{}", log.trim_end())
            }
        ));
    }

    let bytes = if a.raw {
        pcm.clone()
    } else {
        wav::wav(&pcm, hz)
    };
    match &a.out {
        Some(out) => write_out(out, &bytes)?,
        None if a.raw => return Err("--raw needs an output file (-o)".into()),
        None => return cli::play_wav(&bytes),
    }

    if !a.quiet {
        let secs = pcm.len() as f64 / 2.0 / hz as f64;
        eprintln!(
            "{} characters -> {secs:.2} s of audio in {spoke:.2} s \
                   ({:.0}x real time); engine ready in {load:.2} s",
            text.len(),
            secs / spoke.max(1e-9)
        );
    }
    Ok(())
}

fn parse(argv: &[String]) -> Result<Args, String> {
    let mut a = Args {
        words: Vec::new(),
        file: None,
        out: None,
        raw: false,
        voice: "Dave".into(),
        hz: None,
        speed: 0.0,
        pitch: 0.0,
        volume: 100.0,
        dirs: Vec::new(),
        serve: false,
        lib: None,
        data: None,
        quiet: false,
    };
    let num = |flag: &str, v: &str| -> Result<f64, String> {
        v.trim().parse::<f64>().ok().filter(|n| n.is_finite()).ok_or_else(|| format!("{flag} {v}: not a number"))
    };
    let hz = |v: f64| -> Result<u32, String> {
        if v.fract() == 0.0 && (8000.0..=96000.0).contains(&v) {
            Ok(v as u32)
        } else {
            Err(format!("sample rate {v}: must be 8000 to 96000"))
        }
    };
    let mut k = 0;
    while k < argv.len() {
        let arg = argv[k].as_str();
        let mut next = |what: &str| -> Result<String, String> {
            k += 1;
            argv.get(k)
                .cloned()
                .ok_or_else(|| format!("{what} needs a value"))
        };
        match arg {
            "-o" | "--out" => a.out = Some(next("--out")?),
            "-f" | "--file" => a.file = Some(next("--file")?),
            "--voice" => a.voice = next("--voice")?,
            // -10..10 is the speed every engine's CLI takes; 8000 and up is
            // the sample rate this flag always meant here
            "--rate" => {
                let v = num("--rate", &next("--rate")?)?;
                if cli::on_scale(v) {
                    a.speed = v;
                } else {
                    a.hz = Some(hz(v).map_err(|_| format!("--rate {v}: -10 to 10, or a sample rate of 8000 to 96000"))?);
                }
            }
            "--sample-rate" => a.hz = Some(hz(num("--sample-rate", &next("--sample-rate")?)?)?),
            "--pitch" => a.pitch = num("--pitch", &next("--pitch")?)?.clamp(-10.0, 10.0),
            "--volume" => a.volume = num("--volume", &next("--volume")?)?.clamp(0.0, 100.0),
            "--voices" => a.dirs.push(PathBuf::from(next("--voices")?)),
            "--lib" => a.lib = Some(PathBuf::from(next("--lib")?)),
            "--data" => a.data = Some(PathBuf::from(next("--data")?)),
            "--raw" => a.raw = true,
            "--serve" => a.serve = true,
            "-q" | "--quiet" => a.quiet = true,
            other if other.starts_with('-') && other != "-" => {
                return Err(format!("unknown option `{other}` (try --help)"));
            }
            other => a.words.push(other.to_string()),
        }
        k += 1;
    }
    Ok(a)
}

/// The built-in tree unless a directory was named, and a clear error if
/// neither is available.
fn source(a: &Args) -> Result<Source, String> {
    match (&a.lib, &a.data) {
        (None, None) if loqng_voice::present() => Ok(Source::BuiltIn),
        (None, None) => Err("this build carries no voice tree; pass \
                             --lib <dir> --data <dir>"
            .into()),
        (Some(l), Some(d)) => Ok(Source::Disk(l.clone(), d.clone())),
        _ => Err("--lib and --data go together".into()),
    }
}

/// Latin-1, one byte per character, because that is what the engine is told
/// it will get. A UTF-8 file is decoded as UTF-8 first when it is valid, so
/// the common case still reads correctly.
fn latin1(raw: Vec<u8>) -> String {
    match String::from_utf8(raw) {
        Ok(s) => s,
        Err(e) => e.into_bytes().iter().map(|&b| b as char).collect(),
    }
}

fn read_text(a: &Args) -> Result<String, String> {
    let raw = match a.file.as_deref() {
        Some("-") => {
            let mut v = Vec::new();
            std::io::stdin()
                .read_to_end(&mut v)
                .map_err(|e| format!("standard input: {e}"))?;
            v
        }
        Some(p) => std::fs::read(p).map_err(|e| format!("{p}: {e}"))?,
        None => return Ok(a.words.join(" ").trim().to_string()),
    };
    Ok(latin1(raw).trim().to_string())
}

fn write_out(path: &str, bytes: &[u8]) -> Result<(), String> {
    if path == "-" {
        let mut o = std::io::stdout().lock();
        o.write_all(bytes)
            .and_then(|_| o.flush())
            .map_err(|e| format!("standard output: {e}"))
    } else {
        std::fs::write(path, bytes).map_err(|e| format!("{path}: {e}"))
    }
}

/// Keep the engine warm and answer one request per line.
///
/// A service pays 0.2 s to load the voice; doing that per utterance is the
/// difference between 6 ms and 200 ms for a short phrase. Input is
/// `<out path><TAB><text>`; output is one line per request, `ok <path>
/// <samples> <seconds>` or `error <message>`, flushed immediately.
fn serve(src: &Source, a: &Args) -> Result<(), String> {
    let t0 = std::time::Instant::now();
    let hz = a.hz.unwrap_or(16000);
    let mut eng = Engine::open(src, &a.voice, hz)?;
    if !a.quiet {
        eprintln!(
            "loqspeak ready in {:.2} s: {} at {} Hz, {}",
            t0.elapsed().as_secs_f64(),
            a.voice,
            hz,
            if matches!(src, Source::BuiltIn) {
                "built-in voice tree"
            } else {
                "voice tree from disk"
            }
        );
    }

    let mut input = Vec::new();
    std::io::stdin()
        .read_to_end(&mut input)
        .map_err(|e| format!("standard input: {e}"))?;
    let out = std::io::stdout();
    let mut out = out.lock();

    for line in latin1(input).lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (path, text) = match line.split_once('\t') {
            Some((p, t)) => (p.trim(), t),
            None => {
                writeln!(out, "error no tab in request").ok();
                out.flush().ok();
                continue;
            }
        };
        let t = std::time::Instant::now();
        let reply = eng.say(text).and_then(|pcm| {
            if pcm.is_empty() {
                return Err("no audio".into());
            }
            let bytes = if a.raw {
                pcm.clone()
            } else {
                wav::wav(&pcm, hz)
            };
            write_out(path, &bytes)?;
            Ok(pcm.len() / 2)
        });
        match reply {
            Ok(n) => writeln!(out, "ok {path} {n} {:.3}", t.elapsed().as_secs_f64()).ok(),
            Err(e) => writeln!(out, "error {e}").ok(),
        };
        out.flush().ok();
    }
    Ok(())
}
