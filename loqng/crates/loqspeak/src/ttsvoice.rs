//! `--ttsvoice voices|speak|serve`: the contract in ttsbuild's
//! `ttsvoice/PROTOCOL.md`, which the SAPI 5, macOS and speech-dispatcher
//! front ends drive. The CLI and the GUI hand their arguments here before
//! anything else.
//!
//! Text arrives as UTF-8 and goes to the engine as Latin-1, anything outside
//! it as `?`. Loquendo's `\` tags in it are honoured, as Loquendo's own SAPI
//! voices honoured them, and every request starts from the voice's defaults.
//! `rate` and `pitch` become `\speed=` and `\pitch=` in front of the text, on
//! the scale the voice's descriptor gives them; `volume` is a gain on the
//! samples.

use std::ffi::OsString;
use std::io::{BufRead, Read, Write};
use std::path::PathBuf;

use crate::engine::Engine;
use crate::voices::{self, Voice};
use crate::wav;

pub const ENGINE: &str = "loqdave";
pub const PRODUCT: &str = "LoqDave";
const VENDOR: &str = "wagwan-piffting-blud";
/// The largest `A` frame; the engine renders an utterance whole.
const FRAME: usize = 64 * 1024;

const USAGE: &str = "\
usage: loqdave --ttsvoice voices [--voices <dir>]...
       loqdave --ttsvoice speak --voice <id> [--rate R] [--pitch P] [--volume V] [--wav] [--voices <dir>]...
       loqdave --ttsvoice serve [--voices <dir>]...";

enum Fail {
    Usage(String),
    Run(String),
}

static VERSION: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

/// The release the executable is (ttsbuild/calver), reported by `voices`;
/// set at start, as a library reading it at compile time would compile again
/// on every release.
pub fn set_version(v: &'static str) {
    let _ = VERSION.set(v);
}

fn version() -> &'static str {
    VERSION.get().copied().unwrap_or("dev")
}

/// `args` is everything after `--ttsvoice`; the result is the exit code.
pub fn run(args: &[OsString]) -> i32 {
    let (cmd, rest) = match args.split_first() {
        Some((c, r)) => (c.to_string_lossy().into_owned(), r),
        None => (String::new(), args),
    };
    let r = match cmd.as_str() {
        "voices" => opts(rest, false).and_then(|o| list(&o)),
        "speak" => opts(rest, true).and_then(|o| speak(&o)),
        "serve" => opts(rest, false).and_then(|o| serve(&o)),
        "" => Err(Fail::Usage("no command".into())),
        other => Err(Fail::Usage(format!("unknown command {other}"))),
    };
    match r {
        Ok(()) => 0,
        Err(Fail::Usage(m)) => {
            eprintln!("{ENGINE} --ttsvoice: {m}\n{USAGE}");
            2
        }
        Err(Fail::Run(m)) => {
            eprintln!("{ENGINE} --ttsvoice: {m}");
            1
        }
    }
}

struct Opts {
    dirs: Vec<PathBuf>,
    voice: Option<String>,
    rate: f64,
    pitch: f64,
    volume: f64,
    wav: bool,
}

fn opts(args: &[OsString], speak: bool) -> Result<Opts, Fail> {
    let mut o = Opts {
        dirs: Vec::new(),
        voice: None,
        rate: 0.0,
        pitch: 0.0,
        volume: 100.0,
        wav: false,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let flag = a.to_string_lossy();
        let mut value = || {
            it.next()
                .ok_or_else(|| Fail::Usage(format!("{flag} needs a value")))
        };
        match (flag.as_ref(), speak) {
            ("--voices", _) => o.dirs.push(PathBuf::from(value()?)),
            ("--voice", true) => o.voice = Some(value()?.to_string_lossy().into_owned()),
            ("--rate", true) => o.rate = number(&flag, value()?)?,
            ("--pitch", true) => o.pitch = number(&flag, value()?)?,
            ("--volume", true) => o.volume = number(&flag, value()?)?,
            ("--wav", true) => o.wav = true,
            _ => return Err(Fail::Usage(format!("unexpected argument {flag}"))),
        }
    }
    Ok(o)
}

fn number(flag: &str, v: &OsString) -> Result<f64, Fail> {
    v.to_str()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|n| n.is_finite())
        .ok_or_else(|| Fail::Usage(format!("{flag} {}: not a number", v.to_string_lossy())))
}

fn json(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn list(o: &Opts) -> Result<(), Fail> {
    let (vs, skipped) = voices::find(&o.dirs);
    for s in skipped {
        eprintln!("{ENGINE} --ttsvoice: not listed: {s}");
    }
    let mut j = format!(
        "{{\n    \"protocol\": 1,\n    \"engine\": {},\n    \"product\": {},\n    \
         \"version\": {},\n    \"vendor\": {},\n    \"voices\": [",
        json(ENGINE),
        json(PRODUCT),
        json(version()),
        json(VENDOR)
    );
    for (k, v) in vs.iter().enumerate() {
        let source = v.data.as_ref().map_or_else(
            || "built-in".to_string(),
            |d| d.to_string_lossy().into_owned(),
        );
        j.push_str(if k == 0 { "\n" } else { ",\n" });
        j.push_str(&format!(
            "        {{\n            \"id\": {},\n            \"name\": {},\n            \
             \"lang\": {},\n            \"gender\": {},\n            \"age\": {},\n            \
             \"sample_rate\": {},\n            \"source\": {}\n        }}",
            json(&v.id),
            json(&v.name),
            json(&v.lang),
            json(v.gender),
            json(v.age),
            v.rate,
            json(&source)
        ));
    }
    j.push_str(if vs.is_empty() {
        "]\n}\n"
    } else {
        "\n    ]\n}\n"
    });
    let mut out = std::io::stdout().lock();
    out.write_all(j.as_bytes())
        .and_then(|_| out.flush())
        .map_err(|e| Fail::Run(format!("standard output: {e}")))
}

fn blank(text: &str) -> bool {
    text.trim_start_matches('\u{feff}').trim().is_empty()
}

/// `\speed=` or `\pitch=` for `factor` times the voice's normal value: the
/// tag's 0..50 spans the descriptor's low..normal, 50..100 normal..high.
fn level(factor: f64, [lo, mid, hi]: [f64; 3]) -> u32 {
    let v = (mid * factor).clamp(lo, hi);
    let n = if v < mid && mid > lo {
        50.0 * (v - lo) / (mid - lo)
    } else if v > mid && hi > mid {
        50.0 + 50.0 * (v - mid) / (hi - mid)
    } else {
        50.0
    };
    n.round().clamp(0.0, 100.0) as u32
}

/// The text as the engine gets it. Tags only where they change something, so
/// the defaults render exactly what `loqdave` renders for the same text. The
/// CLI's --rate and --pitch use it too.
pub fn tagged(v: &Voice, text: &str, rate: f64, pitch: f64) -> String {
    let speed = level(3f64.powf(rate.clamp(-10.0, 10.0) / 10.0), v.speed);
    let base = level(2f64.powf(pitch.clamp(-10.0, 10.0) / 20.0), v.baseline);
    let mut s = String::new();
    for (tag, n) in [("speed", speed), ("pitch", base)] {
        if n != 50 {
            s.push_str(&format!("\\{tag}={n} "));
        }
    }
    s.push_str(text.trim_start_matches('\u{feff}').trim());
    // A phonetic tag runs to the next space, and `Engine::say` appends a full
    // stop to text without one: glued on, it would be read as a phone.
    let last = s.rsplit(char::is_whitespace).next().unwrap_or("");
    if last.starts_with("\\f") || last.starts_with("\\SAMPA=") {
        s.push_str(" .");
    }
    s
}

/// `volume` (0..100) as a gain on 16-bit samples, rounded half away from zero.
pub fn gain(pcm: &mut [u8], volume: f64) {
    let v = volume.clamp(0.0, 100.0).round() as i32;
    if v == 100 {
        return;
    }
    for b in pcm.chunks_exact_mut(2) {
        let s = i16::from_le_bytes([b[0], b[1]]) as i32 * v;
        let s = (s + if s < 0 { -50 } else { 50 }) / 100;
        b.copy_from_slice(&(s as i16).to_le_bytes());
    }
}

fn open(v: &Voice) -> Result<Engine, String> {
    Engine::open(&v.source(), &v.stem, v.rate)
}

fn say(
    eng: &mut Engine,
    v: &Voice,
    text: &str,
    rate: f64,
    pitch: f64,
    volume: f64,
) -> Result<Vec<u8>, String> {
    let r = eng.say(&tagged(v, text, rate, pitch));
    let log = eng.log();
    if !log.trim().is_empty() {
        eprintln!("{}", log.trim_end());
    }
    let mut pcm = r?;
    gain(&mut pcm, volume);
    Ok(pcm)
}

fn speak(o: &Opts) -> Result<(), Fail> {
    let id = o
        .voice
        .as_deref()
        .ok_or_else(|| Fail::Usage("speak needs --voice <id>".into()))?;
    let (vs, _) = voices::find(&o.dirs);
    let v = vs
        .iter()
        .find(|v| v.id == id)
        .ok_or_else(|| Fail::Run(format!("no voice {id}")))?;
    let mut raw = Vec::new();
    std::io::stdin()
        .read_to_end(&mut raw)
        .map_err(|e| Fail::Run(format!("standard input: {e}")))?;
    let text = String::from_utf8_lossy(&raw);
    let pcm = if blank(&text) {
        Vec::new()
    } else {
        let mut eng = open(v).map_err(Fail::Run)?;
        say(&mut eng, v, &text, o.rate, o.pitch, o.volume).map_err(Fail::Run)?
    };
    let bytes = if o.wav { wav::wav(&pcm, v.rate) } else { pcm };
    let mut out = std::io::stdout().lock();
    out.write_all(&bytes)
        .and_then(|_| out.flush())
        .map_err(|e| Fail::Run(format!("standard output: {e}")))
}

struct Request {
    id: String,
    rate: f64,
    pitch: f64,
    volume: f64,
    nbytes: usize,
}

/// `speak <id> <rate> <pitch> <volume> <nbytes>`
fn request(head: &str) -> Option<Request> {
    let w: Vec<&str> = head.split_ascii_whitespace().collect();
    let ["speak", id, rate, pitch, volume, n] = w[..] else {
        return None;
    };
    let num = |s: &str| s.parse::<f64>().ok().filter(|x| x.is_finite());
    Some(Request {
        id: id.to_string(),
        rate: num(rate)?,
        pitch: num(pitch)?,
        volume: num(volume)?,
        nbytes: n.parse().ok()?,
    })
}

fn frame(out: &mut impl Write, kind: u8, body: &[u8]) -> std::io::Result<()> {
    out.write_all(&[kind])?;
    out.write_all(&(body.len() as u32).to_le_bytes())?;
    out.write_all(body)
}

/// Through the engine already open when it is voice `k`'s. Opening another
/// drops it, which parks its engine thread for good (`Runtime`'s `Drop`); so
/// does a failed render, so that the next request starts on a fresh one.
fn render(
    warm: &mut Option<(usize, Engine)>,
    vs: &[Voice],
    k: usize,
    req: &Request,
    text: &str,
) -> Result<Vec<u8>, String> {
    if warm.as_ref().is_some_and(|(w, _)| *w != k) {
        *warm = None;
    }
    if warm.is_none() {
        *warm = Some((k, open(&vs[k])?));
    }
    let (_, eng) = warm.as_mut().expect("opened above");
    let r = say(eng, &vs[k], text, req.rate, req.pitch, req.volume);
    if r.is_err() {
        *warm = None;
    }
    r
}

fn serve(o: &Opts) -> Result<(), Fail> {
    let (vs, _) = voices::find(&o.dirs);
    let mut input = std::io::stdin().lock();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let io = |e: std::io::Error| Fail::Run(format!("standard output: {e}"));
    let mut warm: Option<(usize, Engine)> = None;
    let mut line = Vec::new();
    loop {
        line.clear();
        if input
            .read_until(b'\n', &mut line)
            .map_err(|e| Fail::Run(format!("standard input: {e}")))?
            == 0
        {
            return Ok(());
        }
        let head = String::from_utf8_lossy(&line);
        let head = head.trim();
        if head.is_empty() {
            continue;
        }
        if head == "quit" {
            return Ok(());
        }
        let Some(req) = request(head) else {
            let m = format!("cannot parse the request {head:?}");
            frame(&mut out, b'X', m.as_bytes())
                .and_then(|_| out.flush())
                .map_err(io)?;
            return Err(Fail::Run(m));
        };
        let mut raw = Vec::new();
        (&mut input)
            .take(req.nbytes as u64)
            .read_to_end(&mut raw)
            .map_err(|e| Fail::Run(format!("standard input: {e}")))?;
        if raw.len() < req.nbytes {
            let m = format!("the text ends after {} of {} bytes", raw.len(), req.nbytes);
            frame(&mut out, b'X', m.as_bytes())
                .and_then(|_| out.flush())
                .map_err(io)?;
            return Err(Fail::Run(m));
        }
        let text = String::from_utf8_lossy(&raw);

        let reply = match vs.iter().position(|v| v.id == req.id) {
            None => Err(format!("no voice {}", req.id)),
            Some(k) if blank(&text) => Ok((vs[k].rate, Vec::new())),
            Some(k) => render(&mut warm, &vs, k, &req, &text).map(|pcm| (vs[k].rate, pcm)),
        };
        match reply {
            Ok((rate, pcm)) => {
                frame(&mut out, b'F', &rate.to_le_bytes()).map_err(io)?;
                for c in pcm.chunks(FRAME) {
                    frame(&mut out, b'A', c).map_err(io)?;
                }
                frame(&mut out, b'E', &[]).map_err(io)?;
            }
            Err(e) => frame(&mut out, b'X', e.as_bytes()).map_err(io)?,
        }
        out.flush().map_err(io)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEED: [f64; 3] = [50.0, 128.0, 250.0];

    #[test]
    fn rate_0_is_the_engine_default_and_the_ends_clamp() {
        assert_eq!(level(1.0, SPEED), 50);
        assert_eq!(level(3.0, SPEED), 100);
        assert_eq!(level(1.0 / 3.0, SPEED), 0);
        // 128 * 3^0.5 = 221.7, 23% short of 250 on the upper half
        assert_eq!(level(3f64.powf(0.5), SPEED), 88);
    }

    #[test]
    fn a_degenerate_scale_stays_at_50() {
        assert_eq!(level(2.0, [100.0, 100.0, 100.0]), 50);
    }

    #[test]
    fn requests_parse_and_bad_ones_do_not() {
        let r = request("speak dave -2.5 0 80 17").unwrap();
        assert_eq!(
            (r.id.as_str(), r.rate, r.pitch, r.volume, r.nbytes),
            ("dave", -2.5, 0.0, 80.0, 17)
        );
        assert!(request("speak dave 0 0 100").is_none());
        assert!(request("say dave 0 0 100 3").is_none());
        assert!(request("speak dave x 0 100 3").is_none());
        assert!(request("speak dave 0 0 100 -1").is_none());
    }

    #[test]
    fn half_volume_halves_and_rounds_away_from_zero() {
        let mut pcm: Vec<u8> = [1000i16, -1000, 3, -3, i16::MIN]
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect();
        gain(&mut pcm, 50.0);
        let out: Vec<i16> = pcm
            .chunks_exact(2)
            .map(|b| i16::from_le_bytes([b[0], b[1]]))
            .collect();
        assert_eq!(out, [500, -500, 2, -2, -16384]);
    }

    #[test]
    fn json_escapes_paths_and_quotes() {
        assert_eq!(json(r#"Z:\a "b""#), r#""Z:\\a \"b\"""#);
        assert_eq!(json("\u{1}"), r#""\u0001""#);
    }
}
