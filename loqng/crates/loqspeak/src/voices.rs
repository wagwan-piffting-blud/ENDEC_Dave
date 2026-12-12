//! Which voices this build can speak: those in its built-in tree, then any
//! Loquendo voice on disk that the translated engine can drive.
//!
//! A voice is a descriptor, `<data>/<Name>.vde`, and the engine is given its
//! `Name`. Only the modules translated into this binary can run, so a voice
//! on disk counts only when its language descriptor's `Library` is one of
//! `loqng::eng::MODULES` (LoqEnglish6.9) and every unit bank it names is
//! coded by one (loqmsx) at a rate the engine renders, 8000 or 16000. A TTS
//! 6.9 English voice in loqmsx qualifies; another language, or a bank in
//! another coding, does not.
//!
//! Places searched, in order: the caller's folders, `$LOQDAVE_VOICES` (a
//! list, like `PATH`), `voices` beside the executable, then the user's data
//! folder (`%APPDATA%\LoqDave\voices`, `~/Library/Application
//! Support/LoqDave/voices`, `$XDG_DATA_HOME/loqdave/voices`). In each, the
//! folder itself, its `data`, and each subfolder and its `data` are data
//! folders.

use std::path::{Path, PathBuf};

use crate::engine::{native_rate, Source};

pub const ENV: &str = "LOQDAVE_VOICES";

const BUILT_IN_DATA: &str = "/loq/data";

/// Dave's `Speed` and `Baseline`, for a descriptor without them.
const SPEED: [f64; 3] = [50.0, 128.0, 250.0];
const BASELINE: [f64; 3] = [45.0, 95.0, 200.0];

pub struct Voice {
    pub id: String,
    pub name: String,
    /// The descriptor's file name without `.vde`: what `ttsNewVoice` takes.
    pub stem: String,
    pub lang: String,
    pub gender: &'static str,
    pub age: &'static str,
    pub rate: u32,
    /// The descriptor's `Speed` and `Baseline`: low, normal and high speed
    /// and base pitch, which `\speed=` and `\pitch=` span as 0, 50 and 100.
    pub speed: [f64; 3],
    pub baseline: [f64; 3],
    /// The data folder, absolute; `None` for the built-in tree.
    pub data: Option<PathBuf>,
    /// The engine modules beside `data`, for a build with nothing built in.
    pub lib: Option<PathBuf>,
}

impl Voice {
    pub fn source(&self) -> Source {
        match &self.data {
            None => Source::BuiltIn,
            Some(d) => Source::Overlay(self.lib.clone(), d.clone()),
        }
    }
}

/// Every voice, built-in ones first, and why each descriptor found on disk
/// but not listed was left out. A voice whose id is taken already is
/// shadowed, so the first place to have it wins.
pub fn find(extra: &[PathBuf]) -> (Vec<Voice>, Vec<String>) {
    let mut voices: Vec<Voice> = Vec::new();
    let mut skipped = Vec::new();

    let mut stems: Vec<&str> = loqng_voice::FILES
        .iter()
        .filter_map(|(p, _)| p.strip_prefix(BUILT_IN_DATA)?.strip_prefix('/'))
        .filter(|n| !n.contains('/'))
        .filter_map(|n| strip_ext(n, "vde"))
        .collect();
    stems.sort();
    for stem in stems {
        match describe(None, stem) {
            Ok(v) => voices.push(v),
            Err(e) => skipped.push(format!("built-in {stem}.vde: {e}")),
        }
    }

    let mut seen: Vec<PathBuf> = Vec::new();
    for dir in data_dirs(extra) {
        if seen.contains(&dir) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_file())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| strip_ext(n, "vde").is_some())
            .collect();
        seen.push(dir.clone());
        names.sort();
        for n in names {
            let stem = strip_ext(&n, "vde").unwrap_or(&n);
            let at = dir.join(&n);
            match describe(Some(&dir), stem) {
                Ok(v) if voices.iter().any(|o| o.id == v.id) => {
                    skipped.push(format!("{}: id {} is taken already", at.display(), v.id));
                }
                Ok(v) => voices.push(v),
                Err(e) => skipped.push(format!("{}: {e}", at.display())),
            }
        }
    }
    (voices, skipped)
}

/// The folders searched, in order, as absolute paths.
pub fn places(extra: &[PathBuf]) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = extra.to_vec();
    if let Some(p) = std::env::var_os(ENV) {
        v.extend(std::env::split_paths(&p).filter(|p| !p.as_os_str().is_empty()));
    }
    if let Some(d) = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join("voices")))
    {
        v.push(d);
    }
    if let Some(d) = user_dir() {
        v.push(d);
    }
    v.into_iter()
        .filter_map(|p| std::path::absolute(p).ok())
        .collect()
}

fn user_dir() -> Option<PathBuf> {
    let var = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        Some(var("APPDATA")?.join("LoqDave").join("voices"))
    } else if cfg!(target_os = "macos") {
        Some(var("HOME")?.join("Library/Application Support/LoqDave/voices"))
    } else {
        let base = var("XDG_DATA_HOME")
            .filter(|p| p.is_absolute())
            .or_else(|| var("HOME").map(|h| h.join(".local/share")))?;
        Some(base.join("loqdave").join("voices"))
    }
}

fn data_dirs(extra: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in places(extra) {
        if !p.is_dir() {
            continue;
        }
        out.push(p.clone());
        out.push(p.join("data"));
        let Ok(rd) = std::fs::read_dir(&p) else {
            continue;
        };
        let mut subs: Vec<PathBuf> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|s| s.is_dir() && s.file_name().is_some_and(|n| n != "data"))
            .collect();
        subs.sort();
        for s in subs {
            let d = s.join("data");
            out.push(s);
            out.push(d);
        }
    }
    out.retain(|d| d.is_dir());
    out
}

fn strip_ext<'a>(name: &'a str, ext: &str) -> Option<&'a str> {
    let (stem, e) = name.rsplit_once('.')?;
    (e.eq_ignore_ascii_case(ext) && !stem.is_empty()).then_some(stem)
}

fn module(name: &str) -> bool {
    loqng::eng::MODULES
        .iter()
        .any(|(n, _, _)| n.strip_suffix(".so").is_some_and(|m| m == name))
}

/// A data folder as the engine sees it: the built-in tree first, then the
/// folder on disk, which is the order the runtime reads them in.
struct Tree<'a>(Option<&'a Path>);

impl Tree<'_> {
    fn built_in(rel: &str) -> Option<&'static [u8]> {
        let guest = format!(
            "{BUILT_IN_DATA}/{}",
            rel.replace('\\', "/").trim_start_matches('/')
        );
        loqng_voice::FILES
            .iter()
            .find(|(p, _)| *p == guest)
            .map(|(_, b)| *b)
    }

    fn read(&self, rel: &str) -> Option<Vec<u8>> {
        if let Some(b) = Tree::built_in(rel) {
            return Some(b.to_vec());
        }
        std::fs::read(self.0?.join(rel.replace('\\', "/"))).ok()
    }

    fn exists(&self, rel: &str) -> bool {
        Tree::built_in(rel).is_some()
            || self
                .0
                .is_some_and(|d| d.join(rel.replace('\\', "/")).is_file())
    }
}

/// A Loquendo descriptor: `"Key" = "Value"` lines, `;` comments, Latin-1.
struct Desc(Vec<(String, String)>);

impl Desc {
    fn parse(b: &[u8]) -> Desc {
        let text: String = b.iter().map(|&c| c as char).collect();
        let unquote = |s: &str| s.trim().trim_matches('"').to_string();
        Desc(
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with(';'))
                .filter_map(|l| l.split_once('='))
                .map(|(k, v)| (unquote(k), unquote(v)))
                .collect(),
        )
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    /// `Key[0]`, `Key[1]`, ...
    fn indexed(&self, key: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(k, _)| {
                k.get(..key.len())
                    .is_some_and(|h| h.eq_ignore_ascii_case(key))
                    && k[key.len()..].starts_with('[')
            })
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn triple(&self, key: &str, or: [f64; 3]) -> [f64; 3] {
        let Some(v) = self.get(key) else { return or };
        let n: Vec<f64> = v.split(',').filter_map(|x| x.trim().parse().ok()).collect();
        match n[..] {
            [lo, mid, hi] if lo <= mid && mid <= hi => [lo, mid, hi],
            _ => or,
        }
    }
}

fn describe(data: Option<&Path>, stem: &str) -> Result<Voice, String> {
    let tree = Tree(data);
    let vde = Desc::parse(&tree.read(&format!("{stem}.vde")).ok_or("cannot read it")?);
    let inc = vde.get("Include").ok_or("no Include")?;
    let lde = Desc::parse(&tree.read(inc).ok_or_else(|| format!("no {inc}"))?);
    let library = lde
        .get("Library")
        .ok_or_else(|| format!("{inc} names no Library"))?;
    if !module(library) {
        return Err(format!(
            "its language library, {library}, is not built into this engine"
        ));
    }

    let banks = vde.indexed("BinFileName");
    if banks.is_empty() {
        return Err("no BinFileName".into());
    }
    let mut rate = 0;
    for bank in &banks {
        // <name>.<rate>.<coding>.bin
        let file = bank.rsplit(['/', '\\']).next().unwrap_or(bank);
        let mut part = file.rsplit('.');
        let (ext, coding, hz) = (part.next(), part.next(), part.next());
        let (Some(_), Some(coding), Some(hz)) =
            (ext.filter(|e| e.eq_ignore_ascii_case("bin")), coding, hz)
        else {
            return Err(format!("{bank} is not named <name>.<rate>.<coding>.bin"));
        };
        if !module(coding) {
            return Err(format!(
                "{bank} is coded {coding}, which is not built into this engine"
            ));
        }
        let hz: u32 = hz.parse().map_err(|_| format!("{bank}: no sample rate"))?;
        if native_rate(hz) != hz {
            return Err(format!(
                "{bank} is {hz} Hz; the engine renders 8000 and 16000"
            ));
        }
        if rate != 0 && rate != hz {
            return Err("its unit banks differ in sample rate".into());
        }
        rate = hz;
        if !tree.exists(bank) {
            return Err(format!("{bank} is missing"));
        }
    }
    for sd in vde.indexed("SignalDescriptor") {
        if !tree.exists(&format!("{sd}.sde")) {
            return Err(format!("{sd}.sde is missing"));
        }
    }

    let lib = match data {
        Some(d) => {
            let l = d.parent().map(|p| p.join("lib"));
            let complete = |l: &Path| {
                loqng::eng::MODULES
                    .iter()
                    .all(|(n, _, _)| l.join(n).is_file())
            };
            match l.filter(|l| complete(l)) {
                Some(l) => Some(l),
                None if loqng_voice::present() => None,
                None => return Err("no engine modules, built in or in ../lib".into()),
            }
        }
        None => None,
    };

    let id: String = stem
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    let gender = match vde.get("Gender").map(str::to_ascii_lowercase).as_deref() {
        Some("male") => "male",
        Some("female") => "female",
        _ => "neutral",
    };
    let age = match vde.get("Age").and_then(|a| a.trim().parse::<u32>().ok()) {
        Some(0..=12) => "child",
        Some(13..=19) => "teen",
        Some(60..) => "senior",
        _ => "adult",
    };
    Ok(Voice {
        id,
        name: stem.to_string(),
        stem: stem.to_string(),
        lang: lang(&lde),
        gender,
        age,
        rate,
        speed: vde.triple("Speed", SPEED),
        baseline: vde.triple("Baseline", BASELINE),
        data: data.map(Path::to_path_buf),
        lib,
    })
}

/// A BCP 47 tag from `SubLanguage` ("en,en-US,US,American,EnglishUs"): the
/// first `ll-RR` in it, or the bare language when `WinLangid` has no
/// sublanguage (EnglishTE's 9, TransNational English).
fn lang(lde: &Desc) -> String {
    let alpha = |s: &str, n: std::ops::RangeInclusive<usize>| {
        n.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphabetic())
    };
    let subs: Vec<&str> = lde
        .get("SubLanguage")
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .collect();
    let bare = subs.iter().find(|s| alpha(s, 2..=3));
    let regional = subs.iter().find(|s| {
        s.split_once('-')
            .is_some_and(|(l, r)| alpha(l, 2..=3) && alpha(r, 2..=2))
    });
    let no_region = lde
        .get("WinLangid")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .is_some_and(|v| v < 0x400);
    match (regional, bare) {
        (Some(r), _) if !no_region => r.to_string(),
        (_, Some(b)) => b.to_string(),
        (Some(r), None) => r.to_string(),
        (None, None) => "und".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_keys_values_and_indexes() {
        let d = Desc::parse(
            b"; Voice descriptor\n\"Include\"\t\t=\t\"EnglishUs6.9.lde\"\n\
              ;\"BinFileName[0]\" = \"old.16000.loqmsx.bin\"\n\
              \"BinFileName[0]\" = \"a.16000.loqmsx.bin\"\n\
              \"BinFileName[1]\" = \"b.16000.loqmsx.bin\"\n\
              \"BinFileNames\" = \"x\"\n",
        );
        assert_eq!(d.get("include"), Some("EnglishUs6.9.lde"));
        assert_eq!(
            d.indexed("BinFileName"),
            ["a.16000.loqmsx.bin", "b.16000.loqmsx.bin"]
        );
    }

    #[test]
    fn a_region_unless_the_langid_has_none() {
        let us = Desc::parse(
            b"\"SubLanguage\" = \"en,en-US,US,American,EnglishUs\"\n\"WinLangid\" = \"1033\"\n",
        );
        assert_eq!(lang(&us), "en-US");
        let te =
            Desc::parse(b"\"SubLanguage\" = \"en,en-TE,TE,EnglishTE\"\n\"WinLangid\" = \"9\"\n");
        assert_eq!(lang(&te), "en");
    }

    #[test]
    fn built_in_dave() {
        if !loqng_voice::present() {
            return;
        }
        let v = describe(None, "Dave").unwrap();
        assert_eq!(
            (v.id.as_str(), v.name.as_str(), v.lang.as_str()),
            ("dave", "Dave", "en-US")
        );
        assert_eq!((v.gender, v.age, v.rate), ("male", "adult", 16000));
        assert_eq!((v.speed, v.baseline), (SPEED, BASELINE));
        assert!(v.data.is_none() && v.lib.is_none());
    }
}
