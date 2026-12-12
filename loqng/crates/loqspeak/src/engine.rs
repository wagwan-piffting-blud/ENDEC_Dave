//! Opening the engine and speaking through it.
//!
//! The call sequence is the vendor driver's, unchanged from `xtask engrun`:
//!
//! ```text
//! ttsNewSession(&h, "")            ttsNewVoice(&h, inst, voice, rate, endec)
//! ttsNewInstance(&h, session, "")  ttsSetAudio(inst, "LoqAudioFile", f, "l", 0)
//! ttsSetInstanceParam(...)         ttsSetModularStructure(inst, "top", "acu", buf)
//! ttsRead(inst, text, 1, 0, 1, 2)
//! ```

use std::path::PathBuf;

use loqng::engine::{Runtime, GUEST_OUT};
use loqng::xrt::Mem;

/// Where the voice tree comes from.
pub enum Source {
    /// Compiled into this binary.
    BuiltIn,
    /// Read from disk, as `(lib, data)`.
    Disk(PathBuf, PathBuf),
    /// A voice's data folder on disk over the built-in tree, as `(lib,
    /// data)`: a file both have is read from the built-in tree, so the
    /// folder adds only the voice's own files. `lib` is needed only when
    /// nothing is built in.
    Overlay(Option<PathBuf>, PathBuf),
}

/// Boxed, and boxed *before* the engine runs: a worker thread takes raw
/// pointers to both, and moving either afterwards leaves it pointing at the
/// old address.
pub struct Engine {
    rt: Box<Runtime>,
    m: Box<Mem>,
    inst: u32,
    /// What the caller asked for.
    rate: u32,
    /// What the engine runs at; `say` resamples from this to `rate`.
    native: u32,
}

/// The rate to run the engine at for a requested one.
///
/// The voice data is 16 kHz, which the codec decodes at 8 or 16. It accepts
/// 11025/22050 and 32000/44100 too, as the same decoders, but Sig still
/// counts samples at the requested rate: 11025 and 22050 come out
/// pitch-shifted and read past the end of the unit (an out-of-bounds read in
/// `loqmsx`), 32000 and 44100 come out silent -- in the ARM engine as well.
/// So only 8000 and 16000 are rendered by the engine.
pub fn native_rate(rate: u32) -> u32 {
    if rate == 8000 {
        8000
    } else {
        16000
    }
}

/// The engine is told `InputTextCoding=ansi`: one byte per character, so
/// text goes in as Latin-1, and anything outside it as `?`, as the vendor
/// driver (and `loqrs`) sends it.
pub fn to_ansi(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| if (c as u32) < 0x100 { c as u8 } else { b'?' })
        .collect()
}

impl Engine {
    pub fn open(src: &Source, voice: &str, rate: u32) -> Result<Engine, String> {
        let native = native_rate(rate);
        let (rt, m) = match src {
            Source::BuiltIn => Runtime::built_in(loqng_voice::FILES),
            Source::Disk(lib, data) => Runtime::new(lib, data),
            // Without a lib folder `data` is mounted in its place, since an
            // empty one mounts nothing at all; the modules are then the
            // built-in ones, which are read first.
            Source::Overlay(lib, data) => {
                Runtime::with(lib.as_ref().unwrap_or(data), data, loqng_voice::FILES)
            }
        };
        let (mut rt, mut m) = (Box::new(rt), Box::new(m));
        rt.init(&mut m);

        let call = |rt: &mut Runtime, m: &mut Mem, name: &str, a: &[u32]| -> Result<(), String> {
            let at = rt
                .lookup(name)
                .ok_or_else(|| format!("{name} is not exported by the engine"))?;
            let rc = rt.call(m, at, a);
            if rc == 0 {
                return Ok(());
            }
            let log = String::from_utf8_lossy(&rt.log).into_owned();
            Err(format!(
                "{name} failed, 0x{rc:08x}{}",
                if log.is_empty() {
                    String::new()
                } else {
                    format!("\n{}", log.trim_end())
                }
            ))
        };

        let out = rt.alloc(16);
        let scratch = rt.alloc(512);
        let empty = rt.cstring(&mut m, "");

        call(&mut rt, &mut m, "ttsNewSession", &[out, empty])?;
        let session = m.r32(out);
        call(
            &mut rt,
            &mut m,
            "ttsNewInstance",
            &[out + 4, session, empty],
        )?;
        let inst = m.r32(out + 4);

        // `InputTextCoding=ansi` is why input is read as Latin-1, not UTF-8.
        for (k, v) in [
            ("MultiSpacePause", "NO"),
            ("MaxParPause", "0"),
            ("InputTextCoding", "ansi"),
        ] {
            let kp = rt.cstring(&mut m, k);
            let vp = rt.cstring(&mut m, v);
            call(&mut rt, &mut m, "ttsSetInstanceParam", &[inst, kp, vp])?;
        }

        let vname = rt.cstring(&mut m, voice);
        let endec = rt.cstring(&mut m, "loqmsx");
        call(
            &mut rt,
            &mut m,
            "ttsNewVoice",
            &[out + 8, inst, vname, native, endec],
        )?;

        let device = rt.cstring(&mut m, "LoqAudioFile");
        let file = rt.cstring(&mut m, GUEST_OUT);
        let linear = rt.cstring(&mut m, "l");
        call(
            &mut rt,
            &mut m,
            "ttsSetAudio",
            &[inst, device, file, linear, 0],
        )?;

        let top = rt.cstring(&mut m, "top");
        let acu = rt.cstring(&mut m, "acu");
        call(
            &mut rt,
            &mut m,
            "ttsSetModularStructure",
            &[inst, top, acu, scratch],
        )?;

        Ok(Engine {
            rt,
            m,
            inst,
            rate,
            native,
        })
    }

    /// Speak once and take the audio. Raw 16-bit little-endian mono.
    pub fn say(&mut self, text: &str) -> Result<Vec<u8>, String> {
        // The engine emits nothing until it sees a sentence end.
        let mut say = text.to_string();
        if !say.trim_end().ends_with(['.', '!', '?', ';', ':']) {
            say.push('.');
        }
        let inst = self.inst;
        // `\speed`, `\pitch`, `\volume` and `\Pw` outlive the utterance they
        // are in, so a warm engine (`--serve`) would read each request with
        // the last one's settings. This puts them back first, and changes
        // nothing for an utterance on a fresh engine. Not `ttsRecallStatus`
        // after a `ttsSaveStatus`: that cuts every utterance to a third.
        let reset = self.rt.lookup("ttsSetDefaultAttributes").ok_or("no ttsSetDefaultAttributes")?;
        let rc = self.rt.call(&mut self.m, reset, &[inst]);
        if rc != 0 {
            return Err(format!("ttsSetDefaultAttributes failed, 0x{rc:08x}"));
        }
        let tp = self.rt.cbytes(&mut self.m, &to_ansi(&say));
        let at = self.rt.lookup("ttsRead").ok_or("no ttsRead")?;
        let rc = self.rt.call(&mut self.m, at, &[inst, tp, 1, 0, 1, 2]);
        // `ttsRead` queues the utterance; the worker renders it.
        self.rt.pump();
        if rc != 0 {
            return Err(format!("ttsRead failed, 0x{rc:08x}"));
        }
        let pcm = self.rt.take_sink(GUEST_OUT);
        Ok(crate::resample::resample(&pcm, self.native, self.rate))
    }

    /// Anything the engine wrote to its log, and clear it.
    pub fn log(&mut self) -> String {
        String::from_utf8_lossy(&std::mem::take(&mut self.rt.log)).into_owned()
    }
}
