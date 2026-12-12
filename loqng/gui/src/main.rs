//! LoqDave: text box, voice controls and a control-tag menu over the
//! `loqdave` engine.
//!
//! Every render runs in a child: this same executable started with
//! `--render`. The engine keeps `\speed`, `\pitch`, `\volume` and `\Pw` from
//! one utterance into the next, and an engine cannot be dropped and remade
//! in-process without parking a thread for good (`loqng::engine::Runtime`'s
//! `Drop`). A fresh process per render costs about 0.15 s with the built-in
//! voice and makes the output the same bytes `loqdave` writes for that text.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// the release version, and updates through Tauri's updater with the button
// and dialog gui_update adds to the page
#[path = "../../ttsbuild/calver/calver.rs"]
mod calver;
#[path = "../../ttsbuild/calver/gui_update.rs"]
mod gui_update;

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tauri::ipc::Response;
use tauri::{Manager, State};

mod formats;

const VOICE: &str = "Dave";
const RATES: &[u32] = &[8000, 11025, 16000, 22050, 32000, 44100, 48000];

#[derive(Deserialize)]
struct Request {
    text: String,
    rate: u32,
    speed: i32,
    pitch: i32,
    volume: i32,
}

#[derive(Serialize, Clone, Default)]
struct Notes {
    seconds: f32,
    /// Characters outside Latin-1, which the engine is sent as "?".
    unencodable: Vec<String>,
    /// What the engine logged, such as an unknown phoneme in a `\f` tag.
    warnings: Vec<String>,
}

#[derive(Serialize)]
struct Info {
    voice: String,
    language: String,
    rates: Vec<u32>,
    /// Rates the engine renders itself; the rest are resampled from 16 kHz.
    native: Vec<u32>,
    built_in: bool,
}

struct App {
    last: Mutex<Notes>,
}

/// The settings become tags in front of the text, and only when they differ
/// from the engine's 50: the default then renders exactly what `loqdave`
/// renders for the same text.
fn tagged(r: &Request) -> String {
    let mut s = String::new();
    for (tag, v) in [("speed", r.speed), ("pitch", r.pitch), ("volume", r.volume)] {
        if v != 50 {
            s.push_str(&format!("\\{tag}={} ", v.clamp(0, 100)));
        }
    }
    s.push_str(r.text.trim());
    // A phonetic tag runs to the next whitespace, and the engine appends a
    // full stop to text that does not end a sentence: glued on, it would be
    // read as the tag's last phone.
    let last = s.rsplit(char::is_whitespace).next().unwrap_or("");
    if last.starts_with("\\f") || last.starts_with("\\SAMPA=") {
        s.push_str(" .");
    }
    s
}

fn unencodable(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in text.chars() {
        if c as u32 >= 0x100 && !out.iter().any(|s| s.starts_with(c)) {
            out.push(c.to_string());
        }
    }
    out
}

/// "(pid:01000) #001 - Unknown phoneme ..." -> "Unknown phoneme ...".
fn warnings(log: &str) -> Vec<String> {
    log.lines()
        .map(|l| match l.find(" - ") {
            Some(k) if l.starts_with('(') || l.starts_with('#') => l[k + 3..].trim().to_string(),
            _ => l.trim().to_string(),
        })
        .filter(|l| !l.is_empty())
        .collect()
}

/// Render in a child process; the samples, 16-bit mono at `r.rate`, and what
/// the engine logged.
fn render(r: &Request) -> Result<(Vec<u8>, Vec<String>), String> {
    if !RATES.contains(&r.rate) {
        return Err(format!("{} Hz is not offered", r.rate));
    }
    let text = tagged(r);
    if text.trim().is_empty() {
        return Err("nothing to speak".into());
    }
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.arg("--render")
        .arg(r.rate.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn().map_err(|e| format!("cannot start the renderer: {e}"))?;
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(text.as_bytes())
        .map_err(|e| format!("cannot send the text: {e}"))?;
    let out = child.wait_with_output().map_err(|e| format!("the renderer failed: {e}"))?;
    let log = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        let why = warnings(&log).join("; ");
        return Err(if why.is_empty() {
            format!("the renderer stopped ({})", out.status)
        } else {
            why
        });
    }
    if out.stdout.is_empty() {
        return Err("the engine produced no audio".into());
    }
    Ok((out.stdout, warnings(&log)))
}

impl App {
    fn remember(&self, r: &Request, bytes: usize, warnings: Vec<String>) -> Notes {
        let n = Notes {
            seconds: bytes as f32 / 2.0 / r.rate as f32,
            unencodable: unencodable(&r.text),
            warnings,
        };
        *self.last.lock().unwrap() = n.clone();
        n
    }
}

#[tauri::command]
fn info() -> Info {
    Info {
        voice: VOICE.into(),
        language: "US English".into(),
        rates: RATES.to_vec(),
        native: RATES.iter().copied().filter(|&r| loqdave::native_rate(r) == r).collect(),
        built_in: loqdave::voice_built_in(),
    }
}

/// The WAV for `req`, as raw bytes; `notes` has what the engine reported.
#[tauri::command]
async fn speak(app: State<'_, Arc<App>>, req: Request) -> Result<Response, String> {
    let app = app.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (pcm, warn) = render(&req)?;
        app.remember(&req, pcm.len(), warn);
        Ok(Response::new(loqdave::wav::wav(&pcm, req.rate)))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Render `req` into `path` in `format` (see `formats::encode`).
#[tauri::command]
async fn save(app: State<'_, Arc<App>>, req: Request, path: String, format: String) -> Result<Notes, String> {
    let app = app.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (pcm, warn) = render(&req)?;
        let data = formats::encode(&format, &pcm, req.rate).ok_or_else(|| format!("unknown format {format}"))?;
        std::fs::write(&path, data).map_err(|e| format!("cannot write {path}: {e}"))?;
        Ok(app.remember(&req, pcm.len(), warn))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn notes(app: State<'_, Arc<App>>) -> Notes {
    app.last.lock().unwrap().clone()
}

/// The child: text on stdin, samples on stdout, the engine's log on stderr.
fn render_child(rate: &str) -> i32 {
    let rate: u32 = match rate.parse() {
        Ok(r) => r,
        Err(_) => {
            eprintln!("bad rate {rate}");
            return 2;
        }
    };
    let mut text = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut text) {
        eprintln!("cannot read the text: {e}");
        return 2;
    }
    let mut eng = match loqdave::Engine::open(&loqdave::Source::BuiltIn, VOICE, rate) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let pcm = eng.say(&text);
    eprint!("{}", eng.log());
    match pcm {
        Ok(pcm) => {
            let mut out = std::io::stdout().lock();
            if out.write_all(&pcm).and_then(|_| out.flush()).is_err() {
                return 1;
            }
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn main() {
    loqdave::ttsvoice::set_version(calver::VERSION);
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if argv.get(1).is_some_and(|a| a == "--ttsvoice") {
        std::process::exit(loqdave::ttsvoice::run(&argv[2..]));
    }
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--render") {
        std::process::exit(render_child(args.get(2).map(String::as_str).unwrap_or("16000")));
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            app.manage(Arc::new(App {
                last: Mutex::new(Notes::default()),
            }));

            #[allow(unused_mut)]
            let mut window = tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::default())
                .initialization_script(gui_update::SCRIPT)
                .title("LoqDave")
                .inner_size(780.0, 640.0)
                .min_inner_size(580.0, 500.0);
            // Tauri's own WebView2 arguments replace
            // WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS, so a DevTools port for
            // tools/cdp.py has to come through here. The first three are
            // Tauri's defaults.
            #[cfg(windows)]
            if let Ok(port) = std::env::var("LOQDAVE_DEVTOOLS_PORT") {
                window = window.additional_browser_args(&format!(
                    "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection \
                     --remote-debugging-port={port}"
                ));
            }
            window.build()?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            info,
            speak,
            save,
            notes,
            gui_update::update_info,
            gui_update::update_check
        ])
        .run(tauri::generate_context!())
        .expect("error while running LoqDave");
}
