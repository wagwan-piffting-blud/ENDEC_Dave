//! The engine behind the `loqdave` binary, for anything else that speaks
//! with it: the CLI in `main.rs`, and the desktop app in `gui/`.

pub mod engine;
pub mod resample;
mod resample_table;
pub mod ttsvoice;
pub mod voices;
pub mod wav;

pub use engine::{native_rate, to_ansi, Engine, Source};

/// Whether this build carries the voice tree, so `Source::BuiltIn` works.
pub fn voice_built_in() -> bool {
    loqng_voice::present()
}
