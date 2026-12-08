# loqng

The Loquendo TTS 6.9 engine, running as native Rust. **Byte-identical to the ARM original pulled off the DIGITAL ENDEC**, no interpreter, no emulator, no ARM.

```sh
loqspeak "Hello there." -o hello.wav # "59 characters -> 4.11 s of audio in 0.05 s (85x real time)"
```

## Status: mostly complete, SAPI support pending

The whole engine - `LoqTTS6.so`, `LoqEnglish6.9.so`, `loqmsx.so` and `LoqAudioFile.so`, **180,590 ARM instructions** - is translated to Rust, one statement per instruction, and runs on a small runtime (`loqng-xrt`) plus a hand-written host for the 94 libc and pthread calls it makes.

| gate | what it proves | result |
|---|---|---|
| `xtask engcorpus` | the library speaks the corpus | **37/37 byte-identical**, 171 s of audio |
| `tools/packcheck.py` | the *shipped binary*, through its built-in voice tree | **37/37**, and identical to the same tree on disk |
| `xtask engprobe` | one translated module against the ARM function | 102 corpus phrases + 50,000 random windows |
| `xtask refpcm` | the ported codec against the ARM decoder | 200 frames, 64,000 samples |
| `cargo test` | data formats, codec internals, stage types | 167 pass |

There is **no tolerance anywhere**, including prosody floats. A capture either matches to the byte, or it is a bug.

## `loqdave` - the deliverable

One executable, 35 MB, with the voice tree baked in. Nothing beside it, no install step.

```sh
loqdave "Hello there." -o hello.wav
loqdave --file script.txt -o out.wav       # `-` is standard input
loqdave --serve < requests.tsv             # one request per line, warm
```

`--serve` is the mode for a service: the voice loads once, then a short phrase costs about 6 ms instead of 200. The engine keeps `\speed`, `\pitch`, `\volume` and `\Pw` past the utterance that set them, so each request starts with `ttsSetDefaultAttributes`: a request reads the same as it would on a fresh engine, whatever came before it (the whole corpus, each text after a request full of those tags, still matches the ARM captures).

`--rate` takes 8000 to 96000. The voice data is 16 kHz, and the engine itself renders it correctly at 8000 and 16000 only: it accepts 11025/22050 and 32000/44100, but comes out pitch-shifted (reading past the end of the voice data) and silent respectively, in the original ARM engine too. So every other rate is rendered at 16000 and resampled by `loqdave` - a windowed-sinc resampler in integer arithmetic, so the bytes are identical on every platform. 8000 and 16000 stay byte-identical to the ARM engine.

## LoqDave - the desktop app

`gui/` is the same engine behind a window, built like the VTNS app for the VoiceText voices: a text box, Speed/Pitch/Volume on the engine's own 0-100 scale, a sample-rate menu, Save to File (WAV 16/8-bit, A-law and µ-law WAV, AU, raw PCM/A-law/µ-law), and menus that insert Loquendo's control tags:

```text
Speed / Pitch / Volume   \speed=N \pitch=N \volume=N, around the selection, then back to the slider
Break                    \@ (about 0.2 s), or , ; . for 0.2 / 0.5 / 0.8 s - this engine has no timed pause
Say As                   \s spell, \Nt digits one by one, \Nm ordinal, \Nr whole number - on the next word
Word                     \F don't read, \Pw word by word from here
Phoneme                  \f native phones, \SAMPA= template, and a Phoneme Builder
```

Those are the tags that act on this voice, measured from the engine's own phoneme output rather than taken from documentation; the other 50-odd entries in its tag table are accepted and dropped. The Phoneme Builder writes Loquendo's native alphabet (`\fth-HEh-m-`HEI-HTh-HOU`), which can say everything the voice says; SAMPA has no way to reach its r-coloured vowel (`OR:`, "bird") or flap. Before speaking, the app warns about a tag that will be dropped and about a transcription the engine will garble: an unknown or wrongly-cased phone, stress on a vowel that never takes it, or punctuation glued to the tag, which `\f` would read as a phone.

One voice, built in: there is no voice folder to choose. Every render runs in a child process (the app itself, with `--render`), because the engine carries `\speed`, `\pitch`, `\volume` and `\Pw` from one utterance into the next, so each Speak starts clean - and renders exactly the bytes `loqdave` writes for the same text. `gui/build_targets.ps1` builds the installers as VTNS's does: MSI and NSIS here, `.deb` and AppImage in Docker (Docker Desktop for amd64, the Pi 5 for arm64), and a signed, notarized universal `.dmg` on the Mac. `gui/tools/cdp.py` drives a running window over DevTools; `probe_ui.js`, `probe_speak.js` and `probe_save.js` exercise every menu, rate and format.

## Platforms

```text
loqdave-windows-amd64.exe    x86_64-pc-windows-msvc          for Windows 10/11 64-bit
loqdave-windows-x86.exe      i686-pc-windows-msvc            for 32-bit Windows
loqdave-linux-amd64          x86_64-unknown-linux-musl       for x86_64 Linux (aka most desktop/server distros)
loqdave-linux-x86            i686-unknown-linux-musl         for 32-bit x86 Linux, Pentium 4 or newer
loqdave-linux-arm64          aarch64-unknown-linux-musl      for Pi 3/4/5, Zero 2 W
loqdave-linux-armv7          armv7-unknown-linux-musleabihf  for Pi 2/3/4, 32-bit
loqdave-linux-armv6          arm-unknown-linux-musleabihf    for Pi 1, Zero / Zero W
loqdave-macos-universal      aarch64 + x86_64-apple-darwin   for Apple Silicon and Intel Macs, one file
```

`build_targets.ps1` builds all eight from Windows with **no cross toolchain** - the Linux targets are static musl, linked by Rust's own bundled `rust-lld`, and the Windows ones link the C runtime statically. Copy one anywhere and run it. `build_targets.ps1` and `build_macos.sh` hold only what is loqdave's own; the steps every engine shares come from `../../ttsbuild/`, which has to sit two levels above this checkout. `-NoMac` skips macOS, `-Only <target>` builds one. `-Check` renders a set of phrases (16 kHz, 8 kHz, resampled 22.05 and 44.1 kHz, raw) through every binary - Linux under WSL and `qemu-user`, both macOS slices on the Mac - and demands each output's SHA256 equal `windows-amd64`'s; `-NoBuild -Check` checks what is already in `dist/`.

macOS has to be linked on a Mac. `build_targets.ps1` runs `build_macos.sh` over ssh on `-MacHost` (default `wags@192.168.1.86`) in `-MacPath` (default `/Volumes/LocalUser/Documents/loq/loqng`, this checkout as the Mac sees it), which builds both slices, `lipo`s them into one binary and runs the corpus through each - the Intel slice under Rosetta. It is then signed with a Developer ID (hardened runtime) and notarized, so Gatekeeper opens it without a warning; a bare Mach-O cannot be stapled, so the first run checks the ticket online. The login keychain is locked over ssh, so the script asks for the Mac password before it builds. The signing identity and notary API key are stored at the top of `build_macos.sh`. The universal file is 74 MB because each slice carries its own copy of the voice tree. On an M4, a 1,040-character paragraph runs at 136x real time native and 109x under Rosetta.

The 32-bit targets (ARM, and x86 on Windows and Linux) use a different guest-memory implementation: a 64-bit host reserves the whole 4 GB guest space so a load is `base + a`, which a 32-bit host cannot do, so those fall back to a page table at roughly half the throughput. The audio is byte-identical either way, and `tools/packcheck.py --run` checks every target under qemu.

## Speed

7900X, warm engine, one voice load:

```text
  size          chars   audio s    best ms   x real time
  one word          4     1.116       6.27       178
  short            67     4.480      40.28       111
  medium          306    17.864     157.34       114
  long           1040    60.088     541.22       111
  huge          16057   920.886   11183.18        82
```

Fixed cost per utterance is below zero by least squares - a short phrase is *cheaper* per second of audio than a long one, because a long one has more distinct units to select. There is no length limit; the binding constraint is memory, since the sink holds the audio (921 s is 29 MB).

The first working version ran at 14.4x. What made it 5.7x faster, in order: holding the whole 32-bit guest address space as one reserved 4 GB window so a guest load is `base + a` rather than a page-table walk; holding the condition flags in a local per function so the compiler can delete the ones nothing reads; and a profile-guided build. `xtask engprof` is the profiler that found the first one.

## Layout

```text
crates/loqspeak/       THE BINARY: text in, WAV out, one file
crates/loqng/          the runtime host: heap, VFS, libc, cooperative threads
crates/loqng-eng/      GENERATED by tools/engxlate.py - the whole engine: dispatch table and memory image
crates/loqng-eng/parts/  GENERATED - the translated functions, as 8 crates rustc compiles in parallel
crates/loqng-xrt/      the translation runtime: Cpu, Flags, FPA11; mem.rs holds the two guest-memory implementations
crates/loqng-voice/    GENERATED by build.rs - the voice tree, include_bytes!
crates/loqng-data/     .vde .lde .lex .sde .phd .atm .bin parsers
crates/loqng-codec/    the loqmsx replacement, bit-exact
crates/loqng-oracle/   wraps loqrs; the ONLY crate allowed to
xtask/                 capture, replay, engcorpus, engbench, engprof, ...
gui/                   LoqDave, the desktop app - its own workspace, so Tauri stays out of this one
```

The workspace has **no external dependencies**. No serde, no clap, no anyhow - not even for the 4 GB reservation, whose two system calls are declared by hand in `loqng-xrt`.

## Building

```sh
cargo build --release -p loqdave       # ~6 s from clean on 24 cores
```

The voice tree is taken from `$LOQ_LIB` and `$LOQ_DATA`, defaulting to the sibling `engine/{lib,data}`. A build that finds no tree still compiles; `loqspeak` then needs `--lib` and `--data`.

To retranslate the engine after changing the translator:

```sh
python tools/engxlate.py crates/loqng-eng/src    # 3.4 s
rustfmt --edition 2021 crates/loqng-eng/src/*.rs crates/loqng-eng/parts/p*/src/*.rs
cargo build --release -p loqdave -p xtask        # ~9 s from clean
target/release/xtask engcorpus                   # the gate
```

The engine builds fast because of two things `engxlate.py` does. A guest function over 4,000 lines is emitted as pieces behind a dispatcher, since rustc's borrow checker costs blocks × assignments per function: `FonemaLargo2Stretto_US` alone took 33 s of a 77 s build, and its second translation in `loqng-gen` (`tools/fonxlate.py`, split the same way) took 28 s more. And the functions are spread over eight crates under `crates/loqng-eng/parts/` that do not depend on each other, so rustc checks them in parallel; a call into another part goes through an `extern "Rust"` declaration the linker resolves.

## How it was done

Not by reverse engineering the engine's meaning. `tools/fonsurvey.py` counted the instruction *forms* in the hardest module and found 70 of them, which made mechanical translation obviously cheaper than understanding - and, unlike understanding, verifiable to the byte. `tools/textcover.py` then showed that seeding reachability from exported symbols, relocation targets, GOT-computed addresses and every `push {...,lr}` prologue reaches 96.7% of `.text`, which turned "reverse engineer 206 KB of ARM" into "translate it and implement 94 libc calls".

## GenAI Disclosure Notice: Portions of this codebase have been generated using Generative AI tools (Claude Code).
