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
loqdave "Hello there."                     # plays it
loqdave --rate 3 --pitch -2 "Hello there." hello.wav
loqdave --file script.txt -o out.wav       # `-` is standard input
loqdave --serve < requests.tsv             # one request per line, warm
```

With no output file (`-o`, or a last word ending in `.wav`) the speech plays. `--voice` takes Dave or a voice found on disk (`--voices <dir>`, see System voices); `--rate` and `--pitch` go from -10 to 10 and `--volume` from 0 to 100, the scales every ttsbuild engine's CLI shares. Rate and pitch become `\speed=` and `\pitch=` on the voice's own scale, so they stop where the voice does (0.39x to 1.95x for Dave).

`--serve` is the mode for a service: the voice loads once, then a short phrase costs about 6 ms instead of 200. The engine keeps `\speed`, `\pitch`, `\volume` and `\Pw` past the utterance that set them, so each request starts with `ttsSetDefaultAttributes`: a request reads the same as it would on a fresh engine, whatever came before it (the whole corpus, each text after a request full of those tags, still matches the ARM captures).

`--sample-rate` takes 8000 to 96000 (so does `--rate`, as it always has: a value of 8000 or more is a sample rate, -10 to 10 a speed). The voice data is 16 kHz, and the engine itself renders it correctly at 8000 and 16000 only: it accepts 11025/22050 and 32000/44100, but comes out pitch-shifted (reading past the end of the voice data) and silent respectively, in the original ARM engine too. So every other rate is rendered at 16000 and resampled by `loqdave` - a windowed-sinc resampler in integer arithmetic, so the bytes are identical on every platform. 8000 and 16000 stay byte-identical to the ARM engine.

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

One voice, built in: there is no voice folder to choose. Every render runs in a child process (the app itself, with `--render`), because the engine carries `\speed`, `\pitch`, `\volume` and `\Pw` from one utterance into the next, so each Speak starts clean - and renders exactly the bytes `loqdave` writes for the same text. `gui/build_targets.ps1` builds the installers as VTNS's does: MSI, NSIS and a portable `.exe` for x64 and for x86 on a Windows host, `.deb` and AppImage in Docker (Docker Desktop for amd64, the Pi 5 for arm64), and a signed, notarized universal `.dmg` on the Mac. `gui/tools/cdp.py` drives a running window over DevTools; `probe_ui.js`, `probe_speak.js` and `probe_save.js` exercise every menu, rate and format.

## Updates

`loqdave --version` prints the release this binary is. `loqdave --check-update`
says whether a newer one is out, and `loqdave --update` downloads it, checks it
against the release's `SHA256SUMS` and puts it in place of the running binary.
It needs curl, which Windows 10 and later, macOS and Linux all have. Nothing
checks on its own; a binary in a folder you cannot write to needs `--update`
run with the rights to write there.

LoqDave has an **Updates…** button beside **Defaults**: it shows the version
and checks on request, and the app looks once a day at launch unless its
checkbox is off. An installed copy (the setup .exe, the .msi, the macOS app, an
AppImage) asks, then downloads, verifies and installs the new release itself;
a voiceless one stays voiceless. A .deb install or the portable .exe offers the
release's page instead. How releases are numbered and checked:
[ttsbuild's calver/SPEC.md](https://github.com/wagwan-piffting-blud/ttsbuild/blob/main/calver/SPEC.md).

## System voices

`loqdave` and the LoqDave app both answer `--ttsvoice voices|speak|serve`, the protocol in `ttsbuild/ttsvoice/PROTOCOL.md` that ttsbuild's front ends turn into a SAPI 5 voice on Windows, a system voice on macOS and a speech-dispatcher voice on Linux. Its `--rate` is SAPI's speaking rate, -10 to 10, not the CLI's sample rate.

**Voices.** Dave (`dave`, built in, 16 kHz) comes first and is the default. After him comes any Loquendo voice on disk that the translated engine can drive: one whose language library is LoqEnglish6.9 and whose unit banks are loqmsx at 8 or 16 kHz, since those are the modules this binary is. A voice is its `<Name>.vde`, and its id is that name in lower case. They are looked for in each `--voices` folder, then `$LOQDAVE_VOICES` (a list, like `PATH`), `voices` beside the executable, and `%APPDATA%\LoqDave\voices`, `~/Library/Application Support/LoqDave/voices` or `~/.local/share/loqdave/voices`: in each folder, its `data`, each subfolder and that subfolder's `data`. Where the built-in tree and the voice's folder have the same file (the EnglishUs language data, say), the built-in one is read. `voices` says on stderr why it left out a descriptor it found.

**Registration.** The Windows installers (NSIS and MSI, both per machine) put ttsbuild's SAPI 5 engine in `<install dir>\sapi\` and register every voice: x64 for 64-bit and 32-bit programs, x86 for 32-bit ones. Uninstalling removes them. The `.deb` registers them with speech-dispatcher for every user, as the module `loqdave-generic`. In a release build, the macOS app carries a speech extension that makes Dave, and any voice in `~/Library/Application Support/LoqDave/voices`, a macOS system voice. macOS lists those voices only from a notarized app, so local and pull-request builds show none. The AppImage, the portable `.exe` and the CLI register nothing; on Linux, register them per user with `python3 ttsvoice-speechd.py install --user <path to the AppImage or loqdave>`, using the script from `ttsbuild/ttsvoice/speechd/`. Registration lists the voices found at that moment, so do it again after adding a voice: `regsvr32` on the DLLs in `sapi\`, or the same `install` command.

**Text.** UTF-8 in, Latin-1 to the engine, anything outside it as `?`. Loquendo's `\` tags in the text **are honoured**, as they were by Loquendo's own SAPI voices: `\speed=`, `\pitch=`, `\volume=`, `\Pw`, `\f` and the rest that the app's menus insert. So a literal backslash starts a tag. Each request starts from the voice's defaults, so a tag lasts only to the end of its request. Rate and pitch go in as `\speed=N` and `\pitch=N` in front of the text, on the scales the voice's `Speed` and `Baseline` give (Dave: 50, 128 and 250, and 45, 95 and 200 Hz, at 0, 50 and 100). That holds rate to 0.39 to 1.95 times normal speed. Volume is a gain on the samples. At rate 0 and pitch 0 nothing is added, so the samples are the ones `loqdave` writes for the same text at 16 kHz.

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
