#!/bin/sh
# Profile-guided build of loqdave for windows-amd64 (and so of the translated
# engine), from Linux. The port of pgo.bat.
#
# The engine is 180,590 translated instructions behind a per-function
# `match pc`, and which arm follows which is the one thing the compiler
# cannot guess. Worth about 5%.
#
#     sh pgo.sh          collect a profile, build with it, check, ship
#     sh pgo.sh use      build with the committed profile only (what CI runs)
#     sh pgo.sh clean    throw the collected profile away
#
# The profile has to come from the Windows target itself: a Linux build's
# symbols and cfg(windows) code differ, so its profile would not match. The
# instrumented binaries run under Wine, in the prefix that
# ttsbuild/build_targets.common.ps1 uses for -Check, and link the way it links
# them: rust-lld against the CRT and SDK that xwin put in ~/.xwin.
#
# A full run leaves the merged profile in $SAVED; commit it, because CI has no
# corpus to collect one from and builds with that file instead. A profile
# older than the code still applies to every function that has not changed.
#
# build_targets.ps1 ships target/dist/loqdave.exe as windows-amd64 when it is
# there.

set -eu

ROOT=$(cd "$(dirname "$0")" && pwd -P)
T=x86_64-pc-windows-msvc
export CARGO_TARGET_DIR="$ROOT/target"
PROF="$ROOT/target/pgo"
SAVED="$ROOT/pgo/loqdave-windows-amd64.profdata"
REL="$ROOT/target/$T/release"
XWIN="$HOME/.xwin"
PROFDATA="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata"
MODE=${1:-full}

case "$MODE" in
    clean)
        rm -rf "$PROF"
        echo cleaned
        exit 0
        ;;
    full|use) ;;
    *) echo "usage: sh pgo.sh [use|clean]" >&2; exit 2 ;;
esac

[ -d "$XWIN/crt/lib/x86_64" ] || {
    echo "no MSVC CRT in $XWIN; run: xwin --accept-license --arch x86,x86_64 splat --output $XWIN" >&2
    exit 1
}

# On CI this runs before build_targets.ps1, which would otherwise be the
# first to add the target.
cd "$ROOT"
rustup target list --installed | grep -qx "$T" || rustup target add "$T"

unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=rust-lld
FLAGS="-Ctarget-feature=+crt-static -Lnative=$XWIN/crt/lib/x86_64 -Lnative=$XWIN/sdk/lib/um/x86_64 -Lnative=$XWIN/sdk/lib/ucrt/x86_64 -Clink-arg=/IGNORE:4099"

# xtask is built in both passes, even where only loqdave ships, so the crates
# they share are compiled with the same features as when the profile was
# taken.
build() {
    CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS="$FLAGS $1" TTSBUILD_ASSET=loqdave-windows-amd64.exe \
        cargo build --release -p loqdave -p xtask --target $T
}

# sccache (on CI) keys a compile on rustc's arguments, not on the file one of
# them names, so the profile goes in under a name that changes with it.
profile_use() {
    sum=$(sha256sum "$SAVED" | cut -c1-16)
    mkdir -p "$ROOT/target"
    cp -f "$SAVED" "$ROOT/target/pgo-use-$sum.profdata"
    printf '%s' "-Cprofile-use=$ROOT/target/pgo-use-$sum.profdata"
}

# A later plain `cargo build --release` relinks the release loqdave.exe from
# the non-profiled objects and silently gives back the 5%, so the shipped
# binary is kept out of cargo's way.
ship() {
    mkdir -p "$ROOT/target/dist"
    cp -f "$REL/loqdave.exe" "$ROOT/target/dist/loqdave.exe"
    echo
    echo "shipped binary: target/dist/loqdave.exe"
}

if [ "$MODE" = use ]; then
    [ -f "$SAVED" ] || { echo "no $SAVED; make one with a full sh pgo.sh" >&2; exit 1; }
    echo "=== optimised build from $SAVED"
    build "$(profile_use)"
    ship
    exit 0
fi

[ -x "$PROFDATA" ] || {
    echo "no $PROFDATA; run: rustup component add llvm-tools" >&2
    exit 1
}
command -v wine > /dev/null || { echo "wine is not installed" >&2; exit 1; }

export WINEPREFIX="$HOME/.cache/ttsbuild/wine"
export WINEDEBUG=-all
export WINEDLLOVERRIDES="mscoree,mshtml="
if [ ! -f "$WINEPREFIX/system.reg" ]; then
    mkdir -p "$(dirname "$WINEPREFIX")"
    wine wineboot --init > /dev/null 2>&1
    wineserver --wait
fi
# The first wine call starts the prefix's wineserver and services, and they
# inherit its stdout and stderr. packcheck.py reads those to the end, so it
# would wait out the services after every render (~10 min instead of 30 s);
# started here, they hold /dev/null instead.
wineserver -p < /dev/null > /dev/null 2>&1
wine cmd /c exit < /dev/null > /dev/null 2>&1
trap 'wineserver -k 2> /dev/null || true' EXIT

# A prefix Wine makes for itself maps Z: to /.
winpath() {
    printf 'Z:%s' "$1" | tr / '\\'
}

echo "=== 1/4  instrumented build"
rm -rf "$PROF"
mkdir -p "$PROF"
build "-Cprofile-generate=$PROF"

echo "=== 2/4  collecting a profile from the corpus"
# Nothing but .profraw may land in $PROF: llvm-profdata reads every file in
# the directory it is given, and one stray byte fails the whole merge. The
# path baked in by -Cprofile-generate is a Linux one, so the Windows runtime
# gets its own.
LLVM_PROFILE_FILE="$(winpath "$PROF")\\%m_%p.profraw"
export LLVM_PROFILE_FILE
wine "$REL/xtask.exe" engcorpus --limit 12 < /dev/null
wine "$REL/loqdave.exe" --file "$(winpath "$ROOT/corpus/coverage-text.txt")" \
    -o "$(winpath "$ROOT/target/pgo-warm.wav")" < /dev/null
unset LLVM_PROFILE_FILE

echo "=== 3/4  merging"
"$PROFDATA" merge -o "$PROF/merged.profdata" "$PROF"
mkdir -p "$(dirname "$SAVED")"
cp -f "$PROF/merged.profdata" "$SAVED"

echo "=== 4/4  optimised build"
build "$(profile_use)"

echo
echo "=== verifying"
wine "$REL/xtask.exe" engcorpus < /dev/null
python3 "$ROOT/tools/packcheck.py" --exe "$REL/loqdave.exe" --run wine

ship
python3 "$ROOT/tools/packcheck.py" --exe "$ROOT/target/dist/loqdave.exe" --run wine
echo "done; commit pgo/loqdave-windows-amd64.profdata so CI builds the same"
