#!/bin/sh
# Build loqdave for macOS as ONE universal binary (Apple silicon + Intel), sign
# it with the Developer ID and notarize it. The steps are shared by every
# engine and live in ../../ttsbuild/build_macos.common.sh, which explains
# them; this file holds what is loqdave's own: its signing identity, notary
# key and checks.
# Runs on a Mac; build_targets.ps1 drives it over ssh from Windows.
#
#     sh build_macos.sh                build, sign, check both slices, notarize
#     sh build_macos.sh --no-check     skip the slice check
#     sh build_macos.sh --no-notarize  sign only
#     sh build_macos.sh --no-sign      leave the linker's ad-hoc signature

set -eu

# ---- per-app -----------------------------------------------------------------

APP=loqdave
IDENT=com.wags.loqdave
CRATE_DIR=.
CARGO_SEL="-p loqdave"
TARGET_CACHE=loqng-target
MACOS_MIN=

# By SHA-1, not name: the expiring G1 and the new G2 Developer ID Application
# certificates share a name, and codesign refuses an ambiguous one.
SIGN_ID=303D624AEF460613E64D9F807DBB15B7939369B9
NOTARY_KEY_ID=Y6PN7AAF76
NOTARY_ISSUER=cf1db9e5-65cc-4af6-a1a5-a6516e4b1d88
NOTARY_KEY="$HOME/Desktop/AuthKey_Y6PN7AAF76.p8"

# Hardened runtime needs no entitlements here: the guest window is mapped
# read/write, never executable.
app_env() {
    export CARGO_PROFILE_RELEASE_STRIP=debuginfo
}

# $1 the signed universal binary, $2 the slices this Mac can run.
# Each slice runs the whole corpus, through its built-in tree and from disk.
app_check() {
    for s in $2; do
        (cd "$ROOT" && python3 tools/packcheck.py --exe "$1" --run "arch -$s")
    done
}

# ---- end per-app -------------------------------------------------------------

ROOT=$(cd "$(dirname "$0")" && pwd -P)
. "$ROOT/../../ttsbuild/build_macos.common.sh"
