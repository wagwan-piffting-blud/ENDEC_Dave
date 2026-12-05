# Build loqdave for every shipping target and collect the results into dist/.
# The steps are shared by every engine and live in
# ttsbuild/build_targets.common.ps1 (a submodule), which explains each option.
#
#     pwsh -File build_targets.ps1
#     pwsh -File build_targets.ps1 -Only linux-arm64
#     pwsh -File build_targets.ps1 -NoMac
#     pwsh -File build_targets.ps1 -Dist /mnt/d/drop
#     pwsh -File build_targets.ps1 -Check
#     pwsh -File build_targets.ps1 -NoBuild -Check   check dist/ as it is
#
# -Only takes macos-universal, windows-amd64, windows-x86, linux-amd64,
# linux-x86, linux-arm64, linux-armv7 or linux-armv6.

param(
    [string]$Only = "",
    [string]$Dist = "dist",
    [string]$MacHost = "wags@192.168.1.86",
    [string]$MacPath = "",
    [switch]$NoMac,
    [switch]$Check,
    [switch]$NoBuild,
    [switch]$NoDist
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
# .NET calls ([System.IO.File] etc.) resolve relative paths against the
# process's directory, which Set-Location leaves where the shell started
[Environment]::CurrentDirectory = $PSScriptRoot
$Root = $PSScriptRoot

# ---- per-app -----------------------------------------------------------------

$Bin = "loqdave"
$CrateDir = "."
$Select = @("-p", "loqdave")
if (-not $MacPath) { $MacPath = "/Users/wags/mnt/wags-desktop-documents/loq/loqng" }
# An ELF carries its debug info inline, where a PE leaves it in a .pdb, so the
# workspace's `strip = false` costs 18 MB on every Linux binary. `debuginfo`
# rather than `symbols`: the symbol table stays, so a fault still names
# `f_00262c44_at` and tools/engwhere.py can still place it.
$Flags = @{ all = @(); windows = @(); linux = @("-Cstrip=debuginfo") }

# Both halves are baked in: the engine image by crates/loqng-eng, the voice
# tree by crates/loqng-voice/build.rs from $LOQ_LIB and $LOQ_DATA. A binary
# built without the voice tree still runs, but every invocation then needs
# --lib and --data, which defeats the point of shipping one file.
#
# The 32-bit targets (windows-x86, linux-x86, linux-armv7, linux-armv6) are NOT the same
# engine at run time: the flat 4 GB guest window needs a 64-bit host, so they
# fall back to a page table (see crates/loqng-xrt/src/mem.rs). Byte-identical,
# about half the speed.
function Invoke-AppPre {
    $lib  = if ($env:LOQ_LIB)  { $env:LOQ_LIB }  else { "engine/lib" }
    $data = if ($env:LOQ_DATA) { $env:LOQ_DATA } else { "engine/data" }
    if (Test-Path (Join-Path $lib "LoqTTS6.so")) {
        $mb = [math]::Round((Get-ChildItem $lib, $data -Recurse -File |
                             Measure-Object Length -Sum).Sum / 1MB, 1)
        Write-Host "voice tree: $mb MB from $lib and $data" -ForegroundColor DarkGray
    } else {
        Write-Host "voice tree: nothing in $lib - binaries will need --lib/--data" -ForegroundColor Yellow
    }
}

# pgo.sh keeps its result in target/dist because a plain
# `cargo build --release` relinks the release binary from the unprofiled
# objects. When it is there it ships as windows-amd64, and that target is not
# built again. Get-AppArtifact prefers it too, for a ttsbuild submodule from
# before Get-AppPrebuilt, which builds the target first and asks after.
function Get-AppPrebuilt($x) {
    $pgo = "target/dist/$Bin.exe"
    if ($x.n -eq "windows-amd64" -and (Test-Path $pgo)) { return $pgo }
}

function Get-AppArtifact($x, [string]$p) {
    $pgo = Get-AppPrebuilt $x
    if ($pgo) {
        Write-Host "  using the profile-guided build from $pgo" -ForegroundColor DarkGray
        return $pgo
    }
    return $p
}

# Every run renders each phrase (or only those listed in p). {in} and {out}
# are the phrase and output files; any other {key} is $CheckPaths[key], a
# local path that is converted for Wine and the Mac. Phrases are written as
# raw ASCII bytes. Only the built-in voice tree is used, as shipped; packcheck.py
# covers the corpus and the from-disk path.
$CheckPhrases = @(
    "The National Weather Service in Norman has issued a severe thunderstorm warning for Cleveland County until 5:45 PM CDT.",
    "On 10/07/2026 the total was `$1,234.56; call 1-800-555-0199 or write to wx@example.gov.",
    "Is this the right road? Yes -- turn left at the third light, then go 2.5 miles north."
)
$CheckPaths = @{}
$CheckRuns = @(
    @{ k = "16k"; a = @("-q", "-o", "{out}", "-f", "{in}") },
    @{ k = "8k";  a = @("-q", "--rate", "8000", "-o", "{out}", "-f", "{in}") },
    # Resampled in the host, so these hold the integer resampler to the same
    # bytes everywhere
    @{ k = "22k"; p = @(0, 2); a = @("-q", "--rate", "22050", "-o", "{out}", "-f", "{in}") },
    @{ k = "44k"; p = @(1); a = @("-q", "--rate", "44100", "-o", "{out}", "-f", "{in}") },
    @{ k = "raw"; p = @(0); a = @("-q", "--raw", "-o", "{out}", "-f", "{in}") }
)

# ---- end per-app -------------------------------------------------------------

. (Join-Path $PSScriptRoot "ttsbuild/build_targets.common.ps1")
