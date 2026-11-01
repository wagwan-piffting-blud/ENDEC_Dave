#!/usr/bin/env python3
"""Prove the packaged binary is the same engine as the tested one.

`xtask engcorpus` proves the translated engine against the ARM captures, but
it reads the voice tree from disk. `loqspeak` reads it from inside itself,
through a different path in the VFS, so that has to be proved too -- on the
same corpus, to the byte.

    python tools/packcheck.py
    python tools/packcheck.py --exe target/dist/loqspeak.exe
    python tools/packcheck.py --exe dist/loqspeak-linux-arm64 \\
                              --run qemu-aarch64-static --limit 6

`--run` puts a prefix in front of the binary, which is how a cross-built
target gets checked without the hardware: under qemu the engine runs about
twenty times slower, so `--limit` is usually wanted with it.
"""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "corpus", "captures")
EXE = os.path.join(ROOT, "target", "release",
                   "loqdave.exe" if os.name == "nt" else "loqdave")
LIB = os.path.join(ROOT, "engine", "lib")
DATA = os.path.join(ROOT, "engine", "data")


def flag(name, default=None):
    if name in sys.argv:
        return sys.argv[sys.argv.index(name) + 1]
    return default


def speak(run, exe, text, out, disk):
    args = run + [exe, "--raw", "-q", "-o", out, "--file", "-"]
    if disk:
        args += ["--lib", LIB, "--data", DATA]
    r = subprocess.run(args, input=text.encode("latin-1", "replace"),
                       capture_output=True)
    if r.returncode != 0:
        raise SystemExit("loqdave failed: %s"
                         % r.stderr.decode("utf-8", "replace").strip())
    with open(out, "rb") as fh:
        return fh.read()


def main():
    exe = flag("--exe", EXE)
    run = flag("--run")
    run = run.split() if run else []
    limit = int(flag("--limit", "0"))

    if not run and not os.path.isfile(exe):
        raise SystemExit("no %s -- cargo build --release -p loqdave" % exe)

    cases = sorted(os.listdir(CORPUS))
    if limit:
        cases = cases[:limit]
    print("%d captures under %s" % (len(cases), CORPUS))
    print("%s%s\n" % (" ".join(run) + " " if run else "", exe))

    tmp = tempfile.mkdtemp(prefix="packcheck")
    same_as_arm = same_as_disk = 0
    bad = []
    total = 0
    for name in cases:
        d = os.path.join(CORPUS, name)
        with open(os.path.join(d, "text.txt"), "rb") as fh:
            text = fh.read().decode("latin-1").strip()
        with open(os.path.join(d, "audio.raw"), "rb") as fh:
            want = fh.read()

        got = speak(run, exe, text, os.path.join(tmp, "a.raw"), disk=False)
        disk = speak(run, exe, text, os.path.join(tmp, "b.raw"), disk=True)
        total += len(got)

        ok_arm = got == want
        ok_disk = got == disk
        same_as_arm += ok_arm
        same_as_disk += ok_disk
        if not (ok_arm and ok_disk):
            bad.append((name, len(got), len(want), ok_arm, ok_disk))

    print("built-in tree vs the ARM captures: %d/%d identical"
          % (same_as_arm, len(cases)))
    print("built-in tree vs the same tree on disk: %d/%d identical"
          % (same_as_disk, len(cases)))
    print("%d samples = %.1f s of audio at 16 kHz"
          % (total // 2, total / 2.0 / 16000.0))
    for name, n, w, a, b in bad:
        print("  %s  %d bytes, wanted %d  arm=%s disk=%s" % (name, n, w, a, b))

    if same_as_arm == len(cases) == same_as_disk:
        print("\nBIT-EXACT: the packaged binary is the tested engine")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
