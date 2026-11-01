#!/usr/bin/env python3
"""Read the live Fon style field that picks between the two US phoneme mappers.

`FonFonemaLargo2Stretto_US` branches on `*(int *)(*(int *)(ctx + 0x40) + 0x30c)`
— style 2 or 3 goes to the 53 KB mapper, anything else to the 14 KB one. Which
Dave uses decides where the porting effort goes, and static analysis did not
settle it:

  * `FonSetStile_US` is not the setter (it writes 'D' to a byte at +0x08), and
    `notes/eng-dispatch.md` shows it is absent from every dispatch table, so it
    is never called at all.
  * Sampling cannot see it: `LoqEnglish6.9.so` takes 0.1% of synthesis samples
    and neither mapper appears in a profile.

So read it at run time. The ARM `.so` runs under an interpreter and Frida
cannot instrument that, but the Windows install ships **the same engine
version** — `LoqEnglish6.9.dll`, `EnglishUs6.9.lde` — as a native 32-bit DLL,
and both are built from one source, so the struct offsets carry over.

## How it finds the function without any x86 analysis

The DLL exports exactly one symbol, `English`, the module factory. Per
`notes/eng-dispatch.md` §1.2 its contract is

```c
void *English(unsigned procId, const ELQIniSet *ini);
```

returning the entry point for `procId`. `FonemaLargo2Stretto` is **id 0x15**
(§2, slot `0x7c104` in the ARM build). So: hook `English`, watch for a call
with `procId == 0x15`, take the returned pointer, and hook *that*. No pattern
matching and no reliance on the x86 layout matching the ARM one.

Usage:  fridastyle.py [text]
"""
import os
import subprocess
import sys
import time

try:
    import frida
except ImportError:
    print("frida is not installed in this interpreter")
    sys.exit(2)

CSCRIPT32 = r"C:\Windows\SysWOW64\cscript.exe"
WORK = r"C:\tmp"
VBS = os.path.join(WORK, "loq_speak.vbs")
WAV = os.path.join(WORK, "loq_frida_out.wav")
VOICE = "LQDaveMSX"   # NOT LTTS7Dave: that token is Loquendo TTS 7, a
                     # separate install under LTTS7Data, and it never loads
                     # LoqEnglish6.9.dll at all.

PROC_ID = 0x15

VBS_SRC = """Option Explicit
Dim v, fs, t, picked
Set v = CreateObject("SAPI.SpVoice")
Set fs = CreateObject("SAPI.SpFileStream")
fs.Open "%s", 3, False
Set v.AudioOutputStream = fs
picked = 0
For Each t In v.GetVoices
  If InStr(t.Id, "%s") > 0 And picked = 0 Then
    Set v.Voice = t
    picked = 1
  End If
Next
If picked = 0 Then
  WScript.StdErr.WriteLine "voice %s not found"
  WScript.Quit 1
End If
v.Speak "%s"
fs.Close
WScript.StdOut.WriteLine "spoke ok"
"""

JS = r"""
var PROC_ID = %d;
var hookedTarget = null;

function hookMapper(addr) {
    if (hookedTarget !== null) return;
    hookedTarget = addr;
    send({tag: 'mapper', addr: addr.toString()});
    Interceptor.attach(addr, {
        onEnter: function (args) {
            try {
                var ctx = args[0];
                var sub = ctx.add(0x40).readPointer();
                if (sub.isNull()) { send({tag: 'style', err: 'ctx[0x40] is NULL'}); return; }
                var style = sub.add(0x30c).readS32();
                send({tag: 'style', ctx: ctx.toString(), sub: sub.toString(),
                      style: style, branch: (style === 2 || style === 3) ? 'BIG 0x24680' : 'SMALL 0x3172c'});
            } catch (e) {
                send({tag: 'style', err: e.message});
            }
        }
    });
}

function install() {
    var m = Process.findModuleByName('LoqEnglish6.9.dll');
    if (m === null) return false;
    var f = null;
    var exps = m.enumerateExports();
    for (var i = 0; i < exps.length; i++) {
        if (exps[i].name === 'English') { f = exps[i].address; break; }
    }
    if (f === null) { send({tag: 'log', msg: 'English export not found'}); return true; }
    send({tag: 'log', msg: 'LoqEnglish6.9.dll @ ' + m.base + ', English @ ' + f});

    Interceptor.attach(f, {
        onEnter: function (args) { this.procId = args[0].toInt32(); },
        onLeave: function (ret) {
            if (this.procId === PROC_ID && !ret.isNull()) {
                send({tag: 'log', msg: 'English(0x15) -> ' + ret});
                hookMapper(ret);
            }
        }
    });
    return true;
}

// The DLL is loaded lazily by the SAPI engine, and Frida 17 removed the
// static Module.findExportByName, so hooking LoadLibrary is both awkward and
// unnecessary: poll instead.
if (!install()) {
    var tries = 0;
    var timer = setInterval(function () {
        tries++;
        if (install() || tries > 200) {
            clearInterval(timer);
            if (tries > 200) {
                var names = Process.enumerateModules().map(function (m) { return m.name; });
                send({tag: 'log', msg: 'gave up; LoqEnglish never loaded. modules: ' +
                                       names.join(' ')});
            }
        }
    }, 50);
}
"""


def main():
    text = sys.argv[1] if len(sys.argv) > 1 else "Testing one two three."
    os.makedirs(WORK, exist_ok=True)
    with open(VBS, "w", encoding="ascii") as f:
        f.write(VBS_SRC % (WAV, VOICE, VOICE, text))

    results = []

    def on_message(msg, _data):
        if msg.get("type") == "error":
            print("  [js error] %s" % msg.get("description"))
            return
        p = msg.get("payload") or {}
        tag = p.get("tag")
        if tag == "log":
            print("  [js] %s" % p.get("msg"))
        elif tag == "mapper":
            print("  hooked the mapper at %s" % p.get("addr"))
        elif tag == "style":
            if p.get("err"):
                print("  style read failed: %s" % p["err"])
            else:
                results.append(p["style"])
                if len(results) <= 5:
                    print("  ctx=%s sub=%s  STYLE=%d  -> %s"
                          % (p["ctx"], p["sub"], p["style"], p["branch"]))

    print("spawning 32-bit cscript with the SAPI driver")
    pid = frida.spawn([CSCRIPT32, "//nologo", VBS])
    session = frida.attach(pid)
    script = session.create_script(JS % PROC_ID)
    script.on("message", on_message)
    script.load()
    frida.resume(pid)

    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
        except Exception:
            break
        time.sleep(0.4)
        if len(results) > 200:
            break
    try:
        frida.kill(pid)
    except Exception:
        pass

    print()
    if not results:
        print("NO style reads. The mapper was never reached -- either this voice")
        print("does not route through LoqEnglish6.9.dll, or procId 0x15 is not")
        print("FonemaLargo2Stretto in this build. Check the [js] lines above.")
        return 1
    uniq = sorted(set(results))
    print("%d style reads, distinct values: %s" % (len(results), uniq))
    for v in uniq:
        which = "BIG 0x24680 (53,420 B)" if v in (2, 3) else "SMALL 0x3172c (14,832 B)"
        print("  style %d -> %s" % (v, which))
    return 0


if __name__ == "__main__":
    sys.exit(main())
