// Every offered rate speaks one line straight through the `speak` command,
// plus one request that should come back with an engine warning; reports
// each WAV's size and duration as the webview's audio element sees it.
(async () => {
    const { invoke } = window.__TAURI__.core;
    const info = await invoke("info");
    const out = [{ info }];
    const reqs = info.rates.map((rate) => ({
        text: "Hello there, it's 3:45 PM.", rate, speed: 50, pitch: 50, volume: 50 }));
    reqs.push({ text: "Faster and higher.", rate: 16000, speed: 80, pitch: 70, volume: 50 });
    reqs.push({ text: "Say \\fp-`E-n.", rate: 16000, speed: 50, pitch: 50, volume: 50 });
    for (const req of reqs) {
        const r = { rate: req.rate, text: req.text };
        const t0 = performance.now();
        try {
            const wav = await invoke("speak", { req });
            r.ms = Math.round(performance.now() - t0);
            r.bytes = wav.byteLength ?? wav.length;
            const url = URL.createObjectURL(new Blob([wav], { type: "audio/wav" }));
            const a = new Audio(url);
            await new Promise((res) => {
                a.onloadedmetadata = () => { r.duration = a.duration; res(); };
                a.onerror = () => { r.mediaError = a.error && a.error.code + " " + a.error.message; res(); };
                setTimeout(res, 3000);
            });
            URL.revokeObjectURL(url);
            r.notes = await invoke("notes");
        } catch (e) {
            r.error = String(e);
        }
        out.push(r);
    }
    return out;
})()
