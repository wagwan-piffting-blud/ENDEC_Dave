// Save every format to ARGS.dir through the `save` command; the sizes say
// whether each encoder ran. Run with dir=C:\some\folder.
(async () => {
    const { invoke } = window.__TAURI__.core;
    const formats = ["wav", "wav8", "alaw-wav", "mulaw-wav", "au", "pcm", "alaw", "mulaw"];
    const req = { text: "Saving a test file.", rate: 22050, speed: 50, pitch: 50, volume: 50 };
    const out = [];
    for (const format of formats) {
        const path = `${ARGS.dir}\\probe-${format}.out`;
        try {
            const notes = await invoke("save", { req, path, format });
            out.push({ format, path, seconds: notes.seconds });
        } catch (e) {
            out.push({ format, error: String(e) });
        }
    }
    return out;
})()
