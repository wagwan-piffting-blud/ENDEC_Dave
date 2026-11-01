// LoqDave front end: the text box, the voice controls, Speak/Pause/Continue +
// Stop, Save to File, the control-tag menus and the Phoneme Builder.
// Synthesis is the Rust side's `speak` / `save`; this only edits text and
// plays the WAV.

"use strict";

const { invoke } = window.__TAURI__.core;
const dialog = window.__TAURI__.dialog;

const $ = (id) => document.getElementById(id);
const text = $("text");
const rateSel = $("rate");
const formatSel = $("format");
const speakBtn = $("speakBtn");
const stopBtn = $("stopBtn");
const saveBtn = $("saveBtn");
const spinner = $("spinner");
const status = $("status");

// The loaded audio and the request it was made from. Speak replays or resumes
// it while they still match, and re-synthesizes once they don't.
let audio = null;
let audioKey = null;
let playback = "idle"; // idle | playing | paused
let busy = false;
let ready = false;

// ------------------------------------------------------------------ settings

// The engine's own scale for \speed, \pitch and \volume: 0 to 100, 50 is the
// voice as recorded, and anything over 100 is taken as 100.
const SETTINGS = [
    { key: "speed", def: 50, min: 0, max: 100 },
    { key: "pitch", def: 50, min: 0, max: 100 },
    { key: "volume", def: 50, min: 0, max: 100 },
];

// [value, label, extension] for Save to File; the values are formats::encode's.
const FORMATS = [
    ["wav", "WAV, 16-bit", "wav"],
    ["wav8", "WAV, 8-bit", "wav"],
    ["alaw-wav", "WAV, A-law", "wav"],
    ["mulaw-wav", "WAV, µ-law", "wav"],
    ["au", "AU, µ-law", "au"],
    ["pcm", "Raw 16-bit PCM", "pcm"],
    ["alaw", "Raw A-law", "alaw"],
    ["mulaw", "Raw µ-law", "ulaw"],
];

function stored(key, def) {
    try {
        const v = localStorage.getItem("loqdave." + key);
        return v === null ? def : JSON.parse(v);
    } catch {
        return def;
    }
}

function store(key, v) {
    try {
        localStorage.setItem("loqdave." + key, JSON.stringify(v));
    } catch {
        // private window or blocked storage: settings just aren't remembered
    }
}

const clamp = (v, s) => Math.min(s.max, Math.max(s.min, Math.round(v)));
const slider = (key) => Number($(key).value);

function setValue(s, v) {
    v = clamp(v, s);
    $(s.key).value = v;
    $(s.key + "N").value = v;
    store(s.key, v);
    refreshTransport();
}

for (const s of SETTINGS) {
    const range = $(s.key);
    const num = $(s.key + "N");
    range.addEventListener("input", () => setValue(s, Number(range.value)));
    // Unparseable input snaps back; out-of-range input clamps.
    num.addEventListener("change", () => {
        const v = Number(num.value);
        setValue(s, Number.isFinite(v) && num.value.trim() !== "" ? v : stored(s.key, s.def));
    });
    setValue(s, stored(s.key, s.def));
}

for (const [value, label] of FORMATS) {
    formatSel.append(new Option(label, value));
}
formatSel.value = stored("format", "wav");
formatSel.addEventListener("change", () => store("format", formatSel.value));

rateSel.addEventListener("change", () => {
    store("rate", Number(rateSel.value));
    refreshTransport();
});

$("defaultsBtn").addEventListener("click", () => {
    for (const s of SETTINGS) {
        setValue(s, s.def);
    }
});

function request(t) {
    return {
        text: t,
        rate: Number(rateSel.value),
        speed: slider("speed"),
        pitch: slider("pitch"),
        volume: slider("volume"),
    };
}

// ----------------------------------------------------------------- transport

function requestKey(t) {
    return JSON.stringify(request(t));
}

function setPlayback(p) {
    playback = p;
    refreshTransport();
}

function refreshTransport() {
    const stale = audioKey !== requestKey(text.value.trim());
    speakBtn.textContent = playback === "playing" ? "Pause"
        : playback === "paused" && !stale ? "Continue" : "Speak";
    stopBtn.disabled = playback === "idle";
    speakBtn.disabled = saveBtn.disabled = busy || !ready;
}

function setBusy(b) {
    busy = b;
    spinner.hidden = !b;
    refreshTransport();
}

function showStatus(msg, isError = false) {
    status.textContent = msg;
    status.title = msg;
    status.classList.toggle("error", isError);
}

function describe(notes) {
    const parts = [`${notes.seconds.toFixed(2)} s of audio`];
    if (notes.unencodable.length) {
        parts.push("not in Latin-1, read as “?”: " + notes.unencodable.join(" "));
    }
    if (notes.warnings.length) {
        parts.push("engine: " + notes.warnings.join("; "));
    }
    return parts.join(" · ");
}

function stopAudio() {
    if (audio) {
        audio.pause();
        URL.revokeObjectURL(audio.src);
    }
    audio = null;
    audioKey = null;
}

async function speakText(t, preview = false) {
    stopAudio();
    setPlayback("idle");
    const req = request(t);
    const key = JSON.stringify(req);
    setBusy(true);
    try {
        let wav = await invoke("speak", { req });
        // raw bytes come back as an ArrayBuffer over the ipc: protocol, but as
        // a plain array of numbers if Tauri had to fall back to postMessage
        if (Array.isArray(wav)) {
            wav = new Uint8Array(wav);
        }
        const url = URL.createObjectURL(new Blob([wav], { type: "audio/wav" }));
        const a = new Audio(url);
        a.addEventListener("ended", () => {
            if (audio === a) {
                setPlayback("idle");
            }
        });
        audio = a;
        // a builder preview is not the document's audio
        audioKey = preview ? null : key;
        const notes = await invoke("notes");
        showStatus(describe(notes), notes.warnings.length > 0);
        await a.play();
        setPlayback("playing");
    } catch (e) {
        showStatus(String(e), true);
    } finally {
        setBusy(false);
    }
}

async function speak() {
    if (busy) {
        return;
    }
    if (playback === "playing") {
        audio.pause();
        setPlayback("paused");
        return;
    }
    const t = text.value.trim();
    if (!t) {
        return;
    }
    if (audio && audioKey === requestKey(t)) {
        if (playback === "idle") {
            audio.currentTime = 0;
        }
        await audio.play();
        setPlayback("playing");
        return;
    }
    if (await confirmMarkup(t, "Speak")) {
        await speakText(t);
    }
}

function stop() {
    if (audio) {
        audio.pause();
        audio.currentTime = 0;
    }
    setPlayback("idle");
}

async function save() {
    const t = text.value.trim();
    if (busy || !t || !(await confirmMarkup(t, "Save"))) {
        return;
    }
    const fmt = FORMATS.find((f) => f[0] === formatSel.value) || FORMATS[0];
    const path = await dialog.save({
        defaultPath: `dave.${fmt[2]}`,
        filters: [{ name: fmt[1], extensions: [fmt[2]] }],
    });
    if (!path) {
        return;
    }
    setBusy(true);
    try {
        const notes = await invoke("save", { req: request(t), path, format: fmt[0] });
        showStatus(`Saved ${path.split(/[\\/]/).pop()} · ` + describe(notes), notes.warnings.length > 0);
    } catch (e) {
        showStatus(String(e), true);
    } finally {
        setBusy(false);
    }
}

speakBtn.addEventListener("click", speak);
stopBtn.addEventListener("click", stop);
saveBtn.addEventListener("click", save);
text.addEventListener("input", refreshTransport);

// Tags that act on this voice. Everything else the engine takes as a tag and
// drops without a word, which is worth knowing before a long render.
const ACTIVE = [
    /^\\(speed|pitch|volume|SpeedFast)=\d+$/,
    /^\\(s|Nt|Nh|Nx|Nm|Nf|Nr|F|@|!|Pw)$/,
    /^\\f\S/,
    /^\\SAMPA=\S/,
    /^\\(voice|lang|lexicon)=\S/,
];

function tagProblems(t) {
    const out = [];
    for (const m of t.matchAll(/\\\S+/g)) {
        const tag = m[0].replace(/[.,;:!?]+$/, "");
        if (!ACTIVE.some((re) => re.test(tag))) {
            out.push(`${tag} — has no effect on this voice and is dropped`);
            continue;
        }
        const v = /^\\(speed|pitch|volume)=(\d+)$/.exec(tag);
        if (v && Number(v[2]) > 100) {
            out.push(`${tag} — the scale stops at 100; it is read as 100`);
        }
    }
    return out;
}

// Tags the engine would drop or garble, before rendering.
async function confirmMarkup(t, verb) {
    const issues = [];
    const ph = Phonemes.documentProblems(t);
    if (ph.length) {
        issues.push((ph.length === 1 ? "A phonetic tag would" : `${ph.length} phonetic tags would`)
                    + " come out garbled:\n" + ph.slice(0, 6).join("\n") + (ph.length > 6 ? "\n…" : ""));
    }
    const tags = tagProblems(t);
    if (tags.length) {
        issues.push(tags.slice(0, 6).join("\n") + (tags.length > 6 ? "\n…" : ""));
    }
    if (issues.length === 0) {
        return true;
    }
    return ask("Some tags won’t act as written", issues.join("\n\n"), `${verb} Anyway`);
}

function ask(title, body, okLabel) {
    const d = $("confirm");
    $("confirmTitle").textContent = title;
    $("confirmBody").textContent = body;
    $("confirmOk").textContent = okLabel;
    d.returnValue = "cancel";
    d.showModal();
    return new Promise((resolve) => {
        d.addEventListener("close", () => resolve(d.returnValue === "ok"), { once: true });
    });
}

// ------------------------------------------------------------------- editing

// execCommand keeps the insertion on the textarea's undo stack.
function replaceRange(start, end, str) {
    text.focus();
    text.setSelectionRange(start, end);
    if (!document.execCommand("insertText", false, str)) {
        text.setRangeText(str, start, end, "end");
    }
    refreshTransport();
}

// The space a tag needs after it at `pos`, unless one is already there.
const spaceAt = (pos) => (pos >= text.value.length || /\s/.test(text.value[pos]) ? "" : " ");

// Insert at the caret, after any selection. Punctuation glues to the word
// before it; a tag is set apart.
function insertAt(str, glue = false) {
    const e = text.selectionEnd;
    const before = text.value.slice(0, e);
    const pad = !glue && before.length > 0 && !/\s$/.test(before) ? " " : "";
    replaceRange(e, e, pad + str + spaceAt(e));
}

// A tag that acts on the next word goes in front of every selected word, or
// in front of the word the caret is in.
function wordTag(tag) {
    let { selectionStart: s, selectionEnd: e } = text;
    if (s === e) {
        while (s > 0 && !/\s/.test(text.value[s - 1])) {
            s--;
        }
        replaceRange(s, s, tag + " ");
        return;
    }
    replaceRange(s, e, text.value.slice(s, e).replace(/\S+/g, (w) => `${tag} ${w}`));
}

// \speed, \pitch and \volume last until the next one, so a selection is
// wrapped and the slider's value restored after it.
function rangeTag(name, v) {
    const { selectionStart: s, selectionEnd: e } = text;
    const open = `\\${name}=${v} `;
    if (s === e) {
        replaceRange(s, s, open);
        return;
    }
    const selected = text.value.slice(s, e);
    replaceRange(s, e, `${open}${selected} \\${name}=${slider(name)}${spaceAt(e)}`);
}

// --------------------------------------------------------------------- menus

// A row is { label, run, off } or null for a separator.
const row = (label, run, off = false) => ({ label, run, off });

function levels(name, pairs) {
    return pairs.map(([v, label]) => row(`${label} — ${v}`, () => rangeTag(name, v)));
}

function menuRows(title) {
    switch (title) {
    case "Speed":
        return levels("speed", [[10, "Slowest"], [25, "Slow"], [40, "A little slower"],
                                [60, "A little faster"], [75, "Fast"], [90, "Fastest"]]);
    case "Pitch":
        return levels("pitch", [[10, "Lowest"], [25, "Low"], [40, "A little lower"],
                                [60, "A little higher"], [75, "High"], [90, "Highest"]]);
    case "Volume":
        return levels("volume", [[10, "Quietest"], [25, "Quiet"], [40, "A little quieter"],
                                 [60, "A little louder"], [70, "Loud"], [85, "Loudest (clips)"]]);
    case "Break":
        return [
            row("Phrase break (about 0.2 s)   \\@", () => insertAt("\\@")),
            row("Comma pause (about 0.2 s)   ,", () => insertAt(",", true)),
            row("Clause pause (about 0.5 s)   ;", () => insertAt(";", true)),
            row("Sentence pause (about 0.8 s)   .", () => insertAt(".", true)),
        ];
    case "Say As":
        return [
            row("Spell out   \\s", () => wordTag("\\s")),
            row("Digits one by one   \\Nt", () => wordTag("\\Nt")),
            row("Ordinal number   \\Nm", () => wordTag("\\Nm")),
            row("Whole number, ignore / : .   \\Nr", () => wordTag("\\Nr")),
        ];
    case "Word":
        return [
            row("Don’t read   \\F", () => wordTag("\\F")),
            null,
            row("Read word by word from here   \\Pw", () => insertAt("\\Pw")),
        ];
    case "Phoneme":
        return [
            row("Insert phonetic template   Ctrl/⌘ ⇧ T", insertPhonemeTemplate),
            row("Insert SAMPA template", insertSampaTemplate),
            row("Phoneme Builder…   Ctrl/⌘ ⇧ P", openBuilder),
        ];
    }
    return [];
}

function closeMenus(except = null) {
    for (const ul of document.querySelectorAll(".menu ul")) {
        if (ul !== except) {
            ul.hidden = true;
        }
    }
}

function fillMenu(ul, title) {
    ul.replaceChildren();
    for (const r of menuRows(title)) {
        const li = document.createElement("li");
        if (r === null) {
            li.className = "sep";
        } else {
            const b = document.createElement("button");
            b.type = "button";
            b.textContent = r.label;
            b.disabled = r.off;
            b.addEventListener("click", () => {
                closeMenus();
                r.run();
            });
            li.append(b);
        }
        ul.append(li);
    }
}

for (const holder of document.querySelectorAll(".menu")) {
    const title = holder.dataset.title;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = title;
    btn.setAttribute("aria-haspopup", "true");
    const ul = document.createElement("ul");
    ul.hidden = true;
    // keep the textarea's selection: the menu must not take focus on press
    holder.addEventListener("mousedown", (e) => e.preventDefault());
    btn.addEventListener("click", () => {
        closeMenus(ul);
        if (ul.hidden) {
            fillMenu(ul, title);
        }
        ul.hidden = !ul.hidden;
    });
    holder.append(btn, ul);
}
document.addEventListener("mousedown", (e) => {
    if (!e.target.closest(".menu")) {
        closeMenus();
    }
});
document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
        closeMenus();
    }
});

// ------------------------------------------------------------------ phonemes

// A phonetic tag replaces the word it stands for: \f has no orthographic
// form, so the selection goes and the caret lands after the prefix.
function insertTemplate(prefix) {
    const { selectionStart: s, selectionEnd: e } = text;
    replaceRange(s, e, prefix + spaceAt(e));
    const at = s + prefix.length;
    text.setSelectionRange(at, at);
}

const insertPhonemeTemplate = () => insertTemplate(Phonemes.templatePrefix);
const insertSampaTemplate = () => insertTemplate(Phonemes.sampaPrefix);

// With the caret inside a \f tag, the builder edits that tag's phones;
// otherwise it inserts a new one in place of the selection, which is taken
// when the builder opens: by the time it closes the textarea has lost it.
let editing = null;
let target = [0, 0];

function elementAtCaret() {
    const { selectionStart: s, selectionEnd: e } = text;
    return Phonemes.elements(text.value).find((el) =>
        el.kind === "native" && s > el.start && e <= el.end) || null;
}

const builder = $("builder");
const phField = $("phField");

function buildGrids() {
    Phonemes.inventory.forEach((p) => {
        const b = document.createElement("button");
        b.type = "button";
        b.title = `${p.code} as in “${p.example}”`
            + (p.kind === "u" ? " — never stressed" : "")
            + (p.code === "i:" || p.code === "u:" ? " — always stressed" : "");
        const i = p.example.toLowerCase().indexOf(p.sound);
        const ex = i < 0 ? p.example
            : `${p.example.slice(0, i)}<em>${p.example.slice(i, i + p.sound.length)}</em>`
              + p.example.slice(i + p.sound.length);
        b.innerHTML = `<b>${p.code.replace(/&/g, "&amp;")}</b><small>${ex}</small>`;
        b.addEventListener("click", () => {
            const stress = builder.querySelector("input[name=stress]:checked").value;
            const always = p.code === "i:" || p.code === "u:";
            const mark = p.kind === "v" || p.kind === "d" ? (always ? "`" : stress) : "";
            appendItem(mark + p.code);
        });
        builder.querySelector(`.grid[data-kind=${p.kind}]`).append(b);
    });
}

function appendItem(item) {
    const cur = phField.value.trim().replace(/-+$/, "");
    phField.value = cur ? `${cur}-${item}` : item;
    refreshBuilder();
}

function refreshBuilder() {
    const ph = phField.value;
    const issues = Phonemes.problems(ph);
    const respelled = Phonemes.respell(ph);
    $("readsAs").textContent = respelled ? "Reads as:  " + respelled : " ";
    const st = $("phStatus");
    if (!ph.trim()) {
        st.textContent = " ";
        st.classList.remove("bad");
    } else if (issues.length === 0) {
        st.textContent = `${Phonemes.items(ph).length} phones`;
        st.classList.remove("bad");
    } else {
        st.textContent = issues.join("; ") + " — the engine would garble the word";
        st.classList.add("bad");
    }
    $("phPreview").disabled = issues.length > 0;
    $("phCommit").disabled = issues.length > 0;
}

function openBuilder() {
    if (builder.open) {
        return;
    }
    editing = elementAtCaret();
    target = [text.selectionStart, text.selectionEnd];
    phField.value = editing ? editing.ph.replace(/[.,;:!?]+$/, "") : "";
    $("phCommit").textContent = editing ? "Update" : "Insert";
    refreshBuilder();
    builder.showModal();
    phField.focus();
}

function commitBuilder() {
    const ph = Phonemes.items(phField.value).join("-");
    if (Phonemes.problems(ph).length > 0) {
        return;
    }
    builder.close();
    if (editing) {
        const old = editing.ph.replace(/[.,;:!?]+$/, "");
        const tail = editing.ph.slice(old.length);
        // punctuation glued to the old tag would be read as a phone: split it off
        replaceRange(editing.phStart, editing.phStart + editing.ph.length, tail ? `${ph} ${tail}` : ph);
        return;
    }
    const [s, e] = target;
    replaceRange(s, e, Phonemes.tag(ph) + spaceAt(e));
}

buildGrids();
phField.addEventListener("input", refreshBuilder);
phField.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
        e.preventDefault();
        commitBuilder();
    }
});
$("breakItem").addEventListener("click", () => appendItem("#"));
$("phRemove").addEventListener("click", () => {
    const items = Phonemes.items(phField.value);
    items.pop();
    phField.value = items.join("-");
    refreshBuilder();
});
$("phClear").addEventListener("click", () => {
    phField.value = "";
    refreshBuilder();
});
$("phPreview").addEventListener("click", () =>
    speakText(Phonemes.tag(Phonemes.items(phField.value).join("-")), true));
$("phCancel").addEventListener("click", () => builder.close());
$("phCommit").addEventListener("click", commitBuilder);
builder.addEventListener("close", () => text.focus());
$("phonemesBtn").addEventListener("click", openBuilder);

// ----------------------------------------------------------------- shortcuts

document.addEventListener("keydown", (e) => {
    const mod = e.ctrlKey || e.metaKey;
    if (!mod || builder.open || $("confirm").open) {
        return;
    }
    const k = e.key.toLowerCase();
    if (e.key === "Enter") {
        e.preventDefault();
        speak();
    } else if (e.key === ".") {
        e.preventDefault();
        stop();
    } else if (k === "t" && e.shiftKey) {
        e.preventDefault();
        insertPhonemeTemplate();
    } else if (k === "p" && e.shiftKey) {
        e.preventDefault();
        openBuilder();
    } else if (k === "s" && !e.shiftKey) {
        e.preventDefault();
        save();
    }
});

// ----------------------------------------------------------------------- go

(async () => {
    const info = await invoke("info");
    $("voiceName").textContent = `${info.voice} — ${info.language}`
        + (info.built_in ? "" : " (this build has no voice data)");
    for (const r of info.rates) {
        const label = `${(r / 1000).toFixed(r % 1000 ? 3 : 0).replace(/0+$/, "").replace(/\.$/, "")} kHz`
            + (info.native.includes(r) ? "" : " (resampled)");
        rateSel.append(new Option(label, r));
    }
    const saved = stored("rate", 16000);
    rateSel.value = info.rates.includes(saved) ? saved : 16000;
    ready = info.built_in;
    if (!ready) {
        showStatus("This build carries no voice data; rebuild with the voice tree in engine/.", true);
    }
    refreshTransport();
    text.focus();
})();
