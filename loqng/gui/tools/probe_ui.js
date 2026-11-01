// The menus, the word/range/break insertions and the Phoneme Builder, driven
// through the real controls; reports the text each step leaves behind.
(async () => {
    const $ = (id) => document.getElementById(id);
    const text = $("text");
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const out = {};

    out.voice = $("voiceName").textContent;
    out.rates = [...$("rate").options].map((o) => o.textContent);
    out.menus = [...document.querySelectorAll(".menu > button")].map((b) => b.textContent);

    // Pick menu `title`, row whose label starts with `label`, with the text
    // and selection given.
    async function menu(title, label, value, s, e = s) {
        text.value = value;
        text.focus();
        text.setSelectionRange(s, e);
        const holder = [...document.querySelectorAll(".menu")].find((h) => h.dataset.title === title);
        holder.querySelector("button").click();
        await sleep(20);
        const row = [...holder.querySelectorAll("li button")].find((b) => b.textContent.startsWith(label));
        if (!row) {
            return `no row ${label}`;
        }
        row.click();
        await sleep(20);
        return text.value;
    }

    out.spellWordAtCaret = await menu("Say As", "Spell out", "Call NASA now.", 7);
    out.digitsSelection = await menu("Say As", "Digits", "Dial 555 1234 now.", 5, 13);
    out.speedWrap = await menu("Speed", "Fast", "Read this part fast please.", 5, 14);
    out.speedCaret = await menu("Speed", "Slowest", "From here on.", 5);
    out.breakAtCaret = await menu("Break", "Phrase break", "Wait here", 4);
    out.commaAtCaret = await menu("Break", "Comma", "Wait here", 4);
    const { invoke } = window.__TAURI__.core;
    await invoke("speak", { req: { text: "Say \\fp-`E-n", rate: 16000, speed: 50, pitch: 50, volume: 50 } });
    out.tagAtEndWarnings = (await invoke("notes")).warnings;
    out.dontRead = await menu("Word", "Don’t read", "Skip this word.", 5, 9);
    out.template = await menu("Phoneme", "Insert phonetic template", "The endec is ready.", 4, 9);
    out.templateCaret = text.selectionStart;

    // Builder: replace "tomato" with a transcription made from the grid.
    text.value = "A tomato please.";
    text.setSelectionRange(2, 8);
    $("phonemesBtn").click();
    await sleep(20);
    const grid = (code) => [...document.querySelectorAll("#builder .grid button")]
        .find((b) => b.querySelector("b").textContent === code);
    const stress = (v) => document.querySelector(`#builder input[name=stress][value="${v}"]`).click();
    stress("");
    grid("t").click();
    grid("HEh").click();
    grid("m").click();
    stress("`");
    grid("HEI").click();
    grid("HTh").click();
    stress("");
    grid("HOU").click();
    out.builderField = $("phField").value;
    out.builderReadsAs = $("readsAs").textContent;
    out.builderStatus = $("phStatus").textContent;
    $("phCommit").click();
    await sleep(20);
    out.builderInserted = text.value;

    // Re-open with the caret in the tag: it edits that tag.
    text.setSelectionRange(5, 5);
    $("phonemesBtn").click();
    await sleep(20);
    out.builderEditing = [$("phField").value, $("phCommit").textContent];
    $("phField").value = "th-HEh-m-`Aa:-HTh-HOU";
    $("phField").dispatchEvent(new Event("input"));
    $("phCommit").click();
    await sleep(20);
    out.builderUpdated = text.value;

    // Validation the engine's rules call for.
    const check = (ph) => {
        $("phonemesBtn").click();
        $("phField").value = ph;
        $("phField").dispatchEvent(new Event("input"));
        const s = $("phStatus").textContent;
        $("phCancel").click();
        return s;
    };
    out.badUnknown = check("h-heh-l-`HOU");
    out.badStressedSchwa = check("`HEh-b-`HAU-t");
    out.badUnstressedIy = check("s-i:");
    out.goodHello = check("h-HEh-l-`HOU");

    // Pre-flight dialog for tags that would not act.
    text.value = "Hello \\pause=500 there \\fp-`E-n.";
    $("speakBtn").click();
    await sleep(50);
    out.confirmOpen = $("confirm").open;
    out.confirmBody = $("confirmBody").textContent;
    $("confirm").close("cancel");
    return out;
})()
