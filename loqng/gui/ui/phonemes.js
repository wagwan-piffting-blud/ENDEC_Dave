// Loquendo US English phones, the rules the engine applies to a `\f` tag,
// and a readable respelling.
//
// `\f` takes phones separated by hyphens, up to the next whitespace, and
// matches them case-sensitively. A stressable vowel takes stress from a
// leading backtick; i: and u: only exist stressed, and HEh, i, u and HR only
// unstressed. Anything it does not know becomes the unknown phone (logged
// as "Unknown phoneme in phonetic string"), so the word comes out garbled
// rather than read as written. The engine picks allophones itself: plain
// p/t/k are aspirated where English aspirates them. Every example below is
// what the engine itself produced for that word.

"use strict";

const Phonemes = (() => {
    // [code, kind, example, sound in example, respelling]
    // kind: c consonant, v stressable vowel, u unstressed-only, d diphthong
    const inventory = [
        ["p", "c", "pen", "p", "p"], ["b", "c", "but", "b", "b"], ["t", "c", "two", "t", "t"],
        ["d", "c", "do", "d", "d"], ["k", "c", "cat", "c", "k"], ["g", "c", "get", "g", "g"],
        ["T$", "c", "chair", "ch", "ch"], ["Dg", "c", "joy", "j", "j"], ["f", "c", "fool", "f", "f"],
        ["v", "c", "voice", "v", "v"], ["Th", "c", "think", "th", "th"], ["Dh", "c", "this", "th", "dh"],
        ["s", "c", "see", "s", "s"], ["z", "c", "zoo", "z", "z"], ["$", "c", "she", "sh", "sh"],
        ["Zg", "c", "pleasure", "s", "zh"], ["h", "c", "ham", "h", "h"], ["m", "c", "man", "m", "m"],
        ["n", "c", "no", "n", "n"], ["N", "c", "ring", "ng", "ng"], ["l", "c", "left", "l", "l"],
        ["Hr", "c", "run", "r", "r"], ["j", "c", "yes", "y", "y"], ["w", "c", "we", "w", "w"],
        ["HTh", "c", "water", "t", "d"], ["Ts", "c", "pizza", "zz", "ts"],

        ["i:", "v", "see", "ee", "ee"], ["I", "v", "sit", "i", "ih"], ["E", "v", "bed", "e", "eh"],
        ["Ae", "v", "cat", "a", "a"], ["Aa:", "v", "father", "a", "ah"], ["Ah", "v", "cup", "u", "uh"],
        ["Oa:", "v", "law", "aw", "aw"], ["U", "v", "put", "u", "uu"], ["u:", "v", "two", "wo", "oo"],
        ["OR:", "v", "bird", "ir", "ur"],

        ["HEh", "u", "about", "a", "uh"], ["i", "u", "happy", "y", "ee"], ["u", "u", "into", "o", "oo"],
        ["HR", "u", "butter", "er", "er"],

        ["HEI", "d", "day", "ay", "ay"], ["HAI", "d", "my", "y", "y"], ["HOI", "d", "boy", "oy", "oy"],
        ["HOU", "d", "no", "o", "oh"], ["HAU", "d", "now", "ow", "ow"],
    ].map(([code, kind, example, sound, respelling]) =>
        ({ code, kind, example, sound, respelling, vowel: kind !== "c" }));

    const byCode = new Map(inventory.map((p) => [p.code, p]));
    // Accepted by \f although the builder does not offer them: explicit
    // aspirates, which the engine would choose anyway.
    const extra = new Set(["ph", "th", "kh"]);
    const mustStress = new Set(["i:", "u:"]);

    const tag = (ph) => `\\f${ph}`;
    const templatePrefix = "\\f";
    const sampaPrefix = "\\SAMPA=";

    const items = (ph) => ph.split("-").map((s) => s.trim()).filter((s) => s.length > 0);

    function parse(item) {
        const stressed = item.startsWith("`");
        return { stressed, code: stressed ? item.slice(1) : item };
    }

    // Why the engine would garble this transcription, or [] if it's fine.
    function problems(ph) {
        const all = items(ph);
        if (all.length === 0 || all.every((s) => s === "#")) {
            return ["no phones"];
        }
        if (/\s/.test(ph.trim())) {
            return ["a space ends the tag; separate phones with hyphens"];
        }
        const unknown = [];
        const out = [];
        for (const item of all) {
            if (item === "#") {
                continue;
            }
            const { stressed, code } = parse(item);
            const p = byCode.get(code);
            if (!p && !extra.has(code)) {
                unknown.push(`“${item}”`);
            } else if (stressed && (!p || p.kind === "c")) {
                out.push(`“${item}”: only vowels take stress`);
            } else if (stressed && p.kind === "u") {
                out.push(`“${item}”: ${code} is never stressed`);
            } else if (!stressed && mustStress.has(code)) {
                out.push(`“${item}”: ${code} is always stressed (unstressed, use ${code[0]})`);
            }
        }
        if (unknown.length > 0) {
            out.unshift(`unknown ${unknown.length === 1 ? "phone" : "phones"} ${unknown.join(", ")}`
                        + " (phones are case-sensitive)");
        }
        return out;
    }

    // Rough syllabified respelling with the stressed syllables in capitals:
    // "th-HEh-m-`HEI-HTh-HOU" -> "tuh-MAY-doh". "#" separates words. Between
    // two vowels a single consonant starts the next syllable; with two or
    // more, the first closes the previous one.
    function respellWord(raw) {
        const tokens = [];
        for (const item of raw) {
            const { stressed, code } = parse(item);
            const p = byCode.get(code) || (extra.has(code) ? byCode.get(code[0]) : null);
            if (p) {
                tokens.push({ p, stressed });
            }
        }
        const nuclei = tokens.map((t, i) => (t.p.vowel ? i : -1)).filter((i) => i >= 0);
        if (nuclei.length === 0) {
            return tokens.map((t) => t.p.respelling).join("");
        }
        const starts = [0];
        for (let k = 1; k < nuclei.length; k++) {
            const gap = nuclei[k] - nuclei[k - 1] - 1;
            starts.push(gap >= 2 ? nuclei[k - 1] + 2 : nuclei[k] - gap);
        }
        return starts.map((start, i) => {
            const end = i + 1 < starts.length ? starts[i + 1] : tokens.length;
            let syl = "";
            for (let idx = start; idx < end; idx++) {
                const p = tokens[idx].p;
                syl += p.code === "HAI" && idx === start ? "eye" : p.respelling;
            }
            return tokens[nuclei[i]].stressed ? syl.toUpperCase() : syl;
        }).join("-");
    }

    const respell = (ph) => ph.split("#").map((w) => respellWord(items(w)))
        .filter((s) => s.length > 0).join(" ");

    // Every \f and \SAMPA= tag in a document, with where its phones sit. A
    // tag runs to the next whitespace, so trailing punctuation is part of it.
    function elements(text) {
        const out = [];
        const re = /\\(f|SAMPA=)(\S*)/g;
        let m;
        while ((m = re.exec(text)) !== null) {
            out.push({
                start: m.index,
                end: m.index + m[0].length,
                kind: m[1] === "f" ? "native" : "sampa",
                ph: m[2],
                phStart: m.index + 1 + m[1].length,
                source: m[0],
            });
        }
        return out;
    }

    // One line per tag the engine would garble.
    function documentProblems(text) {
        return elements(text).flatMap((el) => {
            const issues = [];
            const tail = /[.,;:!?"')\]]+$/.exec(el.ph);
            const ph = tail ? el.ph.slice(0, tail.index) : el.ph;
            if (tail) {
                issues.push(`“${tail[0]}” is read as part of the last phone: put a space before it`);
            }
            if (el.kind === "native") {
                issues.push(...problems(ph));
            } else if (!ph) {
                issues.push("no phones");
            }
            if (issues.length === 0) {
                return [];
            }
            const snippet = el.source.length > 50 ? el.source.slice(0, 47) + "…" : el.source;
            return [`${snippet} — ${issues.join("; ")}`];
        });
    }

    return { inventory, tag, templatePrefix, sampaPrefix, items, problems, respell, elements,
             documentProblems };
})();
