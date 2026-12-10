// What every page of quantum.provably.fast shares: small helpers, the circuits' names, the
// theme toggle and the Telegram note, faces, and the marks of the tools and models people name.
window.Q = (() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const SVG = "http://www.w3.org/2000/svg";
  const json = (url) => fetch(url, { cache: "no-cache", headers: { accept: "application/json" } })
    .then((r) => (r.ok ? r.json() : null)).catch(() => null);
  const el = (tag, attrs = {}, ...children) => {
    const node = tag.startsWith("svg:") ? document.createElementNS(SVG, tag.slice(4)) : document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) if (v !== null && v !== undefined && v !== false) node.setAttribute(k, v);
    node.append(...children.filter((c) => c !== null && c !== undefined && c !== false));
    return node;
  };
  const fmt = (n) => (typeof n === "number" ? Math.round(n).toLocaleString("en-US") : "none yet");
  const short = (n) => (typeof n !== "number" ? "none yet" : n >= 1e9 ? `${(n / 1e9).toFixed(2)}B` : n >= 1e6 ? `${(n / 1e6).toFixed(2)}M` : n >= 1e4 ? `${(n / 1e3).toFixed(1)}K` : Math.round(n).toLocaleString("en-US"));
  // A cut that is nearly everything keeps its decimals: 99.98% must not read as 100%.
  const pct = (x) => (x >= 99.5 && x < 100 ? `${(Math.floor(x * 100) / 100).toFixed(2)}%` : x >= 10 ? `${x.toFixed(0)}%` : x >= 1 ? `${x.toFixed(1)}%` : `${x.toFixed(2)}%`);
  const day = (ms) => new Date(ms).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
  // The day and the minute, in UTC: several circuits land in a day, and the time is what orders them.
  const when = (ms) => `${day(ms)}, ${new Date(ms).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", hour12: false, timeZone: "UTC" })}`;
  // The papers each starting circuit is built from, as its builder in the kit names them
  // (research/quantum/kit/qkit/arith.py and units/).
  const ADDER = ["Cuccaro, Draper, Kutin and Moulton (2004)", "https://arxiv.org/abs/quant-ph/0410184"];
  const MODADD = ["Vedral, Barenco and Ekert (1996)", "https://arxiv.org/abs/quant-ph/9511018"];
  const INVERSE = ["Roetteler, Naehrig, Svore and Lauter (2017)", "https://arxiv.org/abs/1706.06752"];
  const PAPERS = { "modmul-bn254": [MODADD, ADDER], "modmul-bls12-381": [MODADD, ADDER], "modinv-bn254": [INVERSE, ADDER], "modinv-bls12-381": [INVERSE, ADDER],
    "ecadd-bn254": [INVERSE, MODADD, ADDER],
    blake2s: [["RFC 7693", "https://www.rfc-editor.org/rfc/rfc7693"], ADDER],
    "poseidon2-m31": [["Grassi, Khovratovich and Schofnegger (2023)", "https://eprint.iacr.org/2023/323"], MODADD, ADDER] };
  // " from A, B and C", each a link, for a sentence about a starting circuit.
  const fromPapers = (name) => (PAPERS[name] || []).flatMap(([label, href], i, all) =>
    [i === 0 ? " from " : i === all.length - 1 ? " and " : ", ", el("a", { class: "qx-link", href, target: "_blank", rel: "noopener" }, label)]);
  const ORDER = ["modmul-bn254", "modmul-bls12-381", "modinv-bn254", "modinv-bls12-381", "ecadd-bn254", "blake2s", "poseidon2-m31"];
  const SHORT = { "modmul-bn254": "BN254 multiplication", "modmul-bls12-381": "BLS12-381 multiplication",
    "modinv-bn254": "BN254 inversion", "modinv-bls12-381": "BLS12-381 inversion", "ecadd-bn254": "BN254 point addition",
    "poseidon2-m31": "Poseidon2-M31", "blake2s": "BLAKE2s" };
  // Where each circuit is used, in one line.
  const USED = { "modmul-bn254": "A pairing curve zkSNARK verifiers use (EIP-197)",
    "modinv-bn254": "A pairing curve zkSNARK verifiers use (EIP-197)",
    "modmul-bls12-381": "A pairing curve built for zk-SNARKs (2017)",
    "modinv-bls12-381": "A pairing curve built for zk-SNARKs (2017)",
    "ecadd-bn254": "A whole point addition, built from the two above",
    "blake2s": "Stwo's default hash. Its cheapest circuit sets the number at the top.",
    "poseidon2-m31": "Plonky3's Poseidon2 over M31, Stwo's field" };

  // Who uses each curve, each line from that project's own documents (read on 2026-11-15) and
  // linked. A project is listed only where its own text names the curve.
  const USERS = {
    "bn254": [
      { who: "Ethereum", what: "Pairing checks in the EVM, added for zkSNARK verification.",
        links: [["EIP-197", "https://eips.ethereum.org/EIPS/eip-197"]] },
      { who: "Aztec", what: "A pairing-based proving system. It calls BN254's precompiles the de facto way to verify proofs cheaply on Ethereum.",
        links: [["its post of 15 October 2026", "https://aztec.network/blog/post-quantum-aztec"]] }],
    "bls12-381": [
      { who: "Zcash", what: "The curve was designed for the zk-SNARKs of its Sapling upgrade.",
        links: [["the 2017 post", "https://electriccoin.co/blog/new-snark-curve/"]] },
      { who: "Ethereum", what: "Validator keys and signatures, and the KZG commitments of blobs.",
        links: [["the consensus spec", "https://github.com/ethereum/consensus-specs/blob/master/specs/phase0/beacon-chain.md"], ["EIP-4844", "https://eips.ethereum.org/EIPS/eip-4844"]] }],
  };
  // Info tips: a small "i" opens one line of detail on hover, focus or tap.
  const pop = el("div", { class: "q-tip-pop", id: "q-tip-pop", role: "tooltip", hidden: "" });
  document.body.append(pop);
  let shown = null;
  const hideTip = () => { if (!shown) return; shown.setAttribute("aria-expanded", "false"); shown.removeAttribute("aria-describedby"); shown = null; pop.hidden = true; };
  const showTip = (tip) => {
    if (shown === tip) return;
    hideTip();
    shown = tip; pop.textContent = tip.dataset.tip; pop.hidden = false;
    tip.setAttribute("aria-expanded", "true"); tip.setAttribute("aria-describedby", "q-tip-pop");
    const at = tip.getBoundingClientRect(), box = pop.getBoundingClientRect();
    const left = Math.max(16, Math.min(at.left + at.width / 2 - box.width / 2, innerWidth - box.width - 16));
    const below = at.bottom + 8 + box.height <= innerHeight;
    pop.style.left = `${left}px`;
    pop.style.top = `${below ? at.bottom + 8 : at.top - box.height - 8}px`;
  };
  const tipOf = (event) => (event.target instanceof Element ? event.target.closest(".q-tip, .qx-tag[data-tip]") : null);
  document.addEventListener("pointerover", (event) => { const tip = tipOf(event); if (tip) showTip(tip); });
  document.addEventListener("pointerout", (event) => { if (tipOf(event) && document.activeElement !== shown) hideTip(); });
  document.addEventListener("focusin", (event) => { const tip = tipOf(event); if (tip) showTip(tip); else hideTip(); });
  document.addEventListener("click", (event) => { const tip = tipOf(event); if (tip) { event.preventDefault(); showTip(tip); } else hideTip(); });
  document.addEventListener("keydown", (event) => { if (event.key === "Escape") hideTip(); });
  addEventListener("scroll", hideTip, { passive: true });

  const usersOf = (name) => USERS[name.replace(/^mod(mul|inv)-/, "")] || [];

  const toggle = $("theme-toggle");
  const applyTheme = (theme) => {
    if (theme) document.documentElement.setAttribute("data-theme", theme); else document.documentElement.removeAttribute("data-theme");
    const dark = theme ? theme === "dark" : !window.matchMedia("(prefers-color-scheme: light)").matches;
    toggle.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
  };
  try { applyTheme(localStorage.getItem("pf-theme") || ""); } catch { applyTheme(""); }
  toggle.addEventListener("click", () => {
    const dark = !document.documentElement.getAttribute("data-theme")
      ? !window.matchMedia("(prefers-color-scheme: light)").matches : document.documentElement.getAttribute("data-theme") === "dark";
    const next = dark ? "light" : "dark";
    try { localStorage.setItem("pf-theme", next); } catch { /* fine */ }
    applyTheme(next);
  });
  try { if (!localStorage.getItem("pf-community")) $("community").hidden = false; } catch { $("community").hidden = false; }
  $("community-close").addEventListener("click", () => { $("community").hidden = true; try { localStorage.setItem("pf-community", "1"); } catch { /* fine */ } });
  const who = (p) => p.github_login || "anonymous";

  // A face: the GitHub avatar of a login, or its first letters.
  // A face, with a crown over it for whoever holds a board's record.
  function face(p, size, crown = false) {
    if (crown) return el("span", { class: "qx-crowned", style: `--s:${size}px`, title: "Holds a record" }, face(p, size),
      el("svg:svg", { class: "qx-crown", "aria-hidden": "true", viewBox: "0 0 24 16", focusable: "false" }, el("svg:use", { href: "#crown" })));
    const box = el("span", { class: "qx-face", style: `--s:${size}px` });
    if (p.github_login) box.append(el("img", { src: `https://avatars.githubusercontent.com/${encodeURIComponent(p.github_login)}?size=${size * 2}`, alt: "", width: size, height: size, loading: "lazy", referrerpolicy: "no-referrer" }));
    else box.append("?");
    return box;
  }

  // What made a circuit, as its maker reported it: the tool (Qiskit, Cirq and the rest) and the
  // model, each with its mark when the site carries one: a colour logo under tools/, a one-colour
  // mark from tools/marks.svg, or one the page's own sprite holds.
  const MARKS = [[/qiskit/i, "tools/marks.svg#qiskit"], [/cirq/i, "tools/cirq.svg"], [/qualtran/i, "tools/qualtran.svg"], [/stim/i, "tools/stim.svg"],
    [/q#|qsharp|qdk/i, "tools/qsharp.png"], [/claude|anthropic/i, "#claude-mark"], [/gpt|openai|codex|\bo[134]\b/i, "#openai-mark"],
    [/gemini/i, "tools/marks.svg#gemini"], [/deepseek/i, "tools/marks.svg#deepseek"], [/mistral/i, "tools/marks.svg#mistral"],
    [/llama|meta/i, "tools/marks.svg#meta"], [/qwen/i, "tools/marks.svg#qwen"], [/cursor/i, "tools/marks.svg#cursor"],
    [/copilot/i, "tools/marks.svg#copilot"], [/windsurf/i, "tools/marks.svg#windsurf"], [/ollama/i, "tools/marks.svg#ollama"],
    [/hugging ?face/i, "tools/marks.svg#huggingface"], [/perplexity/i, "tools/marks.svg#perplexity"]];
  function mark(label) {
    const src = (MARKS.find(([pattern]) => pattern.test(label)) || [])[1];
    if (!src) return null;
    if (src.includes("#")) return el("svg:svg", { class: "qx-mark", viewBox: "0 0 24 24", "aria-hidden": "true", focusable: "false" }, el("svg:use", { href: src }));
    return el("img", { class: `qx-mark${src.includes("qualtran") ? " is-left" : ""}`, src, alt: "", width: 14, height: 14, loading: "lazy" });
  }
  const chip = (label) => el("span", { class: "qx-chip" }, mark(label), label);
  // People report their tool and model in their own words ("claude-code", "claude-sonnet-5-5",
  // "A + B"): each name is shown one way, so the same thing is counted once.
  const pretty = (label) => {
    const text = label.trim();
    const claude = text.match(/^claude[- ](fable|mythos|opus|sonnet|haiku)[- ](\d+)[-.](\d+)$/i);
    if (claude) return `Claude ${claude[1][0].toUpperCase()}${claude[1].slice(1).toLowerCase()} ${claude[2]}.${claude[3]}`;
    // One name however it was typed: gpt-5 and GPT-5, codex and Codex, deepseek and DeepSeek.
    if (/^gpt-/i.test(text)) return `GPT-${text.slice(4)}`;
    const known = ["Codex", "DeepSeek", "Gemini", "Cursor", "Copilot", "Mistral", "Qwen", "Llama"].find((name) => name.toLowerCase() === text.toLowerCase());
    return known || (/^claude[- ]code$/i.test(text) ? "Claude Code" : text);
  };
  const tools = (p) => [...new Set([p.harness && p.harness !== "qkit" ? p.harness : null, p.model].filter(Boolean)
    .flatMap((label) => label.split(/\s*\+\s*|\s*,\s*/)).map(pretty).filter(Boolean))];
  const made = (p) => tools(p).map(chip);
  // The same, as marks alone, for places too tight for a chip; the name shows on hover.
  const marksOf = (p) => tools(p).map((label) => { const m = mark(label); if (!m) return null; const box = el("span", { class: "qx-mark-only", title: label, role: "img", "aria-label": label }, m); return box; }).filter(Boolean);

  return { $, el, json, fmt, short, pct, day, when, ORDER, SHORT, USED, usersOf, who, face, mark, chip, tools, made, marksOf, fromPapers };
})();
