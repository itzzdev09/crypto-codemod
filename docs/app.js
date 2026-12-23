import { $, $$, el, editor, python, renderDiff, tabs } from "./ui.js";

const USE = { "key-exchange": "key exchange", encryption: "encryption", signature: "signature", keygen: "key generation", transport: "version" };
const TIER = { auto: "Fixed in the patch", agility: "Comment added", guided: "Needs a plan" };
const samples = await (await fetch("samples.json")).json();
const lang = $("#lang"), run = $("#run"), status = $("#status");
let runId = 0;

const ed = editor($(".editor"), () => { status.textContent = "Edited. Check again to update the results."; });
tabs($("[role=tablist]"));

function why(f) {
  if (f.algo === "TLS") return f.tier === "auto" ? "Old TLS floor, raised to 1.2 or later." : "Old TLS version. Not clearly a minimum, so the code is left alone.";
  if (f.tier === "auto") return "This list leaves out X25519MLKEM768, which turns the post-quantum key exchange off. The patch adds it.";
  const when = f.harvest_now_decrypt_later ? " Data recorded today can be decrypted later, so do this first." : "";
  return `Move to ${f.target}.${when}`;
}

function show(r) {
  const marks = {};
  for (const f of r.findings) marks[f.line] = f.tier === "guided" ? "guided" : marks[f.line] || f.tier;
  ed.mark(marks);
  renderDiff($("#patch pre"), r.patch, "Nothing to change.");
  $("#cbom pre").textContent = r.cbom;
  $("#found").replaceChildren(...(r.findings.length ? r.findings.map((f) => {
    const b = el("button", { type: "button" },
      el("span", { className: "ln", textContent: f.line, ariaLabel: `Line ${f.line}` }),
      el("span", {}, el("span", { className: "what", textContent: `${f.algo} ${USE[f.use]} ` }),
        el("span", { className: `tag ${f.tier}`, textContent: TIER[f.tier] })),
      el("span", { className: "why", textContent: why(f) }));
    b.addEventListener("click", () => ed.go(f.line));
    return el("li", {}, b);
  }) : [el("li", { className: "empty", textContent: "No RSA, elliptic-curve, Diffie-Hellman or old TLS found." })]));
  $("#count").textContent = r.findings.length;
  $("#score").replaceChildren("Agility score ", el("b", { textContent: r.score }), ` of 100 (${r.grade})`);
  status.textContent = `${r.rewrites} automatic ${r.rewrites === 1 ? "fix" : "fixes"}, ${r.notes} ${r.notes === 1 ? "comment" : "comments"} for you to follow up`;
}

function load(name) {
  runId++;
  ed.set(samples[name].code);
  lang.value = name;
  show(samples[name].result);
  for (const b of $$("[data-sample]")) b.setAttribute("aria-pressed", b.dataset.sample === name);
}

async function check() {
  const id = ++runId;
  run.disabled = true;
  status.textContent = "Checking. The first run fetches Python, about 10 MB.";
  try {
    const r = await python("check", [ed.area.value, lang.value]);
    if (id === runId) show(r);
  } catch (e) {
    if (id === runId) status.textContent = `Could not run: ${e.message}`;
  }
  run.disabled = false;
}

for (const b of $$("[data-sample]")) b.addEventListener("click", () => load(b.dataset.sample));
run.addEventListener("click", check);
lang.addEventListener("change", () => { status.textContent = "Language changed. Check again to update the results."; });
ed.area.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); check(); } });
load("go");
