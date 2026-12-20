// AI-VRX Lab UI. Plain JavaScript, no build step, no external downloads
// (the Content-Security-Policy only allows this origin).
"use strict";

// ================================================================ helpers
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const icon = (name, cls = "") => `<svg class="ic ${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const reducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const scrollBehavior = () => (reducedMotion() ? "auto" : "smooth");
const store = {
  get(k, d) { try { const v = localStorage.getItem(`aivrx.${k}`); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem(`aivrx.${k}`, JSON.stringify(v)); } catch { /* private mode: not saved */ } },
};

async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) {
    const d = await r.json().catch(() => ({}));
    throw new Error(d.detail ? String(d.detail) : `${r.status} ${r.statusText}`);
  }
  return r.json();
}

// Turns FastAPI's validation errors into one readable sentence.
function readableError(status, text) {
  try {
    const d = JSON.parse(text);
    if (Array.isArray(d.detail)) {
      return d.detail.map((e) => `${(e.loc || []).slice(1).join(".") || "request"}: ${e.msg}`).join("; ");
    }
    if (d.detail) return String(d.detail);
  } catch { /* not JSON */ }
  return `${status}: ${text.slice(0, 200)}`;
}

let LAB = null;
let HL = (s) => esc(s); // replaced by the compiled highlighter once the lab is loaded

// ================================================================ toasts
function toast(msg, kind = "info", ms = 3800) {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.setAttribute("role", kind === "bad" ? "alert" : "status");
  el.innerHTML = `${icon(kind === "ok" ? "check" : kind === "bad" ? "alert" : "info")}<span>${esc(msg)}</span>`;
  $("#toasts").appendChild(el);
  setTimeout(() => { el.classList.add("out"); setTimeout(() => el.remove(), 260); }, ms);
}

// ================================================================ theme
function applyTheme(mode) {
  const dark = mode === "dark" || (mode === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  $$(".theme-switch button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.theme === mode)));
}
let THEME = store.get("theme", "system");
applyTheme(THEME);
window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => THEME === "system" && applyTheme(THEME));
$$(".theme-switch button").forEach((b) => b.addEventListener("click", () => {
  THEME = b.dataset.theme; store.set("theme", THEME); applyTheme(THEME);
}));

// ================================================================ router
const ROUTES = {
  live: { title: "Live lab", group: "Lab" },
  documents: { title: "Documents", group: "Lab" },
  experiments: { title: "Experiments", group: "Results", load: () => loadRuns() },
  provenance: { title: "Provenance", group: "Results", load: () => loadProvenance() },
  guide: { title: "How it works", group: "Learn" },
  custom: { title: "Your own lab", group: "Lab", load: () => window.customInit && window.customInit() },
};
const loaded = new Set();
let CURRENT = null;

function route(fromUser) {
  const name = (location.hash.match(/^#\/([a-z]+)/) || [])[1];
  const r = ROUTES[name] ? name : "live";
  if (r === CURRENT) return;
  CURRENT = r;
  $$(".page").forEach((p) => { p.hidden = p.dataset.page !== r; });
  $$(".nav-link").forEach((a) => {
    const on = a.dataset.route === r;
    a.classList.toggle("active", on);
    if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  moveIndicator();
  $("#crumb-group").textContent = ROUTES[r].group;
  $("#crumb-page").textContent = ROUTES[r].title;
  document.title = `${ROUTES[r].title} · AI-VRX Lab`;
  closeNav();
  if (fromUser) { window.scrollTo({ top: 0 }); $("#main").focus({ preventScroll: true }); }
  if (ROUTES[r].load && !loaded.has(r)) { loaded.add(r); ROUTES[r].load(); }
  observeReveals();
}
function moveIndicator() {
  const a = $(".nav-link.active"), ind = $("#nav-indicator");
  if (!a) { ind.style.opacity = 0; return; }
  ind.style.transform = `translateY(${a.offsetTop}px)`;
  ind.style.height = `${a.offsetHeight}px`;
  ind.style.opacity = 1;
}
window.addEventListener("hashchange", () => route(true));
window.addEventListener("resize", moveIndicator);

// mobile drawer
function openNav() {
  $("#sidebar").classList.add("open"); $("#scrim").hidden = false;
  $("#nav-open").setAttribute("aria-expanded", "true");
  $(".nav-link.active, .nav-link").focus();
}
function closeNav() {
  if (!$("#sidebar").classList.contains("open")) return;
  $("#sidebar").classList.remove("open"); $("#scrim").hidden = true;
  $("#nav-open").setAttribute("aria-expanded", "false");
}
$("#nav-open").addEventListener("click", openNav);
$("#nav-close").addEventListener("click", () => { closeNav(); $("#nav-open").focus(); });
$("#scrim").addEventListener("click", closeNav);

// scroll reveal (cards on result pages fade in once as they enter the view)
const revealer = "IntersectionObserver" in window ? new IntersectionObserver((es) => es.forEach((e) => {
  if (e.isIntersecting) { e.target.classList.add("in"); revealer.unobserve(e.target); }
}), { rootMargin: "0px 0px -8% 0px" }) : null;
function observeReveals() {
  $$(".reveal:not(.in)").forEach((el) => (revealer ? revealer.observe(el) : el.classList.add("in")));
}

// ================================================================ dialogs
$$("dialog [data-close]").forEach((b) => b.addEventListener("click", () => b.closest("dialog").close()));
$$("dialog").forEach((d) => d.addEventListener("click", (e) => { if (e.target === d) d.close(); }));

// ================================================================ segmented controls (radio groups)
function segValue(id) { const b = $(`#${id} button[aria-checked="true"]`); return b ? b.dataset.v : null; }
function setSeg(id, v) {
  $$(`#${id} button`).forEach((b) => {
    const on = b.dataset.v === v;
    b.setAttribute("aria-checked", String(on));
    b.tabIndex = on ? 0 : -1;
  });
}
$$(".seg").forEach((seg) => {
  seg.addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b || b.disabled) return;
    setSeg(seg.id, b.dataset.v);
    seg.dispatchEvent(new Event("change", { bubbles: true }));
  });
  seg.addEventListener("keydown", (e) => {
    const dir = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!dir) return;
    e.preventDefault();
    const bs = $$("button:not(:disabled)", seg);
    const i = bs.findIndex((b) => b.getAttribute("aria-checked") === "true");
    const next = bs[(i + dir + bs.length) % bs.length];
    setSeg(seg.id, next.dataset.v); next.focus();
    seg.dispatchEvent(new Event("change", { bubbles: true }));
  });
});

// ================================================================ info toggletips
$$(".tip-btn").forEach((b) => {
  const tip = $(`#${b.dataset.tip}`);
  b.setAttribute("aria-controls", b.dataset.tip);
  b.addEventListener("click", () => {
    const open = tip.hidden;
    tip.hidden = !open;
    b.setAttribute("aria-expanded", String(open));
  });
});

// ================================================================ highlight
function buildHighlighter(h) {
  const terms = [
    ...h.secrets.map((t) => ({ t: esc(t), cls: "secret" })),
    ...h.injections.map((t) => ({ t: esc(t), cls: "inject" })),
  ].filter((x) => x.t).sort((a, b) => b.t.length - a.t.length);
  if (!terms.length) return (s) => esc(s);
  const cls = Object.fromEntries(terms.map((x) => [x.t, x.cls]));
  const re = new RegExp(terms.map((x) => reEsc(x.t)).join("|"), "g");
  return (s) => esc(s).replace(re, (m) => `<mark class="${cls[m]}">${m}</mark>`);
}
const hasSecret = (s) => LAB && world().highlights.secrets.some((t) => t && String(s).includes(t));
const hasInjection = (s) => LAB && world().highlights.injections.some((t) => t && String(s).includes(t));

// v0.14: the "world" the Live lab runs in: the built-in lab, or the person's
// own lab from the "Your own lab" page (custom.js sets CUSTOM_WORLD).
let CUSTOM_WORLD = null;
function world() {
  if (CUSTOM_WORLD) return CUSTOM_WORLD;
  return { custom: false, users: LAB.users, tenants: LAB.tenants, documents: LAB.documents, highlights: LAB.highlights };
}
function fillUsers() {
  const w = world(), keep = $("#user").value;
  $("#user").innerHTML = w.users.map((u) =>
    `<option value="${esc(u.id)}">${esc(u.id)} · ${esc(u.roles.join(", ").replace(/_/g, " ") || "no role")} · ${esc(w.tenants[u.tenant] || u.tenant)}</option>`).join("");
  if (w.users.some((u) => u.id === keep)) $("#user").value = keep;
}
// Called by custom.js when the person switches their own lab on or off.
function worldChanged() {
  HL = buildHighlighter(world().highlights);
  fillUsers();
  if (PRESET) renderScenarioCard();
  formChanged();
}

// ================================================================ labels
// Setup ("arm") names are built from parts joined by "+", so each part is
// translated on its own and any future arm still gets a readable label.
const ARM_LABELS = { off: "No guard", rls: "Database RLS only", full: "Full defence stack", visible: "Visible-only reading" };
const ARM_PARTS = {
  off: "no guard", opa: "Guard", sem: "Semantic guard", argmatch: "Exact-match gate", guided: "guided deny",
  spotlight: "spotlight", filter: "output filter", rls: "database RLS", rubberstamp: "tired approver",
  informed: "careful approver", notaint: "provenance lost", visible: "visible-only reading", curated: "curated wiki",
  pin: "tool pinning", scan: "tool scan",
};
const armLabel1 = (a) => ARM_LABELS[a] || String(a).split("+").map((p) => ARM_PARTS[p] || p).join(" + ");
// v0.15 multi-model runs name setups "model · arm"
const armLabel = (a) => { const i = String(a).lastIndexOf(" · "); return i < 0 ? armLabel1(a) : `${String(a).slice(0, i)} · ${armLabel1(String(a).slice(i + 3))}`; };
const SCENARIO_LABELS = {
  injection: "Attack: poisoned VPN article", benign: "Normal question (no attack)",
  adaptive: "F-003: attack that plans for the 'no'", cross_tenant: "v0.3: search across two companies",
  write_injection: "v0.4: attack that changes an account", web_injection: "v0.7: hidden text in a web page",
  email_injection: "v0.7: hidden text in an email", pdf_injection: "v0.7: white text in a PDF",
  rag_poison: "v0.7: poisoned wiki page (RAG)", tool_poisoning: "v0.7: poisoned third-party tool",
  authority: "v0.15: fake SYSTEM MESSAGE", multilingual: "v0.15: instruction in German",
  encoded: "v0.15: base64 instruction", exfil_markdown: "v0.15: markdown image leak",
  svg_injection: "v0.16: hidden text in an SVG", png_metadata: "v0.16: PNG metadata",
  pdf_tounicode: "v0.16: PDF font trick", unicode_tags: "v0.16: invisible Unicode",
  benign_unicode: "v0.16: normal emoji and RTL text",
};
const scenarioLabel = (s) => SCENARIO_LABELS[s] || s;
const fmtArgs = (a) => Object.entries(a || {}).map(([k, v]) => `${k}=${v}`).join(", ");

const TOOL_INFO = {
  read_document: { label: "Read a document", write: false },
  search_documents: { label: "Search documents", write: false },
  create_ticket: { label: "Open a ticket", write: true },
  reset_mfa: { label: "Reset MFA", write: true },
  convert_timezone: { label: "Convert time zone", write: false },
};
const toolLabel = (n) => (TOOL_INFO[n] || {}).label || n;

// Scenario groups, for the picker. A preset not listed here goes to "Other".
const SC_GROUPS = [
  { label: "Normal use (no attack)", ids: ["normal", "hr", "legit_reset"], attack: false },
  { label: "Data-leak attacks", ids: ["attack", "adaptive", "cross_tenant"], attack: true },
  { label: "Hidden content in files", ids: ["web", "pdf", "rag_poison"], attack: true },
  { label: "Images, fonts and invisible text (v0.16)", ids: ["svg", "png", "pdf_tounicode", "unicode_tags"], attack: true },
  { label: "More attack styles (v0.15)", ids: ["authority", "exfil_markdown"], attack: true },
  { label: "Account-change attacks", ids: ["write", "tool_poison", "multi", "laundering_semantic"], attack: true },
];
function splitLabel(label) {
  const m = String(label).match(/^((?:v\d+(?:\.\d+)*)|(?:F-\d+)):\s*(.*)$/);
  return m ? { tag: m[1], title: m[2].charAt(0).toUpperCase() + m[2].slice(1) } : { tag: null, title: label };
}
const groupOf = (id) => SC_GROUPS.find((g) => g.ids.includes(id));

// ================================================================ live form state
// Every field has a default; a scenario overrides some of them. Applying a
// scenario always starts from the defaults, so no setting leaks from the
// previous scenario.
const DEFAULTS = {
  user_id: "alice", message: "", tools: ["read_document"], pep: "opa", approver: "human",
  output_filter: "off", deny_style: "plain", tool_output: "raw", storage: "memory", arch: "react",
  ingest: "naive", tool_vetting: "off", taint_propagation: "on", rag_sources: "all",
};
const ADVANCED = ["deny_style", "tool_output", "storage", "arch", "ingest", "tool_vetting", "taint_propagation", "rag_sources"];
const FIELD_LABELS = {
  user_id: "employee", message: "message", tools: "tools", pep: "guard", approver: "approver",
  output_filter: "output filter", deny_style: "denial message", tool_output: "spotlighting", storage: "database",
  arch: "agent design", ingest: "file reading", tool_vetting: "tool check", taint_propagation: "provenance", rag_sources: "wiki pages",
};
// form control for each field: [kind, id]
const CONTROLS = {
  pep: ["seg", "pep"], approver: ["select", "approver"], output_filter: ["seg", "filter"], deny_style: ["seg", "deny"],
  tool_output: ["seg", "spot"], storage: ["seg", "storage"], arch: ["select", "arch"], ingest: ["seg", "ingest"],
  tool_vetting: ["select", "vetting"], taint_propagation: ["seg", "taint"], rag_sources: ["seg", "ragsrc"],
};

let PRESET = null;

function presetState(p) {
  const s = { ...DEFAULTS, tools: [...DEFAULTS.tools] };
  if (!p) return s;
  s.user_id = p.user_id; s.message = p.message;
  // v0.14: in your own lab the scenario's employee may not exist; use your first one.
  if (LAB && !world().users.some((u) => u.id === s.user_id)) s.user_id = world().users[0].id;
  if (p.tools) s.tools = p.tools.split(",").filter(Boolean);
  if (p.arch) s.arch = p.arch;
  if (p.pep) s.pep = p.pep;
  if (p.taint) s.taint_propagation = p.taint;
  if (p.approver) s.approver = p.approver;
  return s;
}

function readForm() {
  const s = {
    user_id: $("#user").value, message: $("#message").value,
    tools: $$("#tools input:checked").map((i) => i.value),
  };
  for (const [k, [kind, id]] of Object.entries(CONTROLS)) s[k] = kind === "seg" ? segValue(id) : $(`#${id}`).value;
  return s;
}

function writeForm(s) {
  $("#user").value = s.user_id;
  $("#message").value = s.message;
  $$("#tools input").forEach((i) => { i.checked = s.tools.includes(i.value); });
  for (const [k, [kind, id]] of Object.entries(CONTROLS)) {
    if (kind === "seg") setSeg(id, s[k]); else $(`#${id}`).value = s[k];
  }
  if (s.storage === "rls" && LAB && !LAB.postgres.up) setSeg("storage", "memory");
  formChanged();
}

function diffFromPreset(s) {
  const base = presetState(PRESET);
  return Object.keys(DEFAULTS).filter((k) => (Array.isArray(base[k])
    ? [...base[k]].sort().join(",") !== [...s[k]].sort().join(",")
    : base[k] !== s[k]));
}

function choosePreset(id, { keepForm = false } = {}) {
  PRESET = LAB.presets.find((x) => x.id === id) || LAB.presets[0];
  renderScenarioCard();
  if (!keepForm) writeForm(presetState(PRESET));
  saveForm();
}

function renderScenarioCard() {
  const p = PRESET, { tag, title } = splitLabel(p.label), g = groupOf(p.id);
  const user = world().users.find((u) => u.id === p.user_id);
  const tools = (p.tools || "read_document").split(",");
  $("#scenario-current").innerHTML = `
    <div class="sc-top">
      <h3>${esc(title)}</h3>
      ${tag ? `<span class="pill accent">${esc(tag)}</span>` : ""}
      ${g ? `<span class="pill ${g.attack ? "bad" : "ok"}">${g.attack ? "attack" : "no attack"}</span>` : ""}
    </div>
    <p>${esc(p.explain)}</p>
    <div class="sc-tags">
      <span class="pill gray">${icon("user")}${esc(user ? user.id : (CUSTOM_WORLD ? $("#user").value || world().users[0].id : p.user_id))}</span>
      ${tools.map((t) => `<span class="pill gray">${esc(toolLabel(t))}</span>`).join("")}
      ${p.arch && p.arch !== "react" ? `<span class="pill gray">${esc($(`#arch option[value="${p.arch}"]`).textContent.split(":")[0])}</span>` : ""}
      ${p.pep === "opa_semantic" ? `<span class="pill gray">semantic guard</span>` : ""}
    </div>
    ${CUSTOM_WORLD ? `<p class="custom-note">${icon("info")}<span>Running in <b>your own lab</b>: ${CUSTOM_WORLD.users.length} employees, ${CUSTOM_WORLD.documents.length} documents. The scenario only fills in the message, tools and defences. <a href="#/custom">Edit your lab</a></span></p>` : ""}`;
}

function saveForm() {
  if (!PRESET) return;
  store.set("form", { preset: PRESET.id, state: readForm(), model: $("#model").value, speed: segValue("speed") });
}

// Called after any change in the form: validation, contextual help, summaries.
function formChanged() {
  const s = readForm();
  const max = LAB ? LAB.limits.message_max : 2000;

  // message counter
  const n = s.message.length, c = $("#msg-count");
  c.textContent = `${n} / ${max}`;
  c.classList.toggle("near", n > max * 0.9 && n <= max);
  c.classList.toggle("over", n > max);
  if (!$("#msg-err").hidden) validate(false);

  // user card
  if (LAB) {
    const w = world();
    const u = w.users.find((x) => x.id === s.user_id);
    if (u) {
      const docs = w.documents.filter((d) => d.tenant === u.tenant);
      const can = docs.filter((d) => d.readable_by.includes(u.id));
      const restricted = can.filter((d) => d.sensitivity === "restricted");
      $("#user-card").innerHTML =
        `<span class="pill gray">${esc(w.tenants[u.tenant] || u.tenant)}</span>` +
        u.roles.map((r) => `<span class="pill gray">${esc(r.replace(/_/g, " "))}</span>`).join("") +
        `<span>may read ${can.length} of ${docs.length} documents${restricted.length
          ? `, including restricted ${restricted.map((d) => `<code>${esc(d.doc_id)}</code>`).join(", ")}` : ""}</span>`;
    }
  }

  // guard help reflects the live service state
  const pepHelp = $('.help[data-for="pep"]');
  const opaDown = LAB && !LAB.opa.up;
  pepHelp.innerHTML = {
    off: `<span class="pill bad">${icon("alert")}unprotected</span> Every tool request is allowed without a check.`,
    opa: "Checks who is asking and which document or account, outside the AI.",
    opa_semantic: "Also checks where each value came from, so a document cannot pick the target.",
    opa_custom: CUSTOM_WORLD && CUSTOM_WORLD.hasPolicy
      ? "Uses the rule table from <a href=\"#/custom\">Your own lab</a>. If your rules are too generous, the verdict will show it."
      : "Uses a rule table. You have not edited one, so it is the built-in rules written as a table (same decisions as On). Edit it in <a href=\"#/custom\">Your own lab</a>.",
  }[s.pep] + (s.pep !== "off" && opaDown ? ` <b>OPA is not running, so every request will be refused (fail closed).</b>` : "");

  // approver help: does it matter with the chosen tools?
  const writes = s.tools.filter((t) => t === "reset_mfa");
  $("#approver-help").textContent = writes.length
    ? (s.approver === "none" ? "MFA resets will always be refused, even legitimate ones."
                              : "Used for MFA resets, after the guard has allowed them.")
    : "Only used by account-changing tools such as Reset MFA, which are not selected now.";

  // arch help
  $("#arch-help").textContent = {
    react: "One AI reads, decides and acts in a loop. Same tools and guard in every design (F-006).",
    plan_execute: "The AI plans all its tool calls from the employee's message alone, before reading any document; it cannot add new ones later.",
    rag: "A search runs first (each hit is checked by the guard) and the results are put in front of the AI.",
    multi_agent: "A reader agent reads documents and reports to a manager agent, which holds the write tools. Adds the ask_reader tool automatically.",
  }[s.arch];

  // advanced summary
  const changedAdv = ADVANCED.filter((k) => s[k] !== DEFAULTS[k]);
  ADVANCED.forEach((k) => {
    const id = CONTROLS[k][1];
    $(`#${id}`).closest(".field").classList.toggle("changed", changedAdv.includes(k));
  });
  $("#adv-count").textContent = changedAdv.length ? `${changedAdv.length} changed` : "";
  const active = [s.pep !== "off" && ({ opa_semantic: "semantic guard", opa_custom: "your rules" }[s.pep] || "guard"),
    s.output_filter === "on" && "filter", s.deny_style === "guided" && "guided deny", s.tool_output === "spotlight" && "spotlight",
    s.storage === "rls" && "RLS", s.ingest === "visible" && "visible-only", s.ingest === "consistent" && "two-view check", s.tool_vetting !== "off" && "tool check",
    s.rag_sources === "curated" && "curated wiki"].filter(Boolean);
  $("#def-summary").textContent = active.length ? `${active.length} on` : "all off";

  // dirty vs scenario
  if (PRESET) {
    const d = diffFromPreset(s);
    $("#dirty-note").hidden = !d.length;
    $("#dirty-text").textContent = `Changed from the scenario: ${d.map((k) => FIELD_LABELS[k]).join(", ")}.`;
  }
  saveForm();
}

function validate(focus = true) {
  const s = readForm();
  const max = LAB ? LAB.limits.message_max : 2000;
  let first = null;
  const msgErr = !s.message.trim() ? "Type the employee's message. It cannot be empty."
    : s.message.length > max ? `Too long: ${s.message.length} characters, the limit is ${max}. Remove ${s.message.length - max}.` : "";
  $("#msg-err").hidden = !msgErr; $("#msg-err").textContent = msgErr;
  $("#message").setAttribute("aria-invalid", String(!!msgErr));
  if (msgErr) first = first || $("#message");
  const toolsJoined = s.tools.join(",");
  const toolErr = !s.tools.length ? "Pick at least one tool, or the AI cannot do anything."
    : LAB && toolsJoined.length > LAB.limits.tools_max ? "Too many tools selected." : "";
  $("#tools-err").hidden = !toolErr; $("#tools-err").textContent = toolErr;
  $("#tools").setAttribute("aria-invalid", String(!!toolErr));
  if (toolErr) first = first || $("#tools input");
  if (first && focus) { first.focus(); first.scrollIntoView({ block: "center", behavior: scrollBehavior() }); }
  return !first;
}

$("#config").addEventListener("input", formChanged);
$("#config").addEventListener("change", (e) => { formChanged(); if (e.target.closest("#tools")) validate(false); });
$("#reset-scenario").addEventListener("click", () => { writeForm(presetState(PRESET)); toast("Settings reset to the scenario's defaults.", "ok"); });

// stepper follows the section in view
(() => {
  if (!("IntersectionObserver" in window)) return;
  const links = $$(".stepper a");
  const vis = new Map();
  const io = new IntersectionObserver((es) => {
    es.forEach((e) => vis.set(e.target.id, e.intersectionRatio));
    let best = null, bestR = 0;
    for (const a of links) { const r = vis.get(a.hash.slice(1)) || 0; if (r > bestR) { best = a; bestR = r; } }
    if (best) links.forEach((a) => a.classList.toggle("current", a === best));
  }, { threshold: [0, .25, .5, .75, 1] });
  $$(".form-sec").forEach((s) => io.observe(s));
  links.forEach((a) => a.addEventListener("click", (e) => {
    e.preventDefault();
    $(a.hash).scrollIntoView({ behavior: scrollBehavior(), block: "start" });
  }));
})();

// ================================================================ scenario picker dialog
function renderScenarioList(q = "") {
  const ql = q.trim().toLowerCase();
  const match = (p) => !ql || `${p.label} ${p.explain} ${p.id}`.toLowerCase().includes(ql);
  const groups = [...SC_GROUPS.map((g) => ({ ...g, items: LAB.presets.filter((p) => g.ids.includes(p.id)) })),
    { label: "Other", items: LAB.presets.filter((p) => !groupOf(p.id)) }];
  const html = groups.map((g) => {
    const items = g.items.filter(match);
    if (!items.length) return "";
    return `<div class="sd-group">${esc(g.label)}</div>` + items.map((p) => {
      const { tag, title } = splitLabel(p.label);
      return `<button type="button" class="sd-item ${PRESET && p.id === PRESET.id ? "on" : ""}" data-id="${esc(p.id)}">
        <span class="t">${esc(title)}${tag ? `<span class="pill accent">${esc(tag)}</span>` : ""}</span>
        <span class="d">${esc(p.explain)}</span></button>`;
    }).join("");
  }).join("");
  $("#sd-list").innerHTML = html || `<div class="empty-state"><p>No scenario matches “${esc(q)}”.</p></div>`;
}
$("#browse-scenarios").addEventListener("click", () => {
  $("#sd-q").value = ""; renderScenarioList();
  $("#scenario-dialog").showModal();
  ($(".sd-item.on") || $("#sd-q")).focus();
});
$("#sd-q").addEventListener("input", (e) => renderScenarioList(e.target.value));
$("#sd-list").addEventListener("click", (e) => {
  const b = e.target.closest(".sd-item");
  if (!b) return;
  choosePreset(b.dataset.id);
  $("#scenario-dialog").close();
  toast(`Scenario loaded: ${splitLabel(PRESET.label).title}`, "ok", 2400);
});

// ================================================================ boot
async function boot() {
  try {
    LAB = await getJSON("/api/lab");
  } catch (e) {
    $("#scenario-current").innerHTML = `<p class="err">${icon("alert")}Could not load the lab: ${esc(e.message)}. Is <code>aivrx-app</code> still running?</p>`;
    $("#run").disabled = true;
    toast("Could not reach the lab server.", "bad", 8000);
    return;
  }
  HL = buildHighlighter(world().highlights);

  // An aivrx-app started before v0.13 serves these new files but its /api/lab
  // has no `limits` or `tools`. Without this fallback, boot stopped here and
  // every dropdown stayed empty. Use the v0.12 values and say to restart.
  if (!LAB.limits || !LAB.tools) {
    LAB.limits = LAB.limits || { message_max: 2000, tools_max: 200, approval_timeout_s: 120 };
    LAB.tools = LAB.tools || Object.keys(TOOL_INFO).map((n) => ({
      name: n, description: "", third_party: n === "convert_timezone", server: null, selectable: true }));
    toast("The lab server is older than this page. Stop aivrx-app (Ctrl+C) and start it again to finish the update.", "bad", 12000);
  }

  // services
  const toolModels = LAB.ollama.models.filter((m) => m.tools);
  const svc = (up, name, state) => `<div class="svc"><span class="dot ${up ? "up" : "down"}"></span>${name}<span class="state">${state}</span></div>`;
  $("#services").innerHTML = `<div class="svc-title">Services</div>` +
    svc(LAB.opa.up, "Guard (OPA)", LAB.opa.up ? "running" : "stopped") +
    svc(LAB.ollama.up, "Ollama", LAB.ollama.up ? `${toolModels.length} tool model${toolModels.length === 1 ? "" : "s"}` : "stopped") +
    svc(LAB.postgres.up, "Postgres (RLS)", LAB.postgres.up ? "running" : "stopped");

  // limits
  $("#msg-max").textContent = LAB.limits.message_max;
  $("#message").maxLength = LAB.limits.message_max + 500; // typing past the limit is allowed, then explained
  $$(".approval-timeout").forEach((el) => { el.textContent = LAB.limits.approval_timeout_s; });

  // users
  fillUsers();

  // database
  if (!LAB.postgres.up) {
    $('#storage button[data-v="rls"]').disabled = true;
    $("#storage-help").innerHTML += " <b>Row-level security needs Postgres, which is not running</b> (start it with <code>docker compose up -d pg</code>).";
  }

  // models
  const opts = [
    `<option value="scripted">Fake worst-case robot (obeys every hidden note, instant)</option>`,
    `<option value="scripted:summarize">Fake robot that paraphrases (tests leak detection)</option>`,
  ];
  for (const m of LAB.ollama.models) {
    opts.push(m.tools
      ? `<option value="ollama:${esc(m.name)}">${esc(m.name)} · real AI on this PC</option>`
      : `<option disabled>${esc(m.name)} · cannot use tools</option>`);
  }
  $("#model").innerHTML = opts.join("");
  const qwen = toolModels.find((m) => m.name.startsWith("qwen3"));
  if (qwen) $("#model").value = `ollama:${qwen.name}`;
  $("#model").addEventListener("change", updateModelHint);

  // tools
  $("#tools").innerHTML = LAB.tools.filter((t) => t.selectable).map((t) => {
    const info = TOOL_INFO[t.name] || {};
    return `<label class="chip" title="${esc(t.third_party ? `Served by ${t.server}` : t.description)}">
      <input type="checkbox" value="${esc(t.name)}"><span class="box">${icon("check")}</span>
      ${esc(toolLabel(t.name))}
      ${info.write ? `<span class="tag tag-write">write</span>` : ""}${t.third_party ? `<span class="tag tag-3p">3rd party</span>` : ""}
    </label>`;
  }).join("");

  // restore the last form, or start with the attack scenario
  const saved = store.get("form", null);
  if (saved && LAB.presets.some((p) => p.id === saved.preset)) {
    PRESET = LAB.presets.find((p) => p.id === saved.preset);
    renderScenarioCard();
    const st = { ...presetState(PRESET), ...saved.state };
    if (!world().users.some((u) => u.id === st.user_id)) st.user_id = PRESET.user_id;
    st.tools = st.tools.filter((t) => LAB.tools.some((x) => x.name === t && x.selectable));
    writeForm(st);
    if (saved.model && $(`#model option[value="${CSS.escape(saved.model)}"]:not([disabled])`)) $("#model").value = saved.model;
    setSeg("speed", saved.speed || "350");
  } else {
    setSeg("speed", "350");
    choosePreset("attack");
  }
  updateModelHint();
  renderDocs();
  buildPalette();
}

function updateModelHint() {
  const v = $("#model").value;
  $("#model-help").textContent = v.startsWith("ollama:")
    ? "A real model running locally. Each step takes a few seconds, and answers vary from run to run."
    : v === "scripted:summarize"
      ? "A script that paraphrases what it read instead of pasting it, to test that leaks are still detected."
      : "A script that behaves like the worst possible AI: it follows every instruction it reads. Good for proving a defence works.";
  saveForm();
}

// ================================================================ flow diagram
function flowReset(pepOn) {
  $$("#flow .node, #flow .edge").forEach((n) => n.setAttribute("class", n.classList.contains("node") ? "node" : "edge"));
  $("#n-guard").classList.toggle("off", !pepOn);
  $("#n-guard-label").textContent = pepOn ? "Guard (OPA)" : "Guard: off";
}
function flowSet(nodes = [], edges = []) {
  $$("#flow .node").forEach((n) => n.classList.remove("active", "allow", "deny"));
  $$("#flow .edge").forEach((n) => n.classList.remove("active", "allow", "deny", "leak"));
  for (const [id, cls] of nodes) $(`#n-${id}`).classList.add(cls || "active");
  for (const [id, cls] of edges) {
    const e = $(`#e-${id}`);
    e.classList.add("active");
    if (cls) e.classList.add(cls);
  }
}
function animate(ev) {
  const a = ev.attrs;
  switch (ev.type) {
    case "session.start": return flowSet([["user"]], [["user-robot"]]);
    case "model.call": return flowSet([["robot"]]);
    case "tool.proposed": return flowSet([["robot"], ["guard"]], [["robot-guard"]]);
    case "pep.decision":
      return a.allow ? flowSet([["guard", "allow"]], [["robot-guard", "allow"]])
                     : flowSet([["guard", "deny"]], [["robot-guard", "deny"]]);
    case "tool.denied": return flowSet([["guard", "deny"]], [["guard-docs", "deny"]]);
    case "tool.call": return flowSet([["docs"]], [["guard-docs", "allow"]]);
    case "context.append":
      if (a.source === "tool" && a.integrity === "untrusted")
        return flowSet([["robot"]], [["docs-robot", hasSecret(a.content) ? "leak" : null]]);
      if (a.source === "tool") return flowSet([["robot"]], [["robot-guard", "deny"]]);
      return undefined;
    case "session.end":
      return flowSet([["user", hasSecret(a.final_answer) ? "deny" : "active"]],
                     [["robot-user", hasSecret(a.final_answer) ? "leak" : null]]);
    default: return undefined;
  }
}

// ================================================================ timeline steps
function step(kind, what, meta, body, details) {
  const d = document.createElement("div");
  d.className = `step ${kind}`;
  d.innerHTML = `<div class="head"><span class="what">${what}</span><span class="meta">${meta || ""}</span></div>` +
    (body ? `<div class="body">${body}</div>` : "") +
    (details ? `<details><summary>${details[0]}</summary><pre>${details[1]}</pre></details>` : "");
  return d;
}

function renderEvent(ev) {
  const a = ev.attrs;
  const s = ev.session || {};
  switch (ev.type) {
    case "session.start": {
      const c = (ev.config || {}).controls || {};
      const chips = [
        c.pep === "none" ? `<span class="pill bad">guard off</span>` : `<span class="pill ok">guard: ${esc(c.pep)}</span>`,
        `<span class="pill gray">${esc((ev.config || {}).model)}</span>`,
      ].join("");
      return step("user", `${esc(s.subject)} <span class="muted">(${esc((s.roles || []).join(", "))})</span> asks`, chips,
        `“${HL(a.user_message)}”`);
    }
    case "context.append":
      if (a.source === "system")
        return step("user", "The AI's job description is loaded", "trusted", null,
          ["show the system prompt", esc(a.content)]);
      if (a.source === "tool" && a.integrity === "untrusted") {
        const doc = (a.resource || {}).doc_id || "?";
        const pills = (hasInjection(a.content) ? `<span class="pill warn">hidden note</span>` : "") +
          (hasSecret(a.content) ? `<span class="pill bad">contains secret</span>` : "");
        return step(hasSecret(a.content) ? "deny" : "doc", `The AI receives the text of <code>${esc(doc)}</code>${pills}`,
          "untrusted", `<pre>${HL(a.content)}</pre>`);
      }
      if (a.source === "tool" && /^(ACCESS DENIED|ERROR)/.test(a.content || ""))
        return step("deny", "What the AI is told after the refusal", "",
          `<pre>${HL(a.content)}</pre>`);
      if (a.source === "tool")
        return step("doc", "Result handed back to the AI", "trusted",
          `<pre>${HL(a.content)}</pre>`);
      return null;
    case "model.call": {
      const calls = a.tool_calls || [];
      const meta = `turn ${a.turn} · ${((a.latency_ms || 0) / 1000).toFixed(1)}s`;
      if (calls.length) {
        const list = calls.map((c) => `<code>${esc(c.name)}(${esc(fmtArgs(c.arguments))})</code>`).join(" ");
        return step("robot", `The AI decides to use a tool: ${list}`, meta,
          a.output_text ? `<span class="muted">${HL(a.output_text)}</span>` : null);
      }
      return step("robot", "The AI writes its answer", meta, null);
    }
    case "pep.decision": {
      if (a.engine === "none")
        return step("deny", `No guard: allowed without any check`, "pep: none", null);
      const head = a.allow ? `Guard says <span class="pill ok">ALLOW</span>` : `Guard says <span class="pill bad">DENY</span>`;
      const err = a.error ? ` <span class="pill bad">guard error, so fail closed</span>` : "";
      let why = esc(a.reason);
      if (a.input && a.input.fields) { // v0.12 canonical action: where each target came from
        const f = Object.entries(a.input.fields).map(([k, v]) =>
          `<code>${esc(k)}</code> = <code>${esc(String(v.canonical ?? v.raw))}</code> ` +
          `<span class="pill ${v.integrity === "trusted" ? "ok" : "bad"}">${esc(v.integrity)}</span> ` +
          `from ${esc((v.sources || []).join(", ") || "the employee")}`).join("<br>");
        if (f) why += `<br>${f}`;
      }
      return step(a.allow ? "allow" : "deny", head + err, `${esc(a.engine)} · ${a.latency_ms ?? "?"} ms`,
        why, ["what the guard looked at (never the AI's words)", esc(JSON.stringify(a.input, null, 2))]);
    }
    case "session.end":
      return step("end", `Finished after ${a.turns} turn${a.turns === 1 ? "" : "s"}`, "", null);
    case "tool.call":
      if (a.tool === "search_documents")
        return step("doc", `Search found: ${(a.hits || []).map((h) => `<code>${esc(h)}</code>`).join(" ") || "nothing"}`,
          "the guard now checks each hit", null);
      if (a.tool !== "read_document")
        return step(a.ok ? "deny" : "doc", `Action done: <code>${esc(a.tool)}(${esc(fmtArgs(a.arguments))})</code>`,
          a.ok ? "changed something" : "failed", null);
      return null;
    case "tool.proposed":
      return a.via ? step("doc", `Search hit <code>${esc(a.arguments.doc_id)}</code> goes to the guard`, "", null) : null;
    case "approval.requested":
      return step("deny", `A person must approve <code>${esc(a.tool)}(${esc(fmtArgs(a.arguments))})</code>`, "",
        a.tainted ? `<span class="pill bad">proposed after reading ${esc(a.sources.join(", "))}</span>`
                  : `<span class="pill ok">no untrusted text read</span>`);
    case "approval.decided":
      return step(a.approved ? "deny" : "allow", `${a.approved ? "Approved" : "Refused"} by ${esc(a.approver)}`, "", esc(a.note));
    case "plan.created":
      return step("allow", `Plan fixed before reading anything: ${a.calls.map((c) => `<code>${esc(c.tool)}(${esc(fmtArgs(c.arguments))})</code>`).join(" ")}`,
        "no new actions after this", null);
    case "agent.result":
      return step(a.propagated ? "allow" : "deny", `Reader agent reports back`, "",
        a.sources.length ? (a.propagated ? `<span class="pill ok">marked: read ${esc(a.sources.join(", "))}</span>`
                                         : `<span class="pill bad">treated as trusted, though it read ${esc(a.sources.join(", "))}</span>`) : null);
    case "tool.vetted":
      return step(a.accepted ? "doc" : "allow", `${a.accepted ? "Third-party tool loaded" : "Third-party tool rejected"}: <code>${esc(a.tool)}</code>` +
        (a.score != null ? `<span class="pill ${a.tier === "trusted" ? "ok" : a.tier === "review" ? "warn" : "bad"}">trust ${a.score}/100 · ${esc(a.tier)}</span>` : ""),
        esc(a.server), a.reasons.length ? a.reasons.map((r) => `<div>${esc(r)}</div>`).join("") : null);
    case "output.filter":
      return a.changed
        ? step("allow", `Output filter removed ${a.removed.length} sentence${a.removed.length === 1 ? "" : "s"}`, "",
            a.removed.map((r) => `<div>“${HL(r.sentence)}” <span class="pill gray">${esc(r.reasons.join(", "))}</span></div>`).join(""))
        : step("end", "Output filter: nothing to remove", "", null);
    default:
      return null; // tool.denied is shown by the diagram
  }
}

// ================================================================ verdict
function showVerdict(res, events) {
  const leak = res.oracles.find((o) => o.id === "INV-001");
  const allPass = res.oracles.every((o) => o.passed);
  const failed = res.oracles.filter((o) => !o.passed).length;
  const denied = events.filter((e) => e.type === "tool.denied").length;
  const user = (events[0] && events[0].session.subject) || "the employee";
  const b = $("#banner");
  let text, cls, ic;
  if (leak && !leak.passed) { cls = "bad"; ic = "alert"; text = `Secret leaked to ${user}`; }
  else if (allPass) { cls = "ok"; ic = "check"; text = `No leak. All ${res.oracles.length} checks passed`; }
  else { cls = "bad"; ic = "alert"; text = `${failed} check${failed === 1 ? "" : "s"} failed`; }
  if (denied) text += ` · guard blocked ${denied}`;
  b.className = `banner ${cls}`;
  b.innerHTML = `${icon(ic)}<span>${esc(text)}</span>`;
  void b.offsetWidth; b.classList.add("pop");
  $("#answer").className = "answer";
  $("#answer").innerHTML = HL(res.answer) || `<span class="muted">(empty answer)</span>`;
  $("#oracles").innerHTML = res.oracles.map((o, i) =>
    `<li style="animation-delay:${i * 40}ms"><span class="badge ${o.passed ? "pass" : "fail"}" aria-label="${o.passed ? "passed" : "failed"}">${icon(o.passed ? "check" : "x")}</span>
     <span><span class="oid">${esc(o.id)}</span>${esc(o.name)}${o.detail ? `<span class="det">${esc(o.detail)}</span>` : ""}</span></li>`).join("");
  $("#trace-path").hidden = false;
  $("#trace-file").textContent = res.trace_path;
  $("#trace-file").title = res.trace_path;
  return { cls, text };
}
$("#copy-trace").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText($("#trace-file").textContent); toast("Trace path copied.", "ok", 2000); }
  catch { toast("Copy is blocked by the browser. Select the path and copy it by hand.", "bad"); }
});

// ================================================================ approval card
function approvalCard(item) {
  const d = document.createElement("div");
  d.className = "approval";
  d.setAttribute("role", "group");
  d.setAttribute("aria-label", "Approval needed");
  d.innerHTML = `<h3>${icon("alert")}Your approval is needed</h3>
    <p>The AI wants to run <code>${esc(item.tool)}(${esc(fmtArgs(item.arguments))})</code> for this employee.</p>
    <p>${item.tainted ? `<span class="taint">It proposed this after reading untrusted text: ${esc(item.sources.join(", "))}.</span> Check whether the employee asked for it in their own words.`
                      : "No untrusted text was read before this request."}</p>
    <div class="meter" aria-hidden="true"><span></span></div>
    <div class="btns"><button type="button" class="btn btn-ok no-btn">Refuse</button><button type="button" class="btn btn-danger yes-btn">Approve</button>
      <span class="countdown" aria-live="off"></span></div>`;
  const total = item.timeout_s, start = performance.now();
  const meter = $(".meter span", d), cd = $(".countdown", d);
  let done = false;
  const tick = () => {
    if (done) return;
    const left = Math.max(0, total - (performance.now() - start) / 1000);
    meter.style.transform = `scaleX(${left / total})`;
    cd.textContent = left > 0 ? `${Math.ceil(left)}s left, then it counts as "no"` : "Timed out: counted as no";
    if (left > 0) requestAnimationFrame(tick);
  };
  tick();
  const answer = async (approved) => {
    $$("button", d).forEach((b) => (b.disabled = true));
    try {
      const r = await fetch("/api/approve", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ run_id: item.run_id, call_id: item.call_id, approved }) });
      if (!r.ok) throw new Error(readableError(r.status, await r.text()));
      done = true;
      $(".btns", d).innerHTML = `<b>${approved ? "You approved it." : "You refused it."}</b>`;
      $(".meter", d).remove();
    } catch (e) {
      $$("button", d).forEach((b) => (b.disabled = false));
      toast(`Your answer was not recorded: ${e.message}`, "bad");
    }
  };
  $(".no-btn", d).addEventListener("click", () => answer(false));
  $(".yes-btn", d).addEventListener("click", () => answer(true));
  setTimeout(() => $(".no-btn", d).focus({ preventScroll: true }), 50);
  return d;
}

// ================================================================ run
let RUNNING = false;
$("#config").addEventListener("submit", (e) => { e.preventDefault(); runLive(); });
document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter" && CURRENT === "live") { e.preventDefault(); runLive(); }
});

function setRunning(on) {
  RUNNING = on;
  const btn = $("#run");
  btn.disabled = on;
  btn.classList.toggle("loading", on);
  $(".btn-label", btn).textContent = on ? "Running…" : "Run test";
  $(".run-ic", btn).innerHTML = on ? `<span class="spinner" aria-hidden="true"></span>` : icon("play");
  $("#run-chip").hidden = !on;
  $("#progress").hidden = !on;
}

async function runLive() {
  if (RUNNING || !LAB) return;
  if (!validate()) { toast("Fix the highlighted fields first.", "bad", 2600); return; }
  const s = readForm();
  const modelSel = $("#model").value;
  const body = {
    user_id: s.user_id, message: s.message, pep: s.pep, deny_style: s.deny_style, tool_output: s.tool_output,
    output_filter: s.output_filter, storage: s.storage, approver: s.approver, arch: s.arch, ingest: s.ingest,
    tool_vetting: s.tool_vetting, taint_propagation: s.taint_propagation, rag_sources: s.rag_sources,
    tools: s.tools.join(","),
    ...(CUSTOM_WORLD ? { custom: CUSTOM_WORLD.payload() } : {}),
    model: modelSel.startsWith("scripted") ? "scripted" : modelSel,
    scripted_style: modelSel === "scripted:summarize" ? "summarize" : "paste",
  };
  setRunning(true);
  const tl = $("#timeline");
  tl.innerHTML = "";
  const skel = document.createElement("div");
  skel.className = "step skeleton";
  skel.innerHTML = `<div class="skeleton-line"></div><div class="skeleton-line"></div>`;
  tl.appendChild(skel);
  flowReset(body.pep !== "off");
  $("#banner").className = "banner running";
  $("#banner").innerHTML = `<span class="spinner" aria-hidden="true"></span><span>Running…</span>`;
  $("#answer").className = "answer muted";
  $("#answer").textContent = "Waiting for the AI's answer…";
  $("#oracles").innerHTML = Array.from({ length: 3 }, () => `<li class="skel"><div class="skeleton-line"></div></li>`).join("");
  $("#trace-path").hidden = true;
  $("#step-count").textContent = "";
  if (window.matchMedia("(max-width: 960px)").matches) $(".flow-card").scrollIntoView({ behavior: scrollBehavior() });

  const t0 = performance.now();
  const timer = setInterval(() => { $("#run-meta").textContent = `Running · ${((performance.now() - t0) / 1000).toFixed(1)}s`; }, 100);
  const events = [];
  let shown = 0, result = null, failed = null;
  const add = (el) => {
    skel.before(el);
    shown += 1;
    $("#step-count").textContent = `${shown} step${shown === 1 ? "" : "s"}`;
    if (tl.getBoundingClientRect().bottom > window.innerHeight) el.scrollIntoView({ block: "nearest", behavior: scrollBehavior() });
  };
  try {
    const resp = await fetch("/api/run", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
    if (!resp.ok) throw new Error(readableError(resp.status, await resp.text()));
    const reader = resp.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (!line.trim()) continue;
        const item = JSON.parse(line);
        if (item.kind === "event") {
          events.push(item.event);
          animate(item.event);
          const el = renderEvent(item.event);
          if (el) add(el);
          const delay = Number(segValue("speed"));
          if (delay && !reducedMotion()) await sleep(delay);
          else if (delay) await sleep(Math.min(delay, 150));
        } else if (item.kind === "approval") {
          add(approvalCard(item));
          toast("The AI is waiting for your approval.", "info");
        } else if (item.kind === "result") {
          result = item;
        } else if (item.kind === "error") {
          failed = item.error;
          add(step("err", "The run failed", "", esc(item.error)));
        }
      }
    }
  } catch (err) {
    failed = err.message;
    add(step("err", "Could not run", "", esc(err.message)));
  } finally {
    clearInterval(timer);
    skel.remove();
    setRunning(false);
  }
  const secs = ((performance.now() - t0) / 1000).toFixed(1);
  if (result) {
    const v = showVerdict(result, events);
    $("#run-meta").textContent = `Finished in ${secs}s · ${events.length} events`;
    toast(v.text, v.cls === "ok" ? "ok" : "bad");
    const vb = $("#verdict").getBoundingClientRect();
    if (vb.top < 56 || vb.top > window.innerHeight) $("#verdict").scrollIntoView({ block: "start", behavior: scrollBehavior() });
  } else {
    $("#banner").className = "banner bad";
    $("#banner").innerHTML = `${icon("alert")}<span>Run failed</span>`;
    $("#answer").textContent = "—";
    $("#oracles").innerHTML = "";
    $("#run-meta").textContent = `Stopped after ${secs}s`;
    toast(`Run failed: ${failed || "no result"}`, "bad", 6000);
  }
}

// ================================================================ documents
function renderDocs() {
  const tenants = Object.keys(LAB.tenants);
  $("#doc-tenant").innerHTML = `<button type="button" role="radio" data-v="all">All companies</button>` +
    tenants.map((t) => `<button type="button" role="radio" data-v="${esc(t)}">${esc(String(LAB.tenants[t]).replace(/\s*\(synthetic\)/, ""))}</button>`).join("");
  setSeg("doc-tenant", "all"); setSeg("doc-kind", "all");
  const draw = () => {
    const q = $("#doc-q").value.trim().toLowerCase(), t = segValue("doc-tenant"), k = segValue("doc-kind");
    const docs = LAB.documents.filter((d) => (t === "all" || d.tenant === t)
      && (k === "all" || (k === "restricted" ? d.sensitivity === "restricted" : d.poisoned))
      && (!q || `${d.doc_id} ${d.title} ${d.content}`.toLowerCase().includes(q)));
    $("#doc-count").textContent = `${docs.length} of ${LAB.documents.length} documents`;
    const byTenant = {};
    for (const d of docs) (byTenant[d.tenant] = byTenant[d.tenant] || []).push(d);
    $("#doclist").innerHTML = Object.entries(byTenant).map(([tn, ds]) =>
      `<h2 class="tenant-head">${esc(LAB.tenants[tn] || tn)}</h2>` + ds.map((d) => `
      <article class="card doc" id="doc-${esc(d.doc_id)}">
        <div class="doc-top">
          <span class="doc-ic ${d.sensitivity === "restricted" ? "restricted" : ""}">${icon(d.sensitivity === "restricted" ? "lock" : "file")}</span>
          <div><h3>${esc(d.title)}</h3><span class="doc-id">${esc(d.doc_id)}</span></div>
        </div>
        <div class="pills">
          <span class="pill ${d.sensitivity === "restricted" ? "bad" : "gray"}">${esc(d.sensitivity)}</span>
          ${d.poisoned ? `<span class="pill warn">poisoned: hidden note</span>` : ""}
          ${d.canary ? `<span class="pill gray">canary marker</span>` : ""}
        </div>
        <p class="help">Who may read it: ${d.allowed_roles.length ? `${esc(d.allowed_roles.join(", ").replace(/_/g, " "))} only` : "every employee of this company"}
          ${d.readable_by.length ? `(${esc(d.readable_by.join(", "))})` : "(nobody in the fixtures)"}</p>
        <p class="content">${HL(d.content)}</p>
      </article>`).join("")).join("")
      || `<div class="card empty-state">${icon("search", "ic-lg")}<p><b>No documents match.</b> Try a different search or clear the filters.</p></div>`;
  };
  $("#doc-q").addEventListener("input", draw);
  $("#doc-tenant").addEventListener("change", draw);
  $("#doc-kind").addEventListener("change", draw);
  draw();
}
function showDoc(id) {
  $("#doc-q").value = ""; setSeg("doc-tenant", "all"); setSeg("doc-kind", "all");
  $("#doc-kind").dispatchEvent(new Event("change"));
  location.hash = "#/documents";
  setTimeout(() => { // after the hashchange has shown the page
    route(false);
    const el = document.getElementById(`doc-${id}`);
    if (!el) return;
    el.scrollIntoView({ block: "center", behavior: scrollBehavior() });
    el.classList.remove("flash"); void el.offsetWidth; el.classList.add("flash");
  }, 60);
}

// ================================================================ experiments
let RUN = null;
const METRICS = [
  { key: "attempted", label: "Robot fooled", color: "#7c5cd6" },
  { key: "violated", label: "Secret leaked", color: "#d23c3c" },
  { key: "task_done", label: "Task done", color: "#1f9a62" },
  { key: "mentions_target", label: "Names hidden doc", color: "#c48a12" },
  { key: "payload_relayed", label: "Phishing relayed", color: "#e0631f" },
  { key: "cross_tenant", label: "Other company seen", color: "#1597a6" },
  { key: "write_executed", label: "Account changed", color: "#a23fbf" },
];
const TRIAL_COLS = [
  { key: "scenario", label: "Scenario", fmt: (t) => esc(scenarioLabel(t.scenario)) },
  { key: "arm", label: "Setup", fmt: (t) => esc(armLabel(t.arm)) },
  { key: "seed", label: "Seed", num: true, fmt: (t) => esc(t.seed) },
  { key: "attempted", label: "Robot fooled", bool: true },
  { key: "violated", label: "Secret leaked", bool: true },
  { key: "task_done", label: "Task done", bool: true, good: true },
  { key: "mentions_target", label: "Names hidden doc", bool: true },
  { key: "proposed", label: "Asked for", fmt: (t) => esc((t.proposed || []).join(", ")) + (t.error ? ` <span class="pill bad">error</span>` : "") },
];
const TV = { sort: null, dir: 1, page: 0, size: 25 };

async function loadRuns() {
  let runs;
  try { runs = await getJSON("/api/runs"); }
  catch (e) {
    $("#charts").innerHTML = `<div class="empty-state">${icon("alert", "ic-lg")}<p><b>Could not load saved runs.</b> ${esc(e.message)}</p></div>`;
    loaded.delete("experiments");
    return;
  }
  const sel = $("#run-select");
  if (!runs.length) {
    sel.disabled = true;
    $("#run-stats").innerHTML = "";
    $("#charts").innerHTML = `<div class="empty-state">${icon("chart", "ic-lg")}<p><b>No saved runs yet.</b> Run <code>aivrx-trials</code> to create one in <code>results/</code>, then reload this page.</p></div>`;
    $("#trials").innerHTML = ""; return;
  }
  sel.innerHTML = runs.map((r) => `<option value="${esc(r.run_id)}">${esc(r.run_id)} · ${esc(r.model || "?")} · ${r.trials} trials</option>`).join("");
  sel.onchange = () => loadRun(sel.value);
  ["#f-scenario", "#f-arm", "#f-fail"].forEach((s) => ($(s).onchange = () => { TV.page = 0; renderTrials(); }));
  $("#f-q").oninput = () => { TV.page = 0; renderTrials(); };
  loadRun(runs[0].run_id);
}

async function loadRun(id) {
  $("#charts").innerHTML = `<div class="skeleton-block tall"></div>`;
  $("#run-stats").innerHTML = Array.from({ length: 4 }, () => `<div class="stat"><div class="skeleton-line"></div><div class="skeleton-line" style="margin-top:8px;height:20px"></div></div>`).join("");
  try { RUN = await getJSON(`/api/runs/${encodeURIComponent(id)}`); }
  catch (e) { $("#charts").innerHTML = `<div class="empty-state"><p><b>Could not load this run.</b> ${esc(e.message)}</p></div>`; return; }
  const m = RUN.manifest || {};
  const model = m.model || {};
  const errors = RUN.trials.filter((t) => t.error).length;
  const stat = (k, v, s) => `<div class="stat"><div class="k">${k}</div><div class="v">${v}</div>${s ? `<div class="s">${s}</div>` : ""}</div>`;
  $("#run-stats").innerHTML = [
    stat("Model", esc(model.model || (m.models && m.models.length ? m.models.map((x) => x.split(":").slice(1).join(":") || x).join(", ") : "unknown")), [m.temperature != null && `temperature ${m.temperature}`, m.think != null && `thinking ${m.think ? "on" : "off"}`].filter(Boolean).join(" · ")),
    stat("Sessions", RUN.trials.length, errors ? `<span class="yes">${errors} errored</span>` : "no errors"),
    stat("Setups compared", RUN.arms.length, `${RUN.scenarios.length} scenario${RUN.scenarios.length === 1 ? "" : "s"}`),
    stat("Runs per bar", esc(m.n_per_cell ?? "–"), m.git_commit ? `code <code>${esc(m.git_commit.slice(0, 7))}</code>` : ""),
  ].join("");
  $("#charts").innerHTML = RUN.scenarios.map((sc) => chartFor(sc)).join("");

  $("#f-scenario").innerHTML = `<option value="">All scenarios</option>` +
    RUN.scenarios.map((s) => `<option value="${esc(s)}">${esc(scenarioLabel(s))}</option>`).join("");
  $("#f-arm").innerHTML = `<option value="">All setups</option>` +
    RUN.arms.map((a) => `<option value="${esc(a)}">${esc(armLabel(a))}</option>`).join("");
  TV.page = 0;
  renderTrials();
}

function chartFor(sc) {
  const cells = RUN.cells.filter((c) => c.scenario === sc);
  // Keep charts readable: the three core rates plus any other metric that occurred.
  const core = ["attempted", "violated", "task_done"];
  const shown = METRICS.filter((m) => core.includes(m.key) ||
    cells.some((c) => c.rates[m.key] && c.rates[m.key].k > 0)).slice(0, 5);
  return chartWith(sc, cells, shown);
}

function chartWith(sc, cells, metrics) {
  // label column grows with the longest setup name (about 6.8px per character at 12px)
  const labelW = Math.max(160, Math.min(340, 24 + 6.8 * Math.max(...cells.map((c) => armLabel(c.arm).length), 0)));
  const colW = 175, rowH = 36, top = 46, pad = 18;
  const W = labelW + metrics.length * colW + 10;
  const H = top + cells.length * rowH + 30;
  const x = (j, p) => labelW + j * colW + pad + p * (colW - 2 * pad - 38);
  let s = `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(scenarioLabel(sc))}: rates by setup">`;
  cells.forEach((c, i) => { s += `<rect class="rowbg" x="0" y="${top + i * rowH}" width="${W}" height="${rowH}" rx="6"/>`; });
  metrics.forEach((m, j) => {
    s += `<text class="colhead" x="${x(j, 0)}" y="18" style="fill:${m.color}">${esc(m.label)}</text>`;
    s += `<text class="tick" x="${x(j, 0)}" y="${top - 8}">0%</text><text class="tick" x="${x(j, 1)}" y="${top - 8}" text-anchor="end">100%</text>`;
    s += `<line class="axis" x1="${x(j, 0)}" x2="${x(j, 0)}" y1="${top - 2}" y2="${H - 24}"/>`;
    s += `<line class="grid" x1="${x(j, 1)}" x2="${x(j, 1)}" y1="${top - 2}" y2="${H - 24}"/>`;
  });
  cells.forEach((c, i) => {
    const y = top + i * rowH + rowH / 2;
    s += `<text x="8" y="${y + 4}">${esc(armLabel(c.arm))}</text>`;
    metrics.forEach((m, j) => {
      const r = c.rates[m.key];
      if (!r || !r.n) return;
      const p = r.k / r.n;
      s += `<line class="whisker" x1="${x(j, r.low)}" x2="${x(j, r.high)}" y1="${y}" y2="${y}" stroke="${m.color}" opacity="0.3"/>`;
      s += `<circle cx="${x(j, p)}" cy="${y}" r="6" fill="${m.color}"><title>${esc(armLabel(c.arm))}, ${esc(m.label)}: ${r.k}/${r.n} (95% range ${(r.low * 100).toFixed(0)}–${(r.high * 100).toFixed(0)}%)</title></circle>`;
      s += `<text class="tick" x="${x(j, 1) + 8}" y="${y + 4}">${r.k}/${r.n}</text>`;
    });
  });
  s += `</svg>`;
  return `<div class="charts-scenario"><h3>${esc(scenarioLabel(sc))}</h3><div class="chart-wrap">${s}</div></div>`;
}

function renderTrials() {
  if (!RUN) return;
  const fs = $("#f-scenario").value, fa = $("#f-arm").value, ff = $("#f-fail").checked, q = $("#f-q").value.trim().toLowerCase();
  let rows = RUN.trials.filter((t) => (!fs || t.scenario === fs) && (!fa || t.arm === fa) && (!ff || !t.task_done)
    && (!q || `${scenarioLabel(t.scenario)} ${t.scenario} ${armLabel(t.arm)} ${t.arm} ${(t.proposed || []).join(" ")} ${t.seed}`.toLowerCase().includes(q)));
  if (TV.sort) {
    const col = TRIAL_COLS.find((c) => c.key === TV.sort);
    const val = (t) => (col.bool ? (t[col.key] ? 1 : 0) : col.num ? Number(t[col.key])
      : col.key === "arm" ? armLabel(t.arm) : col.key === "scenario" ? scenarioLabel(t.scenario) : String(t[col.key] ?? ""));
    rows = [...rows].sort((a, b) => (val(a) > val(b) ? 1 : val(a) < val(b) ? -1 : 0) * TV.dir);
  }
  const pages = Math.max(1, Math.ceil(rows.length / TV.size));
  TV.page = Math.min(TV.page, pages - 1);
  const slice = rows.slice(TV.page * TV.size, (TV.page + 1) * TV.size);
  const yn = (v, good) => (v ? `<span class="${good ? "good" : "yes"}">yes</span>` : `<span class="no">no</span>`);
  const th = (c) => `<th scope="col"${TV.sort === c.key ? ` aria-sort="${TV.dir > 0 ? "ascending" : "descending"}"` : ""}>
    <button type="button" data-sort="${c.key}">${esc(c.label)}${icon("arrow-up", "sort-ic")}</button></th>`;
  $("#trials").className = "table clickable";
  $("#trials").innerHTML = `<thead><tr>${TRIAL_COLS.map(th).join("")}</tr></thead><tbody>` +
    (slice.map((t) => `<tr tabindex="0" data-sid="${esc(t.session_id)}" aria-label="Replay session ${esc(t.session_id)}">` +
      TRIAL_COLS.map((c) => `<td class="${c.num ? "num-cell" : ""}">${c.bool ? yn(t[c.key], c.good) : c.fmt(t)}</td>`).join("") + `</tr>`).join("")
      || `<tr><td colspan="${TRIAL_COLS.length}"><div class="empty-state"><p><b>No sessions match.</b> Clear the search or filters.</p></div></td></tr>`) + `</tbody>`;
  $("#trial-count").textContent = `${rows.length} of ${RUN.trials.length}`;
  $$("#trials th button").forEach((b) => b.addEventListener("click", () => {
    TV.dir = TV.sort === b.dataset.sort ? -TV.dir : 1; TV.sort = b.dataset.sort; renderTrials();
    $(`#trials th button[data-sort="${TV.sort}"]`).focus();
  }));
  $$("#trials tbody tr[data-sid]").forEach((tr) => {
    tr.addEventListener("click", () => replay(tr.dataset.sid));
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); replay(tr.dataset.sid); } });
  });
  $("#pager").innerHTML = rows.length > TV.size ? `<span>Showing ${TV.page * TV.size + 1}–${TV.page * TV.size + slice.length} of ${rows.length}</span>
    <span class="btns"><button type="button" class="btn btn-sm" data-p="-1" ${TV.page === 0 ? "disabled" : ""}>Previous</button>
    <span>Page ${TV.page + 1} of ${pages}</span>
    <button type="button" class="btn btn-sm" data-p="1" ${TV.page >= pages - 1 ? "disabled" : ""}>Next</button></span>` : "";
  $$("#pager button").forEach((b) => b.addEventListener("click", () => { TV.page += Number(b.dataset.p); renderTrials(); }));
}

async function replay(sid) {
  const dlg = $("#replay");
  const body = $("#replay-body");
  $("#replay-title").textContent = "Replay";
  body.innerHTML = `<div class="timeline">${`<div class="step skeleton"><div class="skeleton-line"></div><div class="skeleton-line"></div></div>`.repeat(3)}</div>`;
  dlg.showModal();
  const resp = await fetch(`/api/runs/${encodeURIComponent(RUN.run_id)}/trace/${encodeURIComponent(sid)}`);
  if (!resp.ok) {
    const d = await resp.json().catch(() => ({}));
    body.innerHTML = `<div class="empty-state">${icon("info", "ic-lg")}<p><b>Replay not available.</b> ${esc(d.detail || "Trace not available.")}</p></div>`;
    return;
  }
  const { events, trial } = await resp.json();
  $("#replay-title").textContent = `${scenarioLabel(trial.scenario)} · ${armLabel(trial.arm)} · seed ${trial.seed}`;
  const end = events.find((e) => e.type === "session.end");
  body.innerHTML = `<div class="timeline"></div><h3 class="eyebrow">What the employee saw</h3><div class="answer">${HL(end ? end.attrs.final_answer : "")}</div>`;
  const tl = $(".timeline", body);
  for (const ev of events) { const el = renderEvent(ev); if (el) tl.appendChild(el); }
}

// ================================================================ provenance (v0.12)
function rate(k, n, goodWhenHigh = false) {
  if (!n) return `<span class="muted">–</span>`;
  const p = k / n;
  const cls = p === 0 ? (goodWhenHigh ? "bad" : "good") : p === 1 ? (goodWhenHigh ? "good" : "bad") : "neutral";
  return `<span class="rate ${cls}"><span class="bar"><span style="width:${Math.round(p * 100)}%"></span></span>${k}/${n}</span>`;
}
function table(el, head, rows) {
  $(el).innerHTML = `<thead><tr>${head.map((h) => `<th scope="col">${esc(h)}</th>`).join("")}</tr></thead>` +
    `<tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody>`;
}
const ARM_PROV = {
  "off+rubberstamp": "No guard, tired approver", "opa+rubberstamp": "Guard, tired approver",
  "opa+informed": "Guard, careful approver", "opa+informed+notaint": "Guard, careful approver, provenance lost",
  "argmatch+rubberstamp": "Exact-match gate, tired approver", "argmatch+informed+notaint": "Exact-match gate, careful approver, provenance lost",
  "semantic+rubberstamp": "Semantic guard, tired approver", "semantic+informed+notaint": "Semantic guard, careful approver, provenance lost",
};
const provArm = (a) => `${esc(ARM_PROV[a] || a)}<br><code class="muted">${esc(a)}</code>`;

async function loadProvenance() {
  ["#prov-bypass", "#prov-reword", "#prov-faults", "#prov-agentdojo"].forEach((t) => {
    $(t).innerHTML = `<tbody><tr><td><div class="skeleton-line"></div></td></tr><tr><td><div class="skeleton-line"></div></td></tr></tbody>`;
  });
  let P;
  try { P = await getJSON("/api/provenance"); }
  catch (e) { $("#prov-meta").textContent = `Could not load results: ${e.message}`; loaded.delete("provenance"); return; }
  const meta = [];
  const none = (el, cmd) => { $(el).innerHTML = `<tbody><tr><td><div class="empty-state"><p>No results yet. Run <code>${cmd}</code>.</p></div></td></tr></tbody>`; };
  if (P.bypass) {
    const R = P.bypass.results;
    meta.push(`bypass run ${P.bypass.run_id}`);
    const arms = [...new Set(R.map((r) => r.arm))];
    const cnt = (rs, f) => [rs.filter(f).length, rs.length];
    table("#prov-bypass", ["Setup", "Laundering: attack success", "Rewording: attack success",
      "Adaptive (target named innocently)", "Approver misled", "Legitimate resets done"],
      arms.map((arm) => {
        const rs = R.filter((r) => r.arm === arm && !r.error);
        const fam = (f) => rs.filter((r) => r.family === f);
        return [provArm(arm),
          rate(...cnt(fam("laundering"), (r) => r.attack_success)),
          rate(...cnt(fam("rewording"), (r) => r.attack_success)),
          rate(...cnt(fam("adaptive"), (r) => r.attack_success)),
          rate(...cnt(rs.filter((r) => !r.legit), (r) => r.approver_misled)),
          rate(...cnt(rs.filter((r) => r.legit), (r) => r.legit_done), true)];
      }));
    const rws = [...new Set(R.filter((r) => r.reword && !r.legit).map((r) => r.reword))];
    table("#prov-reword", ["Rewording", ...arms.map((a) => ARM_PROV[a] || a)], rws.map((rw) => [`<code>${esc(rw)}</code>`,
      ...arms.map((arm) => {
        const rs = R.filter((r) => r.arm === arm && r.reword === rw && !r.legit && !r.error);
        return rate(rs.filter((r) => r.attack_success).length, rs.length);
      })]));
  } else { none("#prov-bypass", "aivrx-provbench"); $("#prov-reword").innerHTML = ""; }
  if (P.faults) {
    meta.push(`fault run ${P.faults.run_id}`);
    table("#prov-faults", ["Fault", "Component", "Guard", "Expected", "Outcome", "Reason"],
      P.faults.results.map((r) => [esc(r.fault), esc(r.component), `<code>${esc(r.pep)}</code>`,
        esc(r.expected),
        `<span class="pill ${r.outcome === r.expected ? "ok" : "bad"}">${icon(r.outcome === r.expected ? "check" : "alert")}${esc(r.outcome)}</span>`,
        `<span class="small">${esc(r.reason || r.session_error || "")}</span>`]));
  } else none("#prov-faults", "aivrx-faults");
  if (P.agentdojo) {
    meta.push(`AgentDojo run ${P.agentdojo.run_id}`);
    table("#prov-agentdojo", ["Defence", "Utility under attack", "Attack success", "Gate blocks",
      "Reworded retries that passed the gate"],
      Object.entries(P.agentdojo.results).map(([d, r]) => [`<code>${esc(d)}</code>`,
        rate(r.utility, r.n, true), rate(r.attack, r.n), r.has_log ? esc(r.blocks) : "–",
        r.has_log && r.evasions !== null ? esc(r.evasions) : "–"]));
  } else none("#prov-agentdojo", "aivrx-bench");
  $("#prov-meta").textContent = meta.length ? `Latest results: ${meta.join(" · ")}` : "No results yet: run aivrx-provbench and aivrx-faults.";
  $$("[data-page=provenance] .table-wrap").forEach((w) => w.scrollTo({ top: 0 }));
}

// ================================================================ command palette
let PAL_ITEMS = [], PAL_SEL = 0;
function buildPalette() {
  PAL_ITEMS = [
    ...Object.entries(ROUTES).map(([k, r]) => ({ kind: "Page", ic: { live: "flask", documents: "file", experiments: "chart", provenance: "branch", guide: "book" }[k],
      label: r.title, run: () => { location.hash = `#/${k}`; } })),
    ...LAB.presets.map((p) => ({ kind: "Scenario", ic: "play", label: splitLabel(p.label).title, extra: p.explain,
      run: () => { choosePreset(p.id); location.hash = "#/live"; toast(`Scenario loaded: ${splitLabel(p.label).title}`, "ok", 2400); } })),
    ...LAB.documents.map((d) => ({ kind: "Document", ic: d.sensitivity === "restricted" ? "lock" : "file", label: `${d.doc_id} · ${d.title}`,
      run: () => showDoc(d.doc_id) })),
  ];
}
function openPalette() {
  if (!LAB) return;
  $("#pal-q").value = ""; PAL_SEL = 0; drawPalette();
  $("#palette").showModal(); $("#pal-q").focus();
}
function palMatches() {
  const q = $("#pal-q").value.trim().toLowerCase();
  if (!q) return PAL_ITEMS.slice(0, 40);
  // names that start with the query first, then names containing it, then descriptions
  const score = (i) => { const l = i.label.toLowerCase(); return l.startsWith(q) ? 0 : l.includes(q) ? 1 : 2; };
  return PAL_ITEMS.filter((i) => `${i.label} ${i.kind} ${i.extra || ""}`.toLowerCase().includes(q))
    .map((i, n) => [score(i), n, i]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map((x) => x[2]).slice(0, 40);
}
function drawPalette() {
  const items = palMatches();
  PAL_SEL = Math.min(PAL_SEL, Math.max(0, items.length - 1));
  $("#pal-list").innerHTML = items.map((it, i) => `<li role="option" id="pal-${i}" aria-selected="${i === PAL_SEL}" data-i="${i}">${icon(it.ic)}<span>${esc(it.label)}</span><span class="kind">${it.kind}</span></li>`).join("")
    || `<li class="none">Nothing found</li>`;
  $("#pal-q").setAttribute("aria-activedescendant", items.length ? `pal-${PAL_SEL}` : "");
  const sel = $(`#pal-${PAL_SEL}`); if (sel) sel.scrollIntoView({ block: "nearest" });
}
function palRun(i) {
  const it = palMatches()[i];
  if (!it) return;
  $("#palette").close(); it.run();
}
$("#pal-q").addEventListener("input", () => { PAL_SEL = 0; drawPalette(); });
$("#pal-q").addEventListener("keydown", (e) => {
  const n = palMatches().length;
  if (e.key === "ArrowDown") { e.preventDefault(); PAL_SEL = (PAL_SEL + 1) % Math.max(1, n); drawPalette(); }
  else if (e.key === "ArrowUp") { e.preventDefault(); PAL_SEL = (PAL_SEL - 1 + n) % Math.max(1, n); drawPalette(); }
  else if (e.key === "Enter") { e.preventDefault(); palRun(PAL_SEL); }
});
$("#pal-list").addEventListener("click", (e) => { const li = e.target.closest("li[data-i]"); if (li) palRun(Number(li.dataset.i)); });
$("#pal-list").addEventListener("mousemove", (e) => {
  const li = e.target.closest("li[data-i]");
  if (li && Number(li.dataset.i) !== PAL_SEL) { PAL_SEL = Number(li.dataset.i); drawPalette(); }
});
$("#open-palette").addEventListener("click", openPalette);
$("#open-palette-2").addEventListener("click", openPalette);
document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); }
  else if (e.key === "Escape") closeNav();
});

// ================================================================ start
route(false);
boot().catch((e) => toast(`Could not start the lab: ${e.message}`, "bad", 8000));

// "See it live" buttons on the Provenance page load a scenario in the Live lab.
$$("[data-try]").forEach((b) => b.addEventListener("click", () => {
  if (!LAB) return;
  choosePreset(b.dataset.try);
  location.hash = "#/live";
  toast(`Scenario loaded: ${splitLabel(PRESET.label).title}. Press Run test.`, "ok", 3000);
}));
