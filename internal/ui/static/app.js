"use strict";
// All text goes into the page through textContent, so a name from a team file can
// never become markup.
const $ = (id) => document.getElementById(id);
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "class") e.className = v;
    else if (k in e && k !== "list") e[k] = v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat(9)) if (k !== null && k !== undefined && k !== false && k !== "") e.append(k);
  return e;
}
let session = sessionStorage.getItem("onceenv");
let st = null, tab = "projects", dir = "", env = "", svc = "", part = "secrets", search = "", started = false, stopped = false, first = true;
let seen = null; // the replacement whose window is open

const sentence = (s) => s.charAt(0).toUpperCase() + s.slice(1);
const plural = (n, w) => n + " " + w + (n === 1 ? "" : "s");
const DOTS = "••••••••";
const split = (s) => s.split(/[\s,]+/).filter(Boolean);
const base = (p) => p.split(/[\\/]/).pop();
const date = (s) => new Date(s).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
function ago(s) {
  const m = Math.max(0, Math.round((Date.now() - new Date(s)) / 60000));
  return m < 1 ? "just now" : m < 60 ? m + " min ago" : m < 2880 ? plural(Math.round(m / 60), "hour") + " ago" : plural(Math.round(m / 1440), "day") + " ago";
}

async function call(name, body = {}, signal) {
  let r;
  try {
    r = await fetch("/api/" + name, { method: "POST", signal, headers: { "Content-Type": "application/json", Authorization: "Bearer " + session }, body: JSON.stringify(body) });
  } catch (e) { if (signal && signal.aborted) throw e; stop("onceenv is closed", "It closes by itself after 30 minutes without use, for safety. Open onceenv again to go on."); throw new Error("onceenv is closed"); }
  if (r.status === 401) {
    sessionStorage.removeItem("onceenv");
    if (st) window.close(); // a newer window took over; this works only where the program opened the window
    stop("onceenv is open in another window", "Go on there, or open onceenv again.");
    throw new Error("This window is not in use any more");
  }
  const text = await r.text();
  let data; try { data = JSON.parse(text); } catch { throw new Error(text.trim()); }
  if (!r.ok) throw new Error(data.error || "Something went wrong");
  return data;
}
function stop(title, text) {
  stopped = true; $("top").hidden = true; if ($("dialog").open) $("dialog").close();
  $("main").replaceChildren(el("div", { class: "hero" }, sky(), el("h1", {}, title), el("p", {}, text)));
}
let toastTimer;
function toast(t) { $("toast").textContent = t; $("toast").classList.add("show"); clearTimeout(toastTimer); toastTimer = setTimeout(() => $("toast").classList.remove("show"), 3200); }
async function refresh() {
  st = await call("state", { Dir: dir, Env: env });
  if (first && st.vault === "open") { // started inside a project: go there
    first = false;
    if (st.here && !dir) { dir = st.here; return refresh(); }
  }
  if (st.project) { dir = st.project.dir; if (!st.project.scopes.some((x) => x.service === svc)) svc = ""; }
  draw();
}

// run calls fn, keeps the button from being pressed twice, and shows what went wrong.
const run = (fn) => async (e) => {
  const b = e.currentTarget; b.disabled = true;
  try { await fn(e); } catch (x) { if (!stopped) toast(sentence(x.message)); } finally { b.disabled = false; }
};
const btn = (label, fn, cls) => el("button", { type: "button", class: "btn " + (cls || ""), onclick: run(fn) }, label);
const link = (label, fn, cls, about) => el("button", { type: "button", class: "link " + (cls || ""), "aria-label": about, onclick: run(fn) }, label);
const tag = (t, cls) => el("span", { class: "tag " + (cls || "") }, t);
const sky = () => el("img", { class: "sky", src: "/skyline.svg", alt: "" });
const head = (eyebrow, title, sub, ...actions) => el("div", { class: "head" }, el("div", {}, eyebrow && el("p", { class: "eyebrow" }, eyebrow), el("h1", {}, title), sub && el("p", { class: "muted" }, sub)), el("div", { class: "actions" }, actions));
const list = (rows, empty) => rows.length ? el("div", { class: "list" }, rows) : el("div", { class: "empty" }, empty);
const note = (cls, text, ...actions) => el("div", { class: "note " + cls }, el("div", {}, text), actions.flat().filter(Boolean).length > 0 && el("div", { class: "actions" }, actions));

// ---- windows

function show(node, drawer) {
  const d = $("dialog"); d.className = drawer ? "drawer" : ""; d.replaceChildren(node);
  if (!d.open) d.showModal();
  d.scrollTop = 0;
}
const shut = () => $("dialog").close();
$("dialog").addEventListener("close", () => { $("dialog").replaceChildren(); seen = null; });

// form shows fields. submit returns a message, or a node to show in its place.
function form(title, fields, action, submit, more) {
  const inputs = {}, all = fields.flat().filter(Boolean);
  const err = el("div", { class: "note bad", hidden: true, role: "alert" });
  const main = el("button", { class: "btn main", type: "submit" }, action);
  const f = el("form", { method: "dialog" }, el("h3", {}, title), all.map((x) => {
    if (x instanceof Node) return x;
    const id = "f-" + x.name;
    let i;
    if (x.options) i = el("select", { id }, x.options.map(([v, t]) => el("option", { value: v, selected: v === x.value }, t)));
    else if (x.area) i = el("textarea", { id, spellcheck: false, value: x.value || "", required: x.required, placeholder: x.placeholder || "" });
    else i = el("input", { id, type: x.type || "text", class: x.code && "code", autocomplete: x.type === "password" ? "new-password" : "off", autocapitalize: "off", spellcheck: false, value: x.value || "", placeholder: x.placeholder || "", required: x.required, checked: x.checked, disabled: x.disabled });
    inputs[x.name] = i;
    if (x.change) i.addEventListener("change", () => x.change(inputs));
    if (x.input) i.addEventListener("input", () => x.input(inputs));
    if (x.type === "checkbox") return el("label", { class: "check", for: id }, i, el("span", {}, x.label, x.hint && el("span", { class: "hint" }, x.hint)));
    return el("label", { for: id }, x.label, x.hint && el("span", { class: "hint" }, x.hint), i, x.after && x.after(inputs));
  }), err, el("div", { class: "row" }, more && el("span", { class: "left" }, more), btn("Cancel", shut), main));
  f.addEventListener("submit", async (e) => {
    e.preventDefault(); err.hidden = true; main.disabled = true;
    const v = {}; for (const [k, i] of Object.entries(inputs)) v[k] = i.type === "checkbox" ? i.checked : i.value;
    try {
      const r = await submit(v);
      if (r instanceof Node) show(r); else if (r !== undefined) { shut(); if (r) toast(r); }
      if (r !== undefined) await refresh();
    } catch (x) { err.textContent = sentence(x.message); err.hidden = false; err.scrollIntoView({ block: "nearest" }); } finally { main.disabled = false; }
  });
  show(f);
  for (const x of all) { if (x.change) x.change(inputs); if (x.input) x.input(inputs); }
  const first = f.querySelector("input:not(:disabled), textarea"); if (first) first.focus();
  return inputs;
}
const done = (title, ...body) => el("div", {}, el("h3", {}, title), body, el("div", { class: "row" }, btn("Done", shut, "main")));
const sure = (title, text, action, fn) => form(title, [el("p", {}, text)], action, fn);
async function copy(text, what) {
  await navigator.clipboard.writeText(text); toast(what || "Copied. It leaves the clipboard in a minute");
  if (!what) setTimeout(async () => { try { if (await navigator.clipboard.readText() === text) await navigator.clipboard.writeText(""); } catch { /* the browser does not let us look */ } }, 60000);
}
// ---- where values can be

function scopes(services) {
  const out = [{ label: "Every project", q: { Scope: "global" } }];
  for (const p of st.projects) for (const e of p.envs) {
    const n = p.name + (e.env ? ", " + e.env : "");
    if (e.team) out.push({ label: n + ": shared with the team", q: { Scope: "team", Dir: p.dir, Env: e.env } });
    out.push({ label: n + (e.team ? ": only on this computer" : ""), q: { Scope: "project", Dir: p.dir, Env: e.env } });
  }
  if (services && st.project) for (const s of st.project.scopes) if (s.service) out.push({ label: st.project.title + " / " + s.service + (env ? ", " + env : "") + ": only this service", q: { Scope: "project", Dir: dir, Env: env, Service: s.service } });
  return out;
}
const query = (p, key) => ({ Scope: p.scope, Name: p.scope === "project" ? p.project : "", Service: p.service, Dir: p.dir, Env: p.env, Key: key });
const where = (p) => p.scope === "global" ? "Every project" : p.title + (p.service ? " / " + p.service : "") + (p.env ? ", " + p.env : "") + (p.scope === "team" ? ": shared with the team" : "");
const saved = (q) => q.Scope !== "team" ? "Saved" : q.Env ? "Saved. Your team and clusters get it" : "Saved. Commit onceenv.team.json so that your team gets it";

// placesOf lists where a value for the open project can be stored. decl is the
// folder whose list of names gets it.
function placesOf(p, service) {
  const out = [], at = { Dir: p.dir, Env: p.env };
  if (p.hasTeam || p.env) out.push({ label: "Shared with the team of " + p.title, q: { Scope: "team", ...at }, src: "team", decl: service });
  if (!p.env) {
    if (service) out.push({ label: "Only " + folderOf(p, service), q: { Scope: "project", Service: service, ...at }, src: "service override", decl: service });
    out.push({ label: (service ? "All of " : "Only ") + p.title + (p.hasTeam ? ", on this computer" : ""), q: { Scope: "project", ...at }, src: "project override", decl: "" });
    out.push({ label: "Every project on this computer", q: { Scope: "global" }, src: "global", decl: service });
  }
  return out;
}
const folderOf = (p, service) => { const x = p.scopes.find((s) => s.service === service); return (x && x.path) || service; };
const options = (all) => all.map((s, i) => [String(i), s.label]);
const everywhere = () => scopes(true).map((s) => ({ ...s, decl: s.q.Service || "" }));

// store saves one value, and adds its name to the project it is for.
async function store(p, o, Key, body) {
  if (body) await call("set", { ...o.q, Key, ...body });
  const at = p ? { Dir: p.dir, Env: p.env } : o.q.Dir && { Dir: o.q.Dir, Env: o.q.Env };
  if (at) await call("declare", { ...at, Service: o.decl, Names: [Key] });
}

// secretForm adds or sets a value. src says where the present one is.
function secretForm(key, p, service, src) {
  const all = p ? placesOf(p, service) : everywhere();
  const at = Math.max(0, all.findIndex((o) => o.src === src));
  const fillIn = (i) => el("span", { class: "make" }, "Or make a random one: ", [["password", "password"], ["hex", "hex"], ["base64", "base64"]].map(([k, t]) => link(t, async () => { i.Value.value = (await call("generate", { Kind: k })).value; toast("Made. Press Save"); }, "", "Make a random " + t)));
  form(key ? "Set " + key : "Add a secret", [
    { name: "Key", label: "Name", value: key, disabled: !!key, required: true, code: true, placeholder: "STRIPE_SECRET_KEY" },
    { name: "Value", label: "Value", type: "password", code: true, required: !!key || !p, hint: p && !key ? "It is never shown again, but you can copy it. Leave it empty to add only the name." : "It is never shown again, but you can copy it.", after: fillIn },
    { name: "At", label: "Who gets it", options: options(all), value: String(at) },
    { name: "Public", type: "checkbox", label: "This is not a secret", hint: "For example a port or a public address." },
  ], "Save", async (v) => {
    const o = all[+v.At], k = key || v.Key.trim();
    await store(p, o, k, v.Value && { Value: v.Value, Public: v.Public });
    return v.Value ? saved(o.q) : "Name added. It still needs a value";
  }, link("Build it from other secrets", async () => templateForm(null, p, service, key || $("f-Key").value.trim())));
}
function changeSecret(s, p) {
  if (p.template) return templateForm({ key: s.key, place: p });
  const q = query(p, s.key);
  form("Change " + s.key, [el("p", { class: "muted" }, where(p)), { name: "Value", label: "New value", type: "password", code: true, required: true, hint: "To change it in every place at once, use Replace everywhere." },
    p.scope !== "team" && { name: "Public", type: "checkbox", label: "This is not a secret", checked: p.public },
    p.scope === "team" && s.exposed && { name: "Rotated", type: "checkbox", label: "This is a new key, and the old one is switched off at the provider" }], "Save",
  async (v) => { await call("set", { ...q, Note: p.note, Public: !!v.Public, Rotated: !!v.Rotated, Value: v.Value }); return saved(q); });
}

// ---- templates

const PART = /\$\{([A-Za-z_][A-Za-z0-9_]*)(\|url)?\}/g;
const partsOf = (t) => [...new Set([...t.matchAll(PART)].map((m) => m[1]))];
// pretty shows a template with its parts as chips. show maps a name to a node.
function pretty(t, show) {
  const out = []; let at = 0;
  for (const m of t.matchAll(PART)) { out.push(t.slice(at, m.index), show(m[1])); at = m.index + m[0].length; }
  return [...out, t.slice(at)];
}
const formula = (t) => el("div", { class: "formula" }, pretty(t, (n) => el("span", { class: "part" }, n)));
// reach finds the value that a template in place q would use for a name.
function reach(q, name) {
  const s = st.secrets.find((x) => x.key === name); if (!s) return null;
  const mine = (p) => p.scope === "team" ? p.dir === q.Dir && p.env === (q.Env || "") : p.scope === "global" ? q.Scope !== "team" : q.Scope === "project" && p.title === titleOf(q) && !p.env && (!p.service || p.service === q.Service);
  return s.places.find(mine) || null;
}
const titleOf = (q) => q.Name || (st.projects.find((p) => p.dir === q.Dir) || {}).name;
const patterns = [["", "Empty"], ["postgres://${DB_USER}:${DB_PASSWORD|url}@${DB_HOST}:5432/${DB_NAME}", "Postgres address"], ["mysql://${DB_USER}:${DB_PASSWORD|url}@${DB_HOST}:3306/${DB_NAME}", "MySQL address"], ["redis://:${REDIS_PASSWORD|url}@${REDIS_HOST}:6379/0", "Redis address"], ["mongodb+srv://${MONGO_USER}:${MONGO_PASSWORD|url}@${MONGO_HOST}/${MONGO_DB}", "MongoDB address"], ["Bearer ${API_TOKEN}", "Authorization header"]];

function templateForm(old, p, service, key) {
  const all = p ? placesOf(p, service) : everywhere();
  const spot = (i) => old ? query(old.place, old.key) : all[+i.At.value].q;
  const chips = el("div", { class: "chips" }), view = el("div", { class: "formula big" }), warn = el("div", { class: "hint warn" });
  const update = (i) => {
    const q = spot(i), t = i.Tpl.value, k = old ? old.key : i.Key.value.trim();
    chips.replaceChildren(...st.secrets.filter((s) => s.key !== k && reach(q, s.key)).slice(0, 40).map((s) => link("+ " + s.key, async () => {
      const a = i.Tpl.selectionStart, enc = i.Tpl.value.slice(0, a).includes("://") && /PASS|SECRET|TOKEN/.test(s.key);
      i.Tpl.setRangeText("${" + s.key + (enc ? "|url" : "") + "}", a, i.Tpl.selectionEnd, "end"); i.Tpl.focus(); update(i);
    }, "", "Put in " + s.key)));
    const missing = partsOf(t).filter((n) => !reach(q, n));
    view.replaceChildren(...(t ? pretty(t, (n) => { const x = reach(q, n); return el("span", { class: "part " + (x ? "" : "gone"), title: n }, x ? (x.public ? x.mask : DOTS) : n + "?"); }) : [el("span", { class: "muted" }, "The result appears here, with secrets as dots.")]));
    warn.textContent = missing.length ? missing.join(", ") + (missing.length === 1 ? " has" : " have") + " no value for this place yet. Add " + (missing.length === 1 ? "it" : "them") + ", or this will not work." : "";
  };
  form(old ? "Change " + old.key : "New template", [
    el("p", { class: "muted" }, old ? where(old.place) : "One value made from others. When a part changes, this one follows."),
    !old && { name: "Key", label: "Name", value: key || "", required: true, code: true, placeholder: "DATABASE_URL", input: update },
    !old && { name: "At", label: "Who gets it", options: options(all), change: update },
    !old && { name: "Like", label: "Start from", options: patterns, change: (i) => { if (i.Like.value) { i.Tpl.value = i.Like.value; update(i); } } },
    { name: "Tpl", label: "Template", area: true, required: true, value: old ? old.place.template : "", placeholder: "postgres://${DB_USER}:${DB_PASSWORD|url}@localhost/shop", hint: "Press a secret below to put it in. |url makes a password safe inside an address.", input: update, after: () => chips },
    el("h4", {}, "Result"), view, warn], "Save", async (v) => {
    const body = { Value: v.Tpl.trim(), Template: true };
    if (old) { const q = query(old.place, old.key); await call("set", { ...q, ...body }); return saved(q); }
    const o = all[+v.At]; await store(p, o, v.Key.trim(), body); return saved(o.q);
  });
}
function drawTemplates() {
  const mine = st.secrets.flatMap((s) => s.places.filter((p) => p.template).map((p) => ({ s, p })));
  const row = (key, sub, tpl, problem, ...actions) => el("div", { class: "tpl" }, el("div", { class: "tplhead" }, el("div", {}, el("div", { class: "name" }, key), el("div", { class: "sub" }, sub)), problem && tag(problem, "bad"), el("div", { class: "actions" }, actions)), formula(tpl));
  return [head("One value made from others", "Templates", "Write the pattern once. When a password changes, every address that contains it follows.", btn("New template", () => templateForm(), "main")),
    !mine.length && !st.formulas.length && el("div", { class: "empty" }, el("p", {}, "No templates yet. A database address is a good first one:"), el("div", { class: "formula" }, pretty("postgres://${DB_USER}:${DB_PASSWORD}@localhost/shop", (n) => el("span", { class: "part" }, n))), btn("New template", () => templateForm(), "main")),
    mine.map(({ s, p }) => {
      const q = query(p, s.key), gone = partsOf(p.template).filter((n) => !reach({ ...q, Dir: p.dir, Name: p.title }, n));
      return row(s.key, where(p) + " · " + uses(s), p.template, gone.length > 0 && "Needs " + gone.join(", "), p.read && link("Copy", async () => copy((await call("reveal", q)).value), "", "Copy " + s.key), p.edit && link("Change", async () => templateForm({ key: s.key, place: p }), "", "Change " + s.key),
        p.edit && link("Delete", async () => sure("Delete " + s.key + "?", where(p) + ". The secrets it is made of stay.", "Delete", async () => { await call("remove", q); return "Deleted"; }), "danger", "Delete " + s.key));
    }),
    st.formulas.length > 0 && [el("h2", {}, "Written in a project's code"), el("p", { class: "muted small" }, "These are in onceenv.toml, so everyone who has the code has them. Change them in that file."), st.formulas.map((f) => row(f.key, f.title + (f.service ? " / " + f.service : ""), f.template, f.error && sentence(f.error), link("Open project", () => openProject(f.dir, f.service))))]];
}

// ---- secrets

function status(s) {
  return [s.exposed && tag("Replace it at the provider", "bad"), st.rotations.some((r) => r.key === s.key) && tag("Being replaced", "warn"), s.values > 1 && tag(s.values + " different values"),
    s.places.some((p) => p.template) && tag("Built from others")].filter(Boolean);
}
function uses(s) {
  const a = [s.projects.length && plural(s.projects.length, "project"), s.clusters.length && plural(s.clusters.length, "cluster")].filter(Boolean);
  return a.length ? a.join(", ") : "Not used in any project yet";
}
const notices = () => [st.rotations.map(rotationNote), st.secrets.length >= 3 && !st.backup && note("warn", ["There is no backup yet. If this computer is lost, so are your secrets."], btn("Back up", backup))];
function rows() {
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  const hit = st.secrets.filter((s) => words.every((w) => (s.key + " " + s.provider + " " + s.projects.join(" ") + " " + s.places.map((p) => p.note + " " + where(p)).join(" ")).toLowerCase().includes(w)));
  return list(hit.map((s) => {
    const read = s.places.filter((p) => p.read);
    return el("div", { class: "item" }, el("button", { type: "button", class: "open", onclick: () => panel(s.key) }, el("div", { class: "name" }, s.key), el("div", { class: "sub" }, uses(s))),
      el("span", { class: "dots", "aria-hidden": "true" }, DOTS), status(s), read.length > 0 && (read.length === 1 || s.values === 1) ? link("Copy", async () => copy((await call("reveal", query(read[0], s.key))).value), "", "Copy " + s.key) : null);
  }), st.secrets.length ? "Nothing with that name." : "No secrets yet.");
}
function drawSecrets() {
  const box = el("div", {}, rows());
  return [head("Across all projects", "All secrets", "Find a secret, see where it is used, and replace it everywhere at once.", btn("Add a secret", () => secretForm(), "main")), notices(),
  st.secrets.length > 5 && el("input", { id: "search", class: "search", type: "search", placeholder: "Search", "aria-label": "Search secrets", value: search, oninput: (e) => { search = e.target.value; box.replaceChildren(rows()); } }), box];
}
function panel(key) {
  const s = st.secrets.find((x) => x.key === key);
  if (!s) return shut();
  const free = st.projects.filter((p) => !p.error && !s.projects.includes(p.name));
  const can = s.places.filter((p) => p.read && !p.template);
  show(el("div", {}, el("p", { class: "eyebrow" }, s.provider || "Secret"), el("h3", { class: "mono" }, s.key), el("p", {}, status(s)),
    el("h4", {}, s.values > 1 ? s.values + " different values" : "Value"),
    s.places.length ? s.places.map((p) => {
      const q = query(p, key), v = !p.template && el("div", { class: "value" }, p.mask);
      return el("div", { class: "place" }, el("b", {}, where(p)), el("div", { class: "muted small" }, [p.by && "by " + p.by, "changed " + date(p.changed), p.clusters && "goes to " + p.clusters.join(", "), p.note].filter(Boolean).join(" · ")), v, p.template && formula(p.template),
        el("div", {}, p.read ? [link("Copy", async () => copy((await call("reveal", q)).value))] : el("span", { class: "muted small" }, "You may not read this one. "),
        p.edit && link("Change", async () => changeSecret(s, p)),
        p.edit && p.read && p.old && link("Undo", async () => sure("Undo the last change?", where(p) + (p.scope === "team" ? " gets version " + p.old[0].version + " back. " : " gets its earlier value back. ") + "You can undo this again.", "Undo", async () => { await call("undo", q); return "The earlier value is back"; })),
        p.edit && link("Delete", async () => sure("Delete " + key + "?", where(p) + ". Apps that need it will not start without another value. It cannot be undone.", "Delete", async () => { await call("remove", q); return "Deleted"; }), "danger")));
    }) : el("p", { class: "muted" }, "No value yet."),
    el("h4", {}, "Where it is used"), s.projects.length ? el("div", { class: "chips" }, s.projects.map((n) => tag(n)), s.clusters.map((n) => tag("cluster " + n))) : el("p", { class: "muted" }, "Not used in any project yet."),
    free.length > 0 && link("Use it in another project", async () => form("Use " + key + " in", [{ name: "Dir", label: "Project", options: free.map((p) => [p.dir, p.name]) }, el("p", { class: "muted" }, "This adds its name to that project's onceenv.toml. The value stays here.")], "Use it there", async (v) => { await call("declare", { Dir: v.Dir, Names: [key] }); return "Done. onceenv run gives it to that project now"; })),
    link("Set another value for one place", async () => secretForm(key)),
    el("div", { class: "row" }, s.places.some((p) => p.scope === "global") && el("span", { class: "left" }, btn("Send to a person", async () => sendForm(key))), btn("Close", shut), can.length > 0 && btn("Replace everywhere", async () => replace(s), "main"))), true);
}
function sendForm(key) {
  if (!st.contacts.length) return addPerson("First add the person");
  form("Send " + key, [{ name: "To", label: "To", options: st.contacts.map((c) => [c.name, c.name]) }, el("p", { class: "muted" }, "They can read, keep and pass on this value. To work on a project together, open the project and choose Who has access.")], "Encrypt",
    async (v) => { const r = await call("share", { To: v.To, Keys: [key] }); return done("Ready to send", el("p", {}, "Only " + v.To + " can open this text, so any chat will do. They save it to a file and run ", el("code", {}, "onceenv receive FILE"), "."), el("textarea", { readOnly: true, value: r.text, "aria-label": "Encrypted text" }), btn("Copy", () => copy(r.text, "Copied"))); });
}
function backup() {
  form("Back up your vault", [el("p", { class: "muted" }, "This writes one encrypted file to your home folder. Keep it on another disk, and keep the passphrase somewhere else. Nobody can open it without that."),
    { name: "A", label: "New passphrase", type: "password", required: true, hint: "At least 8 characters." }, { name: "B", label: "The same again", type: "password", required: true }], "Write backup", async (v) => {
    if (v.A !== v.B) throw new Error("The two passphrases differ");
    const r = await call("backup", { Passphrase: v.A }); return done("Backed up", el("p", {}, el("code", {}, r.file)), el("p", { class: "muted" }, "To get it back: ", el("code", {}, "onceenv restore FILE")));
  });
}

// ---- starter sets

function starters(p, service) {
  show(el("div", {}, el("h3", {}, "Starter sets"), el("p", { class: "muted" }, "The names that well-known services need, ready to fill in."),
    el("div", { class: "cards" }, st.templates.map((t) => el("button", { type: "button", class: "card", onclick: () => starter(t, p, service) }, el("b", {}, t.title), el("span", { class: "small" }, plural(t.needs.length, "secret"))))), el("div", { class: "row" }, btn("Cancel", shut))));
}
function starter(t, p, service) {
  const all = p ? placesOf(p, service) : everywhere(), have = (k) => st.secrets.find((s) => s.key === k && s.places.some((p) => p.scope === "global"));
  form(t.title, [t.page && el("p", {}, link("Open " + t.title + " to make a key", () => call("page", { ID: t.id }))),
    { name: "At", label: "Who gets it", options: options(all) },
    t.needs.map((n, i) => n.template ? el("p", { class: "muted small" }, el("code", {}, n.key), " is built from these: ", el("code", {}, n.template)) :
      { name: "v" + i, label: n.key, type: n.default ? "text" : "password", code: true, value: n.default, hint: [n.about, n.optional && "Can stay empty.", have(n.key) && "You have one already. Empty keeps it."].filter(Boolean).join(" ") })], "Save",
  async (v) => {
    const o = all[+v.At], q = o.q;
    if (!t.needs.some((n, i) => v["v" + i])) throw new Error("Fill in at least one");
    // The project first: if that does not work, nothing is stored for it.
    if (p || q.Dir) await call("declare", { Dir: p ? p.dir : q.Dir, Env: p ? p.env : q.Env, Service: o.decl, Names: [t.id] });
    for (const [i, n] of t.needs.entries()) if (v["v" + i]) await call("set", { ...q, Key: n.key, Value: v["v" + i], Public: !!n.default });
    if (q.Scope === "global") for (const n of t.needs) if (n.template) await call("set", { ...q, Key: n.key, Value: n.template, Template: true });
    return saved(q);
  });
}

// ---- replace everywhere

function replace(s) {
  const open = st.rotations.find((r) => r.key === s.key);
  if (open) return rotation(open.id);
  const from = s.places.filter((p) => p.read && !p.template);
  const err = el("div", { class: "note bad", hidden: true, role: "alert" });
  form("Get a new key", [
    s.values > 1 && from.length > 1 && { name: "From", label: "Which value do you want to replace?", options: from.map((p, i) => [String(i), where(p) + (p.public ? ": " + p.mask : "")]) },
    s.provider ? el("p", {}, btn("Open " + s.provider, () => call("page", { Key: s.key })), " Make a new key there and paste it here.") : { name: "Gen", label: "New value", options: [["", "I type it"], ["password", "Make a random password"], ["hex", "Make a random hex key"], ["base64", "Make a random base64 key"]],
      hint: "Change it in the service that checks it too, such as your database. After a new signing key, people may have to log in again. With a new encryption key, old data may become unreadable.", change: (i) => { const h = i.Gen.value !== ""; i.New.closest("label").hidden = h; i.New.required = !h; } },
    { name: "New", label: s.provider ? "New key" : "Type or paste it", type: "password", code: true, required: true },
    el("p", { class: "muted" }, "Keep the old key on for now. Nothing changes before you have seen the list of places."), err], "Next", async (v) => {
    const q = query(from[+v.From || 0], s.key);
    const New = v.Gen ? (await call("generate", { Kind: v.Gen })).value : v.New;
    choose(s.key, q, New, (await call("places", q)).places);
  });
}
function choose(key, q, New, places) {
  const same = places.filter((p) => p.same && !p.problem), other = places.filter((p) => !p.same && !p.problem), blocked = places.filter((p) => p.problem);
  const boxes = new Map(), firsts = new Map();
  const go = el("button", { type: "button", class: "btn main" });
  const err = el("div", { class: "note bad", hidden: true, role: "alert" });
  const count = () => { const n = [...boxes.values()].filter((b) => b.checked).length; go.textContent = "Replace in " + plural(n, "place"); go.disabled = !n; };
  const row = (p) => {
    const b = el("input", { type: "checkbox", checked: !p.by, onchange: count }); boxes.set(p, b);
    let f = null;
    if (p.clusters && p.clusters.length > 1) {
      f = el("select", { "aria-label": "Which cluster goes first" }, p.clusters.map((c) => el("option", { value: c }, "First " + c + ", then the others")), el("option", { value: "", selected: !p.prod }, "All clusters at once")); firsts.set(p, f);
    }
    return el("div", { class: "place" }, el("label", { class: "check" }, b, el("span", {}, p.name, p.prod && [" ", tag("production", "bad")], p.clusters && el("span", { class: "hint" }, "Goes to " + p.clusters.join(", ")), p.readers > 0 && el("span", { class: "hint" }, (p.readers === 1 ? "1 other person" : p.readers + " other people") + " will be able to read the new value"), p.by && el("span", { class: "hint warn" }, p.by + " put the value there, not you. Tick this only if you want to give them the new one."))), f);
  };
  go.addEventListener("click", async () => {
    go.disabled = true; err.hidden = true;
    try {
      const Steps = [...boxes].filter(([, b]) => b.checked).map(([p]) => ({ ...p.step, first: firsts.has(p) ? firsts.get(p).value : "" }));
      const r = await call("rotate-start", { ...q, New, Steps });
      await refresh(); rotation(r.id);
    } catch (x) { err.textContent = sentence(x.message); err.hidden = false; go.disabled = false; }
  });
  show(el("div", {}, el("h3", {}, "Where should it change?"), el("p", { class: "muted" }, "These places have the value you are replacing."), same.map(row),
    other.length > 0 && [el("h4", {}, "Left as they are, because their value differs"), other.map((p) => el("div", { class: "muted small" }, p.name))],
    blocked.length > 0 && [el("h4", {}, "Cannot be changed or checked from here"), blocked.map((p) => el("div", { class: "small" }, p.name + ": " + p.problem))], err,
    el("div", { class: "row" }, btn("Cancel", shut), go)));
  count();
}
const phase = (r) => r.busy ? "busy" : !r.undone && r.steps.some((s) => s.state === "first") ? "first" : r.left ? "left" : "done";
function rotationNote(r) {
  const ok = r.steps.length - r.left, p = phase(r);
  const text = p === "busy" ? "Working. You can close this window: it goes on." : p === "first" ? "The first cluster has it. Check your app, then go on." : p === "left" ? `${ok} of ${r.steps.length} done. Keep the old key on.` : "Everything has the new value. The old key can be switched off.";
  return note(p === "left" ? "warn" : "", [el("b", {}, (r.undone ? "Putting back " : "Replacing ") + r.key), el("br"), text], btn(p === "busy" ? "Look" : "Go on", () => rotation(r.id), p === "busy" ? "" : "main"));
}
function rotation(id) {
  const r = st.rotations.find((x) => x.id === id);
  if (!r) { if (seen === id) show(done("The old value is back", el("p", {}, "Restart apps that took the new one."))); return; }
  const act = (Action) => async () => { await call("rotate", { ID: id, Action }); await refresh(); if (Action === "done") { shut(); toast("Finished. The old value is forgotten"); } else rotation(id); };
  const p = phase(r), n = r.steps.length, ok = n - r.left;
  const silent = [...new Set(r.steps.flatMap((s) => Object.entries(s.clusters || {}).filter(([, w]) => w).map(([c]) => c)))];
  const words = { waiting: ["Waiting", ""], first: ["First cluster has it", "warn"], sent: ["Sent", "warn"], done: ["Delivered", "good"], failed: ["Failed", "bad"] };
  const files = [...new Set(r.steps.filter((s) => s.scope === "team" && s.detail.startsWith("Commit")).map((s) => s.detail.replace(/^Commit (\S+),.*/, "$1") + " in " + base(s.dir)))];
  const title = { busy: r.undone ? "Putting it back…" : "Replacing…", first: "Check your app", left: r.undone ? "Not back everywhere yet" : "Keep the old key on", done: "Delivered. Restart your apps." }[p];
  const text = {
    busy: "You can close this window. The work goes on, and nothing is lost.", first: "The first cluster has the new value. If its app works, go on with the others.",
    left: silent.length ? `${ok} of ${n} done. ${silent.join(", ")} did not confirm it. A cluster that was off gets the new value when it is back.` : `${ok} of ${n} done. The reasons are in the list.`, done: "A running program keeps the value it started with, so restart what uses it. Then switch the old key off.",
  }[p];
  show(el("div", {}, el("p", { class: "eyebrow mono" }, r.key), el("h3", {}, p === "busy" && el("span", { class: "spin" }), title), el("p", { class: "muted" }, text),
    el("ul", { class: "steps" }, r.steps.map((s) => el("li", {}, el("div", {}, s.name, (s.detail || s.clusters) && el("div", { class: "muted small" }, [s.detail && !s.detail.startsWith("Commit") ? sentence(s.detail) : "", ...Object.entries(s.clusters || {}).map(([c, w]) => c + ": " + (w || "has it"))].filter(Boolean).join(" · "))), tag(...(p === "busy" && s.state === "sent" ? ["Asking clusters", ""] : words[s.state]))))),
    p === "done" && files.length > 0 && note("", ["Commit these, so that your team gets the new value: ", el("code", {}, files.join(", "))]),
    el("div", { class: "row" }, p !== "busy" && !r.undone && el("span", { class: "left" }, link(p === "done" ? "Undo" : "Undo in all", act("undo"), "danger")),
      btn(p === "done" ? "Later" : "Close", shut), p === "first" && btn("Continue", act("continue"), "main"), p === "left" && btn("Check again", act("check"), "main"),
      p === "done" && [r.provider && btn("Open " + r.provider, () => call("page", { Key: r.key })), btn("I switched it off", act("done"), "main")])));
  seen = id;
}

// ---- projects

const sources = { "service override": "Only this folder", "project override": "This project", team: "Team", global: "Every project", default: "Default", template: "Template", "broker (use only)": "Through the broker" };
const used = (x) => x.used && !x.used.startsWith("0001") ? new Date(x.used).getTime() : 0;
const short = (p) => { const a = p.split(/[\\/]/).filter(Boolean); return a.length > 3 ? "…/" + a.slice(-3).join("/") : p; };
async function openProject(d, service) { tab = "projects"; dir = d; env = ""; svc = service || ""; part = "secrets"; await refresh(); window.scrollTo(0, 0); }
async function goHome() { tab = "projects"; dir = env = svc = ""; st.project = null; await refresh(); }

function drawHome() {
  const all = [...st.projects].sort((a, b) => used(b) - used(a) || a.name.localeCompare(b.name));
  return [head("Pick up where you left off", "Projects", null, btn("Add project", folder, "main")), notices(),
    el("div", { class: "cards projects" }, all.map((x) => {
      const n = x.envs.reduce((a, e) => a + e.missing, 0), bad = x.error || x.envs.some((e) => e.error);
      return el("button", { type: "button", class: "card", onclick: run(() => openProject(x.dir)) }, el("div", { class: "cardhead" }, el("b", {}, x.name), bad ? tag("Problem", "bad") : n ? tag(n + " missing", "warn") : tag("Ready", "good")),
        el("span", { class: "path", title: x.dir }, short(x.dir)),
        el("span", { class: "small" }, [x.count !== undefined && plural(x.count, "secret"), x.services > 0 && plural(x.services, "folder"), x.envs.length > 1 && plural(x.envs.length, "environment"), used(x) && "used " + ago(x.used)].filter(Boolean).join(" · ")));
    }), el("button", { type: "button", class: "card add", onclick: run(folder) }, el("b", {}, "+ Add project"), el("span", { class: "small" }, "Choose its folder. onceenv finds the .env files in it, nested ones too.")))];
}

// tree is the list of folders of a monorepo, nested as on disk.
function tree(p) {
  if (p.scopes.length < 2) return null;
  const bad = (x) => x.rows.filter((r) => r.own && (r.error || (r.source === "missing" && !r.optional))).length;
  const item = (x, label, depth) => el("button", { type: "button", class: "node d" + Math.min(depth, 4), "aria-current": svc === x.service ? "true" : null, title: x.path || null, onclick: () => { svc = x.service; draw(); } }, el("span", {}, label), bad(x) ? el("span", { class: "count bad", title: "Missing" }, String(bad(x))) : el("span", { class: "count" }, String(x.rows.filter((r) => r.own).length)));
  const out = [item(p.scopes[0], "Whole project", 0)], open = new Set();
  const parts = p.scopes.slice(1).sort((a, b) => (a.path || a.service).localeCompare(b.path || b.service));
  const real = new Set(parts.map((x) => x.path));
  for (const x of parts) {
    const seg = (x.path || x.service).split("/");
    for (let i = 1; i < seg.length; i++) {
      const up = seg.slice(0, i).join("/");
      if (!open.has(up) && !real.has(up)) out.push(el("div", { class: "group d" + Math.min(i - 1, 4) }, seg[i - 1] + "/"));
      open.add(up);
    }
    out.push(item(x, seg[seg.length - 1], seg.length - 1));
  }
  return el("nav", { class: "tree", "aria-label": "Folders" }, out, !p.env && link("+ Add folder", async () => addFolder(p)));
}
const addFolder = (p) => form("Add a folder of " + p.title, [{ name: "Path", label: "Folder", required: true, code: true, placeholder: "apps/web", hint: "Inside the project. It gets the secrets of the whole project, plus its own." }], "Add", async (v) => {
  const Path = v.Path.trim().replace(/^\.?\/+|\/+$/g, ""), Name = [Path.split("/").pop(), Path].map((x) => x.replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "")).find((n) => n && !p.scopes.some((s) => s.service === n)) || "";
  await call("service-add", { Dir: p.dir, Name, Path }); svc = Name; return "Folder added";
});

function secretRow(p, r) {
  const s = st.secrets.find((x) => x.key === r.key), lacks = r.source === "missing";
  const state = r.error ? tag("Problem", "bad") : r.waits ? tag("Not allowed yet", "warn") : lacks ? tag(r.optional ? "Optional" : "Missing", r.optional ? "" : "bad") : tag(sources[r.source] || r.source, r.source === "global" ? "" : "plain");
  const change = () => {
    const at = placesOf(p, svc).find((o) => o.src === r.source);
    const place = r.built && s && at && s.places.find((x) => x.template && x.scope === at.q.Scope && (x.service || "") === (at.q.Service || "") && (x.scope === "global" || x.title === p.title && x.env === p.env));
    return place ? templateForm({ key: r.key, place }) : secretForm(r.key, p, svc, r.source);
  };
  const text = [el("div", { class: "name" }, r.name), (r.error || r.key !== r.name) && el("div", { class: "sub" }, r.error ? sentence(r.error) : "from " + r.key)];
  const ok = !lacks && !r.error && !r.waits && r.source !== "broker (use only)";
  return el("div", { class: "item" }, s ? el("button", { type: "button", class: "open", onclick: () => panel(r.key) }, text) : el("div", {}, text),
    ok && (r.template ? el("span", { class: "dots", title: r.template }, "from " + partsOf(r.template).length + " parts") : el("span", { class: "dots", "aria-label": "Hidden" }, DOTS)), state,
    ok && link("Copy", async () => copy((await call("value", { Dir: p.dir, Env: p.env, Service: svc, Key: r.name })).value), "", "Copy " + r.name),
    r.source === "template" ? link("Template", async () => { tab = "templates"; draw(); }, "", "Show the template of " + r.name) : r.source !== "broker (use only)" && link(lacks ? "Set value" : "Change", async () => change(), "", (lacks ? "Set " : "Change ") + r.name));
}
function drawProject() {
  const p = st.project, back = el("p", { class: "crumb" }, link("← Projects", goHome));
  if (!p) return [back, head(null, base(dir), el("span", { class: "path" }, dir)), note("bad", sentence(st.projectError || "This project cannot be read"))];
  const known = st.projects.find((x) => x.dir === dir), scope = p.scopes.find((x) => x.service === svc) || p.scopes[0], people = part === "people";
  const out = [back, head(null, p.title, el("span", { class: "path", title: p.dir }, short(p.dir)), !people && [!p.env && btn("Import .env", async () => found(await call("scan", { Dir: dir }))), btn("Starter sets", () => starters(p, svc)), btn("Add a secret", () => secretForm(null, p, svc), "main")], people && btn("Add person", () => addPerson(), "main")),
    el("div", { class: "bar" }, el("div", { class: "seg", role: "group", "aria-label": "Part" }, [["secrets", "Secrets"], ["people", "Who has access"]].map(([k, t]) => el("button", { type: "button", "aria-pressed": String(part === k), onclick: () => { part = k; draw(); } }, t))),
      known && known.envs.length > 1 && el("div", { class: "seg", role: "group", "aria-label": "Environment" }, known.envs.map((e) => el("button", { type: "button", class: e.prod && "prod", "aria-pressed": String(e.env === env), onclick: run(async () => { env = e.env; await refresh(); }) }, e.env || "Development"))))];
  if (p.teamError) out.push(note("bad", sentence(p.teamError), p.untrustedOwner && btn("Confirm the owner", () => trust(p))));
  if (people) return [...out, drawTeam(p)];
  const all = p.scopes.flatMap((s) => s.rows), pending = [...new Set(all.filter((r) => r.pending).map((r) => r.key))];
  if (pending.length) out.push(note("warn", ["The code in this folder asks for ", el("code", {}, pending.join(", ")), ". Allow it only if you trust this code."], btn("Allow", async () => { await call("allow", { Dir: dir, Env: env, Keys: pending }); await refresh(); toast("Allowed"); })));
  const missing = [...new Set(scope.rows.filter((r) => r.source === "missing" && !r.optional).map((r) => r.key))];
  if (missing.length > 1) out.push(note("bad", [el("b", {}, missing.length + " secrets are missing. "), "Your app may not start."], btn("Set values", () => fill(p, missing), "main")));
  const order = (r) => (r.source === "missing" && !r.optional) || r.error ? 0 : r.waits ? 1 : 2, sorted = (rows) => rows.sort((a, b) => order(a) - order(b)).map((r) => secretRow(p, r));
  const own = scope.rows.filter((r) => r.own), rest = scope.rows.filter((r) => !r.own), where = scope.path || scope.service;
  out.push(el("div", { class: p.scopes.length > 1 ? "split" : "" }, tree(p), el("div", { class: "pane" },
    svc && el("h2", { class: "mono" }, where + "/"),
    list(sorted(own), svc ? "Nothing of its own yet. It gets what the whole project has." : el("div", {}, el("p", {}, "No secrets yet."), btn("Add a secret", () => secretForm(null, p, svc), "main"))),
    rest.length > 0 && [el("h4", {}, "Also gets, from the whole project"), list(sorted(rest))],
    el("p", { class: "muted small" }, "Start your app in ", el("code", {}, svc ? where : p.title), " with ", el("code", {}, "onceenv run" + (env ? " --env " + env : "") + " -- <command>")))));
  return out;
}
const drawProjects = () => dir ? drawProject() : drawHome();
function fill(p, keys) {
  const all = placesOf(p, svc);
  form("Set values", [{ name: "At", label: "Who gets them", options: options(all) }, keys.map((k, i) => ({ name: "v" + i, label: k, type: "password", code: true, hint: "Empty: later." }))], "Save", async (v) => {
    const o = all[+v.At]; let n = 0;
    for (const [i, k] of keys.entries()) if (v["v" + i]) { await call("set", { ...o.q, Key: k, Value: v["v" + i] }); n++; }
    if (!n) throw new Error("Fill in at least one");
    await call("allow", { Dir: p.dir, Env: p.env, Keys: keys.filter((_, i) => v["v" + i]) });
    return saved(o.q);
  });
}
async function folder() {
  let r = await call("folder");
  if (r.type) return form("Choose a folder", [{ name: "Dir", label: "Full path of your project", required: true, code: true, placeholder: "/home/you/code/shop" }], "Look", async (v) => found(await call("folder", { Dir: v.Dir.trim() })));
  if (!r.cancelled) found(r);
}
function found(r) {
  const good = r.files.filter((f) => !f.error && f.keys.length);
  const parts = new Set(r.files.filter((f) => f.new).map((f) => f.service)).size;
  if (r.known && !r.files.length) return form("No .env file here", [el("p", {}, "onceenv looked in " + r.name + " and in the folders inside it.")], "OK", async () => "");
  form(r.files.length ? "Import .env" : "Add this project", [el("p", { class: "muted mono small" }, r.dir),
    parts > 0 && note("", ["Found ", el("b", {}, plural(parts, "folder")), " with " + (parts === 1 ? "its own .env file. It keeps its" : "their own .env files. Each keeps its") + " own secrets."]),
    !r.known && { name: "Name", label: "Project name", value: r.name, required: true },
    r.files.map((f, i) => f.error ? note("bad", f.file + ": " + f.error + ". Nothing is imported from it.") : { name: "f" + i, type: "checkbox", checked: f.keys.length > 0 && !f.env, label: f.file + ": " + plural(f.keys.length, "name"), hint: (f.env ? "For " + f.env + ", so not together with the others. " : "") + f.keys.join(", ") }),
    !r.files.length && el("p", {}, "No .env file here. You can add the project and its secrets one by one, or choose another folder."),
    good.length > 0 && { name: "Delete", type: "checkbox", label: "Delete these files afterwards", hint: "They hold your secrets in plain text. onceenv first checks that it can read every value back." }],
  good.length ? "Import" : "Add project", async (v) => {
    const Files = r.files.filter((f, i) => v["f" + i]).map((f) => f.file);
    const x = await call("import", { Dir: r.dir, Name: v.Name || "", Files, Delete: !!v.Delete });
    dir = x.dir; env = svc = ""; part = "secrets"; tab = "projects"; started = true;
    return x.count ? plural(x.count, "secret") + " imported" : "Project added";
  }, !r.known && btn("Choose another folder", folder));
}

// ---- people

const roles = [["view", "Read", "Gets the values, and can copy them"], ["edit", "Read and change", "Can also set new values"], ["manage", "Manage", "Can also add and remove people"], ["use", "Use only", "Never gets the value. Needs the broker"]];
const roleName = (r) => r === "owner" ? "Owner" : (roles.find((x) => x[0] === r) || [r, r])[1];
const grantText = (g) => roleName(g.role) + (g.keys && g.keys.join() !== "*" ? ": " + g.keys.join(", ") : "") + (g.methods ? ", " + g.methods.join("/") : "") + (g.paths ? ", " + g.paths.join(" ") : "") + (g.rpm ? ", " + g.rpm + " a minute" : "") + (g.expires ? ", until " + new Date(g.expires).toLocaleString() : "");
const teamSaved = () => env ? "Saved" : "Saved. Commit onceenv.team.json";
function addPerson(title) {
  const p = tab === "projects" && st.project, can = p && p.team && p.team.canManage;
  form(title || "Add person", [
    { name: "Text", label: "Their identity text", area: true, required: true, hint: "They copy it under People, or with: onceenv id" }, { name: "Name", label: "Name", required: true },
    { name: "Fingerprint", label: "Their code", code: true, required: true, placeholder: "ABCDE-FGHIJ-KLMNO-PQRST-UVWXY", hint: "Ask for it in person or on a call, not in the same chat. Whoever can change that chat could change both." }], "Check and add", async (v) => {
    try { await call("contact-add", v); } catch (e) { throw new Error(/fingerprint/i.test(e.message) ? "The code does not match. Stop and call them." : e.message); }
    if (!can) return "Added. You can now send them secrets";
    await refresh(); memberForm(null, v.Name.trim());
  });
}
function memberForm(m, name) {
  const g = m ? m.grants[0] : { role: "view" }, csv = (a) => (a || []).join(", "), limits = ["Hours", "RPM", "Methods", "Paths"];
  form(m ? "Change access for " + m.name : "Give " + name + " access to " + st.project.title, [
    m && m.grants.length > 1 && note("warn", "Now: " + m.grants.map(grantText).join("; ") + ". Saving replaces all of it, unless you keep it below."),
    { name: "Role", label: "They may", value: g.role, options: roles.map(([r, n, about]) => [r, n + ": " + about]), change: (i) => { for (const n of limits) i[n].closest("label").hidden = i.Role.value !== "use"; i.Keys.closest("label").hidden = i.Role.value === "manage"; } },
    { name: "Keys", label: "Secrets", code: true, value: csv(g.keys) || "*", hint: "* alone means all. STRIPE_* means all that start like that." },
    { name: "Hours", label: "Stop after (hours)", type: "number", hint: g.expires ? "Ends " + new Date(g.expires).toLocaleString() + ". Empty keeps that, 0 removes it." : "Empty for no end." },
    { name: "RPM", label: "Requests a minute", type: "number", value: g.rpm, hint: "Empty for no limit." },
    { name: "Methods", label: "Methods", value: csv(g.methods), placeholder: "GET", hint: "Empty for what the broker rules allow." }, { name: "Paths", label: "Paths", value: csv(g.paths), placeholder: "/v1/customers/**", hint: "Empty for what the broker rules allow." },
    m && { name: "Add", type: "checkbox", label: "Keep the access they have and add this" }], "Save", async (v) => {
    const use = v.Role === "use", who = m ? m.name : name;
    const r = await call("member-set", { Dir: dir, Env: env, Name: who, Role: v.Role, Keys: v.Role === "manage" ? [] : split(v.Keys), Hours: use ? +v.Hours || 0 : 0, Expires: use && v.Hours === "" && g.expires || null,
      RPM: use ? +v.RPM || 0 : 0, Methods: use ? split(v.Methods.toUpperCase()) : [], Paths: use ? split(v.Paths) : [], Add: !!v.Add });
    return exposed(who, r.exposed) || teamSaved();
  });
}
const exposed = (name, keys) => keys && keys.length ? done("Now replace these", el("p", {}, name + " had these values and may still have them. Only new values stop that."), el("div", { class: "chips" }, keys.map((k) => tag(k, "warn"))), el("p", { class: "muted" }, "Open each one under All secrets and press Replace everywhere.")) : null;
const trust = (p) => form("Who owns this team?", [el("p", {}, `The file says the owner is “${p.untrustedOwner}”. Ask them for their code, in person or on a call.`), { name: "Fingerprint", label: "The code they told you", code: true, required: true, placeholder: "ABCDE-FGHIJ-KLMNO-PQRST-UVWXY" }], "Confirm", async (v) => { try { await call("team-trust", { Dir: dir, Env: env, Fingerprint: v.Fingerprint }); } catch (e) { throw new Error(/fingerprint/i.test(e.message) ? "The code does not match. Stop and call them." : e.message); } return "Confirmed"; });
const nameForm = (then) => form("Your name", [{ name: "Name", label: "Name", value: st.me.name, required: true, hint: "Your team sees this." }], "Save", async (v) => { await call("name", { Name: v.Name }); if (then) await then(); return "Saved"; });
async function policyForm(k) {
  const s = k.policy || (await call("policy-suggest", { Key: k.key })).policy || { kind: "http", hosts: [""], header: "Authorization", format: "Bearer {}" };
  form("Broker rules for " + k.key, [
    { name: "Kind", label: "Type", value: s.kind, options: [["http", "HTTPS API"], ["postgres", "Postgres database"]], change: (i) => { for (const n of ["Header", "Format", "Methods", "Paths"]) i[n].closest("label").hidden = i.Kind.value !== "http"; } },
    { name: "Host", label: "Host", value: s.hosts[0], required: true, hint: "The key is never sent anywhere else.", placeholder: "api.stripe.com" },
    { name: "Header", label: "Header", value: s.header || "Authorization" }, { name: "Format", label: "Header value", value: s.format || "Bearer {}", hint: "{} stands for the key." },
    { name: "Methods", label: "Methods", value: (s.methods || []).join(", "), hint: "Empty for all.", placeholder: "GET, POST" },
    { name: "Paths", label: "Paths", area: true, value: (s.paths || []).join("\n"), hint: "Leave out any path that creates or shows keys. * is one part, ** is the rest." },
    { name: "Private", type: "checkbox", checked: s.allow_private, label: "The host is on a private network" }], "Save",
  async (v) => { await call("policy-set", { Dir: dir, Env: env, Key: k.key, Kind: v.Kind, Host: v.Host, Header: v.Header, Format: v.Format, Methods: split(v.Methods.toUpperCase()), Paths: split(v.Paths), Private: v.Private }); return teamSaved(); });
}
function drawPeople() {
  return [head("Who you know", "People", "To give someone a project's secrets, open the project and choose Who has access.", btn("Add person", () => addPerson(), "main")),
    el("h2", {}, "You"), el("div", { class: "place" }, el("b", {}, st.me.name || "No name set"), " ", link("Change", async () => nameForm()), el("p", {}, "Your code: ", el("code", {}, st.me.fingerprint)), el("p", { class: "muted small" }, "Send your identity text in any chat. Say your code in person or on a call."), btn("Copy identity text", () => copy(st.me.text, "Copied"))),
    st.contacts.length > 0 && [el("h2", {}, "People you know"), list(st.contacts.map((c) => el("div", { class: "item" }, el("div", {}, el("b", {}, c.name), el("div", { class: "sub mono" }, c.fingerprint)), link("Remove", async () => { await call("contact-remove", { Name: c.name }); await refresh(); }, "danger", "Remove " + c.name))))]];
}
function drawTeam(p) {
  const t = p.team, out = [];
  if (!p.hasTeam) {
    const create = async () => { await call("team-create", { Dir: dir, Env: env }); await refresh(); toast("Created. Commit onceenv.team.json"); };
    out.push(note("", [el("b", {}, p.title + " is not shared yet. "), "Sharing makes an encrypted file that you commit with the code. No server is needed."], !env && btn("Share " + p.title, st.me.name ? create : async () => nameForm(create))));
  }
  if (t) {
    const gone = t.keys.filter((k) => k.exposed && k.exposed.length);
    if (gone.length) out.push(note("bad", [el("b", {}, "Replace these: "), gone.map((k) => k.key).join(", "), ". Someone who lost access had them."], btn("Go to all secrets", async () => go("all"))));
    out.push(list(t.members.filter((m) => !m.machine).map((m) => el("div", { class: "item" }, el("div", {}, el("b", {}, m.name || "No name"), m.me && el("span", { class: "muted" }, " (you)"), el("div", { class: "sub mono" }, m.fingerprint)), (m.grants || []).map((g) => tag(grantText(g))),
      t.canManage && !m.owner && !m.me && [link("Change", async () => memberForm(m), "", "Change access of " + m.name), link("Remove", async () => sure("Remove " + m.name + "?", "New values are encrypted without them. They keep what they already copied, so replace those keys afterwards.", "Remove", async () => exposed(m.name, (await call("member-remove", { Dir: dir, Env: env, Name: m.name })).exposed) || teamSaved()), "danger", "Remove " + m.name)]))));
  }
  const machines = t ? t.members.filter((m) => m.machine) : [];
  if (machines.length) out.push(el("p", { class: "muted small" }, "Programs and clusters that also read some of these: " + machines.map((m) => m.name).join(", ") + "."));
  const rest = st.contacts.filter((c) => !t || !t.members.some((m) => m.fingerprint === c.fingerprint));
  if (t && t.canManage && rest.length) out.push(el("h2", {}, "You know them, but they have no access here"), list(rest.map((c) => el("div", { class: "item" }, el("div", {}, el("b", {}, c.name), el("div", { class: "sub mono" }, c.fingerprint)), link("Give access", async () => memberForm(null, c.name))))));
  if (!t) return out;
  const box = el("div", {}), adv = el("details", {}, el("summary", {}, "Advanced: the broker"), el("p", { class: "muted" }, "The broker lets people use a key without ever receiving it. It runs on one computer and adds the key to their requests."), t ? [
    el("div", { class: "place" }, t.broker ? [el("div", {}, "Runs at ", el("code", {}, t.broker.addr), ", on the computer of " + t.broker.by + "."), el("p", { class: "muted small" }, "Start it there with ", el("code", {}, "onceenv broker serve"), ".")] : "Not set up.",
      t.canManage && link("Set address", async () => form("Where can your team reach this computer?", [{ name: "Host", label: "Address", required: true, code: true, placeholder: "100.64.1.5:7443", hint: "A VPN or local network address, with a port." }], "Save", async (v) => { await call("broker-set", { Dir: dir, Env: env, Host: v.Host.trim() }); return "Saved. Now run: onceenv broker serve"; }))),
    list(t.keys.map((k) => el("div", { class: "item" }, el("div", {}, el("div", { class: "name" }, k.key), el("div", { class: "sub" }, k.policy ? "May go to " + k.policy.hosts.join(", ") : "The broker may not use it")), t.canManage && link("Rules", () => policyForm(k), "", "Broker rules for " + k.key))), "Nothing shared yet.")] : null, box);
  adv.addEventListener("toggle", async () => {
    if (!adv.open) return;
    const ev = await call("activity").catch(() => []);
    box.replaceChildren(el("h4", {}, "What this computer's broker did"), list(ev.map((e) => el("div", { class: "item" }, el("div", {}, el("code", {}, [e.key, e.method, (e.host || "") + (e.path || "")].filter(Boolean).join(" ")), el("div", { class: "sub" }, (e.member || "Unknown") + ", " + new Date(e.time).toLocaleString())), e.denied ? tag(sentence(e.denied), "bad") : tag(String(e.status)), e.redacted && tag("Key removed from the answer", "warn"))), "No requests yet."));
  });
  out.push(adv);
  return out;
}

// ---- clusters

async function drawClusters() {
  const groups = await call("clusters"), out = [head("Did it arrive?", "Clusters", "New clusters are added in a terminal, with onceenv cluster add. This part is experimental.", btn("Check again", async () => draw(), "main"))];
  for (const g of groups) {
    out.push(el("h2", {}, g.project + (g.env ? ", " + g.env : "")));
    if (g.error) out.push(note("bad", "The hub could not be asked: " + g.error + ". Apps keep the values they have."));
    const cs = (g.clusters || []).sort((a, b) => (a.ok && !a.silent) - (b.ok && !b.silent));
    if (cs.length || !g.error) out.push(list(cs.map((c) => el("div", { class: "item" }, el("div", {}, el("b", {}, c.name), el("div", { class: "sub" }, c.never ? "Never heard from it. Is its agent running?" : c.silent ? `Silent since ${ago(c.heard)}. Its apps keep the old value.` : "Last heard " + ago(c.heard)),
      c.targets.map((t) => el("div", { class: "small" }, tag(t.ok ? "OK" : "Look", t.ok ? "good" : "bad"), " ", el("code", {}, t.namespace + "/" + t.secret), " ", el("span", { class: "muted" }, t.state)))), c.never || c.silent ? tag("Silent", "bad") : c.ok ? tag("Up to date", "good") : tag("Behind", "warn"))), "No clusters here."));
  }
  return out;
}

// ---- frame

function gate() {
  $("top").hidden = true;
  if (st.vault === "none") {
    const own = () => form("Choose a passphrase", [el("p", { class: "muted" }, "You type it whenever onceenv starts. Nobody can recover it, us included."), { name: "A", label: "Passphrase", type: "password", required: true, hint: "At least 8 characters." }, { name: "B", label: "The same again", type: "password", required: true }], "Create my vault",
      async (v) => { if (v.A !== v.B) throw new Error("The two passphrases differ"); await call("create", { Passphrase: v.A }); return ""; });
    return el("div", { class: "hero" }, sky(), el("h1", {}, "Set a secret once. Use it everywhere."), el("p", {}, "Your vault is one encrypted file on this computer. Your system's keychain holds its key."),
      el("div", { class: "actions" }, btn("Create my vault", async () => { try { await call("create"); } catch (e) { toast(sentence(e.message)); return own(); } await refresh(); }, "main big")), el("p", { class: "small" }, link("Use a passphrase instead", own)),
      el("p", { class: "small" }, "This is a preview that no outside expert has checked. Use it with test secrets only."));
  }
  if (st.vault === "locked") {
    const i = el("input", { type: "password", "aria-label": "Passphrase", placeholder: "Passphrase", autocomplete: "current-password" });
    const f = el("form", {}, el("div", { class: "actions" }, i, el("button", { class: "btn main", type: "submit" }, "Unlock")));
    f.addEventListener("submit", async (e) => { e.preventDefault(); try { await call("unlock", { Passphrase: i.value }); await refresh(); } catch (x) { toast(sentence(x.message)); i.select(); } });
    setTimeout(() => i.focus());
    return el("div", { class: "hero" }, sky(), el("h1", {}, "Your vault is locked"), el("p", {}, "Unlock it to continue."), f);
  }
  return el("div", { class: "hero" }, sky(), el("h1", {}, "Set a secret once. Use it everywhere."), el("p", {}, "Choose the folder of a project. onceenv finds its .env files, nested ones too."),
    el("div", { class: "actions" }, btn("Add your first project", folder, "main big"), btn("Start empty", () => { started = true; draw(); }, "big")));
}
const tabs = { projects: ["Projects", drawProjects], templates: ["Templates", drawTemplates], all: ["All secrets", drawSecrets], people: ["People", drawPeople], clusters: ["Clusters", drawClusters] };
async function go(k) { if (k === "projects") return goHome(); tab = k; await draw(); window.scrollTo(0, 0); }
let drawing = 0;
async function draw() {
  if (stopped) return;
  const n = ++drawing;
  if (st.vault !== "open" || (!started && !st.secrets.length && !st.projects.length)) { $("main").replaceChildren(gate()); return; }
  if (tab === "clusters" && !st.clusters) tab = "projects";
  $("top").hidden = false;
  $("tabs").replaceChildren(...Object.entries(tabs).filter(([k]) => k !== "clusters" || st.clusters).map(([k, [label]]) => el("button", { type: "button", "aria-current": tab === k ? "page" : null, onclick: run(() => go(k)) }, label)));
  $("corner").replaceChildren(link(st.backup ? "Backed up " + ago(st.backup) : "Back up", backup));
  if (tab === "clusters") $("main").replaceChildren(head("Did it arrive?", "Clusters"), el("p", { class: "muted" }, el("span", { class: "spin" }), "Asking the hub…"));
  const focus = document.activeElement && document.activeElement.id === "search";
  try {
    const c = await tabs[tab][1]();
    if (n === drawing && !stopped) $("main").replaceChildren(...[c].flat(9).filter(Boolean));
    if (focus && $("search")) { $("search").focus(); $("search").setSelectionRange(search.length, search.length); }
  } catch (e) { if (n === drawing && !stopped) $("main").replaceChildren(note("bad", sentence(e.message))); }
}
document.addEventListener("keydown", (e) => { if (e.key === "/" && !$("dialog").open && $("search") && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { e.preventDefault(); $("search").focus(); } });
// Someone may have changed something in a terminal. Not while a window is open: that would be under their hands.
window.addEventListener("focus", () => { if (st && !stopped && !$("dialog").open && tab !== "clusters") refresh().catch(() => {}); });

async function listen() {
  for (let seq = 0; !stopped;) {
    const r = await call("wait", { Seq: seq });
    if (r.seq === seq) continue;
    seq = r.seq;
    const id = seen;
    await refresh();
    if (id && seen === id) rotation(id);
  }
}
(async () => {
  try {
    const code = location.hash.slice(1);
    if (code) {
      history.replaceState(null, "", "/"); // take the code out of the address bar and history
      const r = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ Code: code }) });
      if (r.ok) { session = (await r.json()).token; sessionStorage.setItem("onceenv", session); } else if (!session) return stop("This link was already used", "Links work once, for two minutes. Open onceenv again.");
    }
    if (!session) return stop("Open onceenv from its icon", "Or run onceenv app in a terminal.");
    listen().catch(() => {});
    await refresh();
  } catch (e) { if (!stopped) $("main").replaceChildren(note("bad", sentence(e.message))); }
})();
