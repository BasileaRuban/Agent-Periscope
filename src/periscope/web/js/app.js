import { html, put, $, $$, api, toast, confirmBox, debounce, base } from "./ui.js";
import * as views from "./views.js";
import { Drawer, act } from "./drawer.js";

const NAV = [
  ["Watch", [["overview", "Overview", "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM8 5a3 3 0 1 0 0 6 3 3 0 0 0 0-6z"], ["agents", "Agents", "M8 1.5l5.5 6.5L8 14.5 2.5 8zM8 5v6"], ["commands", "Commands", "M2 4l4 4-4 4M8 12h6"], ["processes", "Processes", "M2 3h5v4H2zM9 9h5v4H9zM4.5 7v4H9"], ["files", "Files", "M4 1.5h5l3.5 3.5v9.5H4zM9 1.5V5h3.5"], ["network", "Network", "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM2 8h12M8 2c3 3 3 9 0 12M8 2c-3 3-3 9 0 12"]]],
  ["Understand", [["graph", "Graph", "M2 8h3M5 8c3 0 2-5 5-5M5 8c3 0 2 5 5 5M10 1.5h4v3h-4zM10 11.5h4v3h-4z"], ["security", "Security", "M8 1.5l5.5 2v4.5c0 3-2.3 5.3-5.5 6.5-3.2-1.200-5.500-3.500-5.500-6.500V3.500z"], ["behaviour", "Behaviour", "M1.500 9h3l2-6 3 10 2-4h3"]]],
  ["Govern", [["policies", "Policies", "M2 4h7M12 4h2M2 12h2M7 12h7M10.500 2.500v3M5.500 10.500v3"], ["approvals", "Approvals", "M2.500 8.500l3.500 3.500 7.500-8"], ["system", "System Health", "M2 13V9M6 13V3M10 13V7M14 13V5"]]],
];
const THEME = { dark: "M8 5a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM8 1v1.500M8 13.500V15M1 8h1.500M13.500 8H15M3 3l1 1M12 12l1 1M13 3l-1 1M4 12l-1 1", light: "M13.500 9.500A6 6 0 0 1 6.500 2.500a6 6 0 1 0 7 7z" };
const icon = d => html`<svg viewBox="0 0 16 16" aria-hidden="true"><path d="${d}"/></svg>`;

const app = {
  mode: "observe", view: null,
  open: (kind, id) => drawer.open(kind, id),
  node: (n, edges, byId) => drawer.node(n, edges, byId),
  act: (action, p) => act(app, action, p),
  async decide(id, decision) {
    try { const r = await api(`/approvals/${id}/${decision}`, { method: "POST" }); toast(r.result, r.status === "failed"); } catch (e) { toast(e.message, true); }
    app.counts();
  },
  async counts() {
    const s = await api("/system").catch(() => null);
    if (!s) return;
    setMode(s.mode);
    const n = s.alerts.reduce((a, x) => a + x.n, 0);
    setCount("security", n); setCount("approvals", s.pending);
  },
};
const drawer = new Drawer(app);

put($("#nav"), html`${NAV.map(([g, items]) => html`<h2>${g}</h2>${items.map(([id, label, d]) => html`<a href="#/${id}" data-nav="${id}" title="${label}">${icon(d)}<span>${label}</span><span class="count" hidden></span></a>`)}`)}`);
function setCount(id, n) { const el = $(`[data-nav=${id}] .count`); el.hidden = !n; el.textContent = n > 99 ? "99+" : n; el.setAttribute("aria-label", n + " open"); }
function setMode(m) {
  app.mode = m;
  const b = $("#mode");
  b.textContent = m === "control" ? "Control mode" : "Observe mode"; b.classList.toggle("control", m === "control");
  b.title = m === "control" ? "Approved actions really happen. Click to go back to observing." : "Periscope only watches. Click to allow approved actions.";
}
function themeButton() { const t = document.documentElement.dataset.theme, b = $("#theme-btn"), next = t === "dark" ? "light" : "dark"; put(b, icon(THEME[t])); b.title = `Switch to ${next} theme`; b.setAttribute("aria-label", b.title); }

// ---- routing
let current = {}, timer, turn = 0;
async function route() {
  const [, id = "overview", ...rest] = location.hash.split("/"), view = views[id] || views.overview, name = views[id] ? id : "overview", mine = ++turn;
  clearTimeout(timer); current.destroy?.(); current = {};
  if (rest.length && innerWidth < 1500) drawer.close();
  const old = $("#view"), el = old.cloneNode(false);  // A fresh node drops the previous view's listeners
  old.replaceWith(el); el.className = view.fill ? "fill" : "";
  $("#title").textContent = view.title; document.title = `${view.title} – Agent Periscope`;
  $$("[data-nav]").forEach(a => a.dataset.nav === name ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  try { const v = await view.mount(el, app, rest.length ? decodeURIComponent(rest.join("/")) : null); if (mine !== turn) return v?.destroy?.(); current = v || {}; } catch (e) { toast(e.message, true); }
  const loop = () => { if (!view.every || mine !== turn) return; timer = setTimeout(async () => { if (!document.hidden) await Promise.resolve(current.refresh?.()).catch(() => {}); loop(); }, view.every); };
  loop();
}
addEventListener("hashchange", route);
addEventListener("unhandledrejection", e => { if (e.reason?.name !== "AbortError") { toast(e.reason?.message || "Something went wrong", true); e.preventDefault(); } });

// ---- live stream
let wait = 500;
function connect() {
  const ws = new WebSocket(`ws://${location.host}/api/v1/stream`), state = (c, t) => { const l = $("#link"); l.className = "link-state " + c; l.textContent = t; };
  ws.onopen = () => { wait = 500; state("on", "Live, on this computer only"); app.counts(); };
  ws.onmessage = m => {
    const { kind, data } = JSON.parse(m.data);
    if (kind === "events") current.onEvents?.(data);
    else if (kind === "system") current.onSystem?.(data);
    else if (kind === "alert") { refreshCounts(); current.onAlert?.(); }
    else if (kind === "settings") setMode(data.mode);
    if (kind === "events" && data.some(e => ["SECURITY_ALERT", "CONTROL_REQUEST"].includes(e.event_type))) {
      refreshCounts(); current.onAlert?.();
      const bad = data.find(e => e.event_type === "SECURITY_ALERT" && ["high", "critical"].includes(e.severity));
      if (bad) toast(bad.summary, true);
    }
  };
  ws.onclose = () => { state("off", "Disconnected"); setTimeout(connect, wait = Math.min(wait * 2, 8000)); };
}
const refreshCounts = debounce(() => app.counts(), 400);

// ---- command palette
async function palette() {
  const d = $("#dialog");
  if (d.open) return;
  d.className = "palette";
  put(d, html`<input type="text" placeholder="Go to a screen, process or session" aria-label="Find anything" autocomplete="off" role="combobox" aria-expanded="true" aria-controls="pal"><ul id="pal" role="listbox"></ul>`);
  const input = $("input", d), ul = $("ul", d);
  let items = NAV.flatMap(([, x]) => x.map(([id, label]) => ({ text: label, note: "Screen", go: () => location.hash = "#/" + id }))), shown = [], at = 0;
  const draw = () => {
    const q = input.value.toLowerCase();
    shown = items.filter(i => (i.text + " " + (i.more || "")).toLowerCase().includes(q)).slice(0, 40); at = Math.min(at, Math.max(0, shown.length - 1));
    put(ul, shown.length ? html`${shown.map((i, n) => html`<li role="option" data-n="${n}" aria-selected="${String(n === at)}"><span>${i.text}</span><span class="dim">${i.note}</span></li>`)}` : html`<li class="dim">Nothing matches</li>`);
    $("[aria-selected=true]", ul)?.scrollIntoView({ block: "nearest" });
  };
  const run = n => { const i = shown[n]; d.close(); i?.go(); };
  input.oninput = () => { at = 0; draw(); };
  input.onkeydown = e => { if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); at = (at + (e.key === "ArrowDown" ? 1 : -1) + shown.length) % (shown.length || 1); draw(); } else if (e.key === "Enter") { e.preventDefault(); run(at); } };
  ul.onclick = e => { const li = e.target.closest("[data-n]"); if (li) run(li.dataset.n); };
  d.onclose = null; d.showModal(); draw();
  const [s, p] = await Promise.all([api("/agent-sessions"), api("/processes")]);
  items = [...items, ...s.map(x => ({ text: x.name || base(x.cwd) || "Session", note: x.agent_name, more: x.cwd, go: () => app.open("session", x.id) })), ...p.map(x => ({ text: x.name, note: "PID " + x.pid, more: x.pid + " " + (x.cmdline || ""), go: () => app.open("process", x.piid) }))];
  if (d.open && d.className === "palette") draw();
}

const actions = {
  palette, close: () => drawer.close(),
  theme() { const t = document.documentElement.dataset.theme === "dark" ? "light" : "dark"; document.documentElement.dataset.theme = t; try { localStorage.setItem("periscope-theme", t); } catch {} themeButton(); current.onTheme?.(); },
  async mode() {
    const to = app.mode === "control" ? "observe" : "control";
    if (to === "control" && !await confirmBox(html`<h2>Turn on control mode?</h2><p class="soft">You will be able to suspend, resume and terminate processes. Each action still needs your approval and is written to the audit record. Windows system processes stay protected.</p>`,
      [{ label: "Cancel", value: false }, { label: "Turn on", value: true, cls: "primary" }])) return;
    try { setMode((await api("/settings", { method: "PATCH", body: { mode: to } })).mode); } catch (e) { toast(e.message, true); }
  },
};
document.addEventListener("click", e => {
  const a = e.target.closest("[data-act]");
  if (a) return actions[a.dataset.act]();
  if (e.target.id === "dialog") return e.target.close();
  if (e.target.closest("[data-twist],[data-fold]")) return;
  const o = e.target.closest("[data-open]");
  if (o?.dataset.open) { const i = o.dataset.open.indexOf(":"); app.open(o.dataset.open.slice(0, i), o.dataset.open.slice(i + 1)); }
});
document.addEventListener("keydown", e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); palette(); }
  else if (e.key === "Escape" && !$("#dialog").open && !drawer.el.hidden) drawer.close();
  else if ((e.key === "Enter" || e.key === " ") && e.target.matches("[data-open]:not(button)")) { e.preventDefault(); e.target.click(); }
});

themeButton(); route(); connect();
