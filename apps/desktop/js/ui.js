// Shared helpers. All dynamic text goes through html`` which escapes by default: command lines and file names are untrusted.
class Safe { constructor(s) { this.s = s; } toString() { return this.s; } }
const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ESC[c]);
const part = v => v instanceof Safe ? v.s : Array.isArray(v) ? v.map(part).join("") : v === false || v == null ? "" : esc(v);
export const html = (s, ...v) => new Safe(s.reduce((a, t, i) => a + t + (i < v.length ? part(v[i]) : ""), ""));
export const raw = s => new Safe(s);
export const $ = (q, el = document) => el.querySelector(q);
export const $$ = (q, el = document) => [...el.querySelectorAll(q)];
export const put = (el, h) => { if (el) el.innerHTML = part(h); return el; };

// The link that Periscope opens carries the key after #, which browsers never send. It is kept for this address only.
const given = location.hash.match(/^#key=([\w-]+)(?:&to=(\w+))?$/);
let token = "";
try { if (given) localStorage.setItem("periscope-key", given[1]); token = given?.[1] || localStorage.getItem("periscope-key") || ""; } catch { token = given?.[1] || ""; }
if (given) history.replaceState(null, "", "#/" + (given[2] || "overview"));
export const socket = () => new WebSocket(`ws://${location.host}/api/v1/stream`, ["periscope", token || "none"]);
export function locked() {
  if ($("#locked")) return;
  document.body.insertAdjacentHTML("beforeend", `<div id="locked" role="alert"><div><h1>Periscope is locked</h1><p>Open it from the icon near the clock, or with the link shown in the terminal where it runs.</p><p>This keeps other users of this computer out.</p></div></div>`);
}
export async function download(path) {
  const res = await fetch("/api/v1" + path, { headers: { "X-Periscope-Token": token } });
  if (!res.ok) throw new Error("The export failed");
  const a = document.createElement("a");
  a.href = URL.createObjectURL(await res.blob()); a.download = res.headers.get("content-disposition").split("filename=")[1];
  a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
export async function api(path, opts = {}) {
  let res;
  try {
    res = await fetch("/api/v1" + path, {
      method: opts.method || "GET", signal: opts.signal,
      headers: { "X-Periscope-Token": token, ...(opts.body ? { "Content-Type": "application/json" } : {}) },
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
  } catch (e) {
    if (e.name === "AbortError") throw e;
    throw new Error("Periscope is not running. Start it again with: uv run periscope");
  }
  if (res.status === 401) locked();
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new Error(typeof data?.detail === "string" ? data.detail : `Request failed (${res.status})`);
  return data;
}
export const query = o => { const p = new URLSearchParams(Object.entries(o).filter(([, v]) => v !== "" && v != null && v !== false)); return p.size ? "?" + p : ""; };

export function toast(text, bad = false) {
  const el = document.createElement("div");
  el.className = "toast" + (bad ? " bad" : "");
  el.textContent = text;
  $("#toasts").append(el);
  setTimeout(() => el.remove(), bad ? 7000 : 3500);
}

// ---- formatting
export const time = ts => ts ? new Date(ts * 1000).toLocaleTimeString("en-GB") : "";
export const stamp = ts => {
  if (!ts) return "";
  const d = new Date(ts * 1000), today = new Date().toDateString() === d.toDateString();
  return (today ? "" : d.toLocaleDateString("en-GB", { day: "numeric", month: "short" }) + " ") + d.toLocaleTimeString("en-GB");
};
export const ago = ts => {
  const s = Math.max(0, Date.now() / 1000 - ts);
  return s < 5 ? "just now" : dur(s) + " ago";
};
export const dur = s => {
  if (s == null) return "";
  if (s < 1) return Math.round(s * 1000) + " ms";
  if (s < 60) return (s < 10 ? s.toFixed(1) : Math.round(s)) + " s";
  if (s < 3600) return Math.floor(s / 60) + " min";
  if (s < 86400) return Math.floor(s / 3600) + " h " + Math.floor(s % 3600 / 60) + " min";
  return Math.floor(s / 86400) + " d " + Math.floor(s % 86400 / 3600) + " h";
};
export const bytes = n => {
  if (n == null) return "";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1000 && i < 4) { n /= 1000; i++; }
  return (n < 10 && i ? n.toFixed(1) : Math.round(n)) + " " + u[i];
};
export const count = n => n == null ? "" : n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e4 ? Math.round(n / 1e3) + "k" : n.toLocaleString("en-US");
export const plural = (n, one, many = one + "s") => `${count(n)} ${n === 1 ? one : many}`;
export const base = p => (p || "").split(/[\\/]/).filter(Boolean).pop() || p || "";
export const exitCode = c => c == null ? "" : c >= 0x80000000 ? "0x" + c.toString(16).toUpperCase() : String(c);

// ---- small components
const SEV_SHAPE = { critical: "M6 0l6 6-6 6-6-6z", high: "M6 1l6 10H0z", medium: "M1 1h10v10H1z", low: "M6 1a5 5 0 1 0 0 10A5 5 0 0 0 6 1z" };
export const sev = s => html`<span class="sev sev-${s}"><svg viewBox="0 0 12 12" aria-hidden="true"><path d="${SEV_SHAPE[s] || SEV_SHAPE.low}"/></svg>${s[0].toUpperCase() + s.slice(1)}</span>`;
const CONF = { confirmed: [3, "Confirmed"], strong: [2, "Strongly inferred"], suspected: [1, "Suspected"], unknown: [0, "Unknown"] };
export const conf = c => {
  const [n, label] = CONF[c] || CONF.unknown;
  return html`<span class="conf"><i aria-hidden="true">${[1, 2, 3].map(i => html`<span class="${i <= n ? "f" : ""}"></span>`)}</i>${label}</span>`;
};
export const group = t => t.startsWith("AGENT") || t.startsWith("COMMAND") ? "agents" : t.startsWith("PROCESS") ? "processes" : t.startsWith("FILE") ? "files"
  : t.startsWith("NETWORK") ? "network" : t === "SECURITY_ALERT" || t === "POLICY_MATCH" ? "alerts" : "system";
export const dot = g => html`<i class="dot ${g}"></i>`;
export const empty = (title, text = "") => html`<div class="empty"><b>${title}</b>${text}</div>`;
export const link = (kind, id, text) => html`<button class="linkish" data-open="${kind}:${id}">${text}</button>`;
export const seg = (name, value, items) => html`<div class="seg" role="group" aria-label="${name}">${items.map(([v, l]) =>
  html`<button data-seg="${name}" data-value="${v}" aria-pressed="${String(v === value)}">${l}</button>`)}</div>`;

export const tip = {
  show(x, y, content) {
    const el = put($("#tip"), content);
    el.hidden = false;
    const r = el.getBoundingClientRect();
    el.style.left = Math.max(8, Math.min(x + 14, innerWidth - r.width - 8)) + "px";
    el.style.top = (y + 16 + r.height > innerHeight ? y - r.height - 12 : y + 16) + "px";
  },
  hide() { $("#tip").hidden = true; },
};

export function confirmBox(content, buttons) {
  const d = $("#dialog");
  d.className = "";
  put(d, html`${content}<div class="row">${buttons.map((b, i) => html`<button class="btn ${b.cls || ""}" value="${i}">${b.label}</button>`)}</div>`);
  return new Promise(done => {
    let picked = null;
    $$(".row > button", d).forEach(b => b.onclick = () => { picked = buttons[b.value].value; d.close(); });
    d.onclose = () => { d.onclose = null; done(picked); };
    d.showModal();
  });
}

// A table that patches only the rows that changed, so live data does not disturb scrolling, hover or focus.
export class Table {
  constructor(el, { cols, key, open, rowClass, sort, onSort, emptyText = ["Nothing here yet", ""] }) {
    Object.assign(this, { el, cols, key, open, rowClass, sort, onSort, emptyText, cache: new Map() });
    el.classList.add("table-wrap");
    this.head();
    el.addEventListener("click", e => {
      const b = e.target.closest("[data-sort]");
      if (!b) return;
      const k = b.dataset.sort;
      this.sort = this.sort?.key === k ? { key: k, desc: !this.sort.desc } : { key: k, desc: true };
      this.head();
      this.onSort ? this.onSort() : this.set(this.rows);
    });
  }
  head() {
    const h = html`<tr>${this.cols.map(c => {
      const on = this.sort?.key === c.key;
      return html`<th class="${c.r ? "r" : ""}" style="${c.w ? `width:${c.w}` : ""}" aria-sort="${on ? this.sort.desc ? "descending" : "ascending" : "none"}">${
        c.sort ? html`<button data-sort="${c.key}">${c.label}${on ? this.sort.desc ? " ↓" : " ↑" : ""}</button>` : c.label}</th>`;
    })}</tr>`;
    const thead = $("thead", this.el);
    if (thead) put(thead, h);
    else put(this.el, html`<table><thead>${h}</thead><tbody></tbody></table><div class="none"></div>`);
  }
  set(rows) {
    this.rows = rows;
    const s = this.sort, col = s && this.cols.find(c => c.key === s.key);
    if (col?.sort && !this.onSort) {
      rows = [...rows].sort((a, b) => {
        const x = col.sort(a), y = col.sort(b);
        return (x == null) - (y == null) || (x < y ? -1 : x > y ? 1 : 0) * (s.desc ? -1 : 1);
      });
    }
    const body = $("tbody", this.el), seen = new Set();
    let at = body.firstElementChild;
    for (const r of rows) {
      const k = String(this.key(r));
      if (seen.has(k)) continue;
      seen.add(k);
      const cells = part(this.cols.map(c => html`<td class="${c.r ? "r" : ""} ${c.cls || ""}" style="${c.style ? c.style(r) : ""}">${c.render(r)}</td>`));
      let row = this.cache.get(k);
      if (!row) {
        row = { tr: document.createElement("tr"), cells: null };
        const o = this.open?.(r);
        if (o) { row.tr.dataset.open = o; row.tr.tabIndex = 0; }
        this.cache.set(k, row);
      }
      if (row.cells !== cells) { row.tr.innerHTML = cells; row.cells = cells; }
      const cls = this.rowClass?.(r) || "";
      if (row.tr.className !== cls) row.tr.className = cls;
      if (row.tr !== at) body.insertBefore(row.tr, at); else at = at.nextElementSibling;
    }
    for (const [k, v] of this.cache) if (!seen.has(k)) { v.tr.remove(); this.cache.delete(k); }
    put($(".none", this.el), rows.length ? "" : empty(...this.emptyText));
  }
}

export const debounce = (fn, ms = 220) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
