// Left-to-right execution graph with pan, zoom, search and branch folding.
import { html, put, $, $$, tip, exitCode } from "./ui.js";

const W = 208, H = 44, GX = 74, GY = 12;
const COLOR = { agent: "var(--s1)", session: "var(--s1)", tool: "var(--s5)", process: "var(--s2)", file: "var(--s3)", network: "var(--s4)", alert: "var(--critical)", unknown: "var(--line-2)" };
const MARK = {
  agent: "M8 2l6 6-6 6-6-6z", session: "M2 3h12v8H7l-3 3v-3H2z", tool: "M3 3l5 5-5 5M9 13h5", process: "M2 3h12v10H2zM2 6h12", file: "M4 2h5l3 3v9H4zM9 2v3h3",
  network: "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM2 8h12M8 2c3 3 3 9 0 12M8 2c-3 3-3 9 0 12", alert: "M8 2l6 11H2zM8 6v3M8 11v.5", unknown: "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2z",
};
const cut = (s, n) => s.length > n ? s.slice(0, n - 1) + "…" : s;

export class GraphView {
  constructor(el, onOpen) {
    this.el = el; this.onOpen = onOpen; this.folded = new Set(); this.t = { x: 30, y: 30, k: 1 };
    put(el, html`<svg role="group" aria-label="Execution graph"><g></g></svg>`);
    this.g = $("g", el);
    let from = null, moved = false;
    el.onpointerdown = e => { if (e.target.closest(".graph-tools")) return; from = { x: e.clientX - this.t.x, y: e.clientY - this.t.y, sx: e.clientX, sy: e.clientY }; moved = false; };
    el.onpointermove = e => {
      if (!from) return;
      if (!moved && Math.hypot(e.clientX - from.sx, e.clientY - from.sy) < 4) return;
      if (!moved) { moved = true; el.setPointerCapture(e.pointerId); el.classList.add("drag"); tip.hide(); }
      this.t.x = e.clientX - from.x; this.t.y = e.clientY - from.y; this.place();
    };
    el.onpointerup = el.onpointercancel = () => { from = null; el.classList.remove("drag"); };
    el.addEventListener("wheel", e => {
      e.preventDefault();
      const r = el.getBoundingClientRect();
      this.zoom(Math.exp(-e.deltaY * .0015), e.clientX - r.left, e.clientY - r.top);
    }, { passive: false });
    el.addEventListener("click", e => {
      if (moved) return;
      const fold = e.target.closest("[data-fold]");
      if (fold) { const id = fold.dataset.fold; this.folded.has(id) ? this.folded.delete(id) : this.folded.add(id); return this.render(); }
      this.select(e.target.closest(".g-node")?.dataset.id);
    });
    el.addEventListener("dblclick", e => { const n = e.target.closest(".g-node"); if (n) this.onOpen(this.byId.get(n.dataset.id)); });
    el.addEventListener("keydown", e => {
      const n = e.target.closest(".g-node");
      if (n && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); this.select(n.dataset.id); }
    });
    // Tabbing to a node outside the view brings it into view.
    el.addEventListener("focusin", e => {
      const p = this.pos?.get(e.target.closest(".g-node")?.dataset.id);
      el.scrollLeft = el.scrollTop = 0;
      if (!p) return;
      const x = this.t.x + p.x * this.t.k, y = this.t.y + p.y * this.t.k, w = W * this.t.k, h = H * this.t.k;
      if (x < 0 || x + w > el.clientWidth) this.t.x += el.clientWidth / 2 - x - w / 2;
      if (y < 0 || y + h > el.clientHeight) this.t.y += el.clientHeight / 2 - y - h / 2;
      this.place();
    });
    el.addEventListener("pointerover", e => {
      const n = e.target.closest(".g-node");
      if (!n || from) return tip.hide();
      const d = this.byId.get(n.dataset.id), up = this.edges.find(x => x.to === d.id);
      tip.show(e.clientX, e.clientY, html`<b>${d.label}</b>${d.sub ? html`<div class="soft">${d.sub}</div>` : ""}${up ? html`<div class="dim">${up.rel}: ${up.confidence}, from ${up.source}</div>` : ""}`);
    });
    el.addEventListener("pointerleave", tip.hide);
  }
  zoom(f, x = this.el.clientWidth / 2, y = this.el.clientHeight / 2) {
    const k = Math.min(2, Math.max(.12, this.t.k * f)), r = k / this.t.k;
    this.t = { k, x: x - (x - this.t.x) * r, y: y - (y - this.t.y) * r }; this.place();
  }
  fit() {
    const b = this.box, w = this.el.clientWidth, h = this.el.clientHeight - 40;
    // Never shrink text below a readable size. If the graph is larger than the view, start at its root and let people pan.
    const k = Math.min(1, Math.max(.82, Math.min((w - 50) / b.w, (h - 40) / b.h))), root = this.pos.get(this.roots[0]);
    this.t = { k, x: b.w * k < w - 48 ? (w - b.w * k) / 2 : 24, y: b.h * k < h - 48 ? (h - b.h * k) / 2 : h / 2 - (root.y + H / 2) * k }; this.place();
  }
  place() { this.g.setAttribute("transform", `translate(${this.t.x} ${this.t.y}) scale(${this.t.k})`); }
  set(data) {
    this.nodes = data.nodes; this.edges = data.edges; this.byId = new Map(data.nodes.map(n => [n.id, n])); this.sel = null;
    this.kids = new Map();
    const hasParent = new Set();
    for (const e of data.edges) if (!hasParent.has(e.to)) { hasParent.add(e.to); (this.kids.get(e.from) || this.kids.set(e.from, []).get(e.from)).push(e.to); }
    this.roots = data.nodes.filter(n => !hasParent.has(n.id)).map(n => n.id);
    // Large graphs open with busy branches folded, so the first view stays readable.
    this.folded = new Set(data.nodes.length > 70 ? data.nodes.filter(n => n.kind === "process" && (this.kids.get(n.id) || []).length > 5).map(n => n.id) : []);
    this.render(); this.fit();
  }
  layout() {
    const pos = new Map();
    let y = 0;
    const walk = (id, depth) => {
      if (pos.has(id)) return pos.get(id).y;
      pos.set(id, { x: depth * (W + GX), y: 0 });
      const kids = this.folded.has(id) ? [] : (this.kids.get(id) || []).filter(k => !pos.has(k));
      let at;
      if (!kids.length) { at = y; y += H + GY; } else { const ys = kids.map(k => walk(k, depth + 1)); at = (ys[0] + ys.at(-1)) / 2; }
      pos.get(id).y = at;
      return at;
    };
    this.roots.forEach(r => walk(r, 0));
    this.pos = pos;
    this.box = { w: Math.max(W, ...[...pos.values()].map(p => p.x + W)), h: Math.max(H, y) };
  }
  render() {
    this.layout();
    const edges = this.edges.filter(e => this.pos.has(e.from) && this.pos.has(e.to));
    put(this.g, html`${edges.map(e => {
      const a = this.pos.get(e.from), b = this.pos.get(e.to), x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x, y2 = b.y + H / 2, d = Math.max(30, Math.abs(x2 - x1) / 2);
      return html`<path class="g-edge ${e.confidence}" data-from="${e.from}" data-to="${e.to}" d="M${x1} ${y1}C${x1 + d} ${y1} ${x2 - d} ${y2} ${x2} ${y2}"/>`;
    })}${[...this.pos].map(([id, p]) => {
      const n = this.byId.get(id), k = (this.kids.get(id) || []).length, sub = n.kind === "process" ? `PID ${n.pid}${n.running ? "" : n.exit_code == null ? ", ended" : `, exit ${exitCode(n.exit_code)}`}` : n.sub;
      return html`<g class="g-node" data-id="${id}" tabindex="0" role="button" aria-label="${n.kind}: ${n.label}" transform="translate(${p.x} ${p.y})">
        <rect class="box" width="${W}" height="${H}" rx="7"/><path d="${MARK[n.kind]}" transform="translate(11 14)" fill="none" stroke="${COLOR[n.kind]}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>
        <text x="36" y="18">${cut(n.label, k > 2 ? 21 : 24)}</text><text class="s" x="36" y="34">${cut(sub || n.kind, k > 2 ? 24 : 28)}</text>
        ${k > 2 ? html`<g data-fold="${id}"><rect x="${W - 34}" y="11" width="26" height="22" rx="5" fill="var(--surface)" stroke="var(--line-2)"/><text x="${W - 21}" y="26" text-anchor="middle" style="font-size:11px">${this.folded.has(id) ? "+" + k : "–"}</text></g>` : ""}</g>`;
    })}`);
    this.place(); this.mark(); this.search(this.q || "");
  }
  select(id) { this.sel = id || null; this.mark(); if (id) this.onOpen(this.byId.get(id)); }
  mark() {
    const on = new Set();
    let cur = this.sel;
    while (cur && !on.has(cur)) { on.add(cur); cur = this.edges.find(e => e.to === cur)?.from; }
    $$(".g-node", this.g).forEach(n => n.classList.toggle("sel", n.dataset.id === this.sel));
    $$(".g-edge", this.g).forEach(e => e.classList.toggle("on", on.has(e.dataset.from) && on.has(e.dataset.to)));
  }
  search(q) {
    this.q = q = q.toLowerCase();
    let n = 0;
    $$(".g-node", this.g).forEach(el => { const d = this.byId.get(el.dataset.id), hit = !q || `${d.label} ${d.sub} ${d.kind}`.toLowerCase().includes(q); el.classList.toggle("fade", !hit); n += hit; });
    return n;
  }
}
