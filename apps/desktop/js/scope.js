// The scope: every event surfaces at the centre and drifts outwards as it ages.
// Sector = kind of activity. Bearing inside a sector = the program or file, so a busy program holds one bearing.
import { group, tip, html, ago } from "./ui.js";

const AGE = 300, TAU = Math.PI * 2, HOLE = .2;
const SECTORS = [
  { id: "agents", label: "Agents", color: "--s1" }, { id: "processes", label: "Processes", color: "--s2" }, { id: "alerts", label: "Alerts", color: "--critical" },
  { id: "network", label: "Network", color: "--s4" }, { id: "files", label: "Files", color: "--s3" },
];
const STEP = TAU / SECTORS.length, FIRST = -Math.PI / 2 - STEP / 2;
const hash = s => { let h = 2166136261; for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619); return (h >>> 0) / 4294967296; };
const radius = age => HOLE + (1 - HOLE) * Math.sqrt(Math.min(1, age / AGE));

export class Scope {
  constructor(canvas, onPick) {
    this.c = canvas; this.g = canvas.getContext("2d"); this.blips = new Map(); this.onPick = onPick; this.agents = 0; this.hover = null;
    this.calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
    this.ro = new ResizeObserver(() => this.size()); this.ro.observe(canvas);
    canvas.onpointermove = e => this.point(e);
    canvas.onpointerleave = () => { this.hover = null; tip.hide(); };
    canvas.onclick = e => { this.point(e); if (this.hover) this.onPick(this.hover.e); };
    this.colors(); this.size();
    let last = 0;
    const loop = t => { if (this.dead) return; if (t - last > (this.calm ? 1000 : 33)) { last = t; this.draw(); } this.raf = requestAnimationFrame(loop); };
    this.raf = requestAnimationFrame(loop);
  }
  destroy() { this.dead = true; cancelAnimationFrame(this.raf); this.ro.disconnect(); }
  colors() {
    const s = getComputedStyle(document.documentElement);
    this.k = n => s.getPropertyValue(n).trim();
    this.pal = Object.fromEntries(["--s1", "--s2", "--s3", "--s4", "--critical", "--line", "--line-2", "--ink", "--ink-2", "--ink-3", "--brass", "--lens-1", "--lens-2", "--surface"].map(n => [n, this.k(n)]));
  }
  size() {
    const d = devicePixelRatio || 1, w = this.c.clientWidth;
    if (!w) return;
    this.w = w; this.c.width = this.c.height = w * d; this.g.setTransform(d, 0, 0, d, 0, 0); this.draw();
  }
  add(events) {
    const now = Date.now() / 1000;
    for (const e of events) {
      const i = SECTORS.findIndex(s => s.id === group(e.event_type));
      if (i < 0 || now - e.ts > AGE || this.blips.has(e.event_id)) continue;
      const a = e.attributes, key = a.subject || a.path || a.name || a.tool || e.summary;
      this.blips.set(e.event_id, { e, i, a: FIRST + STEP * (i + .08 + .84 * hash(String(key).toLowerCase())), born: performance.now(), late: now - e.ts > 6 });
    }
    // On a very busy machine, keep the newest and never drop alerts.
    if (this.blips.size > 1400) for (const [k, b] of this.blips) { if (this.blips.size <= 1200) break; if (b.i !== 2) this.blips.delete(k); }
  }
  point(ev) {
    const r = this.c.getBoundingClientRect(), x = ev.clientX - r.left, y = ev.clientY - r.top;
    let best = null, bd = 14;
    for (const b of this.blips.values()) { const d = Math.hypot(b.x - x, b.y - y); if (d < bd) { bd = d; best = b; } }
    this.hover = best; this.c.style.cursor = best ? "pointer" : "";
    best ? tip.show(ev.clientX, ev.clientY, html`<b>${best.e.summary}</b><div class="dim">${ago(best.e.ts)}</div>`) : tip.hide();
  }
  draw() {
    const { g, w, pal: p } = this;
    if (!w) return;
    const m = w / 2, R = m - 38, now = Date.now() / 1000, font = getComputedStyle(document.body).fontFamily;
    g.clearRect(0, 0, w, w);
    const lens = g.createRadialGradient(m, m, 0, m, m, R);
    lens.addColorStop(0, p["--lens-1"]); lens.addColorStop(1, p["--lens-2"]);
    g.fillStyle = lens; g.beginPath(); g.arc(m, m, R, 0, TAU); g.fill();
    // Bezel
    for (let i = 0; i < 120; i++) {
      const a = i * TAU / 120, major = i % 10 === 0;
      g.strokeStyle = major ? p["--brass"] : p["--line-2"]; g.lineWidth = major ? 1.6 : 1;
      g.beginPath(); g.moveTo(m + Math.cos(a) * (R + 5), m + Math.sin(a) * (R + 5)); g.lineTo(m + Math.cos(a) * (R + (major ? 13 : 9)), m + Math.sin(a) * (R + (major ? 13 : 9))); g.stroke();
    }
    g.lineWidth = 1.5; g.strokeStyle = p["--line-2"]; g.beginPath(); g.arc(m, m, R, 0, TAU); g.stroke();
    // Sectors and rings
    g.lineWidth = 1; g.strokeStyle = p["--line"];
    SECTORS.forEach((_, i) => { const a = FIRST + STEP * i; g.beginPath(); g.moveTo(m + Math.cos(a) * R * HOLE, m + Math.sin(a) * R * HOLE); g.lineTo(m + Math.cos(a) * R, m + Math.sin(a) * R); g.stroke(); });
    for (const [s] of [[15], [60], [150]]) { g.beginPath(); g.arc(m, m, R * radius(s), 0, TAU); g.stroke(); }
    g.beginPath(); g.arc(m, m, R * HOLE, 0, TAU); g.stroke();
    // Blips
    for (const [k, b] of this.blips) {
      const age = now - b.e.ts;
      if (age > AGE) { this.blips.delete(k); continue; }
      const r = R * radius(Math.max(0, age));
      b.x = m + Math.cos(b.a) * r; b.y = m + Math.sin(b.a) * r;
      const c = p[SECTORS[b.i].color], alert = b.i === 2, size = alert ? 5.5 : 3.2;
      g.globalAlpha = alert ? 1 : .95 - .68 * (age / AGE);
      g.fillStyle = c; g.beginPath();
      if (alert) { g.moveTo(b.x, b.y - size); g.lineTo(b.x + size, b.y); g.lineTo(b.x, b.y + size); g.lineTo(b.x - size, b.y); } else g.arc(b.x, b.y, size, 0, TAU);
      g.fill();
      const ring = (performance.now() - b.born) / 900;
      if (ring < 1 && !this.calm && !b.late) { g.globalAlpha = (1 - ring) * .7; g.strokeStyle = c; g.beginPath(); g.arc(b.x, b.y, size + ring * 14, 0, TAU); g.stroke(); }
      if (b === this.hover) { g.globalAlpha = 1; g.strokeStyle = p["--ink"]; g.lineWidth = 1.5; g.beginPath(); g.arc(b.x, b.y, size + 4, 0, TAU); g.stroke(); g.lineWidth = 1; }
    }
    g.globalAlpha = 1; g.textAlign = "center"; g.textBaseline = "middle";
    // Ring ages sit on the line between two sectors, where no blip can be
    const la = FIRST + STEP;
    g.font = `11px ${font}`;
    for (const [s, t] of [[15, "15 s"], [60, "1 min"], [150, "2½ min"]]) {
      const x = m + Math.cos(la) * R * radius(s), y = m + Math.sin(la) * R * radius(s), tw = g.measureText(t).width + 8;
      g.fillStyle = p["--lens-2"]; g.fillRect(x - tw / 2, y - 8, tw, 16); g.fillStyle = p["--ink-3"]; g.fillText(t, x, y);
    }
    // Sector names follow the bezel
    g.font = `600 13px ${font}`; g.fillStyle = p["--ink-2"];
    SECTORS.forEach((s, i) => this.arc(s.label, m, R + 25, FIRST + STEP * (i + .5)));
    g.fillStyle = p["--ink"]; g.font = `640 ${Math.round(R * .15)}px ${font}`; g.fillText(this.agents, m, m - 5);
    g.fillStyle = p["--ink-3"]; g.font = `12px ${font}`; g.fillText(this.agents === 1 ? "agent live" : "agents live", m, m + R * .1);
  }
  arc(text, m, r, mid) {
    const g = this.g, under = Math.sin(mid) > .2, dir = under ? -1 : 1, widths = [...text].map(c => g.measureText(c).width + .6);
    let a = mid - dir * widths.reduce((x, y) => x + y, 0) / r / 2;
    [...text].forEach((c, i) => {
      const at = a + dir * widths[i] / r / 2;
      g.save(); g.translate(m + Math.cos(at) * r, m + Math.sin(at) * r); g.rotate(at + (under ? -Math.PI / 2 : Math.PI / 2)); g.fillText(c, 0, 0); g.restore();
      a += dir * widths[i] / r;
    });
  }
}
