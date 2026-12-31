import { html, put, tip, time, $$ } from "./ui.js";

// Single-series area chart with crosshair. Pass points as [ts, value].
export function area(el, points, { max, fmt, height = 54, label = "", color = "var(--s2)" }) {
  const w = Math.max(60, el.clientWidth || 300), h = height;
  const pts = points.filter(p => p[1] != null);
  if (pts.length < 2) { put(el, html`<div class="dim" style="font-size:12.5px;line-height:${h}px">Collecting</div>`); el.onpointermove = null; return; }
  const top = max || Math.max(...pts.map(p => p[1])) * 1.15 || 1, t0 = pts[0][0], span = pts.at(-1)[0] - t0 || 1;
  const X = t => (t - t0) / span * w, Y = v => h - 2 - Math.min(1, v / top) * (h - 6);
  // Break the line where nothing was recorded rather than drawing across the gap.
  const typical = span / pts.length;
  let line = "", fill = "", start = null, prev = null;
  for (const [t, v] of pts) {
    const x = X(t).toFixed(1), y = Y(v).toFixed(1);
    if (prev == null || t - prev > Math.max(12, typical * 6)) {
      if (start != null) fill += `L${X(prev).toFixed(1)} ${h}L${start} ${h}Z`;
      line += `M${x} ${y}`; fill += `M${x} ${y}`; start = x;
    } else { line += `L${x} ${y}`; fill += `L${x} ${y}`; }
    prev = t;
  }
  fill += `L${X(prev).toFixed(1)} ${h}L${start} ${h}Z`;
  put(el, html`<svg class="chart" viewBox="0 0 ${w} ${h}" height="${h}" role="img" aria-label="${label}, now ${fmt(pts.at(-1)[1])}">
    <line x1="0" x2="${w}" y1="${h - .5}" y2="${h - .5}" stroke="var(--line)"/>
    <path d="${fill}" fill="${color}" opacity=".13"/><path d="${line}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round"/>
    <g visibility="hidden"><line y1="0" y2="${h}" stroke="var(--ink-3)"/><circle r="4" fill="${color}" stroke="var(--surface)" stroke-width="2"/></g></svg>`);
  const g = el.querySelector("g");
  el.onpointermove = e => {
    const r = el.getBoundingClientRect(), t = t0 + (e.clientX - r.left) / r.width * span;
    let lo = 0, hi = pts.length - 1;
    while (hi - lo > 1) { const m = lo + hi >> 1; pts[m][0] < t ? lo = m : hi = m; }
    const p = t - pts[lo][0] < pts[hi][0] - t ? pts[lo] : pts[hi];
    g.setAttribute("visibility", "visible");
    g.children[0].setAttribute("x1", X(p[0])); g.children[0].setAttribute("x2", X(p[0]));
    g.children[1].setAttribute("cx", X(p[0])); g.children[1].setAttribute("cy", Y(p[1]));
    tip.show(e.clientX, e.clientY, html`<b>${fmt(p[1])}</b> <span class="dim">${label} at ${time(p[0])}</span>`);
  };
  el.onpointerleave = () => { g.setAttribute("visibility", "hidden"); tip.hide(); };
}

// Stacked columns: one per hour, one segment per group.
export function columns(el, rows, groups, { height = 170 } = {}) {
  const w = Math.max(300, el.clientWidth), h = height, foot = 20, now = Math.floor(Date.now() / 3600000) * 3600;
  const hours = Array.from({ length: 24 }, (_, i) => now - (23 - i) * 3600);
  const by = new Map(hours.map(t => [t, {}]));
  for (const r of rows) if (by.has(r.hour)) by.get(r.hour)[r.grp] = r.n;
  const total = o => groups.reduce((a, g) => a + (o[g.id] || 0), 0);
  const top = Math.max(1, ...[...by.values()].map(total)), slot = w / 24, bw = Math.min(24, slot - 4);
  put(el, html`<svg class="chart" viewBox="0 0 ${w} ${h}" height="${h}" role="img" aria-label="Events per hour over the last 24 hours">
    ${[.5, 1].map(f => { const y = (h - foot) - f * (h - foot - 14); return html`<line x1="0" x2="${w}" y1="${y}" y2="${y}" stroke="var(--line)"/><text x="0" y="${y - 4}" font-size="11" fill="var(--ink-3)">${Math.round(top * f).toLocaleString("en-US")}</text>`; })}
    ${hours.map((t, i) => {
      let y = h - foot;
      const o = by.get(t), x = i * slot + (slot - bw) / 2, hour = new Date(t * 1000).getHours();
      return html`<g data-i="${i}"><rect x="${i * slot}" y="0" width="${slot}" height="${h}" fill="transparent"/>${groups.map(g => {
        const v = (o[g.id] || 0) / top * (h - foot - 14);
        if (v <= 0) return "";
        y -= v;
        return html`<rect x="${x}" y="${y}" width="${bw}" height="${Math.max(1, v - 2)}" rx="${Math.min(2, v / 2)}" fill="${g.color}"/>`;
      })}${i % 4 === 3 ? html`<text x="${i * slot + slot / 2}" y="${h - 4}" text-anchor="middle" font-size="11" fill="var(--ink-3)">${String(hour).padStart(2, "0")}:00</text>` : ""}</g>`;
    })}<line x1="0" x2="${w}" y1="${h - foot}" y2="${h - foot}" stroke="var(--line-2)"/></svg>`);
  $$("g[data-i]", el).forEach(g => {
    const t = hours[g.dataset.i], o = by.get(t);
    g.onpointermove = e => tip.show(e.clientX, e.clientY, html`<b>${time(t).slice(0, 5)}</b> ${groups.map(k => html`<div class="tag"><i class="dot ${k.id}"></i>${k.label} ${(o[k.id] || 0).toLocaleString("en-US")}</div><br>`)}`);
    g.onpointerleave = tip.hide;
  });
}
