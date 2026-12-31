import { html, put, $, $$, api, bytes, count, plural, seg, Table } from "../ui.js";
import { search, filters } from "./common.js";

export const processes = {
  title: "Process Explorer", every: 2000, fill: true,
  mount(el) {
    const state = { q: "", view: "tree", agent: false }, closed = new Set();
    put(el, html`<div class="filters">${search("Search name, PID or command")}${seg("view", "tree", [["tree", "Tree"], ["list", "List"]])}<label class="check"><input type="checkbox" data-flag="agent">Agents only</label><span class="dim" id="n"></span></div><div id="t"></div>`);
    const heat = (v, max) => v > 0 ? `--w:${Math.min(100, v / max * 100).toFixed(1)}%` : "--w:0%";
    let rows = [], maxMem = 1;
    const table = new Table($("#t", el), {
      key: p => p.piid, open: p => "process:" + p.piid, onSort: () => { state.view = "list"; $$("[data-seg=view]", el).forEach(b => b.setAttribute("aria-pressed", String(b.dataset.value === "list"))); show(); }, emptyText: ["No process matches", ""],
      cols: [
        { key: "name", label: "Process", w: "34%", sort: p => p.name.toLowerCase(), render: p => html`<span class="tree-pad" style="width:${(p.depth || 0) * 16}px"></span>${p.kids ? html`<button class="twist" data-twist="${p.piid}" aria-label="${closed.has(p.piid) ? "Expand" : "Collapse"} ${p.name}">${closed.has(p.piid) ? "▸" : "▾"}</button>` : html`<span class="twist"></span>`} <b style="font-weight:560">${p.name}</b>${p.is_self ? html` <span class="dim">Periscope</span>` : ""}` },
        { key: "agent", label: "Agent", w: "120px", sort: p => p.agent_name || "", render: p => p.agent_name || "" },
        { key: "pid", label: "PID", r: 1, w: "76px", sort: p => p.pid, render: p => p.pid },
        { key: "cpu", label: "CPU", r: 1, w: "84px", cls: "heat", style: p => heat(p.cpu, 100), sort: p => p.cpu, render: p => p.cpu >= .05 ? p.cpu.toFixed(1) + "%" : html`<span class="dim">0</span>` },
        { key: "mem", label: "Memory", r: 1, w: "98px", cls: "heat", style: p => heat(p.private, maxMem), sort: p => p.private, render: p => bytes(p.private) },
        { key: "gpu", label: "GPU", r: 1, w: "70px", sort: p => p.gpu || 0, render: p => p.gpu == null ? "–" : p.gpu ? p.gpu.toFixed(1) + "%" : html`<span class="dim">0</span>` },
        { key: "io", label: "Disk I/O", r: 1, w: "92px", sort: p => p.read_rate + p.write_rate, render: p => p.read_rate + p.write_rate > 500 ? bytes(p.read_rate + p.write_rate) + "/s" : html`<span class="dim">0</span>` },
        { key: "thr", label: "Threads", r: 1, w: "78px", sort: p => p.threads, render: p => p.threads },
        { key: "han", label: "Handles", r: 1, w: "82px", sort: p => p.handles, render: p => count(p.handles) },
      ],
    });
    const show = () => {
      const q = state.q.toLowerCase(), hit = p => (!state.agent || p.agent_root) && (!q || `${p.name} ${p.pid} ${p.cmdline || ""} ${p.agent_name || ""}`.toLowerCase().includes(q));
      maxMem = Math.max(1, ...rows.map(p => p.private));
      const found = rows.filter(hit);
      $("#n", el).textContent = plural(found.length, "process", "processes");
      if (state.view === "list" || table.sort) {
        if (state.view === "tree") { table.sort = null; table.head(); } else {
          const s = table.sort || { key: "cpu", desc: true }, get = table.cols.find(c => c.key === s.key).sort;
          return table.set(found.map(p => ({ ...p, depth: 0, kids: 0 })).sort((a, b) => { const x = get(a), y = get(b); return (x < y ? -1 : x > y ? 1 : 0) * (s.desc ? -1 : 1); }));
        }
      }
      // In tree view keep the ancestors of a match, so its place stays visible.
      const by = new Map(rows.map(p => [p.piid, p])), keep = new Set();
      for (let p of found) while (p && !keep.has(p.piid)) { keep.add(p.piid); p = by.get(p.ppiid); }
      const kids = new Map(), out = [];
      for (const p of rows) if (keep.has(p.piid)) { const k = by.has(p.ppiid) ? p.ppiid : ""; (kids.get(k) || kids.set(k, []).get(k)).push(p); }
      const walk = (id, depth) => (kids.get(id) || []).sort((a, b) => a.name.localeCompare(b.name) || a.start - b.start).forEach(p => {
        const n = (kids.get(p.piid) || []).length;
        out.push({ ...p, depth, kids: n });
        if (n && !(closed.has(p.piid) && !q)) walk(p.piid, depth + 1);
      });
      walk("", 0); table.set(out);
    };
    el.addEventListener("click", e => { const b = e.target.closest("[data-twist]"); if (b) { e.stopPropagation(); closed.has(b.dataset.twist) ? closed.delete(b.dataset.twist) : closed.add(b.dataset.twist); show(); } });
    const refresh = async () => { rows = await api("/processes"); show(); };
    filters(el, state, show); refresh();
    return { refresh };
  },
};
