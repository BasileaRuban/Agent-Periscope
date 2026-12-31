import { html, put, $, api, ago, bytes, plural, dot, empty, link, Table } from "../ui.js";
import { columns } from "../charts.js";
import { sessionName } from "./common.js";

const GROUPS = [{ id: "agents", label: "Agents", color: "var(--s1)" }, { id: "processes", label: "Processes", color: "var(--s2)" }, { id: "files", label: "Files", color: "var(--s3)" }, { id: "network", label: "Network", color: "var(--s4)" }];
export const behaviour = {
  title: "Behaviour Analysis", every: 6000,
  mount(el) {
    put(el, html`<div class="stack"><div class="panel"><header><h2>Activity in the last 24 hours</h2><span class="end legend">${GROUPS.map(g => html`<span>${dot(g.id)}${g.label}</span>`)}</span></header><div class="pad" id="h"></div></div>
      <div class="grid cols-2" style="align-items:start"><div class="panel"><header><h2>What agents have been doing</h2></header><div id="s"></div></div>
      <div class="panel"><header><h2>Compared with normal</h2><span class="end" id="b"></span></header><div id="t"></div></div></div></div>`);
    const table = new Table($("#t", el), {
      key: r => r.name, open: r => "process:" + r.piid, emptyText: ["Learning what is normal", "Each program needs about 10 minutes of samples."],
      cols: [
        { key: "name", label: "Program", render: r => html`<b>${r.name}</b>${r.count > 1 ? html` <span class="dim">${r.count} processes</span>` : ""}` },
        { key: "cpu", label: "CPU / usual", r: 1, w: "120px", render: r => html`${r.cpu.toFixed(1)}% <span class="dim">/ ${r.base_cpu.toFixed(1)}%</span>` },
        { key: "mem", label: "Memory / usual", r: 1, w: "150px", render: r => html`${bytes(r.mem)} <span class="dim">/ ${bytes(r.base_mem)}</span>` },
        { key: "score", label: "Deviation", r: 1, w: "92px", render: r => r.score == null ? html`<span class="dim">Learning</span>` : r.score.toFixed(1) + " σ" },
      ],
    });
    let hours = [];
    const chart = () => columns($("#h", el), hours, GROUPS);
    const refresh = async () => {
      const d = await api("/behaviour");
      hours = d.hours; if (!$("#h:hover", el)) chart();
      $("#b", el).textContent = `${d.ready} of ${plural(d.programs, "program")} learned`;
      put($("#s", el), d.sessions.length ? html`${d.sessions.map(x => html`<div class="summary-card"><div class="row"><b>${link("session", x.session.id, sessionName(x.session))}</b><span class="dim">${x.session.agent_name}, ${ago(x.session.last)}</span></div>
        <p>${x.facts.join(" ")}</p>${x.inferences.length ? html`<p class="dim">Inferred: ${x.inferences.join(" ")}</p>` : ""}</div>`)}<div class="summary-card dim">Written by fixed rules from recorded events. No AI model is involved.</div>` : empty("No sessions yet"));
      table.set(d.processes.slice(0, 25));
    };
    refresh();
    return { refresh, onTheme: chart };
  },
};
