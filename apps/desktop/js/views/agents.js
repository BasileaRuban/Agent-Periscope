import { html, put, $, api, ago, count, conf, dot, link, Table } from "../ui.js";
import { sessionName, search, filters } from "./common.js";

export const agents = {
  title: "Agent Monitor", every: 3000, fill: true,
  mount(el, app) {
    const state = { q: "" };
    put(el, html`<div class="filters">${search("Search sessions")}</div><div id="t"></div>`);
    const table = new Table($("#t", el), {
      key: s => s.id, open: s => "session:" + s.id, sort: null, rowClass: s => s.status === "ended" ? "dead" : "",
      emptyText: ["No agent sessions yet", "Sessions from Claude Code, Codex and connected agents appear here."],
      cols: [
        { key: "name", label: "Session", render: s => html`<b>${sessionName(s)}</b>`, sort: s => sessionName(s).toLowerCase() },
        { key: "agent", label: "Agent", w: "118px", render: s => s.agent_name, sort: s => s.agent_name },
        { key: "status", label: "Status", w: "96px", render: s => s.status === "active" ? html`<span class="tag">${dot("active")}Working</span>` : s.status === "idle" ? "Idle" : s.status === "failed" ? "Failed" : "Ended", sort: s => s.status },
        { key: "model", label: "Model", w: "150px", render: s => s.model || html`<span class="dim">Not reported</span>` },
        { key: "calls", label: "Tool calls", r: 1, w: "90px", render: s => count(s.calls), sort: s => s.calls },
        { key: "fail", label: "Failed", r: 1, w: "76px", render: s => s.failures || html`<span class="dim">0</span>`, sort: s => s.failures },
        { key: "tok", label: "Tokens in / out", r: 1, w: "130px", render: s => s.tokens_in || s.tokens_out ? `${count(s.tokens_in)} / ${count(s.tokens_out)}` : "", sort: s => s.tokens_in },
        { key: "last", label: "Last active", w: "130px", render: s => ago(s.last), sort: s => s.last },
        { key: "conf", label: "Process link", w: "150px", render: s => conf(s.assoc_conf) },
      ],
    });
    let rows = [];
    const show = () => table.set(rows.filter(s => `${sessionName(s)} ${s.agent_name} ${s.cwd} ${s.model}`.toLowerCase().includes(state.q.toLowerCase())));
    const refresh = async () => { rows = await api("/agent-sessions"); show(); };
    filters(el, state, show); refresh();
    return { refresh };
  },
};
