import { html, put, $, api, query, stamp, dur, exitCode, dot, seg, Table } from "../ui.js";
import { statusText, shortCmd, search, filters } from "./common.js";

export const commands = {
  title: "Command Monitor", every: 2500, fill: true,
  mount(el) {
    const state = { q: "", kind: "all", agent: false };
    put(el, html`<div class="filters">${search("Search commands and arguments")}${seg("kind", "all", [["all", "All"], ["process", "Process launches"], ["tool", "Agent tool calls"]])}
      <label class="check"><input type="checkbox" data-flag="agent">Started by an agent</label></div><div id="t"></div>`);
    const table = new Table($("#t", el), {
      key: r => r.record + r.id, open: r => r.record === "tool" ? `tool:${r.id}|${r.session_id}` : "process:" + r.piid, emptyText: ["No commands match", "New launches appear within a second."],
      cols: [
        { key: "start", label: "Time", w: "128px", cls: "num", render: r => stamp(r.start) },
        { key: "record", label: "Type", w: "96px", render: r => html`<span class="tag">${dot(r.record === "tool" ? "agents" : "processes")}${r.record === "tool" ? "Tool call" : "Process"}</span>` },
        { key: "title", label: "Name", w: "150px", render: r => html`<b>${r.title}</b>` },
        { key: "detail", label: "Command", render: r => r.detail ? html`<span class="mono" title="${r.detail}">${shortCmd(r.detail)}</span>` : r.record === "tool" ? "" : html`<span class="dim">Not readable</span>` },
        { key: "parent", label: "Started by", w: "150px", render: r => r.parent || html`<span class="dim">Unknown</span>` },
        { key: "dur", label: "Duration", r: 1, w: "86px", render: r => r.end ? dur(r.end - r.start) : html`<span class="st-running">Running</span>` },
        { key: "res", label: "Result", r: 1, w: "100px", render: r => r.record === "tool" ? statusText(r.status) : r.end ? html`<span class="${r.exit_code ? "st-failed" : ""}">${r.exit_code == null ? "Unknown" : "Exit " + exitCode(r.exit_code)}</span>` : "" },
      ],
    });
    let turn = 0;
    const refresh = async () => { const t = ++turn, rows = await api("/commands" + query({ ...state, kind: state.agent && state.kind === "all" ? "all" : state.kind, limit: 200 })); if (t === turn) table.set(rows); };
    filters(el, state, refresh); refresh();
    return { refresh };
  },
};
