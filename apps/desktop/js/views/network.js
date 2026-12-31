import { html, put, $, api, query, stamp, dur, seg, Table } from "../ui.js";
import { search, filters } from "./common.js";

export const network = {
  title: "Network Monitor", every: 3000, fill: true,
  mount(el) {
    const state = { q: "", scope: "public", tab: "connections", open: false };
    put(el, html`<div class="filters">${seg("tab", "connections", [["connections", "Connections"], ["listeners", "Listening ports"]])}<span class="row" id="cf">${search("Search program, domain or address")}${seg("scope", "public", [["public", "Internet"], ["private", "Local network"], ["loopback", "This computer"], ["", "All"]])}
      <label class="check"><input type="checkbox" data-flag="open">Open now</label></span></div><div id="t" ></div><div id="l" hidden></div>`);
    const table = new Table($("#t", el), {
      key: c => c.id, open: c => c.piid ? "process:" + c.piid : "", rowClass: c => c.closed ? "dead" : "", emptyText: ["No connections match", "Very short connections can be missed between checks."],
      cols: [
        { key: "first", label: "Opened", w: "128px", cls: "num", render: c => stamp(c.first) },
        { key: "name", label: "Program", w: "18%", render: c => html`<b>${c.name}</b>` },
        { key: "agent", label: "Agent", w: "110px", render: c => c.agent_name || "" },
        { key: "dir", label: "Direction", w: "92px", render: c => c.direction === "inbound" ? "Inbound" : "Outbound" },
        { key: "dest", label: "Remote", render: c => c.domain ? html`${c.domain} <span class="mono dim">${c.raddr}</span>` : html`<span class="mono">${c.raddr}</span>` },
        { key: "port", label: "Port", r: 1, w: "70px", render: c => c.rport },
        { key: "local", label: "Local port", r: 1, w: "88px", render: c => c.lport },
        { key: "dur", label: "Seen for", r: 1, w: "92px", render: c => dur((c.closed ? c.last : Date.now() / 1000) - c.first) },
        { key: "state", label: "State", w: "76px", render: c => c.closed ? "Closed" : "Open" },
      ],
    });
    const ports = new Table($("#l", el), {
      key: l => `${l.pid}|${l.addr}|${l.port}`, open: l => l.piid ? "process:" + l.piid : "", emptyText: ["Nothing is listening", ""],
      cols: [
        { key: "port", label: "Port", w: "90px", r: 1, render: l => l.port }, { key: "name", label: "Program", render: l => html`<b>${l.name}</b>` }, { key: "pid", label: "PID", w: "90px", r: 1, render: l => l.pid },
        { key: "addr", label: "Address", render: l => html`<span class="mono">${l.addr}</span>` }, { key: "exp", label: "Reachable from", render: l => l.exposed ? "Your network, unless the firewall blocks it" : html`<span class="dim">This computer only</span>` },
      ],
    });
    let turn = 0;
    const refresh = async () => {
      const t = ++turn, d = await api("/network" + query({ q: state.q, scope: state.scope, open: state.open }));
      if (t !== turn) return;
      const list = state.tab === "listeners";
      $("#t", el).hidden = $("#cf", el).hidden = list; $("#l", el).hidden = !list;
      list ? ports.set(d.listeners) : table.set(d.connections);
    };
    filters(el, state, refresh); refresh();
    return { refresh };
  },
};
