import { html, put, $, api, query, stamp, count, sev, conf, seg, Table } from "../ui.js";
import { filters } from "./common.js";

export const security = {
  title: "Security Centre", every: 5000, fill: true,
  mount(el) {
    const state = { status: "open", severity: "", q: "" };
    put(el, html`<div class="filters">${seg("status", "open", [["open", "Open"], ["acknowledged", "Acknowledged"], ["resolved", "Resolved"], ["", "All"]])}
      ${seg("severity", "", [["", "Any severity"], ["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]])}</div><div id="t"></div>`);
    const table = new Table($("#t", el), {
      key: a => a.id, open: a => "alert:" + a.id, emptyText: ["No alerts here", "Periscope checks every new process, file change, connection and tool call against your policies."],
      cols: [
        { key: "sev", label: "Severity", w: "110px", render: a => sev(a.severity) }, { key: "title", label: "Alert", render: a => html`<b>${a.title}</b>` },
        { key: "count", label: "Seen", r: 1, w: "70px", render: a => a.count }, { key: "conf", label: "Confidence", w: "160px", render: a => conf(a.confidence) },
        { key: "enf", label: "Outcome", w: "170px", render: a => a.enforcement[0].toUpperCase() + a.enforcement.slice(1) }, { key: "last", label: "Last seen", w: "130px", cls: "num", render: a => stamp(a.last) },
      ],
    });
    const refresh = async () => table.set(await api("/alerts" + query({ status: state.status, severity: state.severity })));
    filters(el, state, refresh); refresh();
    return { refresh, onAlert: refresh };
  },
};
