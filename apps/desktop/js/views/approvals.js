import { html, put, $, api, time, stamp, empty, Table } from "../ui.js";

export const approvals = {
  title: "Approvals", every: 3000,
  mount(el, app) {
    put(el, html`<div class="stack"><div class="panel"><header><h2>Waiting for you</h2></header><div id="w"></div></div><div class="panel"><header><h2>Audit record</h2><span class="end">Every request, decision and setting change</span></header><div id="t"></div></div></div>`);
    const table = new Table($("#t", el), {
      key: r => r.id, emptyText: ["Nothing recorded yet", ""],
      cols: [{ key: "ts", label: "Time", w: "140px", cls: "num", render: r => stamp(r.ts) }, { key: "actor", label: "By", w: "130px", render: r => r.actor }, { key: "action", label: "Action", w: "190px", render: r => r.action },
        { key: "target", label: "Target", render: r => r.target }, { key: "outcome", label: "Outcome", w: "160px", render: r => r.outcome }, { key: "detail", label: "Detail", w: "28%", render: r => html`<span class="dim" title="${r.detail}">${r.detail}</span>` }],
    });
    let shown = "";
    const refresh = async () => {
      const [p, a] = await Promise.all([api("/approvals?status=pending"), api("/audit")]);
      const h = html`${p.map(c => html`<div class="agent-row" style="cursor:default"><b>${c.action[0].toUpperCase() + c.action.slice(1)} ${c.target.name}, PID ${c.target.pid}</b><span class="row"><button class="btn small" data-decide="reject" data-id="${c.id}">Reject</button><button class="btn small primary" data-decide="approve" data-id="${c.id}">Approve</button></span>
        <span class="sub">${c.reason || "No reason given"}, asked by ${c.origin} at ${time(c.created)}</span></div>`)}`;
      if (String(h) !== shown || !p.length) put($("#w", el), p.length ? h : empty("No requests waiting"));
      shown = String(h); table.set(a);
    };
    el.addEventListener("click", async e => { const b = e.target.closest("[data-decide]"); if (!b) return; b.disabled = true; await app.decide(b.dataset.id, b.dataset.decide); refresh(); });
    refresh();
    return { refresh };
  },
};
