import { html, put, $, api, query, stamp, plural, base, sev, conf, link, seg, Table } from "../ui.js";
import { search, filters } from "./common.js";

export const files = {
  title: "File Monitor", every: 3000, fill: true,
  mount(el) {
    const state = { q: "", kind: "", sensitive: false }, WORD = { FILE_CREATE: "Created", FILE_MODIFY: "Modified", FILE_DELETE: "Deleted", FILE_RENAME: "Renamed", FILE_ACL_CHANGE: "Permissions" };
    put(el, html`<div class="filters">${search("Search paths")}${seg("kind", "", [["", "All"], ["CREATE", "Created"], ["MODIFY", "Modified"], ["RENAME", "Renamed"], ["DELETE", "Deleted"]])}
      <label class="check"><input type="checkbox" data-flag="sensitive">Sensitive only</label><span class="dim" id="w"></span></div><div id="t"></div>`);
    const table = new Table($("#t", el), {
      key: e => e.event_id, open: e => "event:" + e.event_id, emptyText: ["No file changes match", "Changes in watched folders appear here. Choose folders in System Health."],
      cols: [
        { key: "ts", label: "Time", w: "128px", cls: "num", render: e => stamp(e.ts) },
        { key: "op", label: "Change", w: "104px", render: e => WORD[e.event_type] },
        { key: "name", label: "Name", w: "24%", render: e => html`<b>${base(e.attributes.path)}</b>${e.attributes.sensitive ? html` <span class="sev sev-high">Sensitive</span>` : ""}` },
        { key: "path", label: "Folder", render: e => html`<span class="mono dim">${e.attributes.path.slice(0, -base(e.attributes.path).length - 1)}</span>` },
        { key: "by", label: "Changed by", w: "130px", render: e => e.agent_id ? link("session", e.agent_session_id, e.agent_id) : html`<span class="dim">Unknown</span>` },
        { key: "conf", label: "Attribution", w: "150px", render: e => conf(e.attribution_confidence) },
      ],
    });
    let turn = 0;
    const refresh = async () => {
      const t = ++turn, d = await api("/files" + query({ ...state, limit: 250 }));
      if (t !== turn) return;
      table.set(d.events); $("#w", el).textContent = `Watching ${plural(d.watched.length, "folder")}`; $("#w", el).title = d.watched.join("\n");
    };
    filters(el, state, refresh); refresh();
    return { refresh };
  },
};
