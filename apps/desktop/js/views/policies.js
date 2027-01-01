import { html, put, $, $$, api, toast, stamp, count, plural, sev, confirmBox } from "../ui.js";

const RESPONSE = { alert: "Alert only", propose_suspend: "Propose suspend", propose_terminate: "Propose terminate" };
export const policies = {
  title: "Policy Manager",
  mount(el) {
    put(el, html`<div class="notice">Policies only watch and alert. When one proposes an action, it waits for your approval on the Approvals screen.</div><div class="stack" id="p"></div>`);
    let rows = [];
    const save = async (id, patch) => { try { const p = await api("/policies/" + id, { method: "PATCH", body: patch }); toast(`Saved ${p.name} as version ${p.version}`); return true; } catch (e) { toast(e.message, true); return false; } finally { refresh(); } };
    const refresh = async () => {
      rows = await api("/policies");
      const cats = [...new Set(rows.map(p => p.category))];
      put($("#p", el), html`${cats.map(c => html`<div class="panel"><header><h2>${c}</h2></header>${rows.filter(p => p.category === c).map(p => html`<div class="policy ${p.enabled ? "" : "off"}">
        <input type="checkbox" class="switch" role="switch" aria-label="${p.name}" data-toggle="${p.id}" ${p.enabled ? "checked" : ""}><div><div class="p-name">${p.name}</div><div class="p-desc">${p.description}</div></div>
        ${sev(p.severity)}<span class="soft">${RESPONSE[p.response]}${p.hits ? html`<br><span class="dim">${plural(p.hits, "match", "matches")}</span>` : ""}</span><button class="btn small" data-edit="${p.id}">Edit</button></div>`)}</div>`)}`);
    };
    el.addEventListener("change", e => { if (e.target.dataset.toggle) save(e.target.dataset.toggle, { enabled: e.target.checked }); });
    el.addEventListener("click", async e => { const id = e.target.closest("[data-edit]")?.dataset.edit; if (id) edit(rows.find(p => p.id === id)); });
    async function edit(p) {
      const hist = await api(`/policies/${p.id}/history`), d = $("#dialog"), lines = v => v.join("\n"), split = s => s.split("\n").map(x => x.trim()).filter(Boolean);
      const NAMES = { patterns: "Patterns (regular expressions, one per line)", agents_only: "Only for commands run by agents", low_for_others: "Use low severity when the program does not belong to an agent", deny: "Denied destinations (domain, IP or range, one per line)", ports: "Expected ports (one per line)", parents: "Parent programs (one per line)", children: "Child programs (one per line)", count: "How many", seconds: "Within how many seconds", percent: "Percent", z: "Standard deviations", min_samples: "Samples needed" };
      const fields = Object.entries(p.params).filter(([k]) => k !== "event" && k !== "min_samples");
      const pick = confirmBox(html`<h2>${p.name}</h2><div class="soft">${p.description}</div>
        <label class="field"><span>Severity</span><select name="severity">${["low", "medium", "high", "critical"].map(s => html`<option ${s === p.severity ? "selected" : ""}>${s}</option>`)}</select></label>
        <label class="field"><span>Response</span><select name="response">${Object.entries(RESPONSE).map(([k, v]) => html`<option value="${k}" ${k === p.response ? "selected" : ""}>${v}</option>`)}</select></label>
        ${fields.map(([k, v]) => typeof v === "boolean" ? html`<label class="field check"><input type="checkbox" name="p:${k}" ${v ? "checked" : ""}>${NAMES[k] || k}</label>` : Array.isArray(v) ? html`<label class="field"><span>${NAMES[k] || k}</span><textarea name="p:${k}" rows="4" spellcheck="false">${lines(v)}</textarea></label>`
          : html`<label class="field"><span>${NAMES[k] || k}</span><input type="number" min="1" name="p:${k}" value="${v}"></label>`)}
        <label class="field"><span>Exceptions, one per line</span><textarea name="exceptions" rows="3" spellcheck="false" placeholder="Text in the command, path or program name">${lines(p.exceptions)}</textarea></label>
        ${hist.length > 1 ? html`<label class="field"><span>Restore an earlier version</span><select name="roll"><option value="">Keep version ${p.version}</option>${hist.slice(1).map(h => html`<option value="${h.version}">Version ${h.version}, ${stamp(h.ts)}</option>`)}</select></label>` : ""}`,
        [{ label: "Cancel", value: null }, { label: "Save", value: "save", cls: "primary" }]);
      const form = n => $(`[name="${n}"]`, d), start = Object.fromEntries($$("[name]", d).map(x => [x.name, x.type === "checkbox" ? x.checked : x.value]));
      if (await pick !== "save") return;
      const roll = form("roll")?.value;
      if (roll) { try { await api(`/policies/${p.id}/rollback/${roll}`, { method: "POST" }); toast(`Restored version ${roll}`); } catch (e) { toast(e.message, true); } return refresh(); }
      const patch = {}, params = {};
      for (const x of $$("[name]", d)) {
        const v = x.type === "checkbox" ? x.checked : x.value;
        if (v === start[x.name]) continue;
        if (x.name.startsWith("p:")) { const k = x.name.slice(2); params[k] = x.type === "checkbox" ? v : x.type === "number" ? Number(v) : k === "ports" ? split(v).map(Number) : split(v); }
        else patch[x.name] = x.name === "exceptions" ? split(v) : v;
      }
      if (Object.keys(params).length) patch.params = params;
      if (Object.keys(patch).length) save(p.id, patch);
    }
    refresh();
    return {};
  },
};
