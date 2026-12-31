import { html, put, $, $$, api, toast, stamp, dur, bytes, count } from "../ui.js";

export const system = {
  title: "System Health", every: 3000,
  mount(el) {
    put(el, html`<div class="stack"><div class="stats" id="st"></div><div class="grid cols-2" style="align-items:start"><div class="stack"><div class="panel"><header><h2>Collectors</h2></header><div id="c"></div></div><div class="panel"><header><h2>What Periscope cannot see</h2></header><div class="pad soft"><ul class="facts" id="lim"></ul></div></div><div class="panel"><header><h2>Export</h2></header><div class="pad row"><a class="btn" href="/api/v1/events/export?format=json" download>Events as JSON</a><a class="btn" href="/api/v1/events/export?format=csv" download>Events as CSV</a><span class="dim">Newest 20,000, secrets masked</span></div></div></div>
      <form class="panel" id="f"><header><h2>Settings</h2></header><div class="pad" id="fs"></div></form></div></div>`);
    const LISTS = { watch_paths: ["Watched folders", "Agent working folders are added by themselves when the option below is on."], sensitive_paths: ["Sensitive files and folders", "Checked for changes, owner and permissions. Contents are never opened."], exclude_names: ["Ignored folder names", ""], custom_agents: ["Your own agents", "One per line: Display name = text found in its command line"] };
    const NUMS = { process_interval: ["Process check, seconds", .1], network_interval: ["Network check, seconds", .5], resource_interval: ["Resource sample, seconds", .5], retention_days: ["Keep history, days", 1] };
    api("/settings").then(s => put($("#fs", el), html`${Object.entries(LISTS).map(([k, [l, n]]) => html`<label class="field"><span>${l}</span><textarea name="${k}" rows="${k === "custom_agents" ? 2 : 4}" spellcheck="false">${s[k].join("\n")}</textarea>${n ? html`<small>${n}</small>` : ""}</label>`)}
      <div class="grid cols-2" style="gap:0 16px">${Object.entries(NUMS).map(([k, [l, step]]) => html`<label class="field"><span>${l}</span><input type="number" name="${k}" step="${step}" value="${s[k]}" style="width:100%"></label>`)}</div>
      <label class="field check"><input type="checkbox" name="auto_watch_agents" ${s.auto_watch_agents ? "checked" : ""}>Watch folders that agents work in</label><br><label class="field check"><input type="checkbox" name="capture_arguments" ${s.capture_arguments ? "checked" : ""}>Record command-line arguments</label>
      <div class="row" style="margin-top:18px"><button class="btn primary">Save settings</button></div>`));
    $("#f", el).onsubmit = async e => {
      e.preventDefault();
      const body = {};
      for (const x of $$("[name]", e.target)) body[x.name] = x.type === "checkbox" ? x.checked : x.type === "number" ? Number(x.value) : x.value.split("\n").map(v => v.trim()).filter(Boolean);
      try { await api("/settings", { method: "PATCH", body }); toast("Settings saved"); } catch (err) { toast(err.message, true); }
    };
    const refresh = async () => {
      const h = await api("/system/health"), stat = (l, v, n = "") => html`<div><div class="dim">${l}</div><div class="big num">${v}</div><div class="dim">${n}</div></div>`;
      put($("#st", el), html`${stat("Running for", dur(h.uptime))}${stat("Events per second", h.rate.at(-1) ?? 0, `${count(h.events)} stored`)}${stat("Queue", count(h.queue), `of ${count(h.queue_max)}`)}${stat("Dropped events", count(h.dropped), h.dropped ? "Raise the check intervals" : "None lost")}${stat("Storage", bytes(h.db_bytes), h.oldest ? `Since ${stamp(h.oldest)}` : "")}`);
      put($("#lim", el), html`${h.limits.map(x => html`<li>${x}</li>`)}`);
      const NAME = { process: "Processes", resource: "Resources", network: "Network", filesystem: "Files", "claude-code": "Claude Code sessions", codex: "Codex sessions" };
      put($("#c", el), html`${h.collectors.map(c => html`<div class="agent-row" style="cursor:default"><b>${NAME[c.name] || c.name}</b><span class="${c.status === "ok" ? "soft" : "st-failed"}">${c.status === "ok" ? "Working" : "Failing"}</span><span class="sub">${c.detail || "No problems"}${c.ms != null ? `, last check took ${c.ms} ms` : ""}</span></div>`)}
        ${Object.entries(h.failed_watches).map(([p, m]) => html`<div class="agent-row"><b>${p}</b><span class="st-failed">Not watched</span><span class="sub">${m}</span></div>`)}
        ${h.gaps.map(g => html`<div class="agent-row" data-open="event:${g.event_id}"><b>Gap in the record</b><span class="dim">${stamp(g.ts)}</span><span class="sub">${g.summary}</span></div>`)}`);
    };
    refresh();
    return { refresh };
  },
};
