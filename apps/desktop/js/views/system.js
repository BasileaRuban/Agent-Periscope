import { html, put, $, $$, api, toast, confirmBox, stamp, dur, bytes, count, download } from "../ui.js";

export const system = {
  title: "System Health", every: 3000,
  mount(el) {
    put(el, html`<div class="stack"><div class="stats" id="st"></div><div class="grid cols-2" style="align-items:start"><div class="stack"><div class="panel"><header><h2>Collectors</h2></header><div id="c"></div></div><div class="panel"><header><h2>What Periscope cannot see</h2></header><div class="pad soft"><ul class="facts" id="lim"></ul></div></div><div class="panel"><header><h2>History encryption</h2></header><div id="enc"></div></div><div class="panel"><header><h2>Export</h2></header><div class="pad row"><button type="button" class="btn" data-export="json">Events as JSON</button><button type="button" class="btn" data-export="csv">Events as CSV</button><span class="dim">Newest 20,000, secrets masked. Exported files are not encrypted</span></div></div></div>
      <form class="panel" id="f"><header><h2>Settings</h2></header><div class="pad" id="fs"></div></form></div></div>`);
    const LISTS = { watch_paths: ["Watched folders", "Agent working folders are added by themselves when the option below is on."], sensitive_paths: ["Sensitive files and folders", "Checked for changes, owner and permissions. Contents are never opened."], exclude_names: ["Ignored folder names", ""], custom_agents: ["Your own agents", "One per line: Display name = text found in its command line"] };
    const NUMS = { process_interval: ["Process check, seconds", .1], network_interval: ["Network check, seconds", .5], resource_interval: ["Resource sample, seconds", .5], retention_days: ["Keep history, days", 1] };
    api("/settings").then(s => put($("#fs", el), html`${Object.entries(LISTS).map(([k, [l, n]]) => html`<label class="field"><span>${l}</span><textarea name="${k}" rows="${k === "custom_agents" ? 2 : 4}" spellcheck="false">${s[k].join("\n")}</textarea>${n ? html`<small>${n}</small>` : ""}</label>`)}
      <div class="grid cols-2" style="gap:0 16px">${Object.entries(NUMS).map(([k, [l, step]]) => html`<label class="field"><span>${l}</span><input type="number" name="${k}" step="${step}" value="${s[k]}" style="width:100%"></label>`)}</div>
      <label class="field check"><input type="checkbox" name="auto_watch_agents" ${s.auto_watch_agents ? "checked" : ""}>Watch folders that agents work in</label><br><label class="field check"><input type="checkbox" name="capture_arguments" ${s.capture_arguments ? "checked" : ""}>Record command-line arguments</label><br><label class="field check"><input type="checkbox" name="notifications" ${s.notifications ? "checked" : ""}>Windows notifications for high and critical alerts</label>
      <div class="row" style="margin-top:18px"><button class="btn primary">Save settings</button></div>`));
    el.addEventListener("click", e => { const f = e.target.closest("[data-export]")?.dataset.export; if (f) download(`/events/export?format=${f}`).catch(x => toast(x.message, true)); });
    $("#f", el).onsubmit = async e => {
      e.preventDefault();
      const body = {};
      for (const x of $$("[name]", e.target)) body[x.name] = x.type === "checkbox" ? x.checked : x.type === "number" ? Number(x.value) : x.value.split("\n").map(v => v.trim()).filter(Boolean);
      try { await api("/settings", { method: "PATCH", body }); toast("Settings saved"); } catch (err) { toast(err.message, true); }
    };
    const field = (name, label, auto) => html`<label class="field"><span>${label}</span><input type="password" name="${name}" autocomplete="${auto}" style="width:100%"></label>`;
    const value = name => $(`#dialog [name=${name}]`)?.value ?? "";
    const showEnc = s => { enc = s; put($("#enc", el), html`<div class="agent-row" style="cursor:default"><b>Encrypted</b><span class="soft">On</span><span class="sub" style="white-space:normal">${s.password ? "Opens with your password each time Periscope starts." : "Your Windows account opens it. You do not need to type anything."}</span></div>
      <div class="agent-row" style="cursor:default"><b>Recovery key</b><button type="button" class="btn small ${s.recovery ? "" : "primary"}" data-enc="recovery">${s.recovery ? "Replace" : "Make one"}</button><span class="sub" style="white-space:normal">${s.recovery ? "Made. It opens the history if you forget the password or Windows is reset." : "Not made yet. Without it, the history is lost if Windows is reset."}</span></div>
      <div class="agent-row" style="cursor:default"><b>Password</b><span class="row">${s.password ? html`<button type="button" class="btn small" data-enc="remove">Turn off</button>` : ""}<button type="button" class="btn small" data-enc="password">${s.password ? "Change" : "Set a password"}</button></span><span class="sub" style="white-space:normal">${s.password ? "On" : "Optional. You would type it each time Periscope starts."}</span></div>`); };
    let enc = {};
    const current = () => enc.password ? field("current", "Current password", "current-password") : "";
    const makeKey = async () => {
      if (!await confirmBox(html`<h2>${enc.recovery ? "Replace the recovery key?" : "Make a recovery key"}</h2><p class="soft">The key is shown once. Keep it in a password manager or on paper, not on this computer.${enc.recovery ? " The earlier key stops working." : ""}</p>${current()}`, [{ label: "Cancel", value: false }, { label: "Show the key", value: true, cls: "primary" }])) return false;
      const r = await api("/encryption/recovery", { method: "POST", body: { current: value("current") } });
      showEnc(r);
      const box = confirmBox(html`<h2>Your recovery key</h2><pre id="rkey" style="font-size:16px;white-space:pre-wrap;user-select:all">${r.recovery_key}</pre><p class="soft">Save it now. Periscope cannot show it again.</p>`, [{ label: "I have saved it", value: true, cls: "primary" }]);
      await box; put($("#dialog"), ""); return true;
    };
    const setPassword = async () => {
      if (!enc.recovery && !await makeKey()) return;
      if (!await confirmBox(html`<h2>${enc.password ? "Change the password" : "Set a password"}</h2><p class="soft">You type it in the terminal each time Periscope starts. Nothing is recorded until you do. Use at least ${enc.minimum} characters.</p>${current()}${field("new", "New password", "new-password")}${field("again", "Repeat it", "new-password")}`, [{ label: "Cancel", value: false }, { label: "Save", value: true, cls: "primary" }])) return;
      if (value("new") !== value("again")) throw new Error("The two passwords were different. Nothing was changed.");
      showEnc(await api("/encryption/password", { method: "POST", body: { current: value("current"), new: value("new") } })); toast("Password saved. You need it the next time Periscope starts.");
    };
    const removePassword = async () => {
      if (!await confirmBox(html`<h2>Turn off the password?</h2><p class="soft">The history stays encrypted. Your Windows account opens it.</p>${current()}`, [{ label: "Cancel", value: false }, { label: "Turn off", value: true, cls: "primary" }])) return;
      showEnc(await api("/encryption/password/remove", { method: "POST", body: { current: value("current") } })); toast("Password turned off");
    };
    el.addEventListener("click", async e => {
      const what = e.target.closest("[data-enc]")?.dataset.enc; if (!what) return;
      try { await { recovery: makeKey, password: setPassword, remove: removePassword }[what](); } catch (x) { toast(x.message, true); } finally { if (!$("#dialog").open) put($("#dialog"), ""); }
    });
    api("/encryption").then(showEnc).catch(e => toast(e.message, true));
    const refresh = async () => {
      const h = await api("/system/health"), stat = (l, v, n = "") => html`<div><div class="dim">${l}</div><div class="big num">${v}</div><div class="dim">${n}</div></div>`;
      put($("#st", el), html`${stat("Running for", dur(h.uptime))}${stat("Events per second", h.rate.at(-1) ?? 0, `${count(h.events)} stored`)}${stat("Queue", count(h.queue), `of ${count(h.queue_max)}`)}${stat("Dropped events", count(h.dropped), h.dropped ? "Raise the check intervals" : "None lost")}${stat("Storage", bytes(h.db_bytes), h.oldest ? `Since ${stamp(h.oldest)}` : "")}`);
      put($("#lim", el), html`${h.limits.map(x => html`<li>${x}</li>`)}`);
      const NAME = { process: "Processes", resource: "Resources", network: "Network", filesystem: "Files", "claude-code": "Claude Code sessions", codex: "Codex sessions", copilot: "GitHub Copilot sessions", "process-activity": "Other agents" };
      put($("#c", el), html`${h.collectors.map(c => html`<div class="agent-row" style="cursor:default"><b>${NAME[c.name] || c.name}</b><span class="${c.status === "ok" ? "soft" : "st-failed"}">${c.status === "ok" ? "Working" : "Failing"}</span><span class="sub">${c.detail || "No problems"}${c.ms != null ? `, last check took ${c.ms} ms` : ""}</span></div>`)}
        ${Object.entries(h.failed_watches).map(([p, m]) => html`<div class="agent-row"><b>${p}</b><span class="st-failed">Not watched</span><span class="sub">${m}</span></div>`)}
        ${h.gaps.map(g => html`<div class="agent-row" data-open="event:${g.event_id}"><b>Gap in the record</b><span class="dim">${stamp(g.ts)}</span><span class="sub">${g.summary}</span></div>`)}`);
    };
    refresh();
    return { refresh };
  },
};
