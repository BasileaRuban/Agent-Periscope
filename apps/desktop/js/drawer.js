import { html, put, $, api, toast, stamp, ago, dur, bytes, count, plural, base, exitCode, sev, conf, link, confirmBox } from "./ui.js";
import { area } from "./charts.js";

const dl = rows => html`<dl>${rows.filter(r => r && r[1] !== "" && r[1] != null).map(([k, v]) => html`<dt>${k}</dt><dd>${v}</dd>`)}</dl>`;
const sect = (title, body) => html`<section><h3>${title}</h3>${body}</section>`;
const cap = s => s ? s[0].toUpperCase() + s.slice(1) : "";
const top = (title, sub, extra = "") => html`<div class="top"><div><div class="dim">${sub}</div><h2 tabindex="-1">${title}</h2>${extra}</div><button class="icon-btn" data-act="close" aria-label="Close details"><svg viewBox="0 0 16 16"><path d="M3 3l10 10M13 3L3 13"/></svg></button></div>`;
const list = (rows, f) => html`<ul class="list">${rows.map(r => html`<li>${f(r)}</li>`)}</ul>`;
const eventRow = e => html`<span class="dim num">${stamp(e.ts)}</span><span class="grow">${link("event", e.event_id, e.summary)}</span>`;
const alertRow = a => html`<span class="grow">${link("alert", a.id, a.title)}</span>${sev(a.severity)}`;

const panels = {
  async process(id) {
    const [p, ev] = await Promise.all([api("/processes/" + id), api(`/events?piid=${id}&limit=25`)]);
    return {
      every: p.running ? 2500 : 0,
      body: html`${top(p.name, p.running ? "Running process" : "Ended process")}
        <div class="row">${p.running ? html`<button class="btn small" data-do="suspend">Suspend</button><button class="btn small" data-do="resume">Resume</button><button class="btn small danger" data-do="terminate">Terminate</button>` : ""}<a class="btn small" href="#/graph/${id}">Show in graph</a></div>
        <section>${dl([["PID", p.pid], ["Agent", p.agent_name && html`${p.agent_name} ${conf(p.agent_conf)}`], ["Why", p.agent_evidence], ["Session", p.session_id && link("session", p.session_id, "Open session")], ["Tool call", p.tool && html`${link("tool", p.tool.id + "|" + p.tool.session_id, p.tool.tool)} ${conf(p.tool.link_conf)}`],
          ["Started", stamp(p.start)], ["Duration", dur((p.end || Date.now() / 1000) - p.start)], ["Ended", p.end && stamp(p.end)], ["Exit code", p.end && (p.exit_code == null ? p.end_note || "Unknown" : exitCode(p.exit_code))], ["User", p.user], ["Elevated", p.elevated == null ? "Not readable" : p.elevated ? "Yes" : "No"],
          p.running && ["Threads / handles", `${count(p.threads)} / ${count(p.handles)}`], ["Folder", p.cwd && html`<span class="mono">${p.cwd}</span>`], ["Program", p.exe && html`<span class="mono">${p.exe}</span>`]])}</section>
        ${sect("Command line", html`<pre>${p.cmdline || "The system did not allow reading it, or recording is off."}</pre>`)}
        ${p.history.length > 1 ? sect("CPU, last 5 minutes", html`<div data-chart="cpu"></div>`) : ""}${p.history.length > 1 ? sect(`Private memory, now ${bytes(p.private)}`, html`<div data-chart="mem"></div>`) : ""}
        ${sect("Started by", p.ancestors.length ? html`<div class="crumbs">${p.ancestors.map((a, i) => html`${i ? html`<span>‹</span>` : ""}${link("process", a.piid, a.name)}`)}</div>` : html`<span class="dim">Unknown. The parent had already exited.</span>`)}
        ${p.children.length ? sect("Child processes", list(p.children, c => html`<span class="grow">${link("process", c.piid, c.name)}</span><span class="dim">${c.end ? `exit ${exitCode(c.exit_code) || "unknown"}` : "running"}</span>`)) : ""}
        ${p.connections.length ? sect("Connections", list(p.connections, c => html`<span class="grow">${c.domain || c.raddr}:${c.rport}</span><span class="dim">${c.closed ? "closed" : "open"}, ${c.direction}</span>`)) : ""}
        ${p.alerts.length ? sect("Alerts", list(p.alerts, alertRow)) : ""}${ev.length ? sect("Events", list(ev, eventRow)) : ""}`,
      after(el, app) {
        const h = p.history;
        if (h.length > 1) { area($("[data-chart=cpu]", el), h.map(r => [r[0], r[1]]), { fmt: v => v.toFixed(1) + "%", label: "CPU", height: 64 }); area($("[data-chart=mem]", el), h.map(r => [r[0], r[2]]), { fmt: bytes, label: "Memory", height: 64 }); }
        el.querySelectorAll("[data-do]").forEach(b => { b.disabled = p.protected; if (p.protected) b.title = "Protected process"; b.onclick = () => app.act(b.dataset.do, p); });
      },
    };
  },
  async session(id) {
    const d = await api("/agent-sessions/" + encodeURIComponent(id)), s = d.session;
    return {
      every: s.status === "ended" ? 0 : 3000,
      body: html`${top(s.name || base(s.cwd) || "Session", s.agent_name + (s.parent_id ? " sub-agent" : " session"))}
        <div class="row"><a class="btn small" href="#/graph/${encodeURIComponent(id)}">Show in graph</a>${s.piid ? html`<button class="btn small" data-open="process:${s.piid}">Open process</button>` : ""}</div>
        ${sect("Summary", html`<ul class="facts">${d.facts.map(f => html`<li>${f}</li>`)}</ul>${d.inferences.length ? html`<p class="dim">Inferred: ${d.inferences.join(" ")}</p>` : ""}`)}
        <section>${dl([["Status", s.status === "active" ? "Working" : cap(s.status)], ["Started", stamp(s.start)], ["Last active", ago(s.last)], ["Duration", dur((s.end || s.last) - s.start)], ["Model", s.model], ["Version", s.version], ["Tokens", s.tokens_in || s.tokens_out ? `${count(s.tokens_in)} in, ${count(s.tokens_out)} out` : ""],
          ["Resources now", d.resources.procs ? `${d.resources.cpu.toFixed(1)}% CPU, ${bytes(d.resources.mem)}, ${plural(d.resources.procs, "process", "processes")}` : ""], ["Process link", conf(s.assoc_conf)], ["Parent", s.parent_id && link("session", s.parent_id, "Main session")], ["Folder", html`<span class="mono">${s.cwd}</span>`], ["Source", s.source]])}</section>
        ${d.alerts.length ? sect("Alerts", list(d.alerts, alertRow)) : ""}
        ${d.subagents.length ? sect("Sub-agents", list(d.subagents, x => html`<span class="grow">${link("session", x.id, x.name || "Sub-agent")}</span><span class="dim">${plural(x.calls, "call")}, ${ago(x.last)}</span>`)) : ""}
        ${sect("Tool calls, newest first", d.calls.length ? list(d.calls, c => html`<span class="dim num">${stamp(c.start)}</span><span class="grow">${link("tool", c.id + "|" + id, c.tool)} <span class="mono dim">${c.detail}</span></span><span class="st-${c.status}">${c.status === "completed" ? dur(c.end - c.start) : cap(c.status)}</span>`) : html`<span class="dim">None recorded.</span>`)}
        ${d.files.length ? sect("Files changed", list(d.files, f => html`<span class="grow mono" title="${f.path}">${f.path}</span><span class="dim">${plural(f.count, "time")}</span>`)) : ""}
        ${d.destinations.length ? sect("Internet destinations", list(d.destinations, x => html`<span class="grow">${x.d}</span><span class="dim">${plural(x.n, "connection")}</span>`)) : ""}`,
    };
  },
  async tool(ref) {
    const cutAt = ref.indexOf("|"), id = ref.slice(0, cutAt), sid = ref.slice(cutAt + 1), d = await api("/agent-sessions/" + encodeURIComponent(sid)), c = d.calls.find(x => x.id === id);
    if (!c) throw new Error("This tool call is older than the last 200 in its session.");
    return { every: c.status === "running" ? 2000 : 0, body: html`${top(c.tool, "Agent tool call")}<section>${dl([["Status", cap(c.status)], ["Session", link("session", sid, d.session.name || base(d.session.cwd) || "Session")], ["Started", stamp(c.start)], ["Duration", c.end && dur(c.end - c.start)], ["File", c.path && html`<span class="mono">${c.path}</span>`],
      ["Process", c.piid ? html`${link("process", c.piid, "PID " + c.piid.split("-")[0])} ${conf(c.link_conf)}` : ""], ["Error", c.error]])}</section>${c.detail ? sect("Input, secrets masked", html`<pre>${c.detail}</pre>`) : ""}` };
  },
  async alert(id) {
    const a = await api("/alerts/" + id), LABEL = { "": "Not reviewed", expected: "Expected", real_problem: "Real problem", false_alarm: "False alarm" };
    return {
      body: html`${top(a.title, "Alert", html`<div class="row" style="margin-top:6px">${sev(a.severity)}<span class="soft">${cap(a.status)}</span></div>`)}
        <div class="row">${a.status !== "resolved" ? html`${a.status === "open" ? html`<button class="btn small" data-set="acknowledged">Acknowledge</button>` : ""}<button class="btn small primary" data-set="resolved">Resolve</button>` : html`<button class="btn small" data-set="open">Reopen</button>`}
          <select aria-label="Your verdict" id="verdict">${Object.entries(LABEL).map(([k, v]) => html`<option value="${k}" ${k === (a.label || "") ? "selected" : ""}>${v}</option>`)}</select></div>
        ${sect("Observed", html`<ul class="facts">${a.facts.map(f => html`<li>${f}</li>`)}</ul>`)}${sect("Inferred", html`${a.inference}<div style="margin-top:4px">${conf(a.confidence)}</div>`)}${sect("What to do", a.recommendation)}
        <section>${dl([["First seen", stamp(a.ts)], ["Last seen", stamp(a.last)], ["Times seen", a.count], ["Outcome", cap(a.enforcement)], ["Policy", `${a.rule_id}, version ${a.rule_version}`], ["Process", a.piid && link("process", a.piid, "PID " + a.piid.split("-")[0])], ["Session", a.session_id && link("session", a.session_id, "Open session")]])}</section>
        ${sect("Evidence", list(a.events, eventRow))}`,
      after(el, app) {
        const save = async body => { try { await api("/alerts/" + id, { method: "PATCH", body }); app.open("alert", id); app.counts(); } catch (e) { toast(e.message, true); } };
        el.querySelectorAll("[data-set]").forEach(b => b.onclick = () => save({ status: b.dataset.set }));
        $("#verdict", el).onchange = e => save({ label: e.target.value || null });
      },
    };
  },
  async event(id) {
    const e = await api("/events/" + id);
    return { body: html`${top(e.summary, e.event_type.replaceAll("_", " ").toLowerCase().replace(/^./, c => c.toUpperCase()))}<section>${dl([["Time", stamp(e.ts)], ["Source", e.source_provider], ["Attribution", conf(e.attribution_confidence)], ["Why", e.attributes.attribution], ["Process", e.process_instance_id && link("process", e.process_instance_id, "PID " + e.process_instance_id.split("-")[0])],
      ["Session", e.agent_session_id && link("session", e.agent_session_id, "Open session")], ["Alert", e.attributes.alert_id && link("alert", e.attributes.alert_id, "Open alert")]])}</section>${sect("Full record", html`<pre style="max-height:none">${JSON.stringify(e, null, 2)}</pre>`)}` };
  },
};

export class Drawer {
  constructor(app) { this.app = app; this.el = $("#drawer"); this.turn = 0; }
  async open(kind, id, quiet = false) {
    const turn = ++this.turn;
    clearTimeout(this.timer);
    if (this.el.hidden) this.back = document.activeElement;
    try {
      const p = await panels[kind](id);
      if (turn !== this.turn) return;
      const fresh = this.at !== kind + id || this.el.hidden, y = this.el.scrollTop, selecting = !fresh && String(getSelection()) && this.el.contains(getSelection().anchorNode);
      if (!(quiet && (selecting || this.el.contains(document.activeElement) && document.activeElement.tagName === "SELECT"))) {
        const focus = quiet && this.el.contains(document.activeElement) ? [...this.el.querySelectorAll("button,a")].indexOf(document.activeElement) : -1;
        put(this.el, p.body); this.el.hidden = false; p.after?.(this.el, this.app); this.el.scrollTop = fresh ? 0 : y;
        if (fresh) $("h2", this.el)?.focus({ preventScroll: true }); else if (focus >= 0) this.el.querySelectorAll("button,a")[focus]?.focus({ preventScroll: true });
      }
      this.at = kind + id;
      if (p.every) this.timer = setTimeout(() => this.open(kind, id, true), p.every);
    } catch (e) { if (!quiet && turn === this.turn) toast(e.message === "Not found" ? "That record is no longer stored." : e.message, true); }
  }
  // Files, addresses and agents have no record of their own, so show what the graph knows about them.
  node(n, edges, byId) {
    this.turn++; clearTimeout(this.timer); this.at = "node" + n.id;
    put(this.el, html`${top(n.label, cap(n.kind))}${n.sub ? html`<pre>${n.sub}</pre>` : ""}${sect("Connected to", list(edges.slice(0, 80), e => {
      const other = byId.get(e.from === n.id ? e.to : e.from);
      return html`<span class="grow">${e.from === n.id ? "" : other.label + " "}${e.rel}${e.from === n.id ? " " + other.label : " this"}<br><span class="dim">From ${e.source}</span></span>${conf(e.confidence)}`;
    }))}`);
    this.el.hidden = false; this.el.scrollTop = 0;
  }
  close() { this.turn++; clearTimeout(this.timer); this.el.hidden = true; if (this.back?.isConnected) this.back.focus({ preventScroll: true }); }
}

export async function act(app, action, p) {
  const control = app.mode === "control", word = cap(action);
  const CONSEQUENCE = { terminate: "Unsaved work in it is lost. This cannot be undone.", suspend: "It freezes until you resume it.", resume: "It continues from where it was suspended." };
  const go = await confirmBox(html`<h2>${word} ${p.name}?</h2><p class="soft">PID ${p.pid}${p.agent_name ? `, part of ${p.agent_name}` : ""}. ${CONSEQUENCE[action]}</p>${control ? "" : html`<p class="soft"><b>Observe mode is on.</b> This will be recorded as a simulation and the process will not be touched.</p>`}`,
    [{ label: "Cancel", value: false }, { label: control ? word : "Simulate", value: true, cls: control && action === "terminate" ? "danger" : "primary" }]);
  if (!go) return;
  try {
    const c = await api("/control", { method: "POST", body: { action, piid: p.piid, reason: "Requested from Process Explorer", idempotency_key: crypto.randomUUID() } });
    await app.decide(c.id, "approve");
  } catch (e) { toast(e.message, true); }
}
