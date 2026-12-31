import { html, put, $, api, query, time, ago, bytes, count, plural, sev, conf, group, dot, empty, seg, debounce } from "../ui.js";
import { area } from "../charts.js";
import { Scope } from "../scope.js";
import { pct, sessionName, filters } from "./common.js";

export const overview = {
  title: "Overview", every: 5000,
  mount(el, app) {
    put(el, html`<div class="overview">
      <div class="panel scope"><canvas aria-label="Activity over the last five minutes. The same events are listed under Latest activity." role="img"></canvas></div>
      <div class="panel readouts">${["cpu", "mem", "gpu", "disk", "net"].map(k => html`<div class="readout" data-k="${k}"><div><div class="label"></div><div class="value num"></div><div class="note"></div></div><div class="plot"></div></div>`)}</div>
      <div class="panel"><header><h2>Live agents</h2><a href="#/agents">All sessions</a></header><div id="ov-agents"></div></div>
      <div class="panel"><header><h2>Open alerts</h2><a href="#/security">Security Centre</a></header><div id="ov-alerts"></div></div>
      <div class="panel wide"><header><h2>Latest activity</h2><span class="end">${seg("log", "all", [["all", "All"], ["agents", "Agents"], ["processes", "Processes"], ["files", "Files"], ["network", "Network"]])}</span></header><div class="log" id="ov-log"></div></div>
    </div>`);
    const state = { log: "all" }, samples = [];
    let log = [];
    const scope = new Scope($("canvas", el), e => app.open("event", e.event_id));
    const drawLog = () => {
      const rows = log.filter(e => state.log === "all" ? group(e.event_type) !== "system" : group(e.event_type) === state.log).slice(0, 80);
      put($("#ov-log", el), rows.length ? html`${rows.map(e => html`<div class="log-row" data-open="event:${e.event_id}" tabindex="0"><span class="dim num">${time(e.ts)}</span>${dot(group(e.event_type))}<span>${e.summary}</span><span class="dim">${
        e.severity !== "info" ? sev(e.severity) : ""}</span></div>`)}` : empty("No activity of this kind yet"));
    };
    filters(el, state, async () => { if (state.log !== "all") { const types = { agents: "AGENT_*", processes: "PROCESS_*", files: "FILE_*", network: "NETWORK_*" }[state.log]; merge(await api("/events" + query({ types, limit: 80 }))); } drawLog(); });
    const merge = ev => { const seen = new Set(log.map(e => e.event_id)); log = [...ev.filter(e => !seen.has(e.event_id)), ...log].sort((a, b) => b.ts - a.ts).slice(0, 600); };
    const draw = () => {
      const s = samples.at(-1);
      if (!s) return;
      const specs = {
        cpu: ["CPU", pct(s.cpu), s.threads ? count(s.threads) + " threads" : "", 100, pct, r => r.cpu],
        mem: ["Memory", pct(s.mem), s.mem_used ? `${bytes(s.mem_used)} of ${bytes(s.mem_total)}` : "", 100, pct, r => r.mem],
        gpu: ["GPU", pct(s.gpu), s.gpu == null ? "Not available here" : "Busiest engine", 100, pct, r => r.gpu],
        disk: ["Disk", bytes(s.disk_r + s.disk_w) + "/s", `${bytes(s.disk_w)}/s written`, 0, v => bytes(v) + "/s", r => r.disk_r + r.disk_w],
        net: ["Network", bytes(s.net_s + s.net_r) + "/s", `${bytes(s.net_r)}/s received`, 0, v => bytes(v) + "/s", r => r.net_s + r.net_r],
      };
      for (const [k, [label, value, note, max, fmt, get]] of Object.entries(specs)) {
        const r = $(`[data-k=${k}]`, el), m = value.match(/^([\d.–]+)\s?(.*)$/);
        $(".label", r).textContent = label; put($(".value", r), html`${m[1]}<small>${m[2]}</small>`); $(".note", r).textContent = note;
        area($(".plot", r), samples.map(x => [x.ts, get(x)]), { max, fmt, label });
      }
    };
    const refresh = async () => {
      const [sys, alerts] = await Promise.all([api("/system"), api("/alerts?status=open&limit=6")]);
      const sessions = await api("/agent-sessions");
      const byId = Object.fromEntries(sessions.map(s => [s.id, s]));
      scope.agents = sys.agents.length;
      put($("#ov-agents", el), sys.agents.length ? html`${sys.agents.slice(0, 7).map(a => { const s = byId[a.session_id];
        return html`<div class="agent-row" tabindex="0" data-open="${s ? "session:" + s.id : "process:" + a.piid}"><b>${s ? sessionName(s) : a.name}</b><span class="r">${pct(a.cpu)} CPU, ${bytes(a.mem)}</span><span class="sub">${a.name}${
          s ? `, ${plural(s.calls, "tool call")}` : `, PID ${a.pid}`}${s?.status === "active" ? ", working now" : ""}</span><span class="r">${conf(a.confidence)}</span></div>`; })}`
        : empty("No agents running", "Start Claude Code, Codex or another agent and it shows up here."));
      put($("#ov-alerts", el), alerts.length ? html`${alerts.map(a => html`<div class="agent-row" tabindex="0" data-open="alert:${a.id}"><b>${a.title}</b><span class="r">${sev(a.severity)}</span><span class="sub">${ago(a.last)}${a.count > 1 ? `, seen ${a.count} times` : ""}</span></div>`)}`
        : empty("Nothing needs your attention"));
    };
    api("/resources?minutes=10").then(r => { samples.unshift(...r.map(x => ({ ...x }))); draw(); });
    // A few hundred recent events of each kind, so one noisy source does not crowd out the rest.
    Promise.all(["PROCESS_*", "FILE_*", "NETWORK_*", "AGENT_*", "SECURITY_ALERT"].map(t => api("/events" + query({ types: t, limit: 250 })))).then(all => { const ev = all.flat(); scope.add(ev); merge(ev); drawLog(); });
    refresh();
    const paint = debounce(drawLog, 250);
    return {
      refresh, destroy: () => scope.destroy(), onTheme: () => { scope.colors(); draw(); },
      onEvents: ev => { scope.add(ev); merge(ev); if (!$("#ov-log:hover", el)) paint(); },
      onSystem: s => { samples.push(s); while (samples[0].ts < s.ts - 600) samples.shift(); draw(); }, onAlert: refresh,
    };
  },
};
