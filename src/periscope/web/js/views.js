import { html, put, $, $$, api, query, toast, time, stamp, ago, dur, bytes, count, plural, base, exitCode, sev, conf, group, dot, empty, link, seg, Table, debounce, confirmBox } from "./ui.js";
import { area, columns } from "./charts.js";
import { Scope } from "./scope.js";
import { GraphView } from "./graph.js";

const pct = v => v == null ? "–" : (v < 10 ? v.toFixed(1) : Math.round(v)) + "%";
const statusText = s => html`<span class="st-${s}">${s ? s[0].toUpperCase() + s.slice(1) : ""}</span>`;
const sessionName = s => s.name || base(s.cwd) || "Session";
// The program has its own column, so drop its folder and leave room for the arguments.
const shortCmd = c => c.replace(/^"[^"]*[\\/]([^"\\/]+)"|^[a-z]:\\\S*[\\/]([^\s\\/]+)/i, (_, a, b) => a || b);
const search = (ph, v = "") => html`<input type="search" placeholder="${ph}" aria-label="${ph}" value="${v}">`;

// Binds segmented buttons, checkboxes and search to a state object, then calls run().
function filters(el, state, run) {
  el.addEventListener("click", e => {
    const b = e.target.closest("[data-seg]");
    if (!b) return;
    state[b.dataset.seg] = b.dataset.value;
    $$(`[data-seg="${b.dataset.seg}"]`, el).forEach(x => x.setAttribute("aria-pressed", String(x === b)));
    run();
  });
  el.addEventListener("change", e => { if (e.target.dataset.flag) { state[e.target.dataset.flag] = e.target.checked; run(); } });
  const s = $("input[type=search]", el);
  if (s) s.addEventListener("input", debounce(() => { state.q = s.value.trim(); run(); }));
}

// ---------------------------------------------------------------- Overview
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

// ---------------------------------------------------------------- Agents
export const agents = {
  title: "Agent Monitor", every: 3000, fill: true,
  mount(el, app) {
    const state = { q: "" };
    put(el, html`<div class="filters">${search("Search sessions")}</div><div id="t"></div>`);
    const table = new Table($("#t", el), {
      key: s => s.id, open: s => "session:" + s.id, sort: null, rowClass: s => s.status === "ended" ? "dead" : "",
      emptyText: ["No agent sessions yet", "Sessions from Claude Code, Codex and connected agents appear here."],
      cols: [
        { key: "name", label: "Session", render: s => html`<b>${sessionName(s)}</b>`, sort: s => sessionName(s).toLowerCase() },
        { key: "agent", label: "Agent", w: "118px", render: s => s.agent_name, sort: s => s.agent_name },
        { key: "status", label: "Status", w: "96px", render: s => s.status === "active" ? html`<span class="tag">${dot("active")}Working</span>` : s.status === "idle" ? "Idle" : s.status === "failed" ? "Failed" : "Ended", sort: s => s.status },
        { key: "model", label: "Model", w: "150px", render: s => s.model || html`<span class="dim">Not reported</span>` },
        { key: "calls", label: "Tool calls", r: 1, w: "90px", render: s => count(s.calls), sort: s => s.calls },
        { key: "fail", label: "Failed", r: 1, w: "76px", render: s => s.failures || html`<span class="dim">0</span>`, sort: s => s.failures },
        { key: "tok", label: "Tokens in / out", r: 1, w: "130px", render: s => s.tokens_in || s.tokens_out ? `${count(s.tokens_in)} / ${count(s.tokens_out)}` : "", sort: s => s.tokens_in },
        { key: "last", label: "Last active", w: "130px", render: s => ago(s.last), sort: s => s.last },
        { key: "conf", label: "Process link", w: "150px", render: s => conf(s.assoc_conf) },
      ],
    });
    let rows = [];
    const show = () => table.set(rows.filter(s => `${sessionName(s)} ${s.agent_name} ${s.cwd} ${s.model}`.toLowerCase().includes(state.q.toLowerCase())));
    const refresh = async () => { rows = await api("/agent-sessions"); show(); };
    filters(el, state, show); refresh();
    return { refresh };
  },
};

// ---------------------------------------------------------------- Commands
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

// ---------------------------------------------------------------- Processes
export const processes = {
  title: "Process Explorer", every: 2000, fill: true,
  mount(el) {
    const state = { q: "", view: "tree", agent: false }, closed = new Set();
    put(el, html`<div class="filters">${search("Search name, PID or command")}${seg("view", "tree", [["tree", "Tree"], ["list", "List"]])}<label class="check"><input type="checkbox" data-flag="agent">Agents only</label><span class="dim" id="n"></span></div><div id="t"></div>`);
    const heat = (v, max) => v > 0 ? `--w:${Math.min(100, v / max * 100).toFixed(1)}%` : "--w:0%";
    let rows = [], maxMem = 1;
    const table = new Table($("#t", el), {
      key: p => p.piid, open: p => "process:" + p.piid, onSort: () => { state.view = "list"; $$("[data-seg=view]", el).forEach(b => b.setAttribute("aria-pressed", String(b.dataset.value === "list"))); show(); }, emptyText: ["No process matches", ""],
      cols: [
        { key: "name", label: "Process", w: "34%", sort: p => p.name.toLowerCase(), render: p => html`<span class="tree-pad" style="width:${(p.depth || 0) * 16}px"></span>${p.kids ? html`<button class="twist" data-twist="${p.piid}" aria-label="${closed.has(p.piid) ? "Expand" : "Collapse"} ${p.name}">${closed.has(p.piid) ? "▸" : "▾"}</button>` : html`<span class="twist"></span>`} <b style="font-weight:560">${p.name}</b>${p.is_self ? html` <span class="dim">Periscope</span>` : ""}` },
        { key: "agent", label: "Agent", w: "120px", sort: p => p.agent_name || "", render: p => p.agent_name || "" },
        { key: "pid", label: "PID", r: 1, w: "76px", sort: p => p.pid, render: p => p.pid },
        { key: "cpu", label: "CPU", r: 1, w: "84px", cls: "heat", style: p => heat(p.cpu, 100), sort: p => p.cpu, render: p => p.cpu >= .05 ? p.cpu.toFixed(1) + "%" : html`<span class="dim">0</span>` },
        { key: "mem", label: "Memory", r: 1, w: "98px", cls: "heat", style: p => heat(p.private, maxMem), sort: p => p.private, render: p => bytes(p.private) },
        { key: "gpu", label: "GPU", r: 1, w: "70px", sort: p => p.gpu || 0, render: p => p.gpu == null ? "–" : p.gpu ? p.gpu.toFixed(1) + "%" : html`<span class="dim">0</span>` },
        { key: "io", label: "Disk I/O", r: 1, w: "92px", sort: p => p.read_rate + p.write_rate, render: p => p.read_rate + p.write_rate > 500 ? bytes(p.read_rate + p.write_rate) + "/s" : html`<span class="dim">0</span>` },
        { key: "thr", label: "Threads", r: 1, w: "78px", sort: p => p.threads, render: p => p.threads },
        { key: "han", label: "Handles", r: 1, w: "82px", sort: p => p.handles, render: p => count(p.handles) },
      ],
    });
    const show = () => {
      const q = state.q.toLowerCase(), hit = p => (!state.agent || p.agent_root) && (!q || `${p.name} ${p.pid} ${p.cmdline || ""} ${p.agent_name || ""}`.toLowerCase().includes(q));
      maxMem = Math.max(1, ...rows.map(p => p.private));
      const found = rows.filter(hit);
      $("#n", el).textContent = plural(found.length, "process", "processes");
      if (state.view === "list" || table.sort) {
        if (state.view === "tree") { table.sort = null; table.head(); } else {
          const s = table.sort || { key: "cpu", desc: true }, get = table.cols.find(c => c.key === s.key).sort;
          return table.set(found.map(p => ({ ...p, depth: 0, kids: 0 })).sort((a, b) => { const x = get(a), y = get(b); return (x < y ? -1 : x > y ? 1 : 0) * (s.desc ? -1 : 1); }));
        }
      }
      // In tree view keep the ancestors of a match, so its place stays visible.
      const by = new Map(rows.map(p => [p.piid, p])), keep = new Set();
      for (let p of found) while (p && !keep.has(p.piid)) { keep.add(p.piid); p = by.get(p.ppiid); }
      const kids = new Map(), out = [];
      for (const p of rows) if (keep.has(p.piid)) { const k = by.has(p.ppiid) ? p.ppiid : ""; (kids.get(k) || kids.set(k, []).get(k)).push(p); }
      const walk = (id, depth) => (kids.get(id) || []).sort((a, b) => a.name.localeCompare(b.name) || a.start - b.start).forEach(p => {
        const n = (kids.get(p.piid) || []).length;
        out.push({ ...p, depth, kids: n });
        if (n && !(closed.has(p.piid) && !q)) walk(p.piid, depth + 1);
      });
      walk("", 0); table.set(out);
    };
    el.addEventListener("click", e => { const b = e.target.closest("[data-twist]"); if (b) { e.stopPropagation(); closed.has(b.dataset.twist) ? closed.delete(b.dataset.twist) : closed.add(b.dataset.twist); show(); } });
    const refresh = async () => { rows = await api("/processes"); show(); };
    filters(el, state, show); refresh();
    return { refresh };
  },
};

// ---------------------------------------------------------------- Files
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

// ---------------------------------------------------------------- Network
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

// ---------------------------------------------------------------- Security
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

// ---------------------------------------------------------------- Graph
export const graph = {
  title: "Execution Graph", fill: true,
  async mount(el, app, arg) {
    const state = { minutes: "60" };
    put(el, html`<div class="filters"><select id="root" aria-label="Starting point" style="max-width:340px"></select>${seg("minutes", "60", [["15", "15 min"], ["60", "1 hour"], ["360", "6 hours"], ["1440", "24 hours"]])}
      ${search("Highlight in graph")}<span class="dim" id="info"></span></div><div class="graph"></div>`);
    const box = $(".graph", el), view = new GraphView(box, n => {
      if (!n) return;
      if (n.kind === "session") app.open("session", n.session_id); else if (n.kind === "process") app.open("process", n.piid);
      else if (n.kind === "alert") app.open("alert", n.alert_id); else if (n.kind === "tool") app.open("tool", `${n.id}|${n.session_id}`);
      else app.node(n, view.edges.filter(e => e.from === n.id || e.to === n.id), view.byId);
    });
    box.insertAdjacentHTML("beforeend", String(html`<div class="graph-key legend"><span><i class="line"></i>Confirmed or strong</span><span><i class="line d"></i>Suspected or unknown</span></div>
      <div class="graph-tools"><button class="btn small" data-z="out" aria-label="Zoom out">−</button><button class="btn small" data-z="in" aria-label="Zoom in">+</button><button class="btn small" data-z="fit">Fit</button></div>`));
    const [sessions, sys] = await Promise.all([api("/agent-sessions"), api("/system")]);
    const loose = sys.agents.filter(a => !a.session_id);
    let root = arg || sessions[0]?.id || loose[0]?.piid;
    const known = [...sessions.map(s => s.id), ...loose.map(a => a.piid)];
    put($("#root", el), html`${root && !known.includes(root) ? html`<option value="${root}">Process ${root.split("-")[0]}</option>` : ""}<optgroup label="Agent sessions">${sessions.map(s => html`<option value="${s.id}">${sessionName(s)} (${s.agent_name})</option>`)}</optgroup>${
      loose.length ? html`<optgroup label="Agent processes">${loose.map(a => html`<option value="${a.piid}">${a.name}, PID ${a.pid}</option>`)}</optgroup>` : ""}`);
    if (root) $("#root", el).value = root;
    let turn = 0;
    const load = async () => {
      if (!root) { put(box, empty("Nothing to draw yet", "Start an agent, or open any process and choose Show in graph.")); return; }
      const t = ++turn;
      try {
        const d = await api("/graph" + query({ root, minutes: state.minutes }));
        if (t !== turn) return;
        view.set(d); $("#info", el).textContent = `${plural(d.nodes.length, "item")}${d.omitted ? `, ${d.omitted} older or extra not shown` : ""}`;
      } catch (e) { toast(e.message, true); }
    };
    $("#root", el).onchange = e => { root = e.target.value; load(); };
    $("input[type=search]", el).oninput = e => view.search(e.target.value);
    filters(el, state, () => {}); el.addEventListener("click", e => {
      if (e.target.closest("[data-seg=minutes]")) load();
      const z = e.target.closest("[data-z]")?.dataset.z;
      if (z) z === "fit" ? view.fit() : view.zoom(z === "in" ? 1.3 : 1 / 1.3);
    });
    await load();
    return {};
  },
};

// ---------------------------------------------------------------- Behaviour
const GROUPS = [{ id: "agents", label: "Agents", color: "var(--s1)" }, { id: "processes", label: "Processes", color: "var(--s2)" }, { id: "files", label: "Files", color: "var(--s3)" }, { id: "network", label: "Network", color: "var(--s4)" }];
export const behaviour = {
  title: "Behaviour Analysis", every: 6000,
  mount(el) {
    put(el, html`<div class="stack"><div class="panel"><header><h2>Activity in the last 24 hours</h2><span class="end legend">${GROUPS.map(g => html`<span>${dot(g.id)}${g.label}</span>`)}</span></header><div class="pad" id="h"></div></div>
      <div class="grid cols-2" style="align-items:start"><div class="panel"><header><h2>What agents have been doing</h2></header><div id="s"></div></div>
      <div class="panel"><header><h2>Compared with normal</h2><span class="end" id="b"></span></header><div id="t"></div></div></div></div>`);
    const table = new Table($("#t", el), {
      key: r => r.name, open: r => "process:" + r.piid, emptyText: ["Learning what is normal", "Each program needs about 10 minutes of samples."],
      cols: [
        { key: "name", label: "Program", render: r => html`<b>${r.name}</b>${r.count > 1 ? html` <span class="dim">${r.count} processes</span>` : ""}` },
        { key: "cpu", label: "CPU / usual", r: 1, w: "120px", render: r => html`${r.cpu.toFixed(1)}% <span class="dim">/ ${r.base_cpu.toFixed(1)}%</span>` },
        { key: "mem", label: "Memory / usual", r: 1, w: "150px", render: r => html`${bytes(r.mem)} <span class="dim">/ ${bytes(r.base_mem)}</span>` },
        { key: "score", label: "Deviation", r: 1, w: "92px", render: r => r.score == null ? html`<span class="dim">Learning</span>` : r.score.toFixed(1) + " σ" },
      ],
    });
    let hours = [];
    const chart = () => columns($("#h", el), hours, GROUPS);
    const refresh = async () => {
      const d = await api("/behaviour");
      hours = d.hours; if (!$("#h:hover", el)) chart();
      $("#b", el).textContent = `${d.ready} of ${plural(d.programs, "program")} learned`;
      put($("#s", el), d.sessions.length ? html`${d.sessions.map(x => html`<div class="summary-card"><div class="row"><b>${link("session", x.session.id, sessionName(x.session))}</b><span class="dim">${x.session.agent_name}, ${ago(x.session.last)}</span></div>
        <p>${x.facts.join(" ")}</p>${x.inferences.length ? html`<p class="dim">Inferred: ${x.inferences.join(" ")}</p>` : ""}</div>`)}<div class="summary-card dim">Written by fixed rules from recorded events. No AI model is involved.</div>` : empty("No sessions yet"));
      table.set(d.processes.slice(0, 25));
    };
    refresh();
    return { refresh, onTheme: chart };
  },
};

// ---------------------------------------------------------------- Policies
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
      const NAMES = { patterns: "Patterns (regular expressions, one per line)", agents_only: "Only for commands run by agents", deny: "Denied destinations (domain, IP or range, one per line)", ports: "Expected ports (one per line)", parents: "Parent programs (one per line)", children: "Child programs (one per line)", count: "How many", seconds: "Within how many seconds", percent: "Percent", z: "Standard deviations", min_samples: "Samples needed" };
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

// ---------------------------------------------------------------- Approvals and audit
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

// ---------------------------------------------------------------- System
export const system = {
  title: "System Health", every: 3000,
  mount(el) {
    put(el, html`<div class="stack"><div class="stats" id="st"></div><div class="grid cols-2" style="align-items:start"><div class="stack"><div class="panel"><header><h2>Collectors</h2></header><div id="c"></div></div><div class="panel"><header><h2>What Periscope cannot see</h2></header><div class="pad soft"><ul class="facts">
      <li>Processes that start and end between two checks, usually under half a second.</li><li>Which process changed a file, unless an agent tool call named it.</li><li>Domain names, when Windows only lets administrators read the DNS cache.</li><li>Bytes per connection, UDP traffic and anything inside encrypted traffic.</li><li>Command lines and exit codes of processes owned by Windows or an administrator.</li></ul>
      <p style="margin-bottom:0">These need Windows event tracing with administrator rights, or a driver.</p></div></div><div class="panel"><header><h2>Export</h2></header><div class="pad row"><a class="btn" href="/api/v1/events/export?format=json" download>Events as JSON</a><a class="btn" href="/api/v1/events/export?format=csv" download>Events as CSV</a><span class="dim">Newest 20,000, secrets masked</span></div></div></div>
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
      const NAME = { process: "Processes", resource: "Resources", network: "Network", filesystem: "Files", "claude-code": "Claude Code sessions", codex: "Codex sessions" };
      put($("#c", el), html`${h.collectors.map(c => html`<div class="agent-row" style="cursor:default"><b>${NAME[c.name] || c.name}</b><span class="${c.status === "ok" ? "soft" : "st-failed"}">${c.status === "ok" ? "Working" : "Failing"}</span><span class="sub">${c.detail || "No problems"}${c.ms != null ? `, last check took ${c.ms} ms` : ""}</span></div>`)}
        ${Object.entries(h.failed_watches).map(([p, m]) => html`<div class="agent-row"><b>${p}</b><span class="st-failed">Not watched</span><span class="sub">${m}</span></div>`)}
        ${h.gaps.map(g => html`<div class="agent-row" data-open="event:${g.event_id}"><b>Gap in the record</b><span class="dim">${stamp(g.ts)}</span><span class="sub">${g.summary}</span></div>`)}`);
    };
    refresh();
    return { refresh };
  },
};
