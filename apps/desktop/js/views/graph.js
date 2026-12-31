import { html, put, $, api, query, toast, plural, empty, seg } from "../ui.js";
import { GraphView } from "../graph.js";
import { sessionName, search, filters } from "./common.js";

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
