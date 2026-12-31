// Helpers shared by the screens.
import { html, $, $$, base, seg, debounce } from "../ui.js";

export const pct = v => v == null ? "–" : (v < 10 ? v.toFixed(1) : Math.round(v)) + "%";
export const statusText = s => html`<span class="st-${s}">${s ? s[0].toUpperCase() + s.slice(1) : ""}</span>`;
export const sessionName = s => s.name || base(s.cwd) || "Session";
// The program has its own column, so drop its folder and leave room for the arguments.
export const shortCmd = c => c.replace(/^"[^"]*[\\/]([^"\\/]+)"|^[a-z]:\\\S*[\\/]([^\s\\/]+)/i, (_, a, b) => a || b);
export const search = (ph, v = "") => html`<input type="search" placeholder="${ph}" aria-label="${ph}" value="${v}">`;

// Binds segmented buttons, checkboxes and search to a state object, then calls run().
export function filters(el, state, run) {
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
