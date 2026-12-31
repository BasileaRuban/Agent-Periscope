// Runs before first paint so the page never flashes the wrong theme.
(() => {
  let t = null;
  try { t = localStorage.getItem("periscope-theme"); } catch {}
  document.documentElement.dataset.theme = t === "light" ? "light" : "dark";
})();
