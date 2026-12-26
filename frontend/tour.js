// "Show me around": a short tour that points at the real buttons, one after the other.
import { h, icon } from "./ui.js";

const STEPS = [
  [".brand", "Welcome", "This platform compares what your records say with what is really running, explains every difference, and proves every repair. This tour takes one minute."],
  [".picktop .pick", "One company or all", "Choose a company here. Every page, chart and export then shows only this company."],
  [".top .find", "Find anything", "Type a server name, an IP address, a serial number, a person or an account. You do not need the full name."],
  [".top .main-btn", "Run check", "Reads all sources again and compares them. It never changes a real system. In production this also runs by itself."],
  [".menubtn", "Sample estate", "In the demo you can move the date ahead and see how fixes are proven, or start again with fresh sample data."],
  ["#views", "Four views", "Health indicators for daily work, business services for service owners, metrics by theme, and the executive view with scores and savings."],
  ["#brief", "Today in one minute", "The briefing says what changed, what comes first and what waits. It is ready every morning."],
  ["#alerts", "Alerts", "The most urgent findings, sorted by priority. Click one to see the evidence, the root cause report and the prepared fix."],
  ["#opinsights", "Operational insights", "Patterns across many findings. Repairing one process removes many problems at once."],
  ["#band", "Your own dashboard", "Tick what you want to see, change the layout, and press Customise to move, hide or add indicators."],
  [".widgets .widget, .tablewrap", "Indicators", "The coloured mark shows the status. The line shows the past, the green dots the goal, and the dashed line where it goes if nothing changes. Move the mouse over a chart to read each day."],
  ["a[href='#/servers']", "Inventory", "Every server with filters, a world map and one line of facts. Open a server to see everything inside it."],
  ["a[href='#/approvals']", "Approvals", "Nothing is changed without a second person. Risky fixes need two approvals."],
  [".spark", "AI assistant", "Ask a question in your own words, on every page. It works today without a key, and becomes smarter when an AI key is added."],
];
let running = null;
export function tour() {
  if (running) return;
  if (!location.hash.startsWith("#/overview") || location.hash.includes("view=")) { location.hash = "#/overview"; return void setTimeout(tour, 900); }
  document.documentElement.classList.remove("open");
  const seen = (sel) => [...document.querySelectorAll(sel)].find((e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && r.right > 0 && r.left < innerWidth && getComputedStyle(e).visibility !== "hidden"; });
  const steps = STEPS.filter(([sel]) => seen(sel));
  let at = 0;
  const veil = h("div", { class: "tourveil" }), ring = h("div", { class: "tourring" }), box = h("div", { class: "tourbox", role: "dialog", "aria-modal": "true", "aria-label": "Tour" });
  const end = () => { for (const x of [veil, ring, box]) x.remove(); removeEventListener("keydown", key); removeEventListener("resize", place); removeEventListener("hashchange", end); running = null; localStorage.setItem("toured", "1"); };
  const step = (n) => { at += n; if (at >= steps.length) return end(); at = Math.max(0, at); draw(); };
  const key = (e) => { if (e.key === "Escape") end(); if (e.key === "ArrowRight") step(1); if (e.key === "ArrowLeft") step(-1); };
  const place = () => {
    const el = seen(steps[at][0]); if (!el) return step(1);
    const r = el.getBoundingClientRect(), pad = 6, top = Math.max(4, r.top - pad), bottom = Math.min(innerHeight - 4, r.bottom + pad);
    Object.assign(ring.style, { left: r.left - pad + "px", top: top + "px", width: r.width + 2 * pad + "px", height: bottom - top + "px" });
    const w = box.offsetWidth, tall = box.offsetHeight, below = bottom + 14 + tall < innerHeight, above = top - 14 - tall > 0;
    const x = below || above ? Math.min(innerWidth - w - 10, Math.max(10, r.left)) : r.right + 16 + w < innerWidth ? r.right + 16 : Math.max(10, r.left - w - 16);
    Object.assign(box.style, { left: x + "px", top: (below ? bottom + 14 : above ? top - 14 - tall : Math.max(10, Math.min(innerHeight - tall - 10, r.top))) + "px" });
  };
  const draw = () => {
    const [sel, title, text] = steps[at], el = seen(sel);
    if (el && !el.closest(".top,.side,.spark")) el.scrollIntoView({ block: el.getBoundingClientRect().height > innerHeight * 0.6 ? "start" : "center", behavior: "instant" });
    const next = h("button", { class: "btn main-btn sm", type: "button", onclick: () => step(1) }, at === steps.length - 1 ? "Finish" : "Next");
    box.replaceChildren(h("h2", {}, title), h("p", {}, text), h("footer", {}, h("span", { class: "small muted" }, `${at + 1} of ${steps.length}`), h("span", { class: "filters" }, h("button", { class: "btn quiet sm", type: "button", onclick: end }, "End"), at ? h("button", { class: "btn sm", type: "button", onclick: () => step(-1) }, "Back") : null, next)));
    place(); next.focus({ preventScroll: true });
  };
  document.body.append(veil, ring, box); running = end;
  addEventListener("keydown", key); addEventListener("resize", place); addEventListener("hashchange", end);
  draw();
}
// The first visit offers the tour once, without getting in the way.
export function offerTour() {
  if (localStorage.getItem("toured") || document.querySelector(".offer")) return;
  const box = h("div", { class: "tourbox offer" }, h("h2", {}, "New here?"), h("p", {}, "A tour of one minute shows every button on this page."), h("footer", {}, h("button", { class: "btn quiet sm", type: "button", onclick: () => { localStorage.setItem("toured", "1"); box.remove(); } }, "Not now"), h("button", { class: "btn main-btn sm", type: "button", onclick: () => { box.remove(); tour(); } }, icon("play"), "Show me around")));
  document.body.append(box); addEventListener("hashchange", () => box.remove(), { once: true });
}
