// Operational insights: patterns across many findings, each with a chart, what the data shows, and what to do.
import { h, api, num, time, empty, bars, icon } from "../ui.js";
import { page, go } from "../state.js";

const KEEP = { star: true, major: true };
export async function insights(id, q) {
  const d = await api("insights");
  if (!d.rows.length) return page("Insights", "Patterns across all open findings", h("div", { class: "card" }, empty("No pattern to show. Run a check first.")));
  const list = d.rows.filter((x) => (KEEP.star || !x.star) && (KEEP.major || !x.major)), x = d.rows.find((r) => r.id === id) ?? list[0] ?? d.rows[0], tab = q.get("tab") === "actions" ? "actions" : "";
  const toggle = (k, t) => h("label", { class: "switch" }, h("input", { type: "checkbox", role: "switch", checked: KEEP[k], onchange: (e) => { KEEP[k] = e.target.checked; dispatchEvent(new Event("hashchange")); } }), t);
  const link = (t) => `#/insights/${x.id}` + (t ? "?tab=" + t : ""), a = x.action;
  return page("Insights", ["Patterns across many findings: one repaired process removes many problems at once", d.updated && `Updated ${time(d.updated)}`], h("div", { class: "home" },
    h("div", { class: "stack" }, h("div", { class: "band" }, toggle("star", "Show top"), toggle("major", "Show major")),
      h("ul", { class: "feed" }, list.length ? list.map((r) => h("li", {}, h("a", { href: "#/insights/" + r.id, "aria-current": r.id === x.id ? "page" : null }, h("div", { class: "headrow" }, h("b", {}, r.title), r.star ? h("span", { title: "Top: solves the most", class: "mark" }, icon("star")) : r.major ? h("span", { title: "Major: needs attention soon", class: "mark bad" }, icon("alert")) : null), h("span", { class: "small" }, r.summary)))) : h("li", {}, empty("Both filters are off.")))),
    h("div", { class: "stack" },
      h("section", { class: "card top10" }, h("div", { class: "headrow" }, h("div", {}, h("h2", {}, x.title), h("p", { class: "muted small" }, `Top ${Math.min(10, x.items.length)} of ${num(x.total)}, counted in ${x.unit}`)), x.href ? h("a", { class: "btn sm", href: x.href }, "Open the list") : null), h("br"), bars(x.items, Math.max(1, ...x.items.map((i) => i.n)), x.unit)),
      h("section", { class: "card" }, h("div", { class: "tabs" }, h("a", { href: link(""), "aria-current": tab ? null : "page" }, "Observations from data"), h("a", { href: link("actions"), "aria-current": tab ? "page" : null }, "Recommended actions")), h("br"),
        tab ? h("div", { class: "report" }, block("Situation", h("p", {}, a.situation)), block("Problem", h("p", {}, a.problem)), block("Possible root causes", h("ul", {}, a.causes.map((c) => h("li", {}, c)))), block("What to do", h("ol", { class: "howto" }, a.steps.map((c) => h("li", {}, c)))), block("Data used", h("p", { class: "muted" }, a.data)))
          : h("ul", { class: "log" }, x.seen.map((s) => h("li", {}, s))), tab ? null : h("p", {}, h("button", { class: "btn main-btn", type: "button", onclick: () => go(link("actions")) }, "See what to do"))))));
}
const block = (t, ...c) => h("div", { class: "block" }, h("h3", {}, t), c);
