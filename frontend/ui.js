// Small helpers. All text is set through the DOM, never as HTML, so data can never run as code.
export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value" || k === "checked" || k === "disabled") el[k] = v;
    else if (k === "width%") el.style.width = v + "%";
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...children.flat(9).filter((c) => c !== null && c !== undefined && c !== false).map((c) => (c instanceof Node ? c : String(c))));
  return el;
}
export function s(tag, attrs, ...children) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) k.startsWith("on") ? el.addEventListener(k.slice(2), v) : el.setAttribute(k, v);
  el.append(...children.map((c) => (c instanceof Node ? c : String(c))));
  return el;
}
export class ApiError extends Error {
  constructor(status, body) { super(body?.message || "The server did not answer. Check the connection and try again."); this.status = status; this.details = body?.details; this.ref = body?.request_id; }
}
// The chosen company goes along with every question and every download; the server checks that it is allowed.
export const context = { company: "" };
export const file = (path) => "api/" + path + (context.company ? (path.includes("?") ? "&" : "?") + new URLSearchParams({ company: context.company }) : "");
export async function api(path, body) {
  let r;
  try {
    r = await fetch(file(path), body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json", "X-Requested-With": "asset-manager" }, body: JSON.stringify(body) });
  } catch { throw new ApiError(0); }
  const data = await r.json().catch(() => null);
  if (!r.ok) throw new ApiError(r.status, data?.error);
  return data;
}
const ICONS = {
  menu: "M3 5h14M3 10h14M3 15h14", search: "M9 3.5a5.5 5.5 0 100 11 5.5 5.5 0 000-11zM13 13l4 4", bell: "M10 3a4.5 4.5 0 00-4.5 4.5c0 4-1.5 5.5-1.5 5.5h12s-1.5-1.5-1.5-5.5A4.5 4.5 0 0010 3zM8.5 16a1.6 1.6 0 003 0",
  help: "M10 2.5a7.5 7.5 0 100 15 7.5 7.5 0 000-15zM8 8a2 2 0 113 1.7c-.7.4-1 .8-1 1.6M10 14v.1", chev: "M6 8l4 4 4-4", panel: "M3 3.5h14v13H3zM8 3.5v13M13 8l-2 2 2 2", play: "M6 4l10 6-10 6z",
  updown: "M6 4v12M6 4L3.5 6.5M6 4l2.5 2.5M14 16V4M14 16l-2.5-2.5M14 16l2.5-2.5", up: "M10 16V4M10 4L6 8M10 4l4 4", down: "M10 4v12M10 16l-4-4M10 16l4-4",
  overview: "M3 3h6v8H3zM11 3h6v5h-6zM3 13h6v4H3zM11 10h6v7h-6z", findings: "M10 3l7.5 14h-15zM10 8.5v3.5M10 14.5v.1", servers: "M3 3.5h14v5.5H3zM3 11h14v5.5H3zM6 6.2v.1M6 13.7v.1",
  approvals: "M10 2.5l6 2.2v4.8c0 4-2.6 6.6-6 8-3.4-1.4-6-4-6-8V4.7zM7.2 10l2 2 3.6-4", matches: "M7.5 6.5h-2a3.5 3.5 0 000 7h2M12.5 6.5h2a3.5 3.5 0 010 7h-2M7 10h6",
  exit: "M8 3H4v14h4M9 10h8M14 7l3 3-3 3", edit: "M4 16l.8-3.5L13.5 3.8l2.7 2.7L7.5 15.2zM11.5 5.8l2.7 2.7", report: "M3 16.5h14M5 16v-5M9 16V7M13 16v-3M17 16V4", rules: "M8 5h9M8 10h9M8 15h9M3 5l1 1 2-2M3 10l1 1 2-2M3 15l1 1 2-2",
  data: "M4 5c0-1.4 2.7-2.5 6-2.5s6 1.1 6 2.5-2.7 2.5-6 2.5S4 6.4 4 5zM4 5v10c0 1.4 2.7 2.5 6 2.5s6-1.1 6-2.5V5M4 10c0 1.4 2.7 2.5 6 2.5s6-1.1 6-2.5", audit: "M5 2.5h10v15H5zM7.5 6.5h5M7.5 10h5M7.5 13.5h3",
  fire: "M10 2.5c1 3 4.5 4.5 4.5 9a4.5 4.5 0 01-9 0c0-1.7.8-2.8 1.7-3.7.3 1.2.9 1.7 1.5 1.9C8.5 7 9 4.5 10 2.5z", clock: "M10 2.5a7.5 7.5 0 100 15 7.5 7.5 0 000-15zM10 6v4l3 2", target: "M10 2.5a7.5 7.5 0 100 15 7.5 7.5 0 000-15zM10 6.5a3.5 3.5 0 100 7 3.5 3.5 0 000-7z",
  person: "M10 3a3.2 3.2 0 100 6.4A3.2 3.2 0 0010 3zM3.5 17c.5-3.5 3-5.5 6.5-5.5s6 2 6.5 5.5", shield: "M10 2.5l6 2.2v4.8c0 4-2.6 6.6-6 8-3.4-1.4-6-4-6-8V4.7z", check: "M10 2.5a7.5 7.5 0 100 15 7.5 7.5 0 000-15zM6.5 10l2.5 2.5 4.5-5", money: "M3 5h14v10H3zM10 7.5a2.5 2.5 0 100 5 2.5 2.5 0 000-5z", company: "M3 17V6l6-3v14M9 8h8v9M3 17h15M5.5 8.500v.1M5.5 12v.1M12 11v.1M14.5 11v.1M12 14v.1M14.5 14v.1", inventory: "M10 2.500l7 3.700v7.600l-7 3.7-7-3.700V6.200zM3 6.200l7 3.8 7-3.800M10 10v7.5", users: "M7.5 3.500a2.8 2.8 0 100 5.6 2.8 2.8 0 000-5.600zM2 16c.4-3 2.5-4.7 5.5-4.700S12.6 13 13 16M13 4a2.6 2.6 0 010 5M14.5 11.500c2 .5 3.2 2 3.5 4.5", collectors: "M10 13v4M6 17h8M3 3.500h14V13H3zM6.5 8.300l2 2 4.5-4.5",
  home: "M3 9.5L10 3.5l7 6V17h-5v-4.5H8V17H3z", spark: "M10 2.5l1.7 4.8 4.8 1.7-4.8 1.7L10 15.5 8.3 10.7 3.5 9l4.8-1.7zM16 13.500v4M14 15.5h4", insight: "M10 2.500a5.2 5.2 0 00-3 9.4c.7.5 1 1.1 1 2.1h4c0-1 .3-1.6 1-2.100a5.2 5.2 0 00-3-9.400zM8 17h4", app: "M3 3h6v6H3zM11 3h6v6h-6zM3 11h6v6H3zM11 11h6v6h-6z",
  tiles: "M3 3h6v6H3zM11 3h6v6h-6zM3 11h6v6H3zM11 11h6v6h-6z", dense: "M3 3h3.500v3.500H3zM8.3 3h3.500v3.500H8.300zM13.5 3H17v3.500h-3.500zM3 8.300h3.500v3.500H3zM8.3 8.300h3.500v3.500H8.300zM13.5 8.300H17v3.500h-3.500zM3 13.500h3.500V17H3zM8.3 13.500h3.500V17H8.300zM13.5 13.500H17V17h-3.500z", list: "M3 5h14M3 10h14M3 15h14",
  info: "M10 2.5a7.5 7.5 0 100 15 7.5 7.5 0 000-15zM10 9v5M10 6.2v.1", close: "M5 5l10 10M15 5L5 15", hide: "M3 10s2.6-4.5 7-4.500S17 10 17 10s-2.6 4.5-7 4.500S3 10 3 10zM4 16L16 4", left: "M12 5l-5 5 5 5", right: "M8 5l5 5-5 5", filter: "M3 4h14l-5.5 6.500V16l-3-1.500v-4z", star: "M10 3l2.2 4.5 5 .7-3.6 3.5.8 5L10 14.3 5.6 16.700l.8-5L2.8 8.200l5-.7z",
  alert: "M10 2.5a7.5 7.5 0 100 15 7.5 7.5 0 000-15zM10 6v5M10 13.8v.1", eye: "M3 10s2.6-4.5 7-4.500S17 10 17 10s-2.6 4.5-7 4.500S3 10 3 10zM10 8a2 2 0 100 4 2 2 0 000-4", export: "M10 3v9M6.5 8.500L10 12l3.5-3.500M4 16.500h12", print: "M6 7V3h8v4M6 14H3.500V7.500h13V14H14M6 11.500h8V17H6z", box: "M3 6.500L10 3l7 3.500v7L10 17l-7-3.500zM3 6.500l7 3.5 7-3.500M10 10v7",
  link: "M8 12l4-4M7 9l-2 2a2.8 2.8 0 004 4l2-2M13 11l2-2a2.8 2.8 0 00-4-4L9 7",
};
export const icon = (name) => s("svg", { viewBox: "0 0 20 20", "aria-hidden": "true", class: "icon" }, s("path", { d: ICONS[name] }));
export const two = (n) => (n < 10 ? "0" + n : num(n));
export const kpi = (title, name, value, about, { bad = false, href } = {}) => h(href ? "a" : "div", { class: "kpi" + (bad ? " bad" : ""), href }, h("div", { class: "t" }, h("span", {}, title), icon(name)), h("div", { class: "v" }, value), h("div", { class: "d" }, about));
export const card = (title, about, ...content) => h("section", { class: "card" }, h("h2", {}, title), about ? h("p", { class: "sub" }, about) : null, content);
export function bars(items, max = Math.max(1, ...items.map((i) => i.n)), unit = "") {
  return items.map((i) => h(i.href ? "a" : "div", { class: "barrow", href: i.href, onmousemove: (e) => showTip(e, `${i.t}\n${num(i.n)}${unit ? " " + unit : ""}`), onmouseleave: () => showTip() }, h("span", {}, i.t), h("span", { class: "track" }, i.n > 0 ? h("span", { class: "fill" + (i.bad ? " bad" : ""), "width%": Math.min(100, (100 * i.n) / max) }) : null), h("b", {}, i.label ?? num(i.n))));
}
// How many sources are connected, and how many of them cannot be trusted at the moment
export const sourcesLine = (list) => { const bad = list.filter((x) => x.status === "unhealthy").length; return `${list.filter((x) => x.status !== "not_connected").length} of ${list.length} sources connected${bad ? `, ${bad} not trusted right now` : ""}`; };
export const HEALTH = [["healthy", "Healthy"], ["attention", "Needs attention"], ["risk", "At risk"]];
export const split = (g) => { const all = HEALTH.reduce((a, [k]) => a + (g[k] || 0), 0) || 1; return h("div", { class: "split", role: "img", "aria-label": HEALTH.map(([k, t]) => `${t} ${g[k] || 0}`).join(", "), title: HEALTH.map(([k, t]) => `${t}: ${g[k] || 0}`).join("\n") }, HEALTH.filter(([k]) => g[k]).map(([k]) => h("span", { class: k, "width%": (100 * g[k]) / all }))); };
export const legend = () => h("div", { class: "legend" }, HEALTH.map(([k, t]) => h("span", {}, h("i", { class: k }), t)));
// A button that opens a small panel; closes on Escape, on a click outside, or after a choice.
export function menu(button, content) {
  const box = h("div", { class: "menu" }, button);
  let panel = null;
  const close = () => { panel?.remove(); panel = null; button.setAttribute("aria-expanded", "false"); removeEventListener("click", away); removeEventListener("keydown", key); };
  const away = (e) => { if (!box.contains(e.target) || e.target.closest(".panel a,.panel button")) close(); };
  const key = (e) => { if (e.key === "Escape") { close(); button.focus(); } };
  button.setAttribute("aria-expanded", "false");
  button.addEventListener("click", () => { if (panel) return close(); panel = h("div", { class: "panel" }, content()); box.append(panel); button.setAttribute("aria-expanded", "true"); addEventListener("click", away); addEventListener("keydown", key); });
  return box;
}
let timer;
export function toast(text) {
  const t = document.getElementById("toast");
  t.textContent = text; t.className = "on"; clearTimeout(timer); timer = setTimeout(() => (t.className = ""), 5000);
}
export const num = (n) => (n ?? 0).toLocaleString("en");
export const day = (d) => (d ? new Date(d.slice(0, 10) + "T00:00:00Z").toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }) : "–");
export const time = (d) => new Date(d).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
export const money = (n, c) => new Intl.NumberFormat("en", { style: "currency", currency: c, maximumFractionDigits: 0 }).format(n);
export const tag = (cls, text) => h("span", { class: "tag " + cls }, h("i", { "aria-hidden": "true" }), text ?? cls);
export const empty = (text) => h("div", { class: "empty" }, text);
// Runs a button's action once: disabled while working, errors shown as a message.
export function act(label, fn, cls = "") {
  const b = h("button", { class: "btn " + cls, type: "button", onclick: async () => {
    b.disabled = true;
    try { await fn(); } catch (e) { toast(e.message); } finally { b.disabled = false; }
  } }, label);
  return b;
}
export function dialog(title, content, actions) {
  const err = h("p", { class: "err", role: "alert" });
  const d = h("dialog", { "aria-label": title });
  const form = h("form", { onsubmit: (e) => e.preventDefault() }, h("h2", {}, title), h("div", {}, content), err, h("div", { class: "foot" },
    h("button", { class: "btn", type: "button", onclick: () => d.close() }, "Cancel"),
    actions.map(([label, fn, cls]) => {
      const b = h("button", { class: "btn " + (cls ?? "main-btn"), type: "submit", onclick: async () => {
        if (!form.reportValidity()) return;
        b.disabled = true; err.textContent = "";
        try { if ((await fn(err)) !== false) d.close(); } catch (e) { err.textContent = e.message; } finally { b.disabled = false; }
      } }, label);
      return b;
    })));
  d.append(form); d.addEventListener("close", () => d.remove()); document.body.append(d); d.showModal();
  return d;
}
// "Items per page" is shown when the page can change it (size: a function).
export function pager(p, go, size) {
  const last = Math.max(1, Math.ceil(p.total / p.size)), from = p.total ? (p.page - 1) * p.size + 1 : 0;
  const move = (name, to, pic) => h("button", { class: "iconbtn", type: "button", "aria-label": name, disabled: to < 1 || to > last, onclick: () => go(to) }, icon(pic));
  return h("div", { class: "pager" }, size ? h("label", {}, "Items per page", h("select", { onchange: (e) => size(+e.target.value) }, [10, 25, 50, 100, 200].map((n) => h("option", { value: n, selected: n === p.size }, n)))) : null,
    h("span", {}, `${num(from)}–${num(Math.min(p.total, p.page * p.size))} of ${num(p.total)} items`),
    h("span", { class: "move" }, last > 1 && last <= 200 ? h("select", { "aria-label": "Page", onchange: (e) => go(+e.target.value) }, Array.from({ length: last }, (_, i) => h("option", { value: i + 1, selected: i + 1 === p.page }, i + 1))) : num(p.page), ` of ${num(last)} ${last === 1 ? "page" : "pages"}`, move("Previous page", p.page - 1, "left"), move("Next page", p.page + 1, "right")));
}
// Columns: t title, v(row) content, num right-aligned, sort: a server-side column name, or a function for sorting in the page.
// order: { sort, down, set(name, down) } for tables that the server sorts.
export function table(cols, rows, { onrow, cls = "", order } = {}) {
  let by = null, down = false;
  const body = h("tbody"), row = h("tr");
  const fill = () => {
    const c = cols[by], list = by === null ? rows : [...rows].sort((a, b) => { const x = c.sort(a) ?? "", y = c.sort(b) ?? ""; return (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), "en", { numeric: true })) * (down ? -1 : 1); });
    body.replaceChildren(...list.map((r) => h("tr", onrow ? { class: "go", onclick: (e) => { if (!e.target.closest("a,button")) onrow(r); } } : {}, cols.map((k) => h("td", { class: k.num ? "num" : typeof k.cls === "function" ? k.cls(r) : k.cls }, k.v(r))))));
  };
  const heads = () => row.replaceChildren(...cols.map((c, i) => {
    const mine = typeof c.sort === "string" ? order?.sort === c.sort : by === i, d = typeof c.sort === "string" ? order?.down : down;
    return h("th", { class: c.num ? "num" : null, scope: "col", "aria-sort": mine ? (d ? "descending" : "ascending") : null }, c.sort ? h("button", { type: "button", onclick: () => {
      if (typeof c.sort === "string") return order.set(c.sort, mine && !d);
      down = mine && !down; by = i; heads(); fill();
    } }, c.t, icon(mine ? (d ? "down" : "up") : "updown")) : c.t);
  }));
  heads(); fill();
  return h("div", { class: "tablewrap " + cls }, h("table", {}, h("thead", {}, row), body));
}
const tip = h("div", { class: "tip" }); document.body.append(tip);
// A small text beside the mouse. Called without text, it goes away.
export function showTip(e, text) {
  if (!e) return void (tip.style.display = "none");
  tip.textContent = text; tip.style.display = "block";
  tip.style.left = Math.max(6, Math.min(innerWidth - tip.offsetWidth - 10, e.clientX + 14)) + "px"; tip.style.top = Math.min(innerHeight - tip.offsetHeight - 10, e.clientY + 16) + "px";
}
addEventListener("hashchange", () => showTip());
export const info = (text) => { const b = h("button", { class: "info", type: "button", "aria-label": text, onmousemove: (e) => showTip(e, text), onmouseleave: () => showTip(), onfocus: () => { const r = b.getBoundingClientRect(); showTip({ clientX: r.left, clientY: r.bottom }, text); }, onblur: () => showTip() }, icon("info")); return b; };
export const level = (l) => h("span", { class: "lvl " + l, role: "img", "aria-label": { high: "High", moderate: "Moderate", low: "Low", none: "No data", critical: "Critical", warning: "Warning", healthy: "Healthy" }[l] ?? l });
