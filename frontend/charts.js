// Charts as plain SVG: a line over time with goal and outlook, bars, a ring, and a half-circle gauge.
import { h, s, num, day, bars, icon, showTip } from "./ui.js";

const COLOR = { teal: "#2f808c", red: "#d8341b", amber: "#c96a00" };
export const SEVERITY = { Critical: "#d8341b", High: "#ee7d10", Medium: "#e9b000", Low: "#7c97a3" };
const STEPS = ["#205961", "#2a8189", "#34a9b1", "#8ccfd6", "#c3a54a", "#9aa1a7"];
const short = (d) => day(d).replace(/ \d{4}$/, "");

// Where a line would go if nothing changes: the straight trend of the last two weeks, seven days ahead.
function outlook(points, max) {
  const p = points.filter((x) => x.y !== null).slice(-14), n = p.length;
  if (n < 5) return null;
  const mx = (n - 1) / 2, my = p.reduce((a, x) => a + x.y, 0) / n, slope = p.reduce((a, x, i) => a + (i - mx) * (x.y - my), 0) / p.reduce((a, _, i) => a + (i - mx) ** 2, 0);
  return Math.max(0, Math.min(max, p.at(-1).y + slope * 7));
}
function ticks(lo, hi) {
  const step = [1, 2, 5, 10, 20, 25, 50, 100, 200, 500, 1000, 2000, 5000, 10000].find((x) => (hi - lo) / x <= 4) ?? (hi - lo) / 4, out = [];
  for (let v = Math.ceil(lo / step) * step; v <= hi + 1e-9; v += step) out.push(Math.round(v * 10) / 10);
  return out;
}
export function lines({ series, unit = "", goal }) {
  const base = series[0].points, seen = series.flatMap((x) => x.points.map((p) => p.y)).filter((y) => y !== null);
  if (seen.length < 2) return h("div", { class: "empty-plot" }, h("span", { class: "muted" }, "The line appears after the second check."));
  const W = 340, H = 158, L = 34, R = 40, T = 12, B = 22, limit = unit === "%" ? 100 : Infinity, ahead = series.map((x) => outlook(x.points, limit));
  const all = [...seen, ...ahead.filter((x) => x !== null), ...(goal ? [goal] : [])], top = Math.max(...all), low = Math.min(...all), pad = Math.max(1, (top - low) * 0.12);
  const lo = Math.max(0, unit === "%" ? Math.floor((low - pad) / 5) * 5 : 0), hi = Math.min(limit, unit === "%" ? Math.ceil((top + 1) / 5) * 5 : Math.ceil(top + pad));
  const start = Date.parse(base[0].d), end = Date.parse(base.at(-1).d) + (ahead.some((x) => x !== null) ? 7 : 0) * 864e5, x = (d) => L + ((Date.parse(d) - start) * (W - L - R)) / Math.max(1, end - start), y = (v) => T + ((hi - v) * (H - T - B)) / Math.max(1, hi - lo);
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": series.map((v) => `${v.name}: from ${v.points.find((p) => p.y !== null).y}${unit} to ${v.points.findLast((p) => p.y !== null).y}${unit}`).join("; ") });
  for (const v of ticks(lo, hi)) svg.append(s("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), stroke: "#e4e7e9" }), s("text", { x: L - 6, y: y(v) + 4, "text-anchor": "end" }, num(v) + (unit === "%" ? "%" : "")));
  if (goal) svg.append(s("line", { x1: L, x2: W - R, y1: y(goal), y2: y(goal), stroke: "#1fa355", "stroke-dasharray": "2 3", "stroke-width": 1.5 }));
  svg.append(s("text", { x: L, y: H - 6 }, short(base[0].d)), s("text", { x: x(base.at(-1).d), y: H - 6, "text-anchor": "middle" }, "today"));
  series.forEach((v, i) => {
    const color = COLOR[v.color ?? "teal"], points = v.points, last = points.findLast((p) => p.y !== null);
    let d = "", pen = false;
    for (const p of points) { if (p.y === null) { pen = false; continue; } d += `${pen ? "L" : "M"}${x(p.d).toFixed(1)} ${y(p.y).toFixed(1)}`; pen = true; }
    svg.append(s("path", { d, fill: "none", stroke: color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
    if (ahead[i] !== null) svg.append(s("line", { x1: x(last.d), y1: y(last.y), x2: W - R, y2: y(ahead[i]), stroke: color, "stroke-width": 2, "stroke-dasharray": "4 4", opacity: 0.55 }));
    svg.append(s("circle", { cx: x(last.d), cy: y(last.y), r: 4, fill: color, stroke: "#fff", "stroke-width": 2 }), s("text", { class: "end", x: W - R + 5, y: y(ahead[i] ?? last.y) + 4 }, ahead[i] === null ? num(last.y) : `${Math.round(ahead[i])}${unit === "%" ? "%" : ""}`));
  });
  const cross = s("line", { y1: T, y2: H - B, stroke: "#61676d", visibility: "hidden" }); svg.append(cross);
  svg.append(s("rect", { x: L, y: 0, width: W - L - R, height: H, fill: "transparent", onmousemove: (e) => {
    const b = svg.getBoundingClientRect(), at = ((e.clientX - b.left) * W) / b.width, k = base.reduce((a, p, i) => (Math.abs(x(p.d) - at) < Math.abs(x(base[a].d) - at) ? i : a), 0);
    cross.setAttribute("x1", x(base[k].d)); cross.setAttribute("x2", x(base[k].d)); cross.setAttribute("visibility", "visible");
    showTip(e, [day(base[k].d), ...series.map((v) => `${v.name}: ${v.points[k].y === null ? "no trusted data" : num(v.points[k].y) + unit}`)].join("\n"));
  }, onmouseleave: () => { cross.setAttribute("visibility", "hidden"); showTip(); } }));
  const key = (color, text, dash) => { const i = h("i", dash ? { class: "dash" } : {}); i.style.borderTopColor = color; return h("span", {}, i, text); };
  return [svg, h("div", { class: "keys" }, series.length > 1 ? series.map((v) => key(COLOR[v.color ?? "teal"], v.name)) : null, goal ? key("#1fa355", `Goal ${goal}${unit}`, true) : null, ahead.some((v) => v !== null) ? key("#8b9197", "If nothing changes", true) : null)];
}

export function ring(items, { colors, size = 128 } = {}) {
  const all = items.reduce((a, i) => a + i.n, 0), r = 48, svg = s("svg", { viewBox: "0 0 128 128", width: size, role: "img", "aria-label": items.map((i) => `${i.t} ${i.n}`).join(", ") });
  const paint = (i, k) => colors?.[i.t] ?? STEPS[k % STEPS.length], length = 2 * Math.PI * r;
  let at = 0;
  items.forEach((i, k) => { const part = (i.n / Math.max(1, all)) * length, gap = items.length > 1 ? Math.min(2.5, part / 2) : 0; svg.append(s("circle", { cx: 64, cy: 64, r, fill: "none", stroke: paint(i, k), "stroke-width": 20, "stroke-dasharray": `${part - gap} ${length - part + gap}`, "stroke-dashoffset": -at, transform: "rotate(-90 64 64)", onmousemove: (e) => showTip(e, `${i.t}\n${num(i.n)} of ${num(all)}`), onmouseleave: () => showTip() })); at += part; });
  svg.append(s("text", { class: "mid", x: 64, y: 72, "text-anchor": "middle" }, num(all)));
  return h("div", { class: "donut" }, svg, h("ul", {}, items.map((i, k) => { const dot = h("i"); dot.style.background = paint(i, k); return h("li", {}, h(i.href ? "a" : "span", { href: i.href }, dot, i.t, h("b", {}, num(i.n)))); })));
}

export function gauge(value, unit = "%") {
  const arc = (from, to, color) => { const p = (v) => { const a = Math.PI * (1 - v / 100); return `${(100 + 76 * Math.cos(a)).toFixed(1)} ${(96 - 76 * Math.sin(a)).toFixed(1)}`; }; return s("path", { d: `M${p(from)}A76 76 0 0 1 ${p(to)}`, fill: "none", stroke: color, "stroke-width": 16 }); };
  const svg = s("svg", { viewBox: "0 0 200 112", role: "img", "aria-label": `${value}${unit}` });
  svg.append(arc(0, 100, "#e7eaec"));
  if (value > 0) svg.append(arc(0, value, value >= 90 ? "#1fa355" : value >= 70 ? "#e9b000" : "#d8341b"));
  svg.append(s("text", { x: 100, y: 92, "text-anchor": "middle", class: "mid" }, value + unit), s("text", { x: 24, y: 110, "text-anchor": "middle" }, "0"), s("text", { x: 176, y: 110, "text-anchor": "middle" }, "100"));
  return h("div", { class: "donut-half" }, svg);
}

export function chart(c) {
  if (c.type === "line") return lines(c);
  if (c.type === "gauge") return c.value === null ? h("div", { class: "empty-plot" }, h("span", { class: "muted" }, "Nothing to show yet.")) : gauge(c.value);
  if (!c.items.length) return h("div", { class: "empty-plot" }, icon("check"), "Nothing found. All good.");
  if (c.type === "donut") return ring(c.items, { colors: SEVERITY });
  return bars(c.items, c.max ?? Math.max(1, ...c.items.map((i) => i.n)), c.unit);
}
