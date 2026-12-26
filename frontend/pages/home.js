// The start page. Four views of the same results: health indicators, business services, metrics, and the executive view.
import { h, api, context, num, day, time, money, tag, empty, dialog, table, bars, icon, split, info, level, card, sourcesLine } from "../ui.js";
import { chart, ring } from "../charts.js";
import { tour, offerTour } from "../tour.js";
import { choose } from "./group.js";
import { state, can, page, go, refresh, LINK } from "../state.js";

const VIEWS = [["", "Health indicators"], ["services", "Business services"], ["metrics", "Metrics"], ["executive", "Executive view"]];
const LEVELS = [["high", "High"], ["moderate", "Moderate"], ["low", "Low"]];
const FRESH = { order: [], hidden: ["scanned", "ownership", "cost"], mode: "full", levels: ["high", "moderate", "low"] };
const greet = () => { const x = new Date().getHours(); return x < 12 ? "Good morning" : x < 18 ? "Good afternoon" : "Good evening"; };
let editing = false;
const load = () => { try { return { ...FRESH, ...JSON.parse(localStorage.getItem("home")) }; } catch { return { ...FRESH }; } };
const save = (v) => localStorage.setItem("home", JSON.stringify(v));
const amount = (i) => (i.value === null ? "–" : i.id === "cost" ? money(i.value, i.unit) : num(i.value) + (i.unit === "%" ? "\u00a0%" : ""));

export async function home(_, q) {
  const o = await api("overview"), view = VIEWS.some(([k]) => k === q.get("view")) ? q.get("view") : "";
  const hero = [greet() + ", ", h("b", {}, state.me.user.name)], w = o.insights, d = o.home;
  if (!d) return page("Home", "No check has run yet", h("div", { class: "card" }, h("h2", {}, "Start here"), h("p", {}, "Load at least the CMDB and one source of running servers under Data sources, then run a check."), h("p", {}, h("a", { class: "btn main-btn", href: "#/data" }, "Open data sources"))), { hero });
  const bad = o.sources.filter((x) => x.status === "unhealthy"), learn = o.sources.filter((x) => x.status === "learning"), open = d.indicators.find((i) => i.id === "open").value;
  offerTour();
  return page("Home", [`${num(w.in_service)} servers in service`, `${num(open)} open findings`, `Last check ${time(o.last.finished_at)}`, context.company || sourcesLine(o.sources)], [
    o.failed ? h("div", { class: "notice bad" }, "The latest check failed and changed nothing. These figures are from the last good check.") : null,
    bad.map((x) => h("div", { class: "notice bad" }, h("div", {}, h("b", {}, `${x.label} cannot be trusted right now. `), x.message + ". Nothing was opened or closed because of it."), h("a", { class: "btn sm", href: "#/data/" + x.source }, "Open source"))),
    learn.length ? h("div", { class: "notice" }, h("div", {}, h("b", {}, "Record counts to confirm: "), learn.map((x) => x.label).join(", ") + ". Until then these sources cannot prove that something is missing."), h("a", { class: "btn sm", href: "#/data/" + learn[0].source }, "Open source")) : null,
    h("div", { class: "tabs", id: "views" }, VIEWS.map(([k, t]) => h("a", { href: "#/overview" + (k ? "?view=" + k : ""), "aria-current": k === view ? "page" : null }, t))),
    { "": indicators, services, metrics, executive }[view](o, d)], { hero, acts: h("button", { class: "btn", type: "button", onclick: () => tour() }, icon("play"), "Show me around") });
}

// ---------- health indicators
function indicators(o, d) {
  const box = h("div");
  const draw = () => {
    const v = load(), known = new Map(d.indicators.map((i) => [i.id, i])), order = [...v.order.filter((k) => known.has(k)), ...d.indicators.map((i) => i.id).filter((k) => !v.order.includes(k))];
    const shown = order.filter((k) => !v.hidden.includes(k)).map((k) => known.get(k)), away = order.filter((k) => v.hidden.includes(k)).map((k) => known.get(k)), list = shown.filter((i) => i.level === "none" || v.levels.includes(i.level));
    const change = (x) => { save({ ...v, order, ...x }); draw(); };
    const move = (id, to) => { const all = shown.map((i) => i.id), at = all.indexOf(id); all.splice(at, 1); all.splice(to, 0, id); change({ order: [...all, ...away.map((i) => i.id)] }); };
    const count = (l) => shown.filter((i) => i.level === l).length;
    const mode = (k, pic, t) => h("button", { type: "button", "aria-label": t, title: t, "aria-pressed": String(v.mode === k), onclick: () => change({ mode: k }) }, icon(pic));
    box.replaceChildren(h("div", { class: "band", id: "band" }, h("b", {}, "Show"), LEVELS.map(([k, t]) => h("label", {}, h("input", { type: "checkbox", checked: v.levels.includes(k), onchange: (e) => change({ levels: e.target.checked ? [...v.levels, k] : v.levels.filter((x) => x !== k) }) }), level(k), "\u00a0", `${t} (${count(k)})`)), h("span", { class: "grow" }),
      editing ? [away.length ? h("select", { class: "pick", "aria-label": "Add an indicator", onchange: (e) => change({ hidden: v.hidden.filter((x) => x !== e.target.value) }) }, h("option", { value: "" }, "Add an indicator"), away.map((i) => h("option", { value: i.id }, i.title))) : null, h("button", { class: "btn sm", type: "button", onclick: () => { save(FRESH); draw(); } }, "Start again")] : null,
      h("button", { class: "btn sm" + (editing ? " main-btn" : ""), type: "button", onclick: () => { editing = !editing; draw(); } }, icon(editing ? "check" : "edit"), editing ? "Done" : "Customise"), h("div", { class: "seg", role: "group", "aria-label": "Layout" }, mode("full", "tiles", "With charts"), mode("compact", "dense", "Numbers only"), mode("list", "list", "As a list"))),
    h("div", { class: "gap" }), !list.length ? h("div", { class: "card" }, empty("No indicator matches. Tick one of the boxes above.")) : v.mode === "list" && !editing ? table([{ t: "Indicator", sort: (i) => i.title, v: (i) => h("a", { class: "rowlink", href: i.href }, i.title) }, { t: "Status", sort: (i) => LEVELS.findIndex(([k]) => k === i.level), v: (i) => tag(i.level, LEVELS.find(([k]) => k === i.level)?.[1] ?? "No data") }, { t: "Now", num: true, v: (i) => h("b", {}, amount(i)) }, { t: "What it says", v: (i) => i.text }, { t: "How it is counted", cls: "small muted", v: (i) => i.how }], list, { onrow: (i) => go(i.href) })
      : h("div", { class: "widgets" + (v.mode === "compact" ? " compact" : "") }, list.map((i) => widget(i, { move, hide: (id) => change({ hidden: [...v.hidden, id] }), at: shown.indexOf(i), last: shown.length - 1 }))));
  };
  draw();
  return h("div", { class: "home" }, h("div", { class: "stack" },
    h("section", { class: "card brief", id: "brief" }, h("h2", {}, icon("spark"), "Today in one minute"), h("p", {}, d.alerts.total ? `${num(d.alerts.total)} findings need attention soon. The most urgent: ${d.alerts.rows[0].name.split(".")[0]}, ${d.alerts.rows[0].title.toLowerCase()}.` : "Nothing urgent is open today."), h("p", {}, h("a", { class: "btn sm", href: "#/assistant" }, "Read the briefing"))),
    h("section", { class: "card", id: "alerts" }, h("div", { class: "headrow" }, h("h2", {}, "Alerts"), h("a", { class: "small", href: "#/findings?severity=Critical&severity=High" }, `See all ${num(d.alerts.total)}`)), h("br"),
      d.alerts.rows.length ? h("ul", { class: "feed" }, d.alerts.rows.slice(0, 6).map((r) => h("li", {}, h("a", { href: "#/findings/" + r.id }, h("span", { class: "row" }, level(r.severity === "Critical" ? "high" : "moderate"), h("span", {}, h("b", {}, r.title), h("span", { class: "small" }, `${r.name.split(".")[0]} · ${r.overdue ? "overdue" : "due " + day(r.due_at)}`))))))) : empty("No alert.")),
    h("section", { class: "card", id: "opinsights" }, h("div", { class: "headrow" }, h("h2", {}, "Operational insights"), h("a", { class: "small", href: "#/insights" }, `See all ${num(d.insights.length)}`)), h("br"), h("ul", { class: "feed" }, d.insights.slice(0, 5).map((x) => h("li", {}, h("a", { href: "#/insights/" + x.id }, h("b", {}, x.title), h("span", { class: "small" }, x.summary)))))),
    h("section", { class: "card", id: "waiting" }, h("h2", {}, "Waiting for a person"), h("br"), h("ul", { class: "feed" }, [["approvals", state.me.waiting, ["fix to approve", "fixes to approve"], "Nothing is changed before a second person agrees"], ["matches", state.me.reviews, ["match question", "match questions"], "Two records that may be the same server"], ["corrections", state.me.corrections, ["CMDB correction", "CMDB corrections"], "What the CMDB team must change"]].map(([to, n, t, more]) => h("li", {}, h("a", { href: "#/" + to }, h("b", {}, `${num(n)} ${t[n === 1 ? 0 : 1]}`), h("span", { class: "small" }, more)))))),
    d.solved.length ? h("section", { class: "card", id: "solved" }, h("div", { class: "headrow" }, h("h2", {}, "Proven fixed"), h("a", { class: "small", href: "#/findings?status=Resolved" }, `See all ${num(o.resolved)}`)), h("br"), h("ul", { class: "feed" }, d.solved.map((r) => h("li", {}, h("a", { href: "#/findings/" + r.id }, h("span", { class: "row" }, level("low"), h("span", {}, h("b", {}, r.title), h("span", { class: "small" }, `${r.name.split(".")[0]} · ${day(r.resolved_at)}`)))))))) : null), box);
}
function widget(i, { move, hide, at, last }) {
  const tool = (name, pic, fn, off) => h("button", { class: "iconbtn", type: "button", "aria-label": `${name}: ${i.title}`, title: name, disabled: off, onclick: fn }, icon(pic));
  const el = h("section", { class: "widget", draggable: editing ? "true" : null, "data-id": i.id },
    h("header", {}, level(i.level), h("h3", {}, i.title), editing ? h("span", { class: "edit" }, tool("Move back", "left", () => move(i.id, at - 1), at === 0), tool("Move on", "right", () => move(i.id, at + 1), at === last), tool("Hide", "hide", () => hide(i.id))) : info(i.how)),
    h("div", { class: "big " + (i.level === "high" ? "high" : "") }, amount(i)), h("p", {}, i.value === null && i.held.length ? `On hold: ${i.held.join(", ")} cannot be trusted now.` : i.text), h("div", { class: "plot" }, chart(i.chart)),
    h("footer", {}, h("span", { class: "muted" }, LEVELS.find(([k]) => k === i.level)?.[1] ?? "No data"), h("a", { href: i.href }, "Open")));
  if (editing) {
    el.addEventListener("dragstart", (e) => { e.dataTransfer.setData("text/plain", i.id); el.classList.add("dragging"); });
    el.addEventListener("dragend", () => el.classList.remove("dragging"));
    el.addEventListener("dragover", (e) => { e.preventDefault(); el.classList.add("over"); });
    el.addEventListener("dragleave", () => el.classList.remove("over"));
    el.addEventListener("drop", (e) => { e.preventDefault(); const id = e.dataTransfer.getData("text/plain"); if (id && id !== i.id) move(id, at); });
  }
  return el;
}

// ---------- business services: what the problems mean for the business
function services(o, d) {
  const box = h("div"), STATE = { critical: ["risk", "At risk"], warning: ["attention", "Needs attention"], healthy: ["healthy", "Healthy"] };
  const draw = (detail) => {
    localStorage.setItem("services", detail ? "1" : "");
    const pick = (on, t) => h("button", { type: "button", "aria-pressed": String(detail === on), onclick: () => draw(on) }, t), sum = (g, k) => g.applications.reduce((a, x) => a + x[k], 0);
    box.replaceChildren(h("div", { class: "band" }, h("b", {}, `${num(d.services.length)} business services`), h("span", { class: "muted" }, "A service is at risk when one of its servers has a critical or high finding."), h("span", { class: "grow" }), h("div", { class: "seg", role: "group", "aria-label": "Detail" }, pick(false, "Category view"), pick(true, "Detailed view"))), h("div", { class: "gap" }),
      detail ? h("div", { class: "stack" }, d.services.map((g) => h("section", { class: "card service " + g.state }, h("div", { class: "headrow" }, h("h2", {}, g.service), tag(...STATE[g.state])), h("br"), table([{ t: "Application", sort: (a) => a.application, v: (a) => h("a", { class: "rowlink", href: "#/servers?" + (a.application === "Not known" ? "unlinked=1" : new URLSearchParams({ application: a.application })) }, a.application === "Not known" ? "No application recorded" : a.application) }, { t: "Owner", sort: (a) => a.owner, v: (a) => a.owner ?? h("span", { class: "late" }, "Nobody") }, { t: "Servers", num: true, sort: (a) => a.servers, v: (a) => num(a.servers) }, { t: "Health", v: (a) => split(a) }, { t: "At risk", num: true, sort: (a) => a.risk, v: (a) => h("span", { class: a.risk ? "late" : null }, num(a.risk)) }, { t: "Full chain", num: true, v: (a) => `${num(a.chained)} of ${num(a.servers)}` }], g.applications))))
        : h("div", { class: "services" }, d.services.map((g) => h("a", { class: "card service " + g.state, href: "#/applications?" + new URLSearchParams({ service: g.known ? g.service : "none" }) }, h("div", { class: "headrow" }, h("h2", {}, g.service)), h("p", { class: "muted small" }, `${num(g.applications.length)} ${g.applications.length === 1 ? "application" : "applications"}, ${num(sum(g, "servers"))} servers`), h("br"), split({ healthy: sum(g, "healthy"), attention: sum(g, "attention"), risk: sum(g, "risk") }), h("div", { class: "statusline" }, tag(...STATE[g.state]))))));
  };
  draw(localStorage.getItem("services") === "1");
  return box;
}

// ---------- metrics by theme
function metrics(o, d) {
  return h("div", { class: "themes" }, d.metrics.map((m) => {
    const n = (s) => m.rows.filter((r) => r.state === s).length;
    return h("section", { class: "card theme" }, h("h2", {}, m.theme), h("p", { class: "small muted" }, m.about), h("ul", {}, m.rows.map((r) => h("li", {}, h("a", { href: "#/findings?rule=" + r.rule }, level(r.state === "none" ? "none" : r.state), h("span", {}, r.title, h("small", {}, r.note)), h("b", { class: r.state }, r.value === null ? "No data" : num(r.value)), h("span", { "aria-hidden": "true" }, icon("right"))))) ),
      h("footer", {}, h("span", {}, level("critical"), `${n("critical")} critical`), h("span", {}, level("warning"), `${n("warning")} warning`), h("span", {}, level("healthy"), `${n("healthy")} healthy`)));
  }));
}

// ---------- executive view: scores, money, and the chain from server to owner
const rate = (r) => (r.passed + r.failed ? Math.round((1000 * r.passed) / (r.passed + r.failed)) / 10 : null);
const colour = (v) => (v === null ? "" : v >= 99 ? "g" : v >= 97 ? "y" : "r");
function executive(o, d) {
  const k = o.last.summary.kpis, w = o.insights, cur = o.rate.currency, sum = (f) => d.scores.areas.reduce((a, r) => a + r[f], 0), whole = rate({ passed: sum("passed"), failed: sum("failed") });
  const sound = d.indicators.find((i) => i.id === "sound"), was = (key) => (o.first?.[key]?.value != null && k[key]?.value != null ? Math.round((k[key].value - o.first[key].value) * 10) / 10 : null);
  const score = (title, v, text, how) => h("section", { class: "card score c3" }, h("div", { class: "headrow" }, h("h2", {}, title), info(how)), h("div", { class: "v" }, v === null || v === undefined ? "–" : v + " %"), h("div", { class: "track" }, h("span", { "width%": v ?? 0 })), h("p", { class: "small muted" }, text));
  const since = (key) => { const n = was(key); return n ? ` ${n > 0 ? "+" : ""}${n} points since the first check.` : ""; };
  const scores = (title, about, rows, name, link) => h("section", { class: "card c6" }, h("h2", {}, title), h("p", { class: "sub" }, about), table([{ t: name, sort: (r) => r.t, v: (r) => link(r) }, { t: "Passed", num: true, sort: (r) => r.passed, v: (r) => num(r.passed) }, { t: "Failed", num: true, sort: (r) => r.failed, v: (r) => h("span", { class: r.failed ? "late" : null }, num(r.failed)) }, { t: "Not known", num: true, v: (r) => num(r.unknown) }, { t: "Score", sort: (r) => rate(r), cls: (r) => "pct " + colour(rate(r)), v: (r) => (rate(r) === null ? "–" : rate(r).toFixed(1) + " %") }], rows, { cls: "scores" }));
  const KINDS = { virtual: "Virtual", cloud: "Cloud", physical: "Physical", unknown: "Not known" };
  return [h("div", { class: "grid even" },
    score("Policy score", whole, `${num(sum("passed"))} of ${num(sum("passed") + sum("failed"))} answers are good.`, "All 46 checks on all servers. Every answer is passed, failed, or not known. Not known never counts as passed."),
    score("Healthy servers", sound.value, `${num(w.health.healthy || 0)} of ${num(w.in_service)} servers have no open problem.` + since("sound"), sound.how),
    score("CMDB matches reality", k.accuracy.value, `${num(k.accuracy.part)} of ${num(k.accuracy.whole)} records agree with the real server.` + since("accuracy"), "Name, address, operating system and serial number are the same in the CMDB and on the real server."),
    score("Production fully protected", k.coverage.value, `${num(k.coverage.part)} of ${num(k.coverage.whole)} production servers have all four protections.` + since("coverage"), "Patching, monitoring, backup and security agent, as the policy requires.")),
  h("div", { class: "grid" }, scores("Score by area", "Green from 99 %, yellow from 97 %, red below.", d.scores.areas.map((r) => ({ ...r, t: r.area })), "Area", (r) => h("a", { class: "rowlink", href: "#/findings?" + new URLSearchParams({ area: r.t }) }, r.t)),
    d.scores.companies.length > 1 ? scores("Score by company", "The same policy for every company.", d.scores.companies.map((r) => ({ ...r, t: r.company })), "Company", (r) => (r.t === "Not known" ? "Not assigned to a company" : h("button", { class: "linkbtn", type: "button", onclick: () => choose(r.t) }, r.t))) : card("What was achieved", null, achieved(o, cur))),
  h("div", { class: "grid even" },
    h("section", { class: "card c4" }, h("h2", {}, "Open findings by severity"), chart(d.indicators.find((i) => i.id === "open").chart)),
    h("section", { class: "card c4" }, h("h2", {}, "Servers by kind"), ring(Object.entries(d.scores.kinds).sort((a, b) => b[1] - a[1]).map(([t, n]) => ({ t: KINDS[t] ?? t, n, href: "#/servers?kind=" + t })))),
    h("section", { class: "card c4" }, h("div", { class: "headrow" }, h("h2", {}, "Value for the business"), can("admin") ? h("button", { class: "btn sm", type: "button", onclick: () => setRate(o.rate) }, "Change rate") : null), h("br"), achieved(o, cur))),
  card("From server to owner: is the whole chain known?", `${num(w.complete)} of ${num(w.in_service)} servers in service have a complete and valid chain. Each step shows how many are valid.`,
    h("ol", { class: "chain" }, Object.entries(LINK).map(([key, label]) => { const l = w.links[key] || {}, ok = l.ok || 0, all = w.in_service || 1; return h("li", { class: l.conflict ? "conflict" : l.missing ? "missing" : null }, h("span", { class: "k" }, label), h("span", { class: "v" }, Math.floor((100 * ok) / all) + "%"), h("small", {}, l.conflict || l.missing ? [l.conflict && `${num(l.conflict)} wrong`, l.missing && `${num(l.missing)} missing`].filter(Boolean).join(", ") : "All valid")); }))),
  o.last.summary.records === undefined ? null : h("section", { class: "card" }, h("h2", {}, "What the last check did"), h("ol", { class: "flow" }, [[o.last.summary.records, "records read"], [o.last.summary.servers, "servers identified"], [o.last.summary.rules, "checks applied"], [o.last.summary.opened + o.last.summary.reopened, "findings opened"], [o.last.summary.resolved, "findings closed with proof"], [o.last.summary.reviews, "questions given to a person"]].map(([n, t]) => h("li", {}, h("b", {}, num(n)), h("span", {}, t)))))];
}
const achieved = (o, cur) => h("ul", { class: "log" }, h("li", {}, h("b", {}, num(o.resolved)), " findings closed with proof"), h("li", {}, h("b", {}, money(o.removed_servers * o.rate.annual_cost, cur)), ` a year saved: ${num(o.removed_servers)} ${o.removed_servers === 1 ? "server" : "servers"} removed and proven gone`), h("li", {}, h("b", {}, money(o.unused_servers * o.rate.annual_cost, cur)), ` a year can still be saved: ${num(o.unused_servers)} retired ${o.unused_servers === 1 ? "server" : "servers"} still running`, h("span", { class: "small muted" }, `At ${money(o.rate.annual_cost, cur)} per server and year${o.rate.example ? ", an example rate. Set your own before using these amounts." : "."}`)));
function setRate(r) {
  const cost = h("input", { type: "number", min: 0, max: 10000000, step: "any", required: true, value: r.annual_cost }), cur = h("input", { value: r.currency, pattern: "[A-Z]{3}", required: true, maxlength: 3 });
  dialog("Cost of one server", h("div", { class: "form" }, h("label", {}, "Cost per server per year", cost), h("label", {}, "Currency (for example USD, INR, EUR)", cur)), [["Save", async () => { await api("rate", { annual_cost: +cost.value, currency: cur.value }); await refresh(); }]]);
}
