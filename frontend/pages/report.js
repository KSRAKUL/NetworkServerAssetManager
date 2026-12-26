// The reports on screen and on paper: root cause report, server report and briefing. First what the platform knows for
// certain, then what an AI model adds. The two are always marked, so nobody mistakes one for the other.
import { h, api, num, day, time, tag, icon, act, dialog, empty, toast } from "../ui.js";
import { can, WORK, refresh } from "../state.js";

const block = (t, ...c) => h("div", { class: "block" }, h("h3", {}, t), c);
const items = (list) => h("ul", {}, list.map((x) => h("li", {}, x)));
const LEVEL = { High: "ok", Medium: "Medium", Low: "High" };
const lineOf = (rows) => h("ol", { class: "line" }, rows.map((e) => h("li", { class: e.kind }, h("time", {}, day(e.date)), h("i"), h("span", {}, e.text, h("span", { class: "small muted" }, " · " + e.source)))));
const head = (title, sub, ...right) => h("div", { class: "headrow" }, h("div", {}, h("h2", {}, title), h("p", { class: "small muted" }, sub)), h("div", { class: "filters noprint" }, right));
const print = () => h("button", { class: "btn sm", type: "button", onclick: () => window.print() }, icon("print"), "Print or save as PDF");

export async function findingReport(x) {
  const d = await api("reports/finding/" + x.id), r = d.report;
  const step = (n) => h("li", {}, h("b", {}, n.what), n.option && can("analyst", "admin") ? [" ", h("a", { class: "small noprint", href: `#/findings/${x.id}?fix=${n.option}` }, "Request this fix")] : null, h("div", { class: "small muted" }, `${n.who} · due ${n.due}. ${n.effect}`), n.steps.length ? items(n.steps) : null);
  return [h("section", { class: "card report" }, head("Root cause report", `Built-in analysis from rules and evidence, ${day(r.as_of)}. No AI was used.`, print()), h("br"),
    block("Summary", h("p", { class: "lead" }, r.summary)),
    h("div", { class: "grid block" }, h("div", { class: "c6" }, h("h3", {}, "Impact"), items(r.impact)), h("div", { class: "c6" }, h("h3", {}, "How sure is this?"), h("p", {}, tag(LEVEL[r.trust.level], r.trust.level), " ", r.trust.why), r.missing.length ? items(r.missing) : null)),
    h("div", { class: "grid block" }, h("div", { class: "c6" }, h("h3", {}, "Five whys"), h("ol", { class: "whys" }, r.whys.map((w) => h("li", {}, h("b", {}, w.q, tag(w.proven ? "ok" : "plain", w.proven ? "Proven" : "From experience")), w.a))), h("div", { class: "root" }, h("small", {}, `Root cause: ${r.gap.toLowerCase()}`), r.root)),
      h("div", { class: "c6" }, h("h3", {}, "What happened, and when"), r.timeline.length ? lineOf(r.timeline) : empty("No dates are known."))),
    r.factors.length ? block("What belongs to it", items(r.factors)) : null,
    h("div", { class: "grid block" }, h("div", { class: "c6" }, h("h3", {}, "What to do now"), r.now.length ? h("ol", { class: "howto" }, r.now.map(step)) : h("p", {}, "Nothing. The finding is closed.")), h("div", { class: "c6" }, h("h3", {}, "So that it does not happen again"), h("ol", { class: "howto" }, r.later.map((n) => h("li", {}, h("b", {}, n.what), h("div", { class: "small muted" }, `${n.who} · suggested date ${n.due}`)))))),
    r.look && r.look.commands.length ? block("How to check it on the server", h("p", { class: "small muted" }, r.look.what + (/[?.]$/.test(r.look.what) ? "" : ".") + " These commands only read. They change nothing."), r.look.commands.map((c) => [h("div", { class: "small" }, c.on), h("pre", {}, c.line)])) : null,
    block("How the repair is proven", h("p", {}, r.verify))),
  aiPart("finding", x.id, d, (a) => [h("p", { class: "lead" }, a.summary), h("div", { class: "root" }, h("small", {}, "Most likely root cause"), a.root_cause), h("div", { class: "grid block" }, h("div", { class: "c6" }, h("h3", {}, "Whys"), h("ol", { class: "whys" }, a.whys.map((w) => h("li", {}, h("b", {}, w.question), w.answer)))), h("div", { class: "c6 report" }, block("Impact", items(a.impact)), a.contributing_factors.length ? block("What contributed", items(a.contributing_factors)) : null)),
    block("Recommended steps", h("ol", { class: "howto" }, a.steps.map((s) => h("li", {}, h("b", {}, s.what), h("div", { class: "small muted" }, [s.who, s.check && "check: " + s.check].filter(Boolean).join(" · ")))))),
    a.recommended_fix ? h("div", { class: "notice calm block" }, h("div", {}, h("b", {}, "Recommended fix: "), x.options.find((o) => o.id === a.recommended_fix)?.title ?? a.recommended_fix, ". ", a.why_this_fix), can("analyst", "admin") && x.options.some((o) => o.id === a.recommended_fix) ? h("a", { class: "btn main-btn sm noprint", href: `#/findings/${x.id}?fix=${a.recommended_fix}` }, "Request this fix") : null) : null,
    block("How to see that it worked", h("p", {}, a.verification)), a.prevention.length ? block("Prevention", items(a.prevention)) : null, sure(a)])];
}
const sure = (a) => h("div", { class: "block" }, h("h3", {}, "Confidence"), h("p", {}, tag(LEVEL[a.confidence], a.confidence), " as the model sees it. A person decides."), a.missing_information.length ? [h("p", { class: "small muted" }, "Missing information:"), items(a.missing_information)] : null);
const changeList = (rows) => h("ol", { class: "howto" }, rows.map((c) => h("li", {}, h("b", {}, c.finding ? h("a", { href: "#/findings/" + c.finding }, c.what) : c.what), h("div", { class: "small muted" }, `${c.urgency}. ${c.why}`))));

export async function serverReport(a) {
  const d = await api("reports/server/" + a.id), r = d.report;
  return [h("section", { class: "card report" }, head("What this server is doing, and what must change", `Built-in analysis from the last scan and all sources, ${day(r.as_of)}. No AI was used.`, print()), h("br"),
    block("In short", h("p", { class: "lead" }, r.verdict)), block(r.role ? `What it does: ${r.role.toLowerCase()}` : "What it does", items(r.doing)), r.numbers.length ? block("How it is doing", h("div", { class: "numbers" }, r.numbers.map((n) => h("div", { class: n.bad ? "bad" : null }, h("b", {}, n.v === null || n.v === undefined ? "–" : num(n.v) + (n.unit ? " " + n.unit : "")), h("span", {}, n.t), h("span", {}, n.note))))) : null,
    block("What must change", r.change.length ? h("ol", { class: "howto" }, r.change.map((c) => h("li", {}, h("div", { class: "headrow" }, h("a", { href: `#/findings/${c.id}?tab=report` }, h("b", {}, c.title)), tag(c.severity)), h("div", {}, c.step), h("div", { class: "small muted" }, `${c.who} · `, h("span", { class: c.late ? "late" : null }, (c.late ? "overdue since " : "due ") + c.due), `. ${c.cause}`)))) : h("p", {}, "Nothing. This server is in order.")),
    r.risks.length ? block("If nothing is done", items(r.risks)) : null, r.gaps.length ? block("The process behind it", items(r.gaps.map((g) => [h("b", {}, g.name + ". "), `${g.root} Prevention: ${g.prevent[0].toLowerCase() + g.prevent.slice(1)}.`]))) : null,
    h("div", { class: "grid block" }, h("div", { class: "c6" }, h("h3", {}, "History"), r.timeline.length ? lineOf(r.timeline) : empty("No dates are known.")), h("div", { class: "c6" }, h("h3", {}, "Who to talk to"), h("ul", {}, r.people.filter((p) => p.name).map((p) => h("li", {}, `${p.role}: `, h("b", {}, p.name), p.active ? null : h("span", { class: "late" }, " (has left)")))), r.missing.length ? h("p", { class: "muted" }, r.missing[0]) : null))),
  aiPart("server", a.id, d, (x) => [h("p", { class: "lead" }, x.summary), h("p", {}, tag(x.health === "Good" ? "ok" : x.health === "At risk" ? "risk" : "attention", x.health)), h("div", { class: "grid block" }, h("div", { class: "c6" }, h("h3", {}, "What it does"), items(x.what_it_does)), h("div", { class: "c6" }, h("h3", {}, "Risks"), items(x.risks))), block("What must change", changeList(x.changes)), x.root_causes.length ? block("Root causes", items(x.root_causes)) : null, sure(x)])];
}

// The briefing and what the model adds are two cards, so the page can place them.
export function briefingReport(d) {
  const r = d.report, c = r.counts, n = (v, t, href, bad) => h("a", { class: "kpi" + (bad && v ? " bad" : ""), href }, h("div", { class: "v" }, num(v)), h("div", { class: "d" }, t));
  return [h("section", { class: "card report" }, head(r.title, "Built-in analysis from the results of the checks. No AI was used.", print()), h("br"), h("p", { class: "lead" }, h("b", {}, r.headline), " ", r.summary),
    h("div", { class: "kpis block" }, n(c.urgent, "critical or high", "#/findings?severity=Critical&severity=High", true), n(c.late, "past the due date", "#/findings?sort=due", true), n(c.solved, "closed with proof in seven days", "#/findings?status=Resolved"), n(c.waiting, "fixes wait for approval", "#/approvals")),
    h("div", { class: "grid block" }, h("div", { class: "c6" }, h("h3", {}, "Do these first"), r.first.length ? h("ol", { class: "howto" }, r.first.map((x) => h("li", {}, h("a", { href: `#/findings/${x.id}?tab=report` }, h("b", {}, `${x.name}: ${x.title.toLowerCase()}`)), h("div", {}, x.step), h("div", { class: "small muted" }, `${x.who} · due ${x.due}`)))) : h("p", {}, "Nothing is open.")),
      h("div", { class: "c6" }, r.watch.length ? [h("h3", {}, "Keep an eye on"), items(r.watch), h("br")] : null, h("h3", {}, "Good news of the week"), r.good.length ? [h("p", { class: "small muted" }, "Solved, and proven by two checks:"), h("ul", { class: "check" }, r.good.map((x) => h("li", { class: "ok" }, h("a", { href: "#/findings/" + x.id }, x.text))))] : h("p", { class: "muted" }, "No finding was closed in the last seven days.")))),
  aiPart("briefing", null, d, (x) => [h("p", { class: "lead" }, h("b", {}, x.headline), " ", x.summary), block("Priorities", changeList(x.priorities)), h("div", { class: "grid block" }, h("div", { class: "c6" }, h("h3", {}, "Patterns"), items(x.patterns)), h("div", { class: "c6" }, h("h3", {}, "Keep an eye on"), items(x.watch)), x.good_news.length ? h("div", { class: "c12" }, h("h3", {}, "Good news"), items(x.good_news)) : null)])];
}

// What the model adds, or how to switch it on.
function aiPart(kind, id, d, body) {
  const on = d.connection.on, path = kind + (id ? "/" + id : ""), write = act([icon("spark"), d.ai ? "Write it again" : "Write it with AI"], async () => { toast("The AI model is reading the facts. This can take a minute."); await api("ai/" + path, {}); toast("The report is ready."); await refresh(); }, (d.ai ? "" : "main-btn") + " sm");
  const look = can(...WORK) ? h("button", { class: "btn sm", type: "button", onclick: () => preview(path) }, icon("eye"), "What would be sent?") : null;
  return h("section", { class: "card report aipart" + (d.ai ? "" : " noprint") }, h("div", { class: "headrow" }, h("div", {}, h("h2", {}, tag("ai", "AI"), d.ai ? ` Analysis by ${d.ai.model}` : " Let an AI model look at it too"), h("p", { class: "small muted" }, d.ai ? `Written ${time(d.ai.created_at)} for ${d.ai.created_by}. Please check it before you act.` : on ? `Connected to ${d.connection.model}. Names and addresses are replaced before anything is sent.` : "No AI key is set yet. Everything above works without one. With a key, the model also reads the facts, looks for connections and recommends one of the prepared fixes.")),
    h("div", { class: "filters noprint" }, look, on && can(...WORK) ? write : !on && kind !== "briefing" ? h("a", { class: "btn main-btn sm", href: "#/assistant" }, "How to add a key") : null)),
    d.ai?.old ? h("div", { class: "notice block" }, "The facts have changed since this was written. Write it again to include them.") : null, d.ai ? h("div", { class: "block" }, body(d.ai.content)) : null);
}
export async function preview(path) {
  const p = await api("ai/preview/" + path);
  const w = dialog("What an AI model would receive", [h("p", {}, "Nothing is sent by opening this window. Names, addresses, accounts, people and companies are replaced by neutral words. The real names stay here and are put back into the answer."),
    h("details", {}, h("summary", {}, `${num(p.replaced.length)} names are replaced`), h("ul", { class: "small" }, p.replaced.map((r) => h("li", {}, h("span", { class: "mono" }, r.real), " becomes ", h("b", {}, r.word))))), h("h3", {}, "The task"), h("pre", {}, p.instructions), h("h3", {}, "The facts"), h("pre", {}, JSON.stringify(p.facts, null, 2))], []);
  w.classList.add("large"); w.querySelector(".foot .btn").textContent = "Close";
}
export { block, items };
