import { h, api, file, toast, num, day, time, tag, empty, act, dialog, table, pager, icon, card } from "../ui.js";
import { state, can, EDIT, WORK, ROLE, page, go, query, setQuery, refresh } from "../state.js";
import { findingReport } from "./report.js";
import { proofCard, chain } from "./servers.js";

const PARTS = { security: "Security exposure", os: "Operating system support", criticality: "Business criticality", coverage: "Missing protection", data: "Wrong data", age: "Days overdue" };
const STATUSES = ["Awaiting review", "Assigned", "Remediating", "Verifying", "Reopened", "Resolved", "Risk accepted", "False positive"];
const PLACE = { New: 0, "Awaiting review": 0, Assigned: 1, Reopened: 1, Remediating: 2, Verifying: 3, Resolved: 4, Superseded: 4 };
const openish = (s) => ["Awaiting review", "Assigned", "Remediating", "Verifying", "Reopened"].includes(s);

export async function findings(id, q) {
  if (id) return finding(id, q);
  const f = { status: q.get("status") || "open", ...Object.fromEntries(["q", "sort", "down", "size"].map((k) => [k, q.get(k) || ""])), ...Object.fromEntries(["severity", "area", "rule"].map((k) => [k, q.getAll(k)])) }, p = +(q.get("page") || 1);
  const d = await api("findings?" + query({ ...f, page: p })), change = (k) => (e) => setQuery("#/findings", { ...f, [k]: e.target.value });
  const sel = (label, k, opts) => h("select", { "aria-label": label, onchange: change(k) }, opts.map(([v, t]) => h("option", { value: v, selected: Array.isArray(f[k]) ? v !== "" && f[k].length === 1 && f[k][0] === v : v === f[k] }, t)));
  const flip = (v) => setQuery("#/findings", { ...f, severity: f.severity.includes(v) ? f.severity.filter((x) => x !== v) : [...f.severity, v] }), more = f.rule.length > 1 ? f.rule.map((r) => d.rules.find((x) => x.id === r)?.title ?? r) : [];
  return page("Findings", ["One entry for each problem, with its reason and owner", "Closed only when the sources prove it is fixed", `${num(d.total)} shown`], [
    h("div", { class: "filters" }, h("div", { class: "find" }, icon("search"), h("input", { type: "search", "aria-label": "Search findings", value: f.q, placeholder: "Search by server, application, owner or problem", onchange: change("q") })),
      sel("Area", "area", [["", "All areas"], ...d.areas.map((x) => [x, x])]), sel("Problem", "rule", [["", more.length ? `${more.length} problems chosen` : "All problems"], ...d.rules.map((r) => [r.id, r.title])]), sel("Status", "status", [["open", "All open"], ...STATUSES.map((x) => [x, x]), ["all", "Every status"]])),
    h("div", { class: "band" }, h("b", {}, "Severity"), ["Critical", "High", "Medium", "Low"].map((x) => h("label", {}, h("input", { type: "checkbox", checked: f.severity.includes(x), onchange: () => flip(x) }), x)), more.length ? h("span", { class: "muted small" }, more.join(", ")) : null, h("span", { class: "grow" }), f.severity.length || f.area.length || f.rule.length || f.q || f.status !== "open" ? h("a", { class: "small", href: "#/findings" }, "Clear all filters") : null),
    d.rows.length ? table([
      { t: "Finding", sort: "title", v: (r) => [h("div", { class: "over" }, `F-${r.id} / ${r.name}`, r.company && state.me.companies.length > 1 ? ` / ${r.company}` : null), h("a", { class: "rowlink", href: "#/findings/" + r.id }, r.title), h("div", { class: "small muted" }, r.cause)] },
      { t: "Severity", sort: "severity", v: (r) => tag(r.severity) }, { t: "Priority", sort: "priority", v: (r) => h("span", { class: "pill " + r.priority }, r.priority) }, { t: "Status", sort: "status", v: (r) => r.status }, { t: "Who acts", sort: "owner", v: (r) => r.owner },
      { t: "Due", sort: "due", v: (r) => h("span", { class: r.overdue ? "late" : null }, r.resolved_at && r.status !== "Reopened" ? "Closed " + day(r.resolved_at) : (r.overdue ? "Overdue, " : "") + day(r.due_at)) }],
      d.rows, { onrow: (r) => go("#/findings/" + r.id), order: { sort: f.sort, down: f.down === "1", set: (sort, down) => setQuery("#/findings", { ...f, sort, down: down ? "1" : "" }) } }) : h("div", { class: "card" }, empty("Nothing matches these filters.")),
    pager(d, (n) => setQuery("#/findings", { ...f, page: n }), (size) => setQuery("#/findings", { ...f, size }))], { acts: h("a", { class: "btn", href: file("findings.csv?" + query({ status: f.status, severity: f.severity, area: f.area, rule: f.rule, q: f.q })) }, icon("export"), "Export CSV") });
}

async function finding(id, q) {
  const x = await api("findings/" + id), report = q.get("tab") === "report", at = PLACE[x.status], plan = x.plans[0], rank = x.detail.rank, proof = x.asset?.view.proof;
  const stage = [["Found", day(x.opened_at)], ["Assigned", x.owner], ["Approved and fixed", plan?.status === "waiting" ? "Waiting for approval" : plan?.status === "approved" ? "Approved, work in progress" : ""], ["Proving", x.status === "Verifying" ? (x.clear_since ? "First proof " + day(x.clear_since) : "The next check decides") : ""], ["Resolved", x.status === "Resolved" ? day(x.resolved_at) : ""]];
  const post = (path, body, text) => async () => { await api(`findings/${id}/${path}`, body || {}); if (text) toast(text); await refresh(); };
  const fixes = can(...EDIT) ? x.options.map((o) => h("section", { class: "card" }, h("h3", {}, o.title), h("p", { class: "small muted" }, o.effect), h("ul", { class: "small" }, o.steps.map((s) => h("li", {}, s.label))), act("Request this fix", async () => requestFix(x, o), "main-btn sm"))) : [];
  const more = [], movable = x.rule_id !== "R028";
  if (x.status === "Awaiting review" && can(...EDIT)) more.push(act(x.detail.hold === "link" ? "Yes, it is the same server" : "Release", post("release", {}, "Checked and released."), "main-btn"));
  if (can(...WORK) && (["Assigned", "Reopened"].includes(x.status) || plan?.status === "approved")) more.push(act(plan?.status === "approved" ? "The work is done" : "Report as fixed elsewhere", post("done", {}, "Noted. The next check will confirm or reopen it.")));
  if (can(...WORK) && ["Assigned", "Reopened", "Verifying", "Awaiting review"].includes(x.status) && movable) { if (can("infra_approver", "app_approver")) more.push(act("Accept the risk", async () => aside(x, "accept"))); more.push(act("False alarm", async () => aside(x, "false_alarm"))); }
  if (can(...WORK) && ["Risk accepted", "False positive"].includes(x.status)) more.push(act("Reopen", post("reopen")));
  const tabs = h("div", { class: "tabs" }, h("a", { href: "#/findings/" + id, "aria-current": report ? null : "page" }, "Finding"), h("a", { href: `#/findings/${id}?tab=report`, "aria-current": report ? "page" : null }, "Root cause report"));
  const wish = can(...EDIT) && x.options.find((o) => o.id === q.get("fix"));   // a report leads here with a fix already chosen
  if (wish) { history.replaceState(null, "", "#/findings/" + id); setTimeout(() => requestFix(x, wish)); }
  if (report) return page(x.title, [x.name, x.company, `${x.severity} severity`, x.status], [tabs, await findingReport(x)], { back: ["#/findings", "Findings"], acts: h("span", {}, tag(x.severity)) });
  return page(x.title, [x.name, x.company, x.area, `${x.severity} severity`, `Priority ${x.priority}`, x.status], [
    tabs, at !== undefined ? h("section", { class: "card" }, h("ol", { class: "steps" }, stage.map(([t, d], i) => h("li", { class: i < at || x.status === "Resolved" ? "done" : i === at ? "now" : null, "aria-current": i === at ? "step" : null }, h("b", {}, t), d)))) : h("div", { class: "notice" }, h("div", {}, h("b", {}, x.status), x.accept_until ? ` until ${day(x.accept_until)}` : "")),
    x.status === "Awaiting review" ? h("div", { class: "notice" }, x.detail.hold === "link" ? "The CMDB record and the real server were matched by name only. Compare them, then confirm before anyone is sent to act." : "Many servers went missing in one check. An administrator must confirm that this is real before anyone is notified.") : null,
    h("div", { class: "grid" },
      h("div", { class: "c8 stack" },
        x.detail.cause ? h("section", { class: "card why" }, h("h2", {}, "Why this exists"), h("p", {}, x.detail.cause), h("p", { class: "small muted" }, x.about), h("p", { class: "first" }, h("b", {}, "First step: "), x.detail.first_step), h("p", {}, h("a", { class: "btn sm", href: `#/findings/${id}?tab=report` }, icon("report"), "Read the root cause report"))) : null,
        h("section", { class: "card" }, h("h2", {}, openish(x.status) && x.status !== "Verifying" ? "Evidence" : "Evidence when the problem was last seen"), h("div", { class: "evi" }, x.detail.evidence.map((e) => [h("div", {}, h("b", {}, e.source), h("div", { class: "over" }, e.record)), h("div", {}, e.field), h("div", { class: "mono" }, e.value)])),
          x.detail.context.length ? h("p", { class: "small muted" }, "Also true, and covered by this finding: " + x.detail.context.map((c) => c.title.toLowerCase()).join(", ") + ".") : null),
        plan ? h("section", { class: "card" }, h("h2", {}, "Fix: " + plan.title), h("ul", {}, plan.steps.map((s) => h("li", {}, s.label))), h("ul", { class: "check" }, plan.needs.map((r) => { const a = plan.approvals.find((v) => v.role === r); return h("li", { class: a?.approved ? "ok" : null }, `${ROLE[r]}: ` + (a ? `${a.approved ? "approved" : "rejected"} by ${a.by}` : plan.status === "waiting" ? "waiting" : "not needed")); })), plan.result ? h("p", { class: "small muted" }, plan.result) : null, plan.status === "waiting" && plan.needs.includes(state.me.user.role) ? h("a", { class: "btn main-btn", href: "#/approvals" }, "Open approvals") : null) : null,
        fixes.length ? [h("h2", {}, "Ways to fix it"), fixes] : null,
        more.length ? h("div", { class: "filters" }, more) : null,
        card("History", null, h("ul", { class: "log" }, x.events.map((e) => h("li", {}, e.text, h("span", { class: "small muted" }, `${e.actor}, ${day(e.as_of)}`)))))),
      h("div", { class: "c4 stack" },
        h("section", { class: "card" }, h("h2", {}, "Who and when"), h("p", {}, "Acts: ", h("b", {}, x.owner)), h("p", {}, "Due: ", h("b", { class: x.overdue ? "late" : null }, day(x.due_at)), openish(x.status) ? h("span", { class: "muted" }, x.days_left < 0 ? ` (${-x.days_left} days overdue)` : ` (${x.days_left} days left)`) : null), x.asset_id ? h("p", {}, h("a", { href: "#/servers/" + x.asset_id }, "Open the server")) : null),
        proof ? proofCard(proof) : null,
        Object.keys(rank.parts).length ? h("section", { class: "card" }, h("h2", {}, `Why ${x.priority}`), Object.entries(rank.parts).map(([k, v]) => h("div", { class: "barrow", title: `${v} of ${x.weights[k]} points` }, h("span", { class: "small" }, PARTS[k]), h("span", { class: "track" }, v ? h("span", { class: "fill", "width%": (100 * v) / 25 }) : null), h("b", { class: "small" }, `${v}/${x.weights[k]}`))), h("p", { class: "small muted" }, `Score ${rank.score} of 100 is ${rank.band} on its own.` + (rank.floor && rank.floor < rank.band ? ` ${x.severity} severity lifts it to at least ${rank.floor}.` : ""))) : null)),
    x.asset?.view.chain ? card("Relationship chain of this server", null, chain(x.asset.view.chain)) : null], { back: ["#/findings", "Findings"], acts: h("span", {}, tag(x.severity)) });
}

function requestFix(x, o) {
  const choices = (i) => ({ person: () => x.people, application: () => x.applications.map((v) => [v, v]), service: () => x.services.map((v) => [v, v]), company: () => x.companies.map((v) => [v, v]) }[i.type] || (() => i.choices.map((v) => [v, v])))();
  const fields = o.inputs.map((i) => { const el = ["ip", "text"].includes(i.type) ? h("input", { required: true, maxlength: 100, placeholder: i.type === "ip" ? "10.20.0.15" : "" }) : h("select", { required: true }, h("option", { value: "" }, "Choose…"), choices(i).map(([v, t]) => h("option", { value: v }, t))); return [i.name, el, h("label", {}, i.label, el)]; }), note = h("textarea", { rows: 2, maxlength: 1000 });
  dialog(o.title, [h("p", {}, o.effect), h("ul", { class: "small" }, o.steps.map((s) => h("li", {}, s.label))), h("div", { class: "form" }, fields.map((f) => f[2])), h("label", {}, "Note for the approver (optional)", note), h("p", { class: "small muted" }, o.high ? "High impact: needs the infrastructure and the application approver." : "Needs one approval.")],
    [["Send for approval", async () => { await api(`findings/${x.id}/fix`, { option: o.id, values: Object.fromEntries(fields.map((f) => [f[0], f[1].value])), comment: note.value }); toast("Sent for approval."); await refresh(); }]]);
}
function aside(x, kind) {
  const why = h("textarea", { rows: 3, required: true, minlength: 10, maxlength: 500 }), until = h("input", { type: "date", required: kind === "accept" });
  dialog(kind === "accept" ? "Accept this risk for a time" : "Mark as a false alarm", [h("label", {}, "Reason", why), kind === "accept" ? h("label", {}, "Until", until) : null], [["Save", async () => { await api(`findings/${x.id}/aside`, { kind, reason: why.value, until: until.value }); await refresh(); }]]);
}

export async function approvals() {
  const rows = await api("approvals"), wait = rows.filter((r) => r.status === "waiting"), past = rows.filter((r) => r.status !== "waiting");
  const decide = (r, approve) => { const c = h("textarea", { rows: 2, maxlength: 500 }); dialog(approve ? "Approve this fix" : "Reject this fix", [h("p", {}, `${r.title}: ${r.name}`), h("ul", { class: "small" }, r.steps.map((s) => h("li", {}, s.label))), h("label", {}, "Comment (optional)", c)], [[approve ? "Approve" : "Reject", async () => {
    const x = await api("approvals/" + r.id, { approve, comment: c.value }); toast({ waiting: "Approved. One more approval is needed.", done: "Approved and carried out. The next checks will prove it.", approved: "Approved. The team can start.", rejected: "Rejected.", failed: "The fix was stopped because the situation has changed. Nothing was changed." }[x.status]); await refresh(); }, approve ? "main-btn" : "danger"]]); };
  return page("Approvals", ["Nothing is changed until the right people agree", "Nobody can approve their own request", `${num(wait.length)} waiting`], [
    wait.length ? wait.map((r) => h("section", { class: "card" }, h("div", { class: "headrow" }, h("div", {}, h("h2", {}, r.title), h("p", {}, h("a", { href: "#/findings/" + r.finding_id }, `${r.finding}: ${r.name}`), h("span", { class: "muted" }, ` · asked by ${r.requester}`))), h("div", {}, h("span", { class: "pill " + r.priority }, r.priority), " ", tag(r.severity))),
      h("ul", {}, r.steps.map((s) => h("li", {}, s.label))), r.note ? h("p", { class: "muted" }, "Note: " + r.note) : null, h("ul", { class: "check" }, r.needs.map((n) => { const a = r.approvals.find((v) => v.role === n); return h("li", { class: a ? "ok" : null }, `${ROLE[n]}: ${a ? "approved by " + a.by : "waiting"}`); })),
      r.can_decide ? h("div", { class: "filters" }, act("Approve", async () => decide(r, true), "main-btn"), act("Reject", async () => decide(r, false), "danger")) : h("p", { class: "small muted" }, "This is waiting for " + r.needs.filter((n) => !r.approvals.some((a) => a.role === n)).map((n) => ROLE[n].toLowerCase()).join(" and ") + "."))) : h("div", { class: "card" }, empty("No fix is waiting for approval.")),
    past.length ? card("Decided", null, table([{ t: "Fix", sort: (r) => r.title, v: (r) => h("a", { class: "rowlink", href: "#/findings/" + r.finding_id }, r.title) }, { t: "Server or application", cls: "mono", sort: (r) => r.name, v: (r) => r.name }, { t: "Result", v: (r) => [{ done: "Done", approved: "Approved", rejected: "Rejected", failed: "Stopped" }[r.status], r.status === "failed" ? h("div", { class: "small muted" }, r.result) : null] }, { t: "Decided by", v: (r) => r.approvals.map((a) => a.by).join(", ") }, { t: "Asked", sort: (r) => r.created_at, v: (r) => time(r.created_at) }], past)) : null]);
}

export async function matches() {
  const rows = await api("matches"), decide = (r, id) => async () => { await api("matches/" + r.id, { asset_id: id }); toast("Saved. The records were checked again with your answer."); await refresh(); };
  return page("Match questions", ["When it is not certain which server a record belongs to, a person decides", "Checks that depend on the answer wait"], rows.length ? rows.map((r) => card(`${r.label} record ${r.record?.hostname ?? r.key}: which server is it?`, r.reason + ".",
    h("div", { class: "grid" }, r.servers.map((s) => h("div", { class: "card c4 stack" }, h("h3", { class: "mono" }, s.hostname), h("p", { class: "small muted" }, `${s.facts.running ? "Running" : "Not running"} · ${s.facts.environment} · ${Object.values(s.records).flat().find((x) => x.ip)?.ip ?? "no IP address"}`), can(...EDIT) ? act("It is this one", decide(r, s.id), "sm") : null))),
    can(...EDIT) ? h("p", {}, act("None of these", decide(r, null), "sm")) : null)) : h("div", { class: "card" }, empty("No questions. Every record found its server.")));
}
