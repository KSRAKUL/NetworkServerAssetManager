import { h, api, file, context, num, day, time, money, tag, empty, table, pager, kpi, two, card, bars, split, legend, act } from "../ui.js";
import { page, go, setQuery, FIELD, LINK, words, host, osName } from "../state.js";

// ---------- every server on its way out
export async function decommissions(_, q) {
  const stage = q.get("stage") || "", d = await api("decommissions?" + new URLSearchParams({ stage, page: q.get("page") || 1 })), n = (k) => d.stages[k] || 0, all = d.order.reduce((a, k) => a + n(k), 0), open = (k) => "#/decommissions?stage=" + k;
  return page("Decommissions", ["Every server on its way out", "Followed until its absence is proven in every system", `${num(all - n("complete"))} not finished`], [
    h("div", { class: "kpis" }, kpi("Retired, still running", "fire", two(n("retired_running")), `About ${money(n("retired_running") * d.rate.annual_cost, d.rate.currency)} a year${d.rate.example ? ", at the example rate" : ""}`, { bad: n("retired_running") > 0, href: open("retired_running") }),
      kpi("Requests late or incomplete", "clock", two(d.late), "Past the target date, or closed too early", { bad: d.late > 0, href: "#/findings?rule=R015" }), kpi("Clean-up left", "exit", two(n("cleanup")), "Gone, but still in a tool, DNS or IP management", { bad: n("cleanup") > 0, href: open("cleanup") }), kpi("Fully decommissioned", "check", two(n("complete")), "Gone from every system, with proof", { href: open("complete") })),
    h("div", { class: "tabs" }, [["", "All"], ...d.order.map((k) => [k, d.labels[k]])].map(([k, t]) => h("a", { href: k ? open(k) : "#/decommissions", "aria-current": stage === k ? "page" : null }, t, h("span", { class: "muted" }, num(k ? n(k) : all))))),
    d.rows.length ? table([
      { t: "Server", sort: (r) => r.hostname, v: (r) => [h("div", { class: "over" }, [r.request?.request_id ?? "no request", r.application].filter(Boolean).join(" / ")), host(r.id, r.hostname)] }, { t: "Stage", sort: (r) => d.order.indexOf(r.stage), v: (r) => tag(r.stage, d.labels[r.stage]) },
      { t: "Steps proven", sort: (r) => (r.steps ? r.done / r.steps : -1), v: (r) => (r.proof ? h("div", { title: r.proof.map((p) => `${p.ok ? "✓" : "○"} ${p.name}`).join("\n") }, `${r.done} of ${r.steps}`, h("div", { class: "meter", "aria-hidden": "true" }, r.proof.map((p) => h("i", { class: p.ok ? "ok" : null })))) : h("span", { class: "muted" }, "Starts when it is retired")) },
      { t: "Under way", num: true, sort: (r) => r.days ?? -1, v: (r) => [r.days === null ? "–" : `${num(r.days)} days`, r.request?.target_on ? h("div", { class: "small muted" }, "target " + day(r.request.target_on)) : null] }, { t: "Owner", sort: (r) => r.owner, v: (r) => r.owner ?? "Not known" },
      { t: "What blocks it", v: (r) => (r.findings.length ? r.findings.map((x) => h("div", {}, h("a", { href: "#/findings/" + x.id }, x.title))) : h("span", { class: "muted" }, r.stage === "complete" ? "Nothing, it is finished" : r.stage === "requested" ? "Nothing, inside its target date" : "Waiting for proof")) }],
      d.rows, { onrow: (r) => go("#/servers/" + r.id) }) : h("div", { class: "card" }, empty("No server is being retired.")),
    pager(d, (p) => setQuery("#/decommissions", { stage, page: p })),
    d.unmatched.length ? card("Open requests for a server that was not found", "The name fits no known server, or more than one. Correct the request, or close it if the server is gone.", table([{ t: "Request", v: (r) => r.request_id }, { t: "Server named", cls: "mono", v: (r) => r.hostname }, { t: "Requested", v: (r) => day(r.requested_on) }], d.unmatched)) : null]);
}

// ---------- the work list for the CMDB team
export async function corrections(_, q) {
  const d = await api("corrections?page=" + (q.get("page") || 1));
  // The fields of a new record are shown together, as one correction.
  const rows = [];
  for (const r of d.rows) { const last = rows.at(-1); if (r.note !== "New record") rows.push(r); else if (last?.fields && last.finding === r.finding) last.fields.push([r.field, r.proposed]); else rows.push({ ...r, field: "", fields: [[r.field, r.proposed]] }); }
  return page("CMDB corrections", ["What must change so that the CMDB matches reality", "The CMDB stays the system of record, so its own team makes the change", `${num(d.total)} findings lead to a correction`], [
    rows.length ? table([{ t: "Record", sort: (r) => r.record, v: (r) => [h("div", { class: "over" }, r.record), host(r.asset, r.server)] }, { t: "Field", sort: (r) => r.field, v: (r) => (r.fields ? h("b", {}, "New record") : FIELD[r.field] ?? r.field) }, { t: "In the CMDB now", cls: "mono", v: (r) => r.now ?? "–" },
      { t: "Should be", cls: "mono", v: (r) => (r.fields ? r.fields.map(([k, v]) => h("div", {}, `${FIELD[k] ?? k}: ${v}`)) : r.proposed === null ? h("span", { class: "muted" }, r.note || "A person must decide") : [h("b", {}, String(r.proposed)), r.note ? h("div", { class: "small muted" }, r.note) : null]) }, { t: "Because", sort: (r) => r.reason, v: (r) => h("a", { href: "#/findings/" + r.finding }, r.reason) }, { t: "Status", sort: (r) => r.status, v: (r) => r.status }], rows) : h("div", { class: "card" }, empty("Nothing to correct. The CMDB matches reality.")),
    pager(d, (p) => setQuery("#/corrections", { page: p }))], { acts: h("a", { class: "btn", href: file("corrections.csv") }, "Export for the CMDB team") });
}

// ---------- asset health and lifecycle compliance
export async function compliance() {
  const d = await api("compliance");
  if (!d.ready) return page("Compliance report", "No check has run yet", h("div", { class: "card" }, empty("Run a check first.")));
  const w = d.whole, sum = (g) => (g.healthy || 0) + (g.attention || 0) + (g.risk || 0), pct = (a, b) => (b ? Math.round((1000 * a) / b) / 10 + "%" : "–"), late = d.teams.reduce((a, t) => a + t.overdue, 0), open = d.teams.reduce((a, t) => a + t.open, 0);
  const group = (first) => [first, { t: "Servers", num: true, sort: (g) => sum(g), v: (g) => num(sum(g)) }, { t: "Health", v: split }, { t: "Healthy", num: true, sort: (g) => (g.healthy || 0) / sum(g), v: (g) => pct(g.healthy || 0, sum(g)) }, { t: "At risk", num: true, sort: (g) => g.risk || 0, v: (g) => num(g.risk) }];
  const counts = ["Critical", "High"].map((k) => ({ t: k, num: true, sort: (g) => g[k], v: (g) => num(g[k]) }));
  return page("Compliance report", [context.company ? `Health and lifecycle compliance of ${context.company}` : "Health and lifecycle compliance of the whole estate", `As of ${day(w.as_of)}`, `Checked ${time(d.checked)}`], [
    h("div", { class: "kpis" }, kpi("Healthy servers", "check", pct(w.health.healthy || 0, w.in_service), `${num(w.health.healthy)} of ${num(w.in_service)} in service have no open problem`), kpi("Complete chain", "link", pct(w.complete, w.in_service), "Every link from server to owner is known and valid"),
      kpi("Closed in time", "clock", d.resolved ? pct(d.in_time, d.resolved) : "–", d.resolved ? `${num(d.resolved)} closed in 90 days, ${d.average_days} days on average` : "Nothing closed in the last 90 days"), kpi("Overdue", "findings", two(late), `of ${num(open)} open findings`, { bad: late > 0, href: "#/findings?sort=due" })),
    h("div", { class: "headrow" }, h("h2", {}, "Health of servers in service"), legend()),
    table([...group({ t: "Application", sort: (g) => g.application, v: (g) => [h("div", { class: "over" }, g.service ?? "no business service"), h("a", { class: "rowlink", href: "#/servers?" + new URLSearchParams(g.application === "Not known" ? {} : { application: g.application }) }, g.application), g.status === "retired" ? h("div", { class: "small late" }, "This application is retired") : null] }), { t: "Complete chain", num: true, sort: (g) => g.chained / g.servers, v: (g) => pct(g.chained, g.servers) }, { t: "Application owner", sort: (g) => g.owner, v: (g) => g.owner ?? h("span", { class: "late" }, "No valid owner") }], w.applications),
    h("div", { class: "grid" },
      h("section", { class: "c6 card" }, h("h2", {}, "By business service"), table(group({ t: "Business service", sort: (g) => g.service, v: (g) => g.service }), d.services)), h("section", { class: "c6 card" }, h("h2", {}, "By environment"), table(group({ t: "Environment", v: (g) => words(g.environment) }), d.environments)),
      h("section", { class: "c6 card" }, h("h2", {}, "Open findings by team or owner"), table([{ t: "Who acts", sort: (g) => g.owner, v: (g) => h("a", { class: "rowlink", href: "#/findings?" + new URLSearchParams({ q: g.owner }) }, g.owner) }, { t: "Open", num: true, sort: (g) => g.open, v: (g) => num(g.open) }, { t: "Overdue", num: true, sort: (g) => g.overdue, v: (g) => h("span", { class: g.overdue ? "late" : null }, num(g.overdue)) }, ...counts], d.teams)),
      h("section", { class: "c6 card" }, h("h2", {}, "Open findings by area"), table([{ t: "Area", v: (g) => h("a", { class: "rowlink", href: "#/findings?" + new URLSearchParams({ area: g.area }) }, g.area) }, { t: "Open", num: true, sort: (g) => g.open, v: (g) => num(g.open) }, { t: "Overdue", num: true, sort: (g) => g.overdue, v: (g) => h("span", { class: g.overdue ? "late" : null }, num(g.overdue)) }, ...counts], d.areas)),
      h("section", { class: "c6 card" }, h("h2", {}, "Valid links in the chain"), bars(d.links.map((k) => ({ t: LINK[k], n: w.links[k].ok || 0, label: pct(w.links[k].ok || 0, w.in_service) })), w.in_service)),
      h("section", { class: "c6 card" }, h("h2", {}, "Operating systems and their support"), table([{ t: "Operating system", sort: (g) => g.os, v: (g) => osName(g.os) }, { t: "Servers", num: true, sort: (g) => g.servers, v: (g) => num(g.servers) }, { t: "Support ends", sort: (g) => g.ends, v: (g) => (g.ends ? day(g.ends) : "Not known") }, { t: "", v: (g) => (g.days === null ? "" : g.days < 0 ? tag("Critical", "Ended") : g.days <= 180 ? tag("High", `${g.days} days left`) : tag("ok", "Supported")) }], w.systems)))],
    { acts: [h("a", { class: "btn", href: file("compliance.csv") }, "Export CSV"), act("Print or save as PDF", async () => print())] });
}

// ---------- what is checked
export async function rules() {
  const d = await api("rules"), p = d.policy, text = { active: "Active", paused: "Paused", off: "Not connected" };
  return page("Checks and policy", [`${d.rules.length} checks run every time`, "A check pauses by itself when its data cannot be trusted"], [
    d.areas.map((a) => card(a, null, table([{ t: "Check", v: (r) => [h("div", { class: "over" }, r.rule), h("b", {}, r.title), h("div", { class: "small muted" }, r.why)] }, { t: "Compares", v: (r) => (r.needs.length ? r.needs.join(", ") : "All sources") }, { t: "State", v: (r) => [tag(r.status, text[r.status]), r.blocked.length ? h("div", { class: "small muted" }, r.blocked.join(", ")) : null] }, { t: "Open", num: true, v: (r) => (r.open ? h("a", { href: "#/findings?rule=" + r.rule }, num(r.open)) : "0") }, { t: "Resolved", num: true, v: (r) => num(r.resolved) }], d.rules.filter((r) => r.area === a)))),
    h("div", { class: "grid" }, h("section", { class: "c7 card" }, h("h2", {}, "Protection that is required"), table([{ t: "Environment", v: ([k]) => words(k) }, ...["Patching", "Monitoring", "Backup", "Security agent"].map((t, i) => ({ t, v: ([, v]) => (v[i] === "R" ? "Required" : h("span", { class: "muted" }, "Optional")) }))], Object.entries(p.coverage)), h("br")),
      h("section", { class: "c5 card" }, h("h2", {}, "Time to fix"), table([{ t: "Severity", v: ([k]) => tag(k) }, { t: "Days", num: true, v: ([, v]) => v }], Object.entries(p.sla_days)))), h("p", { class: "small muted" }, "These values are set in config/policy.toml and take effect after a restart.")]);
}
