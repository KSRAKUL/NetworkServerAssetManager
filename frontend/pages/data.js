import { h, api, toast, num, day, time, tag, empty, act, dialog, table, pager, icon, card, sourcesLine } from "../ui.js";
import { state, can, EDIT, WORK, page, setQuery, refresh, runCheck, said, back } from "../state.js";

const STATUS = { healthy: "Healthy", unhealthy: "Cannot be trusted", learning: "Needs confirming", not_connected: "Not connected" };
const code = () => Math.random().toString(36).slice(2, 6);
const pick = (rows) => { if (!rows.length) throw new Error("Every sample server for this case has been used. Reset the sample estate first."); return rows[Math.floor(Math.random() * rows.length)]; };
const CASES = [
  ["A server nobody registered", "Adds a running server that is not in the CMDB.", async () => { const n = code(); await api("sources/virtualisation/row", { values: { vm_id: "vm-new-" + n, hostname: `new-srv-${n}.corp.example.com`, ip: "10.20.8." + (2 + Math.floor(Math.random() * 250)), os: "Ubuntu 24.04", power_state: "running", created_on: back(10) } }); return "#/findings?q=new-srv-" + n; }],
  ["A retired server comes back on", "Switches on a server that the CMDB calls retired.", async () => { const n = code(), host = `zombie-${n}.corp.example.com`, uuid = crypto.randomUUID?.() ?? "id-" + n; await api("sources/cmdb/row", { values: { ci_id: "CI-Z" + n, hostname: host, uuid, status: "retired", retired_on: back(40), environment: "production", criticality: "tier_2", application: "Payments", owner_email: "asha.rao@example.com" } }); await api("sources/virtualisation/row", { values: { vm_id: "vm-z-" + n, hostname: host, uuid, os: "Red Hat Enterprise Linux 8", power_state: "running", created_on: back(900) } }); return "#/findings?q=zombie-" + n; }],
  ["A decommission misses its date", "Opens a request whose target date passed 20 days ago.", async () => { const r = pick((await api("servers?health=healthy&stage=in_service")).rows); await api("sources/decommissions/row", { values: { request_id: "DR-" + code(), hostname: r.hostname, status: "open", requested_on: back(60), target_on: back(20), requested_by: "Service desk" } }); return "#/findings?q=" + r.hostname; }],
  ["Backups silently stop", "One server's last good backup becomes 9 days old.", async () => { const r = pick((await api("sources/backup/rows?q=phy-db")).rows.filter((x) => x.last_seen >= back(1))); await api("sources/backup/row", { key: r.record_id, values: { last_seen: back(9) } }); return "#/findings?q=" + r.hostname; }],
  ["A leaver still has an account", "One person leaves. Every account and server left behind is found.", async () => { const r = pick((await api("sources/people/rows")).rows.filter((x) => x.active)); await api("sources/people/row", { key: r.email, values: { active: "no" } }); return "#/findings?rule=R032"; }],
  ["A source loses half its records", "Imitates a broken connection. No false alarms should follow.", async () => { await api("sources/virtualisation/outage", { outage: "partial" }); return "#/overview"; }],
];
export const resetSample = () => dialog("Reset the sample estate?", h("p", {}, "This removes every record, finding and approval, and loads the original sample again. Users and the audit log are kept."), [["Reset", async () => { await api("demo/reset", {}); toast("The sample estate is back to the start."); await refresh(); }, "danger"]]);

export async function data(id, q) {
  const list = await api("sources"), src = list.find((x) => x.source === id) || list[0], d = await api(`sources/${src.source}/rows?` + new URLSearchParams({ q: q.get("q") || "", page: q.get("page") || 1 }));
  const edit = can(...EDIT) && !src.live && src.source !== "scan", base = "#/data/" + src.source, demo = state.me.mode === "DEMO";
  return page("Data sources", [sourcesLine(list), demo ? "Change anything, run a check and watch the result" : "Each source is read in full", "If a read looks wrong, the last good data stays in use"], [
    demo && can(...EDIT) ? card("Try a live change", "Each button changes the sample systems, runs a check and opens the result.", h("div", { class: "scen" }, CASES.map(([t, about, run]) => { const b = h("button", { class: "btn", onclick: async () => { b.disabled = true; try { const to = await run(); const r = await api("check", {}); if (location.hash !== to) history.pushState(null, "", to); await said(r); } catch (e) { toast(e.message); } finally { b.disabled = false; } } }, h("b", {}, t), h("span", { class: "small muted" }, about)); return b; }))) : null,
    h("div", { class: "tabs" }, list.map((x) => h("a", { href: "#/data/" + x.source, "aria-current": x === src ? "page" : null, title: STATUS[x.status] }, h("i", { class: x.status }), x.label))),
    h("section", { class: "card stack" }, h("div", { class: "headrow" }, h("div", {}, h("h2", {}, src.label), h("p", { class: "muted" }, `${src.about}.${src.live ? " Read from a live feed." : ""}`)), tag(src.status, STATUS[src.status])),
      src.message ? h("p", {}, src.message + (src.read_at ? `. Read ${time(src.read_at)}.` : ".")) : null,
      h("div", { class: "filters" }, src.outage && can(...EDIT) ? act("Repair the connection", async () => { await api(`sources/${src.source}/outage`, { outage: null }); await runCheck(); }, "main-btn") : null,
        ["learning", "unhealthy"].includes(src.status) && src.count && !src.outage && can("admin") ? act("This count is right", async () => { await api(`sources/${src.source}/accept`, {}); await runCheck(); }, "main-btn") : null,
        edit ? act("Upload CSV", async () => upload(src), "main-btn") : null, edit ? act("Add record", async () => editRow(src)) : null, h("a", { class: "btn", href: `api/sources/${src.source}/csv` }, "Download CSV"),
        demo && edit && !src.outage && src.count ? act("Break the connection", async () => { await api(`sources/${src.source}/outage`, { outage: "failed" }); await runCheck(); }) : null)),
    h("div", { class: "filters" }, h("div", { class: "find" }, icon("search"), h("input", { type: "search", "aria-label": "Search records", value: q.get("q") || "", placeholder: `Search in ${src.label}`, onchange: (e) => setQuery(base, { q: e.target.value }) }))),
    d.rows.length ? table(src.fields.map((f) => ({ t: f.name.replaceAll("_", " "), cls: "mono", v: (r) => (r[f.name] === true ? "yes" : r[f.name] === false ? "no" : r[f.name] ?? "–") })), d.rows, { onrow: edit ? (r) => editRow(src, r) : null, cls: "raw" }) : h("div", { class: "card" }, empty(q.get("q") ? "No record matches." : "No records yet. Upload a CSV file to begin.")),
    pager(d, (n) => setQuery(base, { q: q.get("q"), page: n }))]);
}
function editRow(src, row) {
  const choices = { power: ["running", "stopped"], ci_status: ["live", "retired"], app_status: ["active", "retired"], request_status: ["open", "completed", "cancelled"], environment: ["production", "dr", "test", "development", "unknown"], tier: ["tier_1", "tier_2", "tier_3", "tier_4"], bool: ["yes", "no"] };
  const inputs = src.fields.map((f) => { const v = row?.[f.name], opts = choices[f.type];
    const el = opts ? h("select", { required: f.required }, h("option", { value: "" }, ""), opts.map((o) => h("option", { value: o, selected: o === (v === true ? "yes" : v === false ? "no" : v) }, o))) : h("input", { type: f.type === "date" ? "date" : "text", value: v ?? "", required: f.required, disabled: Boolean(row && f.name === src.key) });
    return [f.name, el, h("label", {}, f.name.replaceAll("_", " ") + (f.required ? " (required)" : ""), el)]; });
  const saved = async () => { toast("Saved. Run a check to see the effect."); await refresh(); };
  dialog(row ? `Change ${row[src.key]}` : `Add a record to ${src.label}`, h("div", { class: "form" }, inputs.map((i) => i[2])), [
    ...(row ? [["Remove", async () => { await api(`sources/${src.source}/remove`, { key: row[src.key] }); await saved(); }, "danger"]] : []),
    ["Save", async () => { await api(`sources/${src.source}/row`, { key: row?.[src.key] ?? null, values: Object.fromEntries(inputs.map(([n, el]) => [n, el.value || null])) }); await saved(); }]]);
}
function upload(src) {
  const file = h("input", { type: "file", accept: ".csv,text/csv", required: true }), skip = h("input", { type: "checkbox" }), list = h("div"), skipRow = h("label", { hidden: true }, skip, "Load the good rows and leave out the ones listed");
  dialog(`Upload ${src.label}`, [h("p", {}, `The file replaces the ${num(src.count)} records now in ${src.label}, so it must be the full list. `, h("a", { href: `api/sources/${src.source}/csv?template=true` }, "Download an empty template")),
    h("p", { class: "small muted" }, "Columns: " + src.fields.map((f) => f.name + (f.required ? " (required)" : "")).join(", ") + ". Common names from other systems are recognised."), h("label", {}, "CSV file", file), list, skipRow],
    [["Upload and check", async (err) => {
      try {
        const r = await api(`sources/${src.source}/upload`, { content: await file.files[0].text(), skip_bad: skip.checked }), c = await api("check", {});
        await said(c); toast(`Loaded ${num(r.loaded)} records${r.skipped ? `, left out ${num(r.skipped)}` : ""}. ${num(c.opened)} new findings.`);
      } catch (e) {
        if (!e.details) throw e;
        err.textContent = e.message; skipRow.hidden = !e.details.good;
        list.replaceChildren(h("p", { class: "small" }, `Good rows: ${num(e.details.good)}. Rows with a problem: ${num(e.details.bad)}.`), h("ul", { class: "small" }, e.details.errors.slice(0, 20).map((x) => h("li", {}, `Line ${x.line}: ${x.problem}`)))); return false;
      }
    }]]);
}

export async function auditLog(_, q) {
  const d = await api("audit?page=" + (q.get("page") || 1)), out = h("div");
  return page("Audit log", ["Every sign-in, change, request and approval", "Each entry is chained to the one before it, so a later change can be detected", `${num(d.total)} entries`], [out,
    table([{ t: "When", cls: "stay", v: (r) => time(r.at) }, { t: "Who", v: (r) => r.actor }, { t: "What", v: (r) => r.action.replaceAll(/[._]/g, " ") }, { t: "Details", cls: "mono", v: (r) => Object.entries(r.detail).filter(([, v]) => v !== null && v !== "").map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join(" · ").slice(0, 300) }], d.rows), pager(d, (n) => setQuery("#/audit", { page: n }))],
    { acts: act("Verify the log", async () => { const v = await api("audit/verify"); out.replaceChildren(h("div", { class: v.ok ? "notice" : "notice bad" }, v.ok ? tag("ok", `All ${num(v.entries)} entries are intact.`) : tag("unhealthy", `Entry ${v.broken_at} has been changed.`))); }) });
}

export async function guide() {
  const steps = [["Read", "Fifteen kinds of source are read: CMDB, virtualisation, cloud, patching, monitoring, backup, security, DNS, IP management, people, applications, decommission requests, companies, the account directory, and a scan of the inside of each server. A read that looks wrong is not used."],
    ["Match", "Records that describe the same server are joined by unique ID first, then by name, and never across two companies. When it is not certain, a person is asked."], ["Check", "46 checks compare the record with reality. Each answers yes, no, or not known. Not known never opens or closes anything."],
    ["Explain and assign", "Each finding shows its evidence, a root cause report with five whys, a first step, a due date and the person or team who acts. With an AI key, a model writes its own report as well."], ["Fix with approval", "A fix is requested by one person and approved by others. Shutting a server down needs two approvals."], ["Prove", "A finding closes only after two clear checks on different days. A removed server must stay gone from every system."]];
  const roles = [["Viewer", "Sees everything, changes nothing."], ["Analyst", "Loads data, answers match questions, requests fixes."], ["Infrastructure approver", "Approves technical fixes and can accept a risk."], ["Application approver", "Approves ownership changes and joins every shutdown decision."], ["Administrator", "Manages users, their companies and the collector keys, confirms record counts, releases held findings, sets the cost rate."]];
  return page("How it works", ["From raw records to a proven fix", "The button Show me around explains every part of the start page"], [h("div", { class: "guide" }, steps.map(([t, about], i) => h("section", { class: "card" }, h("div", { class: "tile" }, i + 1), h("h2", {}, t), h("p", {}, about)))),
    card("Who does what", null, table([{ t: "Role", v: (r) => h("b", {}, r[0]) }, { t: "Can do", v: (r) => r[1] }], roles)),
    card("Words used here", null, h("ul", { class: "log" }, [["CMDB", "The configuration database: what the company believes it owns. It stays the system of record; this platform never changes it silently."], ["Scan", "What the collector reads inside a server: hardware, network, accounts, processes, services, ports, software, certificates and connections. It never reads passwords or files."], ["In service", "The server runs and is not recorded as retired."], ["Healthy", "In service with no open finding. Needs attention: only medium or low ones. At risk: at least one critical or high."], ["Root cause report", "What happened and when, why it happened, which process allowed it, what to do now, and what prevents it. The built-in report comes from rules and evidence. The AI part is always marked."], ["Chain", "Server, IP address, operating system, application, business service, owner, environment and lifecycle. It is complete when all eight are known and valid."]].map(([t, about]) => h("li", {}, h("b", {}, t + ": "), about))))]);
}
