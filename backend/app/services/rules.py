"""The rules. Each answers True, False or None; None means the data needed cannot be trusted
right now, so nothing is opened, changed or closed."""
from dataclasses import dataclass, field
from datetime import date, timedelta

from ..connectors.schema import IN_TEXT, OBSERVED, REGISTERS, SOURCES, TOOLS, parse_os

CATALOGUE = {
    "R001": ("Unregistered server", "Running, but missing from the CMDB. Nobody is accountable for it."),
    "R002": ("Registered server not found", "In the CMDB as live, but it is not there or has been off for a month."),
    "R003": ("Retired server still running", "Recorded as retired, yet it is still switched on: cost and risk with no owner watching."),
    "R004": ("Retired application, server still running", "The application is gone, but its server still costs money and needs patching."),
    "R005": ("Host name mismatch", "The CMDB and the real machine disagree on the name."),
    "R006": ("IP address mismatch", "The CMDB, DNS or IP management holds an address the server does not use."),
    "R007": ("Wrong operating system on record", "The CMDB names a different operating system family."),
    "R008": ("Wrong OS version on record", "Right family, wrong version, so support planning is wrong."),
    "R009": ("No valid application", "Nobody can say what stops if this server stops."),
    "R010": ("Application without a business service", "Nobody can say which part of the business depends on it."),
    "R011": ("No valid server owner", "The owner is missing or has left the company."),
    "R012": ("No valid application owner", "The application owner is missing or has left the company."),
    "R013": ("Unsupported operating system", "It no longer receives security fixes."),
    "R014": ("OS support ending soon", "Security fixes stop within 180 days."),
    "R015": ("Decommission overdue or incomplete", "A request to retire this server was not completed on time or in full."),
    "R016": ("Retired server still in patching", "Left-over record that hides the true patching level."),
    "R017": ("Retired server still in monitoring", "Left-over record that creates noise and uses licences."),
    "R018": ("Retired server still has a backup job", "Left-over job that uses storage and licences."),
    "R019": ("Retired server still in DNS", "The name still points to an address that may be given to another machine."),
    "R020": ("Retired server still holds an IP address", "The address cannot be used again, and the network records are wrong."),
    "R021": ("Not being patched", "Required by policy, but updates are not arriving."),
    "R022": ("Not being monitored", "Required by policy, but nobody would see it fail."),
    "R023": ("Not being backed up", "Required by policy, but there is no recent backup."),
    "R024": ("No security agent", "Required by policy, but an attack would go unseen."),
    "R025": ("Stale CMDB record", "No discovery has confirmed this record for more than 30 days."),
    "R026": ("Conflicting ownership", "The CMDB and the tag on the machine name different owners."),
    "R027": ("Duplicate records", "Two or more live CMDB records describe one server."),
    "R028": ("Source cannot be trusted", "A data source failed or lost records, so conclusions from it are on hold."),
    "R029": ("Environment mismatch", "The CMDB and the tag on the machine disagree, so the wrong protection may apply."),
    "R030": ("Name used again", "A new machine carries the name of a retired one."),
    "R031": ("Blind spot in the network", "Addresses are in use here, but no connected source covers these servers."),
    "R032": ("Account of a person who has left", "Somebody who no longer works here can still sign in to this server."),
    "R033": ("Administrator account not used", "A powerful account that nobody needs is an open door."),
    "R034": ("Account without an owner", "Nobody can say who may use this administrator or service account."),
    "R035": ("Dangerous port is open", "The server accepts connections that policy forbids."),
    "R036": ("Certificate ends soon", "When it ends, applications that rely on it stop working."),
    "R037": ("Unsupported software installed", "The maker no longer repairs security holes in it."),
    "R038": ("Disk almost full", "Applications stop when there is no space left to write."),
    "R039": ("Required agent is stopped", "The agent is installed, but it does not run, so the server is not protected."),
    "R040": ("Still used by other servers", "This server is being retired, but others still connect to it. Switching it off would break them."),
    "R041": ("Not restarted for a long time", "Updates that need a restart are not active yet."),
    "R042": ("No recent updates installed", "The operating system reports that its last update is too long ago."),
    "R043": ("Serial number mismatch", "The CMDB describes a different machine: warranty and contracts may be wrong."),
    "R044": ("Same IP address on two servers", "Traffic can reach the wrong machine, and one of them may be cut off."),
    "R045": ("Server scan is out of date", "The collector on this server no longer reports, so its inside is unknown."),
    "R046": ("No valid company or location", "Nobody can say which company pays for this server, or where it stands."),
}
# While the finding on the left is true, those on the right are context, not separate problems (14.11).
PRECEDENCE = {
    "R001": {"R005", "R006", "R007", "R008", "R009", "R011", "R046"},
    "R002": {"R021", "R022", "R023", "R024", "R025", "R045", "R046"},
    "R003": {"R004", "R015", "R025", "R026", "R029", "R005", "R006", "R007", "R008", "R009", "R011", "R014", "R021", "R022", "R023", "R024"},
    "R007": {"R008"},
    "R021": {"R042"},
}
COVERAGE = {"R021": "patching", "R022": "monitoring", "R023": "backup", "R024": "security"}
CLEANUP = {"R016": "patching", "R017": "monitoring", "R018": "backup", "R019": "dns", "R020": "ipam"}
AREAS = {"Inventory": ("R001", "R002", "R025", "R027", "R030"), "Wrong data": ("R005", "R006", "R007", "R008", "R029", "R043", "R044", "R046"),
         "Ownership": ("R009", "R010", "R011", "R012", "R026"), "Lifecycle": ("R003", "R004", "R015", "R016", "R017", "R018", "R019", "R020", "R040"),
         "OS support": ("R013", "R014"), "Protection": ("R021", "R022", "R023", "R024"), "Accounts": ("R032", "R033", "R034"),
         "Server condition": ("R035", "R036", "R037", "R038", "R039", "R041", "R042"), "Trust in the data": ("R028", "R031", "R045")}
AREA = {rule: area for area, rules in AREAS.items() for rule in rules}
APPLICATION_RULES = ("R010", "R012")
ABSENCE = {"R002", *COVERAGE, "R045"}
TEAM = {**COVERAGE, **CLEANUP, "R032": "security", "R033": "security", "R034": "security", "R035": "security", "R036": "security", "R038": "monitoring", "R039": "security",
        "R041": "patching", "R042": "patching", "R044": "ipam", "R045": "platform"}   # everybody else: governance or the server owner
COLUMNS = ("patching", "monitoring", "backup", "security")


@dataclass
class Result:
    rule: str
    state: bool | None
    severity: str = "Medium"
    title: str = ""
    evidence: tuple = ()
    variant: str = ""


@dataclass
class Context:
    today: date
    policy: dict
    status: dict          # source -> healthy | unhealthy | learning | not_connected
    people: dict
    applications: dict
    companies: dict = field(default_factory=dict)   # name in small letters -> row
    accounts: dict = field(default_factory=dict)    # account name -> directory row
    by_name: dict = field(default_factory=dict)     # part of the address before the @ -> person

    def ago(self, days):
        return (self.today - timedelta(days=days)).isoformat()

    def ok(self, *sources):
        return all(self.status.get(s) == "healthy" for s in sources)

    def connected(self, sources):
        return [s for s in sources if self.status.get(s, "not_connected") != "not_connected"]


def ev(source, record, field, value):
    return dict(source=SOURCES[source]["label"], record=record, field=field, value="not recorded" if value in (None, "") else str(value))


def facts(a, ctx, state):
    """What is known about one server, updated from its earlier state. The result is stored for the next check."""
    w, today = ctx.policy["windows"], ctx.today.isoformat()
    cis = a.rows.get("cmdb", [])
    observed = a.observed
    running = [r for r in observed if r["power_state"] == "running"]
    f = dict(last_observed=state.get("last_observed"), stopped_since=None)
    if observed:
        f["last_observed"] = today
        if not running:
            f["stopped_since"] = max((r["stopped_on"] or "" for r in observed), default="") or state.get("stopped_since") or today
    discovered = max((c["last_discovered"] or "" for c in cis), default="")
    f["gone_since"] = None if observed else (max(f["last_observed"] or "", discovered) or state.get("gone_since") or today)
    agents = {t: max((r["last_seen"] or "" for r in a.rows[t]), default="") for t in (*TOOLS, "scan") if a.rows.get(t)}
    f["agent_seen"] = max((v for t, v in agents.items() if t != "backup"), default="")
    off_since = f["stopped_since"] or (f["last_observed"] if not observed else None) or ""
    agent_alive = f["agent_seen"] >= ctx.ago(w["agent_fresh"]) and f["agent_seen"] > off_since
    f["running"] = bool(running) or agent_alive
    f["cmdb_live"] = any(c["status"] == "live" for c in cis)
    f["cmdb_retired"] = bool(cis) and not f["cmdb_live"]
    f["in_service"] = not f["cmdb_retired"] and (f["running"] or (f["cmdb_live"] and not ctx.connected(OBSERVED)))
    ci = next((c for c in cis if c["status"] == "live"), cis[0] if cis else {})
    f["environment"] = ci.get("environment") or "unknown"
    f["criticality"] = min((c["criticality"] for c in cis if c.get("criticality")), default=None)
    f["internet_facing"] = any(c.get("internet_facing") for c in cis)
    f["inactive_on"] = None
    if not f["running"]:
        physical = "physical" in (ci.get("server_type") or "").lower()
        start = f["stopped_since"] if observed else f["gone_since"]
        wait = w["inactive_stopped"] if observed or physical else w["inactive_gone"]
        proven = date.fromisoformat(start) + timedelta(days=wait)
        f["inactive_from"] = proven.isoformat()
        if proven <= ctx.today:
            f["inactive_on"] = proven.isoformat()
    return f


def evaluate(a, f, first_seen, ctx):
    w, out = ctx.policy["windows"], []
    cis, observed = a.rows.get("cmdb", []), a.observed
    live = [c for c in cis if c["status"] == "live"]
    ci = live[0] if live else (cis[0] if cis else None)
    obs = next((r for r in observed if r["power_state"] == "running"), observed[0] if observed else None)
    obs_source = next((s for s in OBSERVED if obs in a.rows.get(s, [])), None)
    cmdb_known = ctx.ok("cmdb") and "cmdb" not in a.pending
    observed_known = ctx.ok(*(ctx.connected(OBSERVED) or ["virtualisation"])) and not a.pending & set(OBSERVED)

    def add(rule, state, severity="Medium", title="", evidence=(), variant=""):
        out.append(Result(rule, state, severity, title or CATALOGUE[rule][0], tuple(evidence), variant))

    def saw(r=obs, src=obs_source):
        return [ev(src, r["vm_id"], "Power state", r["power_state"])] if r else []

    # Existence
    if f["running"] and not cis:
        since = (a.created_on or first_seen)
        add("R001", (since <= ctx.ago(w["min_age"])) if cmdb_known else None, "High",
            evidence=saw() + [ev("cmdb", "none", "Record", "No record found")] +
            ([ev(obs_source, obs["vm_id"], "Created", obs["created_on"])] if obs else []))
    else:
        add("R001", False if ctx.ok("cmdb") or cis else None)

    not_seen = f["cmdb_live"] and not observed and not f["running"]
    if not_seen:
        since = max(f["gone_since"] or "", f["agent_seen"] or "")
        searched = ctx.connected((*OBSERVED, *TOOLS))
        add("R002", (since <= ctx.ago(w["not_seen"])) if ctx.connected(OBSERVED) and ctx.ok(*searched) and not a.pending else None, "Medium",
            "Registered server not found anywhere", [ev("cmdb", ci["ci_id"], "Status", "live"), ev("cmdb", ci["ci_id"], "Last seen", since)] +
            [ev(s, "none", "Record", "Not found") for s in ctx.connected(OBSERVED)], "not_seen")
    else:
        add("R002", False, variant="not_seen")
    if f["cmdb_live"] and observed and not f["running"]:
        add("R002", f["stopped_since"] <= ctx.ago(w["switched_off"]) if observed_known else None, "Low",
            "Registered server switched off for a long time", saw() + [ev(obs_source, obs["vm_id"], "Off since", f["stopped_since"])], "switched_off")
    else:
        add("R002", False if observed_known or not f["cmdb_live"] else None, variant="switched_off")

    if f["cmdb_retired"]:
        on = a.retired_on
        due = not on or on < ctx.ago(w["retired_grace"])
        agents = [ev(t, r["record_id"], "Last seen", r["last_seen"]) for t in TOOLS for r in a.rows.get(t, [])]
        alive = f["running"] and (bool(observed) and obs["power_state"] == "running" or f["agent_seen"] > on)
        state = True if alive and due else (False if observed_known and (not ctx.connected(TOOLS) or ctx.ok(*ctx.connected(TOOLS))) else None)
        add("R003", state, "Critical", evidence=[ev("cmdb", ci["ci_id"], "Status", "retired"), ev("cmdb", ci["ci_id"], "Retired on", on)] + saw() + agents)
    else:
        add("R003", False if cmdb_known else None)

    # Record against reality
    both = obs if live and obs else None
    rec = lambda label, c, o: [ev("cmdb", ci["ci_id"], label, c), ev(obs_source, obs["vm_id"], label, o)]
    def compare(rule, wrong, severity, evidence=()):
        if both and f["in_service"]:
            add(rule, wrong if cmdb_known and observed_known else None, severity, evidence=evidence)
        else:
            add(rule, False if cmdb_known and observed_known else None)
    if both:
        c_name, o_name = ci["hostname"], obs["hostname"]
        full = "." in c_name and "." in o_name
        compare("R005", c_name != o_name if full else c_name.split(".")[0] != o_name.split(".")[0], "Medium", rec("Host name", c_name, o_name))
        ips = {r["ip"] for r in observed if r["ip"]}
        compare("R006", bool(ci["ip"] and ips and ci["ip"] not in ips), "Medium", rec("IP address", ci["ip"], ", ".join(sorted(ips))))
        (cf, cv), (of, ov) = parse_os(ci["os"]), parse_os(obs["os"])
        compare("R007", bool(cf and of and cf != of), "Medium", rec("Operating system", ci["os"], obs["os"]))
        compare("R008", bool(cf and cf == of and cv and ov and cv != ov), "Low", rec("Operating system", ci["os"], obs["os"]))
    else:
        for rule in ("R005", "R006", "R007", "R008"):
            compare(rule, False, "Low")

    if both:
        named = {r["hostname"] for r in observed}
        for source, column, title in (("dns", "address", "DNS points to the wrong address"), ("ipam", "ip", "IP management holds the wrong address")):
            points = [r for r in a.rows.get(source, []) if r[column] and r[column][0].isdigit() and r["hostname"] in named]
            wrong = [r for r in points if r[column] not in ips]
            state = bool(ips and wrong) and len(wrong) == len(points) and f["in_service"]
            add("R006", state if observed_known and (ctx.ok(source) or not points) else None, "Medium", title,
                [ev(source, r[SOURCES[source]["key"]], "Address", r[column]) for r in wrong] + [ev(obs_source, obs["vm_id"], "IP address", ", ".join(sorted(ips)))], source)
    else:
        for source in REGISTERS:
            add("R006", False if observed_known else None, variant=source)

    # Tags on the machine against the record
    for rule, column, tag, label, severity in (("R026", "owner_email", "tag_owner", "Owner", "Medium"), ("R029", "environment", "tag_environment", "Environment", "Low")):
        said, tagged = (ci or {}).get(column), (obs or {}).get(tag)
        differ = bool(both and f["in_service"] and said and tagged and tagged != "unknown" and said != tagged)
        add(rule, differ if cmdb_known and observed_known else None, severity,
            evidence=[ev("cmdb", ci["ci_id"], label, said), ev(obs_source, obs["vm_id"], label + " tag", tagged)] if differ else ())

    # Accountability
    serving = f["in_service"] and live
    entry = ctx.applications.get(ci["application"]) if ci and ci["application"] else None
    ended = bool(entry and entry.get("status") == "retired" and (entry.get("retired_on") or "") <= ctx.today.isoformat())
    if serving and entry:
        add("R004", (ended and f["running"]) if cmdb_known and ctx.ok("applications") else None, "High",
            evidence=[ev("applications", entry["application"], "Status", "retired"), ev("applications", entry["application"], "Retired on", entry.get("retired_on")),
                      ev("cmdb", ci["ci_id"], "Application", entry["application"])] + saw() if ended else ())
    else:
        add("R004", False if cmdb_known else None)

    def accountable(rule, value, table, source, wrong_text, severity):
        if not serving:
            return add(rule, False if cmdb_known else None)
        entry = table.get(value) if value else None
        gone = value and ctx.ok(source) and (entry is None or entry.get("active") is False)
        if value and not ctx.ok(source):
            return add(rule, None)
        label = "Application" if rule == "R009" else "Owner"
        evidence = [ev("cmdb", ci["ci_id"], label, value)]
        if gone:
            evidence.append(ev(source, value, "Status", wrong_text if entry is None else "Has left the company"))
        add(rule, (not value or bool(gone)) if cmdb_known else None, severity, evidence=evidence)
    accountable("R009", ci and ci["application"], ctx.applications, "applications", "No such application", "High" if f["environment"] == "production" else "Medium")
    accountable("R011", ci and ci["owner_email"], ctx.people, "people", "Not a known employee", "High")

    # Operating system support
    os_text, os_ref = (obs["os"], (obs_source, obs["vm_id"])) if obs and obs["os"] else (ci["os"], ("cmdb", ci["ci_id"])) if ci else \
        next(((r["os"], (t, r["record_id"])) for t in TOOLS for r in a.rows.get(t, []) if r["os"]), (None, None))
    family, version = parse_os(os_text)
    end = ctx.policy["os_end_of_support"].get(f"{family} {version}")
    left = (end - ctx.today).days if end else None
    show = [ev(*os_ref, "Operating system", os_text)] if os_ref else []
    if end:
        show.append(dict(source="Vendor lifecycle", record=f"{family} {version}", field="Support ends", value=end.isoformat()))
    if f["running"] and end:
        add("R013", left < 0, "Critical", evidence=show)
        add("R014", 0 <= left <= w["os_warning"] and f["in_service"], "High" if left <= w["os_urgent"] else "Medium",
            f"OS support ends on {end.isoformat()}", show)
    else:
        add("R013", False if observed_known else None)
        add("R014", False if observed_known else None)

    # Decommission requests: late, or closed although the server is still there
    requests = a.rows.get("decommissions", [])
    late = lambda r: r["target_on"] or (date.fromisoformat(r["requested_on"]) + timedelta(days=w["decommission_days"])).isoformat()
    waiting = f["cmdb_retired"] and not f["running"]   # the wait for proof is the platform's own and never counts as late
    overdue = [r for r in requests if r["status"] == "open" and late(r) < ctx.today.isoformat() and not waiting]
    early = [r for r in requests if r["status"] == "completed" and f["running"] and f["cmdb_live"] and (r["completed_on"] or r["requested_on"]) < ctx.ago(w["retired_grace"])]
    asked = ctx.ok("decommissions") or ctx.status.get("decommissions") in (None, "not_connected")
    show = lambda r: [ev("decommissions", r["request_id"], "Requested on", r["requested_on"])]
    add("R015", bool(overdue) if asked else None, "High", "Decommission request is overdue",
        [e for r in overdue for e in show(r) + [ev("decommissions", r["request_id"], "Target date", late(r))]] + (saw() if overdue else []))
    add("R015", (bool(early) if observed_known else None) if asked else None, "High", "Decommission closed, but the server still runs",
        [e for r in early for e in show(r) + [ev("decommissions", r["request_id"], "Closed on", r["completed_on"])]] + (saw() if early else []), "closed_early")

    # Left-overs after a proven removal
    for rule, t in CLEANUP.items():
        left_over = a.rows.get(t, [])
        if f["cmdb_retired"] and left_over:
            proven = f["inactive_on"]
            add(rule, bool(proven and proven < ctx.ago(w["cleanup_grace"])) if observed_known and cmdb_known else None, "Medium",
                evidence=[ev("cmdb", ci["ci_id"], "Status", "retired"), dict(source="Platform", record="proof", field="Proven gone on", value=proven or "not yet")] +
                [ev(t, r[SOURCES[t]["key"]], "Record still present", r["hostname"] or r[SOURCES[t]["key"]]) for r in left_over])
        else:
            add(rule, False if ctx.ok(t) or ctx.status.get(t) in (None, "not_connected") else None)

    # Protection required by policy
    need = dict(zip(COLUMNS, ctx.policy["coverage"].get(f["environment"], ctx.policy["coverage"]["unknown"])))
    tier1 = f["criticality"] == "tier_1"
    if tier1:
        need["monitoring"] = need["backup"] = "R"
    for rule, t in COVERAGE.items():
        if not f["in_service"] or need[t] != "R":
            add(rule, False if observed_known or need[t] != "R" else None)
            continue
        seen = max((r["last_seen"] or "" for r in a.rows.get(t, [])), default=None)
        fresh = seen is not None and seen >= ctx.ago(w["backup_fresh"] if t == "backup" else w["agent_fresh"])
        prod = f["environment"] == "production"
        severity = "Critical" if prod and (tier1 or t == "security") else "High"
        what = "Last good backup" if t == "backup" else "Last seen"
        known = ctx.ok(t) and t not in a.pending and "cmdb" not in a.pending
        add(rule, (not fresh) if known else None, severity,
            evidence=[ev(t, (a.rows[t][0]["record_id"] if a.rows.get(t) else "none"), what if seen is not None else "Record", seen if seen is not None else "Not found"),
                      dict(source="Policy", record=f["environment"], field=t.title(), value="Required")])

    # Record hygiene
    checked = max((c["last_discovered"] or "" for c in live), default="")
    add("R025", (bool(checked) and f["running"] and checked < ctx.ago(w["stale_record"])) if cmdb_known else None, "Low",
        evidence=[ev("cmdb", ci["ci_id"], "Last confirmed by discovery", checked)] + saw() if ci else ())
    add("R027", len(live) > 1 if cmdb_known else None, "Low", evidence=[ev("cmdb", c["ci_id"], "Host name", c["hostname"]) for c in live])
    old = a.reused_from
    add("R030", bool(old), "Medium", evidence=[ev("cmdb", old["ci_id"], "Retired on", old["retired_on"])] + ([ev(obs_source, obs["vm_id"], "Created", obs["created_on"])] if obs else []) if old else ())
    return out


def apply_precedence(results):
    """Return the results to act on, and the rules folded into a root finding."""
    true = {r.rule for r in results if r.state}
    folded = {}
    for root, dependents in PRECEDENCE.items():
        if root in true and not (root == "R002" and not any(r.rule == "R002" and r.state and r.variant == "not_seen" for r in results)):
            for d in dependents & true:
                folded.setdefault(d, root)
    return [r for r in results if r.rule not in folded], folded


def proof(a, f, ctx):
    """The checklist that must be complete before a retired server counts as gone."""
    if not f["cmdb_retired"]:
        return None
    checks = [dict(name="Recorded as retired in the CMDB", ok=True, note="")]
    checks.append(dict(source="off", name="Switched off or removed", ok=not f["running"], note="Still running" if f["running"] else ""))
    for t in ctx.connected((*TOOLS, *REGISTERS)):
        gone = not a.rows.get(t)
        checks.append(dict(source=t, name=f"Removed from {IN_TEXT[t]}",
                           ok=gone and ctx.ok(t) and t not in a.pending, note="" if gone else "Record still present"))
    checks.append(dict(source="time", name="Absence proven over time", ok=bool(f["inactive_on"]),
                       note="" if f["inactive_on"] else f"Proven on {f['inactive_from']} if it stays off" if f.get("inactive_from") else "Starts when it is switched off"))
    return checks


def evaluate_application(entry, servers, ctx):
    """One finding per application, not one per server: the gap is in the application record."""
    name, live = entry["application"], entry.get("status") != "retired" and servers > 0
    uses = ev("cmdb", name, "Servers in service", servers)
    if not ctx.ok("applications"):
        return [Result(r, None, variant=name) for r in APPLICATION_RULES]
    owner = entry.get("owner_email")
    person = ctx.people.get(owner) if owner else None
    left = bool(owner) and (person is None or not person["active"])
    return [Result("R010", live and not entry.get("business_service"), "Medium", CATALOGUE["R010"][0],
                   (ev("applications", name, "Business service", entry.get("business_service")), uses), name),
            Result("R012", None if live and owner and not ctx.ok("people") else live and (not owner or left), "High", CATALOGUE["R012"][0],
                   (ev("applications", name, "Owner", owner), *([ev("people", owner, "Status", "Has left the company" if person else "Not a known employee")] if left else []), uses), name)]


def blind_spots(snap, loose, ctx):
    """Subnets with addresses in use where not one address belongs to a known server (R031)."""
    used, unknown = {}, {}
    for r in snap.get("ipam", {}).values():
        if r["subnet"] and (r["status"] or "").lower() not in ("free", "available", "reserved", "dhcp"):
            used[r["subnet"]] = used.get(r["subnet"], 0) + 1
    for r in loose:
        if r["subnet"] and (r["status"] or "").lower() not in ("free", "available", "reserved", "dhcp"):
            unknown.setdefault(r["subnet"], []).append(r)
    known = ctx.ok("ipam", "cmdb", *ctx.connected(OBSERVED))
    return [Result("R031", (n >= ctx.policy["windows"]["blind_spot_min"] and len(unknown.get(net, [])) == n) if known else None, "High", CATALOGUE["R031"][0],
                   (ev("ipam", net, "Addresses in use", n), ev("ipam", net, "For example", ", ".join((r["hostname"] or r["ip"]) for r in unknown.get(net, [])[:3])),
                    dict(source="Platform", record=net, field="Servers known here", value="0")), net) for net, n in used.items()]
