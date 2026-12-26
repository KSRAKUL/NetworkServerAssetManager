"""The figures of the home page: health indicators with their charts, metrics by theme, business services and scores.
Everything comes from the stored results of checks, so the page stays fast on a large estate."""
import re
from collections import defaultdict
from datetime import date, timedelta

from sqlalchemy import case, func, select

from ..connectors.schema import SOURCES
from ..core import db
from ..core.config import policy
from . import insight, pipeline
from .rules import AREAS, CATALOGUE

F, A = db.finding.c, db.asset.c
OPEN = pipeline.OPEN
SEVERITIES = ("Critical", "High", "Medium", "Low")
OS_NAMES = (("windows-server", "Windows Server"), ("rhel", "Red Hat"), ("ubuntu", "Ubuntu"), ("centos", "CentOS"), ("sles", "SUSE"), ("oracle", "Oracle Linux"), ("debian", "Debian"))
THEMES = {
    "Technical debt": ("Old versions and applications", ("R013", "R014", "R037", "R004", "R042", "R041")),
    "Capacity and stability": ("What can stop a server", ("R038", "R036", "R044", "R040")),
    "Protection": ("Patching, monitoring, backup, security", ("R024", "R023", "R022", "R021", "R039")),
    "Cyber risk": ("Open doors into the servers", ("R032", "R033", "R034", "R035")),
    "Lifecycle": ("Servers on their way out", ("R003", "R015", "R002", "R016", "R017", "R018", "R019", "R020")),
    "Data quality": ("The record against reality", ("R001", "R005", "R006", "R007", "R008", "R027", "R025", "R029", "R030", "R043", "R046")),
    "Ownership": ("Who answers for it", ("R011", "R012", "R009", "R010", "R026")),
    "Trust in the data": ("Can the answers be believed?", ("R028", "R031", "R045")),
}


def os_name(key):
    for k, name in OS_NAMES:
        key = key.replace(k, name)
    return key


def level(value, high, moderate, up=True):
    """high, moderate or low. up: a larger value is worse."""
    if value is None:
        return "none"
    worse = (lambda limit: value >= limit) if up else (lambda limit: value < limit)
    return "high" if worse(high) else "moderate" if worse(moderate) else "low"


def money_note(rate):
    return " (example rate)" if rate["example"] else ""


def build(c, who, day, rate, whole, companies, runs, within, blocked):
    """whole: the stored figures for the chosen companies. companies: name -> its checks by area. runs: newest first. blocked: rule -> why it cannot be answered."""
    mine, today = within(who, F.company), day.isoformat()
    tally = defaultdict(lambda: dict(count=0, overdue=0, teams=defaultdict(int), companies=defaultdict(int), **dict.fromkeys(SEVERITIES, 0)))
    teams, severity = defaultdict(int), dict.fromkeys(SEVERITIES, 0)
    for rule, sev, owner, company, n, late in c.execute(select(F.rule_id, F.severity, F.owner, F.company, func.count(), func.sum(case((F.due_at < today, 1), else_=0)))
                                                         .where(F.status.in_(OPEN), *mine).group_by(F.rule_id, F.severity, F.owner, F.company)):
        t, late = tally[rule], int(late or 0)
        t["count"] += n
        t["overdue"] += late
        t[sev] += n
        t["companies"][company or "Not known"] += n
        severity[sev] += n
        teams[owner] += late
    def detail(rule, limit=60):
        return db.rows(c, select(F.id, F.asset_id, F.detail, F.severity).where(F.rule_id == rule, F.status.in_(OPEN), *mine).order_by(F.priority, F.score.desc(), F.id).limit(limit))
    closed = c.execute(select(F.opened_at, F.due_at, F.resolved_at).where(F.status == "Resolved", F.resolved_at >= (day - timedelta(days=90)).isoformat(), *mine)).all()
    last = runs[0]
    shares = lambda r: insight.share(r["summary"]["kpis"], r["summary"].get("companies"), who["scope"])
    now = shares(last)
    history = {}   # one point for each day: the last check of that day
    for r in reversed(runs):
        history[r["as_of"]] = r
    days = [r for d, r in sorted(history.items())][-45:]
    def opened(r, *names):
        """None for checks made before this figure was kept."""
        g = r["summary"].get("open")
        if g is None:
            return None
        return sum(x.get(n, 0) for k, x in g.items() if who["scope"] is None or k in who["scope"] for n in names)
    line = lambda key: [dict(d=r["as_of"], y=(shares(r)[key] or {}).get("value")) for r in days]
    counts = lambda *names: [dict(d=r["as_of"], y=opened(r, *names)) for r in days]
    bars = lambda pairs, href=None: [dict(t=t, n=n, **(dict(href=href(t)) if href else {})) for t, n in sorted(pairs, key=lambda p: -p[1])[:6]]
    short = lambda name: name.split(".")[0]
    n = lambda *rules: sum(tally[r]["count"] for r in rules)
    out = []

    def add(key, title, value, text, how, chart, href, status, unit="", held=()):
        out.append(dict(id=key, title=title, value=value, unit=unit, text=text, how=how, chart=chart, href=href, level=status, held=list(held)))

    def share(key, title, text, how, href, high, moderate, goal):
        k = now[key] or dict(value=None, part=0, whole=0, doubt=[])
        add(key, title, k["value"], text.format(part=f"{k['part']:,}", whole=f"{k['whole']:,}"), how, dict(type="line", unit="%", goal=goal, series=[dict(name=title, points=line(key))]), href,
            level(k["value"], high, moderate, up=False), "%", k.get("doubt") or [])

    share("sound", "Healthy servers", "{part} of {whole} servers in service have no open problem", "Servers in service without any open finding, divided by all servers in service. Goal: 95 %.", "#/servers?health=risk", 70, 95, 95)
    urgent = severity["Critical"] + severity["High"]
    add("urgent", "Critical and high findings", urgent, f"{severity['Critical']} are critical", "Open findings with severity critical or high, counted at the end of each day.",
        dict(type="line", series=[dict(name="Critical", color="red", points=counts("Critical")), dict(name="High", color="amber", points=counts("High"))]), "#/findings?severity=Critical&severity=High", "high" if severity["Critical"] else "moderate" if urgent else "low")
    share("accuracy", "CMDB matches reality", "{part} of {whole} records agree with the real server", "Servers in service whose name, address, operating system and serial number are the same in the CMDB and in reality. Goal: 98 %.", "#/corrections", 90, 98, 98)
    share("coverage", "Production fully protected", "{part} of {whole} production servers have all four protections", "Production servers that are patched, monitored, backed up and covered by the security agent. Goal: 100 %.", "#/findings?area=Protection", 90, 100, 100)
    retired = detail("R003")
    since = []
    for x in retired:
        on = next((e["value"] for e in x["detail"]["evidence"] if e["field"] == "Retired on" and e["value"][:2] == "20"), None)
        since.append(dict(t=short(x["detail"]["name"]), n=(day - date.fromisoformat(on)).days if on else 0, href=f"#/findings/{x['id']}"))
    add("zombies", "Retired, but still running", n("R003"), "days since they were retired", "Servers that the CMDB calls retired and that are still switched on. The bars show the days since the retirement date.", dict(type="bars", unit="days", items=sorted(since, key=lambda x: -x["n"])[:6]), "#/findings?rule=R003", "high" if n("R003") else "low")
    add("unregistered", "Running, but not registered", n("R001"), "servers that nobody answers for", "Running servers without a CMDB record, by company.", dict(type="bars", unit="servers", items=bars(tally["R001"]["companies"].items())), "#/findings?rule=R001", level(n("R001"), max(1, 0.05 * whole["in_service"]), 1))
    systems = [s for s in whole["systems"] if s["days"] is not None]
    dead = sum(s["servers"] for s in systems if s["days"] < 0)
    soon = [s for s in systems if s["days"] <= 365]
    add("systems", "Operating systems at their end", dead + sum(s["servers"] for s in soon if s["days"] >= 0), f"{dead} without security fixes today, the rest within a year", "Running servers whose operating system has lost the maker's support, or loses it within a year.",
        dict(type="bars", unit="servers", items=[dict(t=os_name(s["os"]), n=s["servers"], bad=s["days"] < 0, href="#/servers?os=" + s["os"].replace(" ", "%20")) for s in soon][:6]), "#/findings?area=OS%20support", "high" if dead else "moderate" if soon else "low")
    add("accounts", "Risky accounts", n("R032", "R033", "R034"), "servers with an account that should not be there", "Accounts of people who have left, unused administrator accounts, and accounts without an owner.",
        dict(type="bars", unit="servers", items=[dict(t=t, n=n(r), href="#/findings?rule=" + r) for r, t in (("R032", "Has left"), ("R033", "Not used"), ("R034", "No owner")) if n(r)]), "#/findings?area=Accounts", "high" if n("R032") else "moderate" if n("R033", "R034") else "low")
    ends = []
    for x in detail("R036"):
        for e in x["detail"]["evidence"]:
            if m := re.search(r"ends on (\d{4}-\d\d-\d\d)", e["value"]):
                ends.append(dict(t=short(x["detail"]["name"]), n=(left := (date.fromisoformat(m[1]) - day).days), label="ended" if left < 0 else None, bad=left < 0, href=f"#/findings/{x['id']}"))
    add("certificates", "Certificates ending", n("R036"), f"within {policy()['windows']['certificate_warning']} days", "Servers with a certificate that ends soon or has ended. The bars show the days that are left.", dict(type="bars", unit="days left", items=sorted(ends, key=lambda x: x["n"])[:6]), "#/findings?rule=R036",
        "high" if tally["R036"]["High"] else "moderate" if n("R036") else "low")
    disks = [dict(t=f"{short(x['detail']['name'])} {m[1]}", n=float(m[2]), href=f"#/findings/{x['id']}") for x in detail("R038") for e in x["detail"]["evidence"] if (m := re.match(r"(.+), ([\d.]+)% used", e["value"]))]
    add("disks", "Disks almost full", n("R038"), "applications stop when a disk is full", f"Servers with a disk above {policy()['scan']['disk_warning']} % used.", dict(type="bars", unit="% used", max=100, items=sorted(disks, key=lambda x: -x["n"])[:6]), "#/findings?rule=R038", "high" if tally["R038"]["High"] else "moderate" if n("R038") else "low")
    late = sum(t["overdue"] for t in tally.values())
    add("overdue", "Overdue findings", late, f"of {sum(severity.values())} open", "Open findings past their due date, by the team or owner who must act.", dict(type="bars", unit="findings", items=bars(((t, k) for t, k in teams.items() if k), lambda t: "#/findings?sort=due&q=" + t.replace(" ", "%20"))), "#/findings?sort=due",
        "high" if late > 0.1 * sum(severity.values()) else "moderate" if late else "low")
    in_time = sum(1 for _, due, r in closed if r <= due)
    average = round(sum((date.fromisoformat(r) - date.fromisoformat(o)).days for o, _, r in closed) / len(closed), 1) if closed else None
    pct = round(100 * in_time / len(closed)) if closed else None
    add("in_time", "Fixed on time", pct, f"{len(closed)} fixed in 90 days, {average} days on average" if closed else "Nothing has been fixed in the last 90 days", "Findings closed with proof before their due date, out of all that were closed in the last 90 days.", dict(type="gauge", value=pct), "#/findings?status=Resolved", level(pct, 70, 90, up=False), "%")
    add("open", "Open findings", sum(severity.values()), "by severity", "All problems that are not yet proven to be fixed.", dict(type="donut", items=[dict(t=s, n=severity[s], href="#/findings?severity=" + s) for s in SEVERITIES if severity[s]]), "#/findings", "moderate" if urgent else "low")
    leaving = {k: whole["stages"].get(k, 0) for k in insight.RETIRING}
    add("leaving", "Servers on their way out", sum(v for k, v in leaving.items() if k != "complete"), f"{leaving['complete']} more are proven gone", "Servers with a decommission request or a retired record, by how far they are.", dict(type="donut", items=[dict(t=insight.STAGES[k], n=v, href="#/decommissions?stage=" + k) for k, v in leaving.items() if v]), "#/decommissions",
        "moderate" if leaving["retired_running"] + leaving["cleanup"] else "low")
    share("ownership", "Owner and application known", "{part} of {whole} servers have both", "Servers in service with an owner who still works here and an application that exists. Goal: 98 %.", "#/findings?area=Ownership", 90, 98, 98)
    share("scanned", "Scanned from the inside", "{part} of {whole} servers sent a scan this week", "Servers in service whose collector reported in the last seven days. Goal: 95 %.", "#/findings?rule=R045", 60, 95, 95)
    add("cost", "Cost of unused servers", n("R003") * rate["annual_cost"], f"a year for {n('R003')} servers{money_note(rate)}", "Retired servers that still run, multiplied by the yearly cost of one server. An administrator can set the rate.",
        dict(type="bars", unit=rate["currency"], items=[dict(t=t, n=k * rate["annual_cost"]) for t, k in sorted(tally["R003"]["companies"].items(), key=lambda p: -p[1])[:6]]), "#/decommissions?stage=retired_running", "moderate" if n("R003") else "low", rate["currency"])

    metrics = []
    for theme, (about, rules) in THEMES.items():
        rows = []
        for r in rules:
            t = tally[r]
            state = "none" if r in blocked else "critical" if t["Critical"] + t["High"] else "warning" if t["count"] else "healthy"
            parts = [f"{t[s]} {s.lower()}" for s in SEVERITIES if t[s]]
            rows.append(dict(rule=r, title=CATALOGUE[r][0], value=None if r in blocked else t["count"], state=state, note=blocked.get(r) or (", ".join(parts) if parts else "nothing found")))
        metrics.append(dict(theme=theme, about=about, rows=rows))

    services = {}
    for a in whole["applications"]:
        g = services.setdefault(a["service"] or "Not linked to a service", dict(service=a["service"] or "Not linked to a service", known=bool(a["service"]), applications=[]))
        g["applications"].append({k: a[k] for k in ("application", "owner", "servers", "healthy", "attention", "risk", "chained")})
    for g in services.values():
        g["state"] = "critical" if any(a["risk"] for a in g["applications"]) else "warning" if any(a["attention"] for a in g["applications"]) else "healthy"
    scores = dict(areas=[dict(area=a, passed=p, failed=f, unknown=u) for a in AREAS for p, f, u in [whole.get("checks", {}).get(a, [0, 0, 0])]])
    machines = lambda column: {k or "unknown": v for k, v in c.execute(select(column, func.count()).where(A.active.is_(True), A.stage != "complete", *within(who, A.company)).group_by(column))}
    scores["kinds"] = machines(A.kind)
    column = lambda checks, i: sum(x[i] for x in checks.values())
    scores["companies"] = sorted((dict(company=k, passed=column(v, 0), failed=column(v, 1), unknown=column(v, 2)) for k, v in companies.items()), key=lambda x: (x["company"] == "Not known", x["passed"] / max(1, x["passed"] + x["failed"]), x["company"]))
    return dict(indicators=out, metrics=metrics, services=sorted(services.values(), key=lambda g: (not g["known"], {"critical": 0, "warning": 1, "healthy": 2}[g["state"]], g["service"])), scores=scores)


def blocked_rules(states, needs):
    """rule -> the reason why it cannot be answered now, shown as "No data" instead of a zero that would be wrong."""
    out = {}
    for r in CATALOGUE:
        need = needs.get(r, ["cmdb"])
        off = [s for s in need if states[s]["status"] == "not_connected"]
        doubt = [s for s in need if states[s]["status"] in ("unhealthy", "learning")]
        if off:
            out[r] = f"{SOURCES[off[0]]['label']} is not connected"
        elif doubt:
            out[r] = f"{SOURCES[doubt[0]]['label']} cannot be trusted now"
    return out
