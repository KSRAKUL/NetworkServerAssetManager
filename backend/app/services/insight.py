"""What the findings mean: the likely reason for each problem, the validated relationship chain of every server,
its place in the lifecycle, and the figures for owners of applications, services and teams."""
from collections import Counter
from datetime import date

from ..connectors.schema import OBSERVED, REGISTERS, SOURCES, TOOLS, parse_os
from . import inside

LINKS = ("server", "ip", "os", "application", "service", "owner", "environment", "lifecycle")
STAGES = {"in_service": "In service", "unregistered": "Running, not registered", "requested": "Decommission requested",
          "retired_running": "Retired, still running", "missing": "Registered, not running", "proving": "Off, proving it stays off",
          "cleanup": "Gone, clean-up left", "complete": "Fully decommissioned", "unconfirmed": "Seen by tools only"}
KINDS = {"virtual": "Virtual", "cloud": "Cloud", "physical": "Physical", "unknown": "Not known"}
RETIRING = ("requested", "retired_running", "proving", "cleanup", "complete")
SHARES = ("completeness", "accuracy", "ownership", "coverage", "scanned", "chain", "sound")   # figures with a part and a whole
HEALTH = {"healthy": "Healthy", "attention": "Needs attention", "risk": "At risk"}


def _day(value):
    d = date.fromisoformat(value)
    return f"{d.day} {d:%b %Y}"


def _days(ctx, day):
    return (ctx.today - date.fromisoformat(day)).days


def cause(r, a, f, ctx):
    """The most likely reason, worked out from the evidence. Returns (why, what to do first)."""
    requests = a.rows.get("decommissions", []) if a else []
    done = max((x for x in requests if x["status"] == "completed"), key=lambda x: x["completed_on"] or x["requested_on"], default=None)
    waiting = next((x for x in requests if x["status"] == "open"), None)
    ci = next(iter(a.rows.get("cmdb", [])), None) if a else None
    host = a.hostname if a else ""
    n = r.rule
    if n == "R001":
        if a.reused_from:
            return "The server was rebuilt under the name of a retired one, and the new machine was never registered.", "Register the new machine; leave the retired record as it is."
        if a.created_on:
            return f"It was built {_days(ctx, a.created_on)} days ago and the registration step was skipped.", "Ask who created it, then register it or shut it down."
        return "It runs, but no source says when or by whom it was built.", "Find the owner from the network or the tool that reports it."
    if n == "R002":
        if r.variant == "switched_off":
            return f"It was switched off {_days(ctx, f['stopped_since'])} days ago and nobody decided whether to keep it.", "Decide: start a decommission, or accept it until a date."
        left = [SOURCES[t]["label"] for t in REGISTERS if a.rows.get(t)]
        return "The machine was removed without updating the CMDB." + (f" It is still in {' and '.join(left)}." if left else ""), "Confirm with the owner, then retire the record."
    if n == "R003":
        if done:
            return f"Request {done['request_id']} was closed on {_day(done['completed_on'] or done['requested_on'])}, but the shutdown step was never carried out.", "Reopen the work: shut it down, then remove it everywhere."
        if waiting:
            return f"The CMDB was set to retired while request {waiting['request_id']} is still open.", "Finish the open request."
        return "The CMDB record was set to retired without a decommission request, so no team was asked to switch the server off.", "Confirm that nobody uses it, then finish the decommission."
    if n == "R004":
        return "The application was closed down, but the project ended without retiring its servers.", "Start a decommission, or name the application that uses the server now."
    if n in ("R005", "R006", "R007", "R008"):
        if r.variant == "dns":
            return "The server's address changed and the DNS record was not updated.", "Correct the DNS record."
        if r.variant == "ipam":
            return "The server's address changed and the old one was never released.", "Release the old address in IP management."
        what = {"R005": "renamed", "R006": "given a new address", "R007": "rebuilt", "R008": "upgraded"}[n]
        return f"The server was {what} and the CMDB was not updated.", "Accept the proposed CMDB correction."
    if n == "R009":
        value = ci and ci["application"]
        return (f"The CMDB names '{value}', which is not in the application list." if value else "The application was never filled in."), "Ask the server owner which application uses it."
    if n == "R011":
        value = ci and ci["owner_email"]
        return (f"{value} has left, and the servers were not handed over." if value else "The owner was never filled in."), "Assign the owner of its application, or that person's successor."
    if n in ("R013", "R014"):
        return "The operating system was not upgraded inside the vendor's support period.", "Plan an upgrade, or retire the server if nobody needs it."
    if n == "R015":
        if r.variant == "closed_early":
            return "The request was closed before the work was finished.", "Reopen the request, or cancel it if the server must stay."
        return "The work stopped, and nobody follows open requests past their target date.", "Agree a new date with the owner, or carry it out now."
    if n in ("R016", "R017", "R018", "R019", "R020"):
        return "The clean-up steps of the decommission were not finished in every tool.", "Remove the record from this tool."
    if n in ("R021", "R022", "R023", "R024"):
        found = any(e["field"] in ("Last seen", "Last good backup") for e in r.evidence)
        return ("It was protected, but the agent or job stopped reporting." if found else "It was never added to this tool when it was built."), "Repair the agent or job." if found else "Add the server to the tool."
    if n == "R025":
        return "Discovery does not reach this server, or its credentials fail.", "Confirm the record, then repair discovery."
    if n == "R026":
        return "Ownership changed and only one of the two places was updated.", "Ask both people, then correct the wrong one."
    if n == "R027":
        return "Two processes created a record for the same machine.", "Keep the newest record and retire the other."
    if n == "R029":
        return "The server was moved or tagged later, and the CMDB was not updated.", "Confirm the environment, because it decides which protection is required."
    if n == "R030":
        return f"The name {host} was given to a new machine after the old one was retired.", "Check that monitoring and backup point to the new machine."
    if n in inside.CAUSES:
        return inside.cause(r, a, f, ctx)
    return "", ""


SOURCE_CAUSE = {
    "R010": ("The application was registered without linking it to a business service.", "Ask the application owner which service depends on it."),
    "R012": ("The owner left or was never recorded, and nobody took over the application.", "Ask the business service to name a new owner."),
    "R028": ("The connection, the account or the source itself failed.", "Check the connection. The last good data stays in use."),
    "R031": ("A site, cloud account or virtualisation cluster is not connected to the platform.", "Connect the system that manages these servers, or mark the subnet as reserved."),
}


def chain(a, f, rules, ctx):
    """Server, IP, OS, application, business service, owner, environment, lifecycle: each with its value, its state
    (ok, conflict, missing) and the sources that agree."""
    ci = next((c for c in a.rows.get("cmdb", []) if c["status"] == "live"), next(iter(a.rows.get("cmdb", [])), {}))
    obs = next((r for r in a.observed if r["power_state"] == "running"), next(iter(a.observed), {}))
    app = ctx.applications.get(ci.get("application")) or {}
    person = ctx.people.get(ci.get("owner_email")) or {}
    rows = [(s, r) for s, items in a.rows.items() if s != "decommissions" for r in items]
    seen = next(iter(a.rows.get("scan", [])), {})
    agree = lambda same: sorted({SOURCES[s]["label"] for s, r in rows if same(r)})
    ip, os = obs.get("ip") or seen.get("ip") or ci.get("ip"), obs.get("os") or seen.get("os") or ci.get("os") or next((r["os"] for _, r in rows if r.get("os")), None)
    left = bool(person) and not person.get("active")

    def link(key, value, problem, sources, missing=False):
        state = "missing" if missing or not value else "conflict" if problem else "ok"
        return dict(key=key, value=value or None, state=state, note=problem or "", sources=sources)
    env = f["environment"] if f["environment"] != "unknown" else None
    status = "Retired" if f["cmdb_retired"] else "Live" if f["cmdb_live"] else None
    trouble = "Retired, but still running" if "R003" in rules else "Not found anywhere" if "R002" in rules and not a.observed else "Switched off for a long time" if "R002" in rules else \
        "Decommission is overdue or incomplete" if "R015" in rules else "The application is retired" if "R004" in rules else ""
    return [
        link("server", a.hostname, "The CMDB has another name" if "R005" in rules else "Two CMDB records" if "R027" in rules else "", agree(lambda r: r.get("hostname") and r["hostname"].split(".")[0] == a.hostname.split(".")[0])),
        link("ip", ip, "Sources disagree on the address" if "R006" in rules else "", agree(lambda r: ip and ip in (r.get("ip"), r.get("address")))),
        link("os", os, "The CMDB is wrong" if rules & {"R007", "R008"} else "", agree(lambda r: r.get("os") and parse_os(r["os"]) == parse_os(os))),
        link("application", ci.get("application"), "The application is retired" if app.get("status") == "retired" else "", ["CMDB", *(["Applications"] if app else [])] if ci.get("application") else [], missing="R009" in rules),
        link("service", app.get("business_service"), "", ["Applications"] if app.get("business_service") else []),
        link("owner", person.get("name") or ci.get("owner_email"), "Has left the company" if left else "The tag names somebody else" if "R026" in rules else "", ["CMDB", *(["People"] if person else [])] if ci.get("owner_email") else [], missing="R011" in rules and not left),
        link("environment", env, "The tag says something else" if "R029" in rules else "", (["CMDB"] if env else []) + sorted({SOURCES[s]["label"] for s in OBSERVED for r in a.rows.get(s, []) if env and r.get("tag_environment") == env})),
        link("lifecycle", status, trouble, ["CMDB"] if status else []),
    ]


def stage(a, f):
    if f["cmdb_retired"]:
        if f["running"]:
            return "retired_running"
        if not f["inactive_on"]:
            return "proving"
        return "cleanup" if any(a.rows.get(s) for s in (*TOOLS, *REGISTERS)) else "complete"
    if any(r["status"] == "open" for r in a.rows.get("decommissions", [])):
        return "requested"
    if f["running"]:
        return "in_service" if f["cmdb_live"] else "unregistered"
    return "missing" if f["cmdb_live"] else "unconfirmed"


def kind(a):
    """What sort of machine it is: seen by the virtualisation or a cloud account, or known as a physical machine."""
    if a.rows.get("cloud"):
        return "cloud"
    if a.rows.get("virtualisation"):
        return "virtual"
    said = " ".join((r.get("server_type") or "").lower() for r in a.rows.get("cmdb", []))
    return "physical" if "physical" in said else "cloud" if "cloud" in said else "virtual" if "virtual" in said else "unknown"


def os_key(steps):
    """The operating system as family and version, for example "windows-server 2022"."""
    family, version = parse_os(next(s["value"] for s in steps if s["key"] == "os"))
    return (f"{family} {version}" if version else family) if family else None


def _add(a, b):
    """Two sets of counts together."""
    return {k: a.get(k, 0) + b.get(k, 0) for k in {**a, **b}}


def _tally(parts):
    """area -> [clear, found, not known], added up over companies."""
    out = {}
    for p in parts:
        for area, counts in p.items():
            out[area] = [x + y for x, y in zip(out.get(area, [0, 0, 0]), counts)]
    return out


def _join(rows, key):
    """The same application or operating system in several companies becomes one line."""
    out = {}
    for r in rows:
        g = out.get(r[key])
        if g is None:
            out[r[key]] = dict(r)
        else:
            g.update({k: g[k] + r[k] for k in ("servers", "production", "healthy", "attention", "risk", "chained") if k in g})
    return out.values()


def within(whole, scope):
    """The stored figures for some companies only. scope None: the whole group."""
    if scope is None or not whole:
        return {k: v for k, v in whole.items() if k != "companies"}
    parts = [whole.get("companies", {})[n] for n in scope if n in whole.get("companies", {})]
    out = dict(links={k: {} for k in LINKS}, in_service=0, complete=0, stages={}, health={}, as_of=whole.get("as_of"))
    for p in parts:
        out.update(links={k: _add(out["links"][k], p["links"][k]) for k in LINKS}, in_service=out["in_service"] + p["in_service"], complete=out["complete"] + p["complete"],
                   stages=_add(out["stages"], p["stages"]), health=_add(out["health"], p["health"]))
    out["applications"] = sorted(_join((a for p in parts for a in p["applications"]), "application"), key=lambda g: (-g["risk"], -g["servers"], g["application"]))
    out["checks"] = _tally(p.get("checks", {}) for p in parts)
    out["hubs"] = sorted((x for p in parts for x in p.get("hubs", [])), key=lambda x: -x["users"])[:20]
    out["systems"] = sorted(_join((s for p in parts for s in p["systems"]), "os"), key=lambda g: (g["days"] is None, g["days"] or 0, g["os"]))
    return out


def share(kpis, companies, scope):
    """The percentages for some companies, from their own parts and wholes. Doubt about a source counts for all."""
    if scope is None:
        return {k: kpis.get(k) for k in SHARES}
    out = {}
    for k in SHARES:
        pairs = [companies[n][k] for n in scope if companies and n in companies and k in companies[n]]
        part, whole = sum(p[0] for p in pairs), sum(p[1] for p in pairs)
        base = kpis.get(k) or dict(value=None, doubt=[], absent=[])
        out[k] = dict(base, part=part, whole=whole, value=round(100 * part / whole, 1) if whole and base["value"] is not None else None)
    return out


def health(severities):
    return "risk" if severities & {"Critical", "High"} else "attention" if severities else "healthy"


def summarise(everything, ctx):
    """Figures that need every server at once. Stored with the check, so pages stay fast on a large estate."""
    service = [x for x in everything if x["facts"]["in_service"]]
    links = {k: Counter() for k in LINKS}
    for x in service:
        for step in x["chain"]:
            links[step["key"]][step["state"]] += 1
    apps, systems = {}, {}
    for x in service:
        name = next((c["application"] for c in x["asset"].rows.get("cmdb", []) if c["application"]), None) or "Not known"
        entry = ctx.applications.get(name) or {}
        owner = ctx.people.get(entry.get("owner_email")) or {}
        g = apps.setdefault(name, dict(application=name, service=entry.get("business_service"), owner=owner.get("name") if owner.get("active") else None,
                                       status=entry.get("status") or ("active" if entry else None), servers=0, production=0, healthy=0, attention=0, risk=0, chained=0))
        g["servers"] += 1
        g["production"] += x["facts"]["environment"] == "production"
        g[x["health"]] += 1
        g["chained"] += all(s["state"] == "ok" for s in x["chain"])
    for x in everything:
        if x["facts"]["running"]:
            key = x["os"]
            if key:
                end = ctx.policy["os_end_of_support"].get(key)
                g = systems.setdefault(key, dict(os=key, ends=end.isoformat() if end else None, days=(end - ctx.today).days if end else None, servers=0))
                g["servers"] += 1
    return dict(links={k: dict(v) for k, v in links.items()}, in_service=len(service),
                complete=sum(1 for x in service if all(s["state"] == "ok" for s in x["chain"])),
                checks=_tally(x["checks"] for x in everything),
                hubs=sorted((dict(id=x["asset"].id, hostname=x["asset"].hostname, company=x["company"], users=x["users"], health=x["health"]) for x in everything if x["users"]), key=lambda x: (-x["users"], x["hostname"]))[:20],
                stages=dict(Counter(x["stage"] for x in everything)), health=dict(Counter(x["health"] for x in service)),
                applications=sorted(apps.values(), key=lambda g: (-g["risk"], -g["servers"], g["application"]))[:1000],
                systems=sorted(systems.values(), key=lambda g: (g["days"] is None, g["days"] or 0, g["os"])))
