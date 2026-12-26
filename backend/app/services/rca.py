"""Root cause reports written by the platform itself: from the evidence, the history and the knowledge file, without AI.
A report for a finding, a report for a server (what it does and what must change), and the daily briefing."""
import re
from collections import Counter
from datetime import date, timedelta

from sqlalchemy import func, select

from ..connectors.schema import OBSERVED, SOURCES, TOOLS
from ..core import db
from ..core.clock import today as clock_today
from ..core.config import policy
from . import insight, knowledge, pipeline, profile, remediation
from .rules import AREA

F = db.finding.c
WEIGHT = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
TIER = {"tier_0": "most critical (tier 0)", "tier_1": "very important (tier 1)", "tier_2": "important (tier 2)", "tier_3": "of lower importance (tier 3)"}
ENV = {"production": "a production server", "dr": "a disaster recovery server", "test": "a test server", "development": "a development server"}
short = lambda name: (name or "").split(".")[0]
KEY = {s["label"]: k for k, s in SOURCES.items()}   # evidence carries the label of its source
label = lambda source: SOURCES[source]["label"] if source in SOURCES else source
nice = lambda d: f"{date.fromisoformat(d[:10]):%d %b %Y}".lstrip("0")
many = lambda n, one, more=None: f"{n:,} {one if n == 1 else more or one + 's'}"


def _join(parts):
    parts = [p for p in parts if p]
    return ", ".join(parts[:-1]) + " and " + parts[-1] if len(parts) > 1 else "".join(parts)


def used_by(a, who):
    """Servers that connect to this one, without the names of companies this person may not see."""
    return [] if who["companies"] else ((a or {}).get("view") or {}).get("used_by", [])


def timeline(c, x, a, inside, day):
    """What is known for certain, with its date and where it comes from. No guesses belong here."""
    out, rec = [], ((a or {}).get("view") or {}).get("records", {})
    def add(d, text, source, kind="fact"):
        if d and re.match(r"20\d\d-\d\d-\d\d", d) and d[:10] <= day.isoformat():
            out.append(dict(date=d[:10], text=text, source=source, kind=kind))
    for s in OBSERVED:
        for r in rec.get(s, []):
            add(r.get("created_on"), "The server was created", label(s))
            if r["power_state"] != "running":
                add(r.get("stopped_on"), "The server was switched off", label(s))
    for r in rec.get("cmdb", []):
        add(r.get("retired_on"), f"The CMDB record {r['ci_id']} was set to retired", label("cmdb"))
    for r in rec.get("decommissions", []):
        add(r.get("requested_on"), f"The decommission {r['request_id']} was requested", label("decommissions"))
        add(r.get("target_on"), "The decommission should have been finished", label("decommissions"))
        add(r.get("completed_on"), f"The decommission {r['request_id']} was closed", label("decommissions"))
    old = (day - timedelta(days=policy()["windows"]["agent_fresh"])).isoformat()
    for t in TOOLS:
        for r in rec.get(t, []):
            if (r.get("last_seen") or "9") < old:
                add(r["last_seen"], f"{label(t)} saw the server for the last time", label(t))
    if inside:
        add(inside["os"].get("last_update"), "The last operating system update was installed", label("scan"))
        add(inside["os"].get("last_boot"), "The server was restarted for the last time", label("scan"))
        for ch in inside.get("changes", [])[:5]:
            add(ch["at"], ch["text"], label("scan"))
    if x:
        add(x["opened_at"], "The platform reported this finding", "Asset Manager", "found")
        for p in db.rows(c, select(db.plan).where(db.plan.c.finding_id == x["id"]).order_by(db.plan.c.id)):
            add(p["created_at"], f"A fix was requested: {p['title']}", "Asset Manager", "work") if p["created_at"][:10] >= x["opened_at"][:10] else None
        add(x.get("resolved_at"), "Proven to be fixed and closed", "Asset Manager", "good")
    seen, unique = set(), []
    for e in sorted(out, key=lambda e: e["date"]):
        if (e["date"], e["text"]) not in seen:
            seen.add((e["date"], e["text"]))
            unique.append(e)
    return unique[-14:]


def _effect(x, a, who, rate):
    """Who and what is touched by this problem."""
    out, facts, rule = [], a["view"]["facts"] if a and a.get("view") else {}, x["rule_id"]
    out.append(knowledge.RISKS.get(rule) or knowledge.RISK[AREA[rule]])
    if facts:
        what = ENV.get(facts["environment"], "a server with an unknown environment")
        tier = TIER.get(facts.get("criticality") or "")
        out.append(f"It is {what}" + (f" of the application {a['application']}" if a["application"] else ", and no application is recorded for it") + (f". The application is {tier}." if tier else "."))
    if users := used_by(a, who):
        names = sorted({short(u["hostname"]) for u in users})
        out.append(f"{many(len(names), 'other server connects', 'other servers connect')} to it: {', '.join(names[:5])}" + (f" and {len(names) - 5} more." if len(names) > 5 else "."))
    if facts.get("internet_facing"):
        out.append("It can be reached from the internet, so an attacker can try it at any time.")
    if rule == "R003":
        out.append(f"It costs about {rate['annual_cost']:,.0f} {rate['currency']} a year" + (" at the example rate." if rate["example"] else "."))
    return out


def _trust(x, a, states):
    """How sure the report can be, and why."""
    evidence = {KEY[e["source"]] for e in x["detail"]["evidence"] if e["source"] in KEY}
    ill = [label(s) for s in evidence if states[s]["status"] != "healthy"]
    if x["detail"].get("hold"):
        return dict(level="Low", why="A person must check this finding first, because the match between the records is not certain.")
    if ill:
        return dict(level="Medium", why=f"{_join(ill)} cannot be fully trusted at the moment.")
    if a and any(link["tier"] == "name" for link in a["view"].get("links", []) if link["source"] in evidence):
        return dict(level="Medium", why="Some records were matched by the name only.")
    return dict(level="High", why=f"The problem itself is proven by {_join(sorted(label(s) for s in evidence)) or 'the policy'}. Points 2 to 5 of the cause come from experience: please confirm them with the team.")


def finding(c, x, a, who, rate):
    """The root cause report of one finding."""
    day, rule, d = clock_today(c), x["rule_id"], x["detail"]
    gap, states = knowledge.GAPS[knowledge.GAP[rule]], pipeline.get_states(c)
    inside = profile.scan.detail(c, a["view"]["scan"]) if a and a["view"].get("scan") else None
    options = remediation.options(x, a) if x["status"] in remediation.CAN_PLAN else []
    seen = "; ".join(f"{label(e['source'])} says {e['field'].lower()}: {e['value']}" for e in d["evidence"][:3])
    host = short(d["name"]) if a else d["name"]
    due, late = nice(x["due_at"]), (day - date.fromisoformat(x["due_at"])).days
    summary = f"{host}: {x['title'][0].lower() + x['title'][1:]}. {d['cause']} {gap['root']} "
    summary += "This finding is closed with proof." if x["status"] == "Resolved" else f"First step: {d['first_step'][0].lower() + d['first_step'][1:]}"
    whys = [dict(q="Why was this reported?", a=(seen or d["why"]) + ".", proven=True), dict(q="Why did it happen?", a=d["cause"], proven=False), dict(q="Why was that possible?", a=gap["why"], proven=False),
            dict(q="Why did nobody notice it earlier?", a=gap["unseen"], proven=False), dict(q="Why can it happen again?", a=gap["root"], proven=False)]
    now = [dict(what=o["title"], who=_join([remediation.APPROVERS[r] for r in (("infra_approver", "app_approver") if o["high"] else ("app_approver",) if rule in remediation.OWNERSHIP else ("infra_approver",))]), due=due, option=o["id"], effect=o["effect"],
                steps=[s["label"] for s in o["steps"]]) for o in options]
    for p in db.rows(c, select(db.plan).where(db.plan.c.finding_id == x["id"], db.plan.c.status.in_(("waiting", "approved")))):
        left = [remediation.APPROVERS[r] for r in p["needs"] if r not in {g["role"] for g in p["approvals"]}]
        now.append(dict(what=p["title"], who=_join(left) or x["owner"], due=due, option=None, effect="Already requested. It waits for an approval." if left else "Approved. The responsible team carries it out.", steps=[s["label"] for s in p["steps"]]))
    if x["status"] != "Resolved":
        now.insert(0, dict(what=d["first_step"], who=x["owner"], due=due, option=None, effect="Confirms the cause before anything is changed.", steps=[]))
    later = [dict(what=what, who=by, due=nice((day + timedelta(days=30 * (i + 1))).isoformat())) for i, (what, by) in enumerate(gap["prevent"])]
    look = knowledge.LOOK.get(rule)
    system = (a or {}).get("os") or ""
    missing = [text for wrong, text in ((a and not inside, "There is no scan of this server, so its programs and accounts are not known."), (a and not a["application"], "The application on this server is not recorded."),
                                        (x["owner"] == policy()["teams"]["governance"], "No person is named as owner. The work goes to the governance team.")) if wrong]
    same = db.rows(c, select(F.id, F.detail).where(F.rule_id == rule, F.id != x["id"], F.status.in_(pipeline.OPEN), *([F.company.in_(who["scope"] or who["companies"])] if who["scope"] or who["companies"] else [])).limit(200))
    factors = [f"{r['title']} ({r['rule']})" for r in d.get("context", [])]
    if same:
        factors.append(f"The same problem is open on {many(len(same), 'other server or record', 'other servers or records')}, for example {', '.join(short(r['detail']['name']) for r in same[:3])}. This points to a process, not to one mistake.")
    return dict(kind="finding", id=x["id"], title=f"{x['title']}: {host}", state=x["status"], severity=x["severity"], late=max(0, late) if x["status"] in pipeline.OPEN else 0, area=AREA[rule], gap=gap["name"], summary=summary, impact=_effect(x, a, who, rate),
                timeline=timeline(c, x, a, inside, day), whys=whys, root=gap["root"], factors=factors, evidence=[dict(e, label=label(e["source"])) for e in d["evidence"]], now=now, later=later, missing=missing,
                look=look and dict(what=look[0], commands=[dict(on=n, line=t) for n, t in (("Windows", look[1]), ("Linux", look[2])) if not system or (n == "Windows") == system.startswith("windows")]),
                verify="The platform checks it again every day. The finding closes only when two checks on two different days show that the problem is gone. If it comes back, the finding opens again.", trust=_trust(x, a, states), as_of=day.isoformat())


def role(inside):
    """What the programs on a server say about its job."""
    names = [(p["name"] or "").lower() for p in inside["processes"]] + [(s["name"] or "").lower() for s in inside["services"] if s["state"] == "running"]
    return next((title for parts, title in knowledge.ROLES if any(p in n for n in names for p in parts)), None)


def server(c, a, who, rate):
    """What one server is doing, and what must change on it."""
    day, v = clock_today(c), a["view"]
    p, facts = profile.build(c, a, who), v["facts"]
    inside, where, app = p["inside"], v.get("place") or {}, p["application"] or {}
    rows = db.rows(c, select(db.finding).where(F.asset_id == a["id"], F.status.in_(pipeline.OPEN)))
    rows.sort(key=lambda r: (WEIGHT[r["severity"]], r["priority"], -r["score"]))
    host = short(a["hostname"])
    job = role(inside) if inside else None
    doing = [f"{host} is {'switched on' if facts['running'] else 'switched off'}. It is {ENV.get(facts['environment'], 'a server with an unknown environment')} of {where.get('company') or 'an unknown company'}" + (f" in {where['site']}." if where.get("site") else ".")]
    if job:
        doing.append(f"Its programs show the work of {'an' if job[0] in 'AEIOU' else 'a'} {job.lower() if not job.startswith('DNS') else job}.")
    doing.append(f"It belongs to the application {a['application']}" + (f" and the business service {app['business_service']}." if app.get("business_service") else ".") if a["application"] else "No application is recorded for it.")
    numbers = []
    if inside:
        work = [x for x in inside["processes"] if not any(k in x["name"].lower() for k in knowledge.PLUMBING)]
        if work:
            doing.append("Its main programs are " + _join([f"{x['name']} ({x['count']} running)" if x["count"] > 1 else x["name"] for x in sorted(work, key=lambda x: -(x["memory_mb"] or 0))[:4]]) + ".")
        if p["uses"]:
            doing.append(f"It sends work to {_join([short(x['hostname']) + (' (' + x['process'] + ')' if x.get('process') else '') for x in p['uses'][:4]])}" + (f" and {len(p['uses']) - 4} more." if len(p["uses"]) > 4 else "."))
        if p["used_by"]:
            doing.append(f"{many(len({x['id'] for x in p['used_by']}), 'other server uses', 'other servers use')} it, for example {_join([short(x['hostname']) for x in p['used_by'][:3]])}.")
        disks = [(round(100 * (1 - x["free_gb"] / x["size_gb"]), 1), x["name"]) for x in inside["disks"] if x["size_gb"]]
        used = max(disks, default=(None, ""))
        boot, upd = inside["os"].get("last_boot"), inside["os"].get("last_update")
        since = lambda d: (day - date.fromisoformat(d[:10])).days if d else None
        limits = policy()["scan"], policy()["windows"]
        numbers = [dict(t="Fullest disk", v=used[0], unit="%", note=used[1], bad=used[0] is not None and used[0] >= limits[0]["disk_warning"]), dict(t="Memory", v=inside["hardware"].get("memory_gb"), unit="GB", note=f"{inside['hardware'].get('cores') or '?'} cores"),
                   dict(t="Since the last restart", v=since(boot), unit="days", note=nice(boot) if boot else "", bad=(since(boot) or 0) > limits[1]["restart_days"]), dict(t="Since the last update", v=since(upd), unit="days", note=nice(upd) if upd else "", bad=(since(upd) or 0) > limits[1]["updates_days"]),
                   dict(t="Accounts that are switched on", v=sum(1 for x in inside["accounts"] if x["enabled"] is not False), unit="", note=f"{sum(1 for x in inside['accounts'] if x['admin'] and x['enabled'] is not False)} with administrator rights"), dict(t="Open ports", v=len(inside["ports"]), unit="", note="reachable services")]
    change = [dict(id=r["id"], title=r["title"], severity=r["severity"], priority=r["priority"], who=r["owner"], due=nice(r["due_at"]), late=r["due_at"] < day.isoformat(), step=r["detail"]["first_step"], cause=r["detail"]["cause"], status=r["status"]) for r in rows]
    gaps = Counter(knowledge.GAP[r["rule_id"]] for r in rows)
    risks = list(dict.fromkeys(knowledge.RISKS.get(r["rule_id"]) or knowledge.RISK[AREA[r["rule_id"]]] for r in rows))
    soon = sum(1 for r in rows if r["severity"] in ("Critical", "High"))
    if not facts["running"]:
        verdict = "It is switched off. " + insight.STAGES[a["stage"]] + "." if a["stage"] in insight.STAGES else "It is switched off."
    else:
        verdict = "Nothing has to change today." if not rows else f"{many(len(rows), 'thing has', 'things have')} to change" + (", soon." if soon and len(rows) == 1 else ", all of them soon." if soon == len(rows) else f", {soon} of them soon." if soon else ".")
    return dict(kind="server", id=a["id"], title=f"Report for {host}", role=job, verdict=verdict, summary=" ".join(doing[:3]) + " " + verdict, doing=doing, numbers=numbers, change=change, risks=risks,
                gaps=[dict(name=knowledge.GAPS[g]["name"], n=n, root=knowledge.GAPS[g]["root"], prevent=knowledge.GAPS[g]["prevent"][0][0]) for g, n in gaps.most_common()], timeline=timeline(c, None, a, inside, day),
                people=[dict(role=k["role"], name=(k.get("person") or {}).get("name") or k.get("text") or k.get("email"), active=(k.get("person") or {}).get("active", True)) for k in p["contacts"]],
                missing=[] if inside else ["There is no scan of this server. Run the collector on it to see its programs, accounts, disks and connections."], as_of=day.isoformat())


def briefing(c, who, rate):
    """The day in one minute: what changed, what comes first, what waits, what went well."""
    day = clock_today(c)
    mine = [] if who["scope"] is None else [F.company.in_(who["scope"])]
    count = lambda *where: c.execute(select(func.count()).select_from(db.finding).where(*where, *mine)).scalar()
    week, opened = (day - timedelta(days=7)).isoformat(), F.status.in_(pipeline.OPEN)
    whole = insight.within(db.get_setting(c, "insights") or {}, who["scope"])
    total, new, solved, late = count(opened), count(opened, F.opened_at >= week), count(F.status == "Resolved", F.resolved_at >= week), count(opened, F.due_at < day.isoformat())
    urgent = count(opened, F.severity.in_(("Critical", "High")))
    top = db.rows(c, select(F.id, F.rule_id, F.title, F.severity, F.priority, F.owner, F.due_at, F.detail).where(opened, *mine).order_by(F.priority, F.score.desc(), F.id).limit(6))
    good = db.rows(c, select(F.id, F.title, F.detail).where(F.status == "Resolved", F.resolved_at >= week, *mine).order_by(F.resolved_at.desc()).limit(5))
    gaps = Counter()
    for r, n in c.execute(select(F.rule_id, func.count()).where(opened, *mine).group_by(F.rule_id)):
        gaps[knowledge.GAP[r]] += n
    waiting = c.execute(select(func.count()).select_from(db.plan.join(db.finding, F.id == db.plan.c.finding_id)).where(db.plan.c.status == "waiting", *mine)).scalar()
    ill = [SOURCES[s]["label"] for s, st in pipeline.get_states(c).items() if st["status"] == "unhealthy"] if not who["companies"] else []
    serving, healthy = whole.get("in_service") or 0, (whole.get("health") or {}).get("healthy", 0)
    biggest = gaps.most_common(1)
    share = round(100 * healthy / serving) if serving else None
    head = "Everything is in order." if not total else f"{many(urgent, 'finding needs', 'findings need')} attention soon." if urgent else f"{many(total, 'finding is', 'findings are')} open, none of them urgent."
    text = [f"{healthy:,} of {serving:,} servers in service are healthy ({share} %)." if serving else "No server has been checked yet.", f"In the last seven days {many(new, 'new finding was', 'new findings were')} opened and {many(solved, 'finding was', 'findings were')} closed with proof."]
    if late:
        text.append(f"{many(late, 'finding is', 'findings are')} past the due date.")
    if biggest:
        g = knowledge.GAPS[biggest[0][0]]
        text.append(f"The most frequent process gap is \"{g['name']}\" with {many(biggest[0][1], 'finding')}. {g['root']}")
    watch = [f"{many(waiting, 'fix waits', 'fixes wait')} for an approval."] if waiting else []
    watch += [f"{s} could not be trusted in the last check. Its answers are left open instead of guessed." for s in ill]
    watch += [f"{short(h['hostname'])} is used by {many(h['users'], 'other server')} and has an open problem." for h in whole.get("hubs", []) if h["health"] == "risk"][:2]
    return dict(kind="briefing", title="Briefing for " + f"{day:%A, %d %B %Y}", headline=head, summary=" ".join(text), counts=dict(open=total, urgent=urgent, late=late, new=new, solved=solved, waiting=waiting), watch=watch,
                first=[dict(id=r["id"], title=r["title"], name=short(r["detail"]["name"]), severity=r["severity"], priority=r["priority"], who=r["owner"], due=nice(r["due_at"]), step=r["detail"]["first_step"]) for r in top],
                good=[dict(id=r["id"], text=f"{short(r['detail']['name'])}: {r['title'][0].lower() + r['title'][1:]}") for r in good], as_of=day.isoformat())
