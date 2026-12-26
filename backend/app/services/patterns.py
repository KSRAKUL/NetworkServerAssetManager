"""Operational insights: patterns across many findings. Each one has a chart, what the data shows, and what to do about it.
One process that is repaired removes many findings at once, so these come before single problems."""
from collections import Counter, defaultdict
from datetime import date

from sqlalchemy import func, select

from ..core import db
from ..core.config import policy
from . import insight, pipeline
from .indicators import os_name
from .knowledge import GAP, GAPS
from .rules import AREA, CATALOGUE

F, A = db.finding.c, db.asset.c
OPEN = pipeline.OPEN
short = lambda name: name.split(".")[0]
some = lambda names, n=3: ", ".join(names[:n]) + (f" and {len(names) - n} more" if len(names) > n else "")
many = lambda n, one, more=None: f"{n:,} {one if n == 1 else more or one + 's'}"


def build(c, who, day, rate, whole, within):
    today, mine = day.isoformat(), within(who, F.company)
    rows = db.rows(c, select(F.id, F.rule_id, F.asset_id, F.title, F.severity, F.owner, F.due_at, F.company, F.detail, A.hostname, A.application, A.health)
                   .select_from(db.finding.outerjoin(db.asset, A.id == F.asset_id)).where(F.status.in_(OPEN), *mine).order_by(F.priority, F.score.desc(), F.id).limit(20_000))
    by_rule = defaultdict(list)
    for r in rows:
        by_rule[r["rule_id"]].append(r)
    names = lambda items: [short(r["hostname"] or r["detail"]["name"]) for r in items]
    out = []

    def add(key, title, summary, items, seen, situation, problem, causes, steps, data, unit="findings", star=False, major=False, href=None):
        items = [dict(i) for i in items if i["n"]]
        if items:
            out.append(dict(id=key, title=title, summary=summary, unit=unit, star=star, major=major, href=href, items=items[:10], total=len(items), seen=[s for s in seen if s], action=dict(situation=situation, problem=problem, causes=causes, steps=steps, data=data)))

    # The process behind the problems
    gaps = defaultdict(list)
    for r in rows:
        gaps[GAP[r["rule_id"]]].append(r)
    order = sorted(gaps, key=lambda g: -len(gaps[g]))
    if order:
        top, share = order[0], round(100 * sum(len(gaps[g]) for g in order[:3]) / len(rows))
        add("causes", "The process gaps behind the findings", f"Three gaps explain {share} % of everything that is open." if len(order) > 3 else "Why the same problems come back.",
            [dict(t=GAPS[g]["name"], n=len(gaps[g])) for g in order],
            [f"{GAPS[g]['name']}: {many(len(gaps[g]), 'finding')}, for example {some(names(gaps[g]))}." for g in order[:6]],
            f"{many(len(rows), 'finding')} are open. They look different, but they come from {many(len(order), 'process gap')}.",
            f"Repairing single servers does not stop new ones. \"{GAPS[top]['name']}\" alone causes {len(gaps[top])}.",
            [GAPS[g]["root"] for g in order[:3]], [f"{what} ({by})" for g in order[:3] for what, by in GAPS[g]["prevent"][:1]], "All open findings, grouped by the process that should have prevented them", star=True, href="#/findings")

    # Applications with the most problems
    apps = defaultdict(list)
    for r in rows:
        if r["application"]:
            apps[r["application"]].append(r)
    order = sorted(apps, key=lambda a: (-len(apps[a]), a))
    size = {a["application"]: a for a in whole["applications"]}
    if order:
        worst = order[0]
        add("applications", "Applications with the most problems", "Where one owner can solve the most.", [dict(t=a, n=len(apps[a]), href="#/findings?q=" + a.replace(" ", "%20")) for a in order],
            [f"{a} runs on {many(size.get(a, {}).get('servers', 0), 'server')} and has {many(len(apps[a]), 'open finding')}. The most urgent servers are {some(list(dict.fromkeys(names(apps[a]))))}." for a in order[:6]],
            f"{worst} has more open findings than any other application.", f"{sum(1 for r in apps[worst] if r['severity'] in ('Critical', 'High'))} of its findings are critical or high.",
            [f"{CATALOGUE[k][0]}: {CATALOGUE[k][1]}" for k, _ in Counter(r["rule_id"] for r in apps[worst]).most_common(3)],
            [f"Go through the findings of {worst} with its owner, {size.get(worst, {}).get('owner') or 'who is not known yet'}", "Agree one maintenance window for all of its servers", "Repeat this for the next two applications"], "Open findings and the application recorded in the CMDB", star=True, href="#/findings?q=" + worst.replace(" ", "%20"))

    # Servers that others depend on
    hubs = whole.get("hubs") or []
    if hubs:
        weak = [h for h in hubs if h["health"] != "healthy"]
        add("hubs", "Servers that many others depend on", "If one of these stops, others stop with it.", [dict(t=short(h["hostname"]), n=h["users"], href=f"#/servers/{h['id']}?tab=network", bad=h["health"] == "risk") for h in hubs],
            [f"{short(h['hostname'])} is used by {many(h['users'], 'other server')}." + (" It has an open problem itself." if h["health"] != "healthy" else "") for h in hubs[:6]],
            f"{many(len(hubs), 'server')} {'is' if len(hubs) == 1 else 'are'} used by other servers.", f"{many(len(weak), 'of them has', 'of them have')} an open problem." if weak else "None of them has an open problem today.",
            ["Applications share a database or a service that runs on one machine only."], ["Repair open problems on these servers first", "Check that each one has a tested backup and a second machine", "Look at this list before every shutdown or restart"], "Connections that were open when the servers were scanned", unit="servers", star=True, href="#/servers")

    # Retired but running
    z = by_rule["R003"]
    if z:
        days = {}
        for r in z:
            on = next((e["value"] for e in r["detail"]["evidence"] if e["field"] == "Retired on" and e["value"][:2] == "20"), None)
            days[r["id"]] = (day - date.fromisoformat(on)).days if on else 0
        cost = f"{len(z) * rate['annual_cost']:,.0f} {rate['currency']}"
        used = [r for r in by_rule["R040"] if r["asset_id"] in {x["asset_id"] for x in z}]
        add("retired", "Retired servers that still run", "Nobody watches them, but they cost money and can be attacked.", sorted((dict(t=short(r["hostname"]), n=days[r["id"]], href=f"#/findings/{r['id']}") for r in z), key=lambda i: -i["n"]),
            [f"{short(r['hostname'])} was retired {days[r['id']]} days ago and is still switched on. {r['detail']['cause']}" for r in z[:6]],
            f"{many(len(z), 'server')} {'is' if len(z) == 1 else 'are'} retired in the CMDB but still running. They cost about {cost} a year{' at the example rate' if rate['example'] else ''}.",
            f"{many(len(used), 'of them is', 'of them are')} still used by other servers, so switching off without care would break something." if used else "No other known server connects to them.",
            [GAPS["retire"]["root"], GAPS["retire"]["unseen"]], ["Open each finding and request the fix \"Finish the decommission\"", "Move the connections first where other servers still use it", "Close a decommission only with proof from every system"], "CMDB status, virtualisation, cloud and the scans", unit="days", major=True, href="#/findings?rule=R003")

    # Accounts
    acc = [r for k in ("R032", "R033", "R034") for r in by_rule[k]]
    if acc:
        where = Counter(r["company"] or "Not known" for r in acc)
        left = by_rule["R032"]
        add("accounts", "Accounts that should not be there", "People who have left, unused administrators, and accounts without an owner.", [dict(t=t, n=n) for t, n in where.most_common()],
            [f"{short(r['hostname'])}: {r['detail']['evidence'][0]['value']}." for r in acc[:6] if r["detail"]["evidence"]],
            f"{many(len(acc), 'server')} {'has' if len(acc) == 1 else 'have'} accounts that need a decision.", f"{many(len(left), 'server still accepts', 'servers still accept')} an account of a person who has left." if left else "No account of a person who has left was found.",
            [GAPS["access"]["root"], GAPS["access"]["unseen"]], ["Disable the accounts of people who have left today", "Give every service account an owner in the directory", "Review administrator accounts every quarter"], "Accounts read on the servers, the account directory and the list of people", unit="servers", major=bool(left), href="#/findings?area=Accounts")

    # Operating systems and software that lose support
    ending = [s for s in whole["systems"] if s["days"] is not None and s["days"] <= 365]
    if ending:
        dead = [s for s in ending if s["days"] < 0]
        add("support", "Operating systems without support, now or within a year", "Security holes in them are no longer repaired.", [dict(t=os_name(s["os"]), n=s["servers"], bad=s["days"] < 0, href="#/servers?os=" + s["os"].replace(" ", "%20")) for s in sorted(ending, key=lambda s: -s["servers"])],
            [f"{os_name(s['os'])}: {many(s['servers'], 'server')}, support {'ended' if s['days'] < 0 else 'ends'} on {date.fromisoformat(s['ends']):%d %b %Y}." for s in ending[:6]],
            f"{many(sum(s['servers'] for s in ending), 'running server')} must be upgraded or retired within a year.", f"{many(sum(s['servers'] for s in dead), 'of them gets', 'of them get')} no security fixes today." if dead else "All of them still get security fixes today.",
            [GAPS["aging"]["root"]], ["Upgrade the servers that are already without support first", "Agree a date with each application owner for the rest", "Retire a server instead of upgrading it when nobody needs it"], "Operating system seen on the machine, and the maker's end dates in the policy file", unit="servers", major=bool(dead), href="#/findings?area=OS%20support")

    # Protection
    gap = [r for r in rows if AREA[r["rule_id"]] == "Protection"]
    if gap:
        kinds = Counter(r["rule_id"] for r in gap)
        never = [r for r in gap if any(e["value"] == "Not found" for e in r["detail"]["evidence"])]
        add("protection", "Servers without the protection they need", "Patching, monitoring, backup or security is missing.", [dict(t=CATALOGUE[k][0], n=n, href="#/findings?rule=" + k) for k, n in kinds.most_common()],
            [f"{CATALOGUE[k][0]}: {some(names(by_rule[k]))}." for k, _ in kinds.most_common()],
            f"{many(len(gap), 'protection')} required by the policy {'is' if len(gap) == 1 else 'are'} missing.", f"{len(never)} {'was' if len(never) == 1 else 'were'} never set up. The other {len(gap) - len(never)} worked once and stopped.",
            [GAPS["protect"]["root"], GAPS["agent"]["root"]], ["Add the missing servers to each tool", "Repair the agents that stopped reporting", "Accept a server into production only when all tools have seen it"], "Coverage policy, compared with what each tool really reports", href="#/findings?area=Protection")

    # Late work
    late = [r for r in rows if r["due_at"] < today]
    if late:
        teams = Counter(r["owner"] for r in late)
        first = teams.most_common(1)[0]
        add("late", "Work that is past its date", "Who needs help to catch up.", [dict(t=t, n=n, href="#/findings?sort=due&q=" + t.replace(" ", "%20")) for t, n in teams.most_common()],
            [f"{t}: {many(n, 'overdue finding')}, the oldest was due on {date.fromisoformat(min(r['due_at'] for r in late if r['owner'] == t)):%d %b}." for t, n in teams.most_common(6)],
            f"{many(len(late), 'finding')} of {len(rows)} {'is' if len(late) == 1 else 'are'} overdue.", f"{first[0]} has the most: {first[1]}.",
            ["More problems are found than the team can close.", "Some fixes wait for an approval or for a maintenance window."], ["Sort by priority and close the P1 findings first", "Move work between teams, or accept a risk openly until a date"], "Due dates from the policy: " + ", ".join(f"{k} {v} days" for k, v in policy()["sla_days"].items()), href="#/findings?sort=due")

    # Data quality
    wrong = [r for r in rows if AREA[r["rule_id"]] in ("Wrong data", "Inventory")]
    if wrong:
        kinds = Counter(r["rule_id"] for r in wrong)
        add("data", "Where the CMDB is wrong", "The record and the real server do not agree.", [dict(t=CATALOGUE[k][0], n=n, href="#/findings?rule=" + k) for k, n in kinds.most_common()],
            [f"{CATALOGUE[k][0]}: {some(names(by_rule[k]))}." for k, _ in kinds.most_common(6)],
            f"{many(len(wrong), 'difference')} between the record and reality {'is' if len(wrong) == 1 else 'are'} open.", "Decisions about cost, support and risk use wrong numbers until they are corrected.",
            [GAPS["update"]["root"], GAPS["register"]["root"]], ["Send the list on the page \"CMDB corrections\" to the CMDB team", "Make the record update part of closing a change"], "CMDB fields, compared with virtualisation, cloud and the scans", href="#/corrections")

    # Networks nobody covers
    if blind := by_rule["R031"]:
        used = {r["id"]: int(next((e["value"] for e in r["detail"]["evidence"] if e["field"] == "Addresses in use"), 0)) for r in blind}
        add("blind", "Networks that no source covers", "There may be servers here that nobody knows.", [dict(t=r["detail"]["name"], n=used[r["id"]], href=f"#/findings/{r['id']}") for r in blind],
            [f"{r['detail']['name']}: {used[r['id']]} addresses in use, not one belongs to a known server." for r in blind[:6]],
            f"{many(len(blind), 'network')} {'has' if len(blind) == 1 else 'have'} addresses in use, but no source reports the servers behind them.", "What is not seen is not patched, not backed up and not protected.",
            [r["detail"]["cause"] for r in blind[:1]], [r["detail"]["first_step"] for r in blind[:1]] + ["Run the collector on one server there to see what it is"], "IP management, compared with all known servers", unit="addresses", major=True, href="#/findings?rule=R031")

    # Companies
    if who["scope"] is None and len(whole.get("parts") or {}) > 1:
        shares = {k: round(100 * p["health"].get("healthy", 0) / p["in_service"]) for k, p in whole["parts"].items() if p["in_service"] and k != "Not known"}
        order = sorted(shares, key=lambda k: shares[k])
        counts = Counter(r["company"] for r in rows)
        if order:
            add("companies", "Companies compared by healthy servers", "Who can learn from whom.", [dict(t=k, n=shares[k], href="#/companies") for k in order],
                [f"{k}: {shares[k]} % of the servers are healthy, {many(counts[k], 'open finding')}." for k in order],
                f"{order[-1]} has the best result with {shares[order[-1]]} %, {order[0]} the lowest with {shares[order[0]]} %.", f"The difference is {shares[order[-1]] - shares[order[0]]} points, with the same policy for everybody.",
                ["The companies follow the same policy, but not the same working steps."], [f"Compare the build and decommission steps of {order[0]} with those of {order[-1]}", "Agree one way of working for the whole group"], "Health of all servers in service, by company", unit="% healthy", href="#/companies")
    seen = c.execute(select(func.max(db.run.c.finished_at)).where(db.run.c.status == "done")).scalar()
    return dict(rows=sorted(out, key=lambda x: (not x["star"], not x["major"])), updated=seen, as_of=today, stages=insight.STAGES)
