"""Fixes: proposed by one person, approved by others, carried out, then proven by the next checks.
DEMO changes the sample systems. LIVE never writes to a real system: teams do the work and the platform verifies it."""
import ipaddress
from datetime import date

from sqlalchemy import insert, select, update

from ..connectors.schema import IN_TEXT, OBSERVED, REGISTERS, SOURCES, TOOLS, clean
from ..core import audit, db
from ..core.clock import today as clock_today
from ..core.config import settings
from ..core.errors import AppError, conflict, forbidden, not_found
from . import inside, pipeline, scan
from .rules import CLEANUP, COVERAGE

OWNERSHIP = ("R009", "R010", "R011", "R012", "R026")   # the application side decides, not infrastructure
APPROVERS = {"infra_approver": "Infrastructure approver", "app_approver": "Application approver"}
CAN_PLAN = ("Assigned", "Reopened", "Verifying")


def step(do, source, key, label, **more):
    return dict(do=do, source=source, key=key, label=label, **more)


def options(x, a):
    """The fixes that make sense for a finding. `inputs` are values the requester must fill in."""
    rule, name = x["rule_id"], x["detail"].get("variant")
    app = dict(name="application", label="Application", type="application")
    own = dict(name="owner_email", label="Owner", type="person")
    if rule in ("R010", "R012"):
        what = "a business service" if rule == "R010" else "an owner"
        return [dict(id="assign", title=f"Assign {what}", high=False, effect="The application can be traced to the business again." if rule == "R010" else "Somebody answers for the application again.",
                     inputs=[dict(name="business_service", label="Business service", type="service") if rule == "R010" else own],
                     steps=[step("set", "applications", name, f"Update {name} in the application list", changes={})])]
    if not a:
        return []
    rec = a["view"]["records"]
    cis = rec.get("cmdb", [])
    live = [c for c in cis if c["status"] == "live"]
    ci = (live or cis or [None])[0]
    vms = [(s, r) for s in OBSERVED for r in rec.get(s, [])]
    vm = next(((s, r) for s, r in vms if r["power_state"] == "running"), vms[0] if vms else None)
    remove = [step("remove", t, r["record_id"], f"Remove {r['hostname']} from {IN_TEXT[t]}") for t in TOOLS for r in rec.get(t, [])] + \
             [step("remove", t, r[SOURCES[t]["key"]], f"Remove {r['hostname'] or r['ip']} from {IN_TEXT[t]}" + (f" and free {r['ip']}" if t == "ipam" else "")) for t in REGISTERS for r in rec.get(t, [])]
    retire = [step("set", "cmdb", c["ci_id"], f"Set {c['ci_id']} to retired in the CMDB", changes={"status": "retired", "retired_on": "@today"}) for c in live]
    fix = lambda field, value, what: [step("set", "cmdb", ci["ci_id"], f"Change {what} on {ci['ci_id']} to {value}", changes={field: value})]
    env = dict(name="environment", label="Environment", type="select", choices=["production", "dr", "test", "development"])
    stop = [step("stop", s, r["vm_id"], f"Shut down {r['hostname']} ({r['vm_id']})") for s, r in vms if r["power_state"] == "running"]
    out = []
    if rule == "R003":
        out.append(dict(id="decommission", title="Finish the decommission", high=True, steps=stop + remove,
                        effect="Shuts the server down and removes it from every tool. The platform then proves it stays gone."))
        out.append(dict(id="reinstate", title="It is still needed: correct the CMDB", high=False,
                        steps=[step("set", "cmdb", c["ci_id"], f"Set {c['ci_id']} back to live in the CMDB", changes={"status": "live", "retired_on": None}) for c in cis],
                        effect="Keeps the server and makes it accountable again, so all normal rules apply."))
    elif rule == "R001" and vm:
        s, r = vm
        out.append(dict(id="register", title="Register it in the CMDB", high=False, inputs=[env, app, own], effect="Creates a CMDB record from what was observed.",
                        steps=[step("add", "cmdb", f"CI-{r['vm_id']}"[:60], f"Create a CMDB record for {r['hostname']}",
                                    row=dict(hostname=r["hostname"], uuid=r["uuid"], ip=r["ip"], os=r["os"], status="live", server_type=s, last_discovered="@today"))]))
        out.append(dict(id="remove", title="Nobody needs it: shut it down", high=True, effect="Shuts the server down and removes it from every tool.",
                        steps=[step("stop", s, r["vm_id"], f"Shut down {r['hostname']} ({r['vm_id']})")] + remove))
    elif rule == "R002" and ci:
        out.append(dict(id="retire", title="Retire the CMDB record", high=False, steps=retire, effect="The record stops claiming a live server."))
    elif rule == "R004" and ci:
        out.append(dict(id="decommission", title="Decommission the server", high=True, steps=stop + remove + retire, effect="The server ends with its application. The platform then proves it stays gone."))
        out.append(dict(id="assign", title="Another application uses it now", high=False, inputs=[app], effect="The server stays, with a living application behind it.",
                        steps=[step("set", "cmdb", ci["ci_id"], f"Update {ci['ci_id']} in the CMDB", changes={})]))
    elif rule == "R015":
        requests = rec.get("decommissions", [])
        out.append(dict(id="complete", title="Carry out the decommission", high=True, effect="Shuts the server down, removes it from every tool and closes the request.",
                        steps=stop + remove + retire + [step("set", "decommissions", r["request_id"], f"Close request {r['request_id']}", changes={"status": "completed", "completed_on": "@today"}) for r in requests if r["status"] == "open"]))
        out.append(dict(id="cancel", title="The server must stay: cancel the request", high=False, effect="The request no longer says that this server is leaving.",
                        steps=[step("set", "decommissions", r["request_id"], f"Cancel request {r['request_id']}", changes={"status": "cancelled"}) for r in requests if r["status"] != "cancelled"]))
    elif rule == "R006" and name in REGISTERS and vm:
        s, r = name, vm[1]
        if s == "dns":
            steps = [step("set", s, d["record_id"], f"Point {d['hostname']} to {r['ip']} in DNS", changes={"address": r["ip"]}) for d in rec.get(s, []) if d["address"] != r["ip"]]
        else:
            steps = [step("remove", s, d["ip"], f"Release {d['ip']} in IP management") for d in rec.get(s, []) if d["ip"] != r["ip"]]
        out.append(dict(id="correct", title="Correct the DNS record" if s == "dns" else "Release the old address", high=False, steps=steps, effect="The network records match reality again."))
    elif rule in ("R005", "R006", "R007", "R008") and ci and vm:
        field, what = {"R005": ("hostname", "the host name"), "R006": ("ip", "the IP address")}.get(rule, ("os", "the operating system"))
        out.append(dict(id="correct", title="Correct the CMDB from the real server", high=False, steps=fix(field, vm[1][field], what), effect="The CMDB matches reality again."))
    elif rule in ("R009", "R011") and ci:
        out.append(dict(id="assign", title="Assign " + ("an application" if rule == "R009" else "an owner"), high=False, inputs=[app if rule == "R009" else own],
                        steps=[step("set", "cmdb", ci["ci_id"], f"Update {ci['ci_id']} in the CMDB", changes={})], effect="Somebody is accountable again."))
    elif rule in ("R013", "R014") and vm:
        s, r = vm
        out.append(dict(id="upgrade", title="Upgrade the operating system", high=True, effect="The server receives security fixes again.",
                        inputs=[dict(name="os", label="New operating system", type="select", choices=["Microsoft Windows Server 2022 Standard", "Microsoft Windows Server 2025 Standard", "Red Hat Enterprise Linux 9", "Ubuntu 24.04 LTS"])],
                        steps=[step("set", s, r["vm_id"], f"Upgrade {r['hostname']}", changes={})] +
                              ([step("set", "cmdb", ci["ci_id"], f"Record the new version on {ci['ci_id']}", changes={})] if ci else [])))
    elif rule in CLEANUP:
        out.append(dict(id="cleanup", title=f"Remove it from {IN_TEXT[CLEANUP[rule]]}", high=False, steps=[s for s in remove if s["source"] == CLEANUP[rule]], effect="The left-over record is gone."))
    elif rule in COVERAGE:
        t, host = COVERAGE[rule], a["hostname"]
        uid = next((r["uuid"] for _, r in vms if r.get("uuid")), (ci or {}).get("uuid"))
        steps = [step("set", t, r["record_id"], f"Repair {t} on {host}", changes={"last_seen": "@today"}) for r in rec.get(t, [])] or \
                [step("add", t, f"{t[:3]}-{host}"[:200], f"Add {host} to {IN_TEXT[t]}", row=dict(hostname=host, uuid=uid, os=(ci or {}).get("os"), last_seen="@today"))]
        out.append(dict(id="protect", title=f"Restore {'security' if t == 'security' else t} cover", high=False, steps=steps, effect="The server meets the policy again."))
    elif rule == "R025" and ci:
        out.append(dict(id="confirm", title="Confirm the record and repair discovery", high=False, effect="The record is confirmed again, and discovery keeps it fresh.",
                        steps=[step("set", "cmdb", ci["ci_id"], f"Confirm {ci['ci_id']} in the CMDB", changes={"last_discovered": "@today"})]))
    elif rule in ("R026", "R029") and ci and vm:
        s, r = vm
        field, tag, what = ("owner_email", "tag_owner", "the owner") if rule == "R026" else ("environment", "tag_environment", "the environment")
        out.append(dict(id="use_tag", title="The tag is right: correct the CMDB", high=False, steps=fix(field, r[tag], what), effect="Both places say the same."))
        out.append(dict(id="use_cmdb", title="The CMDB is right: correct the tag", high=False, effect="Both places say the same.",
                        steps=[step("set", s, r["vm_id"], f"Change the tag on {r['hostname']} to {ci[field]}", changes={tag: ci[field]})]))
    elif rule == "R027":
        newest = max(live, key=lambda c: (c["last_discovered"] or "", c["ci_id"]), default=None)
        out.append(dict(id="merge", title="Keep the newest record, retire the rest", high=False, steps=[s for s in retire if s["key"] != newest["ci_id"]] if newest else [], effect="One server, one record."))
    elif rule in inside.CAUSES:
        out += _inside(x, a, rule, rec, ci, vms)
    return [dict(inputs=[], **o) if "inputs" not in o else o for o in out if o["steps"]]


REPAIRS = {   # rule -> (title, what each step says, effect, high impact)
    "R032": ("Disable the accounts", "Disable the account {} on {}", "Nobody can sign in with them any more.", False),
    "R033": ("Disable the unused accounts", "Disable the account {} on {}", "One open door less.", False),
    "R034": ("Nobody needs them: disable the accounts", "Disable the account {} on {}", "Accounts that nobody answers for cannot be used.", False),
    "R035": ("Close the ports", "Stop the service on port {} on {}", "The server follows the port policy again.", False),
    "R036": ("Renew the certificates", "Renew {} on {}", "Applications keep working after the old end date.", False),
    "R037": ("Upgrade or remove the software", "Upgrade or remove {} on {}", "The server only runs software that is still repaired.", True),
    "R038": ("Make the disk larger", "Extend {} on {}", "There is room to write again.", False),
    "R039": ("Start the agent", "Start {} on {}", "The server is protected again.", False),
}


def _inside(x, a, rule, rec, ci, vms):
    key, host, items = a["view"].get("scan"), a["hostname"], list(dict.fromkeys(e["item"] for e in x["detail"]["evidence"] if e.get("item")))
    do = lambda label, names=(), k=key: step("repair", "scan", k, label, rule=rule, names=list(names))
    out = []
    if rule in REPAIRS and key:
        title, label, effect, high = REPAIRS[rule]
        if rule == "R034":
            out.append(dict(id="assign", title="Record an owner for the accounts", high=False, inputs=[dict(name="owner_email", label="Owner", type="person")], effect="Somebody answers for them from now on.",
                            steps=[step("put", "accounts", n, f"Enter {n} in the account directory", changes={}) for n in items]))
        out.append(dict(id="repair", title=title, high=high, effect=effect, steps=[do(label.format(n, host), [n]) for n in items]))
    elif rule == "R040":
        users = {}
        for e in x["detail"]["evidence"]:
            users.setdefault((e["item"], e["record"]), set()).add(e["ip"])
        out.append(dict(id="move", title="Move the connections to another server first", high=False, effect="Nothing depends on this server any more, so it can be switched off safely.",
                        steps=[do(f"Move the connections of {name} away from {', '.join(sorted(ips))}", sorted(ips), k) for (k, name), ips in users.items()]))
    elif rule in ("R041", "R042") and key:
        title, label = ("Restart the server", f"Restart {host}") if rule == "R041" else ("Install the updates and restart", f"Install the missing updates on {host} and restart it")
        out.append(dict(id="repair", title=title, high=True, steps=[do(label)], effect="All installed updates are active."))
    elif rule == "R045" and key:
        out.append(dict(id="repair", title="Repair the collector", high=False, steps=[do(f"Run the collector on {host} and repair its schedule")], effect="The inside of the server is known again."))
    elif rule == "R043" and ci and rec.get("scan"):
        value = rec["scan"][0]["serial"]
        out.append(dict(id="correct", title="Correct the CMDB from the real server", high=False, effect="Warranty and contracts belong to the right machine again.",
                        steps=[step("set", "cmdb", ci["ci_id"], f"Change the serial number on {ci['ci_id']} to {value}", changes={"serial": value})]))
    elif rule == "R044" and vms:
        s, r = next(((s, r) for s, r in vms if r["power_state"] == "running"), vms[0])
        out.append(dict(id="readdress", title="Give this server its own address", high=True, inputs=[dict(name="ip", label="New IP address", type="ip")], effect="Each server can be reached at its own address.",
                        steps=[step("set", s, r["vm_id"], f"Change the address of {host}", changes={})] + ([step("set", "cmdb", ci["ci_id"], f"Record it on {ci['ci_id']}", changes={})] if ci else [])))
    elif rule == "R046" and ci:
        out.append(dict(id="assign", title="Fill in company and location", high=False, effect="Cost and responsibility go to the right company.", steps=[step("set", "cmdb", ci["ci_id"], f"Update {ci['ci_id']} in the CMDB", changes={})],
                        inputs=[dict(name="company", label="Company", type="company"), dict(name="site", label="Location", type="text")]))
    return out


def services(applications):
    return sorted({r["business_service"] for r in applications.values() if r.get("business_service")})


CORRECTABLE = ("R001", "R002", "R005", "R006", "R007", "R008", "R009", "R011", "R025", "R026", "R027", "R029", "R043", "R046")


def corrections(x, a, applications, people):
    """What must change in the CMDB because of one finding: (record, field, now, proposed). The CMDB stays the system
    of record, so this is a work list for its team, never a silent change."""
    out, records = [], {r["ci_id"]: r for r in a["view"]["records"].get("cmdb", [])}
    if x["rule_id"] == "R046":
        ci = next((r for r in records.values() if r["status"] == "live"), None)
        gaps = [("company", ci["company"]) if e["field"] == "Company" else ("site", ci.get("site")) for e in x["detail"]["evidence"]] if ci else []
        return [dict(record=ci["ci_id"], field=k, now=now, proposed=None, note="Ask the support group") for k, now in gaps]
    if x["rule_id"] in ("R009", "R011"):
        ci = next((r for r in records.values() if r["status"] == "live"), None)
        if not ci:
            return []
        field, better = ("application", None) if x["rule_id"] == "R009" else ("owner_email", (applications.get(ci["application"]) or {}).get("owner_email"))
        good = better and (people.get(better) or {}).get("active")
        return [dict(record=ci["ci_id"], field=field, now=ci[field], proposed=better if good else None,
                     note="The owner of its application" if good else "Ask the server's owner" if field == "application" else "Ask the application team")]
    option = next(iter(options(x, a)), None)
    for s in (option or {}).get("steps", []):
        if s["source"] == "cmdb":
            values = s.get("changes") or {k: v for k, v in s["row"].items() if v}
            for k, v in values.items():
                old = records.get(s["key"], {}).get(k)
                if v != "@today" and v != old:
                    out.append(dict(record=s["key"], field=k, now=old, proposed=v, note="New record" if s["do"] == "add" else ""))
    return out


def _load(c, finding_id, who):
    x = db.one(c, select(db.finding).where(db.finding.c.id == finding_id).with_for_update())
    if not x or (who["companies"] and x["company"] not in who["companies"]):
        raise not_found("That finding")
    return x, db.one(c, select(db.asset).where(db.asset.c.id == x["asset_id"])) if x["asset_id"] else None


def note(c, x, actor, text):
    c.execute(insert(db.finding_event).values(finding_id=x["id"], at=db.now(), as_of=clock_today(c).isoformat(), actor=actor, text=text))


def set_status(c, x, status, **more):
    c.execute(update(db.finding).where(db.finding.c.id == x["id"]).values(status=status, **more))


def propose(c, who, finding_id, option_id, values, comment):
    x, a = _load(c, finding_id, who)
    if x["status"] not in CAN_PLAN:
        raise conflict(f"This finding is {x['status'].lower()}, so a fix cannot be requested now.")
    o = next((o for o in options(x, a) if o["id"] == option_id), None)
    if not o:
        raise AppError("That fix is not available for this finding.")
    given = {}
    for i in o["inputs"]:
        v = (values.get(i["name"]) or "").strip()
        if i["type"] == "application" and v not in pipeline.load(c, db.snapshot, "applications"):
            raise AppError("Choose an application from the list.")
        if i["type"] == "person" and not pipeline.load(c, db.snapshot, "people").get(v, {}).get("active"):
            raise AppError("Choose an owner who still works here.")
        if i["type"] == "service" and v not in services(pipeline.load(c, db.snapshot, "applications")):
            raise AppError("Choose a business service from the list.")
        if i["type"] == "select" and v not in i["choices"]:
            raise AppError(f"Choose a value for {i['label'].lower()}.")
        if i["type"] == "company" and v not in {r["company"] for r in pipeline.load(c, db.snapshot, "companies").values()}:
            raise AppError("Choose a company from the list.")
        if i["type"] == "ip":
            try:
                v = str(ipaddress.ip_address(v))
            except ValueError:
                raise AppError("Enter a valid IP address, for example 10.20.0.15.") from None
        if i["type"] == "text" and not 2 <= len(v) <= 100:
            raise AppError(f"Enter {i['label'].lower()} with 2 to 100 characters.")
        given[i["name"]] = v
    day = clock_today(c).isoformat()
    fill = lambda d: {k: (day if v == "@today" else v) for k, v in d.items()}
    for s in o["steps"]:
        if "changes" in s:
            s["changes"] = {**fill(s["changes"]), **given}
        if "row" in s:
            s["row"] = {**fill(s["row"]), **given}
        if given and s["do"] in ("set", "put"):
            s["label"] += ": " + ", ".join(given.values())
    needs = ["infra_approver", "app_approver"] if o["high"] else ["app_approver"] if x["rule_id"] in OWNERSHIP else ["infra_approver"]
    c.execute(insert(db.plan).values(finding_id=x["id"], option=o["id"], title=o["title"], steps=o["steps"], needs=needs, approvals=[],
                                     requested_by=who["username"], note=comment[:1000], status="waiting", created_at=db.now()))
    set_status(c, x, "Remediating", clear_count=0, clear_since=None)
    note(c, x, who["name"], f"Requested a fix: {o['title']}." + (f" Note: {comment[:500]}" if comment else ""))
    audit.record(c, who["username"], "fix.requested", finding=x["id"], option=o["id"], steps=[s["label"] for s in o["steps"]])


def decide(c, who, plan_id, approve, comment):
    """Returns the plan's new status."""
    pl = db.one(c, select(db.plan).where(db.plan.c.id == plan_id).with_for_update())
    if not pl:
        raise not_found("That request")
    _load(c, pl["finding_id"], who)
    if pl["status"] != "waiting":
        raise conflict("This request has already been decided.")
    if who["username"] == pl["requested_by"]:
        audit.record(c, who["username"], "approval.refused", plan=plan_id, reason="own request")
        return "own_request"
    done = {a["role"] for a in pl["approvals"]}
    if who["role"] not in pl["needs"] or who["role"] in done:
        raise forbidden("This request does not need an approval from your role.")
    x, _ = _load(c, pl["finding_id"], who)
    approvals = pl["approvals"] + [dict(role=who["role"], by=who["name"], username=who["username"], at=db.now(), approved=approve, comment=comment[:500])]
    status = "rejected" if not approve else "approved" if {a["role"] for a in approvals} >= set(pl["needs"]) else "waiting"
    c.execute(update(db.plan).where(db.plan.c.id == plan_id).values(approvals=approvals, status=status))
    note(c, x, who["name"], ("Approved" if approve else "Rejected") + f" as {APPROVERS[who['role']].lower()}." + (f" Note: {comment[:500]}" if comment else ""))
    audit.record(c, who["username"], "fix.approved" if approve else "fix.rejected", plan=plan_id, finding=x["id"])
    if status == "rejected":
        set_status(c, x, "Assigned")
    if status == "approved":
        return carry_out(c, pl, x) if settings().demo else "approved"
    return status


def carry_out(c, pl, x):
    """DEMO: apply every step to the sample systems, or none of them. Checks fresh evidence first."""
    today, problem, writes = clock_today(c), None, []
    states = pipeline.get_states(c)
    last = db.one(c, select(db.run).where(db.run.c.status == "done").order_by(db.run.c.id.desc()).limit(1))
    if not last or (today - date.fromisoformat(last["as_of"])).days > 1:
        problem = "the last check is more than a day old"
    for s in pl["steps"]:
        row = db.one(c, select(db.source_row).where(db.source_row.c.source == s["source"], db.source_row.c.key == s["key"]))
        if s["do"] == "put":   # change the record, or add it if there is none
            s = dict(s, do="set") if row else dict(s, do="add", row=s["changes"])
        if states[s["source"]]["status"] != "healthy":
            problem = problem or f"{SOURCES[s['source']]['label']} cannot be trusted right now"
        elif s["do"] == "add":
            rows, errors = clean(s["source"], [{**s["row"], SOURCES[s["source"]]["key"]: s["key"]}])
            if row or errors:
                problem = problem or (f"{s['key']} already exists" if row else errors[0]["problem"])
            else:
                writes.append((s, rows[s["key"]]))
        elif not row:
            problem = problem or f"{s['key']} has changed since the request"
        elif s["do"] == "stop" and row["data"]["power_state"] != "running":
            problem = problem or f"{s['key']} is no longer running"
        else:
            writes.append((s, None if s["do"] in ("remove", "repair") else {**row["data"], **({"power_state": "stopped", "stopped_on": today.isoformat()} if s["do"] == "stop" else s["changes"])}))
    if problem:
        c.execute(update(db.plan).where(db.plan.c.id == pl["id"]).values(status="failed", result=f"Nothing was changed: {problem}."))
        set_status(c, x, "Assigned")
        note(c, x, "Platform", f"The approved fix was stopped and nothing was changed: {problem}.")
        audit.record(c, "platform", "fix.stopped", plan=pl["id"], reason=problem)
        return "failed"
    for s, data in writes:
        if s["do"] == "repair":
            scan.repair(c, s["key"], s["rule"], s["names"], today.isoformat())
            continue
        where = (db.source_row.c.source == s["source"], db.source_row.c.key == s["key"])
        if data is None:
            c.execute(db.source_row.delete().where(*where))
        elif s["do"] == "add":
            c.execute(insert(db.source_row).values(source=s["source"], key=s["key"], data=data))
        else:
            c.execute(update(db.source_row).where(*where).values(data=data))
    finish(c, "Platform", pl, x, "Carried out on the sample systems. The next checks will prove it.")
    return "done"


def finish(c, actor, pl, x, text):
    c.execute(update(db.plan).where(db.plan.c.id == pl["id"]).values(status="done", result=text))
    set_status(c, x, "Verifying", clear_count=0, clear_since=None)
    note(c, x, actor, text)
    audit.record(c, actor, "fix.done", plan=pl["id"], finding=x["id"])


def report_done(c, who, finding_id):
    """A team says the work is done. That is a claim: the next check decides."""
    x, _ = _load(c, finding_id, who)
    pl = db.one(c, select(db.plan).where(db.plan.c.finding_id == finding_id, db.plan.c.status == "approved"))
    if pl:
        return finish(c, who["name"], pl, x, "Reported as done. The next checks will prove it.")
    if x["status"] not in ("Assigned", "Reopened"):
        raise conflict(f"This finding is {x['status'].lower()}.")
    set_status(c, x, "Verifying", clear_count=0, clear_since=None)
    note(c, x, who["name"], "Reported as fixed. The next check will confirm or reopen it.")
    audit.record(c, who["username"], "finding.reported_fixed", finding=finding_id)


def set_aside(c, who, finding_id, kind, reason, until):
    """Accept the risk until a date, or mark a false alarm. Both need a reason and stay visible."""
    x, _ = _load(c, finding_id, who)
    if x["status"] not in (*CAN_PLAN, "Awaiting review"):
        raise conflict(f"This finding is {x['status'].lower()}.")
    if len(reason.strip()) < 10:
        raise AppError("Give a reason of at least 10 characters.")
    if kind == "accept":
        if who["role"] not in APPROVERS:
            raise forbidden("Only an approver can accept a risk.")
        today = clock_today(c)
        try:
            days = (date.fromisoformat(until) - today).days
        except ValueError:
            raise AppError("Choose the date the acceptance ends.") from None
        if not 1 <= days <= 365:
            raise AppError("The acceptance must end within one year.")
        set_status(c, x, "Risk accepted", accept_until=until)
        note(c, x, who["name"], f"Accepted the risk until {until}: {reason[:500]}")
    else:
        set_status(c, x, "False positive")
        note(c, x, who["name"], f"Marked as a false alarm: {reason[:500]}")
    audit.record(c, who["username"], f"finding.{kind}", finding=finding_id, reason=reason[:500], until=until or None)


def reopen(c, who, finding_id):
    x, _ = _load(c, finding_id, who)
    if x["status"] not in ("Risk accepted", "False positive"):
        raise conflict(f"This finding is {x['status'].lower()}.")
    set_status(c, x, "Reopened", accept_until=None)
    note(c, x, who["name"], "Reopened by hand.")
    audit.record(c, who["username"], "finding.reopened", finding=finding_id)


def release(c, who, finding_id):
    """A person confirms a held finding: the name-only match is right, or the wave of findings is real."""
    x, a = _load(c, finding_id, who)
    if x["status"] != "Awaiting review":
        raise conflict("This finding is not on hold.")
    held = [x]
    if x["detail"].get("hold") == "wave":
        if who["role"] != "admin":
            raise forbidden("Only an administrator can release a wave of findings.")
        held = [r for r in db.rows(c, select(db.finding).where(db.finding.c.status == "Awaiting review")) if r["detail"].get("hold") == "wave" and (not who["companies"] or r["company"] in who["companies"])]
    else:
        c.execute(update(db.link).where(db.link.c.asset_id == a["id"], db.link.c.source == "cmdb").values(tier="person", reason=f"Confirmed by {who['name']}"))
    for r in held:
        set_status(c, r, "Assigned", detail={**r["detail"], "hold": None})
        note(c, r, who["name"], "Checked and released.")
    audit.record(c, who["username"], "finding.released", findings=len(held), finding=finding_id)


def decide_match(c, who, review_id, asset_id):
    r = db.one(c, select(db.review).where(db.review.c.id == review_id).with_for_update())
    if not r or r["status"] != "open":
        raise not_found("That question")
    if asset_id is not None and asset_id not in r["candidates"]:
        raise AppError("Choose one of the servers shown.")
    c.execute(db.review.delete().where(db.review.c.source == r["source"], db.review.c.key == r["key"], db.review.c.status == "decided"))
    c.execute(update(db.review).where(db.review.c.id == review_id).values(status="decided", decision={"asset_id": asset_id}, decided_by=who["name"]))
    audit.record(c, who["username"], "match.decided", source=r["source"], record=r["key"], server=asset_id)
