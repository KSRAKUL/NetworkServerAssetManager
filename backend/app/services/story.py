"""DEMO only: gives the sample estate a past. It starts some weeks ago and lives day by day until today: a normal check
every day, new problems, fixes with their approvals, and one source that fails. So every line on the dashboards is the
result of real checks on sample data, never a drawn curve."""
from datetime import date, timedelta

from sqlalchemy import select

from ..core import db
from ..core.clock import today
from ..core.config import settings
from . import estate, pipeline, remediation, scan

PEOPLE = {r: dict(username=u, name=n, role=r, companies=[], scope=None) for u, n, r in
          (("analyst", "Asha Rao", "analyst"), ("infra", "Ben Carter", "infra_approver"), ("app", "Elena Petrova", "app_approver"))}
BOTH = ("infra_approver", "app_approver")


def _finding(c, rule, name):
    f = db.finding.c
    return next((r for r in db.rows(c, select(db.finding).where(f.rule_id == rule, f.status.in_(pipeline.OPEN)).order_by(f.id)) if r["detail"]["name"].startswith(name)), None)


def _fix(c, rule, name, option, *approvers, **values):
    x = _finding(c, rule, name)
    if not x:
        return
    if x["status"] == "Awaiting review":
        remediation.release(c, PEOPLE["analyst"], x["id"])
    remediation.propose(c, PEOPLE["analyst"], x["id"], option, values, "")
    plan = db.one(c, select(db.plan).where(db.plan.c.finding_id == x["id"]).order_by(db.plan.c.id.desc()))
    for role in approvers:
        remediation.decide(c, PEOPLE[role], plan["id"], True, "")


def _new_server(c, name, source="virtualisation"):
    day = today(c)
    row = dict(vm_id="vm-" + name, hostname=f"{name}.corp.example.com", ip=f"10.20.7.{len(name) * 7 % 200 + 20}", os="Red Hat Enterprise Linux 9", power_state="running", created_on=(day - timedelta(days=2)).isoformat(),
               company="Example India Pvt Ltd", site="Chennai DC1")
    estate.save_row(c, PEOPLE["analyst"], source, None, row)


def _silent(c, source, name, days):
    row = next((r for r in pipeline.load(c, db.source_row, source).values() if r["hostname"].split(".")[0] == name), None)
    if row:
        estate.save_row(c, PEOPLE["analyst"], source, row["record_id"], dict(last_seen=(today(c) - timedelta(days=days)).isoformat()))


def _done(c, rule, name):
    if x := _finding(c, rule, name):
        remediation.report_done(c, PEOPLE["analyst"], x["id"])


def _accept(c, rule, name, days, why):
    if x := _finding(c, rule, name):
        remediation.set_aside(c, PEOPLE["infra_approver"], x["id"], "accept", why, (today(c) + timedelta(days=days)).isoformat())


def _inside(c, server, change):
    """Change something inside a sample server, as the next scan would report it."""
    rows = pipeline.load(c, db.source_row, "scan")
    key, row = next(((k, r) for k, r in rows.items() if r["hostname"].split(".")[0] == server), (None, None))
    if key:
        d = scan.detail(c, key)
        for extra in ("seen_on", "received_at", "changes", "areas"):
            d.pop(extra)
        change(d)
        scan.save(c, d, {**scan.row_of(d, row["last_seen"], row["company"]), "scan_id": key})


def _disk(c, name, used):
    def grow(d):
        disk = max(d["disks"], key=lambda x: x["size_gb"])
        disk["free_gb"] = round(disk["size_gb"] * (1 - used / 100), 1)
    _inside(c, name, grow)


def _certificate(c, name, left):
    """A certificate that ends `left` days after the last day of the story."""
    def age(d):
        for x in d["certificates"][:1]:
            x["expires_on"] = (date.today() + timedelta(days=left)).isoformat()
    _inside(c, name, age)


def _account(c, server, **values):
    _inside(c, server, lambda d: d["accounts"].append(dict(dict(full_name=None, kind="domain", email=None, enabled=True, admin=False, builtin=False, last_logon=None, password_set_on=None, password_never_expires=False), **values)))


def _telnet(c, name):
    _inside(c, name, lambda d: d["ports"].append(dict(protocol="tcp", address="0.0.0.0", port=23, process="telnetd")))


INFRA, APP = "infra_approver", "app_approver"
# days before today -> what happened
EVENTS = {
    13: lambda c: (_fix(c, "R009", "app-lost-52", "assign", APP, application="Claims"), _fix(c, "R022", "gap-mon-02", "protect", INFRA), _fix(c, "R011", "own-none-63", "assign", APP, owner_email="asha.rao@example.com"), _disk(c, "phy-db-03", 82)),
    12: lambda c: (_new_server(c, "new-api-17"), _fix(c, "R006", "app-core-32", "correct", INFRA), _certificate(c, "srv-app-031", 11), _fix(c, "R024", "gap-sec-02", "protect", INFRA)),
    11: lambda c: (_fix(c, "R018", "gone-pay-93", "cleanup", INFRA), _fix(c, "R013", "old-os-72", "upgrade", *BOTH, os="Red Hat Enterprise Linux 9"), _silent(c, "backup", "srv-app-011", 5)),
    10: lambda c: (_fix(c, "R021", "gap-pat-02", "protect", INFRA), _fix(c, "R007", "app-core-33", "correct", INFRA), _disk(c, "phy-db-03", 87), _account(c, "srv-app-019", name="julia.meyer", full_name="Julia Meyer", admin=True, last_logon="2026-10-02")),
    9: lambda c: (_fix(c, "R001", "new-api-17", "register", INFRA, environment="production", application="Customer Portal", owner_email="elena.petrova@example.com"), _fix(c, "R023", "srv-app-011", "protect", INFRA)),
    8: lambda c: estate.set_outage(c, PEOPLE["analyst"], "virtualisation", "partial"),
    7: lambda c: (estate.set_outage(c, PEOPLE["analyst"], "virtualisation", None), _certificate(c, "phy-db-02", 19), _telnet(c, "srv-app-027")),
    6: lambda c: (_fix(c, "R017", "gone-pay-92", "cleanup", INFRA), _fix(c, "R027", "dup-rec-95", "merge", INFRA), _fix(c, "R023", "gap-bac-02", "protect", INFRA), _disk(c, "phy-db-03", 91.4), _disk(c, "srv-app-008", 92.7)),
    5: lambda c: (_fix(c, "R003", "shop-old-03", "decommission", *BOTH), _done(c, "R042", "no-upd-10"), _account(c, "srv-app-036", name="svc_reports", kind="service", last_logon="2026-12-20")),
    4: lambda c: (_accept(c, "R041", "no-boot-09", 60, "The application may only stop during the quarterly window."), _certificate(c, "srv-app-012", 26), _fix(c, "R024", "new-api-17", "protect", INFRA), _fix(c, "R023", "new-api-17", "protect", INFRA)),
    3: lambda c: (_new_server(c, "tmp-report-18"), _disk(c, "phy-db-03", 94.6), _fix(c, "R021", "new-api-17", "protect", INFRA), _fix(c, "R022", "new-api-17", "protect", INFRA)),
    2: lambda c: (_silent(c, "backup", "srv-app-023", 6), _certificate(c, "srv-app-044", 5)),
    1: lambda c: (_disk(c, "phy-db-03", 97.2), _fix(c, "R035", "port-open-04", "repair"), _fix(c, "R003", "hr-old-02", "decommission", INFRA)),
}


def reset(actor):
    """The sample estate from its beginning. Returns the result of the last check."""
    days = settings().demo_history_days
    with db.write() as c:
        estate.reset_demo(c, actor, days)
    result = pipeline.run_check(actor, "reset")
    for left in range(days, 0, -1):
        with db.write() as c:
            if left in EVENTS:
                EVENTS[left](c)
            pipeline.next_day(c)
        result = pipeline.run_check("Platform", "history")
    return result
