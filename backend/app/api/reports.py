"""Read-only views across the whole estate: compliance, decommissions, CMDB corrections, search and the list of checks."""
from datetime import date, timedelta

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import String, case, cast, func, select

from ..connectors.schema import OBSERVED, SOURCES, to_csv
from ..core import audit, db
from ..core.clock import today
from ..core.config import policy
from ..services import insight, pipeline, remediation
from ..services.rules import AREA, AREAS, CATALOGUE
from .common import contains, me, rate, within
from .needs import APART, NEEDS

router = APIRouter(prefix="/api")
OPEN = pipeline.OPEN
F, A = db.finding.c, db.asset.c


def grouped(c, column, *where):
    return dict(c.execute(select(column, func.count()).where(*where).group_by(column)).all())


@router.get("/applications")
def applications(who=Depends(me)):
    """Every application that runs on a known server, with its business service and its owner."""
    with db.read() as c:
        whole = insight.within(db.get_setting(c, "insights") or {}, who["scope"])
    return dict(rows=[{k: a.get(k) for k in ("application", "service", "owner", "servers", "healthy", "attention", "risk", "chained", "status")} for a in whole.get("applications") or []])


@router.get("/compliance")
def compliance(who=Depends(me)):
    """Asset health and lifecycle compliance: by link, application, service, environment, team and time."""
    with db.read() as c:
        day = today(c)
        whole = db.get_setting(c, "insights")
        if not whole:
            return dict(ready=False)
        whole, mine = insight.within(whole, who["scope"]), within(who, F.company)
        env = {}
        for name, health, n in c.execute(select(A.environment, A.health, func.count()).where(A.active.is_(True), A.stage.in_(("in_service", "unregistered", "requested")), *within(who, A.company)).group_by(A.environment, A.health)):
            env.setdefault(name, {})[health] = n
        areas = {a: dict(area=a, open=0, overdue=0, Critical=0, High=0, Medium=0, Low=0) for a in AREAS}
        teams = {}
        for rule, owner, severity, due, n in c.execute(select(F.rule_id, F.owner, F.severity, F.due_at, func.count())
                                                       .where(F.status.in_(OPEN), *mine).group_by(F.rule_id, F.owner, F.severity, F.due_at)):
            for g in (areas[AREA[rule]], teams.setdefault(owner, dict(owner=owner, open=0, overdue=0, Critical=0, High=0, Medium=0, Low=0))):
                g["open"] += n
                g[severity] += n
                g["overdue"] += n if due < day.isoformat() else 0
        closed = c.execute(select(F.opened_at, F.due_at, F.resolved_at).where(F.status == "Resolved", F.resolved_at >= (day - timedelta(days=90)).isoformat(), *mine)).all()
        days = [(date.fromisoformat(r) - date.fromisoformat(o)).days for o, _, r in closed]
        last = db.one(c, select(db.run).where(db.run.c.status == "done").order_by(db.run.c.id.desc()).limit(1))
    services = {}
    for a in whole["applications"]:
        g = services.setdefault(a["service"] or "Not known", dict(service=a["service"] or "Not known", applications=0, servers=0, healthy=0, attention=0, risk=0, chained=0))
        g["applications"] += 1
        for k in ("servers", "healthy", "attention", "risk", "chained"):
            g[k] += a[k]
    return dict(ready=True, whole=whole, environments=[dict(environment=k, **v) for k, v in sorted(env.items(), key=lambda x: str(x[0]))], areas=list(areas.values()),
                teams=sorted(teams.values(), key=lambda t: (-t["overdue"], -t["open"], t["owner"])), services=sorted(services.values(), key=lambda g: (-g["risk"], -g["servers"], g["service"])),
                resolved=len(closed), in_time=sum(1 for _, due, r in closed if r <= due), average_days=round(sum(days) / len(days), 1) if days else None,
                kpis=insight.share(last["summary"]["kpis"], last["summary"].get("companies"), who["scope"]), checked=last["finished_at"], links=insight.LINKS, stages=insight.STAGES)


@router.get("/compliance.csv")
def compliance_csv(who=Depends(me)):
    with db.write() as c:
        rows = insight.within(db.get_setting(c, "insights") or {}, who["scope"]).get("applications", [])
        audit.record(c, who["username"], "compliance.exported", rows=len(rows))
    cols = ["application", "service", "owner", "status", "servers", "production", "healthy", "attention", "risk", "chained"]
    return Response(to_csv(cols, rows), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="compliance-by-application.csv"'})


@router.get("/decommissions")
def decommissions(stage: str = "", page: int = Query(1, ge=1), who=Depends(me)):
    """Every server on its way out, how far it is, and what still blocks it."""
    leaving = [s for s in insight.RETIRING if s in stage.split(",")] or list(insight.RETIRING)
    order = {s: i for i, s in enumerate(("retired_running", "requested", "cleanup", "proving", "complete"))}
    with db.read() as c:
        day = today(c).isoformat()
        stages = grouped(c, A.stage, A.active.is_(True), *within(who, A.company))
        s = select(db.asset).where(A.active.is_(True), A.stage.in_(leaving), *within(who, A.company))
        total = sum(n for k, n in stages.items() if k in leaving)
        rows = db.rows(c, s.order_by(case(order, value=A.stage), A.hostname, A.id).limit(50).offset((page - 1) * 50))
        found = {}
        for x in db.rows(c, select(F.id, F.asset_id, F.rule_id, F.title, F.severity, F.owner, F.due_at).where(F.asset_id.in_([r["id"] for r in rows]), F.status.in_(OPEN)).order_by(F.priority, F.score.desc())):
            found.setdefault(x["asset_id"], []).append(x)
        linked = {k for k, in c.execute(select(db.link.c.key).where(db.link.c.source == "decommissions"))}
        lost = [r for k, r in pipeline.load(c, db.snapshot, "decommissions").items() if k not in linked and r["status"] == "open"] if who["scope"] is None else []
        late = c.execute(select(func.count()).select_from(db.finding).where(F.rule_id == "R015", F.status.in_(OPEN), *within(who, F.company))).scalar()
        cost = rate(c)
    out = []
    for r in rows:
        rec, proof = r["view"]["records"], r["view"]["proof"]
        ask = max(rec.get("decommissions", []), key=lambda q: q["requested_on"], default=None)
        retired = max((x["retired_on"] or "" for x in rec.get("cmdb", [])), default="")
        begin = (ask or {}).get("requested_on") or retired or None
        out.append(dict(id=r["id"], hostname=r["hostname"], stage=r["stage"], request=ask, retired_on=retired or None, owner=r["view"]["owner"], application=r["application"],
                        days=(date.fromisoformat(day) - date.fromisoformat(begin)).days if begin else None, proof=proof,
                        done=sum(1 for p in proof or [] if p["ok"]), steps=len(proof or []), findings=found.get(r["id"], [])))
    return dict(rows=out, total=total, page=page, size=50, stages=stages, labels=insight.STAGES, order=list(order), unmatched=lost[:100], late=late, rate=cost)


def _corrections(c, who, limit=None, offset=0):
    where = (*within(who, F.company), F.rule_id.in_(remediation.CORRECTABLE), F.status.in_(OPEN), F.asset_id.is_not(None))
    total = c.execute(select(func.count()).select_from(db.finding).where(*where)).scalar()
    applications, people = pipeline.load(c, db.snapshot, "applications"), pipeline.load(c, db.snapshot, "people")
    s = select(db.finding.c.id, F.rule_id, F.title, F.severity, F.status, F.detail, A.id.label("asset"), A.hostname, A.view).join(db.asset, A.id == F.asset_id).where(*where).order_by(F.priority, F.score.desc(), F.id)
    out = []
    for r in c.execute(s.limit(limit).offset(offset) if limit else s):
        x = dict(rule_id=r.rule_id, detail=r.detail)
        for line in remediation.corrections(x, dict(id=r.asset, hostname=r.hostname, view=r.view), applications, people):
            out.append(dict(line, finding=r.id, server=r.hostname, asset=r.asset, reason=r.title, severity=r.severity, status=r.status))
    return out, total


@router.get("/corrections")
def corrections(page: int = Query(1, ge=1), who=Depends(me)):
    """What the CMDB team must change. The platform proposes; the CMDB stays the system of record."""
    with db.read() as c:
        rows, total = _corrections(c, who, 50, (page - 1) * 50)
    return dict(rows=rows, total=total, page=page, size=50)


@router.get("/corrections.csv")
def corrections_csv(who=Depends(me)):
    with db.write() as c:
        rows, _ = _corrections(c, who)
        audit.record(c, who["username"], "corrections.exported", rows=len(rows))
    cols = ["record", "server", "field", "now", "proposed", "note", "reason", "severity", "finding"]
    return Response(to_csv(cols, rows), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="cmdb-corrections.csv"'})


@router.get("/rules")
def rules(who=Depends(me)):
    """What the platform checks, which data each check needs, and whether that data can be trusted now."""
    with db.read() as c:
        states, open_ = pipeline.get_states(c), grouped(c, F.rule_id, F.status.in_(OPEN), *within(who, F.company))
        solved = grouped(c, F.rule_id, F.status == "Resolved", *within(who, F.company))
    out = []
    for r, (title, why) in CATALOGUE.items():
        need = NEEDS.get(r, ["cmdb"])
        seen = [s for s in OBSERVED if states[s]["status"] != "not_connected"]
        off = [s for s in need if states[s]["status"] == "not_connected"]
        doubt = [s for s in (*need, *(() if r in APART else seen)) if states[s]["status"] in ("unhealthy", "learning")]
        out.append(dict(rule=r, title=title, why=why, area=AREA[r], open=open_.get(r, 0), resolved=solved.get(r, 0), needs=[SOURCES[s]["label"] for s in (*need, *(() if r in APART else OBSERVED))],
                        status="off" if off else "paused" if doubt else "active", blocked=[SOURCES[s]["label"] for s in off or doubt]))
    return dict(rules=out, areas=list(AREAS), policy={k: policy()[k] for k in ("windows", "sla_days", "coverage")})


@router.get("/search")
def search(q: str = Query("", max_length=100), who=Depends(me)):
    """Servers by name, address, serial number, account, e-mail or application; findings by title; people and applications by name."""
    text = q.strip()
    if len(text) < 2:
        return dict(servers=[], findings=[], applications=[], people=[])
    with db.read() as c:
        where = contains(A.words, text)
        servers = [dict(id=r.id, hostname=r.hostname, company=r.company, stage=insight.STAGES.get(r.stage, ""), health=r.health, application=r.application)
                   for r in c.execute(select(A.id, A.hostname, A.stage, A.health, A.application, A.company).where(A.active.is_(True), where, *within(who, A.company)).order_by(contains(A.hostname, text).desc(), A.hostname).limit(8))]
        found = [dict(id=r.id, title=r.title, severity=r.severity, name=r.detail["name"]) for r in
                 c.execute(select(F.id, F.title, F.severity, F.detail).where(F.status.in_(OPEN), contains(F.title, text), *within(who, F.company)).order_by(F.priority, F.score.desc()).limit(6))]
        apps = [n for n in sorted(pipeline.load(c, db.snapshot, "applications")) if text.lower() in n.lower()][:5]
        P = db.snapshot.c
        people = [dict(email=r["email"], name=r["name"], active=r["active"], department=r.get("department")) for r, in c.execute(select(P.data).where(P.source == "people", contains(cast(P.data, String), text)).order_by(P.key).limit(40))
                  if text.lower() in f"{r['name']} {r['email']}".lower() and (not who["companies"] or r.get("company") in who["companies"])][:5]
    return dict(servers=servers, findings=found, applications=apps, people=people)
