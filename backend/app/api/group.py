"""For a group of companies: comparison, who may see what, the collectors, and search across the inside of all servers."""
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import case, distinct, func, select, update
from sqlalchemy.exc import IntegrityError

from ..connectors.schema import to_csv
from ..core import audit, db, security
from ..core.clock import today
from ..core.config import ROOT, policy
from ..core.errors import AppError, conflict, not_found
from ..services import insight, pipeline, scan
from .common import allow, contains, me, within

router = APIRouter(prefix="/api")
A, F, I, T = db.asset.c, db.finding.c, db.scan_item.c, db.scan_total.c
OPEN = pipeline.OPEN
admin = allow("admin", group=True)
group_analyst = allow("analyst", "admin", group=True)
SCRIPTS = {"windows": ("collect.ps1", "text/plain; charset=utf-8"), "linux": ("collect.py", "text/plain; charset=utf-8")}


@router.get("/companies")
def companies(who=Depends(me)):
    """One line for each company, so that the group can compare them."""
    with db.read() as c:
        day, whole = today(c).isoformat(), db.get_setting(c, "insights") or {}
        known = {r["company"]: r for r in pipeline.load(c, db.snapshot, "companies").values()}
        found = {}
        for name, severity, n, late in c.execute(select(F.company, F.severity, func.count(), func.sum(case((F.due_at < day, 1), else_=0))).where(F.status.in_(OPEN), F.company.is_not(None), *within(who, F.company)).group_by(F.company, F.severity)):
            g = found.setdefault(name, dict(open=0, overdue=0, Critical=0, High=0, Medium=0, Low=0))
            g[severity] += n
            g["open"] += n
            g["overdue"] += int(late or 0)
        sites = {}
        for name, site, n in c.execute(select(A.company, A.site, func.count()).where(A.active.is_(True), *within(who, A.company)).group_by(A.company, A.site).order_by(A.site)):
            sites.setdefault(name, []).append(dict(site=site or "Not known", servers=n))
        last = db.one(c, select(db.run).where(db.run.c.status == "done").order_by(db.run.c.id.desc()).limit(1))
    rows = []
    for name in sorted({*whole.get("companies", {}), *(known if who["scope"] is None else [n for n in known if n in who["scope"]])}):
        if who["scope"] is not None and name not in who["scope"]:
            continue
        part, entry = insight.within(whole, [name]), known.get(name, {})
        rows.append(dict(company=name, listed=bool(entry), region=entry.get("region"), country=entry.get("country"), contact=entry.get("contact_email"), servers=sum(s["servers"] for s in sites.get(name, [])), in_service=part.get("in_service", 0),
                         health=part.get("health", {}), kpis=insight.share(last["summary"]["kpis"], last["summary"].get("companies"), [name]) if last else {}, sites=sites.get(name, []),
                         **found.get(name, dict(open=0, overdue=0, Critical=0, High=0, Medium=0, Low=0))))
    return dict(rows=rows)


# ---------- the inside of all servers together
def _where(who, kind, name):
    s = select().select_from(db.scan_item.join(db.link, (db.link.c.source == "scan") & (db.link.c.key == I.scan_key)).join(db.asset, A.id == db.link.c.asset_id)).where(I.kind == kind, I.name == name, A.active.is_(True), *within(who, A.company))
    return s.add_columns(A.id, A.hostname, A.company, A.site, A.environment, I.more, I.flag).order_by(A.hostname, I.more)


@router.get("/inventory")
def inventory(kind: str = "software", q: str = Query("", max_length=100), page: int = Query(1, ge=1), who=Depends(me)):
    if kind not in scan.KINDS:
        raise not_found("That list")
    servers = func.sum(T.servers)
    where = [T.kind == kind, *within(who, T.company), *([contains(T.name, q)] if q.strip() else [])]
    s = select(T.name, servers.label("servers"), func.min(T.low).label("low"), func.max(T.high).label("high"), func.sum(T.flagged).label("flagged")).where(*where).group_by(T.name)
    with db.read() as c:
        total = c.execute(select(func.count(distinct(T.name))).where(*where)).scalar()
        rows = db.rows(c, s.order_by(servers.desc(), T.name).limit(50).offset((page - 1) * 50))
        scanned = c.execute(select(func.count(distinct(A.id))).select_from(db.asset.join(db.link, db.link.c.asset_id == A.id)).where(db.link.c.source == "scan", A.active.is_(True), *within(who, A.company))).scalar()
    ends = policy()["software_end_of_support"]
    for r in rows:
        if kind == "software":
            r["ends"] = next((e.isoformat() for k, e in ends.items() if k in f"{r['name']} {r['low'] or ''}".lower()), None)
    return dict(kinds=scan.KINDS, kind=kind, total=total, page=page, size=50, rows=rows, scanned=scanned)


@router.get("/inventory/servers")
def inventory_servers(kind: str, name: str = Query(max_length=250), page: int = Query(1, ge=1), who=Depends(me)):
    s = _where(who, kind, name)
    with db.read() as c:
        total = c.execute(select(func.count()).select_from(s.subquery())).scalar()
        rows = db.rows(c, s.limit(50).offset((page - 1) * 50))
    return dict(total=total, page=page, size=50, rows=rows)


@router.get("/inventory.csv")
def inventory_csv(kind: str = "software", name: str = Query("", max_length=250), who=Depends(me)):
    with db.write() as c:
        rows = db.rows(c, _where(who, kind, name)) if name else db.rows(c, select(T.name, func.sum(T.servers).label("servers")).where(T.kind == kind, *within(who, T.company)).group_by(T.name).order_by(T.name))
        audit.record(c, who["username"], "inventory.exported", kind=kind, name=name or None, rows=len(rows))
    return Response(to_csv(["hostname", "company", "site", "environment", "more"] if name else ["name", "servers"], rows), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{kind if kind in scan.KINDS else "list"}.csv"'})


# ---------- people who use the platform
class User(BaseModel):
    username: str = Field(min_length=1, max_length=80, pattern=r"^[^\s/\\]+$")
    name: str = Field(min_length=1, max_length=120)
    role: str = Field(max_length=30)
    companies: list[str] = Field([], max_length=500)
    password: str | None = Field(None, max_length=200)
    active: bool = True


@router.get("/users")
def users(who=Depends(admin)):
    u = db.user.c
    with db.read() as c:
        rows = db.rows(c, select(u.username, u.name, u.role, u.companies, u.active, u.locked_until).order_by(u.username))
        last = dict(c.execute(select(db.audit.c.actor, func.max(db.audit.c.at)).where(db.audit.c.action == "sign_in").group_by(db.audit.c.actor)).all())
        names = {n for n, in c.execute(select(A.company).where(A.company.is_not(None)).distinct())} | {r["company"] for r in pipeline.load(c, db.snapshot, "companies").values()}
    for r in rows:
        r.update(companies=r["companies"] or [], locked=(r.pop("locked_until") or "") > db.now(), last_sign_in=last.get(r["username"]))
    return dict(rows=rows, roles=security.ROLES, companies=sorted(names))


@router.post("/users")
def save_user(body: User, who=Depends(admin)):
    name = body.username.strip().lower()
    if name == who["username"] and (not body.active or body.role != "admin" or body.companies):
        raise conflict("You cannot take away your own access. Ask another administrator.")
    with db.write() as c:
        security.save_user(c, name, body.name, body.role, body.password or None, body.companies, body.active, actor=who["username"])
    return {}


# ---------- collectors
class Key(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    company: str = Field("", max_length=250)


class Scan(BaseModel):
    scan: dict[str, Any]
    company: str = Field("", max_length=250)


@router.get("/collectors")
def collectors(who=Depends(admin)):
    k = db.collector.c
    with db.read() as c:
        keys = db.rows(c, select(k.id, k.name, k.company, k.created_by, k.created_at, k.last_used_at, k.active).order_by(k.active.desc(), k.id.desc()))
        limit = (today(c) - timedelta(days=policy()["windows"]["scan_fresh"])).isoformat()
        rows = [r for r in pipeline.load(c, db.source_row, "scan").values()]
        latest = db.rows(c, select(db.scan_detail.c.scan_key, db.scan_detail.c.received_at).order_by(db.scan_detail.c.received_at.desc()).limit(10))
        moves = db.rows(c, select(db.scan_change.c.scan_key, db.scan_change.c.at, db.scan_change.c.area, db.scan_change.c.text).order_by(db.scan_change.c.id.desc()).limit(20))
        names = [n for n, in c.execute(select(A.company).where(A.active.is_(True), A.company.is_not(None)).distinct().order_by(A.company))]
        missing = db.rows(c, select(A.id, A.hostname, A.company).where(A.active.is_(True), A.stage.in_(("in_service", "unregistered", "requested")), A.id.not_in(select(db.link.c.asset_id).where(db.link.c.source == "scan"))).order_by(A.hostname).limit(50))
        last = db.one(c, select(db.run).where(db.run.c.status == "done").order_by(db.run.c.id.desc()).limit(1))
    host = {r["scan_id"]: r["hostname"] for r in rows}
    for x in (*latest, *moves):
        x["hostname"] = host.get(x["scan_key"], x["scan_key"])
    return dict(keys=keys, companies=names, scanned=len(rows), late=sum(1 for r in rows if (r["last_seen"] or "") < limit), coverage=last["summary"]["kpis"].get("scanned") if last else None, latest=latest, changes=moves, missing=missing)


@router.post("/collectors")
def create_key(body: Key, who=Depends(admin)):
    with db.write() as c:
        return dict(key=scan.create_key(c, who, body.name.strip(), body.company.strip()))


@router.post("/collectors/{key_id}/stop")
def stop_key(key_id: int, who=Depends(admin)):
    with db.write() as c:
        scan.stop_key(c, who, key_id)
    return {}


@router.get("/collectors/script/{system}")
def script(system: str, who=Depends(me)):
    if system not in SCRIPTS:
        raise not_found("That script")
    name, kind = SCRIPTS[system]
    return Response((ROOT / "collector" / name).read_bytes(), media_type=kind, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.post("/scans")
def upload_scan(body: Scan, who=Depends(group_analyst)):
    """A scan file, for servers that cannot reach the platform."""
    with db.write() as c:
        r = scan.receive(c, body.scan, body.company.strip() or None)
        audit.record(c, who["username"], "scan.uploaded", server=r["server"])
    return r


@router.post("/collect")
def collect(request: Request, body: dict[str, Any]):
    """Collectors send their scan here. They have a key, not a user: it can add scans and nothing else."""
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    try:
        with db.write() as c:
            key = scan.key_for(c, token.strip()) if scheme.lower() == "bearer" else None
            if not key:
                raise AppError("The collector key is not valid or was stopped.", 401, "bad_key")
            r = scan.receive(c, body, key["company"])
            if (key["last_used_at"] or "")[:16] != db.now()[:16]:   # once a minute is enough, also with thousands of servers
                c.execute(update(db.collector).where(db.collector.c.id == key["id"]).values(last_used_at=db.now()))
    except IntegrityError:
        raise conflict("A scan of this server is being stored right now.") from None
    return r
