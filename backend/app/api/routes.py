"""The HTTP interface. Every route needs a signed-in user; changes also need a role and the X-Requested-With header."""
from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import String, and_, case, cast, func, or_, select

from ..connectors.schema import SOURCES, to_csv
from ..core import audit, db, security
from ..core.clock import today
from ..core.config import feeds, policy, settings
from ..core.errors import forbidden, not_found
from ..services import estate, indicators, insight, patterns, pipeline, profile, remediation, story
from ..services.rules import AREA, AREAS, CATALOGUE
from .common import COOKIE, allow, contains, me, own, rate, whole_group, within
from .needs import NEEDS

router = APIRouter(prefix="/api")
OPEN = pipeline.OPEN


analyst = allow("analyst", "admin")
approver = allow("infra_approver", "app_approver")
worker = allow("analyst", "admin", "infra_approver", "app_approver")
admin = allow("admin", group=True)
group_analyst = allow("analyst", "admin", group=True)
group_worker = allow("analyst", "admin", "infra_approver", "app_approver", group=True)


class SignIn(BaseModel):
    username: str = Field(max_length=80)
    password: str = Field(max_length=200)


class Upload(BaseModel):
    content: str
    skip_bad: bool = False


class Row(BaseModel):
    key: str | None = Field(None, max_length=200)
    values: dict[str, str | bool | None]


class RowKey(BaseModel):
    key: str = Field(max_length=200)


class Outage(BaseModel):
    outage: Literal["failed", "partial"] | None


class Fix(BaseModel):
    option: str = Field(max_length=40)
    values: dict[str, str] = {}
    comment: str = Field("", max_length=1000)


class Decision(BaseModel):
    approve: bool
    comment: str = Field("", max_length=500)


class Aside(BaseModel):
    kind: Literal["accept", "false_alarm"]
    reason: str = Field(max_length=500)
    until: str = Field("", max_length=10)


class Match(BaseModel):
    asset_id: int | None


class Days(BaseModel):
    days: int = Field(ge=1, le=30)


class Rate(BaseModel):
    annual_cost: float = Field(ge=0, le=10_000_000)
    currency: str = Field(pattern="^[A-Z]{3}$")


@router.post("/sign-in")
def sign_in(body: SignIn, request: Request, response: Response):
    if request.headers.get("x-requested-with") != "asset-manager":
        raise forbidden("The request did not come from the application.")
    token = security.sign_in(body.username, body.password)
    response.set_cookie(COOKIE, token, httponly=True, secure=settings().secure_cookies, samesite="strict",
                        max_age=settings().session_hours * 3600, path="/")
    return security.user_for(token)


@router.post("/sign-out")
def sign_out(request: Request, response: Response, who=Depends(me)):
    security.sign_out(request.cookies.get(COOKIE))
    response.delete_cookie(COOKIE, path="/")
    return {}


@router.get("/session")
def session(who=Depends(me)):
    f, a = db.finding.c, db.asset.c
    mine, theirs = within(who, f.company), within(who, a.company)
    count = lambda table, *where: select(func.count()).select_from(table).where(*where)
    with db.read() as c:
        names = [n for n, in c.execute(select(a.company).where(a.active.is_(True), a.company.is_not(None), *([a.company.in_(who["companies"])] if who["companies"] else [])).distinct().order_by(a.company))]
        return dict(user=who, companies=names, role_about=security.ROLES[who["role"]], mode=settings().data_mode, today=today(c).isoformat(),
                    waiting=c.execute(count(db.plan.join(db.finding, f.id == db.plan.c.finding_id), db.plan.c.status == "waiting", *mine)).scalar(),
                    reviews=len(open_matches(c, who)), open=c.execute(count(db.finding, f.status.in_(OPEN), *mine)).scalar(),
                    leaving=c.execute(count(db.asset, a.active.is_(True), a.stage.in_(insight.RETIRING), a.stage != "complete", *theirs)).scalar(),
                    corrections=c.execute(count(db.finding, f.rule_id.in_(remediation.CORRECTABLE), f.status.in_(OPEN), *mine)).scalar(),
                    servers=c.execute(count(db.asset, a.active.is_(True), *theirs)).scalar(),
                    trouble=[SOURCES[s]["label"] for s, st in pipeline.get_states(c).items() if st["status"] == "unhealthy"])


Many = Annotated[list[str], Query(max_length=60)]   # a filter that may be given several times

LIST = [db.finding.c[k] for k in ("id", "rule_id", "asset_id", "title", "severity", "priority", "score", "status", "owner", "opened_at", "due_at", "resolved_at", "company")]


def listing(rows, day):
    for r in rows:
        detail = r.pop("detail")
        r["name"], r["cause"] = detail["name"], detail.get("cause", "")
        r["area"] = AREA[r["rule_id"]]
        r["overdue"] = r["status"] in OPEN and r["due_at"] < day
    return rows


@router.get("/overview")
def overview(who=Depends(me)):
    f = db.finding.c
    mine = within(who, f.company)
    with db.read() as c:
        day = today(c).isoformat()
        runs = db.rows(c, select(db.run).where(db.run.c.status == "done").order_by(db.run.c.id.desc()).limit(60))
        last_any = db.one(c, select(db.run).order_by(db.run.c.id.desc()).limit(1))
        grid = {}
        for sev, pri, n in c.execute(select(f.severity, f.priority, func.count()).where(f.status.in_(OPEN), *mine).group_by(f.severity, f.priority)):
            grid.setdefault(sev, {})[pri] = n
        overdue = c.execute(select(func.count()).select_from(db.finding).where(f.status.in_(OPEN), f.due_at < day, *mine)).scalar()
        whole = insight.within(db.get_setting(c, "insights") or {}, who["scope"])
        by_rule = [dict(rule=r, area=AREA[r], title=CATALOGUE[r][0], count=n) for r, n in
                   c.execute(select(f.rule_id, func.count()).where(f.status.in_(OPEN), *mine).group_by(f.rule_id).order_by(func.count().desc(), f.rule_id))]
        top = listing(db.rows(c, select(*LIST, f.detail).where(f.status.in_(OPEN), *mine).order_by(f.priority, f.score.desc(), f.id).limit(6)), day)
        zombies = c.execute(select(func.count()).select_from(db.finding).where(f.rule_id == "R003", f.status.in_(OPEN), *mine)).scalar()
        removed = 0
        for r in c.execute(select(db.asset.c.view).join(db.finding, f.asset_id == db.asset.c.id).where(f.rule_id == "R003", f.status == "Resolved", *mine)):
            removed += bool(r.view and not r.view["facts"]["running"] and r.view["facts"]["cmdb_retired"])
        resolved = c.execute(select(func.count()).select_from(db.finding).where(f.status == "Resolved", *mine)).scalar()
        cost = rate(c)
        first = db.one(c, select(db.run).where(db.run.c.status == "done").order_by(db.run.c.id).limit(1))
        states = pipeline.get_states(c)
        home = None
        if runs and whole.get("links"):
            stored = (db.get_setting(c, "insights") or {}).get("companies", {})
            parts = {k: p.get("checks", {}) for k, p in stored.items() if who["scope"] is None or k in who["scope"]}
            home = indicators.build(c, who, today(c), cost, whole, parts, runs, within, indicators.blocked_rules(states, NEEDS))
            alerts = listing(db.rows(c, select(*LIST, f.detail).where(f.status.in_(OPEN), f.severity.in_(("Critical", "High")), *mine).order_by(f.severity, f.priority, f.score.desc(), f.id).limit(12)), day)
            home["alerts"] = dict(total=c.execute(select(func.count()).select_from(db.finding).where(f.status.in_(OPEN), f.severity.in_(("Critical", "High")), *mine)).scalar(), rows=alerts)
            home["solved"] = [dict(id=r["id"], title=r["title"], name=r["detail"]["name"], resolved_at=r["resolved_at"]) for r in
                              db.rows(c, select(f.id, f.title, f.detail, f.resolved_at).where(f.status == "Resolved", *mine).order_by(f.resolved_at.desc(), f.id.desc()).limit(5))]
            home["insights"] = [{k: x[k] for k in ("id", "title", "summary", "star", "major")} for x in patterns.build(c, who, today(c), cost, whole, within)["rows"]]
    last = runs[0] if runs else None
    figures = lambda r: insight.share(r["summary"]["kpis"], r["summary"].get("companies"), who["scope"])
    trend = [dict(as_of=r["as_of"], id=r["id"], **{k: v and v["value"] for k, v in figures(r).items()}) for r in reversed(runs)]
    first = figures(first) if first else None
    if last:
        known = last["summary"]
        last["summary"] = dict({k: known.get(k) for k in ("records", "excluded", "servers", "reviews", "rules", "opened", "reopened", "resolved")} if who["scope"] is None else {}, kpis=figures(last))
    return dict(insights={k: whole.get(k) for k in ("links", "in_service", "complete", "stages", "health", "systems")}, stages=insight.STAGES, overdue=overdue, last=last, failed=bool(last_any and last_any["status"] == "failed"), severity=grid, by_rule=by_rule, top=top,
                home=home, trend=trend, first=first, resolved=resolved, unused_servers=zombies, removed_servers=removed, rate=cost,
                sources=[dict(source=s, label=SOURCES[s]["label"], status=st["status"], message=st.get("message", ""), count=st.get("count")) for s, st in states.items()])


@router.get("/insights")
def insights(who=Depends(me)):
    """Patterns across all open findings."""
    with db.read() as c:
        stored = db.get_setting(c, "insights") or {}
        if not stored:
            return dict(rows=[])
        return patterns.build(c, who, today(c), rate(c), dict(insight.within(stored, who["scope"]), parts=stored.get("companies", {}) if who["scope"] is None else {}), within)


@router.post("/rate")
def set_rate(body: Rate, who=Depends(admin)):
    with db.write() as c:
        db.set_setting(c, "rate", dict(annual_cost=body.annual_cost, currency=body.currency, example=False))
        audit.record(c, who["username"], "rate.changed", annual_cost=body.annual_cost, currency=body.currency)
    return {}


@router.post("/check")
def check(who=Depends(group_worker)):
    return pipeline.run_check(who["username"])


@router.post("/demo/reset")
def reset(who=Depends(group_worker)):
    estate.demo_only()
    return story.reset(who["username"])


@router.post("/demo/advance")
def advance(body: Days, who=Depends(group_worker)):
    """Move the demonstration clock forward, with one normal check on each day."""
    estate.demo_only()
    result = None
    pipeline.catch_up()
    for _ in range(body.days):
        with db.write() as c:
            pipeline.next_day(c)
        result = pipeline.run_check(who["username"], "next day")
    with db.write() as c:
        audit.record(c, who["username"], "demo.clock_moved", days=body.days)
    return result


@router.get("/sources")
def sources(who=Depends(whole_group)):
    with db.read() as c:
        states = pipeline.get_states(c)
    return [dict(source=s, label=spec["label"], about=spec["about"], role=spec["role"], key=spec["key"], live=s in feeds(),
                 fields=[dict(name=n, type=k, required=r) for n, (k, r, _) in spec["fields"].items()],
                 **{k: states[s].get(k) for k in ("status", "message", "count", "outage", "last_ok", "read_at")}) for s, spec in SOURCES.items()]


@router.get("/sources/{source}/rows")
def source_rows(source: str, q: str = Query("", max_length=100), page: int = Query(1, ge=1), who=Depends(whole_group)):
    estate.known(source)
    t = db.snapshot if source in feeds() else db.source_row
    with db.read() as c:
        rows = pipeline.load(c, t, source)
    needle = q.strip().lower()
    items = [r for r in rows.values() if not needle or any(needle in str(v).lower() for v in r.values() if v is not None)]
    return dict(total=len(items), page=page, size=50, rows=[{k: r.get(k) for k in SOURCES[source]["fields"]} for r in items[(page - 1) * 50: page * 50]])


@router.get("/sources/{source}/csv")
def source_csv(source: str, template: bool = False, who=Depends(whole_group)):
    estate.known(source)
    with db.write() as c:
        rows = {} if template else pipeline.load(c, db.snapshot if source in feeds() else db.source_row, source)
        audit.record(c, who["username"], "source.exported", source=source, rows=len(rows))
    return Response(to_csv(list(SOURCES[source]["fields"]), rows.values()), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{source}{"-template" if template else ""}.csv"'})


@router.post("/sources/{source}/upload")
def upload(source: str, body: Upload, who=Depends(group_analyst)):
    with db.write() as c:
        return estate.upload(c, who, source, body.content, body.skip_bad)


@router.post("/sources/{source}/row")
def save_row(source: str, body: Row, who=Depends(group_analyst)):
    with db.write() as c:
        return estate.save_row(c, who, source, body.key, body.values)


@router.post("/sources/{source}/remove")
def remove_row(source: str, body: RowKey, who=Depends(group_analyst)):
    with db.write() as c:
        estate.delete_row(c, who, source, body.key)
    return {}


@router.post("/sources/{source}/outage")
def outage(source: str, body: Outage, who=Depends(group_analyst)):
    with db.write() as c:
        estate.set_outage(c, who, source, body.outage)
    return {}


@router.post("/sources/{source}/accept")
def accept(source: str, who=Depends(admin)):
    with db.write() as c:
        estate.accept_baseline(c, who, source)
    return {}


RANK = case({"Critical": 0, "High": 1, "Medium": 2, "Low": 3}, value=db.finding.c.severity)
SORT_FINDINGS = {"title": db.finding.c.title, "severity": RANK, "priority": db.finding.c.priority, "status": db.finding.c.status, "owner": db.finding.c.owner, "due": db.finding.c.due_at}
SORT_SERVERS = {k: db.asset.c[k] for k in ("hostname", "company", "application", "environment", "stage", "health", "site", "os", "kind")}


def ordered(columns, sort, down, *then):
    """The chosen column first; an unknown name simply gives the normal order."""
    c = columns.get(sort)
    return then if c is None else ((c.desc() if down else c.asc()), *then)


SORT = (db.finding.c.priority, db.finding.c.score.desc(), db.finding.c.id)


def select_findings(who, status, severity, rule, q, area=()):
    f = db.finding.c
    s = select(*LIST, f.detail).where(*within(who, f.company))
    if status == "open":
        s = s.where(f.status.in_(OPEN))
    elif status != "all":
        s = s.where(f.status == status)
    if severity:
        s = s.where(f.severity.in_(severity))
    if rule:
        s = s.where(f.rule_id.in_(rule))
    if area:
        s = s.where(f.rule_id.in_([r for a in area for r in AREAS.get(a, ())]))
    if q.strip():
        s = s.outerjoin(db.asset, db.asset.c.id == f.asset_id).where(or_(
            contains(f.title, q), contains(f.owner, q), contains(db.asset.c.hostname, q), contains(db.asset.c.application, q), contains(f.company, q),
            and_(f.asset_id.is_(None), contains(cast(f.detail, String), q))))
    return s


@router.get("/findings")
def findings(status: str = "open", severity: Many = (), rule: Many = (), area: Many = (), q: str = Query("", max_length=100), sort: str = "", down: bool = False,
             page: int = Query(1, ge=1), size: int = Query(50, ge=5, le=200), who=Depends(me)):
    s = select_findings(who, status, severity, rule, q, area)
    with db.read() as c:
        total = c.execute(select(func.count()).select_from(s.subquery())).scalar()
        rows = listing(db.rows(c, s.order_by(*ordered(SORT_FINDINGS, sort, down, *SORT)).limit(size).offset((page - 1) * size)), today(c).isoformat())
        used = [r for r, in c.execute(select(db.finding.c.rule_id).where(*within(who, db.finding.c.company)).distinct().order_by(db.finding.c.rule_id))]
    return dict(total=total, page=page, size=size, rows=rows, rules=[dict(id=r, title=CATALOGUE[r][0]) for r in used], areas=list(AREAS))


@router.get("/findings.csv")
def findings_csv(status: str = "open", severity: Many = (), rule: Many = (), area: Many = (), q: str = Query("", max_length=100), who=Depends(me)):
    with db.write() as c:
        rows = listing(db.rows(c, select_findings(who, status, severity, rule, q, area).order_by(*SORT)), today(c).isoformat())
        audit.record(c, who["username"], "findings.exported", rows=len(rows))
    cols = ["id", "rule_id", "title", "name", "company", "severity", "priority", "score", "status", "owner", "opened_at", "due_at", "overdue", "resolved_at", "cause"]
    return Response(to_csv(cols, rows), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="findings.csv"'})


@router.get("/findings/{finding_id}")
def one_finding(finding_id: int, who=Depends(me)):
    with db.read() as c:
        x = own(who, db.one(c, select(db.finding).where(db.finding.c.id == finding_id)), "That finding")
        a = db.one(c, select(db.asset).where(db.asset.c.id == x["asset_id"])) if x["asset_id"] else None
        day = today(c)
        plans = db.rows(c, select(db.plan).where(db.plan.c.finding_id == finding_id).order_by(db.plan.c.id.desc()))
        applications = pipeline.load(c, db.snapshot, "applications")
        x.update(name=x["detail"]["name"], overdue=x["status"] in OPEN and x["due_at"] < day.isoformat(),
                 days_left=(date.fromisoformat(x["due_at"]) - day).days, about=CATALOGUE[x["rule_id"]][1], asset=a, plans=plans,
                 options=remediation.options(x, a) if x["status"] in remediation.CAN_PLAN else [], weights=policy()["risk_weights"],
                 events=db.rows(c, select(db.finding_event).where(db.finding_event.c.finding_id == finding_id).order_by(db.finding_event.c.id.desc()).limit(100)),
                 people=sorted((p["email"], p["name"]) for p in pipeline.load(c, db.snapshot, "people").values() if p["active"] and (not who["companies"] or p["company"] in (None, *who["companies"]))),
                 applications=sorted(k for k, r in applications.items() if r.get("status") != "retired"), services=remediation.services(applications), companies=sorted(r["company"] for r in pipeline.load(c, db.snapshot, "companies").values() if not who["companies"] or r["company"] in who["companies"]), area=AREA[x["rule_id"]])
    return x


@router.post("/findings/{finding_id}/fix")
def fix(finding_id: int, body: Fix, who=Depends(analyst)):
    with db.write() as c:
        remediation.propose(c, who, finding_id, body.option, body.values, body.comment)
    return {}


@router.post("/findings/{finding_id}/done")
def done(finding_id: int, who=Depends(worker)):
    with db.write() as c:
        remediation.report_done(c, who, finding_id)
    return {}


@router.post("/findings/{finding_id}/aside")
def aside(finding_id: int, body: Aside, who=Depends(worker)):
    with db.write() as c:
        remediation.set_aside(c, who, finding_id, body.kind, body.reason, body.until)
    return {}


@router.post("/findings/{finding_id}/reopen")
def reopen(finding_id: int, who=Depends(worker)):
    with db.write() as c:
        remediation.reopen(c, who, finding_id)
    return {}


@router.post("/findings/{finding_id}/release")
def release(finding_id: int, who=Depends(analyst)):
    with db.write() as c:
        remediation.release(c, who, finding_id)
    return {}


@router.get("/approvals")
def approvals(who=Depends(me)):
    f, p = db.finding.c, db.plan.c
    with db.read() as c:
        rows = db.rows(c, select(db.plan, f.title.label("finding"), f.severity, f.priority, f.detail)
                       .join(db.finding, f.id == p.finding_id).where(*within(who, f.company)).order_by((p.status == "waiting").desc(), p.id.desc()).limit(100))
        names = dict(c.execute(select(db.user.c.username, db.user.c.name)).all())
    for r in rows:
        r["name"] = r.pop("detail")["name"]
        r["requester"] = names.get(r["requested_by"], r["requested_by"])
        r["can_decide"] = r["status"] == "waiting" and who["role"] in r["needs"] and who["username"] != r["requested_by"] \
            and who["role"] not in {a["role"] for a in r["approvals"]}
    return rows


@router.post("/approvals/{plan_id}")
def decide(plan_id: int, body: Decision, who=Depends(approver)):
    with db.write() as c:
        result = remediation.decide(c, who, plan_id, body.approve, body.comment)
    if result == "own_request":   # raised after the attempt has been saved in the audit log
        raise forbidden("You cannot approve your own request.")
    if result == "done":
        pipeline.run_check(who["username"], "after a fix")
    return dict(status=result)


def open_matches(c, who):
    """Questions about servers inside the companies this person sees."""
    out = db.rows(c, select(db.review).where(db.review.c.status == "open").order_by(db.review.c.id))
    if who["scope"] is None or not out:
        return out
    company = dict(c.execute(select(db.asset.c.id, db.asset.c.company).where(db.asset.c.id.in_({i for r in out for i in r["candidates"]}))).all())
    return [r for r in out if any(company.get(i) in who["scope"] for i in r["candidates"]) and (not who["companies"] or all(company.get(i) in who["companies"] for i in r["candidates"]))]


@router.get("/matches")
def matches(who=Depends(me)):
    with db.read() as c:
        out = open_matches(c, who)[:200]
        for r in out:
            r["label"] = SOURCES[r["source"]]["label"]
            r["record"] = (db.one(c, select(db.snapshot.c.data).where(db.snapshot.c.source == r["source"], db.snapshot.c.key == r["key"])) or {}).get("data")
            r["servers"] = [dict(id=a["id"], hostname=a["hostname"], facts=a["view"]["facts"], records=a["view"]["records"])
                            for a in db.rows(c, select(db.asset).where(db.asset.c.id.in_(r["candidates"])))]
    return out


@router.post("/matches/{review_id}")
def decide_match(review_id: int, body: Match, who=Depends(analyst)):
    with db.write() as c:
        if review_id not in {r["id"] for r in open_matches(c, who)}:
            raise not_found("That question")
        remediation.decide_match(c, who, review_id, body.asset_id)
    result = pipeline.run_check(who["username"], "after a match")
    return result if not who["companies"] else {k: result[k] for k in ("records", "ms", "opened", "reopened", "resolved", "clearing")}


FACETS = ("company", "country", "site", "environment", "os", "kind", "health", "stage", "application")


class ServerFilter:
    """The filters of the inventory. Several values of one filter mean "one of these"."""

    def __init__(self, q: str = Query("", max_length=100), firm: Many = (), country: Many = (), site: Many = (), environment: Many = (), os: Many = (), kind: Many = (),
                 health: Many = (), stage: Many = (), application: Many = (), unlinked: bool = False):
        self.q, self.unlinked = q, unlinked
        self.values = dict(company=firm, country=country, site=site, environment=environment, os=os, kind=kind, health=health, stage=stage, application=application)

    def where(self, who, without=None):
        a = db.asset.c
        out = [a.active.is_(True), *within(who, a.company)]
        if self.q.strip():
            out.append(or_(contains(a.words, self.q), contains(a.application, self.q)))
        if self.unlinked:
            out.append(a.application.is_(None))
        return out + [a[k].in_(v) for k, v in self.values.items() if v and k != without]


def machine(r, names):
    """One line of the inventory: what the sources say about this server, the CMDB first."""
    v, rec = r["view"], r["view"]["records"]
    rows = [x for s in ("cmdb", "scan", "virtualisation", "cloud") for x in rec.get(s, [])]
    first = lambda key: next((x[key] for x in rows if x.get(key)), None)
    host = next(((s, x) for s in ("virtualisation", "cloud") for x in rec.get(s, [])), (None, {}))
    full = first("os")
    owner = first("owner_email")
    return dict(id=r["id"], hostname=r["hostname"], company=r["company"], site=r["site"], country=r["country"], kind=r["kind"], os=r["os"], os_name=full, stage=r["stage"], health=r["health"], application=v["application"],
                ip=next((s["value"] for s in v["chain"] if s["key"] == "ip"), None), created=host[1].get("created_on"), manufacturer=first("manufacturer"), model=first("model"), serial=first("serial"), purpose=first("server_type") if first("server_type") not in ("virtualisation", "cloud", "virtual", "physical") else None,
                owner=names.get(owner, owner), support=(v.get("place") or {}).get("support_group"), cost_centre=(v.get("place") or {}).get("cost_centre"), scanned=bool(v.get("scan")), seen_in=[SOURCES[s]["label"] for s in rec],
                last_seen=v["facts"]["last_observed"], **{k: v["facts"][k] for k in ("running", "cmdb_live", "cmdb_retired", "environment", "criticality", "internet_facing")})


def owners(c, rows):
    mails = {x.get("owner_email") for r in rows for x in r["view"]["records"].get("cmdb", [])} - {None}
    people = db.snapshot.c
    return {d["email"]: d["name"] for d, in c.execute(select(people.data).where(people.source == "people", people.key.in_(mails)))} if mails else {}


@router.get("/servers")
def servers(f: ServerFilter = Depends(), sort: str = "", down: bool = False, page: int = Query(1, ge=1), size: int = Query(50, ge=5, le=200), who=Depends(me)):
    a, x = db.asset.c, db.finding.c
    count = lambda column, *where: {k: n for k, n in c.execute(select(column, func.count()).where(*where, column.is_not(None)).group_by(column))}
    with db.read() as c:
        where = f.where(who)
        total = c.execute(select(func.count()).select_from(db.asset).where(*where)).scalar()
        rows = db.rows(c, select(db.asset).where(*where).order_by(*ordered(SORT_SERVERS, sort, down, a.hostname, a.id)).limit(size).offset((page - 1) * size))
        facets = {("firm" if k == "company" else k): sorted((dict(v=v, n=n) for v, n in count(a[k], *f.where(who, without=k)).items()), key=lambda i: (-i["n"], i["v"])) for k in FACETS}
        summary = {k: count(a[k], *where) for k in ("os", "country", "kind", "health")}
        unlinked = c.execute(select(func.count()).select_from(db.asset).where(*where, a.application.is_(None))).scalar()
        counts = dict(c.execute(select(x.asset_id, func.count()).where(x.asset_id.in_([r["id"] for r in rows]), x.status.in_(OPEN)).group_by(x.asset_id)).all())
        names = owners(c, rows)
    return dict(facets=facets, summary=summary, unlinked=unlinked, stages=insight.STAGES, healths=insight.HEALTH, kinds=insight.KINDS, total=total, page=page, size=size, rows=[dict(machine(r, names), findings=counts.get(r["id"], 0)) for r in rows])


@router.get("/servers.csv")
def servers_csv(f: ServerFilter = Depends(), who=Depends(me)):
    with db.write() as c:
        rows = db.rows(c, select(db.asset).where(*f.where(who)).order_by(db.asset.c.hostname, db.asset.c.id).limit(200_000))
        names = owners(c, rows) if len(rows) < 30_000 else {}
        audit.record(c, who["username"], "servers.exported", rows=len(rows))
    cols = ["hostname", "company", "country", "site", "kind", "os_name", "environment", "ip", "application", "owner", "support", "cost_centre", "manufacturer", "model", "serial", "created", "last_seen", "health", "stage"]
    return Response(to_csv(cols, [machine(r, names) for r in rows]), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="servers.csv"'})


@router.get("/servers/{asset_id}")
def one_server(asset_id: int, who=Depends(me)):
    with db.read() as c:
        a = own(who, db.one(c, select(db.asset).where(db.asset.c.id == asset_id)), "That server")
        a["profile"] = profile.build(c, a, who)
        a["findings"] = listing(db.rows(c, select(*LIST, db.finding.c.detail).where(db.finding.c.asset_id == asset_id).order_by(*SORT)), today(c).isoformat())
    a.update(labels={s: v["label"] for s, v in SOURCES.items()}, keys={s: v["key"] for s, v in SOURCES.items()}, stages=insight.STAGES, healths=insight.HEALTH)
    return a


@router.get("/audit")
def audit_log(page: int = Query(1, ge=1), who=Depends(whole_group)):
    with db.read() as c:
        total = c.execute(select(func.count()).select_from(db.audit)).scalar()
        rows = db.rows(c, select(db.audit).order_by(db.audit.c.id.desc()).limit(50).offset((page - 1) * 50))
    return dict(total=total, page=page, size=50, rows=rows)


@router.get("/audit/verify")
def audit_verify(who=Depends(whole_group)):
    with db.read() as c:
        return audit.verify(c)
