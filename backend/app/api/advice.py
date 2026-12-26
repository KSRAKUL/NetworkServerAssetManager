"""Root cause reports, the daily briefing and the assistant. Everything works without an AI key; with one, the model writes too."""
from urllib.parse import urlparse

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select

from ..core import db
from ..core.config import ai as connection
from ..core.errors import AppError
from ..services import ai, assistant, rca
from .common import allow, me, own, rate

router = APIRouter(prefix="/api")
worker = allow("analyst", "infra_approver", "app_approver", "admin")
admin = allow("admin")


class Question(BaseModel):
    question: str = Field(min_length=2, max_length=500)


def _load(kind, key, who):
    """How to read the finding and the server of a report, with the access of this person."""
    def load(c):
        if kind == "finding":
            x = own(who, db.one(c, select(db.finding).where(db.finding.c.id == key)), "That finding")
            return x, db.one(c, select(db.asset).where(db.asset.c.id == x["asset_id"])) if x["asset_id"] else None
        if kind == "server":
            a = own(who, db.one(c, select(db.asset).where(db.asset.c.id == key)), "That server")
            if not a["view"]:
                raise AppError("This server has not been checked yet.", 409, "not_checked")
            return None, a
        return None, None
    return load


def _state():
    conf = connection()
    return dict(on=conf.on, model=conf.model, problem=conf.problem)


def _report(kind, key, who):
    with db.read() as c:
        x, a = _load(kind, key, who)(c)
        d, _, built = ai.facts(c, kind, x, a, who, rate(c))
        return dict(report=built, ai=ai.note(c, ai.subject(kind, key, who), d), connection=_state())


@router.get("/reports/finding/{key}")
def finding_report(key: int, who=Depends(me)):
    return _report("finding", key, who)


@router.get("/reports/server/{key}")
def server_report(key: int, who=Depends(me)):
    return _report("server", key, who)


@router.get("/reports/briefing")
def briefing(who=Depends(me)):
    return _report("briefing", None, who)


def _preview(kind, key, who):
    """Exactly what an AI model would receive. Nothing is sent by looking at it."""
    with db.read() as c:
        x, a = _load(kind, key, who)(c)
        d, mask, _ = ai.facts(c, kind, x, a, who, rate(c))
    hidden = mask.hide(d)
    return dict(instructions=ai.RULES + "\n\nYour task: " + ai.TASKS[kind][1], facts=hidden, replaced=[dict(word=w, real=r) for w, r in mask.real.items()])


@router.get("/ai/preview/finding/{key}")
def preview_finding(key: int, who=Depends(worker)):
    return _preview("finding", key, who)


@router.get("/ai/preview/server/{key}")
def preview_server(key: int, who=Depends(worker)):
    return _preview("server", key, who)


@router.get("/ai/preview/briefing")
def preview_briefing(who=Depends(worker)):
    return _preview("briefing", None, who)


@router.get("/ai")
def status(who=Depends(me)):
    conf = connection()
    f, a, n = db.finding.c, db.asset.c, db.ai_note.c
    with db.read() as c:
        used, notes = ai.usage(c), []
        for row in db.rows(c, select(n.subject, n.model, n.created_at, n.created_by).order_by(n.created_at.desc()).limit(200)):
            kind, _, key = row["subject"].partition(":")
            if kind == "finding":
                x = db.one(c, select(f.id, f.title, f.detail, f.company).where(f.id == int(key)))
                ok, title, href = x, x and f"{x['title']}: {rca.short(x['detail']['name'])}", f"#/findings/{key}?tab=report"
            elif kind == "server":
                x = db.one(c, select(a.id, a.hostname, a.company).where(a.id == int(key)))
                ok, title, href = x, x and f"Report for {rca.short(x['hostname'])}", f"#/servers/{key}?tab=report"
            else:
                continue
            if ok and (who["scope"] is None or x["company"] in who["scope"]) and len(notes) < 20:
                notes.append(dict(row, kind=kind, title=title, href=href))
    return dict(on=conf.on, problem=conf.problem, key=bool(conf.key), model=conf.model, host=urlparse(conf.url).hostname, style=conf.style, daily_limit=conf.daily_limit, auto_reports=conf.auto_reports, used=used, notes=notes, suggestions=assistant.SUGGEST)


@router.post("/ai/test")
def test(who=Depends(admin)):
    return ai.test(who)


@router.post("/ai/ask")
def ask(body: Question, who=Depends(me)):
    if connection().on and who["role"] != "viewer":
        try:
            return ai.ask(body.question, who, rate)
        except AppError as e:
            problem = e.message
    else:
        problem = None
    with db.read() as c:
        return dict(assistant.answer(c, body.question, who, rate(c)), problem=problem)


@router.post("/ai/finding/{key}")
def write_finding(key: int, who=Depends(worker)):
    return ai.write("finding", _load("finding", key, who), who, rate)


@router.post("/ai/server/{key}")
def write_server(key: int, who=Depends(worker)):
    return ai.write("server", _load("server", key, who), who, rate)


@router.post("/ai/briefing")
def write_briefing(who=Depends(worker)):
    return ai.write("briefing", _load("briefing", None, who), who, rate)
