"""Append-only audit log. Each entry includes the hash of the one before it, so any change is detectable."""
import hashlib
import json

from sqlalchemy import insert, select

from . import db


def _digest(prev, at, actor, action, detail):
    body = json.dumps([prev, at, actor, action, detail], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(body.encode()).hexdigest()


def record(c, actor, action, **detail):
    # Locking the head row keeps the chain in order when several servers write at once.
    prev = c.execute(select(db.setting.c.value).where(db.setting.c.key == "audit_head").with_for_update()).scalar_one()
    at = db.now()
    digest = _digest(prev, at, actor, action, detail)
    c.execute(insert(db.audit).values(at=at, actor=actor, action=action, detail=detail, prev_hash=prev, hash=digest))
    db.set_setting(c, "audit_head", digest)


def verify(c):
    prev, count = "0" * 64, 0
    for r in c.execute(select(db.audit).order_by(db.audit.c.id)):
        if r.prev_hash != prev or _digest(prev, r.at, r.actor, r.action, r.detail) != r.hash:
            return {"ok": False, "entries": count, "broken_at": r.id}
        prev, count = r.hash, count + 1
    return {"ok": db.get_setting(c, "audit_head") == prev, "entries": count, "broken_at": None}
