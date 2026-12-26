"""Shared by all routes: who is asking, and small helpers."""
from fastapi import Depends, Request
from sqlalchemy import func

from ..core import db, security
from ..core.config import settings
from ..core.errors import AppError, forbidden, not_found

COOKIE = "asset_session"


def me(request: Request):
    who = security.user_for(request.cookies.get(COOKIE))
    if not who:
        raise AppError("Please sign in.", 401, "signed_out")
    if request.method not in ("GET", "HEAD") and request.headers.get("x-requested-with") != "asset-manager":
        raise forbidden("The request did not come from the application.")
    asked, own = request.query_params.get("company", ""), who["companies"] or None
    if asked and own and asked not in own:
        raise forbidden("Your access does not include this company.")
    who["scope"] = [asked] if asked else own   # None: the whole group
    return who


def whole_group(who=Depends(me)):
    """For data and settings that belong to all companies together."""
    if who["companies"]:
        raise forbidden("This page covers the whole group, and your access is limited to: " + ", ".join(who["companies"]) + ".")
    return who


def allow(*roles, group=False):
    def check(who=Depends(whole_group if group else me)):
        if who["role"] not in roles:
            raise forbidden()
        return who
    return check


def within(who, column):
    """The condition that keeps a list inside the companies this person may see."""
    return [] if who["scope"] is None else [column.in_(who["scope"])]


def own(who, row, what):
    """One server or finding: hidden, not refused, when it belongs to a company outside this person's access."""
    if not row or (who["companies"] and row["company"] not in who["companies"]):
        raise not_found(what)
    return row


def rate(c):
    return db.get_setting(c, "rate", {"annual_cost": 1000, "currency": settings().currency, "example": True})


def contains(column, text):
    """A case-insensitive "contains" that treats the typed text as plain text."""
    plain = text.strip().lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return func.lower(column).like(f"%{plain}%", escape="\\")
