"""The date rules are evaluated for. DEMO may move it forward to show waiting periods; LIVE always uses today."""
from datetime import date, datetime, timedelta, timezone

from . import db
from .config import settings


def today(c) -> date:
    real = datetime.now(timezone.utc).date()
    if not settings().demo:
        return real
    return real + timedelta(days=db.get_setting(c, "clock_offset", 0))
