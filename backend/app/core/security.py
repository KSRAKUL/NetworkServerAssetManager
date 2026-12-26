"""Passwords, sessions and roles."""
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, insert, select, update

from . import audit, db
from .config import settings
from .errors import AppError

ROLES = {
    "viewer": "Can see everything, change nothing",
    "analyst": "Updates data, decides matches, requests fixes",
    "infra_approver": "Approves fixes for infrastructure",
    "app_approver": "Approves fixes for applications",
    "admin": "Manages sources and settings",
}
MAX_FAILED, LOCK_MINUTES = 5, 10


def hash_password(password):
    salt = secrets.token_bytes(16)
    return f"scrypt${salt.hex()}${hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()}"


def check_password(password, stored):
    _, salt, digest = stored.split("$")
    return hmac.compare_digest(hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex(), digest)


_DUMMY = hash_password(secrets.token_hex(8))


def save_user(c, username, name, role, password, companies=None, active=True, actor="system"):
    """password None keeps the present one. companies None keeps the present access; an empty list means every company."""
    username = username.strip().lower()
    if role not in ROLES:
        raise AppError(f"Role must be one of: {', '.join(ROLES)}")
    known = db.one(c, select(db.user.c.username).where(db.user.c.username == username))
    if not username or not name.strip() or (password is None and not known) or (password is not None and len(password) < 10):
        raise AppError("A user needs a name and a password of 10 characters or more.")
    values = dict(name=name.strip(), role=role, active=active, failed=0, locked_until=None)
    if password is not None:
        values["password_hash"] = hash_password(password)
    if companies is not None:
        values["companies"] = companies
    if c.execute(update(db.user).where(db.user.c.username == username).values(**values)).rowcount == 0:
        c.execute(insert(db.user).values(username=username, **values))
    c.execute(delete(db.session).where(db.session.c.username == username))
    audit.record(c, actor, "user.saved", username=username, role=role, active=active, companies=companies, new_password=password is not None)


def _iso(delta):
    return (datetime.now(timezone.utc) + delta).isoformat(timespec="milliseconds")


def sign_in(username, password):
    username = username.strip().lower()[:80]
    error = None
    with db.write() as c:
        u = db.one(c, select(db.user).where(db.user.c.username == username).with_for_update())
        if u and u["locked_until"] and u["locked_until"] > db.now():
            error = AppError(f"Too many failed attempts. Try again in {LOCK_MINUTES} minutes.", 429, "locked")
        elif not check_password(password, u["password_hash"] if u else _DUMMY) or not u or not u["active"]:
            if u:
                failed = (u["failed"] or 0) + 1
                lock = _iso(timedelta(minutes=LOCK_MINUTES)) if failed >= MAX_FAILED else None
                c.execute(update(db.user).where(db.user.c.username == username)
                          .values(failed=0 if lock else failed, locked_until=lock))
                audit.record(c, username, "sign_in.failed", locked=bool(lock))
            error = AppError("The user name or password is not correct.", 401, "bad_credentials")
        else:
            token = secrets.token_urlsafe(32)
            c.execute(delete(db.session).where(db.session.c.expires_at < db.now()))
            c.execute(update(db.user).where(db.user.c.username == username).values(failed=0, locked_until=None))
            c.execute(insert(db.session).values(token_hash=_hash(token), username=username, created_at=db.now(),
                                                expires_at=_iso(timedelta(hours=settings().session_hours))))
            audit.record(c, username, "sign_in")
    if error:
        raise error
    return token


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def user_for(token):
    if not token:
        return None
    with db.read() as c:
        return db.one(c, select(db.user.c.username, db.user.c.name, db.user.c.role, db.user.c.companies)
                      .join(db.session, db.session.c.username == db.user.c.username)
                      .where(db.session.c.token_hash == _hash(token), db.session.c.expires_at > db.now(),
                             db.user.c.active.is_(True)))


def sign_out(token):
    with db.write() as c:
        c.execute(delete(db.session).where(db.session.c.token_hash == _hash(token)))
