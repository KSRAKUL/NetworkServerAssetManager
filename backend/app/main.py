"""Starts the web server: configuration checks, database, scheduler, security headers and error handling."""
import json
import logging
import sys
import threading
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError
from starlette.exceptions import HTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .api import advice, group, reports
from .api.routes import router
from .connectors import feeds as live
from .core import db, security
from .core.config import ROOT, ConfigError, policy, settings
from .core.errors import AppError
from .services import pipeline, story

log = logging.getLogger("asset_manager")
DEMO_USERS = [("analyst", "Asha Rao", "analyst"), ("infra", "Ben Carter", "infra_approver"), ("app", "Elena Petrova", "app_approver"),
              ("admin", "Grace Obi", "admin"), ("viewer", "Hugo Silva", "viewer")]
REGIONAL = ("europe", "Lena Vogt", "analyst", ["Example Europe GmbH", "Example UK Ltd"])   # shows access to some companies only


class JsonLog(logging.Formatter):
    def format(self, r):
        out = dict(time=self.formatTime(r), level=r.levelname, logger=r.name, message=r.getMessage(), **getattr(r, "extra", {}))
        if r.exc_info:
            out["error"] = self.formatException(r.exc_info)
        return json.dumps(out, ensure_ascii=False)


def set_up_logging():
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLog())
    logging.getLogger().handlers = [handler]
    logging.getLogger().setLevel(settings().log_level)
    logging.getLogger("uvicorn.access").disabled = True


def prepare():
    """Everything that must be right before the first request. Raises ConfigError with a clear message."""
    s = settings()
    policy()
    live.validate()
    with db.startup_lock():
        _prepare_database(s)


def _prepare_database(s):
    upgraded = db.create_schema()
    with db.write() as c:
        mode = db.get_setting(c, "data_mode")
        if mode and mode != s.data_mode:
            raise ConfigError(f"This database belongs to {mode} mode. Use a separate database for {s.data_mode}.")
        db.set_setting(c, "data_mode", s.data_mode)
        if s.demo:
            extra = [(s.demo_login, "Project Administrator", "admin")] if s.demo_login and s.demo_login not in {u for u, *_ in DEMO_USERS} else []
            for username, name, role, *companies in [*DEMO_USERS, REGIONAL, *extra]:
                u = db.one(c, select(db.user).where(db.user.c.username == username))
                if not u or not security.check_password(s.demo_password, u["password_hash"]):
                    security.save_user(c, username, name, role, s.demo_password, *companies)
        # An upgraded demo gets the new sample estate; real data is never touched.
        empty = s.demo and (bool(upgraded) or not c.execute(select(func.count()).select_from(db.source_row)).scalar())
        users = c.execute(select(func.count()).select_from(db.user)).scalar()
    if empty:
        try:
            story.reset("system")
        except AppError:
            log.info("another server is running the first check")
    elif s.demo:
        try:
            pipeline.catch_up()
        except AppError:
            log.info("another server is bringing the sample estate up to date")
    if not users:
        log.warning("There are no users yet. Create one with: python -m app.cli create-user")


def schedule(stop, minutes):
    """Runs checks on time. Safe with several servers: the database decides which one does the work."""
    while not stop.wait(30):
        try:
            slot = f"tick-{int(time.time() // (minutes * 60))}"
            if pipeline.acquire(slot, "scheduler", minutes * 2):
                pipeline.run_check("scheduler", "schedule")
        except AppError as e:
            log.info("scheduled check skipped: %s", e.message)
        except Exception:
            log.exception("scheduled check failed; the next one will still run")


@asynccontextmanager
async def lifespan(app):
    set_up_logging()
    prepare()
    stop, every = threading.Event(), settings().check_interval_minutes
    if every:
        threading.Thread(target=schedule, args=(stop, every), daemon=True, name="scheduler").start()
    log.info("ready", extra={"extra": {"mode": settings().data_mode, "database": db.engine().dialect.name}})
    yield
    stop.set()
    db.reset_engine()


def error(status, code, message, details=None, request_id=None):
    return JSONResponse({"error": dict(code=code, message=message, details=details, request_id=request_id)}, status)


def create_app():
    app = FastAPI(title="Asset Manager", version="0.4.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    limit = settings().max_upload_mb * 1024 * 1024

    @app.middleware("http")
    async def guard(request: Request, call_next):
        rid, t0 = uuid.uuid4().hex[:12], time.perf_counter()
        size = request.headers.get("content-length", "0")
        try:
            if request.method == "POST" and (not size.isdigit() or "chunked" in request.headers.get("transfer-encoding", "")):
                response = error(411, "length_required", "The request must state its size.")
            elif size.isdigit() and int(size) > limit:
                response = error(413, "too_large", f"The file is larger than {settings().max_upload_mb} MB.")
            else:
                response = await call_next(request)
        except OperationalError:
            log.exception("database problem", extra={"extra": {"request_id": rid}})
            response = error(503, "database_busy", "The database is not available right now. Nothing was changed. Try again.", request_id=rid)
        except Exception:
            log.exception("unexpected error", extra={"extra": {"request_id": rid}})
            response = error(500, "unexpected", "Something went wrong and nothing was changed. Try again; if it repeats, quote this number.", request_id=rid)
        response.headers.update({
            "X-Request-ID": rid, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"})
        response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api") else "no-cache"
        if settings().secure_cookies:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        if request.url.path.startswith("/api"):
            log.info("request", extra={"extra": dict(request_id=rid, method=request.method, path=request.url.path, status=response.status_code,
                                                     ms=round((time.perf_counter() - t0) * 1000))})
        return response

    @app.exception_handler(AppError)
    async def expected(_, e):
        return error(e.status, e.code, e.message, e.details)

    @app.exception_handler(RequestValidationError)
    async def invalid(_, e):
        first = e.errors()[0]
        return error(422, "invalid_input", f"{first['loc'][-1]}: {first['msg']}")

    @app.exception_handler(HTTPException)
    async def http(_, e):
        return error(e.status_code, "http_error", "This page does not exist." if e.status_code == 404 else str(e.detail))

    @app.get("/health/live")
    def alive():
        return {"status": "ok"}

    @app.get("/health/ready")
    def ready():
        try:
            with db.read() as c:
                db.get_setting(c, "schema_version")
            return {"status": "ok"}
        except Exception:
            return error(503, "not_ready", "The database is not available.")

    @app.get("/health/checks")
    def checks_are_current():
        """For monitoring: fails when scheduled checks have stopped, even though the site still answers."""
        try:
            with db.read() as c:
                last = db.one(c, select(db.run.c.finished_at).where(db.run.c.status == "done").order_by(db.run.c.id.desc()).limit(1))
        except Exception:
            return error(503, "not_ready", "The database is not available.")
        every, age = settings().check_interval_minutes, None
        if last:
            age = round((datetime.now(timezone.utc) - datetime.fromisoformat(last["finished_at"])).total_seconds() / 60)
        if every and (age is None or age > max(every * 3, 15)):
            return error(503, "checks_stopped", "No check has finished in time.")
        return {"status": "ok", "minutes_since_last_check": age}

    app.include_router(router)
    app.include_router(reports.router)
    app.include_router(group.router)
    app.include_router(advice.router)
    app.mount("/", StaticFiles(directory=ROOT / "frontend", html=True), name="web")
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[*settings().allowed_hosts])
    return app


app = create_app()
