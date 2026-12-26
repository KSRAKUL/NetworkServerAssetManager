"""Tables and transactions. The same code runs on SQLite (one machine) and PostgreSQL (production)."""
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import (JSON, Boolean, Column, Float, Index, Integer, MetaData, String, Table, Text, create_engine,
                        event, insert, inspect, select, text, update)
from sqlalchemy.engine import make_url

from .config import settings

SCHEMA_VERSION = "4"
# Steps that bring an older database to this release, one version at a time. Data is kept.
MIGRATIONS = {"1": [f"ALTER TABLE asset ADD COLUMN {c}" for c in ("stage VARCHAR(20)", "health VARCHAR(20)", "application VARCHAR(250)", "environment VARCHAR(20)")],
              "2": ["ALTER TABLE asset ADD COLUMN company VARCHAR(250)", "ALTER TABLE asset ADD COLUMN site VARCHAR(250)", "ALTER TABLE asset ADD COLUMN words TEXT",
                    "ALTER TABLE finding ADD COLUMN company VARCHAR(250)", "ALTER TABLE app_user ADD COLUMN companies JSON",
                    "CREATE INDEX ix_asset_company ON asset (company)", "CREATE INDEX ix_finding_company ON finding (company)"],
              "3": [f"ALTER TABLE asset ADD COLUMN {c}" for c in ("os VARCHAR(80)", "kind VARCHAR(20)", "country VARCHAR(120)")]}
meta = MetaData()


def T(name, *cols):
    return Table(name, meta, *cols)


setting = T("setting", Column("key", String(60), primary_key=True), Column("value", JSON))
user = T("app_user", Column("username", String(80), primary_key=True), Column("name", String(120)),
         Column("role", String(30)), Column("password_hash", Text), Column("active", Boolean, default=True),
         Column("failed", Integer, default=0), Column("locked_until", String(40)),
         Column("companies", JSON))   # empty: every company
session = T("app_session", Column("token_hash", String(64), primary_key=True), Column("username", String(80), index=True),
            Column("created_at", String(40)), Column("expires_at", String(40), index=True))
source_state = T("source_state", Column("source", String(40), primary_key=True), Column("state", JSON))
source_row = T("source_row", Column("source", String(40), primary_key=True), Column("key", String(200), primary_key=True),
               Column("data", JSON))
snapshot = T("snapshot", Column("source", String(40), primary_key=True), Column("key", String(200), primary_key=True),
             Column("data", JSON))
run = T("run", Column("id", Integer, primary_key=True), Column("started_at", String(40)), Column("finished_at", String(40)),
        Column("as_of", String(10)), Column("actor", String(120)), Column("status", String(20)), Column("summary", JSON))
asset = T("asset", Column("id", Integer, primary_key=True), Column("hostname", String(255), index=True),
          Column("active", Boolean, default=True), Column("first_seen", String(10)), Column("state", JSON),
          Column("view", JSON), Column("stage", String(20)), Column("health", String(20)), Column("application", String(250)), Column("environment", String(20)),
          Column("company", String(250)), Column("site", String(250)), Column("os", String(80)), Column("kind", String(20)), Column("country", String(120)),
          Column("words", Text))   # everything one may search for: names, addresses, serial number, e-mail, accounts
link = T("asset_link", Column("source", String(40), primary_key=True), Column("key", String(200), primary_key=True),
         Column("asset_id", Integer, index=True), Column("tier", String(20)), Column("reason", Text))
review = T("match_review", Column("id", Integer, primary_key=True), Column("source", String(40)), Column("key", String(200)),
           Column("candidates", JSON), Column("reason", Text), Column("status", String(20)),
           Column("decision", JSON), Column("decided_by", String(120)))
finding = T("finding", Column("id", Integer, primary_key=True), Column("fingerprint", String(64), unique=True),
            Column("rule_id", String(10)), Column("asset_id", Integer, index=True), Column("title", Text),
            Column("severity", String(10)), Column("priority", String(4)), Column("score", Float),
            Column("status", String(30), index=True), Column("owner", String(160)), Column("detail", JSON),
            Column("opened_at", String(10)), Column("due_at", String(10)), Column("last_true_at", String(10)),
            Column("clear_count", Integer, default=0), Column("clear_since", String(10)),
            Column("resolved_at", String(10)), Column("accept_until", String(10)), Column("company", String(250)))
finding_event = T("finding_event", Column("id", Integer, primary_key=True), Column("finding_id", Integer, index=True),
                  Column("at", String(40)), Column("as_of", String(10)), Column("actor", String(120)), Column("text", Text))
plan = T("plan", Column("id", Integer, primary_key=True), Column("finding_id", Integer, index=True),
         Column("option", String(40)), Column("title", Text), Column("steps", JSON), Column("needs", JSON),
         Column("approvals", JSON), Column("requested_by", String(80)), Column("note", Text),
         Column("status", String(20), index=True), Column("created_at", String(40)), Column("result", Text))
audit = T("audit_log", Column("id", Integer, primary_key=True), Column("at", String(40)), Column("actor", String(120)),
          Column("action", String(80)), Column("detail", JSON), Column("prev_hash", String(64)), Column("hash", String(64)))
lease = T("lease", Column("name", String(60), primary_key=True), Column("holder", String(80)), Column("expires_at", String(40)))
# What the collector found inside a server. The full detail is only read when somebody opens the server.
scan_detail = T("scan_detail", Column("scan_key", String(200), primary_key=True), Column("received_at", String(40)), Column("data", JSON))
scan_item = T("scan_item", Column("id", Integer, primary_key=True), Column("scan_key", String(200), index=True), Column("kind", String(20)),
              Column("name", String(250)), Column("more", String(250)), Column("flag", Boolean))
scan_total = T("scan_total", Column("kind", String(20), primary_key=True), Column("name", String(250), primary_key=True), Column("company", String(250), primary_key=True),
               Column("servers", Integer), Column("low", String(250)), Column("high", String(250)), Column("flagged", Integer))
scan_change = T("scan_change", Column("id", Integer, primary_key=True), Column("scan_key", String(200), index=True), Column("at", String(40)),
                Column("area", String(30)), Column("text", Text))
collector = T("collector", Column("id", Integer, primary_key=True), Column("name", String(120)), Column("company", String(250)),
              Column("token_hash", String(64), unique=True), Column("created_by", String(80)), Column("created_at", String(40)),
              Column("last_used_at", String(40)), Column("active", Boolean, default=True))
# What an AI model answered about a finding, a server or the whole estate. Kept, so that opening a report again costs nothing.
ai_note = T("ai_note", Column("subject", String(120), primary_key=True), Column("facts", String(64)), Column("model", String(120)), Column("content", JSON),
            Column("created_at", String(40)), Column("created_by", String(120)))
Index("ix_review_status", review.c.status)
Index("ix_scan_item_name", scan_item.c.kind, scan_item.c.name)
Index("ix_asset_company", asset.c.company)
Index("ix_finding_company", finding.c.company)

_engine = None
_guard = threading.Lock()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def engine():
    global _engine
    with _guard:
        if _engine is None:
            url = make_url(settings().database_url)
            if url.get_backend_name() == "sqlite":
                if url.database and url.database != ":memory:":
                    Path(url.database).parent.mkdir(parents=True, exist_ok=True)
                _engine = create_engine(url, connect_args={"timeout": 30, "check_same_thread": False})

                @event.listens_for(_engine, "connect")
                def _connect(c, _):
                    c.isolation_level = None
                    c.execute("PRAGMA journal_mode=WAL")
                    c.execute("PRAGMA synchronous=FULL")
                    c.execute("PRAGMA cache_size=-65536")   # 64 MB: counting what is inside thousands of servers is three times faster

                @event.listens_for(_engine, "begin")
                def _begin(c):
                    c.exec_driver_sql("BEGIN IMMEDIATE" if c.get_execution_options().get("writes") else "BEGIN")
            else:
                if url.drivername in ("postgresql", "postgres"):
                    url = url.set(drivername="postgresql+psycopg")
                _engine = create_engine(url, pool_pre_ping=True, pool_size=10, max_overflow=10, pool_recycle=1800)
        return _engine


def reset_engine():
    global _engine
    with _guard:
        if _engine is not None:
            _engine.dispose()
        _engine = None


@contextmanager
def write():
    """One transaction: everything inside is saved together, or nothing is."""
    with engine().connect().execution_options(writes=True) as c, c.begin():
        yield c


@contextmanager
def read():
    with engine().connect() as c, c.begin():
        yield c


def rows(c, stmt):
    return [dict(r._mapping) for r in c.execute(stmt)]


def one(c, stmt):
    r = c.execute(stmt).first()
    return dict(r._mapping) if r else None


def get_setting(c, key, default=None):
    r = c.execute(select(setting.c.value).where(setting.c.key == key)).first()
    return default if r is None else r[0]


def set_setting(c, key, value):
    if c.execute(update(setting).where(setting.c.key == key).values(value=value)).rowcount == 0:
        c.execute(insert(setting).values(key=key, value=value))


@contextmanager
def startup_lock():
    """Servers that start together prepare the database one after the other."""
    if engine().dialect.name != "postgresql":
        yield
        return
    with engine().connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.execute(text("SELECT pg_advisory_lock(727274)"))
        try:
            yield
        finally:
            c.execute(text("SELECT pg_advisory_unlock(727274)"))


def create_schema():
    """Creates or upgrades the tables. Returns the old version if an upgrade was made."""
    fresh = not inspect(engine()).has_table("setting")
    # New tables first. Indexes on columns that an older database does not have yet are added by its upgrade step.
    for t in meta.sorted_tables:
        if fresh or not inspect(engine()).has_table(t.name):
            t.create(engine(), checkfirst=True)
    with write() as c:
        found = get_setting(c, "schema_version")
        if found is None:
            set_setting(c, "schema_version", SCHEMA_VERSION)
            set_setting(c, "audit_head", "0" * 64)
            return None
        start = found
        while found in MIGRATIONS:
            for step in MIGRATIONS[found]:
                c.execute(text(step))
            found = str(int(found) + 1)
            set_setting(c, "schema_version", found)
        if found != SCHEMA_VERSION:
            raise RuntimeError(f"The database is version {found}, but this release needs version {SCHEMA_VERSION}. Use a newer release.")
        return start if start != found else None
