"""Settings from the environment, and the policy file. Bad settings stop the start with a clear message."""
import os
import tomllib
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[3]


DEFAULTS = {
    "windows": dict(scan_fresh=7, admin_unused=90, certificate_warning=30, restart_days=90, updates_days=45),
    "scan": dict(disk_warning=90, disk_urgent=97, forbidden_ports={}, internet_ports={}, required_services=[]),
    "software_end_of_support": {},
}


class ConfigError(RuntimeError):
    pass


def _env_file():
    path, out = Path(os.environ.get("ENV_FILE", ROOT / ".env")), {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                out[key.strip()] = value.strip().strip('"')
    return out


def _load_env_file():
    for key, value in _env_file().items():
        if not key.startswith("AI_"):   # these are read again on every use, so a new key works without a restart
            os.environ.setdefault(key, value)


def _int(name, default, low, high):
    raw = os.environ.get(name, "").strip() or str(default)
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a whole number, not {raw!r}") from None
    if not low <= value <= high:
        raise ConfigError(f"{name} must be between {low} and {high}")
    return value


@dataclass(frozen=True)
class Settings:
    data_mode: str
    database_url: str
    allowed_hosts: tuple
    secure_cookies: bool
    session_hours: int
    check_interval_minutes: int
    demo_password: str
    demo_login: str
    max_upload_mb: int
    log_level: str
    currency: str
    notify_url: str
    public_url: str
    demo_history_days: int

    @property
    def demo(self):
        return self.data_mode == "DEMO"


@lru_cache
def settings() -> Settings:
    _load_env_file()
    env = os.environ.get
    mode = (env("PLATFORM_DATA_MODE") or "DEMO").upper()
    if mode not in ("DEMO", "LIVE"):
        raise ConfigError("PLATFORM_DATA_MODE must be DEMO or LIVE")
    hosts = tuple(h.strip() for h in (env("ALLOWED_HOSTS") or "localhost,127.0.0.1").split(",") if h.strip())
    s = Settings(
        data_mode=mode,
        database_url=env("DATABASE_URL") or f"sqlite:///{(ROOT / 'data' / 'asset_manager.db').as_posix()}",
        allowed_hosts=hosts,
        secure_cookies=(env("SECURE_COOKIES") or ("true" if mode == "LIVE" else "false")).lower() == "true",
        session_hours=_int("SESSION_HOURS", 8, 1, 72),
        check_interval_minutes=_int("CHECK_INTERVAL_MINUTES", 0, 0, 1440),
        demo_password=env("DEMO_PASSWORD") or "",
        demo_login=(env("DEMO_LOGIN") or "").strip().lower()[:80],
        max_upload_mb=_int("MAX_UPLOAD_MB", 20, 1, 200),
        log_level=(env("LOG_LEVEL") or "INFO").upper(),
        currency=(env("CURRENCY") or "USD").upper()[:3],
        notify_url=(env("NOTIFY_WEBHOOK_URL") or "").strip(),
        public_url=(env("PUBLIC_URL") or "").strip(),
        demo_history_days=_int("DEMO_HISTORY_DAYS", 13, 0, 60),
    )
    if s.notify_url and not s.notify_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        raise ConfigError("NOTIFY_WEBHOOK_URL must start with https://")
    if mode == "LIVE" and "*" in hosts:
        raise ConfigError("LIVE mode needs ALLOWED_HOSTS set to the real host name, not *")
    if mode == "LIVE" and s.demo_password:
        raise ConfigError("LIVE mode refuses DEMO_PASSWORD; create users with: python -m app.cli create-user")
    if mode == "DEMO" and len(s.demo_password) < 10:
        raise ConfigError("DEMO mode needs DEMO_PASSWORD (10 characters or more); scripts/start.ps1 creates one in .env")
    return s


@dataclass(frozen=True)
class AI:
    key: str
    model: str
    url: str
    style: str
    effort: str
    daily_limit: int
    auto_reports: int
    problem: str = ""

    @property
    def on(self):
        return bool(self.key) and not self.problem


def ai() -> AI:
    """The AI connection: from the environment, or from .env. Read on every use, so pasting a key needs no restart."""
    file = _env_file()
    get = lambda name, default="": (os.environ.get(name) or file.get(name) or default).strip()
    whole = lambda name, default, high: min(high, int(v)) if (v := get(name)).isdigit() else default
    url, problem = get("AI_URL", "https://api.openai.com/v1").rstrip("/"), ""
    where = urlparse(url)
    if where.scheme != "https" and not (where.scheme == "http" and where.hostname in ("localhost", "127.0.0.1")):
        problem = "AI_URL must start with https://"
    style = get("AI_STYLE", "responses" if where.hostname == "api.openai.com" else "chat")
    if style not in ("responses", "chat"):
        problem = "AI_STYLE must be responses or chat"
    return AI(get("AI_API_KEY"), get("AI_MODEL", "gpt-6-astra"), url, style, get("AI_EFFORT"), whole("AI_DAILY_LIMIT", 200, 100_000), whole("AI_AUTO_REPORTS", 0, 50), problem)


@lru_cache
def policy() -> dict:
    path = Path(os.environ.get("POLICY_FILE", ROOT / "config" / "policy.toml"))
    try:
        p = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ConfigError(f"Cannot read {path.name}: {e}") from None
    need = {"health", "windows", "clearing", "sla_days", "risk_weights", "coverage", "os_end_of_support", "teams"}
    if need - p.keys():
        raise ConfigError(f"{path.name} is missing: {', '.join(sorted(need - p.keys()))}")
    for part, defaults in DEFAULTS.items():   # a policy file from an earlier release keeps working
        p[part] = {**defaults, **p.get(part, {})}
    if sum(p["risk_weights"].values()) != 100:
        raise ConfigError(f"{path.name}: risk_weights must total 100")
    return p


@lru_cache
def feeds() -> dict:
    path = Path(os.environ.get("SOURCES_FILE", ROOT / "config" / "sources.toml"))
    if not path.is_file():
        return {}
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"Cannot read {path.name}: {e}") from None
