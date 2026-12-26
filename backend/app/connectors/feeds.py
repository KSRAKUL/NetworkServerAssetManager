"""Live HTTPS feeds, read page by page with timeouts and retries. Configured in config/sources.toml only."""
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from ..core.config import ConfigError, feeds
from .schema import MAX_ROWS, SOURCES, clean

RETRY = {429, 500, 502, 503, 504}
MAX_PAGE_BYTES = 100 * 1024 * 1024


class FeedError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):   # a redirect could carry the token to another host
        return None


_open = urllib.request.build_opener(_NoRedirect).open


def validate():
    for name, f in feeds().items():
        if name not in SOURCES:
            raise ConfigError(f"sources.toml: unknown source {name!r}; use one of {', '.join(SOURCES)}")
        if name == "scan":
            raise ConfigError("sources.toml: server scans are sent by the collector, not read from a feed")
        url = urllib.parse.urlparse(f.get("url", ""))
        if url.scheme != "https" and not (url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1")):
            raise ConfigError(f"sources.toml: [{name}] url must start with https://")
        if f.get("token_env") and not os.environ.get(f["token_env"]):
            raise ConfigError(f"sources.toml: [{name}] needs the environment variable {f['token_env']}")
        unknown = set(f.get("mapping", {})) - set(SOURCES[name]["fields"])
        if unknown:
            raise ConfigError(f"sources.toml: [{name}] mapping has unknown fields: {', '.join(sorted(unknown))}")


def _get(url, headers, timeout, attempts=3):
    for n in range(1, attempts + 1):
        try:
            with _open(urllib.request.Request(url, headers=headers), timeout=timeout) as r:
                body = r.read(MAX_PAGE_BYTES + 1)
            if len(body) > MAX_PAGE_BYTES:
                raise FeedError("the reply is too large; lower page_size")
            return json.loads(body)
        except urllib.error.HTTPError as e:
            if e.code not in RETRY or n == attempts:
                raise FeedError(f"the source answered with HTTP {e.code}") from None
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if n == attempts:
                raise FeedError(f"the source could not be reached ({getattr(e, 'reason', e)})") from None
        except (ValueError, UnicodeDecodeError):
            raise FeedError("the reply was not valid JSON") from None
        time.sleep(0.5 * 2 ** n)


def _dig(value, path):
    for part in [p for p in path.split(".") if p]:
        value = value.get(part) if isinstance(value, dict) else None
    return value


def fetch(source):
    """Return (rows, errors) for a full read, or raise FeedError."""
    f = feeds()[source]
    headers = {"Accept": "application/json", "User-Agent": "asset-manager"}
    if f.get("token_env"):
        headers["Authorization"] = f"{f.get('auth_scheme', 'Bearer')} {os.environ.get(f['token_env'], '')}"
    size, records, offset = int(f.get("page_size", 1000)), [], 0
    paged = bool(f.get("offset_param"))
    while True:
        params = dict(f.get("params", {}))
        if f.get("limit_param"):
            params[f["limit_param"]] = size
        if paged:
            params[f["offset_param"]] = offset
        url = f["url"] + (("&" if "?" in f["url"] else "?") + urllib.parse.urlencode(params) if params else "")
        page = _dig(_get(url, headers, float(f.get("timeout_seconds", 30))), f.get("records_path", ""))
        if not isinstance(page, list) or not all(isinstance(r, dict) for r in page):
            raise FeedError(f"no list of records at {f.get('records_path') or 'the top level'!r}")
        records += page
        offset += len(page)
        if len(records) > MAX_ROWS:
            raise FeedError(f"more than {MAX_ROWS:,} records")
        if not paged or len(page) < size:
            break
    mapping = f.get("mapping")
    if mapping:
        records = [{k: _dig(r, v) for k, v in mapping.items()} for r in records]
    return clean(source, records)
