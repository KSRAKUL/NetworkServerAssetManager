"""Bad input, attacks, failures and parallel use must give a clear answer, never a crash or half-saved data."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest
from sqlalchemy import func, select

from app.connectors.schema import SOURCES, clean, parse_csv, parse_os, to_csv
from app.core import config, db
from app.services import pipeline
from app.services.identity import canonical_uid


def up(client, source, text, **k):
    return client.post(f"/api/sources/{source}/upload", json={"content": text, **k})


@pytest.mark.parametrize("text", ["", "\n\n", "nonsense", "a,b\n1,2", "\x00\x01PK\x03", "vm_id,hostname\nvm-1,x", '"unclosed,vm_id\n', "vm_id,hostname,power_state\n"])
def test_bad_files_are_refused_and_change_nothing(client, text):
    before = client.get("/api/sources/virtualisation/rows").json()["total"]
    r = up(client, "virtualisation", text)
    assert r.status_code == 422 and r.json()["error"]["message"]
    assert client.get("/api/sources/virtualisation/rows").json()["total"] == before


def test_bad_rows_are_listed_and_skipped_only_on_request(client):
    text = "Name;ID;State;IP Address\nweb-1;vm-1;poweredOn;10.0.0.1\nbad host!;vm-2;on;10.0.0.2\nweb-3;vm-3;maybe;10.0.0.3\nweb-4;vm-1;on;999.1.1.1\n"
    r = up(client, "virtualisation", text)
    assert r.status_code == 422
    assert [e["line"] for e in r.json()["error"]["details"]["errors"]] == [3, 4, 5]
    r = up(client, "virtualisation", text, skip_bad=True)
    assert r.json() == {"loaded": 1, "skipped": 3, "before": r.json()["before"]}
    assert client.post("/api/check").status_code == 200


def test_every_source_survives_hostile_text(client):
    nasty = ["<script>alert(1)</script>", "=cmd|' /C calc'!A0", "'; DROP TABLE finding;--", "\u202e\U0001f4a9", "x" * 5000, "-1", "0", "null", "NaN", "2026-13-45", " "]
    for source, spec in SOURCES.items():
        good, bad = clean(source, [{f: v for f in spec["fields"]} for v in nasty])
        assert len(good) + len(bad) == len(nasty)
        r = client.post(f"/api/sources/{source}/row", json={"values": {f: nasty[0] for f in spec["fields"]}})
        assert r.status_code in (200, 422) or source == "scan"
    assert client.post("/api/check").status_code == 200


def test_export_cannot_run_as_a_formula():
    assert to_csv(["a"], [{"a": "=1+1"}, {"a": "@x"}, {"a": "ok"}]).split("\r\n")[1:4] == ["'=1+1", "'@x", "ok"]


def test_a_csv_export_can_be_loaded_again(client):
    for source in [s for s in SOURCES if s != "scan"]:   # scans come from the collector only
        text = client.get(f"/api/sources/{source}/csv").text
        r = up(client, source, text)
        assert r.status_code == 200 and r.json()["skipped"] == 0, (source, r.text)
    r = client.post("/api/check").json()
    assert (r["opened"], r["clearing"], r["reopened"]) == (0, 0, 0)


def test_normalising():
    assert parse_os("Microsoft Windows Server 2012 R2 Standard (64-bit)") == ("windows-server", "2012")
    assert parse_os("Red Hat Enterprise Linux release 8.6 (Ootpa)") == ("rhel", "8")
    assert parse_os("RHEL 9") == ("rhel", "9") and parse_os("Ubuntu 22.04.3 LTS") == ("ubuntu", "22.04")
    assert parse_os(None) == parse_os("something else") == (None, None)
    a, b = "4c4c4544-0038-3010-8051-b7c04f4d3332", "44454c4c-3800-1030-8051-b7c04f4d3332"
    assert canonical_uid(a) == canonical_uid(b) and canonical_uid("0" * 32) is None
    good, bad = parse_csv("cmdb", "\ufeffname,sys_id,install_status\nsrv1,1,7\nsrv2,2,1\n")
    assert not bad and [r["status"] for r in good.values()] == ["retired", "live"]


def test_every_route_needs_sign_in_and_the_right_role(client):
    from app.api import group, reports, routes
    client.cookies.clear()
    n = 0
    for r in [*routes.router.routes, *reports.router.routes, *group.router.routes]:
        if r.path == "/api/sign-in":
            continue
        for method in r.methods - {"HEAD"}:
            path = r.path.replace("{source}", "cmdb")
            for k in ("finding_id", "plan_id", "review_id", "asset_id", "key_id"):
                path = path.replace("{" + k + "}", "1")
            assert client.request(method, path, json={} if method == "POST" else None).status_code == 401, path
            n += 1
    assert n > 42
    client.sign_in("viewer")
    for path in ("check", "demo/reset", "findings/1/done", "sources/cmdb/remove", "matches/1", "approvals/1", "rate", "sources/cmdb/accept", "users", "collectors", "collectors/1/stop", "scans"):
        body = {"key": "x", "asset_id": None, "approve": True, "annual_cost": 1, "currency": "USD", "username": "x", "name": "xx", "role": "admin", "scan": {}}
        assert client.post(f"/api/{path}", json=body).status_code == 403, path


def test_requests_from_other_sites_are_refused(client):
    assert client.post("/api/check", headers={"X-Requested-With": ""}).status_code == 403
    assert client.get("/api/session", headers={"Host": "evil.example"}).status_code == 400


def test_account_locks_after_repeated_wrong_passwords(client):
    client.cookies.clear()
    codes = [client.post("/api/sign-in", json={"username": "admin", "password": "wrong"}).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]
    assert client.post("/api/sign-in", json={"username": "nobody", "password": "x"}).status_code == 401


def test_a_crash_in_the_middle_of_a_check_saves_nothing(client, monkeypatch):
    count = lambda: [client.get(f"/api/{p}").json()["total"] for p in ("findings?status=all", "servers")]
    client.post("/api/sources/virtualisation/row", json={"values": dict(vm_id="vm-7", hostname="new-7", power_state="on", created_on="2026-01-01")})
    before = count()
    monkeypatch.setattr(pipeline, "measure", lambda *a: 1 / 0)
    r = client.post("/api/check")
    assert r.status_code == 500 and "nothing was changed" in r.json()["error"]["message"] and "ZeroDivision" not in r.text
    assert count() == before and client.get("/api/overview").json()["failed"]
    monkeypatch.setattr(pipeline, "measure", MEASURE)
    assert client.post("/api/check").json()["opened"] > 0    # the lock was released and the next check works


MEASURE = pipeline.measure


def test_parallel_checks_never_run_twice_or_duplicate(client):
    codes, cookie = [], dict(client.cookies)
    def go():
        codes.append(client.post("/api/check", cookies=cookie).status_code)
    threads = [threading.Thread(target=go) for _ in range(6)]
    [t.start() for t in threads]; [t.join() for t in threads]
    assert set(codes) <= {200, 409} and 200 in codes
    with db.read() as c:
        n, unique = c.execute(select(func.count(), func.count(func.distinct(db.finding.c.fingerprint)))).one()
    assert n == unique and client.get("/api/audit/verify").json()["ok"]


def test_unknown_numbers_and_wrong_types_get_clear_answers(client):
    for path in ("findings/999999", "servers/999999", "sources/nope/rows"):
        assert client.get(f"/api/{path}").status_code == 404
    for path in ("findings/abc", "findings?page=0", "servers?page=-1"):
        assert client.get(f"/api/{path}").status_code == 422
    assert client.get("/api/findings?q=%25_%5C%27").status_code == 200
    assert client.post("/api/demo/advance", json={"days": 9999}).status_code == 422
    assert client.get("/no-such-page").status_code == 404


def test_a_sudden_wave_of_missing_agents_is_held(client):
    n = client.get("/api/sources/security/rows").json()["total"]
    hosts = [f"wave-{i}" for i in range(80)]
    up(client, "virtualisation", "vm_id,hostname,power_state,created_on,os\n" + "\n".join(f"w{i},{h},on,2026-01-01,RHEL 9" for i, h in enumerate(hosts)))
    up(client, "cmdb", "ci_id,hostname,status,environment\n" + "\n".join(f"c{i},{h},live,production" for i, h in enumerate(hosts)))
    r = client.post("/api/check").json()
    assert n and r["held"] > 50
    rows = client.get("/api/findings?status=Awaiting review").json()
    assert rows["total"] >= 80
    assert client.post(f"/api/findings/{rows['rows'][0]['id']}/release").status_code == 403
    client.sign_in("admin")
    assert client.post(f"/api/findings/{rows['rows'][0]['id']}/release").status_code == 200
    client.post("/api/check")
    assert client.get("/api/findings?status=Awaiting review").json()["total"] == 0


def test_a_retired_server_matched_by_name_only_is_confirmed_once(client):
    up(client, "virtualisation", "vm_id,hostname,power_state,created_on\nv1,old-1,on,2024-01-01")
    up(client, "cmdb", "ci_id,hostname,status,retired_on\nc1,old-1,retired,2026-03-01")
    client.post("/api/check")
    x = client.get("/api/findings?status=Awaiting review&rule=R003").json()["rows"][0]
    assert client.post(f"/api/findings/{x['id']}/release").status_code == 200
    client.post("/api/check")
    assert client.get(f"/api/findings/{x['id']}").json()["status"] == "Assigned"


class Feed(BaseHTTPRequestHandler):
    """A stand-in for a ServiceNow-style API: pages, a token, and failures on demand."""
    records, fail, seen = [], [], []

    def do_GET(self):
        q = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
        Feed.seen.append(self.headers.get("Authorization"))
        code = Feed.fail.pop(0) if Feed.fail else 200
        o, n = int(q.get("sysparm_offset", 0)), int(q.get("sysparm_limit", 10))
        body = json.dumps({"result": Feed.records[o:o + n]}).encode() if code == 200 else b"no"
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def log_message(self, *a):
        pass


def test_live_feed_over_http_pages_retries_and_fails_safely(base, monkeypatch):
    from fastapi.testclient import TestClient
    server = ThreadingHTTPServer(("127.0.0.1", 0), Feed)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Feed.records = [dict(sys_id=f"s{i}", name=f"live-{i}", install_status="1", ip_address="") for i in range(25)]
    Feed.fail, Feed.seen = [503], []
    (base / "sources.toml").write_text(f'''[cmdb]
url = "http://127.0.0.1:{server.server_port}/api/now/table/cmdb_ci_server"
token_env = "TEST_FEED_TOKEN"
records_path = "result"
page_size = 10
limit_param = "sysparm_limit"
offset_param = "sysparm_offset"
[cmdb.mapping]
ci_id = "sys_id"
hostname = "name"
status = "install_status"
ip = "ip_address"
''')
    monkeypatch.setenv("TEST_FEED_TOKEN", "abc")
    monkeypatch.setenv("PLATFORM_DATA_MODE", "LIVE"); monkeypatch.setenv("DEMO_PASSWORD", ""); monkeypatch.setenv("SECURE_COOKIES", "false")
    config.settings.cache_clear(); config.feeds.cache_clear()
    from app.core import security
    from app.main import create_app
    with TestClient(create_app(), headers={"X-Requested-With": "asset-manager"}) as c:
        with db.write() as x:
            security.save_user(x, "boss", "Boss", "admin", "a-long-password")
        c.post("/api/sign-in", json={"username": "boss", "password": "a-long-password"})
        r = c.post("/api/check").json()
        assert (r["sources"]["cmdb"]["status"], r["sources"]["cmdb"]["count"]) == ("learning", 25)
        assert set(Feed.seen) == {"Bearer abc"} and r["servers"] == 25
        assert c.post("/api/sources/cmdb/accept").status_code == 200
        assert c.post("/api/check").json()["sources"]["cmdb"]["status"] == "healthy"
        Feed.records = Feed.records[:5]                                    # the feed loses most of its records
        r = c.post("/api/check").json()
        assert r["sources"]["cmdb"]["status"] == "unhealthy" and r["servers"] == 25
        Feed.fail = [401]
        assert "HTTP 401" in c.post("/api/check").json()["sources"]["cmdb"]["message"]
        for path, body in (("demo/reset", None), ("demo/advance", {"days": 1}), ("sources/virtualisation/outage", {"outage": "failed"})):
            assert c.post(f"/api/{path}", json=body).status_code == 409     # sample tools do not exist in LIVE
        assert c.post("/api/sources/cmdb/row", json={"values": {}}).status_code == 409
    server.shutdown()


@pytest.mark.parametrize("env,words", [
    ({"PLATFORM_DATA_MODE": "PROD"}, "DEMO or LIVE"), ({"PLATFORM_DATA_MODE": "LIVE"}, "refuses DEMO_PASSWORD"),
    ({"PLATFORM_DATA_MODE": "LIVE", "DEMO_PASSWORD": "", "ALLOWED_HOSTS": "*"}, "ALLOWED_HOSTS"),
    ({"DEMO_PASSWORD": "short"}, "10 characters"), ({"SESSION_HOURS": "abc"}, "whole number")])
def test_wrong_settings_stop_the_start_with_a_clear_reason(base, monkeypatch, env, words):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    config.settings.cache_clear()
    with pytest.raises(config.ConfigError, match=words):
        config.settings()


def test_a_server_that_died_mid_check_does_not_block_the_next_one(client):
    from sqlalchemy import insert
    lease = lambda until: dict(name="check", holder="dead", expires_at=until)
    with db.write() as c:
        c.execute(insert(db.lease).values(**lease("2999-01-01")))
    assert client.post("/api/check").status_code == 409
    with db.write() as c:
        c.execute(db.lease.update().values(**lease("2020-01-01")))
    assert client.post("/api/check").status_code == 200
