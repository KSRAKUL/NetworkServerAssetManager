"""Reasons, the relationship chain, lifecycle stages, reports, corrections, search, upgrades and alerts."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlalchemy import select, text

from app.core import config, db
from app.services import insight, notify
from app.services.rules import AREA, CATALOGUE


def server(client, name):
    rows = [r for r in client.get(f"/api/servers?q={name}").json()["rows"] if r["hostname"].startswith(name)]
    return client.get(f"/api/servers/{rows[0]['id']}").json()


def finding(client, rule, name=""):
    rows = client.get(f"/api/findings?status=all&rule={rule}&q={name}").json()["rows"]
    return client.get(f"/api/findings/{rows[0]['id']}").json()


def links(client, name):
    return {s["key"]: s["state"] for s in server(client, name)["view"]["chain"]}


def test_every_finding_explains_why_it_exists_and_what_to_do_first(client):
    client.post("/api/sources/patching/outage", json={"outage": "failed"})
    client.post("/api/check")
    with db.read() as c:
        rows = db.rows(c, select(db.finding))
    assert {r["rule_id"] for r in rows} == set(CATALOGUE), "the sample must show every check at least once"
    assert all(r["detail"]["cause"] and r["detail"]["first_step"] and r["owner"] for r in rows)
    assert set(AREA) == set(CATALOGUE)


def test_the_reason_uses_the_evidence(client):
    assert "DR" in finding(client, "R003", "pay-legacy")["detail"]["cause"] and "never carried out" in finding(client, "R003", "pay-legacy")["detail"]["cause"]
    assert "still open" in finding(client, "R003", "hr-old")["detail"]["cause"]
    assert "without a decommission request" in finding(client, "R003", "rpt-old")["detail"]["cause"]
    assert "never added" in finding(client, "R021", "gap-pat-01")["detail"]["cause"]
    assert "stopped reporting" in finding(client, "R021", "gap-pat-02")["detail"]["cause"]


def test_the_chain_shows_exactly_the_weak_link(client):
    good = {k: "ok" for k in insight.LINKS}
    assert links(client, "phy-db-01") == good
    for name, change in {"app-core-31": {"ip": "conflict"}, "dns-old-33": {"ip": "conflict"}, "web-front-21": {"server": "conflict"}, "mix-os-41": {"os": "conflict"},
                         "app-lost-51": {"application": "missing", "service": "missing"}, "mkt-camp-01": {"service": "missing"}, "own-none-63": {"owner": "missing"},
                         "own-gone-61": {"owner": "conflict"}, "env-diff-60": {"environment": "conflict"}, "crm-app-01": {"application": "conflict", "lifecycle": "conflict"},
                         "pay-legacy-01": {"lifecycle": "conflict"}}.items():
        assert links(client, name) == {**good, **change}, name


def test_lifecycle_stages(client):
    want = {"phy-db-01": "in_service", "tmp-build-07": "unregistered", "test-lab-57": "requested", "pay-legacy-01": "retired_running", "ghost-app-01": "missing",
            "gone-dns-94": "cleanup", "done-app-97": "complete"}
    assert {n: server(client, n)["stage"] for n in want} == want


def test_decommission_tracker(client):
    d = client.get("/api/decommissions").json()
    rows = {r["hostname"].split(".")[0]: r for r in d["rows"]}
    assert d["total"] == len(d["rows"]) == sum(d["stages"].get(k, 0) for k in insight.RETIRING) and d["late"] == 2 and d["unmatched"] == []
    assert "test-lab-57" in rows and "phy-db-01" not in rows
    assert rows["done-app-97"]["done"] == rows["done-app-97"]["steps"] > 5
    assert rows["pay-legacy-01"]["done"] < rows["pay-legacy-01"]["steps"] and rows["pay-legacy-01"]["findings"]
    assert {r["stage"] for r in client.get("/api/decommissions?stage=complete").json()["rows"]} == {"complete"}


def test_a_request_waiting_for_proof_is_never_late(client):
    x = finding(client, "R015", "mail-old")
    client.post(f"/api/findings/{x['id']}/fix", json={"option": "complete"})
    pid = next(p for p in client.get("/api/approvals").json() if p["finding_id"] == x["id"])["id"]
    for user in ("infra", "app"):
        client.sign_in(user)
        client.post(f"/api/approvals/{pid}", json={"approve": True})
    client.sign_in("analyst")
    client.post("/api/demo/advance", json={"days": 2})
    assert finding(client, "R015", "mail-old")["status"] == "Resolved" and server(client, "mail-old")["stage"] == "proving"
    client.post("/api/demo/advance", json={"days": 14})
    assert server(client, "mail-old")["stage"] == "complete"


def test_compliance_adds_up(client):
    d = client.get("/api/compliance").json()
    w, k = d["whole"], d["kpis"]
    assert w["in_service"] == k["chain"]["whole"] == sum(w["health"].values()) == sum(a["servers"] for a in w["applications"]) == sum(s["servers"] for s in d["services"])
    assert all(sum(v.values()) == w["in_service"] for v in w["links"].values())
    assert k["chain"]["part"] == w["complete"] <= min(v["ok"] for v in w["links"].values())
    still_open = client.get("/api/findings").json()["total"]
    assert sum(a["open"] for a in d["areas"]) == sum(t["open"] for t in d["teams"]) == still_open
    assert sum(w["stages"].values()) == client.get("/api/servers").json()["total"]
    assert client.get("/api/compliance.csv").text.count("\n") >= len(w["applications"])


def test_cmdb_corrections_are_a_work_list(client):
    rows = client.get("/api/corrections").json()["rows"]
    by = {(r["server"].split(".")[0], r["field"]): r for r in rows}
    real = server(client, "app-core-31")["view"]["records"]["virtualisation"][0]["ip"]
    assert (by["app-core-31", "ip"]["now"], by["app-core-31", "ip"]["proposed"]) == ("10.99.0.31", real)
    assert by["own-gone-61", "owner_email"]["proposed"], "the owner of the application is suggested"
    assert by["app-lost-51", "application"]["proposed"] is None
    assert by["ghost-app-01", "status"]["proposed"] == "retired"
    assert all(r["now"] != r["proposed"] or r["proposed"] is None for r in rows)
    assert not [r for r in rows if r["server"].startswith("dns-old")], "a wrong DNS record is not a CMDB error"
    assert client.get("/api/corrections.csv").text.startswith("record,server,field")


def test_search_and_filters(client):
    find = lambda q: client.get("/api/search", params={"q": q}).json()
    ip = server(client, "phy-db-01")["view"]["records"]["cmdb"][0]["ip"]
    assert [s["hostname"].split(".")[0] for s in find(ip)["servers"]] == ["phy-db-01"]
    assert find("payro")["applications"] == ["Payroll"] and find("retired server still running")["findings"]
    assert find("%") == find("x") == {"servers": [], "findings": [], "applications": [], "people": []} and find("%%")["servers"] == []
    d = client.get("/api/servers?environment=test&health=healthy").json()
    assert d["rows"] and {(r["environment"], r["health"]) for r in d["rows"]} == {("test", "healthy")}
    order = [r["severity"] for r in client.get("/api/findings?sort=severity&down=true").json()["rows"]]
    assert order[0] == "Low" and order == sorted(order, key=["Low", "Medium", "High", "Critical"].index)
    assert client.get("/api/servers?sort=nonsense").json()["total"] == client.get("/api/servers?sort=health&down=true").json()["total"]
    areas = client.get("/api/findings?area=Ownership").json()["rows"]
    assert areas and {r["area"] for r in areas} == {"Ownership"} and client.get("/api/findings?area=nonsense").json()["total"] == 0


def test_list_of_checks_says_which_are_paused(client):
    state = lambda: {r["rule"]: r["status"] for r in client.get("/api/rules").json()["rules"]}
    assert set(state()) == set(CATALOGUE) and set(state().values()) == {"active"}
    client.post("/api/sources/dns/outage", json={"outage": "failed"})
    client.post("/api/check")
    assert state()["R019"] == "paused" and state()["R017"] == "active"


def test_an_older_database_is_upgraded_and_keeps_its_data(base, monkeypatch):
    monkeypatch.setenv("PLATFORM_DATA_MODE", "LIVE")
    monkeypatch.setenv("DEMO_PASSWORD", "")
    config.settings.cache_clear()
    db.create_schema()
    with db.write() as c:
        c.execute(db.asset.insert().values(id=7, hostname="kept", active=True, first_seen="2026-01-01", state={}, view={}))
        for index in ("asset", "finding"):
            c.execute(text(f"DROP INDEX ix_{index}_company"))
        for table, column in (*(("asset", x) for x in ("stage", "health", "application", "environment", "company", "site", "words", "os", "kind", "country")), ("finding", "company"), ("app_user", "companies")):
            c.execute(text(f"ALTER TABLE {table} DROP COLUMN {column}"))
        c.execute(text("DROP TABLE ai_note"))
        db.set_setting(c, "schema_version", "1")
    assert db.create_schema() == "1" and db.create_schema() is None
    with db.read() as c:
        assert db.one(c, select(db.asset))["hostname"] == "kept" and db.get_setting(c, "schema_version") == db.SCHEMA_VERSION
    with db.write() as c:
        db.set_setting(c, "schema_version", "99")
    with pytest.raises(RuntimeError, match="newer release"):
        db.create_schema()


class Channel(BaseHTTPRequestHandler):
    got, fail = [], 0

    def do_POST(self):
        Channel.got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_response(500 if len(Channel.got) <= Channel.fail else 200)
        self.send_header("Content-Length", "0"); self.end_headers()

    def log_message(self, *a):
        pass


def test_a_team_channel_hears_about_important_news_only(client, monkeypatch):
    site = ThreadingHTTPServer(("127.0.0.1", 0), Channel)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    monkeypatch.setenv("NOTIFY_WEBHOOK_URL", f"http://127.0.0.1:{site.server_port}/hook")
    config.settings.cache_clear()
    Channel.got, Channel.fail = [], 1
    quiet = client.post("/api/check").json()
    assert notify.message(quiet) is None
    client.post("/api/sources/backup/outage", json={"outage": "failed"})
    news = client.post("/api/check").json()
    for t in [t for t in threading.enumerate() if t.name == "notify"]:
        t.join(10)
    site.shutdown()
    assert "Backup" in notify.message(news) and [g["text"] for g in Channel.got] == [notify.message(news)] * 2   # the first attempt failed
    assert notify.message(client.post("/api/check").json()) is None, "the same outage is reported once"


def test_monitoring_can_see_that_checks_have_stopped(client, monkeypatch):
    assert client.get("/health/checks").status_code == 200
    monkeypatch.setenv("CHECK_INTERVAL_MINUTES", "5")
    config.settings.cache_clear()
    assert client.get("/health/checks").status_code == 200
    with db.write() as c:
        c.execute(db.run.update().values(finished_at="2020-01-01T00:00:00.000+00:00"))
    assert client.get("/health/checks").status_code == 503
