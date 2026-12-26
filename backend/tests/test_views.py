"""What the start page, the insights and the inventory show, and the sample history behind the charts."""
import csv
import io

import pytest
from sqlalchemy import func, select

from app.core import audit, db
from app.services import story


def test_the_start_page_agrees_with_the_lists(client):
    d = client.get("/api/overview").json()["home"]
    value = {i["id"]: i["value"] for i in d["indicators"]}
    assert len(value) == 17 and all(i["title"] and i["how"] and i["href"].startswith("#/") and i["level"] in ("high", "moderate", "low", "none") for i in d["indicators"])
    count = lambda **q: client.get("/api/findings", params=q).json()["total"]
    assert value["open"] == count() and value["urgent"] == count(severity=["Critical", "High"]) == d["alerts"]["total"]
    assert value["zombies"] == count(rule="R003") and value["accounts"] == count(rule=["R032", "R033", "R034"])
    healthy = client.get("/api/servers", params=dict(health="healthy", stage=["in_service", "unregistered"])).json()["total"]
    whole = client.get("/api/overview").json()["insights"]
    assert healthy <= whole["health"]["healthy"] <= whole["in_service"]
    for m in (r for t in d["metrics"] for r in t["rows"]):
        assert m["value"] == count(rule=m["rule"]), m
    assert sum(s["passed"] + s["failed"] for s in d["scores"]["areas"]) == sum(s["passed"] + s["failed"] for s in d["scores"]["companies"])
    assert sum(a["servers"] for s in d["services"] for a in s["applications"]) == whole["in_service"]


def test_one_company_sees_only_itself(client):
    d = client.get("/api/overview", params={"company": "Example UK Ltd"}).json()["home"]
    assert [s["company"] for s in d["scores"]["companies"]] == ["Example UK Ltd"]
    for path in ("overview", "insights", "servers", "applications", "reports/briefing"):
        assert "Example Europe GmbH" not in client.get("/api/" + path, params={"company": "Example UK Ltd"}).text, path


def test_insights_have_facts_and_actions(client):
    d = client.get("/api/insights").json()
    assert len(d["rows"]) >= 8 and any(r["star"] for r in d["rows"]) and any(r["major"] for r in d["rows"])
    for r in d["rows"]:
        assert r["items"] and r["seen"] and r["action"]["situation"] and r["action"]["problem"] and r["action"]["causes"] and r["action"]["steps"]
        assert [i["n"] for i in r["items"][:10]] and len(r["items"]) <= 10


def test_the_inventory_filters_and_the_export_agree(client):
    whole = client.get("/api/servers").json()
    for name, items in whole["facets"].items():
        for i in items[:3]:
            assert client.get("/api/servers", params={name: i["v"]}).json()["total"] == i["n"], (name, i)
    two = client.get("/api/servers", params=dict(kind=["cloud", "physical"], environment="production", size=5)).json()
    assert {r["kind"] for r in two["rows"]} <= {"cloud", "physical"} and len(two["rows"]) == 5
    rows = list(csv.DictReader(io.StringIO(client.get("/api/servers.csv", params=dict(kind=["cloud", "physical"], environment="production")).text.lstrip("\ufeff"))))
    assert len(rows) == two["total"]
    assert client.get("/api/servers", params=dict(unlinked=1)).json()["total"] == whole["unlinked"] > 0
    for bad in ("size=4", "size=100000", "page=0", "sort=nothing"):
        assert client.get("/api/servers?" + bad).status_code in (200, 400, 422)
    for name in ("hostname", "health", "site", "os", "kind", "stage"):
        assert client.get("/api/servers", params=dict(sort=name, down=1)).status_code == 200


def test_applications_and_their_servers(client):
    rows = client.get("/api/applications").json()["rows"]
    pay = next(r for r in rows if r["application"] == "Payments")
    assert pay["service"] == "Card payments" and pay["owner"] and pay["servers"] >= pay["healthy"]


def test_the_sample_history(base, monkeypatch):
    """Thirteen days of normal work: findings appear, are fixed by two people, and are closed with proof."""
    from app.core import config
    monkeypatch.setenv("DEMO_HISTORY_DAYS", "13")
    config.settings.cache_clear()
    db.create_schema()
    story.reset("test")
    f, r = db.finding.c, db.run.c
    with db.read() as c:
        days = [d for d, in c.execute(select(r.as_of).where(r.status == "done").order_by(r.id))]
        assert len(set(days)) == 14 and days == sorted(days) and days[-1] == "2026-12-22"
        solved = c.execute(select(func.count()).select_from(db.finding).where(f.status == "Resolved")).scalar()
        assert solved >= 15 and audit.verify(c)["ok"]
        assert not c.execute(select(func.count()).select_from(db.finding).where(f.resolved_at < f.opened_at)).scalar()


@pytest.mark.parametrize("days", ["0", "3"])
def test_a_shorter_history(base, monkeypatch, days):
    from app.core import config
    monkeypatch.setenv("DEMO_HISTORY_DAYS", days)
    config.settings.cache_clear()
    db.create_schema()
    story.reset("test")
    with db.read() as c:
        assert c.execute(select(func.count()).select_from(db.run)).scalar() == int(days) + 1


def move_real_date(monkeypatch, days):
    """The real calendar goes on while nobody uses the demo."""
    from datetime import timedelta
    from app.core import clock
    now = clock.datetime.now

    class Later(clock.datetime):
        @classmethod
        def now(cls, tz=None):
            return now(tz) + timedelta(days=days)
    monkeypatch.setattr(clock, "datetime", Later)


def test_the_demo_survives_a_long_break(client, monkeypatch):
    before = client.get("/api/findings").json()["total"]
    client.post("/api/demo/advance", json={"days": 2})
    move_real_date(monkeypatch, 9)
    r = client.post("/api/check").json()
    assert r["opened"] == 0 and client.get("/api/findings").json()["total"] <= before + 6   # no flood of silent tools
    with db.read() as c:
        assert db.get_setting(c, "sample_day") == "2027-01-02" and db.get_setting(c, "clock_offset") == 2   # 22 Dec + 2 by hand + 9 real days
        assert c.execute(select(func.count()).select_from(db.run)).scalar() == 1 + 2 + 9 + 1
    client.post("/api/demo/advance", json={"days": 1})
    assert client.get("/api/session").json()["today"] == "2027-01-03"
    move_real_date(monkeypatch, 400)   # after a very long break the sample date stays behind, and nothing breaks
    assert client.post("/api/check").status_code == 200 and client.get("/api/session").json()["today"] == "2027-03-04"
    assert client.post("/api/check").json()["opened"] == 0


def test_own_files_are_never_made_to_look_newer(client, monkeypatch):
    text = client.get("/api/sources/backup/csv").text
    assert client.post("/api/sources/backup/upload", json={"content": text}).status_code == 200
    move_real_date(monkeypatch, 9)
    client.post("/api/check")
    assert "2026-12-31" not in client.get("/api/sources/backup/csv").text
