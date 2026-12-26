"""The platform must find exactly what was planted: nothing missing, nothing extra."""
from sqlalchemy import select

from app.core import db
from app.sample_data import build
from conftest import FIXED


def found(statuses=("Assigned", "Awaiting review", "Reopened")):
    with db.read() as c:
        return {(r["rule_id"], r["detail"]["name"], r["severity"]) for r in db.rows(c, select(db.finding)) if r["status"] in statuses and r["rule_id"] != "R028"}


def test_finds_exactly_what_was_planted(client):
    _, expected = build(FIXED)
    got = found()
    assert expected - got == set(), "missed"
    assert got - expected == set(), "false alarms"


def test_a_second_check_changes_nothing(client):
    before = found()
    r = client.post("/api/check").json()
    assert (r["opened"], r["reopened"], r["resolved"], r["clearing"]) == (0, 0, 0, 0)
    assert found() == before


def test_twenty_quiet_days_raise_no_false_alarms(client):
    """Time passing on healthy servers must not create findings."""
    before = {x[1] for x in found()}
    r = client.post("/api/demo/advance", json={"days": 20})
    assert r.status_code == 200, r.text
    new = {x for x in found() if x[1] not in before}
    assert new == set()


def test_a_critical_finding_is_never_low_priority(client):
    rows = client.get("/api/findings?status=all").json()["rows"]
    assert all(r["priority"] in ("P1", "P2") for r in rows if r["severity"] == "Critical")
    assert all(r["priority"] != "P4" for r in rows if r["severity"] == "High")


def test_ambiguous_record_waits_for_a_person_then_is_used(client):
    m = client.get("/api/matches").json()
    assert len(m) == 1 and len(m[0]["servers"]) == 2 and m[0]["source"] == "backup"
    assert not [f for f in found() if f[1].startswith("shared-01")]
    chosen, other = m[0]["servers"]
    assert client.post(f"/api/matches/{m[0]['id']}", json={"asset_id": chosen["id"]}).status_code == 200
    assert client.get("/api/matches").json() == []
    assert [f[:2] for f in found() if f[1].startswith("shared-01")] == [("R023", other["hostname"])]


def test_saying_neither_leaves_the_record_unlinked(client):
    m = client.get("/api/matches").json()[0]
    r = client.post(f"/api/matches/{m['id']}", json={"asset_id": None}).json()
    assert r["reviews"] == 0 and any(u["hostname"] == "shared-01" for u in r["unlinked"])


def test_failed_or_partial_source_never_creates_missing_servers(client):
    before = found()
    for source, outage in (("virtualisation", "partial"), ("virtualisation", "failed"), ("security", "partial"), ("cmdb", "partial")):
        assert client.post(f"/api/sources/{source}/outage", json={"outage": outage}).status_code == 200
        r = client.post("/api/check").json()
        assert r["sources"][source]["status"] == "unhealthy"
        assert r["kpis"]["coverage"]["value"] is None and r["kpis"]["coverage"]["doubt"], "a figure built on bad data must be withheld"
        with db.read() as c:
            rows = db.rows(c, select(db.finding).where(db.finding.c.status.in_(("Assigned", "Reopened"))))
        assert [x["rule_id"] for x in rows].count("R028") == 1
        assert len([x for x in rows if x["rule_id"] != "R028"]) == len(before), "an outage must not open or close server findings"
        client.post(f"/api/sources/{source}/outage", json={"outage": None})
        client.post("/api/check")
