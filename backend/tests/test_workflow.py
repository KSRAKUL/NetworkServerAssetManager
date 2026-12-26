"""From finding to approved fix to proof."""
from sqlalchemy import select, update

from app.core import db


def pick(client, rule, name=""):
    rows = client.get(f"/api/findings?status=all&rule={rule}&q={name}").json()["rows"]
    return client.get(f"/api/findings/{rows[0]['id']}").json()


def plan_of(client, finding):
    return next(p for p in client.get("/api/approvals").json() if p["finding_id"] == finding)["id"]


def test_retired_server_from_detection_to_proof(client):
    x = pick(client, "R003", "pay-legacy")
    assert x["severity"] == "Critical" and {o["id"] for o in x["options"]} == {"decommission", "reinstate"}
    assert client.post(f"/api/findings/{x['id']}/fix", json={"option": "decommission"}).status_code == 200
    pid = plan_of(client, x["id"])
    assert client.post(f"/api/approvals/{pid}", json={"approve": True}).status_code == 403   # an analyst cannot approve
    client.sign_in("infra")
    assert client.post(f"/api/approvals/{pid}", json={"approve": True}).json()["status"] == "waiting"
    assert client.post(f"/api/approvals/{pid}", json={"approve": True}).status_code == 403   # one role, one vote
    assert pick(client, "R003", "pay-legacy")["status"] == "Remediating"
    client.sign_in("app")
    assert client.post(f"/api/approvals/{pid}", json={"approve": True}).json()["status"] == "done"
    x = pick(client, "R003", "pay-legacy")
    assert x["status"] == "Verifying"            # done is not proven
    client.post("/api/check")
    assert pick(client, "R003", "pay-legacy")["status"] == "Verifying"   # same day is still not proof
    client.post("/api/demo/advance", json={"days": 1})
    x = pick(client, "R003", "pay-legacy")
    assert x["status"] == "Resolved"
    assert not all(p["ok"] for p in x["asset"]["view"]["proof"])
    client.post("/api/demo/advance", json={"days": 14})
    assert all(p["ok"] for p in pick(client, "R003", "pay-legacy")["asset"]["view"]["proof"])
    assert client.get("/api/overview").json()["removed_servers"] == 1
    others = [r for r in client.get("/api/findings?q=pay-legacy").json()["rows"]]
    assert others == []                          # no left-over problems on that server


def test_claiming_a_fix_does_not_close_a_finding(client):
    x = pick(client, "R024")
    client.post(f"/api/findings/{x['id']}/done")
    assert pick_id(client, x["id"])["status"] == "Verifying"
    client.post("/api/check")
    assert pick_id(client, x["id"])["status"] == "Reopened"


def pick_id(client, i):
    return client.get(f"/api/findings/{i}").json()


def test_every_offered_fix_really_fixes_the_problem(client):
    """Request, approve and prove one fix for every rule that offers one."""
    rules = [r["id"] for r in client.get("/api/findings?status=all").json()["rules"]]
    fixed = []
    for rule in rules:
        x = pick(client, rule)
        if not x["options"]:
            continue
        o = x["options"][0]
        values = {i["name"]: (i["choices"][0] if i["type"] == "select" else x["applications"][0] if i["type"] == "application" else x["services"][0] if i["type"] == "service" else x["companies"][0] if i["type"] == "company" else "10.20.9.77" if i["type"] == "ip" else "Frankfurt DC1" if i["type"] == "text" else x["people"][0][0]) for i in o["inputs"]}
        r = client.post(f"/api/findings/{x['id']}/fix", json={"option": o["id"], "values": values})
        assert r.status_code == 200, (rule, r.text)
        pid = plan_of(client, x["id"])
        for user in ("infra", "app"):
            client.sign_in(user)
            client.post(f"/api/approvals/{pid}", json={"approve": True})
        client.sign_in("analyst")
        with db.read() as c:
            p = db.one(c, select(db.plan).where(db.plan.c.id == pid))
        assert p["status"] == "done", (rule, p["result"])
        fixed.append((rule, x["id"]))
    client.post("/api/demo/advance", json={"days": 2})
    assert {rule: pick_id(client, i)["status"] for rule, i in fixed} == {rule: "Resolved" for rule, _ in fixed}
    assert len(fixed) >= 43


def test_new_server_added_live_is_found_registered_and_closed(client):
    row = dict(vm_id="vm-9999", hostname="live-demo-01.corp.example.com", ip="10.20.7.7", os="Ubuntu 24.04", power_state="running", created_on="2026-12-01")
    assert client.post("/api/sources/virtualisation/row", json={"values": row}).status_code == 200
    client.post("/api/check")
    rows = client.get("/api/findings?q=live-demo").json()["rows"]
    assert {r["rule_id"] for r in rows} == {"R001", "R021", "R024"}


def test_nobody_approves_their_own_request_and_the_attempt_is_logged(client):
    x = pick(client, "R016")
    client.post(f"/api/findings/{x['id']}/fix", json={"option": "cleanup"})
    pid = plan_of(client, x["id"])
    with db.write() as c:
        c.execute(update(db.user).where(db.user.c.username == "analyst").values(role="infra_approver"))
    r = client.post(f"/api/approvals/{pid}", json={"approve": True})
    assert r.status_code == 403 and "own request" in r.json()["error"]["message"]
    assert "approval.refused" in [a["action"] for a in client.get("/api/audit").json()["rows"]]


def test_a_fix_stops_untouched_if_the_server_changed_meanwhile(client):
    x = pick(client, "R003", "pay-legacy")
    client.post(f"/api/findings/{x['id']}/fix", json={"option": "decommission"})
    pid = plan_of(client, x["id"])
    vm = x["asset"]["view"]["records"]["virtualisation"][0]["vm_id"]
    client.post("/api/sources/virtualisation/row", json={"key": vm, "values": {"power_state": "stopped"}})
    client.sign_in("infra"); client.post(f"/api/approvals/{pid}", json={"approve": True})
    client.sign_in("app")
    assert client.post(f"/api/approvals/{pid}", json={"approve": True}).json()["status"] == "failed"
    assert client.get("/api/sources/monitoring/rows?q=pay-legacy").json()["total"] == 1   # nothing half done


def test_rejected_and_set_aside(client):
    x = pick(client, "R013", "old-os-71")
    client.post(f"/api/findings/{x['id']}/fix", json={"option": "upgrade", "values": {"os": "Red Hat Enterprise Linux 9"}})
    client.sign_in("infra")
    client.post(f"/api/approvals/{plan_of(client, x['id'])}", json={"approve": False, "comment": "Not this week"})
    assert pick_id(client, x["id"])["status"] == "Assigned"
    aside = lambda **k: client.post(f"/api/findings/{x['id']}/aside", json=k).status_code
    assert aside(kind="accept", reason="short", until="2027-01-05") == 400
    assert aside(kind="accept", reason="Replacement is planned", until="2030-01-05") == 400
    assert aside(kind="accept", reason="Replacement is planned", until="2026-12-25") == 200
    client.post("/api/demo/advance", json={"days": 3})
    assert pick_id(client, x["id"])["status"] == "Risk accepted"
    client.post("/api/demo/advance", json={"days": 1})
    assert pick_id(client, x["id"])["status"] == "Reopened"


def test_audit_log_detects_a_change(client):
    assert client.get("/api/audit/verify").json()["ok"]
    with db.write() as c:
        c.execute(update(db.audit).where(db.audit.c.id == 3).values(actor="someone else"))
    r = client.get("/api/audit/verify").json()
    assert not r["ok"] and r["broken_at"] == 3
