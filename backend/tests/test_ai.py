"""The AI path: what is sent, what comes back, and what happens when the service fails."""
import json
import threading

import pytest
from sqlalchemy import select

import fake_ai
from app.core import audit, db
from app.services import ai

LEAKS = ("corp.example.com", "@example.com", "Asha Rao", "Example India", "Example Europe", "10.20.", "pay-legacy", "Payments")


@pytest.fixture(params=["responses", "chat"])
def service(request, monkeypatch):
    server = fake_ai.start()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    fake_ai.Service.seen.clear()
    fake_ai.Service.mode = "good"
    for k, v in dict(AI_API_KEY="test-key-value", AI_URL=f"http://127.0.0.1:{server.server_port}/v1", AI_STYLE=request.param, AI_MODEL="practice").items():
        monkeypatch.setenv(k, v)
    yield fake_ai.Service
    server.shutdown()
    server.server_close()


def pick(client, q):
    return client.get("/api/findings", params={"q": q}).json()["rows"][0]


def test_everything_works_without_a_key(client):
    x = pick(client, "pay-legacy")
    d = client.get(f"/api/reports/finding/{x['id']}").json()
    r = d["report"]
    assert d["ai"] is None and d["connection"]["on"] is False
    assert len(r["whys"]) == 5 and r["whys"][0]["proven"] and r["root"] and r["now"] and r["later"] and r["timeline"] and r["impact"] and r["verify"]
    s = client.get(f"/api/reports/server/{x['asset_id']}").json()["report"]
    assert s["doing"] and s["change"][0]["id"] == x["id"] and s["numbers"] and s["people"]
    b = client.get("/api/reports/briefing").json()["report"]
    assert b["first"] and b["counts"]["open"] > 50
    r = client.post(f"/api/ai/finding/{x['id']}")
    assert r.status_code == 400 and "AI_API_KEY" in r.json()["error"]["message"]
    assert client.sign_in("admin").post("/api/ai/test").status_code == 400


def test_every_finding_and_every_server_has_a_report(client):
    with db.read() as c:
        found, servers = [i for i, in c.execute(select(db.finding.c.id))], [i for i, in c.execute(select(db.asset.c.id))]
    assert len(found) > 60 and len(servers) > 140
    for i in found:
        r = client.get(f"/api/reports/finding/{i}")
        assert r.status_code == 200 and all(w["a"] for w in r.json()["report"]["whys"]), i
    for i in servers:
        assert client.get(f"/api/reports/server/{i}").status_code == 200, i


@pytest.mark.parametrize("q", ["what should I do first today?", "which retired servers are still running", "which certificates end soon", "who still has access although they left", "which servers have no backup",
                               "what changed in the last week", "how does an approval work", "pay-legacy-01", "F-1", "xyzzy nothing of the kind", "'; drop table finding; --", "%%%", "<script>alert(1)</script>"])
def test_the_assistant_answers_without_a_key(client, q):
    d = client.post("/api/ai/ask", json={"question": q}).json()
    assert d["text"] and "script" not in d["text"]


def test_a_report_hides_every_name_and_puts_it_back(client, service):
    x = pick(client, "pay-legacy")
    d = client.post(f"/api/ai/finding/{x['id']}")
    assert d.status_code == 200, d.text
    sent = service.seen[-1]
    assert sent["key"] == "Bearer test-key-value" and sent["agent"] == "asset-manager" and "temperature" not in sent["body"]
    text = json.dumps(sent["body"])
    assert not [w for w in LEAKS if w in text]
    if sent["path"].endswith("/responses"):
        assert sent["body"]["store"] is False and sent["body"]["text"]["format"]["strict"] is True
    content = d.json()["content"]
    assert "pay-legacy-01" in content["summary"] and content["recommended_fix"] == "decommission"
    again = client.get(f"/api/reports/finding/{x['id']}").json()
    assert again["ai"]["model"] == "practice" and again["ai"]["old"] is False
    assert any(h["actor"] == "AI" for h in client.get(f"/api/findings/{x['id']}").json()["events"])
    status = client.get("/api/ai").json()
    assert status["on"] and status["used"]["requests"] == 1 and status["used"]["tokens"] == 1234 and status["notes"][0]["href"].startswith("#/findings/")
    assert "test-key-value" not in client.get("/api/ai").text


def test_servers_the_day_and_questions(client, service):
    x = pick(client, "pay-legacy")
    s = client.post(f"/api/ai/server/{x['asset_id']}").json()["content"]
    assert s["changes"][0]["finding"] == x["id"] and "pay-legacy-01" in s["summary"]
    b = client.post("/api/ai/briefing").json()["content"]
    assert b["priorities"] and "server-" not in b["priorities"][0]["what"]
    a = client.post("/api/ai/ask", json={"question": "What is pay-legacy-01.corp.example.com doing?"}).json()
    assert a["by"] == "practice" and "pay-legacy-01" in a["text"] and 999999 not in a["findings"]
    assert all(w not in json.dumps([r["body"] for r in service.seen]) for w in LEAKS)
    assert client.sign_in("admin").post("/api/ai/test").json()["ok"]


@pytest.mark.parametrize("mode,words", [("401", "refused the key"), ("403", "does not allow"), ("404", "AI_MODEL"), ("429", "credit"), ("500", "HTTP 500"), ("refusal", "declined"), ("cut", "cut off"), ("nonsense", "could not be read")])
def test_a_failing_service_is_explained_and_changes_nothing(client, service, mode, words):
    service.mode = mode
    x = pick(client, "pay-legacy")
    r = client.post(f"/api/ai/finding/{x['id']}")
    assert r.status_code == 502 and words in r.json()["error"]["message"] and "secret" not in r.text and "test-key-value" not in r.text
    assert client.get(f"/api/reports/finding/{x['id']}").json()["ai"] is None
    a = client.post("/api/ai/ask", json={"question": "which servers have no backup"}).json()
    assert words in a["problem"] and a["text"]   # the built-in answer takes over


def test_an_older_service_and_invented_answers(client, service):
    x = pick(client, "pay-legacy")
    service.mode = "no-schema"
    assert client.post(f"/api/ai/finding/{x['id']}").status_code == 200 and len(service.seen) == 2
    assert client.get("/api/ai").json()["used"]["requests"] == 2   # the second attempt counts as well
    service.mode = "invented"
    assert client.post(f"/api/ai/finding/{x['id']}").json()["content"]["recommended_fix"] == ""
    assert {c["finding"] for c in client.post(f"/api/ai/server/{x['asset_id']}").json()["content"]["changes"]} == {0}


def test_limits_and_rights(client, service, monkeypatch):
    x = pick(client, "pay-legacy")
    monkeypatch.setenv("AI_DAILY_LIMIT", "1")
    assert client.post(f"/api/ai/finding/{x['id']}").status_code == 200
    r = client.post(f"/api/ai/finding/{x['id']}")
    assert r.status_code == 429 and len(service.seen) == 1
    monkeypatch.setenv("AI_DAILY_LIMIT", "50")
    assert client.post("/api/ai/test").status_code == 403
    client.sign_in("viewer")
    assert client.post(f"/api/ai/finding/{x['id']}").status_code == 403 and client.get(f"/api/ai/preview/finding/{x['id']}").status_code == 403
    assert client.post("/api/ai/ask", json={"question": "what is first today"}).json().get("by") in (None, "")   # a viewer never spends money
    client.sign_in("admin").post("/api/users", json=dict(username="uk", name="Uma King", role="analyst", companies=["Example UK Ltd"], password="another-test-only-1"))
    client.cookies.clear()
    assert client.post("/api/sign-in", json={"username": "uk", "password": "another-test-only-1"}).status_code == 200
    assert client.get(f"/api/reports/finding/{x['id']}").status_code == 404 and client.post(f"/api/ai/finding/{x['id']}").status_code == 404 and client.get(f"/api/ai/preview/server/{x['asset_id']}").status_code == 404
    assert "pay-legacy" not in client.get("/api/reports/briefing").text and not client.get("/api/ai").json()["notes"]
    with db.read() as c:
        assert audit.verify(c)["ok"]


def test_an_address_without_encryption_is_refused(client, monkeypatch):
    monkeypatch.setenv("AI_API_KEY", "x-key")
    monkeypatch.setenv("AI_URL", "http://ai.example.com/v1")
    d = client.get("/api/ai").json()
    assert not d["on"] and "https" in d["problem"]
    assert client.post(f"/api/ai/finding/{pick(client, 'pay-legacy')['id']}").status_code == 400


def test_a_pasted_key_works_without_a_restart(client, monkeypatch, tmp_path):
    file = tmp_path / "settings.env"
    file.write_text("# settings\nAI_API_KEY=\n", encoding="utf-8")
    monkeypatch.setenv("ENV_FILE", str(file))
    assert client.get("/api/ai").json()["on"] is False
    file.write_text("# settings\nAI_API_KEY=pasted-now\n", encoding="utf-8")
    d = client.get("/api/ai").json()
    assert d["on"] and d["model"] == "gpt-6-astra" and d["host"] == "api.openai.com" and d["style"] == "responses"


def test_reports_after_a_check(client, service, monkeypatch):
    monkeypatch.setenv("AI_AUTO_REPORTS", "2")
    assert client.sign_in("admin").post("/api/check").status_code == 200
    ai._busy.acquire(timeout=20)   # wait until the background work is done
    ai._busy.release()
    assert len([n for n in client.get("/api/ai").json()["notes"] if n["created_by"] == "AI reports"]) == 2


def test_the_mask_keeps_the_same_word_for_the_same_name():
    m = ai.Mask().add("person", "Asha Rao", "asha.rao@example.com")
    m.server("web-1.corp.example.com")
    d = m.hide(dict(a="web-1 and WEB-1.corp.example.com on 10.1.2.3 and 10.1.2.3", b=["Asha Rao", "new.person@example.org"], n=7))
    assert d["a"] == "server-1 and server-1 on address-1 and address-1" and d["b"] == ["person-1", "person-3"] and d["n"] == 7
    assert m.show(d)["b"] == ["Asha Rao", "new.person@example.org"]
