"""Several companies, access for each person, the collectors, and the inside of the servers."""
import copy
import importlib.util
import json
import os
from datetime import date, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select, update

from app.core import db
from app.sample_data import build
from app.services import scan
from conftest import FIXED

ROOT = Path(__file__).resolve().parents[2]
EUROPE, UK, INDIA = "Example Europe GmbH", "Example UK Ltd", "Example India Pvt Ltd"


def payload(name="new-host-01", uid="4c4c4544-0051-3510-8052-b4c04f564d31", **more):
    """A scan in the form that the collector sends."""
    d = dict(format=1, identity=dict(hostname=name, fqdn=f"{name}.corp.example.com", uuid=uid, serial="ABC1234", manufacturer="Dell Inc.", model="R650"),
             os=dict(name="Microsoft Windows Server 2022 Standard", last_boot="2026-12-10", last_update="2026-12-10"),
             interfaces=[dict(name="Ethernet", mac="AA-BB-CC-00-11-22", state="up", addresses=["10.20.7.7/24"], gateway="10.20.7.1")],
             accounts=[dict(name="Administrator", kind="local", enabled=True, admin=True, builtin=True), dict(name="CORP\\ben.carter", kind="domain", enabled=True, admin=True)],
             ports=[dict(port=443, protocol="tcp", address="0.0.0.0", process="w3wp.exe"), dict(port=6000, protocol="tcp", address="127.0.0.1", process="x")],
             software=[dict(name="Example Tool", version="1.0")])
    d.update(more)
    return d


@pytest.fixture
def key(client):
    client.sign_in("admin")
    made = client.post("/api/collectors", json={"name": "Test servers"}).json()["key"]
    client.sign_in("analyst")
    return made


def send(client, key, d):
    return client.post("/api/collect", content=json.dumps(d), headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})


def find(client, q):
    return client.get("/api/servers", params={"q": q}).json()["rows"]


def open_rules(client, asset_id):
    return {f["rule_id"] for f in client.get(f"/api/servers/{asset_id}").json()["findings"] if f["status"] in ("Assigned", "Reopened", "Awaiting review")}


# ---------- companies and access
def test_a_person_with_two_companies_never_sees_the_others(client):
    everything = {r["id"]: r["company"] for p in (1, 2, 3) for r in client.get(f"/api/servers?page={p}").json()["rows"]}
    findings = {r["id"]: r["company"] for p in (1, 2) for r in client.get(f"/api/findings?status=all&page={p}").json()["rows"]}
    fix = client.get("/api/findings?rule=R033").json()["rows"][0]
    client.sign_in("europe")
    mine = {EUROPE, UK}
    assert set(client.get("/api/session").json()["companies"]) == mine
    seen = [r for p in (1, 2) for r in client.get(f"/api/servers?page={p}").json()["rows"]]
    assert {r["company"] for r in seen} == mine and len(seen) == sum(c in mine for c in everything.values())
    for asset_id, company in everything.items():
        assert client.get(f"/api/servers/{asset_id}").status_code == (200 if company in mine else 404)
    for finding_id, company in findings.items():
        assert client.get(f"/api/findings/{finding_id}").status_code == (200 if company in mine else 404), company
    other = next(i for i, c in findings.items() if c == INDIA)
    for path, body in ((f"findings/{other}/done", {}), (f"findings/{other}/fix", {"option": "x"}), (f"findings/{other}/aside", {"kind": "false_alarm", "reason": "a long enough reason"}), (f"findings/{other}/reopen", {}), (f"findings/{other}/release", {})):
        assert client.post(f"/api/{path}", json=body).status_code == 404, path
    foreign = ("India", "Singapore", "Americas")
    for path in ("overview", "compliance", "companies", "decommissions", "corrections", "findings", "approvals", "matches", "rules", "session", "search?q=srv-app", "search?q=example", "inventory?kind=account",
                 "inventory/servers?kind=process&name=sshd", "findings.csv", "compliance.csv", "corrections.csv", "inventory.csv?kind=process&name=sshd"):
        r = client.get(f"/api/{path}")
        assert r.status_code == 200 and not [w for w in foreign if w in r.text], path
    for path in ("sources", "sources/cmdb/rows", "sources/cmdb/csv", "audit", "audit/verify", f"servers?company={INDIA}", "users", "collectors"):
        assert client.get(f"/api/{path}").status_code == 403, path
    for path, body in (("check", {}), ("demo/reset", {}), ("sources/cmdb/upload", {"content": "x"}), ("scans", {"scan": {}})):
        assert client.post(f"/api/{path}", json=body).status_code == 403, path
    assert client.get("/api/findings?company=" + UK).json()["total"] < client.get("/api/findings").json()["total"]
    assert fix


def test_an_approver_of_one_company_cannot_decide_for_another(client):
    client.sign_in("admin")
    assert client.post("/api/users", json={"username": "uk.approver", "name": "U K", "role": "infra_approver", "companies": [UK], "password": "test-only-password"}).status_code == 200
    client.sign_in("analyst")
    x = next(r for r in client.get("/api/findings?rule=R006").json()["rows"] if r["company"] != UK)
    assert client.post(f"/api/findings/{x['id']}/fix", json={"option": "correct"}).status_code == 200
    plan = client.get("/api/approvals").json()[0]["id"]
    client.sign_in("uk.approver")
    assert client.get("/api/approvals").json() == [] and client.post(f"/api/approvals/{plan}", json={"approve": True}).status_code == 404
    client.sign_in("infra")
    assert client.post(f"/api/approvals/{plan}", json={"approve": True}).json()["status"] == "done"


def test_the_companies_add_up_to_the_group(client):
    whole, rows = client.get("/api/overview").json(), client.get("/api/companies").json()["rows"]
    assert len(rows) == 6 and sum(r["in_service"] for r in rows) == whole["insights"]["in_service"]
    assert sum(r["servers"] for r in rows) == client.get("/api/servers").json()["total"]
    for k in ("completeness", "accuracy", "ownership", "coverage", "scanned", "chain"):
        assert sum(r["kpis"][k]["part"] for r in rows) == whole["last"]["summary"]["kpis"][k]["part"], k
    one = client.get("/api/overview?company=" + INDIA).json()
    india = next(r for r in rows if r["company"] == INDIA)
    assert one["insights"]["in_service"] == india["in_service"] and one["last"]["summary"]["kpis"]["accuracy"]["value"] == india["kpis"]["accuracy"]["value"]
    assert sum(sum(v.values()) for v in one["severity"].values()) == india["open"] == client.get("/api/findings?company=" + INDIA).json()["total"]
    report = client.get("/api/compliance?company=" + INDIA).json()
    assert report["whole"]["in_service"] == sum(a["servers"] for a in report["whole"]["applications"]) == india["in_service"]


def test_two_companies_may_use_the_same_name_and_address(client):
    for company, uid in ((EUROPE, "a-1"), (INDIA, "a-2")):
        client.post("/api/sources/cmdb/row", json={"values": {"ci_id": f"CI-T{uid}", "hostname": "erp-01.local", "ip": "192.168.1.5", "status": "live", "company": company, "site": "X", "application": "Payroll", "owner_email": "asha.rao@example.com"}})
        client.post("/api/sources/virtualisation/row", json={"values": {"vm_id": f"vm-t{uid}", "hostname": "erp-01.local", "ip": "192.168.1.5", "power_state": "running", "created_on": "2024-01-01", "company": company, "os": "Red Hat Enterprise Linux 9"}})
    assert client.post("/api/check").json()["reviews"] == 1, "only the question that was planted"
    rows = find(client, "erp-01.local")
    assert {r["company"] for r in rows} == {EUROPE, INDIA} and len(rows) == 2
    assert not any(open_rules(client, r["id"]) & {"R027", "R044", "R001", "R002"} for r in rows)


def test_users_are_managed_and_nobody_locks_himself_out(client):
    client.sign_in("admin")
    new = {"username": "New.Person", "name": "New Person", "role": "viewer", "companies": [], "password": "test-only-password"}
    assert client.post("/api/users", json=dict(new, password="short")).status_code == 400
    assert client.post("/api/users", json=dict(new, role="king")).status_code == 400
    assert client.post("/api/users", json=dict(new, password=None)).status_code == 400
    assert client.post("/api/users", json=new).status_code == 200
    client.sign_in("new.person")
    client.sign_in("admin")
    assert client.post("/api/users", json=dict(new, password=None, role="analyst", companies=[UK])).status_code == 200
    row = next(r for r in client.get("/api/users").json()["rows"] if r["username"] == "new.person")
    assert (row["role"], row["companies"], bool(row["last_sign_in"])) == ("analyst", [UK], True) and "password" not in json.dumps(row)
    client.sign_in("new.person")   # the password was kept
    client.sign_in("admin")
    client.post("/api/users", json=dict(new, password=None, active=False))
    assert client.post("/api/sign-in", json={"username": "new.person", "password": "test-only-password"}).status_code == 401
    for change in ({"role": "viewer"}, {"active": False}, {"companies": [UK]}):
        assert client.post("/api/users", json={"username": "admin", "name": "A", "role": "admin", **change}).status_code == 409


# ---------- collectors
def test_a_scan_is_received_matched_and_shown(client, key):
    r = send(client, key, payload(site="x"))
    assert r.status_code == 200 and r.json() == {"server": "new-host-01.corp.example.com", "record": "4c4c4544-0051-3510-8052-b4c04f564d31", "changes": 0}
    client.post("/api/check")
    row = find(client, "aa:bb:cc:00:11:22")[0]
    assert row["hostname"].startswith("new-host-01") and row["scanned"] and row["ip"] == "10.20.7.7"
    assert find(client, "ABC1234") and find(client, "corp\\ben.carter")
    inside = client.get(f"/api/servers/{row['id']}").json()["profile"]["inside"]
    ben = next(a for a in inside["accounts"] if "ben" in a["name"])
    assert ben["email"] == "ben.carter@example.com" and ben["person"]["phone"] and ben["person"]["active"]
    # the next scan shows what changed, and only that
    second = payload(software=[dict(name="Example Tool", version="2.0"), dict(name="Other", version="1")])
    second["accounts"].append(dict(name="intruder", kind="local", enabled=True, admin=True))
    assert send(client, key, second).json()["changes"] == 3
    texts = [c["text"] for c in client.get(f"/api/servers/{row['id']}").json()["profile"]["inside"]["changes"]]
    assert sorted(texts) == ["Added: Other (1)", "Added: intruder (administrator)", "Changed: Example Tool from 1.0 to 2.0"]
    assert send(client, key, second).json()["changes"] == 0
    client.post("/api/check")
    inventory = client.get("/api/inventory?kind=software&q=example tool").json()["rows"]
    assert [(x["name"], x["servers"], x["high"]) for x in inventory] == [("Example Tool", 1, "2.0")]


def test_a_scan_joins_the_server_it_belongs_to(client, key):
    vm = client.get("/api/sources/virtualisation/rows?q=srv-app-040").json()["rows"][0]
    swapped = vm["uuid"].split("-")
    swapped = "-".join(["".join(reversed([p[i:i + 2] for i in range(0, len(p), 2)])) for p in swapped[:3]] + swapped[3:])   # as some firmware reports it
    before = client.get("/api/servers").json()["total"]
    send(client, key, payload("other-name", swapped.upper()))
    client.post("/api/check")
    assert client.get("/api/servers").json()["total"] == before and find(client, "srv-app-040")[0]["scanned"]


def test_only_a_valid_key_can_send_and_it_can_do_nothing_else(client, key):
    client.cookies.clear()
    for bad in ("", "x", key + "x"):
        assert send(client, bad, payload()).status_code == 401
    head = {"Authorization": f"Bearer {key}"}
    assert client.get("/api/servers", headers=head).status_code == 401 and client.post("/api/check", headers=head).status_code == 401
    assert send(client, key, payload()).status_code == 200
    client.sign_in("admin")
    shown = client.get("/api/collectors")
    assert key not in shown.text and shown.json()["keys"][0]["last_used_at"]
    with db.read() as c:
        assert key not in json.dumps([db.rows(c, select(db.collector)), db.rows(c, select(db.audit))])
    assert client.post(f"/api/collectors/{shown.json()['keys'][0]['id']}/stop").status_code == 200
    assert send(client, key, payload()).status_code == 401
    assert client.post("/api/collectors/999/stop").status_code == 404


def test_the_key_decides_the_company(client):
    client.sign_in("admin")
    k = client.post("/api/collectors", json={"name": "India", "company": INDIA}).json()["key"]
    send(client, k, dict(payload(), company=EUROPE))
    client.post("/api/check")
    assert find(client, "new-host-01")[0]["company"] == INDIA


@pytest.mark.parametrize("bad", [{}, {"format": 2}, {"format": 1}, {"format": 1, "identity": {"hostname": "<b>"}}, {"format": 1, "identity": []}, {"format": 1, "identity": {"hostname": "a b"}}])
def test_a_useless_scan_is_refused(client, key, bad):
    assert send(client, key, bad).status_code == 422


def test_odd_values_inside_a_scan_are_dropped_not_fatal(client, key):
    odd = [None, 5, -1, 1e300, True, "x" * 9000, "\x00\ud800", [], {}, [[]], {"a": 1}, "2026-99-99", "<script>alert(1)</script>", "NaN"]
    for v in odd:
        d = payload(**{n: v for n in ("software", "accounts", "ports", "disks", "certificates", "interfaces", "processes", "services", "connections", "hardware", "os")})
        assert send(client, key, json.loads(json.dumps(d))).status_code == 200, v
        d = payload(**{n: [{f: v for f in fields}] for n, (_, fields) in scan.MANY.items()}, os={f: v for f in scan.ONE["os"]}, hardware={f: v for f in scan.ONE["hardware"]})
        assert send(client, key, json.loads(json.dumps(d))).status_code == 200, v
    assert client.post("/api/check").status_code == 200
    assert client.get(f"/api/servers/{find(client, 'new-host-01')[0]['id']}").status_code == 200


def test_a_password_that_slips_in_is_removed():
    d = scan.tidy(payload(services=[dict(name="svc", label="run --password=Secret123 --token: abc")], unexpected={"secret": "x"}))
    assert "Secret123" not in json.dumps(d) and "abc" not in d["services"][0]["label"] and "unexpected" not in d


def test_a_scan_file_can_be_uploaded(client):
    assert client.post("/api/scans", json={"scan": payload(), "company": UK}).status_code == 200
    client.post("/api/check")
    assert find(client, "new-host-01")[0]["company"] == UK


# ---------- the new checks
def test_limits_of_the_new_checks(client, key):
    """One day on each side of the limit."""
    day = lambda n: (FIXED + timedelta(days=n)).isoformat()
    def rules(**more):
        d = payload(**more)
        assert send(client, key, d).status_code == 200
        client.post("/api/check")
        return open_rules(client, find(client, "new-host-01")[0]["id"])
    client.post("/api/sources/cmdb/row", json={"values": {"ci_id": "CI-N", "hostname": "new-host-01.corp.example.com", "uuid": payload()["identity"]["uuid"], "status": "live", "environment": "development", "application": "Payroll", "owner_email": "asha.rao@example.com",
                                                          "company": UK, "site": "London DC3", "internet_facing": "yes", "serial": "abc1234"}})
    for tool in ("patching", "security"):
        assert client.post(f"/api/sources/{tool}/row", json={"values": {"record_id": "new-1", "hostname": "new-host-01.corp.example.com", "uuid": payload()["identity"]["uuid"], "last_seen": day(0)}}).status_code == 200
    assert rules() == set()
    system = lambda **k: dict(payload()["os"], **k)
    cert = lambda n: [dict(subject="www", expires_on=day(n))]
    assert "R036" in rules(certificates=cert(30)) and "R036" not in rules(certificates=cert(31))
    admin = lambda n: [dict(name="CORP\\ben.carter", kind="domain", enabled=True, admin=True, last_logon=day(-n))]
    assert "R033" in rules(accounts=admin(91)) and "R033" not in rules(accounts=admin(90))
    assert "R038" in rules(disks=[dict(name="C:", size_gb=100, free_gb=10)]) and "R038" not in rules(disks=[dict(name="C:", size_gb=100, free_gb=10.1)])
    assert "R041" in rules(os=system(last_boot=day(-91))) and "R041" not in rules(os=system(last_boot=day(-90)))
    assert "R042" in rules(os=system(last_update=day(-46))) and "R042" not in rules(os=system(last_update=day(-45)))
    listen = lambda port, address="0.0.0.0": [dict(port=port, protocol="tcp", address=address)]
    assert "R035" in rules(ports=listen(3389)) and "R035" not in rules(ports=listen(3389, "127.0.0.1")), "Remote Desktop matters on a server that faces the internet"
    off = [dict(name="ivan.novak", kind="local", enabled=False, admin=True)]
    assert "R032" not in rules(accounts=off) and "R032" in rules(accounts=[dict(off[0], enabled=True)])
    stopped = lambda start: [dict(name="edr", label="EDR Agent", state="stopped", start=start)]
    assert "R039" in rules(services=stopped("auto")) and "R039" not in rules(services=stopped("disabled"))
    other = payload()["identity"]
    assert "R043" in rules(identity=dict(other, serial="ZZZ")) and "R043" not in rules(identity=dict(other, serial="To be filled by O.E.M."))


def test_nothing_is_concluded_without_trusted_data(client):
    """When the directory or the people list cannot be trusted, their checks wait: nothing opens and nothing closes."""
    before = {(f["rule_id"], f["name"], f["status"]) for f in client.get("/api/findings?area=Accounts").json()["rows"]}
    assert {b[0] for b in before} == {"R032", "R033", "R034"}
    for source in ("people", "accounts", "scan"):
        client.post(f"/api/sources/{source}/outage", json={"outage": "partial"})
        r = client.post("/api/check").json()
        assert r["sources"][source]["status"] == "unhealthy", source
        assert {(f["rule_id"], f["name"], f["status"]) for f in client.get("/api/findings?area=Accounts").json()["rows"]} == before, source
        client.post(f"/api/sources/{source}/outage", json={"outage": None})
        client.post("/api/check")


def test_the_inventory_agrees_with_the_servers(client):
    """The totals are prepared at each check. They must be the same as counting the servers one by one."""
    for kind in ("software", "account", "port", "certificate"):
        for r in client.get(f"/api/inventory?kind={kind}").json()["rows"][:4]:
            found = client.get("/api/inventory/servers", params={"kind": kind, "name": r["name"]}).json()
            assert found["total"] >= r["servers"] > 0, r
        parts = [client.get(f"/api/inventory?kind={kind}&company={x}").json()["rows"] for x in client.get("/api/session").json()["companies"]]
        first = client.get(f"/api/inventory?kind={kind}").json()["rows"][0]
        assert sum(r["servers"] for rows in parts for r in rows if r["name"] == first["name"]) == first["servers"]


def test_a_retiring_server_shows_who_still_uses_it(client):
    row = find(client, "pay-legacy-01")[0]
    p = client.get(f"/api/servers/{row['id']}").json()["profile"]
    assert {x["hostname"].split(".")[0] for x in p["used_by"]} == {"srv-app-001", "srv-app-014"} and p["uses"]
    user = client.get(f"/api/servers/{p['used_by'][0]['id']}").json()["profile"]
    assert row["id"] in [x["id"] for x in user["uses"]]


def test_the_sample_is_a_scan_like_any_other():
    rows, _ = build(FIXED)
    assert len(rows["scan"]) > 120
    for d in rows["scan"].values():
        clean = scan.tidy(copy.deepcopy(d))
        for part in scan.MANY:
            assert len(clean[part]) == len(d[part]), part


# ---------- the collector programs
@pytest.fixture
def linux(tmp_path):
    spec = importlib.util.spec_from_file_location("collect", ROOT / "collector" / "collect.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    files = {
        "/etc/os-release": 'PRETTY_NAME="Red Hat Enterprise Linux 9.4 (Plow)"\nVERSION_ID="9.4"\n', "/proc/sys/kernel/hostname": "web01.corp.example.com", "/proc/stat": "cpu 1 2\nbtime 1765843200\n",
        "/proc/cpuinfo": "".join(f"processor : {i}\nmodel name : Test CPU\nphysical id : 0\ncore id : {i // 2}\n\n" for i in range(4)), "/proc/meminfo": "MemTotal:       16384000 kB\n",
        "/sys/class/dmi/id/product_uuid": "4c4c4544-0051-3510-8052-b4c04f564d31\n", "/sys/class/dmi/id/sys_vendor": "VMware, Inc.", "/sys/class/dmi/id/product_name": "VMware7,1", "/sys/class/dmi/id/product_serial": "VMware-42",
        "/sys/class/net/ens192/address": "00:50:56:aa:bb:cc", "/sys/class/net/ens192/operstate": "up", "/sys/class/net/ens192/speed": "10000", "/sys/class/net/lo/address": "00:00:00:00:00:00",
        "/proc/net/route": "Iface\tDestination\tGateway\tFlags\nens192\t00000000\t0100140A\t0003\n", "/etc/resolv.conf": "nameserver 10.20.255.53\n",
        "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/bin:/sbin/nologin\njane:x:1000:1000:Jane Doe,,,:/home/jane:/bin/bash\nsvc_app:x:1001:1001::/home/svc:/sbin/nologin\nmax:x:1002:1002:Max:/home/max:/bin/bash\n",
        "/etc/shadow": "root:$6$HASHROOT:19700:0:99999:7:::\njane:$6$HASHJANE:20000:0:90:7:::\nmax:!$6$HASHMAX:20000:0:99999:7:::\n", "/etc/group": "wheel:x:10:jane\nusers:x:100:max\n",
        "/proc/123/status": "Name:\tsshd\nUid:\t0\t0\t0\t0\nVmRSS:\t   9216 kB\n", "/proc/124/status": "Name:\tsshd\nUid:\t0\t0\t0\t0\nVmRSS:\t   1024 kB\n", "/proc/2/status": "Name:\tkthreadd\nUid:\t0\n", "/proc/123/cmdline": "sshd --password=NEVER",
        "/proc/net/tcp": "  sl  local_address rem_address   st tx rx tr when uid timeout inode\n   0: 00000000:0016 00000000:0000 0A 0:0 0:0 0 0 0 555 1\n   1: 0500140A:C350 0900140A:1538 01 0:0 0:0 0 0 0 556 1\n   2: 0500140A:0016 0700140A:D431 01 0:0 0:0 0 0 0 557 1\n   3: 0500140A:C351 147100CB:01BB 01 0:0 0:0 0 0 0 559 1\n",
        "/proc/net/tcp6": "  sl  local_address\n   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 558 1\n", "/etc/exports": "# none\n/srv/data 10.0.0.0/8(ro)\n", "/etc/cron.d/backup": "x",
    }
    for name, text in files.items():
        f = tmp_path / "root" / name[1:]
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8", newline="\n")
    answers = {"ip": "1: lo    inet 127.0.0.1/8 scope host lo\n2: ens192    inet 10.20.0.5/24 brd 10.20.0.255 scope global ens192\n2: ens192    inet6 fe80::1/64 scope link\n", "rpm": "openssl\t3.0.7-27.el9\tRed Hat, Inc.\t1764547200\nbash\t5.1-9\t(none)\t1700000000\n",
               "who": "jane pts/0 2026-12-22 09:12 (10.1.1.1)\n", "hostname": "web01.corp.example.com\n"}
    r = m.Reader((tmp_path / "root").as_posix())
    def run(*command):
        if command[:2] == ("systemctl", "list-unit-files"):
            return "sshd.service enabled enabled\nedr-agent.service enabled enabled\nchecker.service static -\n"
        if command[:2] == ("systemctl", "list-units"):
            return "sshd.service loaded active running OpenSSH server\nedr-agent.service loaded failed failed EDR Agent\nold.service not-found inactive dead old\nchecker.service loaded active exited Check\n"
        return answers.get(command[0], "")
    r.run = run
    return m, r


def test_the_linux_collector_reads_a_server(linux):
    m, r = linux
    raw = json.loads(json.dumps(m.scan(r, site="Berlin")))
    text = json.dumps(raw)
    assert "HASH" not in text and "NEVER" not in text, "neither password hashes nor command lines may ever leave the server"
    d = scan.tidy(raw)
    assert d["identity"] | {"timezone": None} == dict(hostname="web01", fqdn="web01.corp.example.com", domain="corp.example.com", uuid="4c4c4544-0051-3510-8052-b4c04f564d31", serial="VMware-42", manufacturer="VMware, Inc.", model="VMware7,1", kind="virtual", asset_tag=None, timezone=None, site="Berlin")
    assert (d["hardware"]["sockets"], d["hardware"]["cores"], d["hardware"]["threads"], d["hardware"]["memory_gb"]) == (1, 2, 4, 15.6)
    assert d["interfaces"] == [dict(name="ens192", mac="00:50:56:aa:bb:cc", state="up", speed="10000 Mbit/s", addresses=["10.20.0.5/24", "fe80::1/64"], gateway="10.20.0.1", dns=["10.20.255.53"], dhcp=None)]
    assert scan.addresses(d) == ["10.20.0.5"]
    assert [(p["port"], p["address"]) for p in d["ports"]] == [(22, "0.0.0.0"), (631, "::1")]
    assert [(c["address"], c["port"]) for c in d["connections"]] == [("10.20.0.9", 5432), ("203.0.113.20", 443)], "incoming sessions are not dependencies"
    people = {a["name"]: (a["enabled"], a["admin"], a["kind"], a["password_never_expires"]) for a in d["accounts"]}
    assert people == {"root": (True, True, "local", True), "jane": (True, True, "local", False), "svc_app": (False, False, "service", None), "max": (False, False, "local", True)}
    assert [(p["name"], p["count"], p["memory_mb"], p["account"]) for p in d["processes"]] == [("sshd", 2, 10.0, "root")]
    assert {s["name"]: (s["state"], s["start"]) for s in d["services"]} == {"sshd": ("running", "auto"), "edr-agent": ("stopped", "auto"), "checker": ("finished", "on demand")}
    assert {s["name"] for s in d["software"]} == {"openssl", "bash"} and d["os"]["last_update"] in ("2025-12-01", "2025-11-30") and d["os"]["last_boot"]
    assert d["shares"][0]["name"] == "/srv/data" and d["sessions"][0]["account"] == "jane"


def test_the_linux_collector_survives_an_empty_system(linux, tmp_path):
    m, _ = linux
    r = m.Reader((tmp_path / "nothing").as_posix())
    r.run = lambda *a: ""
    assert scan.tidy(json.loads(json.dumps(m.scan(r))))["identity"]["hostname"]


def test_collectors_can_be_downloaded(client):
    for system, word in (("windows", "ConvertTo-Json"), ("linux", "/proc/net")):
        r = client.get(f"/api/collectors/script/{system}")
        assert r.status_code == 200 and word in r.text
    assert client.get("/api/collectors/script/other").status_code == 404


def test_old_records_without_the_new_fields_still_work(client):
    """After an upgrade the stored records have no company, serial number and so on until the next read."""
    with db.write() as c:
        for t in (db.source_row, db.snapshot):
            for r in db.rows(c, select(t).where(t.c.source.in_(("cmdb", "people", "ipam", "dns", "virtualisation", "patching")))):
                old = {k: v for k, v in r["data"].items() if k not in ("company", "site", "serial", "support_group", "cost_centre", "department", "phone", "record_id" if r["source"] == "ipam" else "")}
                c.execute(update(t).where(t.c.source == r["source"], t.c.key == r["key"]).values(data=old))
    assert client.post("/api/check").status_code == 200
    for path in ("overview", "companies", "servers", "compliance", "corrections", "decommissions", "sources/ipam/rows"):
        assert client.get("/api/" + path).status_code == 200, path
    assert os.environ["PLATFORM_DATA_MODE"] == "DEMO" and date.today()
