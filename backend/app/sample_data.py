"""A made-up estate for DEMO mode, with known problems planted in it. EXPECTED lists what was planted; it never
uses the rule code, so the tests compare two independent answers."""
import random
import uuid
from datetime import date, timedelta

from . import sample_inside as inside

DOMAIN = "corp.example.com"
APPS = [("Payments", "Card payments"), ("Online Store", "Digital sales"), ("Payroll", "People services"),
        ("Data Warehouse", "Reporting"), ("Customer Portal", "Customer service"), ("Claims", "Operations"),
        ("Logistics", "Supply chain"), ("Intranet", "Workplace")]
PEOPLE = ["Asha Rao", "Ben Carter", "Chen Wei", "Dina Haddad", "Elena Petrova", "Farid Khan", "Grace Obi", "Hugo Silva"]
GOOD_OS = ["Microsoft Windows Server 2019 Standard", "Microsoft Windows Server 2022 Datacenter",
           "Red Hat Enterprise Linux 8", "Red Hat Enterprise Linux 9"]


def build(today):
    rnd = random.Random(42)
    d = lambda days: (today - timedelta(days=days)).isoformat()
    s = {k: {} for k in ("cmdb", "virtualisation", "cloud", "patching", "monitoring", "backup", "security", "people", "applications", "dns", "ipam", "decommissions", "companies", "accounts")}
    expected = set()
    mails = [n.lower().replace(" ", ".") + "@example.com" for n in PEOPLE]
    for name, mail in zip(PEOPLE, mails):
        s["people"][mail] = dict(email=mail, name=name, active=True)
    for gone in ("ivan.novak@example.com", "julia.meyer@example.com"):
        s["people"][gone] = dict(email=gone, name=gone.split("@")[0].replace(".", " ").title(), active=False)
    for i, (app, service) in enumerate(APPS):
        s["applications"][app] = dict(application=app, business_service=service, owner_email=mails[i], status="active", retired_on=None)

    def tool(source, host, uid, os, age=0):
        rid = f"{source[:3]}-{len(s[source]) + 1001}"
        s[source][rid] = dict(record_id=rid, hostname=host if source in ("patching", "security") else host.split(".")[0],
                              uuid=uid if source in ("patching", "security") else None, os=os, last_seen=d(age))
        return s[source][rid]

    def register(host, ip, where=("dns", "ipam")):
        if "dns" in where:
            rid = f"dns-{len(s['dns']) + 1001}"
            s["dns"][rid] = dict(record_id=rid, hostname=host, address=ip, record_type="A")
        if "ipam" in where:
            s["ipam"][ip] = dict(record_id=ip, ip=ip, hostname=host, subnet=ip.rsplit(".", 1)[0] + ".0/24", status="used")

    def request(host, asked, target=None, done=None):
        rid = f"DR{len(s['decommissions']) + 2001}"
        s["decommissions"][rid] = dict(request_id=rid, hostname=host, status="open" if done is None else "completed", requested_on=d(asked),
                                       target_on=None if target is None else d(target), completed_on=None if done is None else d(done), requested_by="Service desk")

    count = iter(range(1, 10_000))

    def server(short, kind="virtualisation", env="production", os=None, app=None, tier=None, tools=True, cmdb=True, domain=DOMAIN):
        host, n = f"{short}.{domain}", next(count)
        uid = f"i-{rnd.getrandbits(68):017x}" if kind == "cloud" else str(uuid.UUID(int=rnd.getrandbits(128), version=4))
        os = os or rnd.choice(GOOD_OS)
        ip = f"10.{ {'virtualisation': 20, 'cloud': 40, 'physical': 60}[kind]}.{n // 250}.{n % 250 + 1}"
        app = app or rnd.choice(APPS)[0]
        if kind != "physical":
            vid = uid if kind == "cloud" else f"vm-{1000 + n}"
            s[kind][vid] = dict(vm_id=vid, hostname=host, uuid=uid, ip=ip, os=os, power_state="running",
                                created_on=d(rnd.randint(200, 1500)), stopped_on=None,
                                tag_environment=env if kind == "cloud" and cmdb else None, tag_owner=s["applications"][app]["owner_email"] if kind == "cloud" and cmdb else None)
        if cmdb:
            ci = f"CI{10000 + n}"
            s["cmdb"][ci] = dict(ci_id=ci, hostname=host, uuid=uid, ip=ip, os=os, status="live", server_type=kind,
                                 environment=env, criticality=tier or rnd.choice(["tier_2", "tier_3", "tier_3", "tier_4"]),
                                 application=app, owner_email=s["applications"][app]["owner_email"], internet_facing=False,
                                 retired_on=None, last_discovered=d(1))
        if tools:
            for t in ("patching", "monitoring", "backup", "security"):
                tool(t, host, uid, os)
            register(host, ip)
        return host

    ci = lambda h: next(r for r in s["cmdb"].values() if r["hostname"] == h)
    vm = lambda h: next(r for k in ("virtualisation", "cloud") for r in s[k].values() if r["hostname"] == h)
    drop = lambda src, h: [s[src].pop(k) for k in [k for k, r in s[src].items() if r["hostname"].split(".")[0] == h.split(".")[0]]]
    plant = lambda rule, h, sev: expected.add((rule, h, sev))
    envs = ["production"] * 5 + ["test"] * 2 + ["development"] * 2 + ["dr"]
    for i in range(46):
        server(f"srv-app-{i + 1:03d}", env=rnd.choice(envs))
    for i in range(20):
        server(f"cld-web-{i + 1:03d}", kind="cloud", env=rnd.choice(envs))
    for i in range(8):
        server(f"phy-db-{i + 1:02d}", kind="physical", env="production")

    # Retired on paper, still running
    for short, days, kind, os, tier in [("pay-legacy-01", 47, "virtualisation", None, "tier_2"),
                                        ("hr-old-02", 210, "virtualisation", "Microsoft Windows Server 2012 R2 Standard", None),
                                        ("shop-old-03", 95, "cloud", None, None), ("rpt-old-04", 130, "virtualisation", None, None)]:
        h = server(short, kind=kind, os=os, tier=tier, app="Payments" if "pay" in short else None)
        ci(h).update(status="retired", retired_on=d(days))
        if tier is None:
            ci(h)["criticality"] = None
        plant("R003", h, "Critical")
        if os:
            plant("R013", h, "Critical")
    # Running, never registered
    for short, kind in [("tmp-build-07", "virtualisation"), ("cld-lab-11", "cloud"), ("poc-ml-02", "cloud")]:
        plant("R001", server(short, kind=kind, cmdb=False), "High")
    # On the books, not found anywhere
    for short in ("ghost-app-01", "ghost-app-02"):
        h = server(short, tools=False)
        s["virtualisation"].pop(vm(h)["vm_id"])
        ci(h)["last_discovered"] = d(41)
        plant("R002", h, "Medium")
    h = server("idle-batch-01", tools=False)
    vm(h).update(power_state="stopped", stopped_on=d(64))
    plant("R002", h, "Low")
    # The record disagrees with reality
    h = server("web-front-21"); ci(h)["hostname"] = f"web-front-12.{DOMAIN}"; plant("R005", h, "Medium")
    for short in ("app-core-31", "app-core-32"):
        h = server(short); ci(h)["ip"] = f"10.99.0.{short[-2:]}"; plant("R006", h, "Medium")
    h = server("mix-os-41", os=GOOD_OS[2]); ci(h)["os"] = GOOD_OS[0]; plant("R007", h, "Medium")
    h = server("mix-os-42", os=GOOD_OS[1]); ci(h)["os"] = GOOD_OS[0]; plant("R008", h, "Low")
    # Nobody to call
    h = server("app-lost-51"); ci(h)["application"] = None; plant("R009", h, "High")
    h = server("app-lost-52", env="test"); ci(h)["application"] = "Old Billing"; plant("R009", h, "Medium")
    for short, mail in [("own-gone-61", "ivan.novak@example.com"), ("own-gone-62", "julia.meyer@example.com"), ("own-none-63", None)]:
        h = server(short); ci(h)["owner_email"] = mail; plant("R011", h, "High")
    # Operating system support
    for short, os in [("old-os-71", "Microsoft Windows Server 2012 R2 Standard"), ("old-os-72", "Red Hat Enterprise Linux 7")]:
        h = server(short, os=os, tier="tier_2"); plant("R013", h, "Critical")
    for i in range(4):
        h = server(f"win2016-8{i + 1}", os="Microsoft Windows Server 2016 Standard")
        end = (date(2027, 1, 12) - today).days
        if end < 0:
            plant("R013", h, "Critical")
        elif end <= 180:
            plant("R014", h, "High" if end <= 90 else "Medium")
    # Properly switched off, but never cleaned out of the tools
    for short, t, rule in [("gone-pay-91", "patching", "R016"), ("gone-pay-92", "monitoring", "R017"), ("gone-pay-93", "backup", "R018")]:
        h = server(short, tools=False)
        s["virtualisation"].pop(vm(h)["vm_id"])
        ci(h).update(status="retired", retired_on=d(60), last_discovered=d(61))
        tool(t, h, ci(h)["uuid"], ci(h)["os"], age=60)
        plant(rule, h, "Medium")
    # Unprotected
    for t, rule in [("patching", "R021"), ("monitoring", "R022"), ("backup", "R023"), ("security", "R024")]:
        h = server(f"gap-{t[:3]}-01", tier="tier_3"); drop(t, h); plant(rule, h, "Critical" if t == "security" else "High")
        h = server(f"gap-{t[:3]}-02", tier="tier_1")
        next(r for r in s[t].values() if r["hostname"].split(".")[0] == h.split(".")[0])["last_seen"] = d(23)
        plant(rule, h, "Critical")
    # Two records for one server, and a name used again after a retirement
    h = server("dup-rec-95"); twin = dict(ci(h), ci_id="CI19999", last_discovered=d(300)); s["cmdb"]["CI19999"] = twin
    plant("R027", h, "Low")
    h = server("reuse-name-96", cmdb=False)
    vm(h)["created_on"] = d(12)
    s["cmdb"]["CI18888"] = dict(ci_id="CI18888", hostname=h, uuid=str(uuid.UUID(int=rnd.getrandbits(128), version=4)), ip="10.20.9.9",
                                os=GOOD_OS[0], status="retired", server_type="virtualisation", environment="production",
                                criticality="tier_3", application="Logistics", owner_email=mails[6], internet_facing=False,
                                retired_on=d(120), last_discovered=d(121))
    plant("R030", h, "Medium"); plant("R001", h, "High")
    # Two servers share a short name; one backup record could belong to either
    for region in ("emea", "apac"):
        h = server("shared-01", domain=f"{region}.example.com", tier="tier_3", tools=False)
        for t in ("patching", "security"):
            tool(t, h, vm(h)["uuid"], vm(h)["os"])
        register(h, vm(h)["ip"])
        rec = tool("monitoring", h, None, vm(h)["os"]); rec["hostname"] = h
    tool("backup", h, None, None)
    # The application has ended, its servers have not
    s["applications"]["Legacy CRM"] = dict(application="Legacy CRM", business_service="Customer service", owner_email=mails[4], status="retired", retired_on=d(75))
    for short in ("crm-app-01", "crm-db-02"):
        plant("R004", server(short, app="Legacy CRM", tier="tier_3"), "High")
    # Applications with gaps of their own: one finding for the application, not one for each server
    s["applications"]["Campaign Tool"] = dict(application="Campaign Tool", business_service=None, owner_email=mails[3], status="active", retired_on=None)
    server("mkt-camp-01", app="Campaign Tool", tier="tier_3"); plant("R010", "Campaign Tool", "Medium")
    s["applications"]["Vendor Portal"] = dict(application="Vendor Portal", business_service="Supply chain", owner_email="ivan.novak@example.com", status="active", retired_on=None)
    for short in ("vendor-web-01", "vendor-web-02"):
        h = server(short, app="Vendor Portal", tier="tier_3"); ci(h)["owner_email"] = mails[6]
    plant("R012", "Vendor Portal", "High")
    # Decommission requests: late, closed too early, in time, and the story behind two retired servers
    h = server("mail-old-55"); request(h, 75, 40); plant("R015", h, "High")
    h = server("fax-gw-56"); request(h, 50, 22, done=20); plant("R015", h, "High")
    request(server("test-lab-57", env="test"), 5, -25)
    request(f"pay-legacy-01.{DOMAIN}", 60, 45, done=46)
    request(f"hr-old-02.{DOMAIN}", 215, 185)
    # Gone, but the network still remembers it; and one that was finished in full
    for short, where, rule in [("gone-dns-94", "dns", "R019"), ("gone-ip-95", "ipam", "R020"), ("done-app-97", None, None)]:
        h = server(short, tools=False)
        ip = vm(h)["ip"]
        s["virtualisation"].pop(vm(h)["vm_id"])
        ci(h).update(status="retired", retired_on=d(60), last_discovered=d(61))
        request(h, 90, 58, done=59)
        if rule:
            register(h, ip, (where,)); plant(rule, h, "Medium")
    register(f"ghost-app-01.{DOMAIN}", ci(f"ghost-app-01.{DOMAIN}")["ip"], ("dns",))
    # Records that nobody confirmed, and tags that say something else
    h = server("stale-ci-58"); ci(h)["last_discovered"] = d(45); plant("R025", h, "Low")
    h = server("own-diff-59", kind="cloud", app="Claims"); vm(h)["tag_owner"] = mails[7]; plant("R026", h, "Medium")
    h = server("env-diff-60", kind="cloud", env="test"); vm(h)["tag_environment"] = "production"; plant("R029", h, "Low")
    # The network records hold an old address
    h = server("dns-old-33"); next(r for r in s["dns"].values() if r["hostname"] == h)["address"] = "10.98.0.33"; plant("R006", h, "Medium")
    h = server("ipam-old-34"); s["ipam"].pop(vm(h)["ip"]); register(h, "10.98.0.34", ("ipam",)); plant("R006", h, "Medium")
    # A branch office that no source covers
    for i in range(5):
        register(f"branch-srv-{i + 1:02d}.{DOMAIN}", f"10.77.5.{i + 11}", ("ipam",))
    plant("R031", "10.77.5.0/24", "High")
    # Inside the servers and across companies
    twist = inside.plant(server, ci, vm, plant, s, d)
    inside.furnish(s, today, twist)
    # Laptops live in the same tools and must be ignored
    for i in range(20):
        for t in ("patching", "security"):
            tool(t, f"lt-{i + 1:04d}.{DOMAIN}", str(uuid.UUID(int=rnd.getrandbits(128), version=4)), "Windows 11 Enterprise")
    return s, expected
