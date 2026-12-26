"""The second half of the made-up estate: five companies, an account directory, and a scan of the inside of every
server, with known problems planted in some of them."""
import random
from datetime import timedelta

COMPANIES = [("Example Europe GmbH", "Europe", "Germany", ("Frankfurt DC1", "Frankfurt DC2")), ("Example India Pvt Ltd", "Asia Pacific", "India", ("Mumbai DC1", "Chennai DC1")),
             ("Example Americas Inc", "Americas", "United States", ("Dallas DC1", "Ashburn DC1")), ("Example UK Ltd", "Europe", "United Kingdom", ("London DC3",)),
             ("Example Singapore Pte Ltd", "Asia Pacific", "Singapore", ("Singapore DC1",))]
JOBS = [("Head of payments platform", "Payments"), ("E-commerce lead", "Digital"), ("Payroll systems lead", "Human resources"), ("Data platform lead", "Finance"),
        ("Portal owner", "Customer service"), ("Claims systems lead", "Operations"), ("Logistics systems lead", "Supply chain"), ("Workplace lead", "Corporate IT")]
OFFICES = ["Frankfurt", "Mumbai", "Dallas", "London", "Singapore"]
AGENTS = [("BackupAgent", "Backup Agent"), ("EdrAgent", "EDR Agent"), ("MonitoringAgent", "Monitoring Agent"), ("PatchAgent", "Patch Agent")]


def plant(server, ci, vm, plant_, s, d):
    """Adds one server for each new kind of problem. Returns host -> what is wrong inside it."""
    twist, last = {}, {}
    def one(short, rule, severity, what, **k):
        h = server(short, tier="tier_3", app=k.pop("app", "Logistics"), **k)
        twist[h] = {what: True}
        plant_(rule, h, severity)
        return h
    one("acc-left-01", "R032", "Critical", "left")
    one("acc-idle-02", "R033", "Medium", "idle")
    one("acc-noown-03", "R034", "Medium", "orphan")
    one("port-open-04", "R035", "High", "telnet")
    one("cert-end-05", "R036", "Medium", "certificate")
    one("soft-old-06", "R037", "Medium", "software", os="Microsoft Windows Server 2019 Standard")
    one("disk-full-07", "R038", "High", "disk")
    one("agent-stop-08", "R039", "High", "agent")
    one("no-boot-09", "R041", "Low", "boot")
    one("no-upd-10", "R042", "Medium", "updates")
    one("hw-swap-11", "R043", "Medium", "serial", kind="physical")
    one("scan-old-13", "R045", "Medium", "late")
    one("no-comp-14", "R046", "Medium", "company")
    a, b = one("same-ip-12a", "R044", "High", "same"), one("same-ip-12b", "R044", "High", "same")
    s["ipam"].pop(vm(b)["ip"])
    ip = vm(a)["ip"]
    vm(b)["ip"] = ci(b)["ip"] = next(r for r in s["dns"].values() if r["hostname"] == b)["address"] = ip
    domain = a.split(".", 1)[1]
    plant_("R040", f"pay-legacy-01.{domain}", "High")
    last["users"] = {f"srv-app-001.{domain}", f"srv-app-014.{domain}"}
    twist["pay-legacy-01"] = last
    return twist


def furnish(s, today, twist):
    d = lambda days: (today - timedelta(days=days)).isoformat()
    for name, region, country, _ in COMPANIES:
        s["companies"][name] = dict(company=name, region=region, country=country, contact_email=f"it-service.{country.split()[-1].lower()}@example.com")
    people = list(s["people"].values())
    for i, p in enumerate(people):
        job, team = JOBS[i % len(JOBS)]
        p.update(company=COMPANIES[i % 5][0], department=team, job_title=job, phone=f"+00 555 010 {i + 10}", location=OFFICES[i % 5], deputy_email=people[(i + 1) % len(JOBS)]["email"])
    active = [p for p in people if p["active"]]
    known = [("svc_backup", active[0], "service"), ("svc_monitor", active[1], "service"), ("svc_patch", active[2], "service"), ("svc_sql", active[3], "service")] + \
            [("adm." + p["email"].split("@")[0], p, "administrator") for p in active]
    for name, p, kind in known:
        s["accounts"][name] = dict(account=name, owner_email=p["email"], account_type=kind, enabled=True, last_logon=d(2))

    # Every server gets a company and a place; every running one a scan
    s["scan"] = {}
    rows = {}
    for source in ("cmdb", "virtualisation", "cloud"):
        for r in s[source].values():
            rows.setdefault(r["hostname"], []).append((source, r))
    by_ci = {r["uuid"]: r["hostname"] for source in ("virtualisation", "cloud") for r in s[source].values()}
    where = {}
    for h in sorted(rows):
        rnd = random.Random("place " + (by_ci.get(rows[h][0][1]["uuid"]) or h))   # the record with a wrong name stays with its server
        c = COMPANIES[0] if "emea" in h or "same-ip" in h else COMPANIES[1] if "apac" in h else rnd.choice(COMPANIES)
        site = c[3][0] if "same-ip" in h else rnd.choice(c[3])
        where[h] = (c[0], site)
        blank = twist.get(h, {}).get("company")
        for source, r in rows[h]:
            r.update(company=None if blank else c[0], site=None if blank else site)
            if source == "cmdb":
                serial = f"SN{random.Random('serial ' + r['uuid']).getrandbits(36):09X}"
                r.update(serial=serial if not twist.get(h, {}).get("serial") else "SN00OLD0001", support_group=f"{c[2]} server operations", cost_centre=f"CC-{4100 + COMPANIES.index(c) * 10}")
    databases = sorted(r["ip"] for r in s["cmdb"].values() if r["hostname"].startswith("phy-db"))
    old = next(r["ip"] for r in s["virtualisation"].values() if r["hostname"].startswith("pay-legacy-01."))
    for h in sorted(rows):
        obs = next((r for source, r in rows[h] if source != "cmdb"), None)
        cmdb = next((r for source, r in rows[h] if source == "cmdb"), None)
        real = obs or (cmdb if cmdb and cmdb["server_type"] == "physical" else None)
        if not real or real.get("power_state") == "stopped" or real.get("status") == "retired" or "srv-app-04" in h:   # a few are not covered yet
            continue
        wrong = twist.get(h, {})
        links = [(databases[random.Random("db " + h).randrange(len(databases))], 1433 if "indows" in real["os"] else 5432)]
        if h in twist["pay-legacy-01"]["users"]:
            links.append((old, 8443))
        owner = s["applications"].get((cmdb or {}).get("application") or "", {}).get("owner_email")
        admin = next((p for p in active if p["email"] == owner), active[len(h) % len(active)])
        s["scan"][h] = dict(inside(h, real, d, wrong, links, admin, physical=not obs), day=d(20) if wrong.get("late") else d(0), company=None if wrong.get("company") else where[h][0])


VERSIONS = {"2014": ("12.0.6179",), "sql server 2022": ("16.0.4131", "16.0.4165"), "url rewrite": ("7.2.1993",), "tomcat": ("10.1.28", "10.1.31", "10.1.34"), "postgresql": ("16.4", "16.6")}


def inside(h, r, d, wrong, links, admin, physical):
    """One scan, in exactly the form that the collector sends."""
    rnd, win = random.Random("inside " + h), "indows" in r["os"]
    short, domain = h.split(".", 1)
    boot, patched = d(160 if wrong.get("boot") else 12), d(80 if wrong.get("updates") else 12)
    memory, cores, size = rnd.choice([16, 32, 64, 128]), rnd.choice([4, 8, 16]), rnd.choice([200, 400, 800])
    used = 0.985 if wrong.get("disk") else rnd.uniform(0.35, 0.72)
    database = "db" in short or wrong.get("software")
    mac = "00:50:56:" + ":".join(f"{rnd.randrange(256):02x}" for _ in range(3))
    service = lambda name, label, state="running", account=None: dict(name=name, label=label, state=state, start="auto", account=account or ("LocalSystem" if win else "root"))
    services = [service(n, t, "stopped" if wrong.get("agent") and n == "EdrAgent" else "running", "svc_backup" if n == "BackupAgent" else None) for n, t in AGENTS]
    process = lambda name, account, path, mb, count=1: dict(name=name, count=count, account=account, path=path, memory_mb=mb)
    port = lambda n, name, address="0.0.0.0": dict(protocol="tcp", address=address, port=n, process=name)
    account = lambda name, kind="domain", admin_=False, last=3, **k: dict(dict(name=name, full_name=None, kind=kind, email=None, enabled=True, admin=admin_, builtin=False, last_logon=d(last), password_set_on=d(rnd.randint(20, 80)), password_never_expires=kind == "service"), **k)
    if win:
        services += [service("W32Time", "Windows Time"), service("wuauserv", "Windows Update"), service("EventLog", "Windows Event Log"), service("TermService", "Remote Desktop Services", account="NetworkService")]
        processes = [process("svchost.exe", "SYSTEM", r"C:\Windows\System32\svchost.exe", 610, 48), process("lsass.exe", "SYSTEM", r"C:\Windows\System32\lsass.exe", 42), process("BackupAgent.exe", "svc_backup", r"C:\Program Files\Backup\BackupAgent.exe", 88)]
        ports = [port(135, "svchost.exe"), port(445, "System"), port(3389, "svchost.exe"), port(5985, "System")]
        software = [("Backup Agent", "8.4.1", "Example Backup"), ("EDR Agent", "7.12", "Example Security"), ("Monitoring Agent", "24.2", "Example Monitor"), ("Microsoft Visual C++ 2015-2022 Redistributable (x64)", "14.38", "Microsoft Corporation"), ("Microsoft .NET Runtime 8.0", "8.0.8", "Microsoft Corporation")]
        updates = [dict(name=f"KB50{rnd.randint(30000, 49999)}", installed_on=patched) for _ in range(3)]
        disks = [("C:", "NTFS", 120, 0.5), ("D:", "NTFS", size, used)]
        first = account("Administrator", "local", True, 4, builtin=True)
        main = ("sqlservr.exe", "svc_sql", r"C:\Program Files\Microsoft SQL Server\sqlservr.exe", 1433, "SQL Server (MSSQLSERVER)", "Microsoft SQL Server 2014" if wrong.get("software") else "Microsoft SQL Server 2022", "Microsoft Corporation") if database else \
            ("w3wp.exe", "svc_web", r"C:\Windows\System32\inetsrv\w3wp.exe", 443, "World Wide Web Publishing Service", "IIS URL Rewrite Module 2", "Microsoft Corporation")
    else:
        services += [service("sshd", "sshd"), service("chronyd", "chronyd"), service("crond", "crond"), service("firewalld", "firewalld")]
        processes = [process("systemd", "root", "/usr/lib/systemd/systemd", 14), process("sshd", "root", "/usr/sbin/sshd", 9, 3), process("backup-agent", "svc_backup", "/opt/backup/bin/backup-agent", 64)]
        ports = [port(22, "sshd")]
        software = [("backup-agent", "8.4.1", "Example Backup"), ("edr-agent", "7.12", "Example Security"), ("monitoring-agent", "24.2", "Example Monitor"), ("openssl", "3.0.7", "Red Hat, Inc."), ("glibc", "2.34", "Red Hat, Inc."), ("systemd", "252", "Red Hat, Inc.")]
        updates = [dict(name="kernel", installed_on=patched), dict(name="openssl", installed_on=patched)]
        disks = [("/", "xfs", 80, 0.45), ("/data", "xfs", size, used)]
        first = account("root", "local", True, 4, builtin=True)
        main = ("postgres", "postgres", "/usr/pgsql-16/bin/postgres", 5432, "postgresql-16", "postgresql16-server", "PostgreSQL Global Development Group") if database else \
            ("java", "tomcat", "/usr/lib/jvm/java-17/bin/java", 8443, "tomcat", "tomcat 10.1", "Apache Software Foundation")
    name, user, path, number, label, product, maker = main
    processes.append(process(name, user, path, rnd.randint(900, 9000), 1 if database else 4))
    services.append(service(name.split(".")[0], label, account=user))
    ports.append(port(number, name))
    small = (rnd.randint(1, 16), rnd.randint(0, 9))
    software.append((product, next((v[small[1] % len(v)] for k, v in VERSIONS.items() if k in product.lower()), "1.0"), maker))
    accounts = [first, account("svc_backup", "service", True, 1), account("svc_monitor", "service", False, 1), account("adm." + admin["email"].split("@")[0], "domain", True, 3, full_name=admin["name"], email=admin["email"])]
    if user.startswith("svc_sql"):
        accounts.append(account("svc_sql", "service", False, 1))
    if wrong.get("left"):
        accounts.append(account("ivan.novak", "local", True, 21, full_name="Ivan Novak"))
    if wrong.get("idle"):
        accounts[3]["last_logon"] = d(140)
    if wrong.get("orphan"):
        accounts.append(account("svc_legacy", "service", True, 2))
    if wrong.get("telnet"):
        ports.append(port(23, "tlntsvr.exe" if win else "telnetd"))
    return dict(
        format=1, collector=dict(version="1.0", platform="windows" if win else "linux", full_rights=True, left_out=[], account="svc_monitor"),
        identity=dict(hostname=short, fqdn=h, domain=domain, uuid=r["uuid"], serial=f"SN{random.Random('serial ' + r['uuid']).getrandbits(36):09X}", manufacturer="Dell Inc." if physical else "Amazon EC2" if r["uuid"].startswith("i-") else "VMware, Inc.",
                      model="PowerEdge R750" if physical else "m6i.2xlarge" if r["uuid"].startswith("i-") else "VMware Virtual Platform", kind="physical" if physical else "virtual", timezone="UTC"),
        os=dict(name=r["os"], version="10.0" if win else r["os"].split()[-1] + ".4", build="20348" if win else None, kernel=None if win else {"7": "3.10.0-1160.el7.x86_64", "8": "4.18.0-553.el8.x86_64"}.get(r["os"][-1], "5.14.0-427.el9.x86_64"), arch="x86_64", installed_on=d(rnd.randint(200, 1400)), last_boot=boot, last_update=patched, restart_waiting=False),
        hardware=dict(cpu="Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz", sockets=2 if physical else 1, cores=cores, threads=cores * 2, memory_gb=memory, firmware="UEFI 2.7"),
        protection=dict(firewall="on", antivirus="EDR Agent", disk_encryption="on" if win else None, secure_boot="on"),
        disks=[dict(name=n, kind=k, size_gb=z, free_gb=round(z * (1 - u), 1)) for n, k, z, u in disks],
        interfaces=[dict(name="Ethernet0" if win else "ens192", mac=mac, state="up", speed="10 Gbit/s", addresses=[f"{r['ip']}/24"], gateway=r["ip"].rsplit(".", 1)[0] + ".254", dns=["10.20.255.53", "10.40.255.53"], dhcp=False)],
        processes=processes, services=services, ports=ports, connections=[dict(address=ip, port=p, process=name, count=rnd.randint(2, 30)) for ip, p in links if ip != r["ip"]] + ([dict(address="203.0.113.20", port=443, process="agent", count=1)] if len(h) % 4 == 0 else []),
        accounts=accounts, sessions=[dict(account="adm." + admin["email"].split("@")[0], since=d(0), kind="remote")] if rnd.random() < .3 else [],
        software=[dict(name=n, version=v, publisher=m, installed_on=d(rnd.randint(60, 700))) for n, v, m in software], updates=updates,
        certificates=[dict(subject=h, issuer="Example Group Issuing CA 2", expires_on=d(-12 if wrong.get("certificate") else -rnd.randint(250, 390)), place="Computer store" if win else "/etc/pki/tls/certs")],
        shares=[dict(name="Data", path="D:\\Data")] if win else [], tasks=[dict(name="Asset collector", state="ready", account="SYSTEM" if win else "root", last_run=d(0), next_run=d(-1))])
