"""Checks that look inside a server or across companies: accounts, ports, certificates, software, disks, connections,
hardware, company and place. Same rules as everywhere: True, False, or None when the data cannot be trusted."""
from collections import defaultdict
from datetime import date

from ..connectors.schema import OBSERVED
from .rules import CATALOGUE, Result, ev
from .scan import account_name

NOWHERE = "Not known"
INSIDE = ("R032", "R033", "R034", "R035", "R036", "R037", "R038", "R039", "R041", "R042")
SHOWN = 25   # pieces of evidence in one finding; the server page has the rest


def prepare(ctx, snap):
    ctx.companies = {k.casefold(): r for k, r in snap.get("companies", {}).items()}
    ctx.accounts = {account_name(k): r for k, r in snap.get("accounts", {}).items()}
    names = defaultdict(list)
    for mail, p in ctx.people.items():
        names[mail.split("@")[0].casefold()].append(p)
    ctx.by_name = {k: v[0] for k, v in names.items() if len(v) == 1}


def person_for(name, ctx):
    """Who stands behind an account: the directory decides; without an entry, the same name in front of the @."""
    entry = ctx.accounts.get(account_name(name))
    if entry and entry.get("owner_email"):
        return ctx.people.get(entry["owner_email"]), entry
    return (None if entry else ctx.by_name.get(account_name(name))), entry


def place(a, ctx):
    """Company, location and support of a server. The CMDB decides, then tags, then the collector and the other tools."""
    rows = [r for s in ("cmdb", *OBSERVED, "scan") for r in sorted(a.rows.get(s, []), key=lambda r: r.get("status") == "retired")]
    rows += [r for s, items in a.rows.items() if s not in ("cmdb", *OBSERVED, "scan") for r in items]
    first = lambda k: next((r[k] for r in rows if r.get(k)), None)
    said = first("company")
    entry = ctx.companies.get(said.casefold(), {}) if said else {}
    return dict(company=entry.get("company") or said or NOWHERE, known=bool(entry), site=first("site"), region=entry.get("region"), country=entry.get("country"),
                support_group=first("support_group"), cost_centre=first("cost_centre"), serial=first("serial"))


def words(a, where, ctx):
    """One line of text with everything a person may search for."""
    out = [*a.names, where["company"], where["site"], where["country"], where["support_group"], where["serial"]]
    for rows in a.rows.values():
        for r in rows:
            out += [r.get("ip"), r.get("address"), r.get("uuid"), r.get("owner_email"), r.get("application"), r.get("ci_id"), r.get("vm_id"), r.get("serial"), r.get("request_id")]
            if r.get("owner_email") in ctx.people:
                out.append(ctx.people[r["owner_email"]]["name"])
            s = r.get("signals")
            if s:
                out += [*s["ips"], *s["macs"], *(x[0] for x in s["accounts"])]
    return " ".join(dict.fromkeys(str(w).lower() for w in out if w))[:20000]


def fresh(a, ctx):
    return any((r["last_seen"] or "") >= ctx.ago(ctx.policy["windows"]["scan_fresh"]) for r in a.rows.get("scan", []))


def neighbours(assets, ctx):
    """Which servers talk to which, and which running servers hold the same address."""
    holders, shared = defaultdict(set), defaultdict(set)
    for a in assets.values():
        where = place(a, ctx)
        seen = {r["ip"] for r in a.observed if r["ip"]} | {ip for r in a.rows.get("scan", []) for ip in r["signals"]["ips"]}
        for ip in seen or {c["ip"] for c in a.rows.get("cmdb", []) if c["ip"]}:
            holders[ip].add(a.id)
        for ip in {r["ip"] for r in a.observed if r["ip"] and r["power_state"] == "running"}:
            shared[(where["company"], where["site"], ip)].add(a.id)
    uses, used_by = defaultdict(list), defaultdict(list)
    for a in assets.values():
        if not fresh(a, ctx):
            continue
        seen = set()
        for r in a.rows["scan"]:
            for ip, port, process in r["signals"]["connections"]:
                near = {i for i in holders.get(ip, ()) if i != a.id}
                if len(near) > 1:   # two companies may use the same private address: only the own company counts
                    near = {i for i in near if assets[i].companies & a.companies}
                if len(near) == 1 and a.id not in holders[ip] and (ip, port) not in seen:
                    seen.add((ip, port))
                    b = assets[next(iter(near))]
                    uses[a.id].append(dict(id=b.id, hostname=b.hostname, ip=ip, port=port, process=process))
                    used_by[b.id].append(dict(id=a.id, hostname=a.hostname, ip=ip, port=port, process=process, scan=r["scan_id"], seen=r["last_seen"]))
    double = {}
    for (*_, ip), ids in shared.items():
        if len(ids) > 1:
            for i in ids:
                double[i] = (ip, sorted(assets[o].hostname for o in ids if o != i))
    return dict(uses=uses, used_by=used_by, double=double)


def evaluate(a, f, where, around, ctx):
    p, w, out = ctx.policy, ctx.policy["windows"], []
    rows = [r for r in a.rows.get("scan", []) if (r["last_seen"] or "") >= ctx.ago(w["scan_fresh"])]
    known = ctx.ok("scan") and bool(rows)
    show = lambda field, value, item=None: dict(ev("scan", a.hostname, field, value), item=item)

    def add(rule, found, severity="Medium", title=None, sure=known):
        out.append(Result(rule, bool(found) if sure else None, severity, title or CATALOGUE[rule][0], tuple(found or ())[:SHOWN]))

    if not f["in_service"]:
        for rule in INSIDE:
            out.append(Result(rule, False))
    else:
        s = [r["signals"] for r in rows]
        accounts = [x for r in s for x in r["accounts"]]
        gone, idle, orphan, strong = [], [], [], False
        directory = ctx.ok("accounts")
        for name, admin, kind, last, builtin in accounts:
            person, entry = person_for(name, ctx)
            if entry and entry.get("enabled") is False:   # switched off centrally: nobody can use it
                continue
            role = "administrator" if admin else kind or "user"
            if person and not person["active"]:
                gone.append(show(f"Account ({role})", f"{name}, belongs to {person['name']}, who has left", name))
                strong |= admin
            elif admin and last and last < ctx.ago(w["admin_unused"]):
                idle.append(show("Account (administrator)", f"{name}, last used on {last}", name))
            if directory and not builtin and (admin or kind == "service") and not person and not (entry and entry.get("owner_email")):
                orphan.append(show(f"Account ({role})", name, name))
        add("R032", gone, "Critical" if strong else "High", sure=known and (ctx.ok("people") or not gone))
        add("R033", idle)
        add("R034", orphan, sure=known and (directory or ctx.status.get("accounts") in (None, "not_connected")))
        never, outside = p["scan"]["forbidden_ports"], p["scan"]["internet_ports"] if f["internet_facing"] else {}
        add("R035", [show("Open port", f"{port} ({(never | outside)[str(port)]})" + (f", opened by {process}" if process else ""), str(port))
                     for r in s for port, _, process in r["ports"] if str(port) in never or str(port) in outside], "High")
        soon = [x for r in s for x in r["certificates"] if x[0] <= date.fromordinal(ctx.today.toordinal() + w["certificate_warning"]).isoformat()]
        ended = any(x[0] < ctx.today.isoformat() for x in soon)
        urgent = any((date.fromisoformat(x[0]) - ctx.today).days <= 7 for x in soon)
        add("R036", [show("Certificate", f"{name}, ends on {end}", name) for end, name in soon], "High" if urgent else "Medium", "Certificate has ended" if ended else None)
        ends = p["software_end_of_support"]
        add("R037", [show("Software", f"{name} {version or ''}".strip() + f", support ended on {ends[k].isoformat()}", name) for r in s for name, version, k in r["software"] if k in ends and ends[k] < ctx.today],
            "High" if f["internet_facing"] else "Medium")
        full = [x for r in s for x in r["disks"] if x[1] >= p["scan"]["disk_warning"]]
        add("R038", [show("Disk", f"{name}, {used}% used", name) for name, used in full], "High" if any(x[1] >= p["scan"]["disk_urgent"] for x in full) else "Medium")
        add("R039", [show("Service", f"{name}, stopped", name) for r in s for name in r["stopped"]], "High")
        boot, patched = max((r["last_boot"] or "" for r in s), default=""), max((r["last_update"] or "" for r in s), default="")
        add("R041", [show("Last restart", boot)] if boot and boot < ctx.ago(w["restart_days"]) else [], "Low")
        add("R042", [show("Last update installed", patched)] if patched and patched < ctx.ago(w["updates_days"]) else [])

    leaving = f["running"] and (f["cmdb_retired"] or any(r["status"] == "open" for r in a.rows.get("decommissions", [])))
    users = around["used_by"].get(a.id, []) if leaving else []
    add("R040", [ev("scan", u["hostname"], "Connects to", f"{u['ip']} port {u['port']}" + (f", program {u['process']}" if u["process"] else "")) | dict(item=u["scan"], ip=u["ip"]) for u in users], "High", sure=not leaving or ctx.ok("scan"))

    live = [c for c in a.rows.get("cmdb", []) if c["status"] == "live"]
    wrong = [(c, r) for c in live[:1] for r in rows if c.get("serial") and r.get("serial") and c["serial"].casefold() != r["serial"].casefold()] if f["in_service"] else []
    add("R043", [e for c, r in wrong for e in (ev("cmdb", c["ci_id"], "Serial number", c["serial"]), ev("scan", r["hostname"], "Serial number", r["serial"]))],
        sure=(known or not f["in_service"]) and ctx.ok("cmdb"))
    ip, others = around["double"].get(a.id, (None, []))
    add("R044", [ev(src, r["vm_id"], "IP address", r["ip"]) for src in OBSERVED for r in a.rows.get(src, []) if r["ip"] == ip] + [ev(OBSERVED[0], o, "IP address", ip) for o in others[:5]] if ip else [], "High",
        sure=ctx.ok(*ctx.connected(OBSERVED)))
    late = [r for r in a.rows.get("scan", []) if not fresh(a, ctx)] if f["in_service"] else []
    add("R045", [ev("scan", r["scan_id"], "Last scan", r["last_seen"]) for r in late[:1]], sure=ctx.ok("scan") or not late)

    gaps = []
    if f["in_service"] and live and ctx.companies:
        if not where["known"]:
            gaps.append(ev("cmdb", live[0]["ci_id"], "Company", None if where["company"] == NOWHERE else where["company"] + " (not in the company list)"))
        if not where["site"]:
            gaps.append(ev("cmdb", live[0]["ci_id"], "Location", None))
    add("R046", gaps, sure=ctx.ok("cmdb") and (ctx.ok("companies") or not ctx.companies))
    return out


CAUSES = {
    "R032": ("The leaver process closed the central account, but not the one on this server.", "Disable the account now, then check what it was used for."),
    "R033": ("The account was made for a project or a person who no longer needs it.", "Ask the owner, then disable it."),
    "R034": ("The account was created directly on the server and never entered in the directory.", "Find out who uses it, then record an owner or disable it."),
    "R035": ("An old service was left on, or a firewall rule was opened for a test and never closed.", "Stop the service or close the port. Use an encrypted replacement."),
    "R036": ("Nobody renews it automatically, or the renewal did not reach this server.", "Order the new certificate and plan the change."),
    "R037": ("An application still depends on the old version, or it was never removed.", "Upgrade it, or remove it if nothing uses it."),
    "R038": ("Logs or data grow faster than expected.", "Free some space first, then make the disk larger."),
    "R039": ("The agent stopped after an update or a restart and nobody noticed.", "Start the agent and check why it stopped."),
    "R040": ("Applications on other servers were not moved before the decommission began.", "Do not switch it off yet: move the connections listed here first."),
    "R041": ("The server is left out of the monthly restart window.", "Plan a restart in the next maintenance window."),
    "R042": ("Updates are approved centrally but do not get installed here.", "Check the update service on this server, then install what is missing."),
    "R043": ("The hardware was replaced, or the record was copied from another server.", "Read the serial number on the machine, then correct the CMDB."),
    "R044": ("The address was set by hand, or a copied server kept the address of the original.", "Give one of the two servers its own address."),
    "R045": ("The scheduled task of the collector was removed, or its key was stopped.", "Run the collector by hand on this server and read its message."),
    "R046": ("The record was created without them, or it names a company that is not in the list.", "Ask the support group, then fill in both fields."),
}


def cause(r, a, f, ctx):
    return CAUSES[r.rule]
