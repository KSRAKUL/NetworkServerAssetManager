"""What the collector finds inside a server: received, checked, stored, compared with last time, and shown.
The collector only reads. It never sends passwords, command lines or file contents, and anything unexpected is dropped here."""
import hashlib
import re
import secrets
from datetime import date, timedelta

from sqlalchemy import case, delete, func, insert, select, text, update

from ..connectors.schema import clean
from ..core import audit, db
from ..core.clock import today
from ..core.config import policy, settings
from ..core.errors import AppError, not_found

FORMAT = 1
KEEP_CHANGES = 200
# section -> (most rows kept, {field: type}). t text, n number, b yes or no, d date, l list of short texts
ONE = {
    "identity": dict(hostname="t", fqdn="t", domain="t", uuid="t", serial="t", manufacturer="t", model="t", kind="t", asset_tag="t", timezone="t", site="t"),
    "os": dict(name="t", version="t", build="t", kernel="t", arch="t", installed_on="d", last_boot="d", last_update="d", restart_waiting="b"),
    "hardware": dict(cpu="t", sockets="n", cores="n", threads="n", memory_gb="n", firmware="t"),
    "protection": dict(firewall="t", antivirus="t", disk_encryption="t", secure_boot="t"),
    "collector": dict(version="t", platform="t", full_rights="b", left_out="l", account="t"),
}
MANY = {
    "disks": (200, dict(name="t", kind="t", size_gb="n", free_gb="n")),
    "interfaces": (200, dict(name="t", mac="t", state="t", speed="t", addresses="l", gateway="t", dns="l", dhcp="b")),
    "processes": (1500, dict(name="t", count="n", account="t", path="t", memory_mb="n")),
    "services": (1500, dict(name="t", label="t", state="t", start="t", account="t")),
    "ports": (1000, dict(protocol="t", address="t", port="n", process="t")),
    "connections": (1000, dict(address="t", port="n", process="t", count="n")),
    "accounts": (2000, dict(name="t", full_name="t", kind="t", email="t", enabled="b", admin="b", builtin="b", last_logon="d", password_set_on="d", password_never_expires="b")),
    "sessions": (200, dict(account="t", since="t", kind="t")),
    "software": (3000, dict(name="t", version="t", publisher="t", installed_on="d")),
    "updates": (500, dict(name="t", installed_on="d")),
    "certificates": (300, dict(subject="t", issuer="t", expires_on="d", place="t")),
    "shares": (200, dict(name="t", path="t")),
    "tasks": (500, dict(name="t", state="t", account="t", last_run="d", next_run="d")),
}
KINDS = {"software": "Software", "process": "Processes", "service": "Services", "port": "Open ports", "account": "Accounts", "certificate": "Certificates"}
PLACEHOLDER = re.compile(r"^(?:0+|none|n/?a|unknown|default string|not specified|not applicable|system serial number|to be filled.*|x+|-+)$", re.I)
PRIVATE = re.compile(r"10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|f[cd]", re.I)   # the first to keep: these are most likely other servers
_SECRET = re.compile(r"(?i)(pass(?:word|wd)?|secret|token|api[_-]?key)\s*[=:]\s*\S+")


def _value(kind, v):
    if kind == "b":
        return v if isinstance(v, bool) else None
    if kind == "n":
        ok = isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v < 1e12
        return (int(v) if float(v).is_integer() else round(float(v), 2)) if ok else None
    if kind == "l":
        return [x for x in (_value("t", i) for i in (v if isinstance(v, list) else [v])[:50]) if x]
    if v is None or isinstance(v, (dict, list, bool)):
        return None
    text = re.sub(r"[\x00-\x1f\ud800-\udfff]", " ", str(v)).strip()[:250]
    if kind == "d":
        try:
            return date.fromisoformat(text[:10]).isoformat()
        except ValueError:
            return None
    return _SECRET.sub(r"\1=(removed)", text) or None


def tidy(raw):
    """Keeps only what is expected, in the expected shape. Never raises for odd values inside a section."""
    if not isinstance(raw, dict) or raw.get("format") != FORMAT:
        raise AppError("This is not a server scan made by the collector.", 422, "bad_scan")
    out = {"format": FORMAT}
    for name, fields in ONE.items():
        part = raw.get(name) if isinstance(raw.get(name), dict) else {}
        out[name] = {f: _value(k, part.get(f)) for f, k in fields.items()}
    for name, (most, fields) in MANY.items():
        rows = raw.get(name)
        rows = [rows] if isinstance(rows, dict) else rows if isinstance(rows, list) else []   # PowerShell writes a list of one as the item itself
        first = next(iter(fields))
        kept = [{f: _value(k, r.get(f)) for f, k in fields.items()} for r in rows[:most] if isinstance(r, dict)]
        out[name] = [r for r in kept if r[first] is not None]
    return out


def addresses(d):
    """Every address of the machine, the one with a gateway first."""
    cards = sorted((i for i in d["interfaces"] if (i["state"] or "up").lower() in ("up", "connected")), key=lambda i: not i["gateway"])
    seen = [a.split("/")[0].split("%")[0] for i in cards for a in i["addresses"]]
    return list(dict.fromkeys(a for a in seen if not a.startswith(("127.", "169.254.", "fe80", "::1"))))


def near(address):
    return address in ("::1", "localhost") or address.startswith("127.")


def account_name(name):
    r"""CORP\jane, jane@corp and jane are the same person's account."""
    return (name or "").split("\\")[-1].split("@")[0].casefold()


def signals(d):
    """The small part that the checks need. Read for every server at each check, so it stays small."""
    p = policy()
    old = p["software_end_of_support"]
    needed = [s.lower() for s in p["scan"]["required_services"]]
    label = lambda s: (s["label"] or s["name"] or "").lower()
    outside = {(c["address"], c["port"], c["process"]) for c in d["connections"] if c["address"] and c["port"] and not near(c["address"])}
    return dict(
        ips=addresses(d)[:40], macs=[i["mac"].lower().replace("-", ":") for i in d["interfaces"] if i["mac"]][:40],
        accounts=[[a["name"], bool(a["admin"]), a["kind"], a["last_logon"], bool(a["builtin"])] for a in d["accounts"] if a["enabled"] is not False and (a["kind"] or "") != "system"][:300],
        ports=sorted({(x["port"], x["protocol"] or "tcp", x["process"] or "") for x in d["ports"] if x["port"] and not near(x["address"] or "")})[:300],
        certificates=sorted([x["expires_on"], x["subject"]] for x in d["certificates"] if x["expires_on"])[:20],
        software=[[s["name"], s["version"], k] for s in d["software"] for k in old if k in f"{s['name']} {s['version'] or ''}".lower()][:30],
        disks=[[x["name"], round(100 * (x["size_gb"] - x["free_gb"]) / x["size_gb"], 1)] for x in d["disks"] if x["size_gb"] and x["free_gb"] is not None and x["free_gb"] <= x["size_gb"]][:60],
        stopped=[s["label"] or s["name"] for s in d["services"] if (s["state"] or "").lower() == "stopped" and (s["start"] or "").lower().startswith("auto") and any(n in label(s) for n in needed)][:20],
        connections=[list(c) for c in sorted(outside, key=lambda c: (not PRIVATE.match(c[0]), str(c)))[:400]], last_boot=d["os"]["last_boot"], last_update=d["os"]["last_update"])


def row_of(d, day, company=None):
    """The record that takes part in matching, like the record of any other tool."""
    i, uid = d["identity"], d["identity"]["uuid"]
    serial = None if not i["serial"] or PLACEHOLDER.match(i["serial"].strip()) else i["serial"].strip()
    host = i["fqdn"] or i["hostname"] or ""
    raw = dict(scan_id="x", hostname=host if "." in host else i["hostname"], uuid=uid, ip=next(iter(addresses(d)), None), os=d["os"]["name"],
               company=company, site=i["site"], serial=serial, manufacturer=i["manufacturer"], model=i["model"], last_seen=day)
    good, errors = clean("scan", [raw])
    if errors:
        raise AppError(f"The scan cannot be used: {errors[0]['problem']}.", 422, "bad_scan")
    row = next(iter(good.values()))
    plain = re.sub(r"[^0-9a-f]", "", uid.lower()) if uid else ""
    known = row["uuid"] if len(plain) == 32 and len(set(plain)) > 1 else row["hostname"]
    row["scan_id"] = f"{company}/{known}"[:200] if company else known[:200]
    return dict(row, signals=signals(d))


def items_of(d):
    """What can be searched for across all servers."""
    out = {}
    def add(kind, name, more="", flag=False):
        if name:
            out.setdefault((kind, name[:250], (more or "")[:250]), bool(flag))
    for s in d["software"]:
        add("software", s["name"], s["version"])
    for a in d["accounts"]:
        if a["kind"] != "system":
            add("account", a["name"], a["kind"], a["admin"])
    for p in d["ports"]:
        if p["port"] and not near(p["address"] or ""):
            add("port", f"{p['port']}/{p['protocol'] or 'tcp'}", p["process"])
    for p in d["processes"]:
        add("process", p["name"], p["account"])
    for s in d["services"]:
        add("service", s["label"] or s["name"], s["state"], s["state"] == "running")
    for x in d["certificates"]:
        add("certificate", x["subject"], x["expires_on"])
    return out


WATCHED = {"software": ("Software", lambda d: {s["name"]: s["version"] or "" for s in d["software"]}),
           "accounts": ("Accounts", lambda d: {a["name"]: ("administrator" if a["admin"] else "user") + (", disabled" if a["enabled"] is False else "") for a in d["accounts"]}),
           "ports": ("Open ports", lambda d: {f"{p['port']}/{p['protocol'] or 'tcp'}": "" for p in d["ports"] if p["port"] and not near(p["address"] or "") and p["port"] < 49152}),   # above that, numbers change by themselves
           "services": ("Services", lambda d: {s["label"] or s["name"]: (s["start"] or "").lower() for s in d["services"]}),
           "addresses": ("Addresses", lambda d: {a: "" for a in addresses(d)}),
           "hardware": ("Hardware", lambda d: {k: str(v) for k, v in (("memory (GB)", d["hardware"]["memory_gb"]), ("CPU threads", d["hardware"]["threads"]), ("serial number", d["identity"]["serial"])) if v}),
           "os": ("Operating system", lambda d: {k: v for k, v in (("name", d["os"]["name"]), ("version", d["os"]["version"]), ("host name", d["identity"]["hostname"])) if v})}


def changes(before, after):
    for area, (_, look) in WATCHED.items():
        a, b = look(before), look(after)
        for k in sorted(b.keys() - a.keys()):
            yield area, f"Added: {k}" + (f" ({b[k]})" if b[k] else "")
        for k in sorted(a.keys() - b.keys()):
            yield area, f"Removed: {k}" + (f" ({a[k]})" if a[k] else "")
        for k in sorted(k for k in a.keys() & b.keys() if a[k] != b[k]):
            yield area, f"Changed: {k} from {a[k] or 'nothing'} to {b[k] or 'nothing'}"


def save(c, d, row, *, compare=True):
    """Stores one scan. Returns the number of changes since the last one."""
    key, old = row["scan_id"], None
    if compare:
        old = db.one(c, select(db.scan_detail).where(db.scan_detail.c.scan_key == key).with_for_update())
    found = []
    if old:
        c.execute(update(db.scan_detail).where(db.scan_detail.c.scan_key == key).values(received_at=db.now(), data=d))
        found = list(changes(old["data"], d))[:KEEP_CHANGES]
        if found:
            c.execute(insert(db.scan_change), [dict(scan_key=key, at=db.now(), area=a, text=t) for a, t in found])
            last = c.execute(select(db.scan_change.c.id).where(db.scan_change.c.scan_key == key).order_by(db.scan_change.c.id.desc()).offset(KEEP_CHANGES).limit(1)).scalar()
            if last:
                c.execute(delete(db.scan_change).where(db.scan_change.c.scan_key == key, db.scan_change.c.id <= last))
    else:
        c.execute(insert(db.scan_detail).values(scan_key=key, received_at=db.now(), data=d))
    items = items_of(d)
    if not old or items != items_of(old["data"]):
        c.execute(delete(db.scan_item).where(db.scan_item.c.scan_key == key))
        if items:
            c.execute(insert(db.scan_item), [dict(scan_key=key, kind=k, name=n, more=m, flag=f) for (k, n, m), f in items.items()])
    where = (db.source_row.c.source == "scan", db.source_row.c.key == key)
    if not c.execute(update(db.source_row).where(*where).values(data=row)).rowcount:
        c.execute(insert(db.source_row).values(source="scan", key=key, data=row))
    return len(found)


def receive(c, raw, company=None):
    """One scan arrives, from a collector or as a file. The next check uses it."""
    d = tidy(raw)
    row = row_of(d, today(c).isoformat(), company or _value("t", raw.get("company")))   # the key decides, if it belongs to one company
    n = save(c, d, row)
    from .pipeline import get_states, save_state
    st = get_states(c)["scan"]
    if st["status"] == "not_connected":
        save_state(c, "scan", dict(st, status="learning"))
    return dict(server=row["hostname"], record=row["scan_id"], changes=n)


def totals(c):
    """Adds up what is inside all servers, for each company, so that the inventory opens at once however many servers there are."""
    i, a, k, t = db.scan_item.c, db.asset.c, db.link.c, db.scan_total
    if c.dialect.name == "postgresql":
        c.execute(text("SET LOCAL work_mem = '128MB'"))   # for this transaction only: the groups then fit in memory
    # First once for each server, then for each company. That needs no sorting, which is slow for millions of rows
    one = (select(i.kind, i.name, k.asset_id, func.min(i.more).label("low"), func.max(i.more).label("high"), func.sum(case((i.flag.is_(True), 1), else_=0)).label("flagged"))
           .select_from(db.scan_item.join(db.link, (k.source == "scan") & (k.key == i.scan_key))).group_by(i.kind, i.name, k.asset_id).subquery())
    company = func.coalesce(a.company, "Not known")
    c.execute(delete(t))
    c.execute(insert(t).from_select(["kind", "name", "company", "servers", "low", "high", "flagged"],
        select(one.c.kind, one.c.name, company, func.count(), func.min(one.c.low), func.max(one.c.high), func.sum(one.c.flagged))
        .select_from(one.join(db.asset, a.id == one.c.asset_id)).where(a.active.is_(True)).group_by(one.c.kind, one.c.name, company)))


def forget(c, key):
    for t in (db.scan_detail, db.scan_item, db.scan_change):
        c.execute(delete(t).where(t.c.scan_key == key))


def store_sample(c, payloads):
    """DEMO: turns the made-up scans into stored ones, in place."""
    for k in list(payloads):
        d = payloads.pop(k)
        day, company = d.pop("day"), d.pop("company")
        d = tidy(d)
        row = row_of(d, day, company)
        c.execute(insert(db.scan_detail).values(scan_key=row["scan_id"], received_at=db.now(), data=d))
        payloads[row["scan_id"]] = row
    db_items = [dict(scan_key=k, kind=a, name=b, more=m, flag=f) for k in payloads
                for (a, b, m), f in items_of(db.one(c, select(db.scan_detail).where(db.scan_detail.c.scan_key == k))["data"]).items()]
    for i in range(0, len(db_items), 1000):
        c.execute(insert(db.scan_item), db_items[i:i + 1000])


def detail(c, key):
    """Everything known about the inside of one server. In DEMO the days that have passed are filled in."""
    found = db.one(c, select(db.scan_detail).where(db.scan_detail.c.scan_key == key))
    row = db.one(c, select(db.source_row.c.data).where(db.source_row.c.source == "scan", db.source_row.c.key == key))
    if not found or not row:
        return None
    d, s = found["data"], row["data"]["signals"]
    d["os"].update(last_boot=s["last_boot"], last_update=s["last_update"])
    logons = {a[0]: a[3] for a in s["accounts"]}
    for a in d["accounts"]:
        a["last_logon"] = logons.get(a["name"], a["last_logon"])
    d["seen_on"], d["received_at"] = row["data"]["last_seen"], found["received_at"]
    for t in d["tasks"]:
        if settings().demo and t["name"] == "Asset collector" and d["seen_on"]:   # the nightly scan of a sample server
            t.update(last_run=d["seen_on"], next_run=(date.fromisoformat(d["seen_on"]) + timedelta(days=1)).isoformat())
    d["changes"] = db.rows(c, select(db.scan_change.c.at, db.scan_change.c.area, db.scan_change.c.text).where(db.scan_change.c.scan_key == key).order_by(db.scan_change.c.id.desc()).limit(100))
    d["areas"] = {k: v[0] for k, v in WATCHED.items()}
    return d


def repair(c, key, rule, what, day):
    """DEMO only: what the approved fix changes inside the made-up server."""
    d = detail(c, key)
    row = db.one(c, select(db.source_row.c.data).where(db.source_row.c.source == "scan", db.source_row.c.key == key))["data"]
    for extra in ("seen_on", "received_at", "changes", "areas"):
        d.pop(extra)
    names = set(what or [])
    if rule in ("R032", "R033", "R034"):
        for a in d["accounts"]:
            if a["name"] in names:
                a["enabled"] = False
    elif rule == "R035":
        d["ports"] = [p for p in d["ports"] if str(p["port"]) not in names]
    elif rule == "R036":
        for x in d["certificates"]:
            if x["subject"] in names:
                x["expires_on"] = date.fromordinal(date.fromisoformat(day).toordinal() + 397).isoformat()
    elif rule == "R037":
        d["software"] = [s for s in d["software"] if s["name"] not in names]
    elif rule == "R038":
        for x in d["disks"]:
            if x["name"] in names:
                x["size_gb"] = round(x["size_gb"] * 2)
                x["free_gb"] = round(x["size_gb"] * 0.55)
    elif rule == "R039":
        for s in d["services"]:
            if (s["label"] or s["name"]) in names:
                s["state"] = "running"
    elif rule == "R040":
        d["connections"] = [x for x in d["connections"] if x["address"] not in names]
    if rule in ("R041", "R042"):
        d["os"]["last_boot"] = day
    if rule == "R042":
        d["os"].update(last_update=day, restart_waiting=False)
    new = row_of(d, day if rule == "R045" else row["last_seen"], row["company"])
    save(c, d, {**new, "scan_id": key})


# ---------- keys for collectors: one for each company or site, shown once, stored only as a fingerprint
def fingerprint(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_key(c, who, name, company):
    token = "asset_" + secrets.token_urlsafe(32)
    c.execute(insert(db.collector).values(name=name, company=company or None, token_hash=fingerprint(token), created_by=who["username"], created_at=db.now(), active=True))
    audit.record(c, who["username"], "collector.key_created", name=name, company=company or None)
    return token


def stop_key(c, who, key_id):
    found = db.one(c, select(db.collector).where(db.collector.c.id == key_id))
    if not found:
        raise not_found("That key")
    c.execute(update(db.collector).where(db.collector.c.id == key_id).values(active=False))
    audit.record(c, who["username"], "collector.key_stopped", name=found["name"])


def key_for(c, token):
    return db.one(c, select(db.collector).where(db.collector.c.token_hash == fingerprint(token), db.collector.c.active.is_(True))) if token else None
