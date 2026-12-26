"""Everything known about one server on one page: who answers for it, what is inside it, and what it is connected to."""
from sqlalchemy import func, or_, select

from ..connectors.schema import SOURCES
from ..core import db
from . import scan
from .scan import account_name

S = db.snapshot.c
CARD = ("name", "email", "phone", "job_title", "department", "company", "location", "active")


def _pick(c, source, keys):
    keys = {str(k).lower() for k in keys if k}
    return {k.casefold(): r for k, r in c.execute(select(S.key, S.data).where(S.source == source, func.lower(S.key).in_(keys))).all()} if keys else {}


def _card(p):
    return {k: p.get(k) for k in CARD} if p else None


def people_behind(c, names):
    """account -> (person, directory entry). The directory decides; otherwise the same name in front of the @."""
    entries = _pick(c, "accounts", {n for n in names} | {account_name(n) for n in names})
    entry = {n: entries.get(n.casefold()) or entries.get(account_name(n)) for n in names}
    people = _pick(c, "people", {e.get("owner_email") for e in entry.values() if e})
    rest = [account_name(n) for n in names if not entry[n] and account_name(n)][:200]
    plain = lambda t: t.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    same = {}
    if rest:
        for k, r in c.execute(select(S.key, S.data).where(S.source == "people", or_(*(func.lower(S.key).like(plain(n) + "@%", escape="\\") for n in rest)))).all():
            same.setdefault(k.split("@")[0].casefold(), []).append(r)
    return {n: (people.get((entry[n].get("owner_email") or "").casefold()) if entry[n] else next(iter(same.get(account_name(n), [])), None) if len(same.get(account_name(n), [])) == 1 else None, entry[n]) for n in names}


def build(c, a, who):
    v, where = a["view"], a["view"].get("place") or {}
    rec = v["records"]
    ci = next((r for r in rec.get("cmdb", []) if r["status"] == "live"), next(iter(rec.get("cmdb", [])), {}))
    app = next(iter(_pick(c, "applications", [a["application"]]).values()), {})
    company = next(iter(_pick(c, "companies", [a["company"]]).values()), {})
    people = _pick(c, "people", [ci.get("owner_email"), app.get("owner_email")])
    owner, app_owner = people.get(ci.get("owner_email") or ""), people.get(app.get("owner_email") or "")
    deputy = next(iter(_pick(c, "people", [(owner or {}).get("deputy_email")]).values()), None)
    contacts = [dict(role="Server owner", email=ci.get("owner_email"), person=_card(owner)), dict(role="Application owner", email=app.get("owner_email"), person=_card(app_owner)),
                dict(role="Deputy of the server owner", email=(deputy or {}).get("email"), person=_card(deputy)), dict(role="Support group", text=where.get("support_group")),
                dict(role="IT service of the company", email=company.get("contact_email"))]
    inside = scan.detail(c, v["scan"]) if v.get("scan") else None
    if inside:
        behind = people_behind(c, [x["name"] for x in inside["accounts"]])
        for x in inside["accounts"]:
            person, entry = behind[x["name"]]
            x["person"], x["in_directory"] = _card(person), bool(entry)
            x["email"] = x["email"] or (person or {}).get("email") or (entry or {}).get("owner_email")
    links, hidden = {}, 0
    for side in ("uses", "used_by"):
        links[side] = v.get(side, [])
        if who["companies"] and links[side]:   # names of servers of other companies are not shown
            allowed = {i for i, in c.execute(select(db.asset.c.id).where(db.asset.c.id.in_({x["id"] for x in links[side]}), db.asset.c.company.in_(who["companies"])))}
            hidden += sum(1 for x in links[side] if x["id"] not in allowed)
            links[side] = [x for x in links[side] if x["id"] in allowed]
    rows = [(s, r) for s, items in rec.items() if s != "decommissions" for r in items]
    def each(*fields):
        out = {}
        for s, r in rows:
            for f in fields:
                if r.get(f):
                    out.setdefault(str(r[f]), set()).add(SOURCES[s]["label"])
        return [dict(value=k, sources=sorted(x)) for k, x in out.items()]
    names = dict(hostname=each("hostname"), ip=each("ip", "address"), uuid=each("uuid"), serial=each("serial"))
    return dict(place=where, contacts=[x for x in contacts if x.get("email") or x.get("text") or x.get("person")], application=app or None, names=names, inside=inside, **links, hidden=hidden,
                gaps=[] if inside else ["This server has no scan yet. Run the collector on it to see its processes, accounts, software, ports and hardware."])
