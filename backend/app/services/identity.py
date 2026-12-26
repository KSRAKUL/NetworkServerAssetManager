"""Decides which records describe the same server. Every record ends in exactly one outcome:
linked, new server, sent to a person, unlinked, or excluded."""
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from ..connectors.schema import OBSERVED, REGISTERS, TOOLS, is_workstation, parse_os

ORDER = (*OBSERVED, "cmdb", *TOOLS, "scan")
AGENTS = (*TOOLS, "scan")                 # they report from inside a running server


@dataclass
class Asset:
    id: int
    is_new: bool = False
    rows: dict = field(default_factory=lambda: defaultdict(list))   # source -> rows
    uids: set = field(default_factory=set)
    names: set = field(default_factory=set)
    pending: set = field(default_factory=set)                       # sources with an undecided record
    tiers: dict = field(default_factory=dict)                       # (source, key) -> (tier, reason)
    reused_from: dict | None = None
    companies: set = field(default_factory=set)                     # in small letters, for comparing

    @property
    def observed(self):
        return [r for s in OBSERVED for r in self.rows.get(s, [])]

    @property
    def retired_on(self):
        """Retirement date if every CMDB record is retired, '' if retired on an unknown date, else None."""
        cis = self.rows.get("cmdb", [])
        if not cis or any(c["status"] == "live" for c in cis):
            return None
        return max((c["retired_on"] or "" for c in cis), default="")

    @property
    def created_on(self):
        return max((r["created_on"] or "" for r in self.observed), default="")

    @property
    def hostname(self):
        rows = self.observed or self.rows.get("cmdb") or [r for t in AGENTS for r in self.rows.get(t, [])]
        return max((r["hostname"] for r in rows), key=lambda h: ("." in h, h), default="")


def canonical_uid(uid):
    """Some tools report the first three GUID groups byte-swapped; both spellings give the same result."""
    if not uid:
        return None
    plain = uid.replace("-", "")
    if len(plain) == 32 and all(c in "0123456789abcdef" for c in plain):
        if len(set(plain)) == 1:
            return None   # 000... and fff... are placeholders, not identifiers
        swap = lambda h: "".join(h[i:i + 2] for i in range(len(h) - 2, -1, -2))
        return min(plain, swap(plain[:8]) + swap(plain[8:12]) + swap(plain[12:16]) + plain[16:])
    return None if plain in ("none", "n/a", "na", "unknown", "0", "tobefilledbyo.e.m.", "notspecified") else uid


def fits(a, r):
    """Two companies may use the same server name or address. A record never joins a server of another company."""
    return not r.get("company") or not a.companies or r["company"].casefold() in a.companies


def short(h):
    return h.split(".")[0]


def resolve(snap, links, decisions, next_id, today, policy):
    """snap: source -> key -> row. links: (source, key) -> (asset_id, tier). decisions: (source, key) -> asset_id or None.
    Returns (assets by id, reviews, unlinked, excluded count)."""
    w = policy["windows"]
    assets, by_uid, by_name, by_short = {}, defaultdict(set), defaultdict(set), defaultdict(set)
    reviews, unlinked, excluded = [], [], Counter()
    records = {}
    for s in ORDER:
        for k, r in snap.get(s, {}).items():
            if s != "scan" and is_workstation(r.get("os")):   # a collector is installed on purpose
                excluded[s] += 1
            else:
                records[(s, k)] = r
    uid = {sk: canonical_uid(r.get("uuid")) for sk, r in records.items()}
    clones = {s: {u for u, n in Counter(uid[sk] for sk in records if sk[0] == s and uid[sk]).items() if n > 1} for s in OBSERVED}
    for sk in uid:
        if uid[sk] in clones.get(sk[0], ()):
            uid[sk] = None

    def attach(sk, asset_id, tier, reason, is_new=False):
        a = assets.get(asset_id) or assets.setdefault(asset_id, Asset(asset_id, is_new))
        r = records[sk]
        a.rows[sk[0]].append(r)
        a.tiers[sk] = (tier, reason)
        if r.get("company"):
            a.companies.add(r["company"].casefold())
        if uid[sk]:
            a.uids.add(uid[sk]); by_uid[uid[sk]].add(asset_id)
        a.names.add(r["hostname"]); by_name[r["hostname"]].add(asset_id); by_short[short(r["hostname"])].add(asset_id)

    def create(sk, reason):
        nonlocal next_id
        old = links.get(sk)
        if old and old[0] not in assets:
            attach(sk, old[0], old[1], reason)
        else:
            attach(sk, next_id, "first", reason, is_new=True)
            next_id += 1

    def ask(sk, candidates, reason):
        reviews.append(dict(source=sk[0], key=sk[1], candidates=sorted(candidates), reason=reason))
        for c in candidates:
            assets[c].pending.add(sk[0])

    # Pass 1: earlier links are kept while the server they point to is still observed.
    anchored = {links[sk][0] for sk in records if sk[0] in OBSERVED and sk in links}
    waiting = []
    for sk in records:
        if sk in decisions:
            if decisions[sk] in anchored:
                attach(sk, decisions[sk], "person", "Confirmed by a person")
            else:
                waiting.append(sk)
        elif sk in links and links[sk][0] in anchored:
            asset_id, tier = links[sk][:2]
            attach(sk, asset_id, tier, links[sk][2] if len(links[sk]) > 2 else "")
        else:
            waiting.append(sk)
    for a in list(assets.values()):
        for sk, (tier, _) in a.tiers.items():
            others = {uid[o] for o in a.tiers if o[0] != sk[0] and uid[o]}
            if tier != "person" and sk[0] not in OBSERVED and uid[sk] and others and uid[sk] not in others:
                ask(sk, [a.id], "Its unique ID no longer matches the server it was linked to")

    # Pass 2: everything else, by the first step that applies (12.3).
    for sk in waiting:
        source, r, u = sk[0], records[sk], uid[sk]
        host = r["hostname"]
        if decisions.get(sk) in assets:
            attach(sk, decisions[sk], "person", "Confirmed by a person")
            continue
        named = set()
        if sk not in decisions:   # decided as "none of these" skips matching
            named = by_name[host] | ({a for a in by_short[short(host)] if short(host) in assets[a].names}
                                     if "." in host else by_short[host])
            named = {a for a in named if fits(assets[a], r)}
            strong = by_uid[u] if u else set()
            if len(strong) == 1:
                attach(sk, next(iter(strong)), "strong", "Same unique hardware or cloud ID")
                continue
            if len(strong) > 1:
                ask(sk, strong, "Its unique ID matches more than one server")
                continue
        older, unknown_age = set(), False
        for a_id in named:
            a = assets[a_id]
            retired, created = (a.retired_on, r.get("created_on")) if source in OBSERVED else \
                               (r["retired_on"] or "", a.created_on) if source == "cmdb" and r["status"] == "retired" else (None, None)
            if retired is None or (source == "cmdb" and not a.observed):
                continue
            if retired and created:
                if created > retired:
                    older.add(a_id)
                    if source == "cmdb":
                        a.reused_from = r
            elif not retired or retired < (today - timedelta(days=w["name_reuse"])).isoformat():
                unknown_age = True
        named -= older
        if source in AGENTS and len(named) > 1:   # a name used again belongs to the machine that exists now
            newest = max((assets[a].created_on for a in named), default="")
            named -= {a for a in named if not assets[a].observed and (assets[a].retired_on or "9") < newest}
        conflict = {a for a in named if u and assets[a].uids and u not in assets[a].uids}
        open_ = named - conflict
        if len(named) == 1 and open_ and not unknown_age:
            attach(sk, next(iter(open_)), "name", "Same name, and no other server uses it")
        elif open_:
            ask(sk, open_, "Retired long ago and the machine's creation date is unknown" if unknown_age and len(named) == 1
                else "More than one server has this name")
        elif source in OBSERVED or source == "cmdb":
            create(sk, "First record of this server")
        elif (source == "scan" or parse_os(r.get("os"))[0]) and (r["last_seen"] or "") >= (today - timedelta(days=w["agent_fresh"])).isoformat():
            create(sk, "Active agent on a server nobody else reports")
        else:
            unlinked.append(dict(source=source, key=sk[1], hostname=host, last_seen=r.get("last_seen")))
    return assets, reviews, unlinked, dict(excluded)


def attach_registers(assets, snap):
    """Links DNS names, IP addresses and decommission requests to servers. They never prove that a server exists.
    A record that fits no server, or more than one, stays unlinked. Returns the IP addresses nobody uses."""
    names, shorts, ips, loose = defaultdict(set), defaultdict(set), defaultdict(set), []
    for a in assets.values():
        for n in a.names:
            names[n].add(a.id)
            shorts[short(n)].add(a.id)
        for r in (*a.observed, *a.rows.get("cmdb", [])):
            if r.get("ip"):
                ips[r["ip"]].add(a.id)
    for source in (*REGISTERS, "decommissions"):
        for key, r in snap.get(source, {}).items():
            host = r.get("hostname")
            if host:
                found = names.get(host) or (shorts.get(host, set()) if "." not in host else names.get(short(host), set()))
            else:
                found = ips.get(r.get("ip"), set())
            found = {i for i in found if fits(assets[i], r)}
            if source == "decommissions":   # a machine built after the request is not the one that was meant
                found = {i for i in found if assets[i].created_on <= r["requested_on"]}
            elif len(found) > 1:            # a name used again belongs to the machine that exists now
                found = {i for i in found if assets[i].observed}
            if len(found) == 1:
                a = assets[next(iter(found))]
                a.rows[source].append(r)
                a.tiers[(source, key)] = ("name", "Same name" if host else "Same IP address")
            elif source == "ipam":
                loose.append(r)
    return loose
