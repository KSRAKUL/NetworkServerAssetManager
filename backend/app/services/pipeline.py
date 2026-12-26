"""One check: read sources, decide which can be trusted, match records, apply rules, update findings."""
import hashlib
import logging
import statistics
import threading
import time
import uuid
from collections import Counter
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import bindparam, case, delete, func, insert, select, update

from ..connectors import feeds as live
from ..connectors.schema import BLANK, OBSERVED, SOURCES, TOOLS
from ..core import audit, db
from ..core.clock import today as clock_today
from ..core.config import feeds, policy, settings
from ..core.errors import conflict
from . import insight, inside, notify, risk, scan
from .identity import attach_registers, resolve, short
from .rules import (ABSENCE, APPLICATION_RULES, AREA, CATALOGUE, COVERAGE, TEAM, Context, Result, apply_precedence, blind_spots, evaluate,
                    evaluate_application, facts, proof)

log = logging.getLogger("asset_manager.pipeline")
OPEN = ("Awaiting review", "Assigned", "Remediating", "Verifying", "Reopened")
CLOSED = ("Resolved", "Superseded")
KEEP_RUNS = 400
QUIET = ("reset", "next day", "first start", "history")   # checks of the sample estate that never call an AI model


# ---------- one check at a time, across every server that runs the platform
def acquire(name, holder, minutes=3):
    until = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat(timespec="milliseconds")
    with db.write() as c:
        c.execute(delete(db.lease).where(db.lease.c.name == name, db.lease.c.expires_at < db.now()))
        if db.one(c, select(db.lease).where(db.lease.c.name == name)):
            return False
        try:
            with c.begin_nested():
                c.execute(insert(db.lease).values(name=name, holder=holder, expires_at=until))
        except Exception:   # another server took it in the same instant
            return False
    return True


def keep_alive(name, holder, stop):
    """Extends the lease while the work runs. If this server dies, the lease ends within minutes and another takes over."""
    while not stop.wait(45):
        try:
            until = (datetime.now(timezone.utc) + timedelta(minutes=3)).isoformat(timespec="milliseconds")
            with db.write() as c:
                c.execute(update(db.lease).where(db.lease.c.name == name, db.lease.c.holder == holder).values(expires_at=until))
        except Exception:
            log.warning("the lease could not be extended; trying again")


def release(name, holder):
    with db.write() as c:
        c.execute(delete(db.lease).where(db.lease.c.name == name, db.lease.c.holder == holder))


def bulk(c, table, values, size=500):
    values = list(values)
    for i in range(0, len(values), size):
        c.execute(insert(table), values[i:i + size])


# ---------- reading and trusting sources
def get_states(c):
    found = {r["source"]: r["state"] for r in db.rows(c, select(db.source_state))}
    return {s: {"status": "not_connected", "history": [], **found.get(s, {})} for s in SOURCES}


def save_state(c, source, state):
    if c.execute(update(db.source_state).where(db.source_state.c.source == source).values(state=state)).rowcount == 0:
        c.execute(insert(db.source_state).values(source=source, state=state))


def load(c, table, source):
    """Every record of a source. A field added in a later release is empty in older records."""
    blank, key = BLANK[source], SOURCES[source]["key"]
    return {r.key: {**blank, key: r.key, **r.data} for r in c.execute(select(table.c.key, table.c.data).where(table.c.source == source))}


def replace_rows(c, table, source, rows):
    c.execute(delete(table).where(table.c.source == source))
    bulk(c, table, (dict(source=source, key=k, data=r) for k, r in rows.items()))


def judge(state, rows, errors, h, grows=False):
    """Return (status, message). Only a healthy read may prove that something is missing."""
    n, history = len(rows), state["history"]
    if grows and n and (not history or n >= history[-1]):   # server scans arrive one by one: more is normal, fewer is not
        return "healthy", f"{n:,} servers have been scanned"
    if len(errors) >= h["min_records_changed"] and len(errors) > (n + len(errors)) * h["max_drop_pct"] / 100:
        return "unhealthy", f"{len(errors):,} of {n + len(errors):,} records could not be read"
    if state.get("accepted") is False or not history:
        return "learning", f"First read: {n:,} records. An administrator must confirm this is the full list"
    base = statistics.median(history)
    change = n - base
    if n == 0 and base:
        return "unhealthy", f"The source returned nothing; normally {base:,.0f} records"
    if abs(change) >= h["min_records_changed"]:
        if change < -base * h["max_drop_pct"] / 100:
            return "unhealthy", f"{n:,} records, normally {base:,.0f}: {-change:,.0f} are missing from this read"
        if change > base * h["max_growth_pct"] / 100:
            return "unhealthy", f"{n:,} records, normally {base:,.0f}: unusually high"
    return "healthy", f"{n:,} records"


def read_sources():
    """Read every connected source outside any database transaction. Returns source -> (rows, errors, failure)."""
    out = {}
    with db.read() as c:
        states = get_states(c)
        stored = {s: load(c, db.source_row, s) for s in SOURCES if s not in feeds()}
    for s in SOURCES:
        if s in feeds():
            try:
                out[s] = (*live.fetch(s), None)
            except live.FeedError as e:
                out[s] = ({}, [], f"Read failed: {e}")
            except Exception:
                log.exception("feed %s crashed", s)
                out[s] = ({}, [], "Read failed: unexpected error, see the server log")
        elif states[s]["status"] != "not_connected" or stored[s]:
            rows, outage = stored[s], states[s].get("outage")
            if outage == "failed":
                out[s] = ({}, [], "Read failed: the source did not answer")
            elif outage == "partial":
                out[s] = (dict(sorted(rows.items())[: len(rows) // 2]), [], None)
            else:
                out[s] = (rows, states[s].get("rejected", []), None)
    return out


def run_check(actor, trigger="manual"):
    if trigger not in QUIET:
        catch_up()
    holder = uuid.uuid4().hex
    if not acquire("check", holder):
        raise conflict("A check is already running. Try again in a moment.")
    started, t0, stop = db.now(), time.perf_counter(), threading.Event()
    threading.Thread(target=keep_alive, args=("check", holder, stop), daemon=True).start()
    try:
        reads = read_sources()
        with db.write() as c:
            summary = _process(c, reads, actor)
            scan.totals(c)
            summary["trigger"], summary["ms"] = trigger, round((time.perf_counter() - t0) * 1000)
            run_id = c.execute(insert(db.run).values(started_at=started, finished_at=db.now(), as_of=clock_today(c).isoformat(),
                                                     actor=actor, status="done", summary=summary)).inserted_primary_key[0]
            c.execute(delete(db.run).where(db.run.c.id <= run_id - KEEP_RUNS))
            audit.record(c, actor, "check.finished", run=run_id, trigger=trigger, opened=summary["opened"], resolved=summary["resolved"])
        notify.after_check(summary)
        if trigger not in QUIET:
            from . import ai   # here, because the reports are built on top of this module
            ai.after_check()
        return dict(id=run_id, **summary)
    except Exception as e:
        log.exception("check failed")
        with db.write() as c:   # the failed check changed nothing; only the fact that it failed is kept
            c.execute(insert(db.run).values(started_at=started, finished_at=db.now(), as_of=clock_today(c).isoformat(), actor=actor,
                                            status="failed", summary={"trigger": trigger, "error": type(e).__name__}))
        raise
    finally:
        stop.set()
        release("check", holder)


def _process(c, reads, actor):
    p, today = policy(), clock_today(c)
    day = today.isoformat()
    states, snap, rejected = get_states(c), {}, {}
    before = {s: st["status"] for s, st in states.items()}
    for s in SOURCES:
        if s in reads:
            rows, errors, failure = reads[s]
            st = states[s]
            status, message = ("unhealthy", failure) if failure else judge(st, rows, errors, p["health"], s == "scan")
            if status == "healthy":
                st["history"] = (st["history"] + [len(rows)])[-7:]
                st["last_ok"] = day
            st.update(status=status, message=message, count=len(rows) if not failure else None, errors=len(errors), read_at=db.now())
            save_state(c, s, st)
            previous = load(c, db.snapshot, s)
            if status == "unhealthy":   # keep working from the last read that could be trusted
                rows = previous
            elif rows != previous:
                replace_rows(c, db.snapshot, s, rows)
            snap[s] = rows
            rejected[s] = {short(e["host"]) for e in errors if e.get("host")}
    ctx = Context(today, p, {s: st["status"] for s, st in states.items()}, snap.get("people", {}), snap.get("applications", {}))
    inside.prepare(ctx, snap)

    # Match records to servers
    known = {r["id"]: r for r in db.rows(c, select(db.asset.c.id, db.asset.c.first_seen, db.asset.c.state, db.asset.c.active, db.asset.c.hostname))}
    links = {(r["source"], r["key"]): (r["asset_id"], r["tier"], r["reason"]) for r in db.rows(c, select(db.link))}
    decided = {(r["source"], r["key"]): r["decision"].get("asset_id") for r in db.rows(c, select(db.review).where(db.review.c.status == "decided"))}
    assets, reviews, unlinked, excluded = resolve(snap, links, decided, max(known, default=0) + 1, today, p)
    loose = attach_registers(assets, snap)
    for a in assets.values():   # a record rejected as unreadable is unknown, not missing
        a.pending |= {s for s, hosts in rejected.items() if any(short(n) in hosts for n in a.names)}
    c.execute(delete(db.link))
    bulk(c, db.link, (dict(source=s, key=k, asset_id=a.id, tier=tier, reason=why) for a in assets.values() for (s, k), (tier, why) in a.tiers.items()))
    current = {(r["source"], r["key"]): r for r in db.rows(c, select(db.review).where(db.review.c.status == "open"))}
    for r in reviews:
        old = current.pop((r["source"], r["key"]), None)
        if old is None:
            c.execute(insert(db.review).values(status="open", **r))
        elif (old["candidates"], old["reason"]) != (r["candidates"], r["reason"]):
            c.execute(update(db.review).where(db.review.c.id == old["id"]).values(candidates=r["candidates"], reason=r["reason"]))
    for old in current.values():
        c.execute(delete(db.review).where(db.review.c.id == old["id"]))

    # Apply the rules
    findings = {r["fingerprint"]: r for r in db.rows(c, select(db.finding))}
    new_rows, updates, stats = [], [], Counter()
    everything, picture = [], []
    around = inside.neighbours(assets, ctx)
    for a in assets.values():
        old = known.get(a.id)
        first = old["first_seen"] if old else day
        f = facts(a, ctx, (old or {}).get("state") or {})
        place = inside.place(a, ctx)
        raw = evaluate(a, f, first, ctx) + inside.evaluate(a, f, place, around, ctx)
        act, folded = apply_precedence(raw)
        true = {r.rule for r in raw if r.state}
        dismissed = {r.rule for r in act if r.state and (findings.get(fingerprint(r, a.id)) or {}).get("status") == "False positive"}
        wrong = {r.severity for r in act if r.state and r.rule not in dismissed}
        steps, where, well = insight.chain(a, f, true - dismissed, ctx), insight.stage(a, f), insight.health(wrong)
        tally = {}
        if f["running"] or f["cmdb_live"]:
            for r in raw:
                tally.setdefault(AREA[r.rule], [0, 0, 0])[1 if r.state else 2 if r.state is None else 0] += 1
        system = insight.os_key(steps)
        picture.append(dict(asset=a, facts=f, chain=steps, stage=where, health=well, company=place["company"], true=true, checks=tally, os=system, users=len({x["id"] for x in around["used_by"].get(a.id, [])})))
        weak = any(t == "name" for (s, _), (t, _) in a.tiers.items() if s == "cmdb") and bool(a.observed)
        everything.append((a, f, act, folded, true, weak))
        view = dict(facts=f, records={s: rows for s, rows in a.rows.items() if rows}, folded=folded, proof=proof(a, f, ctx), chain=steps,
                    links=[dict(source=s, key=k, tier=t, reason=why) for (s, k), (t, why) in a.tiers.items()], pending=sorted(a.pending), place=place,
                    scan=max((r["scan_id"] for r in a.rows.get("scan", [])), default=None), uses=around["uses"].get(a.id, [])[:60], used_by=around["used_by"].get(a.id, [])[:60],
                    owner=next((ci["owner_email"] for ci in a.rows.get("cmdb", []) if ci["owner_email"]), None),
                    application=next((ci["application"] for ci in a.rows.get("cmdb", []) if ci["application"]), None))
        state = {k: f[k] for k in ("last_observed", "stopped_since", "gone_since")}
        row = dict(hostname=a.hostname, active=True, state=state, view=view, stage=where, health=well, application=view["application"], environment=f["environment"],
                   company=place["company"], site=place["site"], country=place["country"], os=system, kind=insight.kind(a), words=inside.words(a, place, ctx))
        if a.rows.get("scan"):   # its detail is kept once, apart
            view["records"]["scan"] = [{k: v for k, v in r.items() if k != "signals"} for r in a.rows["scan"]]
        if old is None:
            new_rows.append(dict(id=a.id, first_seen=first, **row))
        else:
            updates.append(dict({"n_" + k: v for k, v in row.items()}, b_id=a.id))
    bulk(c, db.asset, new_rows)
    if updates:
        c.execute(update(db.asset).where(db.asset.c.id == bindparam("b_id")).values(
            {k: bindparam("n_" + k) for k in ("hostname", "active", "state", "view", "stage", "health", "application", "environment", "company", "site", "country", "os", "kind", "words")}), updates)
    vanished = [i for i in known if i not in assets]
    if vanished:
        c.execute(update(db.asset).where(db.asset.c.id.in_(vanished)).values(active=False))

    # Hold a sudden wave of "missing" findings for a person (10.5)
    fresh_absence = [(a.id, r) for a, _, act, *_ in everything for r in act if r.state and r.rule in ABSENCE
                     and (findings.get(fingerprint(r, a.id)) or {"status": "Resolved"})["status"] in CLOSED]
    breaker = len(fresh_absence) > max(p["health"]["mass_absence_min"], len(assets) * p["health"]["mass_absence_pct"] / 100)

    writer, where_is = Writer(c, today, p, findings, stats), {x["asset"].id: x["company"] for x in picture}
    for a, f, act, folded, true, weak in everything:
        writer.company = where_is[a.id]
        ci_owner = next((ci["owner_email"] for ci in a.rows.get("cmdb", []) if ci["owner_email"]), None)
        person = ctx.people.get(ci_owner) if ci_owner else None
        owner = person["name"] if person and person["active"] else (ci_owner if ci_owner and not ctx.ok("people") else p["teams"]["governance"])
        for r in act:
            if r.state:
                hold = "wave" if breaker and r.rule in ABSENCE else \
                    "link" if weak and r.rule == "R003" else None   # this verdict rests entirely on the match being right
                writer.true(r, a.id, a.hostname, f, true, route(r.rule, owner, p["teams"]), hold, folded, insight.cause(r, a, f, ctx))
            elif r.state is False:
                writer.false(r, a.id)
        for d in folded:
            writer.fold(d, a.id, folded[d])
    if ctx.ok(*ctx.connected((*OBSERVED, "cmdb"))):
        for fp, x in findings.items():
            if x["asset_id"] and x["asset_id"] not in assets:
                writer.clear(x)
    writer.company = None
    in_use = Counter(ci["application"] for x in picture if x["facts"]["in_service"] for ci in x["asset"].rows.get("cmdb", [])[:1])
    shared = [r for name, entry in ctx.applications.items() for r in evaluate_application(entry, in_use[name], ctx)] + blind_spots(snap, loose, ctx)
    for r in shared:   # one finding for an application or a network, not one per server
        if r.state:
            writer.true(r, None, r.variant, None, set(), p["teams"]["platform" if r.rule == "R031" else "governance"], None, {}, insight.SOURCE_CAUSE[r.rule])
        elif r.state is False:
            writer.false(r, None)
    seen = {fingerprint(r, None) for r in shared}
    for fp, x in findings.items():   # the application or the network itself is gone
        if x["rule_id"] in (*APPLICATION_RULES, "R031") and fp not in seen and ctx.ok("applications" if x["rule_id"] in APPLICATION_RULES else "ipam"):
            writer.clear(x)
    for s in SOURCES:   # source findings
        bad = states[s]["status"] == "unhealthy"
        r = Result("R028", bad, "High", f"{SOURCES[s]['label']} cannot be trusted right now",
                   (dict(source=SOURCES[s]["label"], record="latest read", field="Result", value=states[s].get("message", "")),
                    dict(source=SOURCES[s]["label"], record="latest good read", field="Date", value=states[s].get("last_ok") or "never")), s)
        if bad:
            writer.true(r, None, SOURCES[s]["label"], None, set(), p["teams"]["platform"], None, {}, insight.SOURCE_CAUSE["R028"])
        elif states[s]["status"] == "healthy":
            writer.false(r, None)
    writer.flush()
    kpis = measure(everything, ctx)
    whole = insight.summarise(picture, ctx)
    companies = {}
    for x, e in zip(picture, everything):
        both = companies.setdefault(x["company"], ([], []))
        both[0].append(x)
        both[1].append(e)
    def chained(sums, figures):
        good = sums["in_service"] and figures["ownership"]["value"] is not None
        sound = sums["health"].get("healthy", 0)
        return dict(figures, healthy=sound, chain=dict(
            figures["ownership"], value=round(100 * sums["complete"] / sums["in_service"], 1) if good else None, part=sums["complete"], whole=sums["in_service"]),
            sound=dict(value=round(100 * sound / sums["in_service"], 1) if sums["in_service"] and not figures["accuracy"]["doubt"] else None, part=sound, whole=sums["in_service"], doubt=figures["accuracy"]["doubt"], absent=[]))
    parts = {}
    for name, (x, e) in companies.items():
        parts[name] = insight.summarise(x, ctx)
        parts[name]["kpis"] = chained(parts[name], measure(e, ctx))
    db.set_setting(c, "insights", dict(whole, as_of=day, companies=parts))
    kpis = chained(whole, kpis)
    figures = {name: {k: [x["kpis"][k]["part"], x["kpis"][k]["whole"]] for k in insight.SHARES} for name, x in parts.items()}
    # What is open now, for the lines over time. "" holds findings about applications, networks and sources, which belong to no company.
    f, opened = db.finding.c, {}
    for name, severity, n, late in c.execute(select(f.company, f.severity, func.count(), func.sum(case((f.due_at < day, 1), else_=0))).where(f.status.in_(OPEN)).group_by(f.company, f.severity)):
        g = opened.setdefault(name or "", {"overdue": 0})
        g[severity], g["overdue"] = n, g["overdue"] + int(late or 0)
    return dict(open=opened, sources={s: dict(label=SOURCES[s]["label"], status=st["status"], count=st.get("count"), message=st.get("message", ""), just_failed=st["status"] == "unhealthy" and before[s] != "unhealthy") for s, st in states.items() if s in reads},
                records=sum(len(r) for r in snap.values()), servers=len(assets), excluded=sum(excluded.values()), reviews=len(reviews),
                unlinked=unlinked[:200], unlinked_count=len(unlinked), linked=sum(len(a.tiers) for a in assets.values()), companies=figures,
                held=sum(1 for _ in fresh_absence) if breaker else 0, rules=len(CATALOGUE),
                opened=stats["opened"], reopened=stats["reopened"], resolved=stats["resolved"], clearing=stats["clearing"], kpis=kpis,
                new_by_severity={k: stats["new " + k] for k in ("Critical", "High", "Medium", "Low")})


def route(rule, owner, teams):
    if rule in TEAM:
        return teams[TEAM[rule]]
    return teams["governance"] if rule in ("R001", "R009", "R011", "R025", "R026", "R027", "R029", "R030", "R043", "R046") else owner


def fingerprint(r, asset_id):
    return hashlib.sha256(f"{r.rule}|{asset_id or ''}|{r.variant}".encode()).hexdigest()


class Writer:
    """Turns rule answers into findings: one per problem, never duplicated, closed only on proof (14.5)."""

    def __init__(self, c, today, p, findings, stats):
        self.c, self.today, self.day, self.p, self.findings, self.stats = c, today, today.isoformat(), p, findings, stats
        self.new, self.changed, self.events, self.company = [], [], [], None

    def note(self, x, text):
        self.events.append(dict(finding_id=x["id"], at=db.now(), as_of=self.day, actor="Platform", text=text))

    def save(self, x, **values):
        x.update(values)
        self.changed.append(x)

    def true(self, r, asset_id, name, f, rules, owner, hold, folded, reason=("", "")):
        x = self.findings.get(fingerprint(r, asset_id))
        opened = x["opened_at"] if x and x["status"] not in CLOSED else self.day
        due = (date.fromisoformat(opened) + timedelta(days=self.p["sla_days"][r.severity])).isoformat()
        overdue = (self.today - date.fromisoformat(due)).days
        if f:
            os_level = 1 if "R013" in rules else (0.6 if r.rule == "R014" and r.severity == "High" else 0.3 if "R014" in rules else 0)
            rank = risk.score(rules, r.severity, f, overdue, os_level, self.p["risk_weights"])
        else:
            level = "P2" if r.severity in ("Critical", "High") else "P3"
            rank = dict(score=0, priority=level, parts={}, band="P4", floor=level)
        detail = dict(name=name, evidence=list(r.evidence), rank=rank, hold=hold, why=CATALOGUE[r.rule][1], variant=r.variant, cause=reason[0], first_step=reason[1],
                      context=[dict(rule=d, title=CATALOGUE[d][0]) for d, root in folded.items() if root == r.rule])
        values = dict(title=r.title, severity=r.severity, priority=rank["priority"], score=rank["score"], owner=owner, detail=detail,
                      due_at=due, last_true_at=self.day, company=self.company)
        if x is None:
            self.stats["opened"] += 1
            self.stats["new " + r.severity] += 1
            self.new.append((dict(fingerprint=fingerprint(r, asset_id), rule_id=r.rule, asset_id=asset_id, opened_at=self.day, clear_count=0,
                                  status="Awaiting review" if hold else "Assigned", **values)))
            return
        status = x["status"]
        if status in CLOSED:
            status, x["opened_at"], x["resolved_at"] = "Reopened", self.day, None
            self.stats["reopened"] += 1
            self.note(x, "The problem is back. Reopened.")
        elif status == "Verifying":
            status = "Reopened"
            self.stats["reopened"] += 1
            self.note(x, "Checked again: the problem is still there. Reopened.")
        elif status == "Risk accepted" and (x["accept_until"] or "") < self.day:
            status = "Reopened"
            self.note(x, "The accepted period has ended. Reopened.")
        elif status == "Awaiting review" and not hold:
            status = "Assigned"
        elif status in ("Assigned", "Reopened") and x["severity"] != r.severity:
            self.note(x, f"Severity changed from {x['severity']} to {r.severity}.")
        if status == "Awaiting review" or x["detail"].get("released"):
            detail["released"] = x["detail"].get("released", False)
        self.save(x, status=status, clear_count=0, clear_since=None, **values)

    def false(self, r, asset_id):
        x = self.findings.get(fingerprint(r, asset_id))
        if x:
            self.clear(x)

    def clear(self, x):
        if x["status"] in CLOSED or x["status"] == "False positive":
            return
        count, since = (x["clear_count"] or 0) + 1, x["clear_since"] or self.day
        need = self.p["clearing"]
        if count >= need["runs"] and (self.today - date.fromisoformat(since)).days >= need["min_days"]:
            self.stats["resolved"] += 1
            self.save(x, status="Resolved", resolved_at=self.day, clear_count=count, clear_since=since)
            self.note(x, f"Resolved: the sources have shown it is fixed since {since}.")
        else:
            self.stats["clearing"] += 1
            if x["status"] != "Verifying" or not x["clear_since"]:
                self.note(x, "The sources no longer show the problem. Waiting for a second proof on a later day.")
            self.save(x, status="Verifying", clear_count=count, clear_since=since)

    def fold(self, rule, asset_id, root):
        for v in ("", "not_seen", "switched_off", "dns", "ipam", "closed_early"):
            x = self.findings.get(hashlib.sha256(f"{rule}|{asset_id}|{v}".encode()).hexdigest())
            if x and x["status"] not in CLOSED and x["status"] != "False positive":
                self.save(x, status="Superseded", resolved_at=self.day)
                self.note(x, f"Now part of a larger problem: {CATALOGUE[root][0]}.")

    def flush(self):
        for v in self.new:
            v["id"] = self.c.execute(insert(db.finding).values(**v)).inserted_primary_key[0]
            self.note(v, "Found." + (" Held for a person to check first." if v["status"] == "Awaiting review" else f" Assigned to {v['owner']}."))
        columns = [k.name for k in db.finding.columns if k.name != "id"]
        rows = [dict({k: x[k] for k in columns}, b_id=x["id"]) for x in {x["id"]: x for x in self.changed}.values()]
        if rows:
            self.c.execute(update(db.finding).where(db.finding.c.id == bindparam("b_id"))
                           .values({k: bindparam("v_" + k) for k in columns}), [{("v_" + k if k != "b_id" else k): v for k, v in r.items()} for r in rows])
        bulk(self.c, db.finding_event, self.events)


def measure(everything, ctx):
    """The figures on the overview, each with the two numbers behind it."""
    def pct(part, whole, needs):
        """No figure is better than a wrong one: it is withheld while a source it depends on cannot be trusted."""
        doubt = [SOURCES[s]["label"] for s in needs if ctx.status[s] in ("unhealthy", "learning")]
        absent = [SOURCES[s]["label"] for s in needs if ctx.status[s] == "not_connected" and s not in OBSERVED]
        return dict(value=round(100 * part / whole, 1) if whole and not doubt else None, part=part, whole=whole, doubt=doubt, absent=absent)
    exist = (*OBSERVED, "cmdb")
    running = [(a, f, t) for a, f, _, _, t, _ in everything if f["running"]]
    service = [(a, f, t) for a, f, _, _, t, _ in everything if f["in_service"]]
    prod = [(a, f, t) for a, f, t in service if f["environment"] == "production"]
    return dict(
        completeness=pct(sum(1 for a, _, _ in running if a.rows.get("cmdb")), len(running), exist),
        accuracy=pct(sum(1 for a, _, t in service if a.rows.get("cmdb") and not t & {"R005", "R006", "R007", "R008", "R027", "R043"}), len(service), exist),
        ownership=pct(sum(1 for a, _, t in service if a.rows.get("cmdb") and not t & {"R009", "R011"}), len(service), (*exist, "people", "applications")),
        coverage=pct(sum(1 for _, _, t in prod if not t & set(COVERAGE)), len(prod), (*exist, *TOOLS)),
        scanned=pct(sum(1 for a, _, _ in service if inside.fresh(a, ctx)), len(service), exist),
        zombies=sum(1 for *_, t, _ in everything if "R003" in t), unsupported=sum(1 for *_, t, _ in everything if "R013" in t),
        running=len(running), in_service=len(service))


def catch_up(most=14):
    """DEMO only. When nobody opened the demo for some days, the sample systems live through those days now.
    Without this, all made-up tools would look silent and hundreds of false findings would follow. The last two weeks get a check for each day."""
    if not settings().demo:
        return 0
    holder = uuid.uuid4().hex
    if not acquire("catch-up", holder):
        raise conflict("The sample estate is being brought up to date. Try again in a moment.")
    try:
        with db.write() as c:
            ahead = db.get_setting(c, "clock_goal")   # left over when an earlier attempt was interrupted
            ahead = db.get_setting(c, "clock_offset", 0) if ahead is None else ahead
            real, day = clock_today(c) - timedelta(days=db.get_setting(c, "clock_offset", 0)), db.get_setting(c, "sample_day")
            if db.get_setting(c, "own_files") or not day:   # a person's own files are never made to look newer than they are
                return 0
            missed = (real + timedelta(days=ahead) - date.fromisoformat(day)).days
            if missed <= 0:
                return 0
            if missed > 60:   # after a long break the sample date stays behind; a reset starts at today
                ahead, missed = ahead - (missed - 60), 60
            db.set_setting(c, "clock_goal", ahead)
            db.set_setting(c, "clock_offset", ahead - missed)
            for _ in range(missed - most):
                next_day(c)
        for _ in range(min(missed, most)):
            with db.write() as c:
                next_day(c)
            run_check("Platform", "history")
        with db.write() as c:
            db.set_setting(c, "clock_goal", None)
        return missed
    finally:
        release("catch-up", holder)


def next_day(c):
    """DEMO only: what a day does to the sample systems. Working agents report in; silent ones stay silent."""
    before = clock_today(c)
    db.set_setting(c, "clock_offset", db.get_setting(c, "clock_offset", 0) + 1)
    after = before + timedelta(days=1)
    db.set_setting(c, "sample_day", after.isoformat())
    off = {short(r["hostname"]) for s in OBSERVED for r in load(c, db.source_row, s).values() if r["power_state"] != "running"}
    off -= {short(r["hostname"]) for s in OBSERVED for r in load(c, db.source_row, s).values() if r["power_state"] == "running"}
    for s in TOOLS:
        rows = load(c, db.source_row, s)
        for r in rows.values():
            if r["last_seen"] and before.isoformat() <= r["last_seen"] and short(r["hostname"]) not in off:
                r["last_seen"] = after.isoformat()
        replace_rows(c, db.source_row, s, rows)
    rows, month = load(c, db.source_row, "scan"), (before - timedelta(days=27)).isoformat()
    for r in rows.values():
        if r["last_seen"] == before.isoformat() and short(r["hostname"]) not in off:
            r["last_seen"], s = after.isoformat(), r["signals"]
            for a in s["accounts"]:
                a[3] = after.isoformat() if a[3] and a[3] >= (before - timedelta(days=7)).isoformat() else a[3]
            if s["last_update"] and (before - timedelta(days=40)).isoformat() < s["last_update"] <= month:   # the monthly update round, with its restart
                s["last_update"] = after.isoformat()
                s["last_boot"] = after.isoformat() if s["last_boot"] and s["last_boot"] >= (before - timedelta(days=60)).isoformat() else s["last_boot"]
    replace_rows(c, db.source_row, "scan", rows)
    # Nightly discovery confirms the records it could confirm yesterday
    rows, yesterday, stopped = load(c, db.source_row, "cmdb"), (before - timedelta(days=1)).isoformat(), off
    for r in rows.values():
        if r["status"] == "live" and (r["last_discovered"] or "") >= yesterday and short(r["hostname"]) not in stopped:
            r["last_discovered"] = before.isoformat()
    replace_rows(c, db.source_row, "cmdb", rows)
