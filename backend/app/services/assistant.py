"""Answers of the built-in assistant. It works without an AI key: it recognises what a question is about and answers from
the stored results. With a key, free questions go to the model instead (ai.ask)."""
import re

from sqlalchemy import func, select

from ..core import db
from ..core.clock import today as clock_today
from . import ai, pipeline, rca
from .rules import CATALOGUE

F, A = db.finding.c, db.asset.c
SUGGEST = ("What should I do first today?", "Which retired servers are still running?", "Which certificates end soon?", "Who still has access although they left?", "Which servers have no backup?", "What changed in the last week?", "How does an approval work?")
# words in a question -> what it is about
TOPICS = (
    (r"retire|zombie|unused|switched on|still run", ("R003", "R015", "R004"), "servers that should be gone but still run"),
    (r"certificat|ssl|tls", ("R036",), "servers with a certificate that ends soon"),
    (r"disk|storage|space|full", ("R038",), "servers with a disk that is almost full"),
    (r"left|leaver|account|access|administrator|admin right", ("R032", "R033", "R034"), "servers with an account that needs a decision"),
    (r"backup|restore", ("R023",), "servers without a working backup"),
    (r"monitor", ("R022",), "servers that nobody monitors"),
    (r"patch|update", ("R021", "R042", "R041"), "servers that do not get their updates"),
    (r"security agent|antivirus|edr|protect", ("R024", "R039"), "servers without working security"),
    (r"port|telnet|internet", ("R035",), "servers with a port that must be closed"),
    (r"support|old version|operating system|upgrade|outdated", ("R013", "R014", "R037"), "servers with software that loses its support"),
    (r"owner|responsible|accountable", ("R011", "R012", "R026"), "servers or applications without a valid owner"),
    (r"regist|unknown server|missing (in|from)|not in the cmdb", ("R001", "R030"), "servers that are not registered"),
    (r"wrong|mismatch|cmdb|incorrect", ("R005", "R006", "R007", "R008", "R027", "R029", "R043", "R046"), "records that do not match reality"),
    (r"network|subnet|blind", ("R031",), "networks that no source covers"),
    (r"depend|connect", ("R040",), "servers that are leaving but are still used"),
)
HOW = (
    (r"approv", "A fix is always requested by one person and approved by another. A normal fix needs one approval. A fix with high impact, such as switching a server off, needs two: one from infrastructure and one from the application side. Nobody can approve their own request.", "#/approvals", "Open approvals"),
    (r"\bkey\b|api|\bai\b|model", "Paste the key into the file .env in the line AI_API_KEY and save it. It works at once, without a restart. Press \"Test the connection\" on the page AI assistant. Without a key, all built-in reports keep working.", "#/assistant", "Open the AI assistant"),
    (r"healthy|health mean", "A server is healthy when it has no open finding. \"Needs attention\" means that a finding is open, \"at risk\" means that one of them is critical or high.", "#/servers", "Open the inventory"),
    (r"clos(e|ed|ing)|prove|proof|verif", "A finding closes only on proof: two checks on two different days must show that the problem is gone. A click cannot close it. If the problem comes back, the finding opens again.", "#/findings?status=Verifying", "See what is being proven"),
    (r"collector|scan", "The collector is a small script that only reads. It lists what is inside a server and sends it over HTTPS with its own key. Create a key on the page Collectors.", "#/collectors", "Open collectors"),
    (r"demo|sample|real data", "In demo mode all servers are sample data, and approved fixes only change the sample. In live mode the platform reads the real systems and never writes to them.", "#/data", "Open data sources"),
    (r"priority|score|p1", "The priority comes from the severity, the environment, how important the application is, and whether the server can be reached from the internet. The page of every finding shows the points.", "#/policy", "Open the policy"),
)


def _rows(c, who, rules=(), limit=6, **where):
    s = select(F.id, F.title, F.severity, F.priority, F.owner, F.due_at, F.detail).where(F.status.in_(pipeline.OPEN), *([] if who["scope"] is None else [F.company.in_(who["scope"])]))
    s = s.where(F.rule_id.in_(rules)) if rules else s
    total = c.execute(select(func.count()).select_from(s.subquery())).scalar()
    return total, [dict(id=r["id"], name=rca.short(r["detail"]["name"]), title=r["title"], severity=r["severity"], priority=r["priority"], who=r["owner"], step=r["detail"]["first_step"]) for r in db.rows(c, s.order_by(F.priority, F.score.desc(), F.id).limit(limit))]


def answer(c, question, who, rate):
    """dict(text, rows, links, steps): always an answer, also when the question is not understood."""
    q = question.lower()
    say = lambda text, rows=(), links=(), steps=(): dict(text=text, rows=list(rows), links=[dict(t=t, href=h) for t, h in links], steps=list(steps), by=None)
    servers, found = ai.named(c, question, who)
    if found:
        x = db.one(c, select(db.finding).where(F.id == found["id"]))
        a = db.one(c, select(db.asset).where(A.id == x["asset_id"])) if x["asset_id"] else None
        r = rca.finding(c, x, a, who, rate)
        return say(r["summary"], links=[("Open the root cause report", f"#/findings/{x['id']}?tab=report")], steps=[n["what"] for n in r["now"][:3]])
    if servers:
        a = db.one(c, select(db.asset).where(A.id == servers[0]["id"]))
        r = rca.server(c, a, who, rate)
        if re.search(r"\bwho\b|owner|contact|responsible", q):
            people = [f"{p['role']}: {p['name']}" for p in r["people"] if p["name"]]
            return say(f"These people and teams answer for {rca.short(a['hostname'])}. " + ". ".join(people) + ".", links=[("Open the server", f"#/servers/{a['id']}?tab=people")])
        return say(" ".join(r["doing"]) + " " + r["verdict"], [dict(id=x["id"], name=rca.short(a["hostname"]), title=x["title"], severity=x["severity"], priority=x["priority"], who=x["who"], step=x["step"]) for x in r["change"][:6]], [("Open the report of this server", f"#/servers/{a['id']}?tab=report")])
    if re.search(r"^\s*(how|what (does|is|do) .*mean|where do i|explain)", q) or re.search(r"\b(paste|key)\b", q):
        for pattern, text, href, link in HOW:
            if re.search(pattern, q):
                return say(text, links=[(link, href)])
    if re.search(r"overdue|late|past (the|its) d", q):
        n = c.execute(select(func.count()).select_from(db.finding).where(F.status.in_(pipeline.OPEN), F.due_at < clock_today(c).isoformat(), *([] if who["scope"] is None else [F.company.in_(who["scope"])]))).scalar()
        return say(f"{rca.many(n, 'finding is', 'findings are')} past the due date.", links=[("Show them, oldest first", "#/findings?sort=due")])
    if re.search(r"cost|money|save|saving", q):
        n, rows = _rows(c, who, ("R003",))
        return say(f"{rca.many(n, 'retired server still runs', 'retired servers still run')}. At {rate['annual_cost']:,.0f} {rate['currency']} a year for each server{' (an example rate)' if rate['example'] else ''}, that is {n * rate['annual_cost']:,.0f} {rate['currency']} a year.", rows, [("Open the decommissions", "#/decommissions")])
    if re.search(r"chang|new|last week|yesterday|happen|briefing|summary|status|overview", q):
        b = rca.briefing(c, who, rate)
        return say(b["headline"] + " " + b["summary"], b["first"][:5], [("Open the briefing", "#/assistant")])
    for pattern, rules, what in TOPICS:
        if re.search(pattern, q):
            n, rows = _rows(c, who, rules)
            if not n:
                return say(f"Good news: there are no {what} at the moment.")
            return say(f"I found {n} open {'finding' if n == 1 else 'findings'} about {what}. " + (f"The most urgent is {rows[0]['name']}: {CATALOGUE[rules[0]][1]}" if len(rules) == 1 else "The most urgent come first."), rows, [("Show all of them", "#/findings?" + "&".join("rule=" + r for r in rules))])
    if re.search(r"first|urgent|important|today|priorit|start|critical|worst|do\b|help|problem|issue", q):
        n, rows = _rows(c, who)
        return say(f"Start at the top of this list. It is sorted by priority, and {rca.many(n, 'finding is', 'findings are')} open in total.", rows, [("Show all findings", "#/findings")]) if n else say("Nothing is open. Everything is in order.")
    for pattern, text, href, link in HOW:
        if re.search(pattern, q):
            return say(text, links=[(link, href)])
    return say("I did not understand this question. The built-in assistant knows the topics below, and every server and finding by its name or number. With an AI key it can answer free questions.")
