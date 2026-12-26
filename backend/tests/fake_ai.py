"""A stand-in for an AI service, for tests and for trying the AI path without a key. It is not an AI: it only rearranges the
facts that it receives, in the same form in which a real service answers.

    python backend/tests/fake_ai.py            then set in .env:  AI_API_KEY=practice  AI_URL=http://127.0.0.1:8090/v1  AI_MODEL=practice-service
"""
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def finding(d):
    fixes, view = d["prepared_fixes"], d["first_view_of_the_platform"]
    name = d.get("server", {}).get("name", "this record")
    return dict(summary=f"{name}: {d['check']['name'].lower()}. {view['cause']}", root_cause=view["process_gap"],
                whys=[dict(question="Why was this reported?", answer="; ".join(f"{e['source']} says {e['field'].lower()}: {e['value']}" for e in d["evidence"][:3]) + "."), dict(question="Why did it happen?", answer=view["cause"]),
                      dict(question="Why was it possible?", answer=view["process_gap"])],
                impact=d["impact"][:4], contributing_factors=d["related"][:3], recommended_fix=fixes[0]["id"] if fixes else "", why_this_fix=fixes[0]["effect"] if fixes else "No prepared fix fits.",
                steps=[dict(what="Confirm with the owner that nobody uses it", who=d["owner"], check="The owner agrees in writing")] + [dict(what=s, who="", check="") for s in (fixes[0]["steps"][:4] if fixes else [])],
                verification="Two checks on two different days must show that the problem is gone.", prevention=[view["process_gap"].rstrip(".") + ": give this process one owner."], confidence="Medium", missing_information=["Who used the server in the last 30 days"])


def server(d):
    return dict(summary=" ".join(d["what_the_platform_sees"][:2]), what_it_does=d["what_the_platform_sees"][:5], health="At risk" if d["findings"] else "Good", risks=[g["root"] for g in d["process_gaps"][:3]],
                changes=[dict(what=f["step"], why=f["cause"], urgency="Now" if f["late"] else "This week", finding=f["id"]) for f in d["findings"][:5]], root_causes=[g["root"] for g in d["process_gaps"][:3]], confidence="High", missing_information=[])


def briefing(d):
    return dict(headline=d["headline"], summary=d["summary"], priorities=[dict(what=f"{f['name']}: {f['title'].lower()}", why=f["step"], urgency="Now", finding=f["id"]) for f in d["first"][:5]], patterns=["Several findings come from decommissions that were not finished."], watch=d["watch"], good_news=[g["text"] for g in d["good"]])


def ask(d):
    facts = d["facts"]
    if not facts:
        return dict(answer="The connection works.", next_steps=[], findings=[], enough_information=True)
    names = [s["name"] for s in facts.get("servers", [])]
    first = facts["today"]["first"][:3]
    return dict(answer=(f"About {', '.join(names)}: " + " ".join(facts["servers"][0]["what_the_platform_sees"][:3])) if names else facts["today"]["summary"], next_steps=[f"{f['name']}: {f['step']}" for f in first], findings=[f["id"] for f in first] + [999999], enough_information=True)


ANSWERS = dict(finding=finding, server=server, briefing=briefing, ask=ask)


class Service(BaseHTTPRequestHandler):
    seen, mode = [], "good"

    def log_message(self, *_):
        pass

    def _send(self, code, d):
        raw = json.dumps(d).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        responses, mode = self.path.endswith("/responses"), Service.mode
        Service.seen.append(dict(path=self.path, key=self.headers.get("Authorization"), agent=self.headers.get("User-Agent"), body=body))
        if mode.isdigit():
            return self._send(int(mode), {"error": {"message": "secret detail of the provider"}})
        form = body.get("text", {}).get("format") if responses else body.get("response_format", {}).get("json_schema")
        if mode == "no-schema" and form:
            return self._send(400, {"error": {"message": "unknown parameter"}})
        text = body["instructions"] + body["input"] if responses else "".join(m["content"] for m in body["messages"])
        sent = body["input"] if responses else body["messages"][1]["content"]
        kind = form["name"].removesuffix("_report") if form else next(k for k, words in (("finding", "root cause analysis"), ("server", "what this server is doing"), ("briefing", "briefing of the day"), ("ask", "Answer the question")) if words in text)
        answer = json.dumps(ANSWERS[kind](json.loads(sent)))
        if mode == "nonsense":
            answer = "I am sorry, here is no JSON."
        if mode == "invented":
            answer = re.sub(r'"(recommended_fix)": "[^"]*"', r'"\1": "delete-everything"', re.sub(r'"finding": \d+', '"finding": 424242', answer))
        usage = {"total_tokens": 1234}
        if responses:
            part = {"type": "refusal", "refusal": "no"} if mode == "refusal" else {"type": "output_text", "text": answer}
            return self._send(200, dict(status="incomplete" if mode == "cut" else "completed", output=[dict(type="reasoning"), dict(type="message", content=[part])], usage=usage))
        message = dict(content=None, refusal="no") if mode == "refusal" else dict(content=answer if form else f"```json\n{answer}\n```")
        self._send(200, dict(choices=[dict(message=message, finish_reason="length" if mode == "cut" else "stop")], usage=usage))


def start(port=0):
    return ThreadingHTTPServer(("127.0.0.1", port), Service)


if __name__ == "__main__":
    print("Practice service on http://127.0.0.1:8090/v1 (it is not an AI)")
    start(8090).serve_forever()
