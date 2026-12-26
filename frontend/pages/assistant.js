// The AI assistant: questions in plain words, the briefing of the day, and the place where a key is explained and tested.
import { h, api, num, time, tag, icon, act, level, toast, empty } from "../ui.js";
import { page, can, WORK, refresh } from "../state.js";
import { briefingReport, preview } from "./report.js";

let talk = [];   // the conversation of this visit; it is not stored anywhere
addEventListener("signed-out", () => { talk = []; document.querySelector(".drawer")?.remove(); });
const rowsOf = (rows) => (rows?.length ? h("ul", { class: "feed" }, rows.map((r) => h("li", {}, h("a", { href: "#/findings/" + r.id }, h("span", { class: "row" }, level(r.severity === "Critical" ? "high" : r.severity === "High" ? "moderate" : "none"), h("span", {}, h("b", {}, `${r.name}: ${r.title.toLowerCase()}`), h("span", { class: "small" }, `${r.priority} · ${r.who} · ${r.step}`))))))) : null);
const reply = (a) => h("div", { class: "it" }, h("p", {}, a.text), a.steps?.length ? h("ol", {}, a.steps.map((s) => h("li", {}, s))) : null, rowsOf(a.rows),
  a.findings?.length ? h("p", {}, a.findings.map((f) => h("a", { class: "btn sm", href: "#/findings/" + f }, "Finding F-" + f))) : null, a.links?.length ? h("p", {}, a.links.map((l) => h("a", { class: "btn sm", href: l.href }, l.t))) : null,
  h("p", { class: "small muted" }, a.by ? `Answer by ${a.by}. Please check it before you act.` : (a.problem ? a.problem + " " : "") + "Built-in answer from the stored results, no AI."));

function chat(suggest, start) {
  const box = h("div", { class: "talk" }), input = h("input", { "aria-label": "Your question", placeholder: "Ask about a server, a finding, or what to do next", maxlength: 500, required: true }), send = h("button", { class: "btn main-btn" }, "Ask");
  const chips = h("div", { class: "chips" }, suggest.map((t) => h("button", { type: "button", onclick: () => ask(t) }, t)));
  const draw = () => { box.replaceChildren(...(talk.length ? talk.map((t) => (t.me ? h("div", { class: "me" }, t.me) : reply(t.it))) : [h("p", { class: "muted" }, start)])); const last = [...box.querySelectorAll(".me")].at(-1); box.scrollTop = last ? last.offsetTop - box.offsetTop - 6 : 0; };   // the newest question stays in view
  const ask = async (q) => {
    talk.push({ me: q }); draw(); const wait = h("div", { class: "it muted" }, "Looking at the facts…"); box.append(wait); box.scrollTop = box.scrollHeight; send.disabled = true;
    try { talk.push({ it: await api("ai/ask", { question: q }) }); } catch (e) { talk.push({ it: { text: e.message } }); } finally { send.disabled = false; }
    talk = talk.slice(-30); draw();
  };
  draw();
  return [box, h("form", { class: "prompt", onsubmit: (e) => { e.preventDefault(); const q = input.value.trim(); if (q.length > 1) { input.value = ""; ask(q); } } }, input, send), chips];
}
export function sparkButton() {
  const b = h("button", { class: "spark noprint", type: "button", "aria-label": "Ask the assistant", title: "Ask the assistant", onclick: async () => {
    const old = document.querySelector(".drawer"); if (old) return old.remove();
    const d = await api("ai").catch((e) => toast(e.message)); if (!d) return;
    const close = () => { box.remove(); b.focus(); }, [talkBox, form, chips] = chat(d.suggestions.slice(0, 4), "Hello. I know every server and every finding. Ask me in your own words, or start with one of these.");
    const box = h("aside", { class: "drawer", "aria-label": "Assistant", onkeydown: (e) => { if (e.key === "Escape") close(); } }, h("header", {}, icon("spark"), h("h2", {}, "Assistant"), tag(d.on ? "ai" : "plain", d.on ? d.model : "Built-in"), h("a", { class: "iconbtn", href: "#/assistant", "aria-label": "Open the full page", title: "Open the full page" }, icon("panel")), h("button", { class: "iconbtn", type: "button", "aria-label": "Close", onclick: close }, icon("close"))), talkBox, h("footer", {}, form, chips));
    document.body.append(box); form.querySelector("input").focus();
  } }, icon("spark"));
  return b;
}

const PATH = [["eye", "Watch", "Every check compares 15 kinds of sources and the inside of the servers."], ["insight", "Analyse", "Each problem gets a root cause report. With a key, the AI model writes its own as well."], ["target", "Recommend", "The report points to one of the prepared fixes, with every single step."], ["approvals", "Approve", "A person asks for the fix, another person approves it. The AI never can."], ["check", "Prove", "Two clear checks on two days close the finding. If the problem returns, it opens again."]];
export async function assistant() {
  const [d, b] = await Promise.all([api("ai"), api("reports/briefing")]), [talkBox, form, chips] = chat(d.suggestions, "Ask in your own words. Answers use only the results stored here.");
  document.querySelector(".drawer")?.remove();
  const line = (t) => h("code", { class: "mono" }, t);
  return page("AI assistant", ["Ask questions, read the briefing, and let an AI model write root cause reports", d.on ? `Connected to ${d.model}` : "Built-in analysis is active"], [
    h("section", { class: "card noprint" }, h("h2", {}, "From the problem to the proof"), h("ol", { class: "path" }, PATH.map(([pic, t, text]) => h("li", {}, icon(pic), h("b", {}, t), h("span", {}, text))))),
    h("div", { class: "grid" },
      h("div", { class: "c8 stack wideprint" }, h("section", { class: "card noprint", id: "ask" }, h("h2", {}, "Ask a question"), form, chips, talkBox), briefingReport(b)),
      h("div", { class: "c4 stack noprint" },
        h("section", { class: "card", id: "connection" }, h("div", { class: "headrow" }, h("h2", {}, "Connection"), d.on ? tag("ok", "Connected") : d.problem ? tag("High", "Check the settings") : tag("plain", "No key yet")), h("br"),
          d.problem ? h("p", { class: "late" }, d.problem) : null,
          d.on ? [h("dl", { class: "facts" }, h("dt", {}, "Model"), h("dd", {}, d.model), h("dt", {}, "Service"), h("dd", {}, d.host), h("dt", {}, "Used today"), h("dd", {}, `${num(d.used.requests)} of ${num(d.daily_limit)} requests, ${num(d.used.tokens)} tokens`), h("dt", {}, "After a check"), h("dd", {}, d.auto_reports ? `Up to ${d.auto_reports} reports for new urgent findings` : "Reports only when asked"))]
            : [h("p", {}, "Everything works without a key. To let an AI model write reports and answer free questions:"), h("ol", { class: "howto" }, h("li", {}, "Open the file ", line(".env"), " in the project folder."), h("li", {}, "Paste the key behind ", line("AI_API_KEY="), " and save. The model is set to ", line(d.model), "."), h("li", {}, "Press the button below. No restart is needed."))],
          h("div", { class: "filters" }, can("admin") ? act("Test the connection", async () => { const r = await api("ai/test", {}); toast(`The key works. ${r.model} answered.`); await refresh(); }, d.on ? "" : "main-btn") : h("p", { class: "small muted" }, "An administrator can test the connection."), can(...WORK) ? h("button", { class: "btn", type: "button", onclick: () => preview("briefing") }, icon("eye"), "What would be sent?") : null)),
        h("section", { class: "card" }, h("h2", {}, "What the AI may and may not do"), h("ul", { class: "check" }, ["Reads facts only, with neutral names instead of real ones", "Writes reports and answers questions", "Points to a prepared fix that a person may request"].map((t) => h("li", { class: "ok" }, t))), h("p", { class: "small muted" }, "It cannot run commands, cannot reach a server, cannot approve, and cannot close a finding. Every request is written to the audit log.")),
        h("section", { class: "card" }, h("h2", {}, "Reports written by AI"), d.notes.length ? h("ul", { class: "feed" }, d.notes.map((n) => h("li", {}, h("a", { href: n.href }, h("b", {}, n.title), h("span", { class: "small" }, `${n.model} · ${time(n.created_at)}`))))) : empty("None yet. Open a finding or a server and choose its report."))))]);
}
