// The frame around every page: top bar, search, menus, sign-in and the router.
import { h, api, context, toast, num, day, act, icon, menu } from "./ui.js";
import { state, can, WORK, ROLE, refresh, runCheck, said, setQuery } from "./state.js";
import { home } from "./pages/home.js";
import { insights } from "./pages/insights.js";
import { assistant, sparkButton } from "./pages/assistant.js";
import { findings, approvals, matches } from "./pages/findings.js";
import { servers, applications } from "./pages/servers.js";
import { decommissions, corrections, compliance, rules } from "./pages/reports.js";
import { companies, inventory, collectors, users, choose } from "./pages/group.js";
import { data, auditLog, guide, resetSample } from "./pages/data.js";
import { tour } from "./tour.js";

const app = document.getElementById("app");
const PAGES = { overview: home, insights, assistant, companies, applications, inventory, collectors, users, findings, servers, approvals, matches, decommissions, corrections, compliance, rules, data, audit: auditLog, guide };
const INSIDE = { inventory: "servers", applications: "servers" };   // pages that belong to another entry of the menu
// title, entries: page, name, counter, icon, who may see it
const NAV = [
  ["", [["overview", "Home", null, "home"]]],
  ["AIOps", [["assistant", "AI assistant", null, "spark"], ["insights", "Insights", null, "insight"], ["findings", "Findings", "open", "findings"], ["approvals", "Approvals", "waiting", "approvals"]]],
  ["Assets", [["servers", "Inventory", null, "servers"], ["companies", "Companies", null, "company"], ["decommissions", "Decommissions", "leaving", "exit"], ["corrections", "CMDB corrections", "corrections", "edit"]]],
  ["Governance", [["compliance", "Compliance report", null, "report"], ["rules", "Checks and policy", null, "rules"], ["matches", "Match questions", "reviews", "matches"], ["data", "Data sources", null, "data", "group"], ["collectors", "Collectors", null, "collectors", "admin"], ["users", "Users and access", null, "users", "admin"], ["audit", "Audit log", null, "audit", "group"]]],
];
// Pages about the whole group are hidden from people who may see only some companies. The server refuses them as well.
const shows = ([, , , , need]) => !need || (!state.me.user.companies?.length && (need === "group" || can("admin")));
let view = null;   // the parts of the frame that change: side links, hero, main, header menus

function signIn(message) {
  state.me = null; view = null; context.company = "";  dispatchEvent(new Event("signed-out"));
  const u = h("input", { name: "username", autocomplete: "username", required: true, autofocus: true }), p = h("input", { name: "password", type: "password", autocomplete: "current-password", required: true });
  const err = h("p", { class: "err", role: "alert" }, message || "");
  app.replaceChildren(h("main", { class: "signin" },
    h("div", { class: "hero" }, h("h1", {}, "Know every server. Prove every change."), h("p", {}, "Asset Manager compares the CMDB with what is really running. It finds what does not agree, explains the root cause, recommends the fix, and follows each problem until the sources prove that it is gone.")),
    h("form", { onsubmit: async (e) => {
      e.preventDefault(); err.textContent = "";
      try { await api("sign-in", { username: u.value, password: p.value }); await start(); } catch (x) { err.textContent = x.message; p.value = ""; }
    } }, h("span", { class: "brand" }, "Asset ", h("b", {}, "Manager")), h("p", { class: "muted" }, "Sign in to continue."), h("label", {}, "User name", u), h("label", {}, "Password", p), err, h("button", { class: "btn main-btn" }, "Sign in"))));
}

function searchBox() {
  const input = h("input", { type: "search", placeholder: "Search name, IP, serial number, e-mail, account", "aria-label": "Search the workspace" }), box = h("div", { class: "find", role: "search" }, icon("search"), input);
  let panel = null, timer, turn = 0;
  const close = () => { panel?.remove(); panel = null; };
  const look = async () => {
    const mine = ++turn, q = input.value.trim();
    if (q.length < 2) return close();
    let r; try { r = await api("search?" + new URLSearchParams({ q })); } catch { return; }
    if (mine !== turn || !box.isConnected) return;
    close();
    const group = (title, rows) => (rows.length ? [h("h3", {}, title), rows] : null);
    const found = [group("Servers", r.servers.map((x) => h("a", { href: "#/servers/" + x.id }, h("span", { class: "mono" }, x.hostname), h("span", { class: "small muted" }, state.me.companies.length > 1 ? x.company : x.stage)))),
      group("People", r.people.map((x) => h("a", { href: "#/servers?" + new URLSearchParams({ q: x.email }) }, h("span", {}, x.name), h("span", { class: "small muted" }, x.active ? x.email : "has left the company")))),
      group("Applications", r.applications.map((x) => h("a", { href: "#/servers?" + new URLSearchParams({ application: x }) }, x))), group("Findings", r.findings.map((x) => h("a", { href: "#/findings/" + x.id }, h("span", {}, x.title), h("span", { class: "small muted mono" }, x.name))))].filter(Boolean);
    panel = h("div", { class: "panel" }, found.length ? found : h("p", { class: "muted" }, "Nothing found."));
    panel.addEventListener("click", (e) => { if (e.target.closest("a")) { input.value = ""; close(); } });
    box.append(panel);
  };
  input.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(look, 200); });
  input.addEventListener("keydown", (e) => { if (e.key === "Escape") close(); if (e.key === "Enter" && input.value.trim()) { turn++; close(); setQuery("#/servers", { q: input.value.trim() }); input.value = ""; } });
  box.addEventListener("focusout", (e) => { if (!box.contains(e.relatedTarget)) setTimeout(() => { if (!box.contains(document.activeElement)) close(); }, 150); });
  return box;
}

function workspace() {
  const demo = state.me.mode === "DEMO", forward = (days) => async () => said(await api("demo/advance", { days }));
  const item = (text, fn) => h("button", { class: "item", type: "button", onclick: async () => { toast("Working…"); try { await fn(); } catch (e) { toast(e.message); } } }, text);
  return menu(h("button", { class: "menubtn", type: "button", "aria-label": "Workspace" }, icon("data"), h("span", { class: "label" }, demo ? "Sample estate" : "Live estate"), h("span", { class: "chev" }, icon("chev"))), () => [
    h("h3", {}, demo ? "Sample estate" : "Live estate"), h("p", { class: "small muted" }, demo ? `Made-up systems. The date is ${day(state.me.today)} and can be moved to see what happens next.` : `Real data, read only. Today is ${day(state.me.today)}.`),
    demo && can(...WORK) && !state.me.user.companies?.length ? [h("hr"), item("Move to the next day", forward(1)), item("Move 14 days ahead", forward(14)), item("Reset the sample estate", async () => resetSample())] : null]);
}
function news() {
  const m = state.me, list = [...m.trouble.map((s) => [`${s} cannot be trusted right now`, "#/data"]), m.waiting && [`${num(m.waiting)} fixes wait for approval`, "#/approvals"], m.reviews && [`${num(m.reviews)} match questions need an answer`, "#/matches"]].filter(Boolean);
  return menu(h("button", { class: "iconbtn", type: "button", "aria-label": list.length ? `Notifications: ${list.length}` : "Notifications" }, icon("bell"), list.length ? h("span", { class: "dot" }) : null),
    () => [h("h3", {}, "Needs a person"), list.length ? list.map(([t, to]) => h("a", { href: to }, t)) : h("p", { class: "muted" }, "Nothing is waiting.")]);
}
const account = () => menu(h("button", { class: "avatar", type: "button", "aria-label": "Account" }, state.me.user.name.split(" ").map((w) => w[0]).slice(0, 2).join("")), () => [
  h("p", {}, h("b", {}, state.me.user.name), h("br"), h("span", { class: "small muted" }, ROLE[state.me.user.role]), state.me.user.companies?.length ? h("span", { class: "small muted" }, h("br"), state.me.user.companies.join(", ")) : null), h("hr"), h("button", { class: "item", type: "button", onclick: async () => { await api("sign-out", {}).catch(() => {}); signIn(); } }, "Sign out")]);

// Which company every page is about. Hidden when there is only one.
function companyPick() {
  const names = state.me.companies, all = state.me.user.companies?.length ? "All my companies" : "All companies";
  if (names.length < 2 && !context.company) return null;
  return h("select", { class: "pick", "aria-label": "Company", onchange: async (e) => { localStorage.setItem("company", e.target.value); await choose(e.target.value); } }, h("option", { value: "" }, all), names.map((n) => h("option", { value: n, selected: n === context.company }, n)));
}
function frame() {
  const root = document.documentElement, small = () => matchMedia("(max-width:820px)").matches;
  const fold = () => { if (small()) return root.classList.toggle("open"); localStorage.setItem("narrow", root.classList.toggle("narrow") ? "1" : ""); };
  root.classList.toggle("narrow", localStorage.getItem("narrow") === "1");
  view = { hero: h("header"), main: h("div", { class: "page" }), section: h("span", { class: "section" }), right: h("div", { class: "menubox" }), links: {}, badges: {} };
  view.right.style.display = "contents";
  const entry = ([id, label, count, pic]) => { view.badges[id] = count ? h("span", { class: "n", hidden: true }) : null; return h("li", {}, (view.links[id] = h("a", { href: "#/" + id, title: label }, icon(pic || id), h("span", { class: "label" }, label), view.badges[id]))); };
  const side = h("nav", { class: "side", "aria-label": "Main" }, NAV.map(([title, items]) => [title ? h("h3", {}, title) : null, h("ul", {}, items.filter(shows).map((i) => entry(i)))]), h("div", { class: "pickside" }, companyPick()));
  side.addEventListener("click", (e) => { if (e.target.closest("a")) root.classList.remove("open"); });
  app.replaceChildren(h("header", { class: "top" }, h("div", { class: "bar" }, h("button", { class: "iconbtn", type: "button", "aria-label": "Menu", onclick: fold }, icon("menu")), h("a", { class: "brand", href: "#/overview", "aria-label": "Asset Manager, home" }, "Asset ", h("b", {}, "Manager")), view.section, h("div", { class: "picktop" }), searchBox(), h("span", { class: "grow" }), view.right)),
    h("div", { class: "shell" }, side, h("div", { class: "veil", onclick: () => root.classList.remove("open") }), h("main", {}, view.hero, view.main)), sparkButton());
}
const help = () => menu(h("button", { class: "iconbtn help", type: "button", "aria-label": "Help" }, icon("help")), () => [h("h3", {}, "Help"), h("button", { class: "item", type: "button", onclick: () => tour() }, icon("play"), "Show me around"), h("a", { href: "#/guide" }, icon("info"), "How it works"), h("a", { href: "#/assistant" }, icon("spark"), "Ask the assistant")]);
// The start page has a large picture band. Every other page has its path, its title and one line of facts.
function heading(p) {
  const acts = h("div", { class: "acts" }, [p.acts].flat(3).filter(Boolean));
  if (p.hero) { view.hero.className = "hero"; return [h("div", {}, h("h1", {}, p.hero), p.about.length ? h("p", {}, p.about.join("  ·  ")) : null), acts]; }
  view.hero.className = "head";
  return [h("div", {}, h("div", { class: "crumb" }, h("a", { href: "#/overview" }, "Home"), h("span", {}, "/"), p.back ? [h("a", { href: p.back[0] }, p.back[1]), h("span", {}, "/")] : null, p.back ? "Details" : p.title), h("h1", {}, p.title), p.about.length ? h("p", {}, p.about.join("  ·  ")) : null), acts];
}
function show(name, p) {
  if (!view) frame();
  const place = INSIDE[name] ?? name;
  view.section.textContent = "Console"; document.title = `${p.title} · Asset Manager`;
  for (const [id, a] of Object.entries(view.links)) id === place ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  for (const [, items] of NAV) for (const [id, , count] of items) if (count && view.badges[id]) { view.badges[id].textContent = num(state.me[count]); view.badges[id].hidden = !state.me[count]; }
  for (const box of document.querySelectorAll(".pickside,.picktop")) box.replaceChildren(...[companyPick()].filter(Boolean));
  view.right.replaceChildren(...[h("span", { class: "mode", title: state.me.mode === "DEMO" ? "Proof of concept with made-up servers. No real system is read or changed." : "Real data. The platform reads the systems and never writes to them." }, state.me.mode === "DEMO" ? "Demo PoC" : "Live"), workspace(), can(...WORK) && !state.me.user.companies?.length ? act([icon("play"), h("span", { class: "label" }, "Run check")], runCheck, "main-btn") : null, news(), help(), account()].filter(Boolean));
  view.hero.replaceChildren(...heading(p).filter(Boolean));
  view.main.replaceChildren(...[p.content].flat(9).filter(Boolean));
}

let turn = 0, shown = "";
async function route() {
  if (!state.me) return;
  const mine = ++turn, [path, query] = location.hash.slice(2).split("?"), [first, id] = path.split("/"), name = PAGES[first] ? first : "overview";
  let p;
  try { p = await PAGES[name](id && decodeURIComponent(id), new URLSearchParams(query)); } catch (e) {
    if (e.status === 401) return signIn("Your session has ended. Please sign in again.");
    if (!("status" in e)) console.error(e);
    p = { title: "This page could not be shown", about: [], acts: [], content: h("div", { class: "card" }, h("p", {}, "status" in e ? e.message : "Something went wrong on this page."), h("p", {}, act("Try again", refresh, "main-btn"))) };
  }
  if (mine !== turn || !state.me) return;     // a newer page was opened meanwhile
  const y = scrollY, same = shown === path;
  show(name, p); shown = path; scrollTo(0, same ? y : 0);
}
async function session() {   // a company that was chosen earlier may not be allowed or known any more
  try { state.me = await api("session"); } catch (e) { if (e.status !== 403 || !context.company) throw e; context.company = ""; state.me = await api("session"); }
  if (context.company && !state.me.companies.includes(context.company)) { context.company = ""; state.me = await api("session"); }
}
state.refresh = async () => { await session(); await route(); };
async function start() { context.company = localStorage.getItem("company") || ""; await session(); if (!location.hash) history.replaceState(null, "", "#/overview"); await route(); }
addEventListener("hashchange", async () => { if (state.me) { try { await session(); } catch { /* the page itself reports the problem */ } } await route(); });
start().catch((e) => signIn(e.status === 401 ? "" : e.message));
