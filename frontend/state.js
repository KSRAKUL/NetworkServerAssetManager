// What every page shares: who is signed in, what they may do, and how to move around.
import { api, toast, num, h } from "./ui.js";

export const state = { me: null, refresh: null };
export const EDIT = ["analyst", "admin"], WORK = ["analyst", "admin", "infra_approver", "app_approver"];
export const ROLE = { viewer: "Viewer", analyst: "Analyst", infra_approver: "Infrastructure approver", app_approver: "Application approver", admin: "Administrator" };
export const can = (...roles) => roles.includes(state.me.user.role);
export const refresh = () => state.refresh();
export const go = (hash) => { location.hash = hash; };
// A filter may have several values: { rule: ["R001", "R002"] } becomes rule=R001&rule=R002.
export const query = (q) => new URLSearchParams(Object.entries(q).flatMap(([k, v]) => [v].flat().filter(Boolean).map((x) => [k, x])));
export const setQuery = (base, q) => go(base + "?" + query(q));
// Every page returns its title, a short line of facts, optional buttons, and its content.
export const page = (title, about, content, { acts = [], back, hero } = {}) => ({ title, about: [about].flat().filter(Boolean), content, acts, back, hero });
export const said = (r) => {
  const p = [r.opened && `${num(r.opened)} new`, r.reopened && `${num(r.reopened)} reopened`, r.resolved && `${num(r.resolved)} resolved`, r.clearing && `${num(r.clearing)} being proven`].filter(Boolean);
  toast(`Checked ${num(r.records)} records${r.ms >= 100 ? ` in ${(r.ms / 1000).toFixed(1)} s` : ""}: ${p.length ? p.join(", ") : "nothing changed"}.`);
  return refresh();
};
export const runCheck = async () => said(await api("check", {}));
export const back = (n) => new Date(Date.parse(state.me.today) - n * 864e5).toISOString().slice(0, 10);
export const FIELD = { ci_id: "Record", hostname: "Host name", ip: "IP address", os: "Operating system", owner_email: "Owner", application: "Application", business_service: "Business service", environment: "Environment", status: "Status",
  uuid: "Unique ID", server_type: "Type", power_state: "Power", last_seen: "Last seen", address: "IP address", tag_owner: "Owner tag", tag_environment: "Environment tag", last_discovered: "Last discovered", retired_on: "Retired on", company: "Company", site: "Location", serial: "Serial number", support_group: "Support group", cost_centre: "Cost centre" };
export const LINK = { server: "Server", ip: "IP address", os: "Operating system", application: "Application", service: "Business service", owner: "Owner", environment: "Environment", lifecycle: "Lifecycle" };
export const words = (v) => ({ production: "Production", dr: "Disaster recovery", test: "Test", development: "Development", unknown: "Unknown" })[v] ?? v;
export const osName = (k) => k.replace("windows-server", "Windows Server").replace("rhel", "Red Hat Enterprise Linux").replace(/^(ubuntu|centos|debian|sles|oracle)/, (w) => w[0].toUpperCase() + w.slice(1));
export const host = (id, name) => h("a", { class: "rowlink host", href: "#/servers/" + id }, name);
