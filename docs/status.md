# Status and roadmap

What works today, and what is still needed before company data is used.

## Working now
| Area | Included |
|---|---|
| Sources | CMDB, virtualisation, cloud, patching, monitoring, backup, security, DNS, IP management, people, applications, decommission requests, companies, account directory, server scan |
| Companies | Company, region, country and location for every server; comparison; one company or the whole group on every page; access limited to certain companies |
| Inside each server | Collectors for Windows and Linux; identity, hardware, network, accounts with person and e-mail, processes, services, ports, connections, software, updates, certificates; changes between scans; inventory across all servers |
| Input | CSV upload with validation, editing in the browser, live JSON feeds over HTTPS with paging and retries |
| Trust | Record-count checks, confirmation of first reads, hold on sudden waves of missing servers |
| Matching | Unique IDs, names, separate companies, cloned IDs, re-used names, questions to a person |
| Checks | All 46, R001 to R046, each with a likely reason and a first step |
| Root cause reports | For every finding: impact, five whys, timeline, what to do now, prevention, how to check it on the server. For every server: what it is doing, how it is doing, what must change. A briefing for every day |
| AI | Optional. Reports, briefing and free questions by an AI model with the OpenAI protocol. Names are replaced before sending, a daily limit, no rights to change anything |
| Insights | Patterns across findings, with observations, causes and steps |
| Start page | Health indicators with goal and outlook, business services, metrics, executive view. Each person arranges the indicators |
| Relationship chain | Server, IP address, operating system, application, business service, owner, environment, lifecycle, for every server and for the whole estate |
| Lifecycle | Decommission tracker with proof for every system, overdue and incomplete requests, retired applications |
| Reports | Compliance by application, service, environment and team; CMDB corrections; CSV export; print |
| Workflow | Request, separate approval, second approval for high impact, proof on two days, risk acceptance, false alarms |
| Security | Sign-in, five roles, access for each company, user management, keys that can only send scans, lockout, protected sessions, tamper-evident audit log |
| Running it | SQLite or PostgreSQL, several servers, scheduled checks, health checks, structured logs, message to a team channel, database upgrades that keep the data |

## Before real use in production
| Gap | Why it matters |
|---|---|
| A test with a real AI key | The AI path was tested against a practice service only. The quality of real answers has to be judged with real cases |
| Company sign-in (Entra ID) | Users should not need another password |
| Tickets in ServiceNow | Owners work in their own tool; today they work here |
| Messages to each owner | The team channel hears about new critical and high findings; single owners are not written to yet |
| Health per vCenter or subscription, not only per source | A small lost part of a large source is caught sooner |
| Relationships beyond one application per server | Shared servers and clusters need more than one link |
| Tested container image, security review, penetration test | Needed before company data is loaded. The image has not been built or run yet |
| A test with real exports from the company's own tools | Field names and data quality differ everywhere |
| Privacy controls for people who have left | Legal duty in most countries |
| Collectors on real servers | Tried on one Windows computer. The Linux collector ran against prepared files only. The planned nightly run and the e-mail lookup in a directory are not tested yet |
| Separate databases for each company | All companies of the group share one database, and the platform separates them. A legal need for physical separation means one installation for each company |
| Languages and time zones | The interface is in English. Dates and scheduled checks use the time of the server |

## Known limits
- Dates in files must be written as YYYY-MM-DD.
- Host names with spaces are reported as errors.
- The collectors cover Windows and Linux. Other systems, network devices and storage are not scanned.
- Host names and accounts inside containers are not listed.
- End-of-support dates are in `config/policy.toml` and must be reviewed twice a year.
- The dashed line in a chart is a simple trend of the last two weeks, not a forecast model.
- The questions and the whys that are marked "From experience" are written process knowledge, not proof.
- The cost per server is an example until an administrator sets the real figure.
