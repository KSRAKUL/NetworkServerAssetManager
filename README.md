# Asset Manager

**Know every server. Prove every change.**

Asset Manager compares what a company believes about its servers with what is really running. It finds every difference, explains the cause, names the person who must act, and closes a problem only when the systems prove that it is gone.

![Start page with health indicators, alerts and open findings](docs/images/home.jpg)

| | |
|---|---|
| **Status** | Proof of concept. The complete workflow works with sample data. See [what is still open](#status) |
| **Built with** | Python 3.12, FastAPI, SQLAlchemy, SQLite or PostgreSQL 16, plain JavaScript without a build step |
| **Size** | 15 kinds of sources, 46 checks, 137 automated tests |
| **Runs on** | One Windows computer in a few minutes, or a server with PostgreSQL |

## Contents
[The problem](#the-problem) · [The solution](#the-solution) · [Video and report](#video-and-report) · [Quick start](#quick-start) · [How it works](#how-it-works) · [Features](#features) · [Architecture](#architecture) · [Configuration](#configuration) · [Tests](#tests) · [Production](#production) · [Status](#status) · [Documentation](#documentation)

## The problem

Large companies keep server information in many tools: the CMDB (the official list), patching, monitoring, backup, security, virtualisation, cloud, DNS and IP management. These lists do not agree.

| What goes wrong | What it costs |
|---|---|
| A server is retired on paper, but it is still running | Money for hardware and licences, and a risk that nobody watches |
| A new server was never registered | No owner, no updates, no security |
| The CMDB has a wrong address, system or application | Decisions based on wrong data |
| The owner is missing or has left the company | Nobody can decide when something fails |
| Differences are found by hand, often during patching | Several teams repeat the same work, and find problems late |

## The solution

| Step | What happens |
|---|---|
| 1. **Read** | Files, live feeds and server scans from 15 kinds of sources. It never writes to a real system |
| 2. **Match** | Finds which records describe the same server. If it is not clear, it asks a person |
| 3. **Check** | 46 checks find every difference and every gap |
| 4. **Explain** | Evidence, root cause with five whys, timeline, first step and prevention |
| 5. **Approve** | One person requests a fix, another person approves it. A shutdown needs two approvals |
| 6. **Prove** | A problem is closed only after two clear checks on two different days |

## Video and report

[![Watch the video](docs/images/video.jpg)](docs/Asset-Manager-Video.mp4)

- **[Video, 5 minutes](docs/Asset-Manager-Video.mp4):** four problems, each solved in the running project. Subtitles: [English](docs/Asset-Manager-Video.en.srt), [Tamil](docs/Asset-Manager-Video.ta.srt).
- **[Project report, PDF, 37 pages](docs/Asset-Manager-Project-Report.pdf):** every page, graph and check, the technology, and the way into production.

GitHub does not play large videos in the browser. Open the link and choose **Download**.

## Quick start

### Windows

You need Python 3.12 or newer.

```powershell
git clone https://github.com/KSRAKUL/NetworkServerAssetManager.git
cd NetworkServerAssetManager
powershell -ExecutionPolicy Bypass -File scripts/start.ps1
```

Or double-click **Start demo.cmd**. Then open <http://localhost:8000>.

The first start installs the packages, creates sample data, and writes a random password to the file `.env` (`DEMO_PASSWORD`).

### Linux and macOS

These steps use the same program, but they have only been tried on Windows so far.

```bash
git clone https://github.com/KSRAKUL/NetworkServerAssetManager.git
cd NetworkServerAssetManager
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env      # then set DEMO_PASSWORD, 10 characters or more
cd backend
../.venv/bin/uvicorn app.main:app --port 8000
```

### Sample users

All sample users have the password from `DEMO_PASSWORD`.

| User | Role | Can do |
|---|---|---|
| `analyst` | Analyst | Change data, answer match questions, request fixes |
| `infra` | Infrastructure approver | Approve infrastructure fixes |
| `app` | Application approver | Approve application fixes, and give the second approval for high impact |
| `admin` | Administrator | Manage users and collectors, confirm record counts, set costs |
| `viewer` | Viewer | Look at everything |
| `europe` | Analyst for two companies | The same as an analyst, for two companies only |

### Try it in five minutes

1. Press **Show me around** on the start page. The tour takes one minute.
2. Open the alert for `pay-legacy-01`: a retired server that still runs. Read its **Root cause report**.
3. As `analyst`, request the fix. Approve it as `infra`, then as `app`.
4. In the **Sample estate** menu at the top, choose **Move to the next day**. The finding is now resolved, with proof.
5. Under **Data sources**, press **A server nobody registered** and watch the new findings appear.

The longer walk is in [docs/walkthrough.md](docs/walkthrough.md). To check your own files, see [docs/live-check.md](docs/live-check.md).

## How it works

```mermaid
flowchart LR
    A[Sources] --> B{Can this read<br/>be trusted?}
    B -- no --> C[Keep the last good data<br/>report the source]
    B -- yes --> D[Match records<br/>to servers]
    D --> E[46 checks]
    E --> F[One finding<br/>per problem]
    F --> G[Root cause,<br/>owner, due date]
    G --> H[Fix requested]
    H --> I[Approved by<br/>another person]
    I --> J[Fix carried out]
    J --> K{Proven on two<br/>different days?}
    K -- no --> F
    K -- yes --> L[Resolved]
```

- **A broken source never causes false alarms.** If a read fails or loses records, the last good data stays in use, and figures that depend on it are withheld.
- **It asks instead of guessing.** A record that could belong to two servers goes to a person.
- **One cause, one finding.** A retired server that still runs is not also reported for a missing backup.
- **Done is not proven.** Reporting a fix starts the proof. If the problem is still there, the finding opens again.

## Features

### Evidence and root cause for every problem

Every finding shows what each system says, why the problem exists, what to do first, and how to prevent it.

![Evidence from every system for one server](docs/images/evidence.jpg)

![Root cause report with summary, impact, five whys and timeline](docs/images/root-cause.jpg)

### Proof before closing

The checklist shows in which systems the server is really gone.

![A resolved finding with the proof for every system](docs/images/resolved.jpg)

### The whole chain of every server

Server, IP address, operating system, application, business service, owner, environment and lifecycle. Every link is valid, wrong or missing.

![Relationship chain of a server whose owner has left the company](docs/images/relationship-chain.jpg)

### Protection against false alarms

If a source loses records, the platform reports the source, and not hundreds of missing servers.

![Message that one source cannot be trusted right now](docs/images/source-not-trusted.jpg)

### Views for leaders

Scores for policy, health, CMDB quality and protection, for each area and each company.

![Executive view with four scores](docs/images/executive-view.jpg)

### Patterns behind the problems

Insights shows which process causes the most findings.

![Insights with the process gaps behind the findings](docs/images/insights.jpg)

### All pages

| Page | What it answers |
|---|---|
| Home | How are we doing? Health indicators, business services, metrics and the executive view |
| Findings | What is wrong, why, who acts, and by when? |
| Insights | Which patterns are behind many findings? |
| Inventory | Every server with filters and a map, all applications, and what is inside the servers |
| A server | Identity, chain, network, accounts, programs, software, changes, sources and a report |
| Companies | How do companies, regions and locations compare? |
| Approvals, Match questions | Which decisions need a person? |
| Decommissions | Which servers are on their way out, and what blocks them? |
| CMDB corrections | What must change in the CMDB, and why? With CSV export |
| Compliance report | Health by application, service, environment and team, ready to print |
| Checks and policy | All 46 checks, and the data that each one needs |
| Data sources, Collectors | Files, live feeds and server scans |
| AI assistant | Questions in plain words, and the briefing of the day. Works without an AI key |
| Users and access, Audit log | Who may do what, and proof of every action |

### Optional AI reports

All reports work without AI. If a key is set, an AI model can write its own analysis next to the built-in report. Names are replaced before anything is sent, and the model cannot change, approve or close anything. Details: [docs/ai.md](docs/ai.md).

## Architecture

```mermaid
flowchart TB
    subgraph Input
        CSV[CSV files]
        API[Live feeds over HTTPS]
        COL[Collectors for<br/>Windows and Linux]
    end
    subgraph Platform[Asset Manager, FastAPI]
        CON[Connectors<br/>cleaning and trust]
        SVC[Services<br/>matching, checks, root cause,<br/>approvals, proof, insights]
        WEB[HTTP interface<br/>roles and audit log]
    end
    DB[(SQLite or<br/>PostgreSQL)]
    UI[Web interface]
    MSG[Teams or Slack message]
    CSV --> CON
    API --> CON
    COL --> CON
    CON --> SVC
    SVC <--> DB
    SVC --> WEB
    WEB --> UI
    SVC --> MSG
```

```text
NetworkServerAssetManager/
├── backend/
│   ├── app/
│   │   ├── api/          HTTP interface
│   │   ├── connectors/   Source fields, data cleaning, live feeds
│   │   ├── core/         Settings, database, sign-in, audit log
│   │   ├── services/     Matching, checks, root cause, approvals, proof, insights
│   │   ├── main.py       Start of the application
│   │   └── cli.py        Commands: create a user, run a check, verify the audit log
│   └── tests/            Automated tests
├── collector/            Programs that read a Windows or Linux server from the inside
├── config/               policy.toml (rules and limits), sources.toml (live feeds)
├── deploy/               Docker Compose with PostgreSQL
├── docs/                 Guides, report, video and pictures
├── frontend/             Web interface: HTML, CSS and JavaScript
├── scripts/              Start scripts for Windows
├── Dockerfile
└── requirements.txt
```

### Security

- Five roles, checked on the server for every action. Access can be limited to certain companies.
- Nobody can approve their own request.
- Passwords are stored as salted hashes. An account is locked after repeated wrong attempts.
- Every entry of the audit log is chained to the one before, so a later change is detected.
- The browser loads nothing from outside.
- Collectors only read. They never collect passwords, file contents or command lines.

## Configuration

Copy `.env.example` to `.env`. The most important settings:

| Setting | Meaning |
|---|---|
| `PLATFORM_DATA_MODE` | `DEMO` for sample servers, `LIVE` for real data |
| `DEMO_PASSWORD` | Password of the sample users, only in DEMO mode |
| `DATABASE_URL` | Empty for a local file, or a PostgreSQL address |
| `ALLOWED_HOSTS` | Host names that open the site |
| `CHECK_INTERVAL_MINUTES` | Time between automatic checks. 0 is off |
| `NOTIFY_WEBHOOK_URL` | Teams or Slack webhook for new critical findings |

Limits, due dates and the protection policy are in [config/policy.toml](config/policy.toml). Live feeds are in [config/sources.toml](config/sources.toml), with a ServiceNow example.

**Never commit `.env`.** It is excluded in `.gitignore`, together with the folder `data/`.

| | DEMO | LIVE |
|---|---|---|
| Data | Sample companies with planted problems, or your own CSV files | CSV files, live feeds and server scans |
| Date | Can be moved forward to show waiting periods | Always today |
| Approved fixes | Carried out on the sample systems | Carried out by your teams. The platform verifies the result |

## Tests

```powershell
.venv/Scripts/python -m pip install -r requirements-dev.txt
.venv/Scripts/python -m pytest backend/tests -n 4
.venv/Scripts/python -m ruff check .
```

Set `TEST_DATABASE_URL` to run the same tests on PostgreSQL. That database is emptied, so use a separate one.

## Production

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

This starts the platform with PostgreSQL. It needs `deploy/.env` with `DB_PASSWORD` and `ALLOWED_HOSTS`, and a reverse proxy with HTTPS in front. The complete steps are in [docs/deployment.md](docs/deployment.md), and the daily routine is in [docs/operations.md](docs/operations.md).

## Status

**Works today:** the complete workflow with sample data, from the first difference to the proven fix.

**Still open before company data is used:**

- A trial with real exports of a company
- A first build and test of the container image
- Company sign-in, for example Entra ID
- Tickets in ServiceNow, and messages to single owners
- Collectors on Windows Server and on a real Linux server
- A test with a real AI key
- A security review

The full list is in [docs/status.md](docs/status.md). All servers, people and companies in the sample data are made up.

## Documentation

| Guide | Content |
|---|---|
| [Walkthrough](docs/walkthrough.md) | The whole workflow, step by step |
| [Check your own data](docs/live-check.md) | Start LIVE mode with your own files |
| [Collectors](docs/collectors.md) | Read servers from the inside |
| [Deployment](docs/deployment.md) | Install it on a server |
| [Operation](docs/operations.md) | Daily, weekly and monthly routine |
| [AI](docs/ai.md) | The optional AI connection |
| [Status and roadmap](docs/status.md) | What works, what is open, known limits |
