# Deployment

## Requirements
- PostgreSQL 16. SQLite is for one computer only.
- A reverse proxy that provides HTTPS. In LIVE mode the sign-in cookie is sent over HTTPS only.
- About 2 GB of free memory for each worker that runs checks at 20,000 servers. The container starts two workers.

## Start with containers
1. Create `deploy/.env` with `DB_PASSWORD` (letters and digits, because it becomes part of a URL) and `ALLOWED_HOSTS` (the host name people will use).
2. Start: `docker compose -f deploy/docker-compose.yml up -d --build`
3. Create the first administrator: `docker compose -f deploy/docker-compose.yml exec app python -m app.cli create-user NAME --name "Full Name" --role admin`
4. Point the reverse proxy at `127.0.0.1:8000` and pass the original `Host` header.
5. Sign in, load or connect the sources, run a check, and confirm each record count under **Data sources**. Until a count is confirmed, that source cannot prove that something is missing.

## Settings
Every setting is described in [.env.example](../.env.example). A wrong setting stops the start and says what to change. A database created in DEMO mode is refused in LIVE mode.

## Companies and access
1. Load the **Companies** source: name, region, country and the contact of the IT service of each company. Use the same company names in the CMDB; otherwise the check "No valid company or location" reports them.
2. Create users under **Users and access**. Choose the companies a person may see, or none for the whole group. The limit applies to every page, search and download, and to approvals.
3. Records of different companies are never joined, so two companies may use the same host names and private addresses.
4. Data sources, audit log, collectors and users belong to the whole group. People who are limited to some companies cannot open them.

## Collectors
Create one key for each company and roll out the scripts as described in [collectors.md](collectors.md). The reverse proxy must pass `POST /api/collect` with a body of up to 20 MB. If only the internal network should reach that address, restrict it there.

## Messages to a team channel
Set `NOTIFY_WEBHOOK_URL` to a Microsoft Teams or Slack webhook, and `PUBLIC_URL` to the address of the site. After a check, one message is sent when critical or high findings are new, when a fix did not last, or when a source stops being reliable. It carries counts and source names, never server names.

## AI
Optional. Set `AI_API_KEY`, and `AI_URL` if you use a company gateway or another service. The server needs outgoing HTTPS to that address. Names are replaced before anything is sent, and each request is in the audit log. [ai.md](ai.md) explains every setting.

## Upgrades
A new release upgrades the database by itself at its first start and keeps the data. Take a backup first: going back to the old release needs that backup.

## Live feeds
[config/sources.toml](../config/sources.toml) has a complete ServiceNow example. Tokens are read from environment variables, never from the file. Use a read-only account. Any system that returns JSON over HTTPS can be connected the same way.

## Operation
The daily, weekly and monthly routine is in [operations.md](operations.md).

| Task | How |
|---|---|
| Is it alive | `GET /health/live` |
| Can it serve | `GET /health/ready` (also checks the database) |
| Do checks still run | `GET /health/checks` fails when no check has finished within three intervals |
| Logs | JSON lines on standard output. An error shown to a user carries a number that is in the log |
| Scheduled checks | `CHECK_INTERVAL_MINUTES`. With several servers, only one runs each check |
| Check by hand | `python -m app.cli check` |
| Reset a password or role | **Users and access**, or `python -m app.cli create-user` with the same user name |
| Prove the audit log | `python -m app.cli verify-audit` |
| Backup | `pg_dump` daily, or the backup of your managed PostgreSQL. Practise a restore |

## What happens when something fails
| Failure | Result |
|---|---|
| A source is down, slow or incomplete | Retried, then marked as not trusted. The last good data stays in use |
| The database is down | Users see a clear message. Nothing is half saved |
| A check fails halfway | All of its changes are undone, and the next check starts normally |
| A server dies during a check | Another one can take over within about four minutes |
