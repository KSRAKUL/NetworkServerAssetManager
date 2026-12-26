# Operation of a live installation

## Watch
| Signal | Alarm when | What to do |
|---|---|---|
| `GET /health/ready` | Not 200 for 2 minutes | Check the database, then the application log |
| `GET /health/checks` | Not 200 | Checks have stopped. Look for `check failed` in the log |
| Finding "Source cannot be trusted" | Opened | Check the account, token or connection of that source |
| Finding "Server scan is out of date" | Many at once | Collectors stopped reporting. Check the key, the certificate and the planned task |
| Database disk | 80% full | Extend it |
| Server certificate | 30 days before it ends | Renew it |

## Routine
| When | Task | Who |
|---|---|---|
| Daily | Look at the start page: untrusted sources, new critical findings | Analyst |
| Daily | Findings in the areas Accounts and Server condition | Security, server teams |
| Daily | Answer match questions and approvals | Analyst, approvers |
| Daily | Read the briefing on the page **AI assistant** | Everyone |
| Weekly | Overdue findings and the Decommissions page with the owners | Infrastructure governance |
| Weekly | Page **Collectors**: servers that were never scanned or no longer report | Platform team |
| Weekly | Export the CMDB corrections and hand them to the CMDB team | Analyst |
| Monthly | Page **Insights**: choose one process to repair, because that removes many findings at once | Governance |
| Monthly | Page **AI assistant**: compare the AI requests and tokens with the bill of the service | Administrator |
| Monthly | Page **Companies**: compare the companies and agree on the next steps with each one | Governance |
| Monthly | Print the Compliance report. Review accepted risks and false alarms | Governance |
| Monthly | Run `python -m app.cli verify-audit`. Restore a backup into a test database | Platform team |
| Twice a year | Review end-of-support dates for systems and software, protection policy, forbidden ports and time limits in `config/policy.toml` | Platform team, security |
| Twice a year | Review users, roles and companies. Change the read-only accounts, tokens and collector keys | Platform team, security |

## Backup and restore
Take a backup every day and before each release. Keep it outside the server.

```
pg_dump --format=custom --file=asset_manager.dump "$DATABASE_URL"
pg_restore --clean --if-exists --dbname="$DATABASE_URL" asset_manager.dump
```

Stop the application before a restore, start it afterwards, then run `verify-audit`.

## Release
1. Run the tests on SQLite and PostgreSQL.
2. Install the release in a test environment with a copy of the database.
3. Take a backup of production.
4. Install the release. The database is upgraded at the first start.
5. Check `/health/ready`, sign in, run a check and compare the number of open findings with the day before.
6. To go back: install the old release and restore the backup.

## Common problems
| Seen | Cause | Answer |
|---|---|---|
| "Record counts to confirm" | A source was read for the first time | An administrator compares the count with the source and confirms it |
| A source stays "Cannot be trusted" after a real change in size | The estate grew or shrank a lot | An administrator chooses **This count is right** |
| Many findings "Awaiting review" at once | Many servers went missing in one check | Check the source first. An administrator releases them if it is real |
| "Too many failed attempts" | The account is locked after wrong passwords | Wait, or save the user again with `create-user` |
| A server appears twice after the first scan | Its unique ID differs between the systems | Answer the match question, or correct the ID in the CMDB |
| A collector says HTTP 401 | The key was stopped or copied wrongly | Create a new key |
| An AI report cannot be written | Key, model, credit or network | The message says which one. See [ai.md](ai.md). The built-in report stays available |
| An error message with a number | An unexpected error | Search the log for that number |
