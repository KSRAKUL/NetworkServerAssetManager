# The AI path

Every root cause report, server report, briefing and answer works **without** an AI key. They come from the 46 checks, the evidence and a written set of process knowledge. With a key, an AI model also reads the facts, writes its own report and answers free questions.

## Add a key

1. Open the file `.env` in the project folder.
2. Paste the key behind `AI_API_KEY=` and save. No restart is needed.
3. Open the page **AI assistant** as an administrator and choose **Test the connection**.

```
AI_API_KEY=
AI_MODEL=gpt-6-astra
AI_URL=https://api.openai.com/v1
```

| Setting | Meaning | Without it |
|---|---|---|
| `AI_API_KEY` | The key of the AI service. Keep it secret | AI is off |
| `AI_MODEL` | The model | `gpt-6-astra` |
| `AI_URL` | The address of the service. A company gateway or another service with the OpenAI protocol works as well | OpenAI |
| `AI_STYLE` | `responses` (OpenAI) or `chat` (most other services) | Chosen from the address |
| `AI_EFFORT` | How long the model may think, for example `low` or `high`, if the service knows this | The service decides |
| `AI_DAILY_LIMIT` | Most requests in one day, for all users together | 200 |
| `AI_AUTO_REPORTS` | After each scheduled or started check, write a report for up to this many new critical and high findings | 0: only when a person asks |

In a container, set the same names as environment variables. A changed variable needs a restart; a changed `.env` file does not.

## How AI helps to solve a server issue

| Step | Who | What happens |
|---|---|---|
| 1. Watch | Platform | Compares all sources and the inside of the servers in every check |
| 2. Analyse | Platform, then AI | The platform finds the problem and collects the evidence. The model reads it, looks for connections, and writes the root cause analysis |
| 3. Recommend | AI | Points to one of the fixes that the platform has prepared, and says why |
| 4. Approve | Two people | One person requests the fix, another person approves it |
| 5. Carry out | Teams, or the sample systems in the demo | Every step is listed |
| 6. Prove | Platform | Two clear checks on two different days close the finding |

The model never runs a command, never reaches a server, never approves and never closes a finding. If it names a fix or a finding that does not exist, the platform removes it.

## What is sent

Only facts: the evidence, dates, sizes, programs and versions of one finding, one server or the day. Before anything is sent, names are replaced by neutral words such as `server-1`, `person-2` or `address-3`. This covers servers, addresses, accounts, people, e-mail addresses, companies, applications, locations, serial numbers and record numbers. The real names stay in the platform and are put back into the answer.

**What would be sent?** on every report shows the exact text and the list of replaced names. Names of programs and versions are sent as they are, because the model needs them. Ask your security team before you use a service outside the company.

- `store: false` is set for OpenAI, so the service is asked not to keep the request for later use.
- Each request is written to the audit log with the user, the subject and the model, never with the key.
- Viewers read AI reports but cannot start one, so they never cause cost.
- Text inside the data that looks like an instruction is treated as data.

## When something goes wrong

The built-in report always stays. The page says in plain words what happened.

| Message | What to do |
|---|---|
| The AI service refused the key | Check `AI_API_KEY` |
| The AI service does not know this model or address | Check `AI_MODEL` and `AI_URL` |
| The AI service is busy, or the credit of the key is used up | Wait, or check the account of the service |
| The daily limit is reached | Raise `AI_DAILY_LIMIT`, or wait until tomorrow |
| The facts have changed since this was written | Choose **Write it again** |

## Try the path without a key

A practice service is part of the tests. It is **not** an AI: it only rearranges the facts, in the form in which a real service answers. Use it to see every button working.

```powershell
.venv/Scripts/python backend/tests/fake_ai.py
```

Then set `AI_API_KEY=practice`, `AI_URL=http://127.0.0.1:8090/v1` and `AI_MODEL=practice-service` in `.env`. Its reports are marked with the name practice-service.

## What was tested

Both request forms, wrong keys, a missing model, a busy service, refused and cut answers, unreadable answers, invented fixes, the daily limit, the rights of each role and the replacement of names were tested against the practice service. **A real AI service has not been tested yet, because no key has been added.** The first test with a real key is the button **Test the connection**.
