# Walkthrough

About fifteen minutes. To start from the beginning again: open the **Sample estate** menu at the top and choose **Reset the sample estate**.

The sample date follows the calendar. If nobody opened the demo for some days, the missed days are played at the next start, so the figures stay believable. This takes a few seconds. After your own files are uploaded, this stops: your data is never made to look newer than it is.

## 1. The situation (Home)
Sign in as **analyst** and choose **Show me around**. The four views answer four questions:

| View | Question |
|---|---|
| **Health indicators** | What needs work today? Each line shows the last two weeks, the goal, and where it goes if nothing changes. The gap in the lines is a day on which one source failed: no figure is shown instead of a wrong one |
| **Business services** | What does it mean for the business? |
| **Metrics** | Which kind of problem, by theme? |
| **Executive view** | How good are we, what was achieved, and what is it worth? |

## 2. One problem, with evidence
Open **Findings** and search for `pay-legacy`. The CMDB says this server was retired about two months ago, yet it is running and six systems still know it. The page shows the likely reason, the first step, the evidence, who acts, the due date and why it has this priority.

Open the tab **Root cause report**: impact, five whys, the timeline, what to do now, and what prevents it. Then open the server and its tab **Report**: what the server is doing and what must change.

## 3. Fix it with approval
1. Under **Finish the decommission**, choose **Request this fix**, then **Send for approval**.
2. Sign in as **infra**, open **Approvals** and approve. It still waits, because shutting down a server needs two approvals.
3. Sign in as **app** and approve. The server is shut down and removed from every tool, DNS and IP management.
4. The finding is now **Proving**, not closed. In the **Sample estate** menu choose **Move to the next day**: a second proof on a different day resolves it.
5. Choose **Move 14 days ahead**. The checklist **Proof that it is gone** is complete, and the executive view counts the saving.

## 4. Live input
As **analyst**, open **Data sources**.

| Try | What to expect |
|---|---|
| **A server nobody registered** | Three findings for the new server within seconds |
| **A retired server comes back on** | One critical finding |
| **A decommission misses its date** | A finding for the request, with its target date |
| **Backups silently stop** | A finding for the backup team |
| **A source loses half its records** | One warning about the source and no false alarms. Choose **Repair the connection** afterwards |
| Click any record, change it, **Run check** | The matching finding appears, or starts to clear |
| **Upload CSV** | Your own data is checked. Bad rows are listed by line number |

## 5. The whole group, and one company
1. Open **Companies**. Every company is measured in the same way, with regions and locations below.
2. Choose a company at the top of any page. From now on every figure, list and download is about that company. Choose **All companies** to go back.
3. Sign in as **europe**. This person sees two companies only. The other companies do not appear in any list, search or download.

## 6. The inside of a server
1. Sign in as **analyst**, open **Inventory** and choose `acc-left-01`. **Overview** shows names, addresses, serial number, device, system, location and everyone who answers for the server, with e-mail and phone.
2. **Accounts** lists who can use the server. One administrator has left the company, and a finding asks for that account to be closed.
3. Open `pay-legacy-01`, then **Network**. Two servers still use this server, which should have been retired. That is worth knowing before it is switched off.
4. Open **Inventory**, tab **Inside the servers**, and search for a program, port or account to see every server that has it.
5. On **Data sources**, choose **A leaver still has an account** to create such a case yourself.

To scan a real computer, follow [collectors.md](collectors.md).

## 7. Patterns, and the assistant
1. Open **Insights**. **The process gaps behind the findings** shows which few processes cause most of the work. **Recommended actions** says what to change.
2. Open **AI assistant** and ask "Which certificates end soon?" or "What is pay-legacy-01 doing?". The round button at the bottom right opens the same assistant on every page.
3. Choose **What would be sent?** to see that no real name would leave the platform. [ai.md](ai.md) explains how to add a key.

## 8. When it is not sure
Open **Match questions**. One backup record could belong to two servers. Choose one, and the platform reports the other as not backed up.

## 9. The wider view
- **Decommissions**: every server on its way out, the steps already proven and what blocks it.
- **CMDB corrections**: what the CMDB team must change, now and should be. Export it as CSV.
- **Compliance report**: health by application, business service, environment and team. Print it or save it as PDF.
- **Checks and policy**: the 46 checks and whether their data can be trusted.

## 10. Trust
Open **Audit log** and choose **Verify the log**. Every action above is there, and any later change to an entry would be detected.

## Using your own data
Upload a file for each source you have. The smallest useful set is **CMDB** and **Virtualisation** or **Cloud**. **Download an empty template** in the upload window gives the columns; common names from ServiceNow and vCenter exports are recognised. Dates must be written as YYYY-MM-DD. Uploading replaces the sample records of that source only, so upload every source you want compared, and set your own cost per server (as **admin**, on the executive view).
