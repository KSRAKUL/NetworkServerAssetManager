# Check in live mode on one computer

Live mode uses your own files and today's date. It has its own empty database, so the demo is not touched.

1. Double-click **Start live mode.cmd**, or run the command below. The first start asks you to choose a password for `admin` (10 characters or more).

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/start-live.ps1
   ```

2. Open http://127.0.0.1:8001 in Edge or Chrome and sign in as `admin`. Use `127.0.0.1`, not `localhost`.
3. Under **Data sources**, upload **CMDB** and then **Virtualisation** or **Cloud**. **Download an empty template** in the upload window gives the columns.
4. Choose **Run check**, then open **Findings**.
5. On the start page, confirm the record counts if asked.

6. To see the inside of this computer: open **Collectors**, create a key, save it in a file, and run the collector with `-Url http://127.0.0.1:8001`. Then run a check. Details are in [collectors.md](collectors.md).

## What makes the result useful
- Fill in `company` and `site` in the CMDB file, and load **Companies**. Otherwise everything belongs to a company called "Not known".
- Fill in `uuid` in every file. Without it, records are matched by name only and may become match questions.
- Fill in `created_on`. Without it, an unregistered server is reported a day after it is first seen.
- A server that is in the CMDB but found nowhere is reported after 14 days.
- Missing backup, patching, monitoring or security is reported only when that source is loaded. The same is true for DNS, IP management and decommission requests.
- Load **Applications** and **People** to check owners, business services and retired applications.
- Load **Accounts** (the export of your account directory) to connect accounts with people, and to find administrator accounts of people who have left.

To approve fixes, create other users under **Users and access**. Nobody can approve their own request.
