# Collectors: reading a server from the inside

Other sources say that a server exists. The collector says what is in it. It is one readable script for each system, reads only, changes nothing, and needs no other software.

| | Windows | Linux |
|---|---|---|
| File | `collector/collect.ps1` | `collector/collect.py` |
| Needs | Windows PowerShell 5.1 (part of Windows Server 2016 and later) | Python 3.6 or later |
| Run as | Administrator or SYSTEM for the full picture | root for the full picture |

Without those rights it still works, and the scan says what was left out.

## What it reads
| Part | Content |
|---|---|
| Identity | Host name, full name, domain, unique ID, serial number, manufacturer, model, time zone |
| System | Operating system, version, last restart, last update, whether a restart is waiting |
| Hardware | Processor, cores, memory, disks with size and free space |
| Network | Network cards, MAC and IP addresses, gateway, DNS servers, open ports, outgoing connections |
| Accounts | Account, full name, administrator or not, enabled, last use, password date, who is signed in. On Windows the e-mail address is read from the directory if the server belongs to a domain |
| Programs | Processes, services, planned tasks, shared folders |
| Software | Installed products and versions, updates, certificates with their end dates |
| Protection | Firewall, virus protection, disk encryption, secure boot |

## What it never reads or sends
Passwords and password hashes, command lines (they may contain passwords), the content of files, e-mail, browser data, and the content of network traffic. The platform drops every field it does not expect, and removes text that looks like a password.

Accounts, names and e-mail addresses are personal data. Agree on their use with the people responsible for data protection before the first rollout.

## First server
1. Sign in as administrator, open **Collectors** and choose **New key**. Use one key for each company: servers with that key are always recorded for that company.
2. Save the key on the server in a file that only administrators can read.
3. Copy the script to a folder that only administrators can change, because it will run with full rights.
4. Run it once.

   Windows. A downloaded script must be released first:

   ```powershell
   Unblock-File .\collect.ps1
   ```

   ```powershell
   .\collect.ps1 -Url https://assets.example.com -KeyFile C:\ProgramData\AssetManager\key.txt -Site "Frankfurt DC1"
   ```

   Linux:

   ```
   sudo python3 collect.py --url https://assets.example.com --key-file /etc/asset-manager.key --site "Frankfurt DC1"
   ```

5. Run a check on the platform and open the server.
6. Add `-Install` (Windows) or `--install` (Linux) to run it every night between 02:00 and 05:00, at a different time on each server.

## All servers
Use the tool that already installs software in the company, such as Configuration Manager, Intune, Group Policy or Ansible: distribute the script and the key file, then run the script once with `-Install` or `--install`. Begin with ten servers, then one location, then the rest. The page **Collectors** shows how many servers report, which are late and which were never scanned.

## Servers without a connection to the platform
Write the scan to a file and load it under **Collectors**, **Upload a scan file**.

```powershell
.\collect.ps1 -OutFile scan.json
```

## Good to know
- The address must start with `https://`, and the server must trust the certificate of the platform.
- A key can only send scans. It cannot read anything. Stop a lost key under **Collectors**; the servers that used it need a new one.
- The platform keeps the latest scan of each server and the last 200 changes, not every old scan.
- A scan older than 7 days is no longer used for conclusions, and the server is reported as not scanned. The limit is `scan_fresh` in `config/policy.toml`.
- On Linux, connections and processes inside containers are not listed separately.

## Tested so far
The Windows collector was run on one Windows 11 computer without administrator rights and took 22 to 30 seconds. The Linux collector was tested against a prepared file tree, not yet on a real Linux server. The planned nightly run, the e-mail lookup in a directory and Windows Server have not been tried yet.
