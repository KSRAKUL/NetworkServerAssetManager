"""One description per source: its fields, accepted column names and types. CSV, manual edits and live feeds
all pass through clean(), so bad data is reported row by row and never reaches the rules."""
import csv
import io
import ipaddress
import re
from datetime import date
from functools import lru_cache

MAX_ROWS = 200_000

# field: (type, required, extra accepted column names)
_TOOL = {
    "record_id": ("text", False, ["id", "client_id", "agent_id", "device_id"]),
    "hostname": ("host", True, ["name", "client", "device", "computer_name", "server"]),
    "uuid": ("uid", False, ["bios_uuid", "smbios_guid", "instance_id", "serial_number"]),
    "os": ("text", False, ["operating_system"]),
    "last_seen": ("date", False, ["last_checkin", "last_contact", "last_success", "last_backup"]),
    "company": ("text", False, ["company_tag", "legal_entity", "tenant"]),
}
_OBSERVED = {
    "vm_id": ("text", True, ["id", "instance_id", "moref", "resource_id"]),
    "hostname": ("host", True, ["name", "guest_hostname", "vm_name"]),
    "uuid": ("uid", False, ["bios_uuid", "smbios_uuid"]),
    "ip": ("ip", False, ["ip_address", "private_ip", "primary_ip"]),
    "os": ("text", False, ["guest_os", "operating_system", "platform"]),
    "power_state": ("power", True, ["state", "status", "powerstate"]),
    "created_on": ("date", False, ["creation_date", "launch_time", "create_date"]),
    "stopped_on": ("date", False, ["powered_off_on", "last_stopped"]),
    "tag_environment": ("environment", False, ["environment", "env", "environment_tag"]),
    "tag_owner": ("tag_email", False, ["owner", "owner_email", "owner_tag"]),
    "company": ("text", False, ["company_tag", "tag_company", "legal_entity", "tenant"]),
    "site": ("text", False, ["datacenter", "data_centre", "region", "location"]),
}
SOURCES = {
    "cmdb": {"label": "CMDB", "role": "record", "key": "ci_id", "about": "What the company believes it owns", "fields": {
        "ci_id": ("text", True, ["sys_id", "id", "asset_tag", "ci_number"]),
        "hostname": ("host", True, ["name", "fqdn", "server_name"]),
        "uuid": ("uid", False, ["bios_uuid", "serial_number", "instance_id"]),
        "ip": ("ip", False, ["ip_address"]),
        "os": ("text", False, ["operating_system"]),
        "status": ("ci_status", True, ["install_status", "lifecycle_status", "operational_status"]),
        "server_type": ("text", False, ["type", "class"]),
        "environment": ("environment", False, ["env", "used_for"]),
        "criticality": ("tier", False, ["busines_criticality", "business_criticality", "tier"]),
        "application": ("text", False, ["application_name", "app"]),
        "owner_email": ("email", False, ["owner", "owned_by", "support_owner"]),
        "internet_facing": ("bool", False, ["external", "public"]),
        "retired_on": ("date", False, ["retirement_date", "decommissioned_on"]),
        "last_discovered": ("date", False, ["last_seen"]),
        "company": ("text", False, ["company_name", "legal_entity", "tenant"]),
        "site": ("text", False, ["location", "datacenter", "data_centre"]),
        "support_group": ("text", False, ["assignment_group", "support_team"]),
        "serial": ("text", False, ["hardware_serial", "serial_no"]),
        "cost_centre": ("text", False, ["cost_center"])}},
    "virtualisation": {"label": "Virtualisation", "role": "observed", "key": "vm_id",
                       "about": "Virtual machines that really exist (vCenter)", "fields": _OBSERVED},
    "cloud": {"label": "Cloud", "role": "observed", "key": "vm_id",
              "about": "Cloud instances that really exist (AWS, Azure)", "fields": _OBSERVED},
    "monitoring": {"label": "Monitoring", "role": "tool", "key": "record_id", "about": "Servers being watched", "fields": _TOOL},
    "patching": {"label": "Patching", "role": "tool", "key": "record_id", "about": "Servers receiving updates", "fields": _TOOL},
    "backup": {"label": "Backup", "role": "tool", "key": "record_id", "about": "Servers with a backup job", "fields": _TOOL},
    "security": {"label": "Security (EDR)", "role": "tool", "key": "record_id", "about": "Servers with a security agent", "fields": _TOOL},
    "people": {"label": "People", "role": "reference", "key": "email", "about": "Who still works here", "fields": {
        "email": ("email", True, ["mail", "upn", "user_name"]), "name": ("text", True, ["display_name", "full_name"]),
        "active": ("bool", True, ["is_active", "enabled"]),
        "company": ("text", False, ["company_name", "legal_entity"]), "department": ("text", False, ["team"]), "job_title": ("text", False, ["title", "position"]),
        "phone": ("text", False, ["mobile", "telephone", "business_phone"]), "location": ("text", False, ["office", "city"]),
        "deputy_email": ("tag_email", False, ["delegate", "escalation_email"])}},
    "applications": {"label": "Applications", "role": "reference", "key": "application", "about": "Business applications", "fields": {
        "application": ("text", True, ["name", "application_name", "app"]),
        "business_service": ("text", False, ["service"]), "owner_email": ("email", False, ["owner"]),
        "status": ("app_status", False, ["lifecycle_status", "state"]), "retired_on": ("date", False, ["retirement_date"])}},
    "dns": {"label": "DNS", "role": "register", "key": "record_id", "about": "Names that still point to servers", "fields": {
        "record_id": ("text", False, ["id"]), "hostname": ("host", True, ["name", "record", "fqdn"]),
        "address": ("text", False, ["ip", "value", "data", "ip_address"]), "record_type": ("text", False, ["type"]), "company": ("text", False, ["tenant"])}},
    "ipam": {"label": "IP management", "role": "register", "key": "record_id", "about": "IP addresses that are handed out", "fields": {
        "record_id": ("text", False, ["id"]), "ip": ("ip", True, ["ip_address", "address"]), "hostname": ("host", False, ["name", "dns_name"]),
        "subnet": ("text", False, ["network", "prefix"]), "status": ("text", False, ["state"]), "company": ("text", False, ["tenant"])}},
    "decommissions": {"label": "Decommission requests", "role": "register", "key": "request_id", "about": "Requests to retire a server, and their target dates", "fields": {
        "request_id": ("text", True, ["id", "number", "sys_id", "ticket"]), "hostname": ("host", True, ["server", "cmdb_ci", "ci", "name"]),
        "status": ("request_status", True, ["state"]), "requested_on": ("date", True, ["opened_at", "opened_on", "created_on"]),
        "target_on": ("date", False, ["due_date", "planned_end"]), "completed_on": ("date", False, ["closed_at", "closed_on"]),
        "requested_by": ("text", False, ["opened_by"])}},
    "companies": {"label": "Companies", "role": "reference", "key": "company", "about": "The companies of the group, with region and country", "fields": {
        "company": ("text", True, ["name", "legal_entity", "company_name"]), "region": ("text", False, ["area"]), "country": ("text", False, []),
        "contact_email": ("tag_email", False, ["contact", "it_contact"])}},
    "accounts": {"label": "Account directory", "role": "reference", "key": "account", "about": "Who stands behind each account (Active Directory, Entra ID)", "fields": {
        "account": ("text", True, ["sam_account_name", "samaccountname", "login", "user_name", "name"]), "owner_email": ("tag_email", False, ["mail", "email", "owner", "upn"]),
        "account_type": ("text", False, ["type"]), "enabled": ("bool", False, ["active"]), "last_logon": ("date", False, ["last_logon_date"])}},
    "scan": {"label": "Server scan", "role": "scan", "key": "scan_id", "about": "What the collector sees inside each server", "fields": {
        "scan_id": ("text", True, []), "hostname": ("host", True, []), "uuid": ("uid", False, []), "ip": ("ip", False, []), "os": ("text", False, []),
        "company": ("text", False, []), "site": ("text", False, []), "serial": ("text", False, []), "manufacturer": ("text", False, []), "model": ("text", False, []), "last_seen": ("date", False, [])}},
}
BLANK = {s: dict.fromkeys(spec["fields"]) for s, spec in SOURCES.items()}
OBSERVED = ("virtualisation", "cloud")
TOOLS = ("patching", "monitoring", "backup", "security")
IN_TEXT = {"security": "security (EDR)", "dns": "DNS", "ipam": "IP management", "patching": "patching", "monitoring": "monitoring", "backup": "backup"}
REGISTERS = ("dns", "ipam")               # places a retired server must also be removed from

RETIRED = {"retired", "decommissioned", "disposed", "removed", "7"}
LIVE = {"live", "active", "installed", "in use", "in production", "operational", "in maintenance", "pending install", "1", "3", "4"}
REQUEST = {**dict.fromkeys(("open", "new", "in progress", "work in progress", "pending", "approved", "scheduled", "assess", "implement", "authorize"), "open"),
           **dict.fromkeys(("completed", "complete", "closed", "closed complete", "done", "resolved"), "completed"),
           **dict.fromkeys(("cancelled", "canceled", "rejected", "closed incomplete", "withdrawn"), "cancelled")}
ON = {"running", "on", "poweredon", "powered on", "started", "vm running"}
OFF = {"stopped", "off", "poweredoff", "powered off", "suspended", "deallocated", "vm deallocated", "vm stopped", "terminated", "stopping", "shutting-down"}
ENVIRONMENTS = {"production": "production", "prod": "production", "prd": "production", "live": "production", "dr": "dr",
                "disaster recovery": "dr", "test": "test", "uat": "test", "qa": "test", "staging": "test", "stage": "test",
                "development": "development", "dev": "development", "unknown": "unknown"}
_HOST = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$")
_DATE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?:[T ].*)?$")


def _convert(kind, value):
    low = value.lower()
    if kind == "text":
        return value[:250]
    if kind == "host":
        low = low.rstrip(".")
        if len(low) > 253 or not _HOST.match(low):
            raise ValueError("is not a valid host name")
        return low
    if kind == "uid":
        return re.sub(r"[\s{}]", "", low)[:120]
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise ValueError("is not a valid IP address") from None
    if kind == "date":
        m = _DATE.match(value)
        try:
            return date(*map(int, m.groups())).isoformat()
        except (ValueError, AttributeError):
            raise ValueError("must be a date written as YYYY-MM-DD") from None
    if kind == "bool":
        if low in ("true", "yes", "y", "1", "active", "enabled"):
            return True
        if low in ("false", "no", "n", "0", "inactive", "disabled", "left"):
            return False
        raise ValueError("must be yes or no")
    if kind == "email":
        if not re.match(r"^[^@\s,;<>]+@[^@\s,;<>]+$", low):
            raise ValueError("is not a valid email address")
        return low[:200]
    if kind == "tag_email":        # tags are free text: anything that is not an address is ignored, never an error
        return low[:200] if re.match(r"^[^@\s,;<>]+@[^@\s,;<>]+$", low) else None
    if kind == "app_status":
        if low in RETIRED:
            return "retired"
        if low in LIVE:
            return "active"
        raise ValueError("is not a known status (use active or retired)")
    if kind == "request_status":
        if low in REQUEST:
            return REQUEST[low]
        raise ValueError("is not a known status (use open, completed or cancelled)")
    if kind == "environment":
        return ENVIRONMENTS.get(low, "unknown")
    if kind == "tier":
        m = re.match(r"^(?:tier[ _-]?)?([1-4])\b", low)
        return f"tier_{m[1]}" if m else None
    if kind == "ci_status":
        if low in RETIRED:
            return "retired"
        if low in LIVE:
            return "live"
        raise ValueError("is not a known status (use live or retired)")
    if kind == "power":
        if low in ON:
            return "running"
        if low in OFF:
            return "stopped"
        raise ValueError("is not a known power state (use running or stopped)")
    raise AssertionError(kind)


def _norm(h):
    return re.sub(r"[^a-z0-9]+", "_", str(h).strip().lower().lstrip("\ufeff")).strip("_")


def clean(source, records, first_line=1):
    """Return ({key: row}, [errors]). Never raises for bad data."""
    spec, good, errors = SOURCES[source], {}, []
    fields, key = spec["fields"], spec["key"]
    for n, raw in enumerate(records, first_line):
        have = {}
        for k, v in raw.items():
            if k is None or v is None or isinstance(v, (list, dict)):
                continue
            text = re.sub(r"[\x00-\x1f]", " ", str(v)).strip()   # control characters break PostgreSQL text
            if text:
                have.setdefault(_norm(k), text)
        row, bad = {}, []
        for f, (kind, required, aliases) in fields.items():
            value = next((have[a] for a in (f, *aliases) if a in have), None)
            if value is None:
                if required:
                    bad.append(f"{f} is missing")
                row[f] = None
                continue
            try:
                row[f] = _convert(kind, value)
            except ValueError as e:
                bad.append(f"{f} {value[:40]!r} {e}")
        if "record_id" in fields and not bad and not row["record_id"]:
            row["record_id"] = row["hostname"] if source != "ipam" else f"{row['company']}/{row['ip']}" if row["company"] else row["ip"]   # companies may use the same private addresses
        if not bad and row[key] in good:
            bad.append(f"{key} {row[key]!r} appears more than once")
        if bad:
            host = next((have[a] for a in ("hostname", *fields["hostname"][2]) if a in have), "") if "hostname" in fields else ""
            errors.append({"line": n, "problem": "; ".join(bad), "host": host.lower()[:250]})
        else:
            row[key] = row[key][:200]
            good[row[key]] = row
    return good, errors


def parse_csv(source, content):
    if "\x00" in content:
        return {}, [{"line": 1, "problem": "This is not a CSV text file. In Excel, use Save As, CSV UTF-8."}]
    try:
        head = content.lstrip("\ufeff").split("\n", 1)[0]
        delimiter = max(",;\t", key=head.count)
        reader = csv.DictReader(io.StringIO(content.lstrip("\ufeff"), newline=""), delimiter=delimiter)
        columns = {_norm(h) for h in reader.fieldnames or []}
        missing = [f for f, (_, required, aliases) in SOURCES[source]["fields"].items()
                   if required and not columns & {f, *aliases}]
        if missing:
            return {}, [{"line": 1, "problem": f"The file has no column for: {', '.join(missing)}. "
                                               f"Columns found: {', '.join(sorted(columns)) or 'none'}"}]
        records = []
        for r in reader:
            if any(isinstance(v, str) and v.strip() for v in r.values()):
                records.append(r)
            if len(records) > MAX_ROWS:
                return {}, [{"line": MAX_ROWS, "problem": f"The file has more than {MAX_ROWS:,} rows."}]
    except csv.Error as e:
        return {}, [{"line": 1, "problem": f"The file could not be read as CSV: {e}"}]
    return clean(source, records, first_line=2)


def to_csv(columns, items):
    """CSV text in which no cell can run as a spreadsheet formula."""
    def safe(v):
        v = "" if v is None else str(v)
        return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v
    out = io.StringIO(newline="")
    w = csv.writer(out)
    w.writerow(columns)
    w.writerows([safe(i.get(c)) for c in columns] for i in items)
    return out.getvalue()


_OS = [("windows-server", r"windows server\D*(\d{4})"), ("rhel", r"(?:red hat|rhel)\D*(\d+)"), ("ubuntu", r"ubuntu\D*(\d+\.\d+)"),
       ("centos", r"centos\D*(\d+)"), ("debian", r"debian\D*(\d+)"), ("suse", r"(?:suse|sles)\D*(\d+)"),
       ("oracle-linux", r"oracle linux\D*(\d+)"), ("rocky", r"rocky\D*(\d+)"), ("almalinux", r"alma\D*(\d+)"),
       ("amazon-linux", r"amazon linux\D*(\d+)")]
_WORKSTATION = re.compile(r"windows (?:7|8|10|11|xp|vista)|mac ?os|os x|chrome ?os|android|ios\b", re.I)


@lru_cache(maxsize=4096)
def parse_os(text):
    """'Microsoft Windows Server 2019 Standard (64-bit)' becomes ('windows-server', '2019')."""
    low = (text or "").lower()
    for family, pattern in _OS:
        m = re.search(pattern, low)
        if m:
            return family, m[1]
    for family, pattern in _OS:
        if family.split("-")[0] in low and "server" in low or family in low:
            return family, None
    return None, None


def is_workstation(text):
    return bool(text and "server" not in text.lower() and _WORKSTATION.search(text))


