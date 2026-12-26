#!/usr/bin/env python3
"""Asset Manager - collector for Linux (Python 3.6 or later, nothing to install).

It READS what is on this computer and sends it to the platform, or writes it to a file. It changes nothing.
It never sends passwords, password hashes, file contents or the command lines of programs. From /etc/shadow it
takes only whether an account is locked and the date of the last password change.

  Send:   sudo ./collect.py --url https://assets.example.com --key-file /etc/asset-manager.key
  File:   sudo ./collect.py --out scan.json
  Plan:   sudo ./collect.py --url ... --key-file ... --install      (every day)

Run it as root for the full picture. Without those rights it still works, and says what it left out.
"""
import argparse
import glob
import json
import os
import random
import re
import shlex
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import OrderedDict

VERSION = "1.0"
ADMIN_GROUPS = ("sudo", "wheel", "admin", "root")
CERTIFICATES = ("/etc/letsencrypt/live/*/cert.pem", "/etc/pki/tls/certs/*.crt", "/etc/pki/tls/certs/*.pem", "/etc/nginx/ssl/*.crt", "/etc/nginx/ssl/*.pem", "/etc/httpd/ssl/*.crt", "/etc/apache2/ssl/*.crt", "/etc/ssl/local/*.crt")


def day(seconds):
    return time.strftime("%Y-%m-%d", time.localtime(seconds)) if seconds and seconds > 0 else None


class Reader:
    """All access to the system goes through here, so that the tests can replace it."""

    def __init__(self, root=""):
        self.root, self.left_out = root, []

    def text(self, path, default=""):
        try:
            with open(self.root + path, "rb") as f:
                return f.read(20000000).decode("utf-8", "replace").strip()
        except OSError:
            return default

    def names(self, pattern):
        return [p[len(self.root):].replace(os.sep, "/") for p in sorted(glob.glob(self.root + pattern))]

    def run(self, *command):
        try:
            env = dict(os.environ, LC_ALL="C", LANG="C")
            return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, env=env, timeout=60).stdout.decode("utf-8", "replace")
        except (OSError, subprocess.SubprocessError):
            return ""

    def part(self, name, work, default):
        try:
            return work()
        except Exception as e:   # one unreadable part must never stop the rest
            self.left_out.append("%s: %s" % (name, str(e)[:150]))
            return default


def os_release(r):
    return dict((k, v.strip().strip('"')) for k, _, v in (line.partition("=") for line in r.text("/etc/os-release").splitlines()) if v)


def hardware(r):
    cpu = r.text("/proc/cpuinfo")
    memory = re.search(r"MemTotal:\s+(\d+)", r.text("/proc/meminfo"))
    threads = len(re.findall(r"^processor\s*:", cpu, re.M))
    pairs = set(re.findall(r"physical id\s*:\s*(\d+)[\s\S]*?core id\s*:\s*(\d+)", cpu))
    model = re.search(r"model name\s*:\s*(.+)", cpu)
    return dict(cpu=model.group(1) if model else None, sockets=len({p for p, _ in pairs}) or 1, cores=len(pairs) or threads, threads=threads,
                memory_gb=round(int(memory.group(1)) / 1048576.0, 1) if memory else None, firmware=r.text("/sys/class/dmi/id/bios_version") or None)


def disks(r):
    out, seen = [], set()
    for line in r.text("/proc/mounts").splitlines():
        device, place, kind = line.split()[:3]
        if not (device.startswith("/dev/") or kind == "zfs") or kind in ("squashfs", "iso9660") or device in seen:
            continue
        seen.add(device)
        place = place.replace("\\040", " ")
        try:
            s = os.statvfs(r.root + place)
        except OSError:
            continue
        size, free = s.f_blocks * s.f_frsize, s.f_bavail * s.f_frsize
        used = (s.f_blocks - s.f_bfree) * s.f_frsize
        if size:   # what a normal program can use: the same figure as the command df
            out.append(dict(name=place, kind=kind, size_gb=round((used + free) / 1073741824.0, 1), free_gb=round(free / 1073741824.0, 1)))
    return out


def interfaces(r):
    found = OrderedDict()
    for line in r.run("ip", "-o", "addr", "show").splitlines():
        m = re.match(r"\d+:\s+(\S+)\s+inet6?\s+(\S+)", line)
        if m:
            found.setdefault(m.group(1).split("@")[0], []).append(m.group(2))
    gateway = {}
    for line in r.text("/proc/net/route").splitlines()[1:]:
        f = line.split()
        if len(f) > 2 and f[1] == "00000000" and f[2] != "00000000":
            gateway[f[0]] = socket.inet_ntoa(struct.pack("<L", int(f[2], 16)))
    dns = re.findall(r"^nameserver\s+(\S+)", r.text("/etc/resolv.conf"), re.M)
    out = []
    for path in r.names("/sys/class/net/*"):
        name = path.rsplit("/", 1)[1]
        if name == "lo":
            continue
        speed = r.text(path + "/speed")
        out.append(dict(name=name, mac=r.text(path + "/address") or None, state={"unknown": "up"}.get(r.text(path + "/operstate"), r.text(path + "/operstate")), speed=speed + " Mbit/s" if speed.isdigit() else None,
                        addresses=found.get(name, []), gateway=gateway.get(name), dns=dns))
    return out


def users(r):
    return dict((int(f[2]), f[0]) for f in (line.split(":") for line in r.text("/etc/passwd").splitlines()) if len(f) > 6 and f[2].isdigit())


def processes(r, names):
    groups = OrderedDict()
    for path in r.names("/proc/[0-9]*"):
        status = r.text(path + "/status")
        name, uid, memory = re.search(r"^Name:\s+(.+)", status, re.M), re.search(r"^Uid:\s+(\d+)", status, re.M), re.search(r"^VmRSS:\s+(\d+)", status, re.M)
        if not name or not uid or not memory:   # without memory it is a part of the kernel
            continue
        try:
            place = os.readlink(r.root + path + "/exe").replace(" (deleted)", "")
        except OSError:
            place = None
        g = groups.setdefault((name.group(1), uid.group(1)), dict(name=name.group(1), count=0, account=names.get(int(uid.group(1)), uid.group(1)), path=place, memory_mb=0))
        g["count"] += 1
        g["memory_mb"] = round(g["memory_mb"] + int(memory.group(1)) / 1024.0, 1)
        g["path"] = g["path"] or place
    return list(groups.values())


def services(r):
    start = dict(line.split()[:2] for line in r.run("systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager").splitlines() if len(line.split()) > 1)
    out = []
    for line in r.run("systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain").splitlines():
        f = line.lstrip("\u25cf* ").split(None, 4)
        if len(f) > 3 and f[1] == "loaded":
            state = "running" if f[3] == "running" else "finished" if f[2] == "active" else "failed" if f[2] == "failed" else "stopped"
            out.append(dict(name=f[0].replace(".service", ""), label=f[0].replace(".service", ""), state="stopped" if state == "failed" else state, start={"enabled": "auto", "static": "on demand"}.get(start.get(f[0]), start.get(f[0]))))
    return out


def address(text):
    ip, port = text.split(":")
    raw = bytes(bytearray.fromhex(ip))
    if len(raw) == 4:
        return socket.inet_ntoa(raw[::-1]), int(port, 16)
    raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    if raw[:12] == b"\x00" * 10 + b"\xff\xff":
        return socket.inet_ntoa(raw[12:]), int(port, 16)
    return socket.inet_ntop(socket.AF_INET6, raw), int(port, 16)


def network(r):
    owner = {}
    for link in r.names("/proc/[0-9]*/fd/*"):
        try:
            to = os.readlink(r.root + link)
        except OSError:
            continue
        if to.startswith("socket:["):
            owner.setdefault(to[8:-1], link.split("/")[2])
    who = lambda inode: r.text("/proc/%s/comm" % owner[inode]) if inode in owner else None
    ports, out = OrderedDict(), OrderedDict()
    rows = [(p, line.split()) for p in ("tcp", "tcp6", "udp", "udp6") for line in r.text("/proc/net/" + p).splitlines()[1:]]
    listening = set()
    for protocol, f in rows:
        if f[3] == ("0A" if protocol.startswith("tcp") else "07"):
            ip, port = address(f[1])
            if protocol.startswith("tcp") or port < 32768:
                listening.add(port)
                ports.setdefault((protocol[:3], ip, port), dict(protocol=protocol[:3], address=ip, port=port, process=who(f[9])))
    for protocol, f in rows:
        if protocol.startswith("tcp") and f[3] == "01":
            (_, mine), (ip, port) = address(f[1]), address(f[2])
            if mine not in listening and ip not in ("0.0.0.0", "::", "::1") and not ip.startswith("127."):   # outgoing, to another server or to the internet
                g = out.setdefault((ip, port, who(f[9])), dict(address=ip, port=port, process=who(f[9]), count=0))
                g["count"] += 1
    return list(ports.values()), sorted(out.values(), key=lambda x: -x["count"])[:1000]


def accounts(r):
    groups = [line.split(":") for line in r.text("/etc/group").splitlines()]
    admins = {n for f in groups if len(f) > 3 and f[0] in ADMIN_GROUPS for n in f[3].split(",") if n}
    main = {f[2] for f in groups if len(f) > 3 and f[0] in ADMIN_GROUPS}
    shadow = dict((f[0], f) for f in (line.split(":") for line in r.text("/etc/shadow").splitlines()) if len(f) > 4)
    if not shadow:
        r.left_out.append("accounts: without root, locked accounts and password dates are not known")
    logons = {}
    try:
        with open(r.root + "/var/log/lastlog", "rb") as f:
            for uid in users(r):
                f.seek(uid * 292)
                raw = f.read(4)
                if len(raw) == 4 and struct.unpack("<i", raw)[0] > 0:
                    logons[uid] = struct.unpack("<i", raw)[0]
    except (OSError, OverflowError):
        pass
    out = []
    for f in (line.split(":") for line in r.text("/etc/passwd").splitlines()):
        if len(f) < 7 or not f[2].isdigit():
            continue
        uid, shell = int(f[2]), not re.search(r"(nologin|false|sync|shutdown|halt)$", f[6])
        if uid and uid < 1000 and not shell or f[0] == "nobody":
            continue   # belongs to the system: nobody can sign in with it
        s = shadow.get(f[0])
        keys = os.path.exists(r.root + f[5] + "/.ssh/authorized_keys")
        locked = bool(s) and s[1][:1] in ("!", "*") and not keys
        out.append(dict(name=f[0], full_name=f[4].split(",")[0] or None, kind="local" if shell and uid >= 1000 or not uid else "service", enabled=shell and not locked, admin=uid == 0 or f[0] in admins or f[3] in main, builtin=uid == 0,
                        last_logon=day(logons.get(uid)), password_set_on=day(int(s[2]) * 86400) if s and s[2].isdigit() else None, password_never_expires=not (s[4].isdigit() and int(s[4]) < 99999) if s else None))
    return out


def software(r):
    rows = [line.split("\t") for line in r.run("rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t%{INSTALLTIME}\n").splitlines()]
    if rows:
        return [dict(name=f[0], version=f[1], publisher=None if f[2] == "(none)" else f[2], installed_on=day(int(f[3]))) for f in rows if len(f) == 4 and f[0] != "gpg-pubkey"]
    out = []
    for line in r.run("dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Maintainer}\t${db:Status-Abbrev}\n").splitlines():
        f = line.split("\t")
        if len(f) == 4 and f[3].startswith("ii"):
            when = None
            for p in ("%s/var/lib/dpkg/info/%s.list" % (r.root, f[0]), "%s/var/lib/dpkg/info/%s:amd64.list" % (r.root, f[0])):
                try:
                    when = os.stat(p).st_mtime
                except OSError:
                    pass
            out.append(dict(name=f[0], version=f[1], publisher=re.sub(r"\s*<.*", "", f[2]), installed_on=day(when)))
    return out


def certificates(r):
    out = []
    for path in [p for pattern in CERTIFICATES for p in r.names(pattern)][:100]:
        if "bundle" in path or os.path.islink(r.root + path) and "letsencrypt" not in path:
            continue
        found = dict(line.split("=", 1) for line in r.run("openssl", "x509", "-noout", "-subject", "-issuer", "-enddate", "-in", r.root + path).splitlines() if "=" in line)
        try:
            end = time.strftime("%Y-%m-%d", time.strptime(found["notAfter"].strip(), "%b %d %H:%M:%S %Y GMT"))
        except (KeyError, ValueError):
            continue
        name = lambda t: (re.search(r"CN\s*=\s*([^,/]+)", t) or re.search(r"(.+)", t)).group(1).strip()
        out.append(dict(subject=name(found.get("subject", path)), issuer=name(found.get("issuer", "-")), expires_on=end, place=path))
    return out


def tasks(r):
    out = [dict(name=p.rsplit("/", 1)[1], state="ready", account="root") for p in r.names("/etc/cron.d/*") + r.names("/etc/cron.daily/*")]
    for line in r.run("systemctl", "list-timers", "--all", "--no-legend", "--no-pager").splitlines():
        m = re.search(r"(\S+)\.timer", line)
        if m:
            out.append(dict(name=m.group(1), state="ready", account="root"))
    return out


def scan(r, company=None, site=None):
    dmi = lambda n: r.text("/sys/class/dmi/id/" + n) or None
    root, release, names = os.geteuid() == 0 if hasattr(os, "geteuid") else False, os_release(r), users(r)
    host = r.text("/proc/sys/kernel/hostname") or socket.gethostname()
    full = r.run("hostname", "-f").strip()
    fqdn = full if "." in full and full.split(".")[0] == host.split(".")[0] else host
    boot = re.search(r"^btime (\d+)", r.text("/proc/stat"), re.M)
    maker, model = dmi("sys_vendor"), dmi("product_name")
    programs = r.part("software", lambda: software(r), [])
    ports, connections = r.part("network", lambda: network(r), ([], []))
    firewall = next((n for n in ("firewalld", "ufw", "nftables") if r.run("systemctl", "is-active", n).strip() == "active"), None)
    if not root:
        r.left_out.append("Not run as root: serial number, unique ID and the programs behind ports are not included")
    newest = max([p["installed_on"] for p in programs if p["installed_on"]] or [""]) or None
    return OrderedDict(
        format=1, company=company,
        identity=dict(hostname=host.split(".")[0], fqdn=fqdn, domain=fqdn.partition(".")[2] or None, uuid=dmi("product_uuid"), serial=dmi("product_serial"), manufacturer=maker, model=model, asset_tag=dmi("chassis_asset_tag"),
                      kind="virtual" if re.search(r"VMware|Virtual|KVM|QEMU|Xen|Amazon EC2|Google|OpenStack|Bochs", "%s %s" % (maker, model)) else "physical", timezone=time.strftime("%Z"), site=site),
        os=dict(name=release.get("PRETTY_NAME"), version=release.get("VERSION_ID"), kernel=r.text("/proc/sys/kernel/osrelease") or None, arch=os.uname().machine if hasattr(os, "uname") else None, last_boot=day(int(boot.group(1))) if boot else None,
                last_update=newest, restart_waiting=os.path.exists(r.root + "/var/run/reboot-required")),
        hardware=r.part("hardware", lambda: hardware(r), {}), protection=dict(firewall="on (%s)" % firewall if firewall else "not found"),
        disks=r.part("disks", lambda: disks(r), []), interfaces=r.part("interfaces", lambda: interfaces(r), []), processes=r.part("processes", lambda: processes(r, names), []), services=r.part("services", lambda: services(r), []),
        ports=ports, connections=connections, accounts=r.part("accounts", lambda: accounts(r), []),
        sessions=[dict(account=f[0], since=" ".join(f[2:4]), kind="remote" if "pts" in f[1] else "at the machine") for f in (line.split() for line in r.run("who").splitlines()) if len(f) > 3],
        software=programs, updates=[dict(name=p["name"], installed_on=p["installed_on"]) for p in sorted((p for p in programs if p["installed_on"]), key=lambda p: p["installed_on"], reverse=True)[:100]],
        certificates=r.part("certificates", lambda: certificates(r), []), shares=[dict(name=line.split()[0], path=line.split()[0]) for line in r.text("/etc/exports").splitlines() if line.strip() and not line.startswith("#")],
        tasks=r.part("tasks", lambda: tasks(r), []), collector=dict(version=VERSION, platform="linux", full_rights=root, left_out=r.left_out, account=names.get(os.geteuid()) if hasattr(os, "geteuid") else None))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):   # the key must never travel to another host
        return None


def send(url, key, data):
    if not re.match(r"https://|http://(localhost|127\.0\.0\.1)(:|/|$)", url):
        sys.exit("The address must start with https://, so that the scan and the key stay private.")
    q = urllib.request.Request(url.rstrip("/") + "/api/collect", data=json.dumps(data).encode("utf-8"), headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    for attempt in (1, 2, 3):
        try:
            with urllib.request.build_opener(NoRedirect).open(q, timeout=60) as reply:
                return json.loads(reply.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if attempt == 3 or (400 <= e.code < 500 and e.code not in (409, 429)):
                sys.exit("The scan could not be sent: HTTP %s %s" % (e.code, e.read(300).decode("utf-8", "replace")))
        except (urllib.error.URLError, OSError) as e:
            if attempt == 3:
                sys.exit("The scan could not be sent: %s" % e)
        time.sleep(5 * attempt)


def main():
    p = argparse.ArgumentParser(description="Reads what is on this server for Asset Manager. Changes nothing.")
    for name in ("--url", "--key-file", "--out", "--company", "--site"):
        p.add_argument(name)
    p.add_argument("--install", action="store_true", help="plan it every day (needs root)")
    a = p.parse_args()
    if a.install:
        if not a.url or not a.key_file:
            sys.exit("Use --install together with --url and --key-file.")
        parts = [sys.executable, os.path.abspath(__file__), "--url", a.url, "--key-file", os.path.abspath(a.key_file)] + (["--company", a.company] if a.company else []) + (["--site", a.site] if a.site else [])
        with open("/etc/cron.d/asset-manager-collector", "w") as f:   # at a random minute, so that not every server reports at once
            f.write("%d %d * * * root %s\n" % (random.randrange(60), random.randrange(2, 5), " ".join(shlex.quote(x) for x in parts).replace("%", "\\%")))
        return print("Planned: once a day, between 02:00 and 05:00.")
    if not a.url and not a.out:
        sys.exit("Give --url and --key-file to send the scan, or --out to write it to a file.")
    reader = Reader()
    data = scan(reader, a.company, a.site)
    if a.out:
        with open(os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(data, f)
        print("Written to %s." % a.out)
    if a.url:
        key = open(a.key_file).readline().strip() if a.key_file else os.environ.get("ASSET_MANAGER_KEY", "")
        if not key:
            sys.exit("Give the key with --key-file, or in the environment variable ASSET_MANAGER_KEY.")
        r = send(a.url, key, data)
        print("Sent: %s, %s changes since the last scan." % (r["server"], r["changes"]))
    if reader.left_out:
        print("Left out: " + "; ".join(reader.left_out))


if __name__ == "__main__":
    main()
