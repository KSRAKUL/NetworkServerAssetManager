"""Command line for administrators: python -m app.cli create-user | check | verify-audit"""
import argparse
import getpass
import os
import sys

from .core import audit, db, security
from .core.config import ConfigError
from .core.errors import AppError
from .main import prepare
from .services import pipeline


def main():
    p = argparse.ArgumentParser(prog="python -m app.cli")
    sub = p.add_subparsers(dest="command", required=True)
    u = sub.add_parser("create-user", help="create a user, or change the role and password of one")
    u.add_argument("username")
    u.add_argument("--name", required=True)
    u.add_argument("--role", required=True, choices=list(security.ROLES))
    u.add_argument("--company", action="append", default=[], help="limit access to this company; repeat for more. Without it: every company")
    sub.add_parser("check", help="run one check now")
    sub.add_parser("verify-audit", help="prove that the audit log has not been changed")
    a = p.parse_args()
    try:
        prepare()
        if a.command == "create-user":
            password = os.environ.get("NEW_USER_PASSWORD") or getpass.getpass("Password (10 characters or more): ")
            with db.write() as c:
                security.save_user(c, a.username, a.name, a.role, password, a.company)
            print(f"Saved {a.username} as {a.role}.")
        elif a.command == "check":
            r = pipeline.run_check("command line")
            print(f"Check {r['id']}: {r['servers']} servers, {r['opened']} new findings, {r['resolved']} resolved.")
        else:
            with db.read() as c:
                r = audit.verify(c)
            print(f"{r['entries']} entries, " + ("unchanged." if r["ok"] else f"CHANGED at entry {r['broken_at']}."))
            return 0 if r["ok"] else 1
    except (ConfigError, AppError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
