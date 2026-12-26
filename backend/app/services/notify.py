"""Tells a team channel (Microsoft Teams, Slack or any webhook) when a check finds something important.
A message that cannot be sent is logged and never disturbs a check."""
import json
import logging
import threading
import urllib.request

from ..core.config import settings

log = logging.getLogger("asset_manager.notify")


def message(summary):
    """The text to send, or None when nothing important changed."""
    new, bad = summary["new_by_severity"], [s["label"] for s in summary["sources"].values() if s.get("just_failed")]
    lines = []
    if new.get("Critical") or new.get("High"):
        lines.append(f"{new.get('Critical', 0)} critical and {new.get('High', 0)} high findings are new.")
    if summary["reopened"]:
        lines.append(f"{summary['reopened']} findings came back after they were reported as fixed.")
    if bad:
        lines.append(f"Cannot be trusted right now: {', '.join(bad)}. The last good data stays in use.")
    if not lines:
        return None
    link = settings().public_url
    return "Asset Manager: " + " ".join(lines) + (f" {link.rstrip('/')}/#/findings" if link else "")


def send(text, attempts=3):
    body = json.dumps({"text": text}).encode()
    for n in range(attempts):
        try:
            r = urllib.request.Request(settings().notify_url, body, {"Content-Type": "application/json", "User-Agent": "asset-manager"})
            with urllib.request.urlopen(r, timeout=8) as answer:
                if answer.status < 300:
                    return True
        except Exception as e:
            log.warning("notification attempt %s failed: %s", n + 1, type(e).__name__)
    return False


def after_check(summary):
    if settings().notify_url and (text := message(summary)):
        threading.Thread(target=send, args=(text,), daemon=True, name="notify").start()
