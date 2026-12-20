#!/usr/bin/env python3
"""Daily liveness canary for the console's push rail.

Every day this proves the whole rail still works end-to-end and makes a failure
loud (it exits non-zero so the timer that runs it can alert):

  1. ``GET /health`` — the console backend is up and has subscriptions.
  2. ``POST /api/canary`` — push an end-to-end-encrypted test notification to
     every subscribed device. VAPID signing, RFC 8291 encryption and the delivery
     path to the push service are all exercised; only whether the phone really
     displayed it is left to a person.

It runs against the local container (default ``http://127.0.0.1:4178``) and is
meant to be started by a systemd timer on the console host, from
``lo-console-canary.timer`` installed under ``/etc/systemd/system/``. Exit code 0
means the rail is healthy; a non-zero exit means something to page about.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request

BASE = os.environ.get("LO_CONSOLE_BASE", "http://127.0.0.1:4178")


def _get(path: str) -> dict:
    with urllib.request.urlopen(f"{BASE}{path}", timeout=15) as resp:
        return json.loads(resp.read() or b"{}")


def _post(path: str) -> dict:
    req = urllib.request.Request(f"{BASE}{path}", data=b"{}", method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read() or b"{}")


def main() -> int:
    health = _get("/health")
    if not health.get("ok"):
        print(f"CANARY FAIL: /health not ok -> {health}", flush=True)
        return 1
    devices = health.get("devices", [])
    if not devices:
        print("CANARY FAIL: no devices subscribed; nothing to canary", flush=True)
        return 1
    result = _post("/api/canary")
    if result.get("failed"):
        print(f"CANARY FAIL: push delivery failed -> {result['failed']}", flush=True)
        return 1
    print(
        f"CANARY OK: {len(result.get('sent', []))} device(s) received an "
        f"E2E-encrypted test push ({result.get('sent', [])})",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
