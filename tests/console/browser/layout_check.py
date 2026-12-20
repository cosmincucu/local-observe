#!/usr/bin/env python3
"""The layout check for the console: every view, on every class of screen, at every size change.

`display-targets.json` is the requirement this script reads: the views, the sample viewports of
each width class, and the size changes (a fold opening, a phone turning, a keyboard appearing, a
desktop window resized). Every view must work on every class of screen, and a change to the app is
not finished until this check passes and the receipt it writes is committed.

WHAT IT DOES

It serves the app's own shipped files (`local_observe/console/static/`) with the inbox and chat
markup injected exactly as `app.py` injects it (the two modules are imported from the tree, their
markup is never copied here), and canned JSON for the signed-in operator's routes. No request
leaves the loopback server, no sign-in is needed and nothing is stored. A driver page then loads
the app in an iframe at one size, brings the view up the way the operator does (it clicks the tab;
the canned session answers 401 for the sign-in view, the data routes answer 502 for the
unreachable view, the approval review comes from the `?service_job_plan=` link), measures the
rules with real geometry (`getBoundingClientRect`, `scrollWidth`, computed styles) and changes the
frame's size to measure again.

WHAT A PHONE CANNOT DO IS SAID OUT LOUD

* `env(safe-area-inset-*)` is 0 in a headless Chromium, so "nothing sits under the notch" cannot be
  measured here; it is reported as not measured, never as holding.
* Headless Chromium reports a fine pointer, so "44 px where the pointer is a finger" is measured by
  width: any frame narrower than 900 px is held to the finger sizes. The app's own rule gives
  compact controls only at 900 px and wider with a fine pointer, so the width is the proxy.
* One engine only. Safari on an iPhone or iPad and Firefox are checked by hand, as the
  display-targets requirement says.

USAGE

    python layout_check.py                       # every view, every size and change
    python layout_check.py --view chat --size 393x852 --shots out/
    python layout_check.py --json out/results.json

On a full pass with no `--view`/`--size` filter it rewrites `tests/console/browser/layout-receipt.json`,
which the receipt gate compares with the tree in CI (no browser there).

Exit codes: 0 every rule holds, 1 a view or a rule failed (or nothing could be measured), 3 no
browser to run the check with.
"""
from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import mimetypes
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
#: The tree the check reads. `--repo` moves it, which is how the self-test proves the rules
#: against a deliberately broken copy outside the tree being checked.
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
APP_DIR = os.path.join(REPO, "local_observe", "console")
STATIC_DIR = os.path.join(APP_DIR, "static")
TARGETS = os.path.join(REPO, "tests", "console", "browser", "display-targets.json")
RECEIPT = os.path.join(REPO, "tests", "console", "browser", "layout-receipt.json")

sys.path.insert(0, HERE)
import layout_receipt  # noqa: E402  (the digest code the gate shares)


def use_repo(root):
    """Point every input, and the receipt, at another copy of the tree."""
    global REPO, APP_DIR, STATIC_DIR, TARGETS, RECEIPT
    REPO = os.path.abspath(root)
    APP_DIR = os.path.join(REPO, "local_observe", "console")
    STATIC_DIR = os.path.join(APP_DIR, "static")
    TARGETS = os.path.join(REPO, "tests", "console", "browser", "display-targets.json")
    RECEIPT = os.path.join(REPO, "tests", "console", "browser", "layout-receipt.json")

#: The plan id the approval review link names. Thirty-two hex characters, the shape app.js checks.
PLAN_ID = "0123456789abcdef0123456789abcdef"
#: Where the check knows how to bring each view up. display-targets.json must use only these.
VIEWS = ("sign-in", "chat", "chat-scrolled-back", "chat-trace", "chat-live", "chat-live-open",
         "needs-you", "needs-you-empty", "running", "running-steps", "terminals", "terminal-open",
         "terminal-pair", "usage", "push", "layout-marking", "approval-review", "unreachable",
         "chat-moving", "needs-moving")
#: The views whose page changes while the reader scrolls: the canned answers grow on the driver's
#: word, and the place on the screen is measured before and after. They resize the window
#: themselves, so they run once per screen size and take no part in the transitions.
MOVING_VIEWS = ("chat-moving", "needs-moving")
#: The tab each view comes up from, as the operator presses it.
VIEW_TAB = {"sign-in": "needs", "chat": "chat", "chat-scrolled-back": "chat",
            "chat-trace": "chat", "chat-live": "chat", "chat-live-open": "chat",
            "needs-you": "needs", "needs-you-empty": "needs", "running": "running",
            "running-steps": "running", "terminals": "terminals",
            "terminal-open": "terminals", "terminal-pair": "terminals", "usage": "usage",
            "push": "push", "layout-marking": "push", "approval-review": "push", "unreachable": "needs",
            "chat-moving": "chat", "needs-moving": "needs"}
CHAT_VIEWS = ("chat", "chat-scrolled-back", "chat-trace", "chat-live", "chat-live-open",
              "chat-moving")
#: The canned mode each view is served with.
VIEW_MODE = {"sign-in": "sign-in", "chat": "chat", "chat-scrolled-back": "chat",
             "chat-trace": "chat-trace", "chat-live": "live", "chat-live-open": "live",
             "needs-you": "needs", "needs-you-empty": "needs-empty", "running": "running",
             "running-steps": "running-steps", "terminals": "terminals",
             "terminal-open": "terminals", "terminal-pair": "terminals", "usage": "usage",
             "push": "push", "layout-marking": "push", "approval-review": "approval", "unreachable": "unreachable",
             "chat-moving": "chat", "needs-moving": "needs-grow"}


# ── the browser ────────────────────────────────────────────────────────────────

BROWSER_NAMES = ("chrome", "chromium", "chromium-browser", "google-chrome")


def find_browser(explicit):
    """The first browser that exists: --browser, the one named in the environment, then the usual
    places."""
    candidates = []
    if explicit:
        candidates.append(explicit)
    from_env = os.environ.get("LO_CONSOLE_LAYOUT_BROWSER", "")
    if from_env:
        candidates.append(from_env)
    for name in BROWSER_NAMES:
        found = shutil.which(name)
        if found:
            candidates.append(found)
    candidates.append("C:/Program Files/Google/Chrome/Application/chrome.exe")
    candidates.append("C:/Program Files (x86)/Google/Chrome/Application/chrome.exe")
    candidates.extend(sorted(glob.glob("/opt/hermes/tools/chromium-*/chrome-linux64/chrome")))
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return os.path.abspath(candidate)
    return None


def browser_version(browser):
    """The browser's own version string, or 'unknown' when it will not say."""
    try:
        finished = subprocess.run([browser, "--version"], capture_output=True, text=True,
                                  timeout=60, stdin=subprocess.DEVNULL)
        said = (finished.stdout or finished.stderr or "").strip()
        if said:
            return said.splitlines()[0].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"


# ── the app's page, assembled exactly as app.py assembles it ───────────────────

def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    # The console's modules import each other by plain name, as in its image.
    if APP_DIR not in sys.path:
        sys.path.insert(0, APP_DIR)
    spec.loader.exec_module(module)
    return module


def build_page():
    """index.html with the inbox markup and then the chat head markup, as app.py sends it."""
    inbox = load_module(os.path.join(APP_DIR, "inbox.py"), "console_inbox")
    chat = load_module(os.path.join(APP_DIR, "chat.py"), "console_chat")
    with open(os.path.join(STATIC_DIR, "index.html"), encoding="utf-8") as handle:
        page = inbox.inject_index(handle.read())
    if chat.HEAD_ANCHOR not in page:
        raise SystemExit("layout-check: the inbox head markup chat follows is missing from the"
                         " assembled page, so the chat scripts were not added")
    page = page.replace(chat.HEAD_ANCHOR, chat.HEAD_ANCHOR + "\n  " + chat.HEAD_MARKUP, 1)
    return page.encode("utf-8")


def targets():
    with open(TARGETS, encoding="utf-8") as handle:
        return json.load(handle)


# ── canned data, shaped like the answers the app's own routes give ─────────────

THREAD_ID = "thr_main000000000000"
JOB_ID = "job_0000000000000001"


def chat_thread(now):
    return {"thread_id": THREAD_ID, "title": "Assistant", "agent_session_id": "session",
            "created": now - 86400, "updated": now}


def chat_messages(now):
    """A 25-message conversation: a long reply, a long unbroken value, a link, a stopped turn and
    the operator's last message still in progress."""
    long_reply = (
        "Here is what needs you, most urgent first.\n\n"
        "1. The night batch is waiting on which storage class the archive should use. "
        "It is blocking that session only, and the cheaper class takes twelve hours to restore.\n"
        "2. A local worker asks, optionally, whether to rename a helper while it is in the file.\n\n"
        "Nothing has failed. Two runs are working and seven have finished since this morning. "
        "The drift check reports no drifted files and the nightly backup read back clean. "
        "The path it read was "
        "/var/lib/local-observe/store/2026/11/20/backups/estate-nightly-20261120T031500Z.tar.zst")

    entries = []

    def add(author, text, status="posted", kind="text", link="", request_id="",
            detail=""):
        seq = len(entries) + 1
        entries.append({
            "message_id": "msg_%016x" % seq, "thread_id": THREAD_ID, "seq": seq,
            "author": author, "kind": kind, "text": text, "revision": 1, "reply_to": "",
            "client_message_id": "client-%08d" % seq, "status": status,
            "status_detail": detail, "job_id": "", "request_id": request_id, "link": link,
            "created": now - 4000 + seq * 120, "updated": now - 20, "change": seq})

    for turn in range(1, 13):
        add("owner", "Question %d: is the backup from last night complete, and what is"
                     " still running?" % turn, status="replied")
        if turn == 2:
            add("assistant", long_reply)
        elif turn == 4:
            add("inbox", "A question is waiting for you.\n"
                          "Which storage class should the archive use?",
                link="/?inbox=req_0000000000000001", request_id="req_0000000000000001")
        elif turn == 6:
            add("assistant", "Yes. The nightly backup finished at 03:51 and its read-back"
                          " passed. Nothing needs you.")
        elif turn == 9:
            # A delivery that is known to have stopped: the message carries "Send again",
            # and the line saying why it ended, in the harness's own words.
            add("owner", "Did that change land?", status="interrupted",
                detail="The run ended as failed: the model gateway refused the call")
        else:
            add("assistant", "Yes. Nothing needs you. The drift check is quiet and the backup"
                          " read back clean.")
    # A message that carries a picture and a file.
    entries[-3]["attachments"] = [
        {"attachment_id": "att_00000000000000a1", "name": "Screenshot 092214.png",
         "mime": "image/png", "size": 184320, "kind": "image"},
        {"attachment_id": "att_00000000000000a2",
         "name": "console-launcher-watcher-with-a-long-file-name.log",
         "mime": "text/plain", "size": 9216, "kind": "text"}]
    add("owner", "What needs me?", status="working")
    return entries


def chat_grown(now, grow):
    """The conversation after `grow` steps of the assistant working: one reply that gets longer at every
    step, the way a reply arrives, and from the third step a second message after it."""
    entries = chat_messages(now)
    if grow <= 0:
        return entries
    base = len(entries)

    def extra(offset, text, revision):
        seq = base + offset
        return {"message_id": "msg_%016x" % seq, "thread_id": THREAD_ID, "seq": seq,
                "author": "assistant", "kind": "text", "text": text, "revision": revision,
                "reply_to": "", "client_message_id": "client-%08d" % seq, "status": "posted",
                "status_detail": "", "job_id": "", "request_id": "", "link": "",
                "created": now - 30, "updated": now, "change": base + 10 * grow + offset}

    parts = ["Growing reply, part %d. The archive candidate read back clean and the drift check"
             " is quiet; the next step is the restore test on the staging copy." % step
             for step in range(1, grow + 1)]
    entries.append(extra(1, "\n\n".join(parts), grow))
    if grow >= 3:
        entries.append(extra(2, "Second message, sent at step 3. Nothing needs you.", 1))
    return entries


def chat_trace_messages(now):
    """The same conversation with the trace, reasoning and additions on: two finished turns that used tools (one with
    a failed call and published reasoning), an addition the assistant took and one it did not, and the
    last message being worked on with calls so far, which is when the page offers to add to
    the turn. The long values are the ones a strip has to hold without widening the page."""
    entries = chat_messages(now)
    owners = [entry for entry in entries if entry["author"] == "owner"]
    owners[-3]["trace"] = {"rev": 4, "tools": 3, "failed": 0, "reasoning": 0, "notes": 0,
                           "events": 6, "closed": True, "ended": True}
    owners[-2]["trace"] = {"rev": 9, "tools": 4, "failed": 1, "reasoning": 2, "notes": 1,
                           "events": 11, "dropped": 37, "gap": True, "closed": True,
                           "ended": True}
    owners[-1]["trace"] = {"rev": 5, "tools": 5, "failed": 1, "reasoning": 1, "notes": 0,
                           "events": 9}
    target = owners[-1]["message_id"]
    for status, detail, text in (
            ("added", "", "Also check whether the tape job ran, not only the nightly one."),
            ("not_added", "The assistant was not taking additions at that moment: the turn had ended, "
                          "or it was waiting for an answer. Nothing was added.",
             "And compare it with /var/lib/local-observe/store/2026/11/20/backups/"
             "estate-nightly-20261120T031500Z.tar.zst before you answer.")):
        seq = len(entries) + 1
        entries.append({
            "message_id": "msg_%016x" % seq, "thread_id": THREAD_ID, "seq": seq,
            "author": "owner", "kind": "steer", "text": text, "revision": 1,
            "reply_to": target, "client_message_id": "client-%08d" % seq, "status": status,
            "status_detail": detail, "job_id": "", "request_id": "", "link": "",
            "created": now - 60 + seq, "updated": now - 20, "change": seq})
    for entry in entries:
        entry.setdefault("trace", None)
    return entries


def chat_trace_detail(now, message_id):
    """One turn's calls as `Chat.trace` answers them: a long command, a failed call, a call
    still running, an unbroken path, reasoning, and every sentence about what is missing."""
    long_command = ("ssh -o BatchMode=yes operator@host-a 'journalctl -u estate-backup.service "
                    "--since \"2026-11-20 03:00\" --until \"2026-11-20 04:30\" --no-pager "
                    "| grep -E \"(read-back|sha256|FAILED)\" | tail -n 40'")
    items = [
        {"type": "reasoning", "at": now - 300, "cut": False,
         "text": "The operator asked what needs them. The inbox holds the open questions, so the "
                 "inbox summary comes first; the backup and the drift check are the two things "
                 "they usually ask about next, so both are read before answering."},
        {"type": "tool", "tool": "terminal", "call_id": "chatcmpl-tool-0000000000000001",
         "input": long_command, "input_cut": False, "at": now - 290, "state": "ok",
         "duration": 2.4, "result": "", "result_cut": False},
        {"type": "tool", "tool": "read_file", "call_id": "chatcmpl-tool-0000000000000002",
         "input": "/var/lib/local-observe/store/2026/11/20/backups/"
                  "estate-nightly-20261120T031500Z.tar.zst.sha256",
         "input_cut": True, "at": now - 280, "state": "failed", "duration": 0.3,
         "result": "No such file or directory", "result_cut": False},
        {"type": "steer", "at": now - 270},
        {"type": "note", "at": now - 265, "cut": False,
         "text": "The checksum file is not where the unit says. Looking for it by name."},
        {"type": "subagent", "phase": "start", "status": "", "at": now - 260,
         "text": "Find where the nightly backup writes its checksum"},
        {"type": "tool", "tool": "mcp_local_observe_query_logs",
         "call_id": "chatcmpl-tool-0000000000000003",
         "input": "service=estate-backup level>=warn since=6h", "input_cut": False,
         "at": now - 250, "state": "ok", "duration": 1.1, "result": "", "result_cut": False},
        {"type": "tool", "tool": "terminal", "call_id": "chatcmpl-tool-0000000000000004",
         "input": "sleep 30 && systemctl is-active estate-backup.timer", "input_cut": False,
         "at": now - 20, "state": "running", "duration": None, "result": "",
         "result_cut": False},
    ]
    summary = next((entry["trace"] for entry in chat_trace_messages(now)
                    if entry["message_id"] == message_id), None) or {}
    return {"message_id": message_id, "summary": summary, "items": items, "pruned": False,
            "limits": {"events": 400, "bytes": 512000, "text": 4000, "turns": 50},
            "features": {"trace": True, "reasoning": True, "steer": True},
            "checked_at": now}


#: A 1x1 PNG: the picture a canned message carries (the page draws it in a fixed box).
CANNED_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000d49444154789c6360000002000001e221bc330000000049454e44ae426082")


def chat_approval(now):
    """The assistant waiting on a command for the conversation's last message: a long command with
    a long unbroken path, which is what the card has to hold without widening the page."""
    last = chat_messages(now)[-1]
    return {"message_id": last["message_id"], "run_id": "run_" + "0" * 32,
            "request_id": "ad98840c9cd045f88b0275f4fd18286f",
            "command": ("ssh -o BatchMode=yes operator@host-b sudo -n /usr/local/bin/"
                        "console-launcher start --agent codex --repo project --title "
                        "'A fact about the Roman Empire' --model gpt-6-astra --minutes 10 "
                        "--prompt-file /tmp/console-question-0001-with-a-long-name.txt"),
            "description": "sudo with a privilege flag (stdin, askpass, shell or list)",
            "choices": ["once", "session", "always", "deny"], "since": now - 30}


def terminals_data(now):
    """Two terminals on the one destination, one with a long name and a long-running program."""
    return {"configured": True, "destinations": [{
        "name": "host-b", "reachable": True, "max": 12, "starts": ["shell", "claude", "codex"],
        "tty": "/api/service-jobs/terminals/host-b/tty/",
        "sessions": [
            {"name": "fixes", "start": "claude", "created": int(now) - 5400,
             "activity": int(now) - 40, "attached": True, "running": "claude"},
            {"name": "a-long-terminal-name-for-wrapping", "start": "shell",
             "created": int(now) - 90000, "activity": int(now) - 7300, "attached": False,
             "running": "python3"},
            # one row of each kind, and a kind this page has never heard of.
            {"name": "review", "start": "codex", "created": int(now) - 3000,
             "activity": int(now) - 900, "attached": False, "running": "codex"},
            {"name": "later", "start": "gemini", "created": int(now) - 2000,
             "activity": int(now) - 1900, "attached": False, "running": "node"}]}]}


def settings_data(now):
    """The Settings tab's read: two requirements, one of them long and switched
    off, the server's switches with a long name among them, and the assistant's two memory files."""
    long_text = ("When a command would change something on a host, say which host and what "
                 "changes before running it, and prefer the read-only form of the command when "
                 "one exists; never summarise an error, quote it.")
    return {
        "rev": 7, "prefs": {"mode": "system", "accent": "blue", "show_tools": True,
                            "show_reasoning": False},
        "choices": {"mode": ["system", "dark", "light"],
                    "accent": ["blue", "teal", "violet", "graphite"]},
        "terminal_order": ["host-b/fixes"],
        "requirements": [
            {"id": "rq_0123456789ab", "text": "Answer in British English; lead with the result.",
             "on": True, "created": now - 86400, "updated": now - 3600},
            {"id": "rq_ba9876543210", "text": long_text, "on": False,
             "created": now - 4000, "updated": now - 300}],
        "limits": {"requirements": 12, "chars": 280, "layout_notes": 80},
        "layout_notes": [
            {"id": "ln_0123456789ab", "verdict": "too_big", "view": "needs", "created": now - 500,
             "what": "Approve [button]", "where": "main > div.card > div.inbox-answers > button.inbox-answer",
             "size": "361 x 52 px", "screen": "393 x 852 px, touch", "other_what": "", "other_where": "",
             "text": "the answer buttons could lose a quarter of their height"},
            {"id": "ln_ba9876543210", "verdict": "move_before", "view": "running", "created": now - 200,
             "what": "Usage [button]", "where": "nav.inbox-tabs > button.inbox-tab", "size": "62 x 44 px",
             "screen": "393 x 852 px, touch", "other_what": "Settings [button]",
             "other_where": "nav.inbox-tabs > button.inbox-tab", "text": ""}],
        "history": [{"at": now - 300, "what": "switched off", "before": long_text,
                     "after": long_text},
                    {"at": now - 3600, "what": "changed", "before": "Answer in English.",
                     "after": "Answer in British English; lead with the result."}],
        "server": [
            {"name": "LO_CONSOLE_CHAT_ENABLED", "label": "Chat tab", "value": True,
             "where": "local_observe/console (.env on host-a, then recreate)"},
            {"name": "LO_CONSOLE_CHAT_REASONING_ENABLED", "label": "Chat: the model's thinking, per turn",
             "value": False, "where": "local_observe/console (.env on host-a, then recreate)"},
            {"name": "LO_CONSOLE_TERMINAL_HOSTS", "label": "Terminal destinations",
             "value": "host-b", "where": "local_observe/console (.env on host-a, then recreate)"},
            {"name": "RELAY_EVENTS / RELAY_STEER / RELAY_TRACE_DIR",
             "label": "The relay's own switches for the three Chat rows above (both sides must be on)",
             "value": "set on the relay",
             "where": "docker/host-a/ai-apps (.env on host-a, then recreate the relay)"}],
        "assistant": {"mounted": True, "files": [
            {"name": "USER.md", "label": "What the assistant keeps about you", "limit": 1375,
             "readable": True, "used": 1313, "cut": False,
             "text": "Prefers plain, direct English.\n" * 12},
            {"name": "MEMORY.md", "label": "What the assistant keeps as notes to itself",
             "limit": 4000, "readable": False}]}}


#: What stands in for the web terminal: a dark page that fills its frame, as ttyd's does.
TTY_PAGE = ("<!doctype html><html><body style='margin:0;background:#000;color:#9fef9f;"
            "font:14px monospace'><pre style='margin:8px'>operator@host-b:~/git/project$ </pre>"
            "</body></html>")


def usage_data(now):
    """A usage snapshot with every plan window the app names, one of them near its limit, every
    provider over two ranges and seven days (the last a part day). Each window carries the age of
    its own percentage, as `usage_snapshot.py` writes it: the page adds the file's age to it and
    says per window when its reading was taken. One provider publishes no API price, so its cost
    is unknown rather than zero."""
    def providers(scale):
        return [{"provider": "Claude", "yardstick_usd": 179.47 * scale, "share_percent": 47.8,
                 "own_list_usd": 188.03 * scale, "calls": 1114 * scale, "prompt_m": 518.9 * scale,
                 "output_m": 1.04 * scale},
                {"provider": "Codex", "yardstick_usd": 4.71 * scale, "share_percent": 1.3,
                 "own_list_usd": 15.71 * scale, "calls": 95 * scale, "prompt_m": 10.4 * scale,
                 "output_m": 0.03 * scale},
                {"provider": "Antigravity", "yardstick_usd": None, "share_percent": None,
                 "own_list_usd": None, "calls": 8 * scale, "prompt_m": 0.9 * scale,
                 "output_m": 0.02 * scale},
                {"provider": "Local", "yardstick_usd": 191.11 * scale, "share_percent": 50.9,
                 "own_list_usd": 191.11 * scale, "calls": 4034 * scale, "prompt_m": 420.1 * scale,
                 "output_m": 2.15 * scale}]
    days = [{"day": "2026-11-%02d" % (15 + n), "providers": providers(0.3 + 0.2 * ((n * 3) % 5))}
            for n in range(7)]
    return {"available": True, "age_s": 140, "stale": False, "usage": {
        "schema": 1, "generated_at": now - 140, "errors": [],
        "method": "API-equivalent cost on one yardstick for all providers. It is not a bill.",
        "yardstick": {"price_in": "3", "price_out": "15"},
        "plans": [
            {"vendor": "claude", "window": "five_hour", "label": "5 hours", "used_percent": 5,
             "age_s": 140, "resets_at": now + 9000, "plan": "MAX 5x"},
            {"vendor": "claude", "window": "seven_day", "label": "week", "used_percent": 48,
             "age_s": 140, "resets_at": now + 400000, "plan": "MAX 5x"},
            {"vendor": "claude", "window": "seven_day_fable", "label": "Fable",
             "used_percent": 94, "age_s": 140, "resets_at": now + 400000, "plan": "MAX 5x"},
            {"vendor": "codex", "window": "5h", "label": "5 hours", "used_percent": 28,
             "age_s": 140, "resets_at": now + 3000, "plan": "plus"},
            {"vendor": "codex", "window": "7d", "label": "week", "used_percent": 72,
             "age_s": 140, "resets_at": now + 300000, "plan": "plus"},
            {"vendor": "antigravity", "window": "weekly", "label": "gemini-weekly",
             "used_percent": 38, "age_s": 140, "resets_at": now + 259200,
             "plan": "Gemini Models"}],
        "ranges": [{"name": "last 24 hours", "providers": providers(1)},
                   {"name": "last 7 days", "providers": providers(3.6)}],
        "days": days}}


def frame_steady(results):
    """Add a `frame-steady` failure to every state whose header or tab bar is not where Chat's is.

    The operator switches tabs with the pointer on the tab bar: a header that is taller on one tab
    moves the bar under it. On a narrow or a short screen Chat gives rows to the conversation
    on purpose (the header's link line, the usage strip, the whole header), so the rule holds
    from 600 px wide and above 560 px tall, where no such trade is made.
    """
    opened = {}
    for entry in results:
        if entry.get("phase") != "opened" or entry.get("view") in ("sign-in", "unreachable",
                                                                    "approval-review"):
            continue
        info = entry.get("info") or {}
        if "tabs_top" not in info:
            continue
        opened.setdefault(entry["size"], {})[entry["view"]] = entry
    for size, views in opened.items():
        width, height = (int(part) for part in size.split("x"))
        base = views.get("chat")
        if base is None or width < 600 or height <= 560:
            continue
        want = (base["info"]["header_px"], base["info"]["tabs_top"])
        for entry in views.values():
            got = (entry["info"]["header_px"], entry["info"]["tabs_top"])
            if abs(got[0] - want[0]) > 1 or abs(got[1] - want[1]) > 1:
                entry["failures"].append({
                    "rule": "frame-steady", "element": "header + .inbox-tabs",
                    "detail": "header %d px and tabs at %d px here, %d px and %d px in Chat at "
                              "the same window size" % (got[0], got[1], want[0], want[1])})


def needs_data(now, empty):
    if empty:
        return {"requests": [], "total": 0, "truncated": False, "checked_at": now}
    job = {"job_id": JOB_ID, "title": "Night batch: three long-running tasks", "host": "host-c",
           "session": "", "card": "https://forge.console.example/example/project/issues/1726",
           "pr": "", "created": now - 9000,
           "progress": {"text": "Chat is switched on and three workers are folded.",
                        "at": now - 120}}

    def run(number, kind, state, title):
        ident = "run_%016x" % number
        return {"run_id": ident, "job_id": JOB_ID, "parent_run_id": None, "title": title,
                "agent_kind": kind, "host": "host-c", "launch_mode": "local", "state": state,
                "last_contact": now - 30, "state_at": now - 30, "created": now - 600,
                "accepts_answers": True, "view_only": False, "stale": False, "silent_for_s": 30,
                "outcome_unknown": False, "state_label": state}

    def request(number, run, text, answers, recommended, blocking=True):
        return {"request_id": "req_%016x" % number, "run_id": run["run_id"], "job_id": JOB_ID,
                "provider_request_id": "", "kind": "question", "text": text,
                "allowed_responses": answers, "recommendation": recommended,
                "recommendation_reason": "It is the one that has read back clean before.",
                "blocked": "Nothing; this session only waits.", "continues": "",
                "blocking": blocking, "revision": 1, "state": "open", "created": now - 130,
                "waited_s": 130, "answerable": True, "supersedes": None, "superseded_by": None,
                "job": job, "run": run}

    one = run(1, "claude", "waiting", "Claude Code, the session that asked first")
    two = run(2, "codex", "waiting", "Codex, reading the archive candidate")
    three = run(3, "pi", "working", "Local worker: the chat server")
    return {"requests": [
        request(1, one, "Which word shall this session report back? Nothing depends on it.",
                ["Red", "Green", "Blue"], "Green"),
        request(2, two, "Which storage class should the archive use? The cheaper one takes twelve"
                        " hours to restore, and the archive holds the whole estate history for"
                        " two years, so a restore in the middle of an incident would take the"
                        " afternoon.", ["Standard", "Infrequent access", "Archive tier",
                                        "Ask me later"], "Infrequent access"),
        request(3, three, "Optional: rename the helper while I am in this file?",
                ["Yes", "No"], "No", blocking=False),
    ], "total": 3, "truncated": False, "checked_at": now}


def needs_grown(now, grow):
    """Nine requests, enough to scroll on any screen, and what changes around a reader: at step 1
    a new request arrives above them, at step 2 one above is answered and another is reworded."""
    held = needs_data(now, False)
    first = held["requests"]
    rows = []
    for number in range(1, 10):
        entry = dict(first[(number - 1) % 3])
        entry["request_id"] = "req_%016x" % number
        entry["text"] = "Request %d. %s" % (number, entry["text"])
        rows.append(entry)
    if grow >= 2:
        rows = [entry for entry in rows if entry["request_id"] != "req_%016x" % 2]
        for entry in rows:
            if entry["request_id"] == "req_%016x" % 4:
                entry["revision"] = 2
                entry["text"] += (" Reworded at step 2: the session now also asks whether the"
                                  " restore test should run before or after the nightly backup,"
                                  " because both want the same staging copy.")
    if grow >= 1:
        fresh = dict(first[1])
        fresh["request_id"] = "req_%016x" % 0x77
        fresh["text"] = "Arrived at step 1. " + fresh["text"]
        rows.insert(0, fresh)
    return {"requests": rows, "total": len(rows), "truncated": False, "checked_at": now}


def running_data(now, empty):
    """The Running view: pinned runs, the live runs each with its own state, then history.

    A run is a card of its own, with its own newest step, its own numbers and one state word, so
    the measured page carries every state the view can show (working, waiting for you, no contact
    since, completed) and the controls that go with them (Watch, Pin, Unpin, Show the steps).
    """
    if empty:
        return {"jobs": [], "pinned": [], "pins": [],
                "active": {"jobs": 0, "total": 0, "limit": 200, "runs": 0,
                           "truncated": False},
                "finished": {"jobs": [], "more": False, "cursor": "", "limit": 25},
                "checked_at": now, "stale_after_s": 1800,
                "unconfirmed_after_s": 600}
    job = {"job_id": JOB_ID, "title": "Night batch: the console's layout check",
           "host": "host-c", "session": "session-0001",
           "card": "https://forge.console.example/example/project/issues/1894",
           "pr": "https://forge.console.example/example/project/pulls/1902",
           "created": now - 9000,
           "progress": {"text": "The receipt gate is green and the app is being measured.",
                        "at": now - 120}}

    def run(run_id, state, phase, kind, title, **over):
        card = {"run_id": run_id, "job_id": JOB_ID, "parent_run_id": None,
                "title": title, "agent_kind": kind, "host": "host-c",
                "launch_mode": "local", "state": state, "phase": phase,
                "last_contact": now - 30, "state_at": now - 30, "created": now - 900,
                "accepts_answers": True, "view_only": False,
                "stale": phase == "silent", "silent_for_s": 4200,
                "outcome_unknown": phase == "silent",
                "state_label": "outcome unknown" if phase == "silent" else state,
                "pinned": False, "milestone": None, "milestones_total": 0,
                "newest_step": None, "stats": {}, "question": None}
        card.update(over)
        return card

    working = run(LIVE_RUN_ID, "working", "working", "codex",
                  "Codex, the session running the batch", pinned=True, milestones_total=6,
                  milestone={"seq": 6, "at": now - 240, "event": "progress",
                             "text": "The estate backup read back clean at 03:51."},
                  stats={"elapsed_s": 620, "cost_usd": 0.47, "budget_usd": 5,
                         "minutes": 60, "model": "claude-sonnet-5", "effort": "xhigh"})
    waiting = run("run_%016x" % 12, "waiting", "waiting", "claude",
                  "Claude Code, the layout worker", milestones_total=2,
                  milestone={"seq": 2, "at": now - 420, "event": "waiting",
                             "text": "Waiting on the operator's answer."},
                  question={"request_id": "req_0123456789abcdef", "blocking": True},
                  newest_step={"seq": 9, "at": now - 120, "kind": "command",
                               "text": "python tests/console/browser/layout_check.py"})
    quiet = run("run_%016x" % 13, "working", "silent", "pi",
                "Local worker, the receipt gate")
    done = run("run_%016x" % 14, "completed", "completed", "codex",
               "Yesterday's receipt run", state_at=now - 86000, last_contact=now - 86000,
               milestones_total=3,
               milestone={"seq": 3, "at": now - 86100, "event": "completed",
                          "text": "All eleven views measured."})
    return {"jobs": [{"job": job, "runs": [working, waiting, quiet]}],
            "pinned": [dict(working, job=job)], "pins": [working["run_id"]],
            "active": {"jobs": 1, "total": 1, "limit": 200, "runs": 3,
                       "truncated": False},
            "finished": {"jobs": [{"job": dict(job, job_id="job_0011223344556677",
                                                 title="Yesterday's receipt run",
                                                 card="", pr=""),
                                   "runs": [done]}],
                         "more": True, "cursor": "1732123456789|job_0011223344556677",
                         "limit": 25},
            "checked_at": now, "stale_after_s": 1800, "unconfirmed_after_s": 600}


def stamp(seconds):
    """A time on the wire, in the shape the live routes use."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


#: The live run the two live views show, and the steps it has published.
LIVE_RUN_ID = "run_%016x" % 21
LIVE_LINES = (
    (1, "say", "Reading the runbook headings before renaming anything."),
    (2, "command", "rg -n '^#{1,3} ' docs/guide/chat.md docs/guide/inbox.md"),
    (3, "read", "docs/guide/chat.md"),
    (4, "edit", "docs/guide/chat.md: the Chat section now names the live view."),
    (5, "result", "14 headings found, 6 renamed, nothing else touched."),
    (6, "note", "The estate backup read back clean at 03:51, so the runbook can cite it."),
)
LIVE_STATS = {"elapsed_s": 620, "cost_usd": 0.47, "budget_usd": 5, "minutes": 60,
              "model": "claude-sonnet-5", "effort": "xhigh", "turns": 9}


def live_data(now, live):
    """The live list: one session publishing steps, or nothing at all."""
    if not live:
        return {"runs": [], "checked_at": now, "keep_after_s": 120}
    return {"runs": [{
        "run_id": LIVE_RUN_ID, "job_id": JOB_ID,
        "title": "Claude Code, tidying the runbook headings", "agent_kind": "claude",
        "state": "running", "started_at": stamp(now - 620),
        "last_activity_at": stamp(now - 8), "ended_at": None,
        "last_seq": len(LIVE_LINES), "stats": LIVE_STATS,
    }], "checked_at": now, "keep_after_s": 120}


def run_activity_data(now, run_id, after):
    """The steps of that run, and its figures, from the cursor asked for."""
    lines = [{"seq": seq, "at": stamp(now - (len(LIVE_LINES) - seq + 1) * 40),
              "kind": kind, "text": text}
             for seq, kind, text in LIVE_LINES if seq > after]
    return {"run_id": run_id, "state": "running", "stats": LIVE_STATS,
            "lines": lines, "last_seq": len(LIVE_LINES)}


def review_data(now):
    """A service-job review shaped like the answer the app's own review route gives."""
    return {
        "plan_id": PLAN_ID,
        "status": "pending",
        "delivery": "delivered",
        "requester": "assistant-tool-server",
        "recommendation": "Restart the app now; nothing else is using it.",
        "supersedes": None,
        "change_note": None,
        "approver": None,
        "decidable": True,
        "plan": {
            "summary": "Restart the media container on host-a",
            "service": "media",
            "operation": "restart",
            "method": "POST",
            "path": "/api/v1/containers/media/restart",
            "body": {"reason": "the library scan stopped answering"},
            "reason": "The nightly scan has not answered since 02:40 and the app is still up.",
            "asked_by": "codex, the session watching the media library",
            "observed": {
                "before": {"state": "running", "uptime_s": 86400, "scan": "stalled"},
                "after": {"state": "running", "uptime_s": 0, "scan": "restarted"},
                "read_at": "2026-11-20T10:00:00Z",
                "undo": "Nothing to undo: the container comes back with the same config.",
            },
        },
    }


# ── the loopback server: the app's files, canned operator routes ──────────────

class Canned(BaseHTTPRequestHandler):
    server_version = "layout-check"

    def log_message(self, *args):  # the check prints its own verdict; Chrome's noise stays out
        pass

    # -- answers ---------------------------------------------------------------
    def _send(self, status, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _file(self, relative):
        base = os.path.abspath(STATIC_DIR)
        full = os.path.abspath(os.path.join(base, relative))
        if not full.startswith(base + os.sep) or not os.path.isfile(full):
            return False
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        with open(full, "rb") as handle:
            self._send(200, handle.read(), ctype)
        return True

    def do_POST(self):
        path = urlparse(self.path).path
        if path in ("/api/service-jobs/logout", "/api/service-jobs/inbox/logout"):
            self._send(200, {"signed_out": True})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self._send(404, {"error": "no_such_route"})

    def do_GET(self):
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        if path == "/driver.html":
            self._send(200, DRIVER_PAGE, "text/html; charset=utf-8")
            return
        if path == "/hc/grow":
            # The driver's word that the canned answers move on: see MOVING_VIEWS.
            self.server.grow = int((query.get("n") or ["0"])[0] or 0)
            self._send(200, {"grow": self.server.grow})
            return
        if path == "/hc/tasks":
            self._send(200, json.dumps(self.server.tasks))
            return
        if path in ("/", "/index.html"):
            self._send(200, self.server.page, "text/html; charset=utf-8")
            return
        if path.startswith("/api/"):
            self._api(path, query)
            return
        if self._file(path.lstrip("/")):
            return
        self._send(404, {"error": "not_found"})

    # -- the operator routes, canned ------------------------------------------
    def _api(self, path, query):
        mode = self.server.mode
        now = time.time()
        if mode == "sign-in":
            self._send(401, {"error": "unauthorised", "detail": "Sign in as the operator."})
            return
        if mode == "unreachable":
            self._send(502, "<!doctype html><title>502 Bad Gateway</title>"
                            "<h1>502 Bad Gateway</h1><p>The gateway did not reach the app.</p>",
                       "text/html; charset=utf-8")
            return
        if path == "/api/service-jobs/session":
            self._send(200, {"identity": "owner-operator", "signed_in": True, "enabled": True})
            return
        if re.fullmatch(r"/api/service-jobs/review/[0-9a-f]{32}", path):
            self._send(200, review_data(now))
            return
        if path == "/api/service-jobs/chat/threads":
            self._send(200, {"threads": [chat_thread(now)], "checked_at": now})
            return
        thread_messages = re.fullmatch(r"/api/service-jobs/chat/threads/[^/]+/messages", path)
        if thread_messages:
            after = int((query.get("after") or ["0"])[0] or 0)
            traced = mode == "chat-trace"
            held = (chat_trace_messages(now) if traced
                    else chat_grown(now, getattr(self.server, "grow", 0)))
            messages = [entry for entry in held if entry["change"] > after]
            highest = messages[-1]["change"] if messages else after
            answer = {"thread": chat_thread(now), "messages": messages,
                      "cursor": highest, "more": False, "assistant": "ok",
                      "approval": None if traced else chat_approval(now), "checked_at": now}
            if traced:
                # All three optional Chat features on, and no approval pending: the assistant
                # is working, which is when the page offers to add to the turn.
                answer["features"] = {"trace": True, "reasoning": True, "steer": True}
            self._send(200, answer)
            return
        trace = re.fullmatch(r"/api/service-jobs/chat/messages/([^/]+)/trace", path)
        if trace:
            self._send(200, chat_trace_detail(now, trace.group(1)))
            return
        if re.fullmatch(r"/api/service-jobs/chat/attachments/att_[0-9a-f]{16}", path):
            self._send(200, CANNED_PNG, "image/png")
            return
        single_message = re.fullmatch(r"/api/service-jobs/chat/messages/([^/]+)", path)
        if single_message:
            wanted = single_message.group(1)
            for entry in chat_messages(now):
                if entry["message_id"] == wanted:
                    self._send(200, {"message": entry, "thread": chat_thread(now)})
                    return
            self._send(404, {"error": "no_such_message"})
            return
        if path == "/api/service-jobs/inbox/needs":
            if mode == "needs-grow":
                self._send(200, needs_grown(now, getattr(self.server, "grow", 0)))
                return
            self._send(200, needs_data(now, mode == "needs-empty"))
            return
        if path == "/api/service-jobs/inbox/running":
            self._send(200, running_data(now, mode not in ("running", "running-steps", "chat", "chat-trace")))
            return
        if path == "/api/service-jobs/inbox/usage":
            self._send(200, usage_data(now))
            return
        if path == "/api/service-jobs/terminals":
            self._send(200, terminals_data(now))
            return
        if path == "/api/service-jobs/settings":
            self._send(200, settings_data(now))
            return
        if path == "/api/service-jobs/settings/prefs":
            self._send(200, {"rev": 7, "prefs": settings_data(now)["prefs"]})
            return
        if path.startswith("/api/service-jobs/terminals/host-b/tty/"):
            self._send(200, TTY_PAGE, "text/html; charset=utf-8")
            return
        if path == "/api/service-jobs/inbox/live":
            self._send(200, live_data(now, mode in ("live", "running", "running-steps")))
            return
        run_milestones = re.fullmatch(r"/api/service-jobs/inbox/runs/([^/]+)/milestones", path)
        if run_milestones:
            wanted = run_milestones.group(1)
            steps = [{"seq": seq, "at": now - (len(LIVE_LINES) - seq + 1) * 40,
                      "event": "progress", "text": text}
                     for seq, _kind, text in LIVE_LINES]
            self._send(200, {"run_id": wanted, "state": "working",
                             "milestones": steps, "last_seq": len(steps), "kept": 200})
            return
        live_activity = re.fullmatch(r"/api/service-jobs/inbox/runs/([^/]+)/activity", path)
        if live_activity:
            wanted = live_activity.group(1)
            after = int((query.get("after") or ["0"])[0] or 0)
            if wanted != LIVE_RUN_ID:
                self._send(404, {"error": "unknown_run", "detail": "No such run."})
                return
            self._send(200, run_activity_data(now, wanted, after))
            return
        single_request = re.fullmatch(r"/api/service-jobs/inbox/requests/([^/]+)", path)
        if single_request:
            wanted = single_request.group(1)
            for entry in needs_data(now, False)["requests"]:
                if entry["request_id"] == wanted:
                    self._send(200, {"request": entry})
                    return
            self._send(404, {"error": "no_such_request"})
            return
        self._send(404, {"error": "no_such_route"})


# ── the driver page: load, bring the view up, measure, change the size ────────

DRIVER_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Console layout check</title>
<style>
  html, body { margin: 0; background: #333; color: #fff; font: 12px sans-serif; }
  #out { position: fixed; left: 6px; bottom: 6px; max-width: calc(100% - 12px);
         white-space: pre-wrap; word-break: break-all; font-size: 10px; }
  #out[hidden] { display: none; }
  #host { display: block; }
  iframe { border: 0; display: block; background: #10131a; }
</style></head>
<body>
<div id="host"></div><pre id="out">pending</pre>
<script>
(function () {
  'use strict';
  var params = new URLSearchParams(location.search);
  var PLAN = params.get('plan') || '';
  var SHOT = params.get('shot') === '1';
  var TAB_OF = {
    'sign-in': 'needs', 'chat': 'chat', 'chat-scrolled-back': 'chat', 'chat-live': 'chat',
    'chat-trace': 'chat',
    'chat-live-open': 'chat', 'needs-you': 'needs', 'needs-you-empty': 'needs',
    'running': 'running', 'running-steps': 'running', 'terminals': 'terminals',
    'terminal-open': 'terminals', 'terminal-pair': 'terminals', 'usage': 'usage',
    'push': 'push', 'layout-marking': 'push',
    'approval-review': 'push', 'unreachable': 'needs',
    'chat-moving': 'chat', 'needs-moving': 'needs'
  };
  var CHAT = { 'chat': true, 'chat-scrolled-back': true, 'chat-live': true,
    'chat-live-open': true, 'chat-trace': true, 'chat-moving': true };
  var TEXTLIKE = {
    text: true, search: true, email: true, url: true, password: true, number: true, tel: true
  };
  var sleep = function (ms) { return new Promise(function (resolve) { setTimeout(resolve, ms); }); };
  var round = function (value) { return Math.round(Number(value) * 10) / 10; };

  function urlOf(view) {
    if (view === 'chat' || view === 'chat-scrolled-back') return '/?hc=chat';
    if (view === 'chat-trace') return '/?hc=chat-trace';
    if (view === 'chat-moving') return '/?hc=chat-moving';
    if (view === 'needs-moving') return '/?hc=needs-moving';
    if (view === 'sign-in') return '/?hc=sign-in';
    if (view === 'needs-you') return '/?hc=needs';
    if (view === 'needs-you-empty') return '/?hc=needs-empty';
    if (view === 'running') return '/?hc=running';
    if (view === 'running-steps') return '/?hc=running-steps';
    if (view === 'usage') return '/?hc=usage';
    if (view === 'terminals' || view === 'terminal-open' || view === 'terminal-pair') {
      return '/?hc=terminals';
    }
    if (view === 'push' || view === 'layout-marking') return '/?hc=push';
    if (view === 'unreachable') return '/?hc=unreachable';
    if (view === 'approval-review') return '/?hc=approval&service_job_plan=' + PLAN;
    return '/';
  }

  function describe(el) {
    if (!el) return '(none)';
    var text = el.tagName.toLowerCase();
    if (el.id) text += '#' + el.id;
    var cls = typeof el.className === 'string'
      ? el.className.trim().split(/\\s+/).filter(Boolean).slice(0, 3) : [];
    if (cls.length) text += '.' + cls.join('.');
    return text;
  }

  function visible(el) {
    if (!el || !el.getBoundingClientRect) return false;
    var style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden') return false;
    if (Number(style.opacity) === 0) return false;
    var rect = el.getBoundingClientRect();
    return rect.width > 0.5 && rect.height > 0.5;
  }

  function atEnd(list) {
    return list.scrollTop + list.clientHeight >= list.scrollHeight - 2;
  }

  function selectedTab(doc, name) {
    var tab = doc.querySelector('.inbox-tab[data-inbox-view="' + name + '"]');
    return Boolean(tab && tab.getAttribute('aria-selected') === 'true');
  }

  var READY = {
    'sign-in': function (doc) {
      var form = doc.getElementById('inbox-signin');
      return Boolean(form && !form.hidden);
    },
    'needs-you': function (doc) {
      var list = doc.getElementById('inbox-needs-list');
      return Boolean(list && list.children.length >= 3);
    },
    'needs-you-empty': function (doc) {
      var state = doc.getElementById('inbox-needs-state');
      return Boolean(state && /^Nothing is waiting/.test(state.textContent || ''));
    },
    'running': function (doc) {
      var list = doc.getElementById('inbox-running-list');
      return Boolean(list && list.children.length >= 1);
    },
    'running-steps': function (doc) {
      var card = doc.querySelector('.inbox-run-card .inbox-run-steps');
      return Boolean(card && !card.hidden
        && card.querySelectorAll('.inbox-step').length >= 2);
    },
    'terminals': function (doc) {
      return doc.querySelectorAll('#inbox-term-list .inbox-term-row').length >= 2;
    },
    'terminal-open': function (doc) {
      // The operator's press: open the first terminal, then wait for its frame.
      var open = doc.getElementById('inbox-term-open');
      if (open && !open.hidden) {
        var frame = doc.getElementById('inbox-term-frame');
        return Boolean(frame && frame.getAttribute('src')
          && frame.getBoundingClientRect().height > 100);
      }
      var press = doc.querySelector('#inbox-term-list .inbox-term-row .inbox-primary');
      if (press) press.click();
      return false;
    },
    'terminal-pair': function (doc) {
      // The operator's two presses: open the first terminal, then choose the other one in the
      // bar's picker. A window that is not wide does not offer the picker, and the view is
      // then the one open terminal.
      var open = doc.getElementById('inbox-term-open');
      if (!open || open.hidden) {
        var press = doc.querySelector('#inbox-term-list .inbox-term-row .inbox-primary');
        if (press) press.click();
        return false;
      }
      var frame = doc.getElementById('inbox-term-frame');
      if (!(frame && frame.getAttribute('src') && frame.getBoundingClientRect().height > 100)) {
        return false;
      }
      // The window's width decides, not what the page happens to show: a picker drawn on a
      // narrow window is the defect the wide-only rule exists to report.
      var pick = doc.getElementById('inbox-term-side-pick');
      if (!pick || pick.hidden || doc.defaultView.innerWidth < 1200) return true;
      var side = doc.getElementById('inbox-term-frame-side');
      if (side && side.getAttribute('src') && side.getBoundingClientRect().height > 100) {
        return true;
      }
      if (!pick.value && pick.options.length > 1) {
        pick.value = pick.options[1].value;
        pick.dispatchEvent(new doc.defaultView.Event('change'));
      }
      return false;
    },
    'usage': function (doc) {
      return Boolean(doc.querySelectorAll('#inbox-usage-plans .inbox-usage-row').length >= 5
        && doc.querySelector('#inbox-usage-compare .inbox-usage-days'));
    },
    'unreachable': function (doc) {
      return Boolean(doc.querySelector('#inbox-needs-state .inbox-unreachable-said'));
    },
    'chat': function (doc) {
      var list = doc.getElementById('chat-messages');
      return Boolean(list && list.children.length >= 20 && atEnd(list)
        && doc.body.classList.contains('chat-active'));
    },
    'chat-trace': function (doc) {
      // Both switches on, the newest turn's calls listed with one of them opened, its
      // reasoning opened, and the row that adds to the turn showing: everything those features
      // can put on the screen at once.
      var list = doc.getElementById('chat-messages');
      var row = doc.getElementById('chat-steer-row');
      return Boolean(list && atEnd(list) && doc.body.classList.contains('chat-active')
        && doc.querySelectorAll('.chat-trace').length >= 3
        && doc.querySelector('.chat-trace-call-detail')
        && doc.querySelector('.chat-trace-reasoning')
        && doc.querySelector('.chat-is-steer')
        && row && !row.hidden);
    },
    'chat-live': function (doc) {
      var list = doc.getElementById('chat-messages');
      var pane = doc.getElementById('chat-live');
      var steps = doc.getElementById('chat-live-lines');
      return Boolean(list && list.children.length >= 20 && atEnd(list) && pane
        && !pane.hidden && steps && steps.querySelectorAll('.chat-live-line').length >= 6);
    },
    'chat-live-open': function (doc) {
      var steps = doc.getElementById('chat-live-lines');
      if (!steps || steps.querySelectorAll('.chat-live-line').length < 6) return false;
      return window.getComputedStyle(steps).display !== 'none' && steps.clientHeight > 24;
    },
    'chat-scrolled-back': function (doc) {
      var list = doc.getElementById('chat-messages');
      return Boolean(list && list.children.length >= 20 && atEnd(list)
        && doc.body.classList.contains('chat-active'));
    },
    'chat-moving': function (doc) {
      var list = doc.getElementById('chat-messages');
      return Boolean(list && list.children.length >= 20 && atEnd(list)
        && doc.body.classList.contains('chat-active'));
    },
    'needs-moving': function (doc) {
      var list = doc.getElementById('inbox-needs-list');
      return Boolean(list && list.querySelectorAll('[data-request-id]').length >= 9);
    },
    'push': function (doc) {
      var card = doc.getElementById('approval-card');
      return Boolean(card && !card.hidden && selectedTab(doc, 'push'));
    },
    'layout-marking': function (doc) {
      // Layout review: marking is on, one thing is picked and its sheet is open.
      return Boolean(doc.querySelector('.review-bar') && doc.querySelector('.review-sheet')
        && doc.querySelector('.review-picked'));
    },
    'approval-review': function (doc) {
      var controls = doc.getElementById('approval-controls');
      var rows = doc.getElementById('approval-rows');
      var plan = doc.getElementById('approval-plan');
      var said = Boolean(rows && !rows.hidden && rows.children.length)
        || Boolean(plan && !plan.hidden && (plan.textContent || '').length > 40);
      return Boolean(controls && !controls.hidden && said);
    }
  };

  async function waitReady(frame, view, timeoutMs) {
    var check = READY[view] || READY['needs-you'];
    var waited = 0;
    while (waited < timeoutMs) {
      try {
        if (check(frame.contentDocument)) return true;
      } catch (error) { /* the document is being replaced; poll again */ }
      await sleep(100);
      waited += 100;
    }
    return false;
  }

  async function waitTab(frame, view, timeoutMs) {
    var waited = 0;
    while (waited < timeoutMs) {
      try {
        if (frame.contentDocument.querySelector(
            '.inbox-tab[data-inbox-view="' + TAB_OF[view] + '"]')) return true;
      } catch (error) { /* the document is being replaced; poll again */ }
      await sleep(100);
      waited += 100;
    }
    return false;
  }

  async function open(view, width, height) {
    if (view === 'chat-moving' || view === 'needs-moving') await grow(0);
    var host = document.getElementById('host');
    host.textContent = '';
    var frame = document.createElement('iframe');
    frame.width = width;
    frame.height = height;
    frame.src = urlOf(view);
    host.appendChild(frame);
    await new Promise(function (resolve) { frame.onload = resolve; });
    // The scripts have run once their tab exists; the view itself comes up on the tab press.
    if (!(await waitTab(frame, view, 4000))) return { frame: frame, ready: false };
    var tab = frame.contentDocument.querySelector(
      '.inbox-tab[data-inbox-view="' + TAB_OF[view] + '"]');
    tab.click();
    // The open-sheet view is the same Chat tab with the strip's one control pressed, as the
    // owner presses it. On a wide screen that control is not offered and the steps are always
    // shown, so pressing it changes nothing there and the readiness check below is the same.
    if (view === 'chat-live-open') {
      // The sheet is opened on a pane that is already showing its run, as the operator does:
      // pressing the control before the steps arrive would open a strip with nothing in it.
      if (!(await waitReady(frame, 'chat-live', 12000))) return { frame: frame, ready: false };
      try {
        frame.contentDocument.getElementById('chat-live-toggle').click();
      } catch (error) { /* the toggle is gone: the readiness check below says so */ }
    }
    if (view === 'chat-trace') {
      // The operator's own presses, in order: the two switches, the newest turn's line of
      // calls, one call of it, and its reasoning. Each waits for what it presses to exist.
      if (!(await waitReady(frame, 'chat', 12000))) return { frame: frame, ready: false };
      var pressed = async function (find) {
        for (var waited = 0; waited < 6000; waited += 100) {
          var found = null;
          try { found = find(frame.contentDocument); } catch (error) { found = null; }
          if (found) { found.click(); return true; }
          await sleep(100);
        }
        return false;
      };
      var last = function (doc, selector) {
        var strips = doc.querySelectorAll('.chat-trace');
        var strip = strips.length ? strips[strips.length - 1] : null;
        var found = strip ? strip.querySelectorAll(selector) : [];
        return found.length ? found : null;
      };
      await pressed(function (doc) {
        var el = doc.getElementById('chat-show-tools');
        return el && !el.hidden && el.getAttribute('aria-pressed') !== 'true' ? el
          : (el && el.getAttribute('aria-pressed') === 'true' ? { click: function () {} } : null);
      });
      await pressed(function (doc) {
        var el = doc.getElementById('chat-show-reasoning');
        return el && !el.hidden && el.getAttribute('aria-pressed') !== 'true' ? el
          : (el && el.getAttribute('aria-pressed') === 'true' ? { click: function () {} } : null);
      });
      await pressed(function (doc) {
        var lines = last(doc, '.chat-trace-line');
        return lines && lines[0].getAttribute('aria-expanded') !== 'true' ? lines[0] : null;
      });
      await pressed(function (doc) {
        var calls = last(doc, '.chat-trace-call-line');
        return calls ? calls[0] : null;
      });
      await pressed(function (doc) {
        var lines = last(doc, '.chat-trace-line');
        return lines && lines.length > 1 ? lines[1] : null;
      });
    }
    if (view === 'layout-marking') {
      // Settings, Start marking, then a tap on one of the appearance choices: the bar at the
      // bottom and the sheet at the top are on screen together, which is the crowded state.
      if (!(await waitReady(frame, 'push', 12000))) return { frame: frame, ready: false };
      try {
        var doc = frame.contentDocument;
        var start = null;
        for (var tries = 0; tries < 40 && !start; tries += 1) {
          start = doc.querySelector('#settings-review-body button');
          if (!start) await sleep(150);
        }
        start.click();
        doc.querySelector('#settings-look-body .settings-option').click();
      } catch (error) { /* the control is gone: the readiness check below says so */ }
    }
    if (view === 'running-steps') {
      // The same card with its own milestones open, pressed the way the operator presses it.
      if (!(await waitReady(frame, 'running', 12000))) return { frame: frame, ready: false };
      try {
        frame.contentDocument.querySelector('.inbox-run-card .inbox-expand').click();
      } catch (error) { /* the control is gone: the readiness check below says so */ }
    }
    if (!(await waitReady(frame, view, 12000))) return { frame: frame, ready: false };
    await sleep(450);
    return { frame: frame, ready: true };
  }

  async function scrollBack(frame) {
    // A finger or a wheel does not jump: it scrolls in steps, so the page sees several scroll
    // events. Doing the same is the closest a driver can come to the operator's own scrolling.
    var doc = frame.contentDocument;
    var list = doc.getElementById('chat-messages');
    var from = list.scrollTop;
    var steps = 6;
    for (var step = 1; step <= steps; step += 1) {
      list.scrollTop = Math.max(0, Math.round(from * (steps - step) / steps));
      await sleep(120);
    }
    list.scrollTop = 0;
    list.dispatchEvent(new Event('scroll'));
    await sleep(700);
  }

  async function measure(frame, view, phase) {
    var doc = frame.contentDocument;
    var win = frame.contentWindow;
    var root = doc.documentElement;
    // The layout width excludes a classic scrollbar; the media-query width (innerWidth) includes
    // it, and the app's own 900 px rule is a media query, so the two are used for what each means.
    var width = root.clientWidth;
    var height = win.innerHeight;
    var out = {
      view: view, phase: phase, size: win.innerWidth + 'x' + win.innerHeight,
      failures: [], info: {}
    };
    function fail(rule, el, detail) {
      out.failures.push({ rule: rule, element: describe(el), detail: detail });
    }
    function edge(rule, items, note) {
      var shown = items.slice(0, 3);
      for (var i = 0; i < shown.length; i += 1) fail(rule, shown[i].el, shown[i].detail);
      if (items.length > shown.length) {
        fail(rule, null, (items.length - shown.length) + ' more element(s), first 3 shown');
      }
    }

    // 1. The page never scrolls sideways.
    if (root.scrollWidth > width + 1) {
      fail('no-sideways-scroll', root,
        'scrollWidth ' + root.scrollWidth + ' > layout width ' + width);
    }

    // 1a. The frame every tab shares: how tall the header is and where the tab bar starts.
    // Compared ACROSS views in Python (`frame_steady`), because one view cannot know it.
    var frameHeader = doc.querySelector('body > header');
    var frameTab = doc.querySelector('.inbox-tab');
    out.info.header_px = frameHeader ? Math.round(frameHeader.getBoundingClientRect().height) : 0;
    out.info.tabs_top = frameTab
      ? Math.round(frameTab.getBoundingClientRect().top + (win.scrollY || 0)) : -1;
    // 1b. The page uses the window it has: from 840 px wide the
    // content area is the window less its side padding, the view's card spans it, and the
    // lists lay their cards in more than one column once two of them fit.
    if (win.innerWidth >= 840) {
      // In a wide and short window the tabs are a column at the side: the room
      // the content has is the window less that column.
      var sideTabs = doc.querySelector('.inbox-tabs');
      var sideRect = sideTabs ? sideTabs.getBoundingClientRect() : null;
      var roomy = width;
      if (sideRect && win.innerHeight <= 480 && sideRect.height > sideRect.width
          && window.getComputedStyle(sideTabs).position === 'fixed') {
        roomy = width - sideRect.width;
      }
      var mainEl = doc.querySelector('main');
      if (mainEl) {
        var mainRect = mainEl.getBoundingClientRect();
        out.info.main_width = Math.round(mainRect.width);
        if (mainRect.width < roomy * 0.9) {
          fail('uses-the-width', mainEl,
            'the content area is ' + round(mainRect.width) + ' px of ' + roomy + ' px available in a '
            + width + ' px window');
        }
      }
      var shownCard = doc.querySelector('.inbox-view:not([hidden]) > .card:not([hidden])');
      if (shownCard && shownCard.getBoundingClientRect().width > 0
          && shownCard.getBoundingClientRect().width < roomy * 0.85) {
        fail('uses-the-width', shownCard,
          "the view's card is " + round(shownCard.getBoundingClientRect().width)
          + ' px of ' + roomy + ' px available in a ' + width + ' px window');
      }
      var grids = [['inbox-running-list', '.inbox-run-card'], ['inbox-needs-list', '.inbox-item']];
      for (var g = 0; g < grids.length; g += 1) {
        var grid = doc.getElementById(grids[g][0]);
        if (!grid || grid.getBoundingClientRect().width === 0) continue;
        var cells = grid.querySelectorAll(grids[g][1]);
        var lefts = {};
        var widest = 0;
        var neighbours = false;
        for (var c = 0; c < cells.length; c += 1) {
          var cellRect = cells[c].getBoundingClientRect();
          if (cellRect.width === 0) continue;
          lefts[Math.round(cellRect.left)] = 1;
          if (c > 0) neighbours = true;
          widest = Math.max(widest, cellRect.width);
        }
        var columns = Object.keys(lefts).length;
        out.info[grids[g][0] + '_columns'] = columns;
        // Two cards must not stand in one column once the window is 1200 px wide.
        if (neighbours && columns < 2 && win.innerWidth >= 1200) {
          fail('uses-the-width', grid,
            cells.length + ' cards stand in one column of ' + round(widest) + ' px in a '
            + width + ' px window');
        }
      }
    }

    // 2. No visible element is past the screen or past its card.
    var SKIP = { HTML: 1, HEAD: 1, BODY: 1, SCRIPT: 1, STYLE: 1, LINK: 1, META: 1, TITLE: 1,
                 BASE: 1, NOSCRIPT: 1 };
    var past = [];
    var seen = {};
    var all = doc.body.querySelectorAll('*');
    for (var index = 0; index < all.length; index += 1) {
      var el = all[index];
      if (SKIP[el.tagName] || !visible(el)) continue;
      var rect = el.getBoundingClientRect();
      var detail = '';
      if (rect.right > width + 1) {
        detail = 'right edge ' + round(rect.right) + ' past the layout width ' + width;
      }
      var card = el.closest ? el.closest('.card') : null;
      if (card && card !== el) {
        var cardRect = card.getBoundingClientRect();
        if (rect.right > cardRect.right + 1) {
          detail = (detail ? detail + '; ' : '')
            + 'right edge ' + round(rect.right) + ' past its card ' + describe(card)
            + ' at ' + round(cardRect.right);
        }
      }
      if (!detail) continue;
      var key = describe(el) + '|' + detail;
      if (seen[key]) continue;
      seen[key] = 1;
      past.push({ el: el, detail: detail });
    }
    edge('inside-screen', past);

    // 3. The tabs: present, in view, on one row, and still so at the bottom of the page.
    function tabRects() {
      var tabs = doc.querySelectorAll('.inbox-tabs .inbox-tab');
      var boxes = [];
      for (var i = 0; i < tabs.length; i += 1) boxes.push({ el: tabs[i], rect: tabs[i].getBoundingClientRect() });
      return boxes;
    }
    function tabProblems() {
      var boxes = tabRects();
      out.info.tabs = boxes.length;
      if (boxes.length < 4) {
        fail('tabs-present', doc.querySelector('.inbox-tabs'),
          boxes.length + ' tabs, expected Chat, Needs you, Running and Settings');
        return;
      }
      var tops = boxes.map(function (entry) { return entry.rect.top; });
      var lefts = boxes.map(function (entry) { return entry.rect.left; });
      var oneRow = Math.max.apply(null, tops) - Math.min.apply(null, tops) <= 1;
      var oneColumn = Math.max.apply(null, lefts) - Math.min.apply(null, lefts) <= 1;
      // A wide and short window stands the tabs in one column at the side, so
      // the height goes to the view; everywhere else they are one row. Never anything between.
      var sideways = win.innerWidth >= 640 && win.innerHeight <= 480;
      out.info.tabs_at_side = sideways;
      if (sideways ? !oneColumn : !oneRow) {
        fail('tabs-one-row', doc.querySelector('.inbox-tabs'),
          (sideways ? 'expected one column at the side; tab lefts ' + lefts.map(round).join(', ')
                    : 'tab tops ' + tops.map(round).join(', ')));
      }
      if (sideways) {
        var rail = doc.querySelector('.inbox-tabs').getBoundingClientRect();
        var beside = doc.querySelector('.inbox-view:not([hidden]) .card:not([hidden])') || doc.querySelector('main');
        var besideBox = beside ? beside.getBoundingClientRect() : null;
        if (besideBox && besideBox.left < rail.right - 1) {
          fail('tabs-beside-view', beside,
            'the view starts at ' + round(besideBox.left) + ' px, under the tab column that ends at '
            + round(rail.right) + ' px');
        }
      }
      for (var i = 0; i < boxes.length; i += 1) {
        var r = boxes[i].rect;
        if (r.top < -1 || r.bottom > height + 1 || r.left < -1 || r.right > width + 1) {
          fail('tabs-in-view', boxes[i].el,
            'box left ' + round(r.left) + ' top ' + round(r.top) + ' right ' + round(r.right)
            + ' bottom ' + round(r.bottom) + ' in ' + width + 'x' + height);
        }
      }
    }
    tabProblems();
    var scrolled = false;
    if (root.scrollHeight > height + 1) {
      win.scrollTo(0, root.scrollHeight);
      await sleep(260);
      scrolled = true;
      out.info.scrolled_to_bottom = true;
      tabProblems();
    }

    // 4. Every control: 24 by 24 everywhere, 44 tall where the pointer is a finger.
    var controls = doc.body.querySelectorAll('button, a, input, textarea, select');
    var small = [];
    var short = [];
    var tiny = [];
    for (var c = 0; c < controls.length; c += 1) {
      var control = controls[c];
      if (!visible(control)) continue;
      var box = control.getBoundingClientRect();
      if (box.width < 23.5 || box.height < 23.5) {
        small.push({ el: control, detail: round(box.width) + 'x' + round(box.height)
          + ' < 24x24' });
      }
      if (win.innerWidth < 900 && box.height < 43.5) {
        short.push({ el: control, detail: 'height ' + round(box.height)
          + ' < 44 at viewport ' + win.innerWidth + ' px (the finger rule, by width)' });
      }
      var tag = control.tagName.toLowerCase();
      var kind = tag === 'input' ? String(control.type || 'text').toLowerCase() : tag;
      if (win.innerWidth < 900 && (tag === 'textarea' || TEXTLIKE[kind])) {
        var fontSize = parseFloat(window.getComputedStyle(control).fontSize);
        if (fontSize < 15.99) {
          tiny.push({ el: control, detail: 'font-size ' + round(fontSize)
            + ' < 16 at viewport ' + win.innerWidth + ' px' });
        }
      }
    }
    edge('target-size-minimum', small);
    edge('target-size-finger', short);
    edge('field-font-16', tiny);

    // 5. No text clipped: an element that hides its overflow must not still be wider inside.
    var clipped = [];
    var clippedSeen = {};
    for (var t = 0; t < all.length; t += 1) {
      var node = all[t];
      if (SKIP[node.tagName] || !visible(node)) continue;
      var style = window.getComputedStyle(node);
      if (style.overflowX === 'visible' || style.overflowX === 'auto'
          || style.overflowX === 'scroll') continue;      // auto/scroll is a deliberate scroller
      if (node.clientWidth <= 1) continue;                // a 1 px screen-reader-only element
      if (node.scrollWidth > node.clientWidth + 1) {
        var clipDetail = 'scrollWidth ' + node.scrollWidth + ' > clientWidth '
          + node.clientWidth + ' (overflow-x ' + style.overflowX + ')';
        var clipKey = describe(node) + '|' + clipDetail;
        if (clippedSeen[clipKey]) continue;
        clippedSeen[clipKey] = 1;
        clipped.push({ el: node, detail: clipDetail });
      }
    }
    edge('text-clipped', clipped);

    // What the view actually put on screen: evidence that the state came up, not a claim.
    out.info.controls = doc.body.querySelectorAll('button, a, input, textarea, select').length;
    var needsList = doc.getElementById('inbox-needs-list');
    if (needsList) out.info.needs_items = needsList.children.length;
    var runningList = doc.getElementById('inbox-running-list');
    if (runningList) out.info.running_jobs = runningList.children.length;
    var reviewRows = doc.getElementById('approval-rows');
    if (reviewRows && !reviewRows.hidden) out.info.review_rows = reviewRows.children.length;
    var unreachableSaid = doc.querySelector('#inbox-needs-state .inbox-unreachable-said');
    if (unreachableSaid) out.info.unreachable_said = unreachableSaid.textContent;

    // 6. The Chat view has three fixed regions and its own rules.
    if (CHAT[view]) {
      var list = doc.getElementById('chat-messages');
      var field = doc.getElementById('chat-text');
      var send = doc.getElementById('chat-send');
      if (root.scrollHeight > height + 1) {
        fail('chat-page-fixed', root,
          'the page scrolls ' + root.scrollHeight + ' px in a ' + height + ' px viewport');
      }
      var composer = [[field, 'the text box'], [send, 'Send']];
      if (view === 'chat-trace') {
        composer.push([doc.getElementById('chat-steer'), 'Add to this turn']);
        var strips = doc.querySelectorAll('.chat-trace');
        out.info.trace_strips = strips.length;
        out.info.trace_calls = doc.querySelectorAll('.chat-trace-call').length;
        var listBox = list ? list.getBoundingClientRect() : null;
        for (var s = 0; listBox && s < strips.length; s += 1) {
          var stripBox = strips[s].getBoundingClientRect();
          if (stripBox.left < listBox.left - 1 || stripBox.right > listBox.right + 1) {
            fail('chat-trace-inside', strips[s], 'the strip spans ' + round(stripBox.left)
              + '..' + round(stripBox.right) + ' px, the conversation ' + round(listBox.left)
              + '..' + round(listBox.right));
          }
        }
        // A call's state word is what the list is scanned for: it must never be pushed off.
        var states = doc.querySelectorAll('.chat-trace-call-state');
        for (var c = 0; listBox && c < states.length; c += 1) {
          var stateBox = states[c].getBoundingClientRect();
          if (stateBox.width < 1 || stateBox.right > listBox.right + 1) {
            fail('chat-trace-state-visible', states[c], 'the state word ends at '
              + round(stateBox.right) + ' px, the conversation at ' + round(listBox.right));
          }
        }
      }
      for (var p = 0; p < composer.length; p += 1) {
        var el2 = composer[p][0];
        if (!el2) { fail('chat-composer-in-view', null, composer[p][1] + ' is missing'); continue; }
        var rr = el2.getBoundingClientRect();
        if (rr.top < -1 || rr.bottom > height + 1 || rr.left < -1 || rr.right > width + 1) {
          fail('chat-composer-in-view', el2,
            composer[p][1] + ' box left ' + round(rr.left) + ' top ' + round(rr.top)
            + ' right ' + round(rr.right) + ' bottom ' + round(rr.bottom)
            + ' in ' + width + 'x' + height);
        }
      }
      // With no session showing the conversation has the whole card, and a message may be
      // as wide as four fifths of it: the operator's on the right, the assistant's on the left.
      if (list && win.innerWidth >= 840) {
        var paneNow = doc.getElementById('chat-live');
        var holder = list.closest ? list.closest('.card') : null;
        var listRect = list.getBoundingClientRect();
        // No panel stands beside the conversation any more: the
        // right half belongs to a session the assistant started, and to nothing else.
        var sideNow = doc.getElementById('chat-side');
        var sideOn = sideNow && window.getComputedStyle(sideNow).display !== 'none';
        if (sideNow) fail('chat-conversation-full', sideNow, 'a side panel exists beside the conversation');
        if ((!paneNow || paneNow.hidden) && !sideOn && holder
            && listRect.width < holder.getBoundingClientRect().width * 0.9) {
          fail('chat-conversation-full', list,
            'the conversation is ' + round(listRect.width) + ' px of a '
            + round(holder.getBoundingClientRect().width) + ' px card with no session showing');
        }
        var bubbles = list.querySelectorAll('.chat-message');
        var widestBubble = 0;
        var mineRight = null;
        var theirsLeft = null;
        for (var b = 0; b < bubbles.length; b += 1) {
          var bubbleRect = bubbles[b].getBoundingClientRect();
          widestBubble = Math.max(widestBubble, bubbleRect.width);
          if (bubbles[b].classList.contains('chat-mine')) mineRight = bubbleRect.right;
          else theirsLeft = bubbleRect.left;
        }
        out.info.widest_message = Math.round(widestBubble) + ' of ' + Math.round(listRect.width);
        // The canned conversation holds a reply of about 600 characters: with room to spare
        // it must be allowed at least half the conversation's width (or 60 characters a line
        // short of its natural width, whichever is less).
        if (bubbles.length && widestBubble < Math.min(listRect.width * 0.5, 900)) {
          fail('chat-message-scales', list,
            'the widest message is ' + round(widestBubble) + ' px in a conversation of '
            + round(listRect.width) + ' px');
        }
        if (mineRight !== null && theirsLeft !== null
            && (mineRight < listRect.right - 40 || theirsLeft > listRect.left + 40)) {
          fail('chat-message-sides', list,
            "the operator's messages end at " + round(mineRight) + ' and the others start at '
            + round(theirsLeft) + ' in a box from ' + round(listRect.left) + ' to '
            + round(listRect.right));
        }
      }
      // The live view of a session the assistant started: beside the conversation on a wide screen,
      // a strip above the text box on a narrow one, with its steps in a sheet at most half
      // the room. Both forms are held to: inside the screen, no sideways overflow, the
      // conversation keeping at least half the width when the two stand side by side.
      if (view === 'chat-live' || view === 'chat-live-open') {
        var live = doc.getElementById('chat-live');
        var liveSteps = doc.getElementById('chat-live-lines');
        if (!live || live.hidden) {
          fail('chat-live-visible', live || list, 'the live view of the run is not shown');
        } else {
          var liveRect = live.getBoundingClientRect();
          var chatRect = list ? list.getBoundingClientRect() : {left: 0, right: 0, width: 0};
          out.info.live_box = Math.round(liveRect.width) + 'x' + Math.round(liveRect.height);
          var stateNode = doc.getElementById('chat-live-state');
          out.info.live_state = stateNode ? stateNode.textContent : null;
          out.info.live_steps = liveSteps
            ? liveSteps.querySelectorAll('.chat-live-line').length : 0;
          if (liveRect.left < -1 || liveRect.right > width + 1
              || liveRect.top < -1 || liveRect.bottom > height + 1) {
            fail('chat-live-in-view', live,
              'box left ' + round(liveRect.left) + ' top ' + round(liveRect.top)
              + ' right ' + round(liveRect.right) + ' bottom ' + round(liveRect.bottom)
              + ' in ' + width + 'x' + height);
          }
          var beside = list && liveRect.left >= chatRect.right - 1;
          out.info.live_place = beside ? 'beside' : 'strip';
          if (beside && chatRect.width < (chatRect.width + liveRect.width) / 2) {
            fail('chat-live-conversation-half', list,
              'the conversation is ' + round(chatRect.width) + ' px of '
              + round(chatRect.width + liveRect.width) + ' px beside the live view');
          }
          if (!beside && live.classList.contains('chat-live-open')
              && liveRect.height > height / 2 + 1) {
            fail('chat-live-sheet-height', live,
              'the open sheet is ' + round(liveRect.height) + ' px in a ' + height
              + ' px viewport, more than half of it');
          }
          if (liveSteps && window.getComputedStyle(liveSteps).display !== 'none') {
            if (liveSteps.scrollWidth > liveSteps.clientWidth + 1) {
              fail('chat-live-steps-clipped', liveSteps,
                'scrollWidth ' + liveSteps.scrollWidth + ' > clientWidth '
                + liveSteps.clientWidth + ': a step does not wrap');
            }
          }
        }
      }
      if (root.scrollHeight > height + 1) out.info.page_scrolls = root.scrollHeight;
      if (!list) {
        fail('chat-conversation-height', null, 'the conversation box is missing');
      } else {
        // 110 px of conversation. The live view is held to 60: the brief asks for it above
        // the text box as well as the text box itself, and the stylesheet caps the sheet it
        // opens at whatever still leaves that much of the conversation on the screen. On a
        // screen shorter than 480 px the open sheet is half of what there is, and the
        // conversation keeps 30: there the text box and the steps are what the shape is for.
        var floor = 110;
        if (view === 'chat-live') floor = 60;
        if (view === 'chat-live-open') floor = height < 480 ? 20 : (height < 600 ? 40 : 60);
        if (list.clientHeight < floor) {
          fail('chat-conversation-height', list,
            'height ' + list.clientHeight + ' < ' + floor + ' in a ' + height + ' px viewport');
        }
        out.info.at_end = atEnd(list);
        out.info.conversation_px = list.clientHeight;
        out.info.messages = list.children.length;
        var jumpNow = doc.getElementById('chat-jump');
        out.info.jump_shown = Boolean(jumpNow && !jumpNow.hidden);
        if (phase !== 'scrolled-back' && !atEnd(list)) {
          // The app re-asserts the end on its own half-second tick for a reader who is there,
          // so a single frame of lag is not what the rule is about. A real drift still fails.
          await sleep(700);
          out.info.at_end = atEnd(list);
        }
        if (phase !== 'scrolled-back' && !atEnd(list)) {
          fail('chat-at-end', list,
            'scrollTop ' + round(list.scrollTop) + ' + ' + list.clientHeight
            + ' < scrollHeight ' + list.scrollHeight);
        }
      }
      // The scrolled-back view: "Jump to latest" is inside the conversation's box and returns.
      if (phase === 'scrolled-back' && list) {
        var jump = doc.getElementById('chat-jump');
        if (!visible(jump)) {
          fail('chat-jump-shown', jump || list, 'not shown to a reader who scrolled back');
        } else {
          out.info.jump_shown = true;
          var jr = jump.getBoundingClientRect();
          var lr = list.getBoundingClientRect();
          if (jr.top < lr.top - 1 || jr.bottom > lr.bottom + 1) {
            fail('chat-jump-inside', jump,
              'jump box top ' + round(jr.top) + ' bottom ' + round(jr.bottom)
              + ' outside the conversation box ' + round(lr.top) + '..' + round(lr.bottom));
          }
          jump.click();
          await sleep(600);
          if (!atEnd(list)) {
            fail('chat-jump-returns', list,
              'scrollTop ' + round(list.scrollTop) + ' + ' + list.clientHeight
              + ' < scrollHeight ' + list.scrollHeight + ' after pressing Jump to latest');
          }
          if (visible(jump)) fail('chat-jump-hidden', jump, 'still shown at the end');
          else out.info.jump_after_press = 'hidden';
        }
      }
    }
    // Two terminals side by side: on a wide window the picker is offered, and once a second
    // terminal is chosen the two boxes share the row, neither under 45% of it, both inside
    // the screen. A window that is not wide offers no picker and shows one terminal.
    if (view === 'terminal-pair') {
      var pairPick = doc.getElementById('inbox-term-side-pick');
      var pairSide = doc.getElementById('inbox-term-side');
      var pairMain = doc.getElementById('inbox-term-frame');
      var pairSecond = doc.getElementById('inbox-term-frame-side');
      var pairWide = width >= 1200;
      var pickShown = Boolean(pairPick && !pairPick.hidden
        && window.getComputedStyle(pairPick).display !== 'none'
        && pairPick.getBoundingClientRect().width > 0);
      var sideShown = Boolean(pairSide && !pairSide.hidden
        && window.getComputedStyle(pairSide).display !== 'none');
      out.info.terminal_boxes = sideShown ? 2 : 1;
      if (pairWide && !pickShown) {
        fail('terminal-pair-offered', pairPick || pairMain,
          'a ' + width + ' px window does not offer a second terminal');
      }
      if (!pairWide && (pickShown || sideShown)) {
        fail('terminal-pair-wide-only', pairSide || pairPick,
          'a ' + width + ' px window shows the second terminal or its picker');
      }
      // A window that became wide after the terminal was opened offers the picker with
      // nothing chosen yet: one box, by the operator's choice.
      if (pairWide && pickShown && pairPick.value) {
        if (!sideShown || !pairSecond || !pairSecond.getAttribute('src')) {
          fail('terminal-pair-shown', pairSide || pairMain,
            'the second terminal was chosen and is not shown');
        } else {
          var mainBox = pairMain.parentNode.getBoundingClientRect();
          var sideBox = pairSide.getBoundingClientRect();
          var both = mainBox.width + sideBox.width;
          out.info.terminal_pair = Math.round(mainBox.width) + ' + ' + Math.round(sideBox.width);
          if (mainBox.width < both * 0.45 || sideBox.width < both * 0.45
              || sideBox.left < mainBox.right - 1 || sideBox.right > width + 1
              || mainBox.left < -1 || Math.abs(mainBox.top - sideBox.top) > 1
              || pairSecond.getBoundingClientRect().height < 100) {
            fail('terminal-pair-shares-the-row', pairSide,
              'boxes ' + round(mainBox.left) + '..' + round(mainBox.right) + ' and '
              + round(sideBox.left) + '..' + round(sideBox.right) + ' in ' + width + ' px');
          }
        }
      }
    }
    out.info.safe_area_insets = 'not measured (a headless browser reports no safe-area insets)';
    return out;
  }

  // ── the moving views: the page changes while the reader scrolls ──────────────
  // A still screen cannot show a scroll fault: those appear when a reply arrives, a row is
  // added or the keyboard comes up while somebody is reading. These two drivers do what the
  // owner does and measure where the thing they were reading ended up.
  async function grow(step) {
    await fetch('/hc/grow?n=' + step, { cache: 'no-store' });
  }

  async function until(check, timeoutMs) {
    var waited = 0;
    while (waited < timeoutMs) {
      try { if (check()) return true; } catch (error) { /* being redrawn; look again */ }
      await sleep(100);
      waited += 100;
    }
    return false;
  }

  // A reader's own scroll: the input a finger or a wheel makes, then the movement in steps.
  // A headless browser under a time budget delivers the scroll events late or not at all.
  // `told` sends them as a live browser does; without it the page has to notice by looking.
  async function readerScroll(under, target, get, set, told) {
    var win = under.ownerDocument.defaultView;
    var from = get();
    var to = target;
    var steps = 5;
    for (var step = 1; step <= steps; step += 1) {
      under.dispatchEvent(new win.WheelEvent('wheel', { bubbles: true, deltaY: (to - from) / steps }));
      set(Math.round(from + (to - from) * step / steps));
      if (told) told.dispatchEvent(new win.Event('scroll'));
      await sleep(40);
    }
    await sleep(350);
  }

  async function movingChat(frame, task) {
    var doc = frame.contentDocument;
    var win = frame.contentWindow;
    var list = doc.getElementById('chat-messages');
    var out = { view: task.view, phase: 'moved', size: task.w + 'x' + task.h, failures: [],
      info: {} };
    function fail(rule, detail) {
      out.failures.push({ rule: rule, element: describe(list), detail: detail });
    }
    function said(text) { return (list.textContent || '').indexOf(text) !== -1; }
    function where() {
      return 'scrollTop ' + round(list.scrollTop) + ' + ' + list.clientHeight
        + ' of ' + list.scrollHeight;
    }
    async function arrives(step, text) {
      await grow(step);
      if (!(await until(function () { return said(text); }, 9000))) {
        fail('moving-content-arrived', 'step ' + step + ' never reached the page');
        return false;
      }
      await sleep(900);
      return true;
    }
    function listScroll(target, told) {
      return readerScroll(list, target,
        function () { return list.scrollTop; },
        function (value) { list.scrollTop = value; }, told ? list : null);
    }
    // The first thing in view (a message, or the approval card) and how far below the top
    // of the box it sits.
    function mark() {
      var top = list.getBoundingClientRect().top;
      for (var index = 0; index < list.children.length; index += 1) {
        var rect = list.children[index].getBoundingClientRect();
        if (rect.height > 0 && rect.bottom > top + 1) {
          return { id: list.children[index].getAttribute('data-message-id') || '',
            node: list.children[index], offset: rect.top - top };
        }
      }
      return null;
    }
    function moved(from) {
      // By its id: a message whose text was revised may be drawn again, which is not a move.
      if (!from) return 'nothing was in view to read';
      var node = from.id ? list.querySelector('[data-message-id="' + from.id + '"]')
        : (from.node.isConnected ? from.node
          : list.querySelector('.' + String(from.node.className).split(' ')[0]));   // drawn again
      if (!node) return 'the message being read left the page';
      var now = node.getBoundingClientRect().top - list.getBoundingClientRect().top;
      return Math.abs(now - from.offset) > 3
        ? 'the message being read moved ' + round(now - from.offset) + ' px; ' + where() : '';
    }
    var small = Math.max(240, task.h - (task.h > 560 ? 260 : 120));

    // 1. A reader at the end follows a reply as it arrives and grows.
    if (!(await arrives(1, 'Growing reply, part 1'))) return out;
    if (!atEnd(list)) fail('moving-chat-follows', 'not at the end after a reply arrived; ' + where());
    if (!(await arrives(2, 'Growing reply, part 2'))) return out;
    if (!atEnd(list)) fail('moving-chat-follows', 'not at the end after the reply grew; ' + where());

    var room = list.scrollHeight - list.clientHeight;
    out.info.scroll_room = room;
    if (room < 500) {
      // The whole conversation nearly fits: there is no "scrolled back" on this screen.
      out.info.note = 'conversation nearly fits; reading-back steps not applicable';
      return out;
    }

    // 2. A reader who scrolled back stays where they are while the conversation grows, even
    //    when no scroll event told the page they left: it looks for itself twice a second.
    await listScroll(Math.round(room / 2), false);
    await sleep(800);
    var reading = mark();
    if (!(await arrives(3, 'Second message, sent at step 3'))) return out;
    var drift = moved(reading);
    if (drift) fail('moving-chat-keeps-place', 'while new messages arrived: ' + drift);
    var jump = doc.getElementById('chat-jump');
    if (!visible(jump)) fail('moving-chat-keeps-place', 'Jump to latest is not offered');

    // 3. ...and while the window gets shorter and taller again (the keyboard, a rotation back).
    frame.height = small;
    await sleep(1600);
    frame.height = task.h;
    await sleep(1600);
    drift = moved(reading);
    if (drift) fail('moving-chat-keeps-place', 'after the window shrank and grew back: ' + drift);

    // 4. Jump to latest returns, and the end is then kept through growth and a resize.
    if (visible(jump)) jump.click();
    else list.scrollTop = list.scrollHeight;
    await sleep(700);
    if (!atEnd(list)) fail('moving-chat-follows', 'not at the end after Jump to latest; ' + where());
    if (!(await arrives(4, 'Growing reply, part 4'))) return out;
    if (!atEnd(list)) fail('moving-chat-follows', 'not at the end after returning and growth; ' + where());
    frame.height = small;
    await sleep(1600);
    if (!atEnd(list)) fail('moving-chat-follows', 'not at the end in the shorter window; ' + where());
    frame.height = task.h;
    await sleep(1600);
    if (!atEnd(list)) fail('moving-chat-follows', 'not at the end in the restored window; ' + where());

    // 5. The reader moves away at the very moment content arrives: the reader wins.
    // They go to the message before the reply that is growing: what grows is then below
    // what they read, as it is for anybody reading back while the assistant writes.
    var away = list.scrollHeight - list.clientHeight - 320;
    for (var index = 1; index < list.children.length; index += 1) {
      if ((list.children[index].textContent || '').indexOf('Growing reply, part 1') !== -1) {
        away = Math.min(away, Math.round(list.scrollTop
          + list.children[index - 1].getBoundingClientRect().top
          - list.getBoundingClientRect().top - 10));
        break;
      }
    }
    await grow(5);
    await listScroll(away, true);
    reading = mark();
    await until(function () { return said('Growing reply, part 5'); }, 9000);
    await sleep(900);
    drift = moved(reading);
    if (atEnd(list)) fail('moving-chat-reader-wins', 'pulled back to the end while scrolling away; ' + where());
    else if (drift) fail('moving-chat-reader-wins', drift);
    return out;
  }

  async function movingNeeds(frame, task) {
    var doc = frame.contentDocument;
    var win = frame.contentWindow;
    var list = doc.getElementById('inbox-needs-list');
    var out = { view: task.view, phase: 'moved', size: task.w + 'x' + task.h, failures: [],
      info: {} };
    function fail(rule, detail) {
      out.failures.push({ rule: rule, element: describe(list), detail: detail });
    }
    function row(number) {
      var id = 'req_' + ('0000000000000000' + number.toString(16)).slice(-16);
      return list.querySelector('[data-request-id="' + id + '"]');
    }
    // The page scrolls, or the body does when the page is held to half a folded screen.
    function scroller() {
      var body = doc.body;
      var page = doc.scrollingElement || doc.documentElement;
      return body.scrollHeight > body.clientHeight + 1
        && win.getComputedStyle(body).overflowY !== 'visible' && page.scrollHeight <= win.innerHeight + 1
        ? body : page;
    }
    async function reread(step, check) {
      await grow(step);
      doc.getElementById('inbox-refresh').click();
      if (!(await until(check, 9000))) {
        fail('moving-content-arrived', 'step ' + step + ' never reached the page');
        return false;
      }
      await sleep(600);
      return true;
    }
    var box = scroller();
    var room = box.scrollHeight - box.clientHeight;
    out.info.scroll_room = room;
    var seven = row(7);
    if (!seven) { fail('moving-content-arrived', 'request 7 is not on the page'); return out; }
    if (room < 300) {
      out.info.note = 'the list nearly fits; nothing to keep';
      return out;
    }
    // Bring request 7 to the top edge of the screen, as a reader would. The request the
    // reader is on is then the first one still in view: on a wide window the requests stand
    // side by side and one leaving re-deals them, so only that one can be kept in place.
    var target = Math.min(room, Math.max(0,
      box.scrollTop + seven.getBoundingClientRect().top + 20));
    await readerScroll(list, target, function () { return box.scrollTop; },
      function (value) { box.scrollTop = value; });
    var readingId = '';
    var before = 0;
    var gone = 'req_0000000000000002';
    // Taken again before every change: after a re-deal another request leads the top row.
    function take() {
      var rows = list.querySelectorAll('[data-request-id]');
      readingId = '';
      for (var index = 0; index < rows.length && !readingId; index += 1) {
        if (rows[index].getBoundingClientRect().bottom > 0) {
          readingId = rows[index].getAttribute('data-request-id');
          before = rows[index].getBoundingClientRect().top;
        }
      }
      return Boolean(readingId) && readingId !== gone;
    }
    function current() { return list.querySelector('[data-request-id="' + readingId + '"]'); }
    if (!take()) {
      out.info.note = 'the request in view is the one that is answered; nothing to keep';
      return out;
    }
    out.info.reading = readingId;
    out.info.reading_at = round(before);
    function drift(when) {
      // By its id: every row is drawn again when its "Waiting 2 min" line changes.
      var now = current();
      if (!now) { fail('moving-needs-keeps-place', when + ': the request being read left the page'); return; }
      var top = now.getBoundingClientRect().top;
      if (Math.abs(top - before) > 3) {
        fail('moving-needs-keeps-place', when + ': the request being read moved '
          + round(top - before) + ' px (scroll ' + round(box.scrollTop) + ' of ' + box.scrollHeight + ')');
      }
    }
    if (!(await reread(1, function () { return Boolean(row(0x77)); }))) return out;
    drift('a request arrived above');
    if (!take()) return out;
    if (!(await reread(2, function () {
      return !row(2) && (row(4).textContent || '').indexOf('Reworded at step 2') !== -1;
    }))) return out;
    drift('one above was answered and one reworded');
    // The same list read again with nothing changed leaves everything alone.
    if (!take()) return out;
    doc.getElementById('inbox-refresh').click();
    await sleep(1200);
    drift('a re-read that changed nothing');
    return out;
  }

  async function runTask(task) {
    var ready = await open(task.view, task.w, task.h);
    function tag(entry) { entry.task = task.index; return entry; }
    if (!ready.ready) {
      // What was on the page when the wait ran out, so a failure names the state it found.
      var seen = {};
      try {
        var lateDoc = ready.frame.contentDocument;
        var latePane = lateDoc.getElementById('chat-live');
        var lateSteps = lateDoc.getElementById('chat-live-lines');
        seen.pane = latePane ? latePane.className : 'missing';
        seen.pane_hidden = latePane ? latePane.hidden : null;
        seen.steps = lateSteps ? lateSteps.querySelectorAll('.chat-live-line').length : null;
        seen.steps_display = lateSteps ? window.getComputedStyle(lateSteps).display : null;
        seen.steps_height = lateSteps ? lateSteps.clientHeight : null;
      } catch (error) { seen.read = String(error); }
      return [tag({ view: task.view, phase: 'not-ready', size: task.w + 'x' + task.h,
        failures: [{ rule: 'state-visible', element: '(page)',
          detail: 'the view did not come up within the wait; nothing was measured' }],
        info: seen })];
    }
    var frame = ready.frame;
    var results = [];
    if (task.view === 'chat-scrolled-back') {
      results.push(tag(await measure(frame, task.view, 'opened')));
      await scrollBack(frame);
      results.push(tag(await measure(frame, task.view, 'scrolled-back')));
    } else {
      results.push(tag(await measure(frame, task.view, 'opened')));
    }
    if (task.view === 'chat-moving') results.push(tag(await movingChat(frame, task)));
    if (task.view === 'needs-moving') results.push(tag(await movingNeeds(frame, task)));
    if (task.kind === 'transition') {
      // Generous, and in the page's own timers: Chromium under a virtual time budget does not
      // always run every resize callback, so the app is given real time to see the change.
      frame.width = task.tw;
      frame.height = task.th;
      await sleep(1600);
      var phase = 'after ' + task.w + 'x' + task.h + ' to ' + task.tw + 'x' + task.th;
      results.push(tag(await measure(frame, task.view, phase)));
    }
    return results;
  }

  async function shot() {
    document.getElementById('out').hidden = true;   // a screenshot is of the app, not of this page
    var view = params.get('view');
    var width = Number(params.get('w'));
    var height = Number(params.get('h'));
    var tw = Number(params.get('tw') || 0);
    var th = Number(params.get('th') || 0);
    var phase = params.get('phase') || 'opened';
    var ready = await open(view, width, height);
    if (!ready.ready) { document.getElementById('out').textContent = 'SHOT not-ready'; return; }
    if (phase === 'scrolled-back') await scrollBack(ready.frame);
    if (tw && th) {
      ready.frame.width = tw;
      ready.frame.height = th;
      await sleep(1600);
    }
    document.getElementById('out').textContent = 'SHOT ' + view + ' ' + width + 'x' + height
      + (tw && th ? ' to ' + tw + 'x' + th : '');
  }

  async function run() {
    var out = document.getElementById('out');
    try {
      if (SHOT) { await shot(); return; }
      var response = await fetch('/hc/tasks', { cache: 'no-store' });
      var tasks = await response.json();
      var results = [];
      for (var i = 0; i < tasks.length; i += 1) {
        var produced = await runTask(tasks[i]);
        for (var j = 0; j < produced.length; j += 1) results.push(produced[j]);
      }
      out.textContent = 'MEASURED ' + JSON.stringify(results);
    } catch (error) {
      out.textContent = 'ERROR ' + (error && error.message ? error.message : String(error));
    }
  }

  run();
}());
</script>
</body></html>
"""


# ── running the browser, and reading what it wrote ────────────────────────────

def chrome_command(browser, profile, url, budget, window=None, screenshot=None):
    command = [browser, "--headless=new", "--disable-gpu", "--no-first-run",
               "--no-default-browser-check", "--disable-extensions", "--disable-sync",
               "--disable-features=Translate", "--user-data-dir=" + profile,
               "--virtual-time-budget=" + str(budget),
               "--run-all-compositor-stages-before-draw"]
    if window:
        command.append("--window-size=%d,%d" % window)
    if screenshot:
        command.append("--screenshot=" + screenshot)
    else:
        command.append("--dump-dom")
    command.append(url)
    return command


def launch(browser, url, budget, workdir, wall_timeout, window=None, screenshot=None):
    """One browser launch; returns (stdout, stderr, returncode) or raises SystemExit on hanging."""
    profile = tempfile.mkdtemp(prefix="layout-profile-", dir=workdir)
    try:
        command = chrome_command(browser, profile, url, budget, window, screenshot)
        try:
            finished = subprocess.run(command, capture_output=True, text=True, timeout=wall_timeout,
                                      stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise SystemExit("layout-check: the browser did not finish within %d s, so nothing was"
                             " measured and this is not a pass" % wall_timeout) from None
        return finished.stdout or "", finished.stderr or "", finished.returncode
    finally:
        shutil.rmtree(profile, ignore_errors=True)


def read_measurements(stdout):
    """The MEASURED array the driver wrote into the page, or None with the reason."""
    match = re.search(r"MEASURED (\[.*\])</pre>", stdout, re.S)
    if not match:
        error = re.search(r"ERROR ([^<]*)</pre>", stdout)
        if error:
            return None, "the driver could not run: " + error.group(1).strip()
        if "SHOT " in stdout:
            return None, "the driver took a screenshot run by mistake"
        return None, "the driver page carried no measurement (the run did not finish)"
    try:
        return json.loads(match.group(1)), None
    except ValueError as broken:
        return None, "the driver's measurement could not be read: %s" % broken


def tasks_for(view, plan, size_filter):
    viewports = [{"kind": "viewport", "view": view, "w": entry["w"], "h": entry["h"]}
                 for entry in plan["viewports"]]
    transitions = []
    for entry in plan["transitions"]:
        transitions.append({"kind": "transition", "view": view,
                            "w": entry["from"][0], "h": entry["from"][1],
                            "tw": entry["to"][0], "th": entry["to"][1],
                            "note": entry.get("note", "")})
    if size_filter:
        wanted = "%dx%d" % (size_filter[0], size_filter[1])
        viewports = [t for t in viewports if "%dx%d" % (t["w"], t["h"]) == wanted]
        transitions = [t for t in transitions
                       if "%dx%d" % (t["w"], t["h"]) == wanted
                       or "%dx%d" % (t["tw"], t["th"]) == wanted]
    if view in MOVING_VIEWS:
        transitions = []
    batch = viewports + transitions
    for index, task in enumerate(batch):
        task["index"] = index
    return batch


def state_name(task):
    if task["kind"] == "transition":
        return "%dx%d -> %dx%d" % (task["w"], task["h"], task["tw"], task["th"])
    return "%dx%d" % (task["w"], task["h"])


def shot_name(task, phase):
    stem = "%s-%dx%d" % (task["view"], task["w"], task["h"])
    if task["kind"] == "transition":
        stem += "-to-%dx%d" % (task["tw"], task["th"])
    slug = re.sub(r"[^A-Za-z0-9]+", "-", phase).strip("-")
    return "%s-%s.png" % (stem, slug)


# ── the check's own teeth: one regression at a time on a scratch copy ─────────
#
# A check that cannot go red is not known to be a check: every rule below is provable by putting
# back one defect and requiring the named rule to fire for the named view at the named size. `old`
# is the text as the file has it; if an edit moves that text, the self-test reports it rather than
# quietly passing, which is why each entry names the file and the sentence it changes.
SELF_TEST_MUTATIONS = (
    {"name": "the four tabs no longer fit a narrow screen", "file": "static/inbox.css",
     "old": ".inbox-tab {\n    flex: 0 1 auto;\n    min-width: 0;\n    padding: 9px 6px;\n"
            "    font-size: 14px;\n    white-space: nowrap;\n  }",
     "new": ".inbox-tab {\n    flex: 0 0 auto;\n    padding: 9px 12px;\n    font-size: 14px;\n  }",
     "rule": "tabs-in-view", "view": "needs-you", "size": (320, 568)},
    {"name": "the tabs are no longer above everything main holds", "file": "static/inbox.css",
     "old": ".inbox-tabs {\n  order: -2;", "new": ".inbox-tabs {\n  order: 0;",
     "rule": "tabs-in-view", "view": "approval-review", "size": (1440, 900)},
    {"name": "a control too short for a finger", "file": "static/chat.css",
     "old": "min-width: 76px;\n  min-height: 48px;",
     "new": "min-width: 76px;\n  min-height: 20px;",
     "rule": "target-size-finger", "view": "chat", "size": (393, 852)},
    {"name": "text clipped at the side of its box", "file": "static/inbox.css",
     "old": ".inbox-steps {",
     "new": ".inbox-exact { overflow: hidden; white-space: pre; }\n.inbox-steps {",
     "rule": "text-clipped", "view": "needs-you", "size": (320, 568)},
    {"name": "the jump button stays up after it is pressed", "file": "static/chat.css",
     "old": ".chat-jump[hidden] {",
     "new": ".chat-jump[hidden] { display: block !important; }\n.chat-jump[hidden] {",
     "rule": "chat-jump-hidden", "view": "chat-scrolled-back", "size": (393, 852)},
    {"name": "a card wider than the screen", "file": "static/chat.css",
     "old": ".chat-messages {", "new": ".card { width: 120vw; }\n.chat-messages {",
     "rule": "no-sideways-scroll", "view": "chat", "size": (393, 852)},
    {"name": "the conversation box squeezed under 110 px", "file": "static/chat.css",
     "old": "@media (prefers-reduced-motion: reduce) {",
     "new": "body.chat-active .chat-messages { flex: 0 0 60px !important; min-height: 0"
            " !important; }\n@media (prefers-reduced-motion: reduce) {",
     "rule": "chat-conversation-height", "view": "chat", "size": (393, 852)},
    {"name": "a conversation box taller than the page", "file": "static/chat.css",
     "old": "@media (prefers-reduced-motion: reduce) {",
     "new": "body.chat-active .chat-messages { flex: 0 0 1200px !important; min-height: 0"
            " !important; }\n@media (prefers-reduced-motion: reduce) {",
     "rule": "chat-page-fixed", "view": "chat", "size": (393, 852)},
    {"name": "the live view taking the wider share of the screen", "file": "static/chat.css",
     "old": "grid-template-columns: minmax(0, 3fr) minmax(0, 2fr);",
     "new": "grid-template-columns: minmax(0, 1fr) minmax(0, 3fr);",
     "rule": "chat-live-conversation-half", "view": "chat-live", "size": (1024, 768)},
    {"name": "the page capped at a reading width in a wide window", "file": "static/inbox.css",
     "old": "@media (min-width: 600px) {\n  main { max-width: none; }",
     "new": "@media (min-width: 600px) {\n  main { max-width: 760px; }",
     "rule": "uses-the-width", "view": "needs-you", "size": (1440, 900)},
    {"name": "an empty second column kept beside the conversation", "file": "static/chat.css",
     "old": "body.chat-active .chat-panes.chat-has-live {\n    display: grid;",
     "new": "body.chat-active .chat-panes {\n    display: grid;",
     "rule": "chat-conversation-full", "view": "chat", "size": (1024, 768)},
    {"name": "a message held to a narrow strip of a wide conversation", "file": "static/chat.css",
     "old": "max-width: min(80%, 120ch);", "new": "max-width: 360px;",
     "rule": "chat-message-scales", "view": "chat", "size": (1920, 1080)},
    {"name": "the open sheet taller than half the screen", "file": "static/chat.css",
     "old": "max-height: 30vh;\n  max-height: 30dvh;",
     "new": "max-height: 60dvh;",
     "rule": "chat-live-sheet-height", "view": "chat-live-open", "size": (393, 852)},
    {"name": "the second terminal stacked under the first", "file": "static/inbox.css",
     "old": ".inbox-term-panes {\n  display: flex;\n  flex: 1 1 auto;",
     "new": ".inbox-term-panes {\n  display: flex;\n  flex-direction: column;\n  flex: 1 1 auto;",
     "rule": "terminal-pair-shares-the-row", "view": "terminal-pair", "size": (1920, 1080)},
    {"name": "the second terminal offered on a narrow window", "file": "static/inbox.css",
     "old": ".inbox-term-pane-bar,\n.inbox-term-pane-side,\n.inbox-term-side-pick { display: none; }",
     "new": ".inbox-term-pane-bar,\n.inbox-term-pane-side { display: none; }",
     "rule": "terminal-pair-wide-only", "view": "terminal-pair", "size": (1024, 768)},
    {"name": "the tabs back in a row across a wide and short window", "file": "static/inbox.css",
     "old": "    margin: 0;\n    padding: calc(8px + env(safe-area-inset-top)) 8px calc(8px + env(safe-area-inset-bottom))\n      calc(8px + env(safe-area-inset-left));\n    flex-direction: column;",
     "new": "    margin: 0;\n    padding: calc(8px + env(safe-area-inset-top)) 8px calc(8px + env(safe-area-inset-bottom))\n      calc(8px + env(safe-area-inset-left));\n    flex-direction: row;",
     "rule": "tabs-one-row", "view": "chat", "size": (800, 360)},
    {"name": "a view starting under the tab column", "file": "static/inbox.css",
     "old": "    padding-left: calc(132px + env(safe-area-inset-left));",
     "new": "    padding-left: env(safe-area-inset-left);",
     "rule": "tabs-beside-view", "view": "needs-you", "size": (800, 360)},
    {"name": "every message taken off the page and put back when one arrives",
     "file": "static/chat.js",
     "old": "  if (typeof list.insertBefore !== \"function\") {\n    while (list.firstChild)",
     "new": "  if (true) {\n    while (list.firstChild)",
     "rule": "moving-chat-keeps-place", "view": "chat-moving", "size": (393, 852)},
    {"name": "the end held for a reader who left without a scroll event saying so",
     "file": "static/chat.js",
     "old": "      if (!chatHoldsEnd(list)) {\n        seen = now;",
     "new": "      if (false) {\n        seen = now;",
     "rule": "moving-chat-keeps-place", "view": "chat-moving", "size": (1280, 720)},
    {"name": "Needs you not put back after a re-read", "file": "static/inbox.js",
     "old": "  if (Number.isFinite(moved) && Math.abs(moved) >= 1) inboxScrollTo(inboxScrollTop() + moved);",
     "new": "  return;",
     "rule": "moving-needs-keeps-place", "view": "needs-moving", "size": (393, 852)},
)


def _normalise(raw):
    return raw.decode("utf-8").replace("\r\n", "\n")


def self_test(browser, workdir):
    """Apply each regression to a scratch copy of the app and require its rule to fire.

    The copy is the app's own files; the check is the one this script runs (`--repo` moves the
    inputs, not the rules). Filtered to the one view and size each regression is visible at, so
    the whole proof costs about a dozen seconds rather than a dozen full runs.
    """
    root = os.path.join(workdir, "self-test-tree")
    shutil.copytree(APP_DIR, os.path.join(root, "local_observe", "console"))
    app = os.path.join(root, "local_observe", "console")
    originals = {}
    for entry in SELF_TEST_MUTATIONS:
        path = os.path.join(app, *entry["file"].split("/"))
        if path not in originals:
            with open(path, "rb") as handle:
                originals[path] = handle.read()
    failures = 0
    for entry in SELF_TEST_MUTATIONS:
        path = os.path.join(app, *entry["file"].split("/"))
        body = _normalise(originals[path])
        if entry["old"] not in body:
            print("layout-check self-test: FAIL %s (this self-test is out of date: %s no longer"
                  " contains the text it changes)" % (entry["name"], entry["file"]))
            failures += 1
            continue
        with open(path, "wb") as handle:
            handle.write(body.replace(entry["old"], entry["new"], 1)
                         .replace("\n", "\r\n").encode("utf-8"))
        results_path = os.path.join(workdir, "self-test-results.json")
        finished = subprocess.run(
            [sys.executable, "-X", "utf8", os.path.abspath(__file__), "--repo", root,
             "--browser", browser, "--view", entry["view"],
             "--size", "%dx%d" % entry["size"], "--json", results_path, "--quiet"],
            capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
        with open(path, "wb") as handle:
            handle.write(originals[path])
        fired = set()
        try:
            with open(results_path, encoding="utf-8") as handle:
                for row in json.load(handle)["results"]:
                    for problem in row["failures"]:
                        fired.add(problem["rule"])
        except (OSError, ValueError, KeyError):
            fired = set()
        ok = finished.returncode != 0 and entry["rule"] in fired
        print("layout-check self-test: %s %s (%s %dx%d fired %s)"
              % ("PASS" if ok else "FAIL", entry["name"], entry["view"],
                 entry["size"][0], entry["size"][1], entry["rule"] if ok
                 else (sorted(fired) or "nothing")))
        if not ok:
            failures += 1
    if failures:
        print("layout-check self-test: FAIL: %d of %d regressions did not turn the check red"
              % (failures, len(SELF_TEST_MUTATIONS)))
        return 1
    print("layout-check self-test: PASS (%d regressions each fire their own rule)"
          % len(SELF_TEST_MUTATIONS))
    return 0


def parse_size(text):
    match = re.fullmatch(r"(\d{2,5})x(\d{2,5})", text or "")
    if not match:
        raise argparse.ArgumentTypeError("a size looks like 393x852")
    return int(match.group(1)), int(match.group(2))


def main(argv):
    parser = argparse.ArgumentParser(
        prog="layout_check.py",
        description="Measure every console view at every size in display-targets.json.")
    parser.add_argument("--browser", metavar="PATH", help="the Chromium or Chrome to run")
    parser.add_argument("--repo", metavar="DIR",
                        help="read the app from this tree instead of the one this script is in")
    parser.add_argument("--view", action="append", choices=VIEWS, metavar="VIEW",
                        help="only this view (repeatable); no receipt is written with a filter")
    parser.add_argument("--size", type=parse_size, metavar="WxH",
                        help="only this viewport (no receipt is written with a filter)")
    parser.add_argument("--shots", metavar="DIR", help="write a PNG of each measured state here")
    parser.add_argument("--json", metavar="FILE", help="write every measurement as JSON here")
    parser.add_argument("--quiet", action="store_true", help="print failures and the summary only")
    parser.add_argument("--self-test", action="store_true",
                        help="prove each rule can fail: apply one regression at a time to a scratch"
                             " copy and require that rule to fire")
    args = parser.parse_args(argv)

    if args.repo:
        use_repo(args.repo)

    browser = find_browser(args.browser)
    if not browser:
        print("layout-check: no browser found: pass --browser PATH, set LO_CONSOLE_LAYOUT_BROWSER, or"
              " install Chrome or Chromium.")
        return 3
    version = browser_version(browser)

    if args.self_test:
        workdir = tempfile.mkdtemp(prefix="layout-self-test-")
        try:
            return self_test(browser, workdir)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    plan = targets()
    unknown = [name for name in plan.get("views", []) if name not in VIEWS]
    if unknown:
        print("layout-check: display-targets.json names %s, which this check has no canned state"
              " for; add one before asking it to pass" % ", ".join(unknown))
        return 1
    views = args.view or list(plan["views"])
    filtered = bool(args.view or args.size)

    page = build_page()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Canned)
    httpd.daemon_threads = True
    httpd.page = page
    httpd.mode = "needs"
    httpd.tasks = []
    port = httpd.server_address[1]
    base = "http://127.0.0.1:%d" % port
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    shots_dir = os.path.abspath(args.shots) if args.shots else None
    if shots_dir:
        os.makedirs(shots_dir, exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="layout-check-")
    started = time.time()
    results = []
    views_measured = []
    viewports_measured = 0
    transitions_measured = 0
    try:
        for view in views:
            httpd.mode = VIEW_MODE[view]
            batch = tasks_for(view, plan, args.size)
            if not batch:
                print("layout-check: no size in display-targets.json matches %dx%d for %s"
                      % (args.size[0], args.size[1], view))
                return 1
            httpd.tasks = batch
            budget = 40000 + (45000 if view in MOVING_VIEWS else 12000) * len(batch)
            url = base + "/driver.html?plan=" + PLAN_ID
            if not args.quiet:
                print("layout-check: measuring %s (%d state(s)) in %s" % (view, len(batch), browser))
            stdout, stderr, code = launch(browser, url, budget, workdir, wall_timeout=420)
            measured, problem = read_measurements(stdout)
            if measured is None:
                print("layout-check: %s: %s" % (view, problem))
                print("layout-check: the browser exited with %d; the last lines it printed were:"
                      % code)
                print("\n".join(((stderr or "") + (stdout or "")).strip().splitlines()[-12:]))
                return 1
            seen_tasks = {entry.get("task") for entry in measured}
            missing = [task["index"] for task in batch if task["index"] not in seen_tasks]
            if missing:
                print("layout-check: %s: the driver measured %d of %d states; refusing to report"
                      " a partial run as a pass" % (view, len(batch) - len(missing), len(batch)))
                return 1
            views_measured.append(view)
            viewports_measured += sum(1 for task in batch if task["kind"] == "viewport")
            transitions_measured += sum(1 for task in batch if task["kind"] == "transition")
            by_index = {task["index"]: task for task in batch}
            for entry in measured:
                results.append(entry)
                if shots_dir and entry["phase"] != "not-ready":
                    write_shot(browser, base, workdir, shots_dir, by_index[entry["task"]],
                               entry["phase"])
    finally:
        httpd.shutdown()
        httpd.server_close()
        shutil.rmtree(workdir, ignore_errors=True)

    frame_steady(results)
    elapsed = time.time() - started
    failures = 0
    per_view = {}
    for entry in results:
        summary = per_view.setdefault(entry["view"], {"states": 0, "failed": 0})
        summary["states"] += 1
        if entry["failures"]:
            summary["failed"] += 1
            failures += 1
            for problem in entry["failures"]:
                print("%s %-18s %-36s %s: %s %s"
                      % (entry["view"], entry["size"], entry["phase"], problem["rule"],
                         problem["element"], problem["detail"]))
    print("")
    for view in views_measured:
        summary = per_view[view]
        held = summary["states"] - summary["failed"]
        print("%-18s %d of %d measured states hold every rule" % (view, held, summary["states"]))
    print("layout-check: %d states, %d measurements, %d failing states, %.1f s"
          % (len(results), len(results), failures, elapsed))
    print("layout-check: safe areas are not measured (a headless browser reports none); finger"
          " sizes are measured by width (<900 px) because headless Chromium reports a fine pointer")

    if args.json:
        with open(args.json, "w", encoding="utf-8", newline="\n") as handle:
            json.dump({"browser": version, "views": views_measured, "results": results},
                      handle, indent=2, sort_keys=True)
            handle.write("\n")

    if failures:
        print("layout-check: FAIL")
        return 1
    if filtered:
        print("layout-check: PASS (filtered run; the receipt was not rewritten)")
        return 0
    receipt = layout_receipt.build_receipt(
        REPO, version,
        {"views": len(views_measured), "viewports": viewports_measured,
         "transitions": transitions_measured, "measurements": len(results)},
        time.strftime("%Y-%m-%d", time.gmtime()))
    layout_receipt.write_receipt(RECEIPT, receipt)
    print("layout-check: PASS, receipt written to %s" %
          os.path.relpath(RECEIPT, REPO).replace(os.sep, "/"))
    return 0


def write_shot(browser, base, workdir, shots_dir, task, phase):
    """One PNG of one measured state, from a driver page that sets only that state up."""
    if phase == "opened":
        shot_phase = "opened"
    elif phase == "scrolled-back":
        shot_phase = "scrolled-back"
    else:
        shot_phase = "after"
    path = os.path.join(shots_dir, shot_name(task, shot_phase))
    url = "%s/driver.html?shot=1&plan=%s&view=%s&w=%d&h=%d&phase=%s" % (
        base, PLAN_ID, task["view"], task["w"], task["h"], shot_phase)
    if shot_phase == "after" and task["kind"] == "transition":
        url += "&tw=%d&th=%d" % (task["tw"], task["th"])
        window = (task["tw"], task["th"])
    else:
        window = (task["w"], task["h"])
    launch(browser, url, 60000, workdir, wall_timeout=180, window=window, screenshot=path)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
