"""Remembered devices: one sign-in per device, a lifetime that slides with use, a list the
operator can read and a sign-out for any one of them."""
from __future__ import annotations

import json
import time

import pytest

from test_inbox import HUMAN, _App, _call, _header

PHONE = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 "
         "(KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1")
DESKTOP = ("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")
NEEDS = "/api/service-jobs/inbox/needs"
DEVICES = "/api/service-jobs/devices"
SIGN_OUT = "/api/service-jobs/devices/sign-out"


@pytest.fixture()
def console(monkeypatch, tmp_path):
    app = _App(monkeypatch, tmp_path)
    yield app
    app.stop()


def _sign_in(ns, agent: str) -> str:
    status, _, fields = _call(ns, "GET", NEEDS, auth=HUMAN, headers={"User-Agent": agent})
    assert status == 200
    return _header(fields, "Set-Cookie").split(";", 1)[0]


def test_each_device_signs_in_once_and_the_operator_can_see_them(console):
    phone = _sign_in(console, PHONE)
    desktop = _sign_in(console, DESKTOP)
    status, listed, _ = _call(console, "GET", DEVICES, cookie=phone)
    assert status == 200 and listed["stays_signed_in_days"] == 30
    rows = listed["devices"]
    assert sorted(row["label"] for row in rows) == ["Linux · Firefox", "iPhone · Safari"]
    assert [row["this_device"] for row in rows if row["label"] == "iPhone · Safari"] == [True]
    assert [row["this_device"] for row in rows if row["label"] == "Linux · Firefox"] == [False]
    for row in rows:
        assert set(row) == {"device", "label", "signed_in_at", "last_used_at", "expires_at",
                            "this_device"}
        assert 29 * 86400 < row["expires_at"] - time.time() <= 30 * 86400
    # Nothing in the list signs anyone in: no session id, no credential.
    text = json.dumps(listed)
    for secret in (phone.split("=", 1)[1], desktop.split("=", 1)[1], HUMAN.split(" ", 1)[1]):
        assert secret not in text


def test_the_list_and_the_sign_out_are_the_signed_in_operators_only(console):
    assert _call(console, "GET", DEVICES)[0] == 401
    assert _call(console, "POST", SIGN_OUT, {"device": "0" * 16})[0] == 401
    phone = _sign_in(console, PHONE)
    assert _call(console, "POST", SIGN_OUT, {"device": "0" * 16}, cookie=phone)[:2] == (
        404, {"error": "unknown_device", "detail": "that device is not signed in"})
    for body in ({}, {"device": "x", "other": 1}):
        assert _call(console, "POST", SIGN_OUT, body, cookie=phone)[1]["error"] == "invalid_device"
    assert _call(console, "POST", SIGN_OUT, {"device": "not-a-handle"}, cookie=phone)[0] == 404


def test_signing_one_device_out_leaves_the_others_signed_in(console):
    phone = _sign_in(console, PHONE)
    desktop = _sign_in(console, DESKTOP)
    _, listed, _ = _call(console, "GET", DEVICES, cookie=desktop)
    target = next(row["device"] for row in listed["devices"] if row["label"] == "iPhone · Safari")
    assert _call(console, "POST", SIGN_OUT, {"device": target}, cookie=desktop)[:2] == (200, {"ok": True})
    # The phone's cookie is now worth nothing, and the desktop carries on.
    assert _call(console, "GET", NEEDS, cookie=phone)[0] == 401
    status, listed, _ = _call(console, "GET", DEVICES, cookie=desktop)
    assert status == 200 and [row["label"] for row in listed["devices"]] == ["Linux · Firefox"]
    # Signing the same device out twice is a plain "not there".
    assert _call(console, "POST", SIGN_OUT, {"device": target}, cookie=desktop)[0] == 404


def test_a_device_in_use_stays_signed_in_and_an_unused_one_lapses(console):
    app = console.app
    phone = _sign_in(console, PHONE)
    session_id = phone.split("=", 1)[1]
    # Used again straight away: nothing to move, so no new cookie is sent.
    status, _, fields = _call(console, "GET", NEEDS, cookie=phone)
    assert status == 200 and _header(fields, "Set-Cookie") is None
    # Ten days on, the next use moves the expiry a full lifetime ahead and refreshes the cookie.
    with app._review_session_lock:
        credential, expires_at = app._review_sessions[session_id]
        app._review_sessions[session_id] = (credential, expires_at - 10 * 86400)
    status, _, fields = _call(console, "GET", NEEDS, cookie=phone)
    refreshed = _header(fields, "Set-Cookie")
    assert status == 200 and refreshed.startswith(phone + ";")
    assert "Max-Age=%d" % (30 * 86400) in refreshed
    assert app._review_sessions[session_id][1] - time.time() > 29 * 86400
    # Left alone past its lifetime, it is signed out and the list no longer shows it.
    with app._review_session_lock:
        app._review_sessions[session_id] = (credential, time.time() - 1)
    assert _call(console, "GET", NEEDS, cookie=phone)[0] == 401
    desktop = _sign_in(console, DESKTOP)
    _, listed, _ = _call(console, "GET", DEVICES, cookie=desktop)
    assert [row["label"] for row in listed["devices"]] == ["Linux · Firefox"]


@pytest.mark.parametrize("days, expected", [("7", 7), ("365", 365), ("", 30), ("0", 30),
                                            ("366", 30), ("soon", 30), ("-3", 30)])
def test_the_lifetime_is_configurable_within_bounds(console, monkeypatch, days, expected):
    monkeypatch.setenv("LO_CONSOLE_SESSION_DAYS", days)
    assert console.app._session_days() == expected


@pytest.mark.parametrize("agent, label", [
    (PHONE, "iPhone · Safari"), (DESKTOP, "Linux · Firefox"),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0", "Windows · Edge"),
    ("Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Chrome/140.0.0.0 Mobile Safari/537.36", "Android · Chrome"),
    ("curl/8.9.0", "Unknown device"), ("", "Unknown device"), (None, "Unknown device"),
    ("x" * 601, "Unknown device")])
def test_a_device_is_described_by_its_system_and_browser_only(console, agent, label):
    assert console.app.device_label(agent) == label


def test_a_table_mirrored_before_devices_were_described_is_still_read(console, tmp_path, monkeypatch):
    """A restart after an upgrade keeps every device signed in."""
    app = console.app
    mirror = tmp_path / "sessions.json"
    old_id, new_id = "a" * 64, "b" * 64
    mirror.write_text(json.dumps({
        old_id: ["Basic b2xk", time.time() + 3600],
        new_id: ["Basic bmV3", time.time() + 3600,
                 {"created": time.time() - 50, "seen": time.time() - 5, "label": "Mac · Safari"}],
        "c" * 64: ["Basic Z29uZQ==", time.time() - 1]}), encoding="utf-8")
    monkeypatch.setattr(app, "_session_store", lambda: str(mirror))
    with app._review_session_lock:
        app._review_sessions.clear()
        app._session_meta.clear()
    assert app._restore_sessions() == 2
    labels = {row["label"] for row in app.remembered_devices(None)}
    assert labels == {"Unknown device", "Mac · Safari"}
