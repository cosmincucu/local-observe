"""The console's side of the Terminals tab.

A terminal is a tmux session on a destination host, kept running by tmux whether or not a
browser is looking, so a phone that loses signal comes back to the same screen. The host runs
two small services: a broker that lists, starts and ends the sessions, and ttyd, which attaches
a browser to one. This module is the console's client of the broker and its relay to ttyd:
`relay` joins a browser the console has already found to belong to the signed-in operator to
the destination's web terminal, websocket included, and passes neither the operator's cookie
nor the operator's credential on. Because a stream outlives the check that opened it, the relay
is also given the operator's session and re-checks it every five seconds for as long as it
runs: a logout, an expired sign-in or a revoked login closes the stream within seconds, and the
tmux session behind it is untouched for the next sign-in.

Destinations come from ``LO_CONSOLE_TERMINAL_HOSTS`` (``name=http://host:port``, comma
separated) and their web terminals from ``LO_CONSOLE_TERMINAL_TTYS`` in the same form. Unset
means the tab says terminals are not set up.

Every call to a destination carries the shared secret from ``LO_CONSOLE_TERMINAL_TOKEN_FILE``
in the ``X-Console-Terminal-Token`` header; a destination refuses a call without it, so another
container on the same host cannot reach a shell there, and a browser's own header of that name
is never passed on. The destination's firewall lets only the console host reach the broker, and
every route that uses this module is behind the operator's sign-in.

Standard library only.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import select
import socket
import time
from urllib.parse import urlparse

NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")
DESTINATION = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")
STARTS = ("shell", "claude", "codex")
TIMEOUT_S = 8
MAX_ANSWER = 256 * 1024


class TerminalError(Exception):
    """A refusal the page can show: an HTTP status, a short code and one sentence."""

    def __init__(self, status: int, error: str, detail: str = "") -> None:
        super().__init__(detail or error)
        self.status, self.error, self.detail = status, error, detail

    def body(self) -> dict:
        return {"error": self.error, "detail": self.detail}


def parse_hosts(raw: str) -> dict[str, tuple[str, int]]:
    """``console=http://192.0.2.10:7682`` -> {"console": ("192.0.2.10", 7682)}.

    Anything that is not a plain http address with a port is left out rather than guessed at.
    """
    out: dict[str, tuple[str, int]] = {}
    for part in (raw or "").split(","):
        name, _, address = part.strip().partition("=")
        url = urlparse(address.strip())
        if not DESTINATION.fullmatch(name.strip()) or url.scheme != "http" or not url.hostname:
            continue
        try:
            port = url.port
        except ValueError:
            continue
        if port:
            out[name.strip()] = (url.hostname, port)
    return out


#: Request headers the relay never passes on: the operator's sign-in is this console's
#: business, and the hop-by-hop ones are rewritten for the one upstream connection.
RELAY_DROP = frozenset({"cookie", "authorization", "proxy-authorization", "connection",
                        "keep-alive", "te", "trailer", "transfer-encoding", "content-length",
                        "x-console-terminal-token"})
#: The header that carries the secret this console shares with a destination. The
#: destination refuses a call without it, so another container on this host cannot reach a
#: shell there. A browser's own header of this name is never passed on (RELAY_DROP).
TOKEN_HEADER = "X-Console-Terminal-Token"
TOKEN_MIN = 32


def read_token(path: str) -> str:
    """The shared secret from its file; "" when there is no usable one (the destination then
    refuses every call, which the tab shows as the destination not answering this console)."""
    if not path:
        return ""
    try:
        with open(path, encoding="utf-8") as handle:
            value = handle.read(4096).strip()
    except OSError:
        return ""
    return value if len(value) >= TOKEN_MIN and not any(ch.isspace() for ch in value) else ""
RELAY_IDLE_S = 180
RELAY_CHUNK = 65536
#: How often an open relay re-asks whether the sign-in that opened it still stands. The check
#: made when the stream is set up is not enough on its own: a relay is a long-lived socket, so a
#: logout, an expired sign-in or a revoked credential must close it within seconds rather than
#: whenever the browser next leaves. Short enough to be prompt, long enough that ordinary
#: heartbeat traffic does not turn into an identity check per frame.
RELAY_OWNER_S = 5.0


def same_origin(headers) -> bool:
    """A websocket is only joined for a page of this console: Origin's host is the Host asked for."""
    origin = headers.get("Origin")
    if not origin:
        return False
    host = (headers.get("Host") or "").strip().lower()
    return bool(host) and (urlparse(origin).netloc or "").lower() == host


def relay(client: socket.socket, upstream: socket.socket, method: str, target: str,
          headers, idle_s: float = RELAY_IDLE_S, owner=None,
          owner_s: float | None = None, extra=None) -> None:
    """Send one request upstream and pass bytes both ways until either side ends.

    For an ordinary request the upstream is asked to close after its answer; for a websocket
    upgrade the two sockets stay joined. ttyd pings every 20 seconds, so a pair that has been
    silent for ``idle_s`` is a dead phone connection and is dropped (tmux keeps the terminal).

    The optional session check answers whether the sign-in that opened the stream is still
    good. It is asked again at the configured interval for as long as the pair runs, whether or
    not bytes are moving, and a False answer ends the relay and closes both sockets (tmux keeps
    the terminal, so a new sign-in attaches to it again). Nothing about the destination is sent
    by this module, so no call here can end the session behind the stream.

    ``extra`` is headers this console adds for the destination and the browser never sees: the
    shared secret (``Terminals.secret_headers``).
    """
    upgrade = (headers.get("Upgrade") or "").lower() == "websocket"
    lines = [f"{method} {target} HTTP/1.1"]
    for name, value in headers.items():
        if name.lower() in RELAY_DROP or name.lower() == "upgrade":
            continue
        if "\r" in value or "\n" in value:
            continue
        lines.append(f"{name}: {value}")
    for name, value in (extra or {}).items():
        lines.append(f"{name}: {value}")
    lines.append("Connection: Upgrade" if upgrade else "Connection: close")
    if upgrade:
        lines.append("Upgrade: websocket")
    upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace"))
    pair = {client: upstream, upstream: client}
    owner_s = RELAY_OWNER_S if owner_s is None else owner_s
    last_data = last_owner = time.monotonic()
    while True:
        now = time.monotonic()
        wait = idle_s - (now - last_data)
        if owner is not None:
            wait = min(wait, owner_s - (now - last_owner))
        ready, _, broken = select.select(list(pair), [], list(pair), max(0.0, wait))
        if broken:
            return
        now = time.monotonic()
        if owner is not None and now - last_owner >= owner_s:
            last_owner = now
            if not owner():
                return
        if not ready:
            if now - last_data >= idle_s:
                return
            continue
        for source in ready:
            try:
                data = source.recv(RELAY_CHUNK)
            except OSError:
                return
            if not data:
                return
            try:
                pair[source].sendall(data)
            except OSError:
                return
            last_data = time.monotonic()


class Terminals:
    def __init__(self, hosts: dict[str, tuple[str, int]], connect=None,
                 ttys: dict[str, tuple[str, int]] | None = None, token: str = "") -> None:
        self.hosts = dict(hosts)
        self.ttys = dict(ttys or {})
        self._token = token
        self._connect = connect or (
            lambda host, port: http.client.HTTPConnection(host, port, timeout=TIMEOUT_S))

    @classmethod
    def from_env(cls) -> Terminals:
        return cls(parse_hosts(os.environ.get("LO_CONSOLE_TERMINAL_HOSTS", "")),
                   ttys=parse_hosts(os.environ.get("LO_CONSOLE_TERMINAL_TTYS", "")),
                   token=read_token(os.environ.get("LO_CONSOLE_TERMINAL_TOKEN_FILE", "")))

    def secret_headers(self) -> dict[str, str]:
        """What every call to a destination carries besides the request itself."""
        return {TOKEN_HEADER: self._token} if self._token else {}

    def tty_socket(self, destination: str) -> socket.socket:
        """A connection to the destination's web terminal, or the refusal the page shows."""
        if destination not in self.ttys or destination not in self.hosts:
            raise TerminalError(404, "no_such_destination", "this destination is not set up")
        try:
            return socket.create_connection(self.ttys[destination], timeout=TIMEOUT_S)
        except OSError:
            raise TerminalError(503, "destination_unreachable",
                                f"{destination} did not answer") from None

    def _call(self, destination: str, method: str, path: str, body=None) -> dict:
        if destination not in self.hosts:
            raise TerminalError(404, "no_such_destination", "this destination is not set up")
        host, port = self.hosts[destination]
        payload = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Content-Type": "application/json"} if payload is not None else {}
        headers.update(self.secret_headers())
        try:
            conn = self._connect(host, port)
            try:
                conn.request(method, path, body=payload, headers=headers)
                response = conn.getresponse()
                raw = response.read(MAX_ANSWER + 1)
                status = response.status
            finally:
                conn.close()
        except (OSError, http.client.HTTPException):
            raise TerminalError(503, "destination_unreachable",
                                f"{destination} did not answer") from None
        try:
            data = json.loads(raw[:MAX_ANSWER].decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            data = None
        if not isinstance(data, dict):
            raise TerminalError(502, "destination_answer_unreadable",
                                f"{destination} answered something this app cannot read")
        if status != 200:
            # The broker's own refusals are sentences for the operator; pass them on as they are.
            code = status if status in (400, 404, 409) else 502
            raise TerminalError(code, str(data.get("error") or "refused")[:60],
                                str(data.get("detail") or "")[:240])
        return data

    def overview(self) -> dict:
        """Every destination with its terminals. An unreachable one says so; it is not an error."""
        out = []
        for name in sorted(self.hosts):
            entry = {"name": name, "reachable": True, "sessions": [], "starts": ["shell"],
                     "tty": f"/api/service-jobs/terminals/{name}/tty/"}
            try:
                data = self._call(name, "GET", "/sessions")
            except TerminalError as refused:
                entry.update(reachable=False, reason=refused.detail or refused.error)
            else:
                entry["sessions"] = [_session(item) for item in data.get("sessions") or []
                                     if isinstance(item, dict)
                                     and NAME.fullmatch(str(item.get("name") or ""))]
                entry["starts"] = [s for s in data.get("starts") or [] if s in STARTS] or ["shell"]
                entry["max"] = data.get("max") if isinstance(data.get("max"), int) else None
            out.append(entry)
        return {"configured": bool(self.hosts), "destinations": out}

    def create(self, destination: str, data) -> dict:
        if not isinstance(data, dict) or not set(data) <= {"name", "start"}:
            raise TerminalError(400, "invalid_fields", "send name and start")
        name, start = data.get("name"), data.get("start", "shell")
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise TerminalError(400, "invalid_name",
                                "a name is 1 to 31 of a-z 0-9 and -, starting with a letter or digit")
        if start not in STARTS:
            raise TerminalError(400, "invalid_start", "start is shell, claude or codex")
        return self._call(destination, "POST", "/sessions", {"name": name, "start": start})

    def end(self, destination: str, name: str) -> dict:
        return self._call(destination, "DELETE", "/sessions/" + _name(name))

    def keys(self, destination: str, name: str, data) -> dict:
        wanted = data.get("keys") if isinstance(data, dict) and set(data) == {"keys"} else None
        if not isinstance(wanted, list) or not 1 <= len(wanted) <= 16 \
                or not all(isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9-]{1,12}", key)
                           for key in wanted):
            raise TerminalError(400, "invalid_keys", "keys is 1 to 16 of the key bar's own keys")
        return self._call(destination, "POST", "/sessions/" + _name(name) + "/keys",
                          {"keys": wanted})


IMAGE_MAX = 10 * 1024 * 1024


def send_image(held: Terminals, destination: str, name: str, data: bytes) -> dict:
    """Pass a pasted image to the destination, which saves it and types its path."""
    if destination not in held.hosts:
        raise TerminalError(404, "no_such_destination", "this destination is not set up")
    if not 0 < len(data) <= IMAGE_MAX:
        raise TerminalError(413, "image_too_large", "a pasted image is limited to 10 MB")
    host, port = held.hosts[destination]
    try:
        conn = http.client.HTTPConnection(host, port, timeout=30)
        try:
            conn.request("POST", "/sessions/" + _name(name) + "/image", body=data,
                         headers={"Content-Type": "application/octet-stream",
                                  **held.secret_headers()})
            response = conn.getresponse()
            raw, status = response.read(MAX_ANSWER), response.status
        finally:
            conn.close()
    except (OSError, http.client.HTTPException):
        raise TerminalError(503, "destination_unreachable", f"{destination} did not answer") from None
    try:
        answer = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        answer = {}
    if status != 200 or not isinstance(answer, dict):
        raise TerminalError(status if status in (400, 404, 413, 415) else 502,
                            str((answer or {}).get("error") or "refused")[:60],
                            str((answer or {}).get("detail") or "")[:240])
    return {"saved": str(answer.get("saved") or "")[:300]}


def _name(name: str) -> str:
    if not NAME.fullmatch(name or ""):
        raise TerminalError(404, "no_such_terminal")
    return name


def _session(item: dict) -> dict:
    whole = lambda value: value if isinstance(value, int) and value >= 0 else 0  # noqa: E731
    out = {"name": item["name"], "start": item.get("start") if item.get("start") in STARTS else "shell",
           "created": whole(item.get("created")), "activity": whole(item.get("activity")),
           "attached": item.get("attached") is True, "restored": whole(item.get("restored")),
           "running": str(item.get("running") or "")[:40]}
    # what the destination found running under the terminal, for the row's colour.
    # A word of its own shape only; a destination that does not say leaves it out, and the
    # page then goes by `start` and `running`.
    kind = item.get("kind")
    if isinstance(kind, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,15}", kind):
        out["kind"] = kind
    return out
