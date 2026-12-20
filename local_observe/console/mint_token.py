#!/usr/bin/env python3
"""mint_token.py: mint, replace and revoke a token for the console.

The console trusts two small JSON registries, both under /etc/local-ai/console-chat:

    app/readers.json    {"<reader>":   {"sha256": "<hex>"}}   who may read /api/inbox/summary
    app/producers.json  {"<producer>": {"sha256": "<hex>"}}   who may post to the Chat tab

Only the SHA-256 of a token is stored there. The token itself is written once, to a file the
holder can read, and this helper never prints it: no value in an argument, in stdout, in stderr
or in an error message.

    # Mint a reader token for the assistant's inbox skill and register its hash
    sudo python3 mint_token.py mint --name assistant --kind reader \\
        --token-out /etc/local-ai/console-chat/assistant/reader.token \\
        --registry /etc/local-ai/console-chat/app/readers.json

    # Mint (or replace) a producer token for the assistant's Chat messages
    sudo python3 mint_token.py mint --name assistant --kind producer \\
        --token-out /etc/local-ai/console-chat/assistant/producer.token \\
        --registry /etc/local-ai/console-chat/app/producers.json

    # Revoke a name: the token stops working on the next request, the file is not touched
    sudo python3 mint_token.py revoke --name assistant \\
        --registry /etc/local-ai/console-chat/app/producers.json

WHAT IT DOES TO THE REGISTRY. Mint adds the name, or replaces the hash under a name that is
already there, and keeps every other name. The write is atomic (a temporary file in the same
directory, then one rename), so a reader of the file sees the old document or the new one and
never half of one. Revoke removes one name, keeping the rest.

WHAT IT REFUSES. A name that does not match ``[a-z][a-z0-9-]{1,31}``; the reserved authors in
``RESERVED``, which are the labels the transcript gives the signed-in operator's messages and
the inbox's (neither can be a producer or a reader); a token file that already exists unless
``--force``; a registry that exists but is not a JSON object of name to ``{"sha256": hex}``;
and revoking a name the registry does not carry. A refusal prints why and changes nothing.

WHO MAY READ THE TOKEN. A token that only root can read is a token the assistant cannot read:
its container runs as uid 10000 (measured with ``docker top`` on the agent harness container),
so a token meant for it is written owned by 10000:10000, through the helper's uid/gid option,
into a directory that user can traverse. Omitted, the file keeps the caller's uid and gid,
which is right for a producer token handed to another agent.

EXIT CODES. 0 the change landed, 1 a refusal or a filesystem error, 2 a usage error.
A reader may read /api/inbox/summary and a producer may post to the Chat tab. To rotate a name,
mint it again with ``--force``: the registry holds one hash per name, so the previous token for
that name stops working as soon as the registry is rewritten.
Stdlib only: this runs on a host with nothing installed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
from pathlib import Path

NAME = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
#: Author names the transcript already owns. A producer may not take one, and neither may a
#: reader: they are how the console labels a message, not somebody's token.
RESERVED = frozenset({"owner", "inbox"})
KINDS = ("reader", "producer")
#: 48 bytes as URL-safe base64: 64 characters, no padding, safe in a header and in a file.
TOKEN_BYTES = 48


class Refused(Exception):
    """One refusal with the exit code it ends the command with."""


def _name(value: str) -> str:
    if not NAME.match(value or ""):
        raise Refused("a name is 2 to 32 characters, starting with a letter, of a-z 0-9 and -")
    if value in RESERVED:
        raise Refused(f"'{value}' is reserved by the app: it labels a message, so it cannot "
                      f"also be a token's name")
    return value


def _read_registry(path: Path) -> dict:
    """The registry as a dict of name to {"sha256": hex}. A missing file is an empty one."""
    if not path.exists():
        return {}
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise Refused(f"could not read the registry {path}: {exc.strerror or exc}") from None
    if not raw.strip():
        return {}
    try:
        document = json.loads(raw)
    except ValueError:
        raise Refused(
            f"the registry {path} is not readable JSON; fix it before minting") from None
    if not isinstance(document, dict):
        raise Refused(f"the registry {path} is not a JSON object of name to hash")
    for key, entry in document.items():
        if not NAME.match(key) or not isinstance(entry, dict) \
                or not isinstance(entry.get("sha256"), str) \
                or not DIGEST.match(entry["sha256"]):
            raise Refused(f"the registry {path} carries an entry this helper will not "
                          f"rewrite: '{key}'. Fix that entry by hand first")
    return document


def _write_registry(path: Path, document: dict) -> None:
    """One atomic replace: the reader sees the whole old file or the whole new one."""
    parent = path.parent
    if not parent.is_dir():
        raise Refused(f"the registry's directory {parent} does not exist")
    payload = json.dumps(document, sort_keys=True, indent=2) + "\n"
    descriptor, temporary = tempfile.mkstemp(prefix=".registry-", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _owner(spec: str):
    """Parse the uid/gid option, refusing anything else rather than guessing a number."""
    uid, _, gid = spec.partition(":")
    if not uid.isdigit() or not gid.isdigit():
        raise Refused(f"--owner expects UID:GID, e.g. 10000:10000; got {spec!r}")
    return int(uid), int(gid)


_CHOWN = getattr(os, "chown", None)


def _write_token(path: Path, token: str, *, force: bool, owner=None) -> None:
    """Write the one copy of the token, 0600, refusing to overwrite without --force."""
    if path.exists() and not force:
        raise Refused(f"{path} already exists; pass --force to replace it "
                      f"(the old token keeps working until the registry is rewritten)")
    parent = path.parent
    if not parent.is_dir():
        raise Refused(f"the token file's directory {parent} does not exist")
    if force:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    else:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(token + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(path, 0o600)
    if owner is not None:
        if _CHOWN is None:
            raise Refused("--owner is POSIX only and this platform has no os.chown")
        try:
            _CHOWN(path, owner[0], owner[1])
        except OSError as failure:
            raise Refused(
                f"could not make the token file owned by {owner[0]}:{owner[1]} "
                f"({failure.strerror or failure}); the file holds the new token and the registry "
                f"is unchanged until this succeeds, so fix the operator and re-run the same command "
                f"with --force") from failure


def mint(args, out=None) -> int:
    stream = out or sys.stdout
    name = _name(args.name)
    token_path = Path(args.token_out)
    registry_path = Path(args.registry)
    if token_path == registry_path:
        raise Refused("the token file and the registry cannot be the same file")
    document = _read_registry(registry_path)
    owner = _owner(args.owner) if args.owner else None
    # The token is the one thing never printed; it exists in memory, in the file, and as a hash.
    token = secrets.token_urlsafe(TOKEN_BYTES)
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    replaced = name in document
    document[name] = {"sha256": digest}
    # The file first, then its uid and gid, then the hash: a holder that cannot read the token must
    # not be named in the registry, and a registry that names it must point at a token it can read.
    _write_token(token_path, token, force=args.force, owner=owner)
    _write_registry(registry_path, document)
    print(f"{'replaced' if replaced else 'minted'} the {args.kind} token for '{name}'", file=stream)
    print(f"token file: {token_path} (mode 0600"
          f"{f', owner {owner[0]}:{owner[1]}' if owner else ', caller-owned'})", file=stream)
    print(f"registry:   {registry_path} ({len(document)} name(s): "
          f"{', '.join(sorted(document))})", file=stream)
    print("the token has not been printed; read it from the file, and never put it in a message",
          file=stream)
    return 0


def revoke(args, out=None) -> int:
    stream = out or sys.stdout
    name = _name(args.name)
    registry_path = Path(args.registry)
    document = _read_registry(registry_path)
    if name not in document:
        raise Refused(f"the registry {registry_path} has no '{name}'; "
                      f"it carries: {', '.join(sorted(document)) or 'nothing'}")
    del document[name]
    _write_registry(registry_path, document)
    print(f"revoked '{name}' from {registry_path}; the token stops working on the next request",
          file=stream)
    print("the token file is untouched: delete it on the holder if the token is meant to be gone",
          file=stream)
    print(f"left: {', '.join(sorted(document)) or 'nothing'}", file=stream)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Mint, replace or revoke a reader or producer token for the console. "
                    "Only the token's SHA-256 reaches the registry, and no token is printed.")
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("mint", help="create a token and register its hash")
    create.add_argument("--name", required=True,
                        help="the name recorded with every message, [a-z][a-z0-9-]{1,31}")
    create.add_argument("--kind", required=True, choices=list(KINDS),
                        help="reader for /api/inbox/summary, producer for the Chat tab")
    create.add_argument("--token-out", required=True,
                        help="the file the token is written to (0600); never a directory")
    create.add_argument("--registry", required=True,
                        help="readers.json or producers.json in /etc/local-ai/console-chat/app")
    create.add_argument("--force", action="store_true",
                        help="replace an existing token file (mint a fresh token for a rotation)")
    create.add_argument("--owner",
                        help="UID:GID to give the token file, for a holder that is not root "
                             "(for example the assistant's container user); omitted, the caller's owner")
    create.set_defaults(func=mint)

    drop = sub.add_parser("revoke", help="remove one name from the registry")
    drop.add_argument("--name", required=True)
    drop.add_argument("--registry", required=True)
    drop.set_defaults(func=revoke)
    return parser


def main(argv=None, out=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args, out)
    except Refused as refusal:
        print(f"error: {refusal}", file=sys.stderr)
        return 1
    except OSError as failure:
        print(f"error: {failure.strerror or failure}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
