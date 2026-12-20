"""Tests for ``mint_token.py``, the token helper for the console.

The helper mints one reader or producer token, writes it to a file only its holder can read, and
registers its SHA-256 in the console's registry. These tests run the SHIPPED script (loaded by
path, because its filename has a hyphen) against temporary files, so nothing here needs a host
or a running container.

What is pinned: the file it writes (one line, 0600 on a POSIX host), the hash it registers, that
other names survive a mint and a revoke, that a replaced name keeps its place with the new hash,
the two refusals (an existing token file without ``--force``; a name the registry does not carry),
and that neither command ever prints the token.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HELPER = os.path.join(REPO, "local_observe", "console", "mint_token.py")

#: A digest that stands in for another holder's entry. Built from a phrase, not written as a
#: key-shaped literal: the helper's own digests are SHA-256 of a generated token.
OTHER_DIGEST = hashlib.sha256(b"another holder's token").hexdigest()
POSIX = os.name == "posix"


def _load():
    spec = importlib.util.spec_from_file_location("console_chat_mint_token", HELPER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(argv, capsys):
    code = _load().main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _token(path) -> str:
    """The token as its holder sends it: one line, without the file's trailing newline."""
    return path.read_text(encoding="utf-8").rstrip("\n")


def _registry(path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _mint(tmp_path, name="assistant", kind="reader", registry="readers.json", *extra):
    return ["--name", name, "--kind", kind,
            "--token-out", str(tmp_path / (kind + ".token")),
            "--registry", str(tmp_path / registry), *extra]


def test_mint_writes_one_line_a_holder_can_read(tmp_path, capsys):
    code, out, err = _run(["mint", *_mint(tmp_path)], capsys)
    assert (code, err) == (0, "")
    written = tmp_path / "reader.token"
    raw = written.read_text(encoding="utf-8")
    assert raw.endswith("\n") and raw.count("\n") == 1
    # 48 bytes of URL-safe base64, no padding: the same shape the console accepts in a header.
    assert len(_token(written)) == 64 and "=" not in _token(written)
    if POSIX:
        assert stat.S_IMODE(written.stat().st_mode) == 0o600
    assert str(written) in out


def test_mint_registers_the_hash_and_not_the_token(tmp_path, capsys):
    code, _, _ = _run(["mint", *_mint(tmp_path)], capsys)
    assert code == 0
    token = _token(tmp_path / "reader.token")
    document = _registry(tmp_path / "readers.json")
    assert document == {"assistant": {"sha256": hashlib.sha256(token.encode()).hexdigest()}}
    assert token not in (tmp_path / "readers.json").read_text(encoding="utf-8")


def test_mint_keeps_every_other_name(tmp_path, capsys):
    registry = tmp_path / "producers.json"
    registry.write_text(json.dumps({"night-fixer": {"sha256": OTHER_DIGEST}}), encoding="utf-8")
    code, _, _ = _run(["mint", *_mint(tmp_path, "assistant", "producer", "producers.json")], capsys)
    assert code == 0
    document = _registry(registry)
    assert document["night-fixer"] == {"sha256": OTHER_DIGEST}
    assert set(document) == {"night-fixer", "assistant"}


def test_mint_replaces_a_name_with_its_new_hash(tmp_path, capsys):
    registry = tmp_path / "readers.json"
    registry.write_text(json.dumps({"assistant": {"sha256": OTHER_DIGEST}}), encoding="utf-8")
    code, out, _ = _run(["mint", *_mint(tmp_path)], capsys)
    assert code == 0
    assert "replaced the reader token for 'assistant'" in out
    first = _registry(registry)["assistant"]["sha256"]
    assert first != OTHER_DIGEST
    token = _token(tmp_path / "reader.token")
    assert first == hashlib.sha256(token.encode()).hexdigest()


def test_mint_refuses_to_overwrite_a_token_file(tmp_path, capsys):
    token_file = tmp_path / "reader.token"
    token_file.write_text("the holder's current token\n", encoding="utf-8")
    before = token_file.read_text(encoding="utf-8")
    code, out, err = _run(["mint", *_mint(tmp_path)], capsys)
    assert code == 1
    assert "already exists" in err and "--force" in err
    assert token_file.read_text(encoding="utf-8") == before
    assert not (tmp_path / "readers.json").exists()


def test_force_replaces_the_token_and_the_registered_hash(tmp_path, capsys):
    token_file = tmp_path / "reader.token"
    token_file.write_text("the holder's current token\n", encoding="utf-8")
    code, _, err = _run(["mint", *_mint(tmp_path, "assistant", "reader", "readers.json", "--force")],
                        capsys)
    assert (code, err) == (0, "")
    new = _token(token_file)
    assert new != "the holder's current token"
    assert _registry(tmp_path / "readers.json")["assistant"]["sha256"] == \
        hashlib.sha256(new.encode()).hexdigest()


def test_revoke_removes_one_name_and_keeps_the_rest(tmp_path, capsys):
    registry = tmp_path / "producers.json"
    registry.write_text(json.dumps({"assistant": {"sha256": OTHER_DIGEST},
                                    "night-fixer": {"sha256": OTHER_DIGEST}}), encoding="utf-8")
    code, out, err = _run(["revoke", "--name", "assistant", "--registry", str(registry)], capsys)
    assert (code, err) == (0, "")
    assert _registry(registry) == {"night-fixer": {"sha256": OTHER_DIGEST}}
    assert "revoked 'assistant'" in out


def test_revoke_refuses_a_name_the_registry_does_not_carry(tmp_path, capsys):
    registry = tmp_path / "readers.json"
    registry.write_text(json.dumps({"night-fixer": {"sha256": OTHER_DIGEST}}), encoding="utf-8")
    before = registry.read_text(encoding="utf-8")
    code, _, err = _run(["revoke", "--name", "assistant", "--registry", str(registry)], capsys)
    assert code == 1
    assert "no 'assistant'" in err and "night-fixer" in err
    assert registry.read_text(encoding="utf-8") == before


@pytest.mark.parametrize("name", ["Assistant", "inbox", "owner", "a", "assistant_2", "assistant2!"])
def test_a_bad_or_reserved_name_is_refused(tmp_path, capsys, name):
    code, _, err = _run(["mint", *_mint(tmp_path, name)], capsys)
    assert code == 1
    assert "error:" in err
    assert not (tmp_path / "reader.token").exists()
    assert not (tmp_path / "readers.json").exists()


def test_a_registry_it_cannot_rewrite_is_refused_before_any_token_is_written(tmp_path, capsys):
    registry = tmp_path / "readers.json"
    registry.write_text('[{"assistant": "not the map shape"}]', encoding="utf-8")
    code, _, err = _run(["mint", *_mint(tmp_path)], capsys)
    assert code == 1
    assert "not a JSON object" in err
    assert not (tmp_path / "reader.token").exists()
    assert registry.read_text(encoding="utf-8") == '[{"assistant": "not the map shape"}]'


def test_the_write_is_atomic_and_leaves_no_temporary_behind(tmp_path, capsys):
    code, _, _ = _run(["mint", *_mint(tmp_path)], capsys)
    assert code == 0
    registry = tmp_path / "readers.json"
    assert registry.read_text(encoding="utf-8").endswith("\n")
    assert json.loads(registry.read_text(encoding="utf-8"))["assistant"]["sha256"]
    assert sorted(path.name for path in tmp_path.glob(".registry-*")) == []
    if POSIX:
        assert stat.S_IMODE(registry.stat().st_mode) == 0o600


def test_a_directory_that_is_missing_is_refused_not_created(tmp_path, capsys):
    missing = tmp_path / "absent" / "readers.json"
    code, _, err = _run(["mint", "--name", "assistant", "--kind", "reader",
                         "--token-out", str(tmp_path / "reader.token"),
                         "--registry", str(missing)], capsys)
    assert code == 1
    assert "does not exist" in err
    assert not missing.parent.exists()


def test_no_token_ever_reaches_a_stream(tmp_path, capsys):
    """Success, refusal and revoke: the token appears in none of them."""
    code, out, err = _run(["mint", *_mint(tmp_path)], capsys)
    assert code == 0
    token = _token(tmp_path / "reader.token")
    assert token not in out and token not in err
    code, out, err = _run(["mint", *_mint(tmp_path)], capsys)          # refused: file exists
    assert code == 1
    assert token not in out and token not in err
    code, out, err = _run(["revoke", "--name", "assistant",
                           "--registry", str(tmp_path / "readers.json")], capsys)
    assert code == 0
    assert token not in out and token not in err


def test_an_owner_that_is_not_uid_gid_is_refused_before_anything_is_written(tmp_path, capsys):
    """The helper never guesses a number: an owner named `harness` is a refusal, not a default."""
    code, _, err = _run(["mint", *_mint(tmp_path), "--owner", "assistant"], capsys)
    assert code == 1
    assert "UID:GID" in err
    assert not (tmp_path / "reader.token").exists()
    assert not (tmp_path / "readers.json").exists()


@pytest.mark.skipif(not POSIX, reason="os.chown is POSIX only; the refusal branch runs here")
def test_a_minted_token_can_be_owned_by_the_uid_that_reads_it(tmp_path, capsys):
    """The assistant's container runs as 10000:10000, so a root-owned 0600 token is one it cannot read."""
    uid, gid = os.getuid(), os.getgid()
    code, out, _ = _run(["mint", *_mint(tmp_path), "--owner", f"{uid}:{gid}"], capsys)
    assert code == 0
    assert f"owner {uid}:{gid}" in out
    assert stat.S_IMODE((tmp_path / "reader.token").stat().st_mode) == 0o600


@pytest.mark.skipif(POSIX, reason="only a platform without os.chown reaches this refusal")
def test_owner_is_refused_loudly_where_there_is_no_os_chown(tmp_path, capsys):
    code, _, err = _run(["mint", *_mint(tmp_path), "--owner", "10000:10000"], capsys)
    assert code == 1
    assert "POSIX only" in err
