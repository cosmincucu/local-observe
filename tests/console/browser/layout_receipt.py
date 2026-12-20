"""The digest of everything the console's layout receipt is made from.

`layout_check.py` writes `layout-receipt.json` after a full pass, and the receipt gate in CI
fails when the receipt no longer matches the tree. Both import this module, so the two cannot
disagree about what was hashed or how.

What is an input:

* every file directly under `local_observe/console/static/` except the `icons/` directory (a
  PNG in an icon does not move a layout, and including it would make an icon change look like a
  layout change);
* `display-targets.json`, the list of screens and size changes the receipt covers;
* `layout_check.py` itself, because a changed rule makes the old verdict meaningless;
* the three markup constants the page is assembled from, hashed as their text:
  `inbox.py`'s `HEAD_MARKUP` and `TABS_MARKUP` and `chat.py`'s `HEAD_MARKUP`. They are read from
  the source with `ast`, not imported: this module must work in CI with no browser, no database
  and nothing to import beyond the standard library.

The combined digest is SHA-256 over `name NUL sha256 LF` for every input in sorted order, so the
receipt is byte-stable: sorted keys, LF endings, relative POSIX paths, no machine path and no host
name.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os

SCHEMA_VERSION = 1
APP = "local_observe/console"
STATIC = APP + "/static"
TARGETS = "tests/console/browser/display-targets.json"
CHECK = "tests/console/browser/layout_check.py"
#: (module path, constant name) whose source text is hashed instead of the whole file.
MARKUP_SOURCES = (
    (APP + "/inbox.py", "HEAD_MARKUP"),
    (APP + "/inbox.py", "TABS_MARKUP"),
    (APP + "/chat.py", "HEAD_MARKUP"),
)
SKIP_STATIC = ("icons",)


class ReceiptError(Exception):
    """The receipt cannot be read as one: the sentence says what is wrong with it."""


def _path(root, relative):
    return os.path.join(root, *relative.split("/"))


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    """SHA-256 of a file's bytes, with CRLF normalised to LF.

    The receipt is written on a Windows working copy (CRLF) and checked by CI on a Linux
    checkout (LF): the same commit must give the same digest on both, so the line ending git
    put on the disk is not part of a file's identity here.
    """
    with open(path, "rb") as handle:
        return sha256_bytes(handle.read().replace(b"\r\n", b"\n"))


def markup_constant(source, name):
    """The text of one module-level string constant, read from the source with `ast`."""
    tree = ast.parse(source)
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == name:
                value = ast.literal_eval(node.value)
                if not isinstance(value, str):
                    raise LookupError("%s is not a string constant" % name)
                return value
    raise LookupError("%s is not a module-level constant" % name)


def markup_names():
    return [module + "#" + name for module, name in MARKUP_SOURCES]


def input_digests(root):
    """`{relative path: sha256}` for every input, in sorted order.

    A missing or unreadable input is an error, never an empty entry: a receipt made over a tree
    that lost one of its files is not a receipt.
    """
    digests = {}
    static_dir = _path(root, STATIC)
    for name in sorted(os.listdir(static_dir)):
        full = os.path.join(static_dir, name)
        if name in SKIP_STATIC or not os.path.isfile(full):
            continue
        digests[STATIC + "/" + name] = sha256_file(full)
    for relative in (TARGETS, CHECK):
        digests[relative] = sha256_file(_path(root, relative))
    for module, name in MARKUP_SOURCES:
        with open(_path(root, module), encoding="utf-8") as handle:
            source = handle.read()
        column = markup_constant(source, name)
        digests[module + "#" + name] = sha256_bytes(column.encode("utf-8"))
    return dict(sorted(digests.items()))


def combined_digest(digests):
    accumulator = hashlib.sha256()
    for name in sorted(digests):
        accumulator.update(name.encode("utf-8") + b"\0" + digests[name].encode("ascii") + b"\n")
    return accumulator.hexdigest()


def build_receipt(root, browser, counts, date):
    digests = input_digests(root)
    return {
        "schema_version": SCHEMA_VERSION,
        "date": date,
        "browser": browser,
        "counts": dict(sorted(counts.items())),
        "inputs": digests,
        "digest": combined_digest(digests),
    }


def receipt_bytes(receipt):
    text = json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    return text.replace("\r\n", "\n").encode("utf-8")


def write_receipt(path, receipt):
    with open(path, "wb") as handle:
        handle.write(receipt_bytes(receipt))


def read_receipt(path):
    """The receipt as a dict, or ReceiptError saying in plain words why it is not one."""
    if not os.path.isfile(path):
        raise ReceiptError("the layout receipt is missing: run tests/console/browser/layout_check.py"
                           " where a browser is, and commit the receipt it writes")
    with open(path, "rb") as handle:
        raw = handle.read()
    try:
        receipt = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as broken:
        raise ReceiptError("the layout receipt is not readable JSON: %s" % broken) from broken
    if not isinstance(receipt, dict):
        raise ReceiptError("the layout receipt is not a JSON object")
    if receipt.get("schema_version") != SCHEMA_VERSION:
        raise ReceiptError("the layout receipt has schema_version %r, not %r"
                           % (receipt.get("schema_version"), SCHEMA_VERSION))
    inputs = receipt.get("inputs")
    if not isinstance(inputs, dict) or not inputs:
        raise ReceiptError("the layout receipt names no input files")
    for name, digest in inputs.items():
        if not isinstance(digest, str) or len(digest) != 64:
            raise ReceiptError("the layout receipt's digest for %s is not a SHA-256" % name)
    if not isinstance(receipt.get("digest"), str) or len(receipt["digest"]) != 64:
        raise ReceiptError("the layout receipt carries no combined digest")
    if not isinstance(receipt.get("counts"), dict):
        raise ReceiptError("the layout receipt carries no counts")
    return receipt


def compare(root, receipt):
    """Every way the receipt and the tree disagree, as plain sentences, in sorted order.

    An empty list means the receipt was made from exactly these bytes.
    """
    problems = []
    recorded = receipt.get("inputs") or {}
    try:
        current = input_digests(root)
    except (OSError, LookupError) as broken:
        raise ReceiptError(
            "an input the receipt names cannot be read from the tree: %s" % broken) from broken
    for name in sorted(set(recorded) | set(current)):
        if name not in current:
            problems.append("%s is in the receipt but not in the tree" % name)
        elif name not in recorded:
            problems.append("%s is in the tree but not in the receipt" % name)
        elif recorded[name] != current[name]:
            problems.append("%s changed since the receipt was made (receipt sha256=%s,"
                            " tree sha256=%s)" % (name, recorded[name], current[name]))
    if not problems and receipt.get("digest") != combined_digest(current):
        problems.append("the receipt's combined digest does not match its own input digests")
    return problems
