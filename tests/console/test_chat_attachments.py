"""A send's identity includes its ordered attachments.

``chat.py`` stores a message's text, its reply target and the uploads it carries. A
retry replays that exact combination; the same send id carrying different content is a
conflict, never a successful replay. The assistant is sent the files in the order the
operator selected them, not in upload-completion order.

The app, fake relay and HTTP helpers come from ``test_chat.py``: these cases drive the
same vertical slice and only add the attachment identity around it.
"""

from __future__ import annotations

import base64
import secrets

import pytest

from test_chat import (
    MAIN, _App, _FakeRelay, _PNG, _call, _cookie, _drive, _status_of, _transcript,
    _upload,
)


@pytest.fixture()
def pwa(monkeypatch, tmp_path):
    """The same app, fake relay and temporary database the chat suite drives."""
    relay = _FakeRelay()
    app = _App(monkeypatch, tmp_path)
    app.engine_on(relay.url)
    app.relay = relay
    yield app
    app.stop()
    relay.stop()


def _send_with(ns, text, client_id, attachments=None, *, reply_to="", cookie=None):
    body = {"client_message_id": client_id, "text": text, "reply_to": reply_to}
    if attachments is not None:
        body["attachments"] = attachments
    return _call(ns, "POST", "/api/service-jobs/chat/threads/%s/messages" % MAIN,
                 body, cookie=cookie or _cookie(ns))


def _ids(*uploaded):
    return [body["attachment"]["attachment_id"] for body in uploaded]


def test_the_provider_payload_keeps_the_owner_selection_order(pwa):
    """Two text files uploaded first/second and selected second/first reach the assistant in that order."""
    cookie = _cookie(pwa)
    first = _upload(pwa, b"first file\n", "text/plain", "first.txt", cookie=cookie)
    second = _upload(pwa, b"second file\n", "text/plain", "second.txt", cookie=cookie)
    assert first[0] == 200 and second[0] == 200
    first_id, second_id = _ids(first[1], second[1])

    status, sent, _ = _send_with(pwa, "Both files", "attach-order-0001",
                                 [second_id, first_id], cookie=cookie)
    assert status == 200, sent
    message = sent["message"]
    assert [item["attachment_id"] for item in message["attachments"]] == [second_id, first_id]

    _drive(pwa, until=lambda: _status_of(pwa, message["message_id"]) == "replied")
    submit = pwa.relay.submits[-1]
    assert submit["input"].index("[Attached file: second.txt]") < \
        submit["input"].index("[Attached file: first.txt]")
    assert submit["input"] == (
        "Both files\n\n[Attached file: second.txt]\n```\nsecond file\n\n```"
        "\n\n[Attached file: first.txt]\n```\nfirst file\n\n```")


def test_a_reused_send_id_with_different_content_is_a_conflict_not_a_replay(pwa):
    """The send id is the identity of text, reply target and the ordered attachment ids."""
    cookie = _cookie(pwa)
    first = _upload(pwa, b"first\n", "text/plain", "first.txt", cookie=cookie)
    third = _upload(pwa, b"third\n", "text/plain", "third.txt", cookie=cookie)
    first_id, third_id = _ids(first[1], third[1])
    client_id = "attach-replay-0001"

    status, original, _ = _send_with(pwa, "Look at this", client_id, [first_id], cookie=cookie)
    assert status == 200 and original["replayed"] is False
    message_id = original["message"]["message_id"]

    # The exact same combination is the same message, returned once.
    status, replay, _ = _send_with(pwa, "Look at this", client_id, [first_id], cookie=cookie)
    assert status == 200 and replay["replayed"] is True
    assert replay["message"]["message_id"] == message_id
    owners = [item for item in _transcript(pwa) if item["author"] == "owner"]
    assert [item["message_id"] for item in owners] == [message_id]

    # A different file under the same id is a conflict, and stores nothing new.
    status, conflict, _ = _send_with(pwa, "Look at this", client_id, [third_id], cookie=cookie)
    assert status == 409 and conflict["error"] == "client_message_id_conflict"
    assert conflict["message_id"] == message_id
    owners = [item for item in _transcript(pwa) if item["author"] == "owner"]
    assert [item["message_id"] for item in owners] == [message_id]


def test_two_image_only_messages_with_the_same_default_caption_are_two_messages(pwa):
    """Two image-only sends share the default caption yet stay two messages, not one collapsed send.

    The caption the page puts in front of the assistant is identical for both, so identity
    cannot rest on the text alone.
    """
    cookie = _cookie(pwa)
    gif = b"GIF87a" + b"\x00" * 20
    first_png = _upload(pwa, _PNG, "image/png", "one.png", cookie=cookie)
    first_gif = _upload(pwa, gif, "image/gif", "one.gif", cookie=cookie)
    second_png = _upload(pwa, _PNG, "image/png", "two.png", cookie=cookie)
    second_gif = _upload(pwa, gif, "image/gif", "two.gif", cookie=cookie)
    first_png_id, first_gif_id = _ids(first_png[1], first_gif[1])
    second_png_id, second_gif_id = _ids(second_png[1], second_gif[1])
    caption = "(see the attachment)"

    status, one, _ = _send_with(pwa, caption, "image-only-0001",
                                [first_gif_id, first_png_id], cookie=cookie)
    status_two, two, _ = _send_with(pwa, caption, "image-only-0002",
                                    [second_gif_id, second_png_id], cookie=cookie)
    assert status == 200 and status_two == 200
    assert one["replayed"] is False and two["replayed"] is False
    assert one["message"]["message_id"] != two["message"]["message_id"]
    assert [item["attachment_id"] for item in one["message"]["attachments"]] == [
        first_gif_id, first_png_id]
    assert [item["attachment_id"] for item in two["message"]["attachments"]] == [
        second_gif_id, second_png_id]
    owners = sorted((item for item in _transcript(pwa) if item["author"] == "owner"),
                    key=lambda item: item["seq"])
    assert [item["text"] for item in owners] == [caption, caption]

    _drive(pwa, until=lambda: _status_of(pwa, two["message"]["message_id"]) == "replied")
    gif_url = "data:image/gif;base64," + base64.b64encode(gif).decode()
    png_url = "data:image/png;base64," + base64.b64encode(_PNG).decode()
    sent_images = [submit["images"] for submit in pwa.relay.submits if submit["images"]]
    assert sent_images == [[gif_url, png_url], [gif_url, png_url]]


def test_a_reply_target_change_under_the_same_send_id_is_a_conflict(pwa):
    cookie = _cookie(pwa)
    parent = _send_with(pwa, "The earlier question", "attach-parent-0001", cookie=cookie)[1]
    parent_id = parent["message"]["message_id"]
    upload = _upload(pwa, b"note\n", "text/plain", "note.txt", cookie=cookie)
    attachment_id = _ids(upload[1])[0]
    client_id = "attach-reply-" + secrets.token_hex(4)

    status, original, _ = _send_with(pwa, "The answer", client_id, [attachment_id],
                                     reply_to=parent_id, cookie=cookie)
    assert status == 200 and original["replayed"] is False
    status, same, _ = _send_with(pwa, "The answer", client_id, [attachment_id],
                                 reply_to=parent_id, cookie=cookie)
    assert status == 200 and same["replayed"] is True
    assert same["message"]["message_id"] == original["message"]["message_id"]

    status, conflict, _ = _send_with(pwa, "The answer", client_id, [attachment_id],
                                     reply_to="", cookie=cookie)
    assert status == 409 and conflict["error"] == "client_message_id_conflict"
    assert conflict["message_id"] == original["message"]["message_id"]
