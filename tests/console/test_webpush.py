"""Tests for ``webpush.py``: the four wire formats a push service and a browser enforce.

It loads the SHIPPED file and runs its key generation, JWT signing, payload
encryption and send wiring against a receiver keypair minted here. The push
service is a recorded `urlopen`; nothing leaves the process.

`cryptography` is the console container's runtime dependency (requirements.txt),
not the console's stdlib-only floor, so it may be absent in the base-deps CI
job. When it is, the import seam is stubbed in `sys.modules` so the module
still loads and its pure helpers run; the tests that need real primitives are
skipped with that reason and run in any environment that has the package.

The four wire formats, and what pins each (all measured on the shipped module,
never on a re-implementation of it here):

  * the advertised application-server key is the 65-byte uncompressed X9.62
    point, base64url unpadded — RFC 8292 §3.2 ("The 'k' parameter includes an
    ECDSA public key … in uncompressed form [X9.62] … encoded using base64url
    encoding") and §4.1 for the subscription body;
  * the JWS ES256 signature is the raw 64-byte `R‖S` — RFC 7518 §3.4 ("The
    resulting 64-octet sequence is the JWS Signature value"; validation "MUST"
    fail on any other length);
  * the `aes128gcm` header is `salt(16)‖rs(4)‖idlen(1)=65‖keyid(as_public)` —
    RFC 8188 §2.1 plus RFC 8291 §4 (the keyid is "a 65-octet sequence that
    starts with a 0x04 octet");
  * the (single, last) record's plaintext ends in the padding delimiter 0x02 —
    RFC 8188 §2, and RFC 8291 §4 makes a receiver discard the message if it is
    anything else.

Round-tripping our encryptor through our own receiver proves the two halves
agree; it cannot prove either matches the RFC.
`test_rfc_8291_appendix_a_ciphertext_is_reproduced_byte_for_byte` is the check
that does not trust us: it pins the encryptor's two random inputs to the values
the RFC publishes and requires our bytes to equal the RFC's.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import os
import sys
import time
import types
import urllib.error

import pytest

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover - depends on the CI job's installs
    HAVE_CRYPTO = False

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(REPO, "local_observe", "console", "webpush.py")

crypto = pytest.mark.skipif(
    not HAVE_CRYPTO,
    reason="`cryptography` is the lo-console container's dependency, not local-observe's; the wire-format tests need the real primitives")

# ── RFC 8291 §5 + Appendix A, as published at rfc-editor.org ───────────────────
# https://www.rfc-editor.org/rfc/rfc8291.txt — every base64url blob below is the
# RFC's own text with its presentation whitespace removed (Appendix A says of
# them: "The base64url values in these examples include whitespace that can be
# removed"). §5's `Content-Length: 145` is one octet more than its own base64
# decodes to; the bytes are what a receiver gets, so the bytes are what is used.
RFC_PLAINTEXT = b"When I grow up, I want to be a watermelon"
RFC_AS_PRIVATE = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"
RFC_AS_PUBLIC = ("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIg"
                 "Dll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8")
RFC_UA_PRIVATE = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"
RFC_UA_PUBLIC = ("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4")
RFC_SALT = "DGv6ra1nlYgDCS1FRnbzlw"
RFC_AUTH_SECRET = "BTBZMqHH6r4Tts7J_aSIgg"  # gitleaks:allow — RFC 8291 Appendix A published test vector, not a secret
RFC_HEADER = ("DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml"
              "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8")
RFC_CIPHERTEXT = "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ"
RFC_BODY = ("DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml"
            "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT"
            "pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN")


def _stub_cryptography(monkeypatch):
    """Enough of the import surface for `webpush.py` to load without the package."""
    names = ["cryptography", "cryptography.hazmat", "cryptography.hazmat.primitives",
             "cryptography.hazmat.primitives.hashes", "cryptography.hazmat.primitives.serialization",
             "cryptography.hazmat.primitives.asymmetric", "cryptography.hazmat.primitives.asymmetric.ec",
             "cryptography.hazmat.primitives.asymmetric.utils",
             "cryptography.hazmat.primitives.ciphers", "cryptography.hazmat.primitives.ciphers.aead",
             "cryptography.hazmat.primitives.kdf", "cryptography.hazmat.primitives.kdf.hkdf"]
    mods = {n: types.ModuleType(n) for n in names}
    for n in names:
        parent, _, child = n.rpartition(".")
        if parent:
            setattr(mods[parent], child, mods[n])
    mods["cryptography.hazmat.primitives.asymmetric.ec"].SECP256R1 = lambda: "P-256 (stub)"
    mods["cryptography.hazmat.primitives.asymmetric.utils"].decode_dss_signature = lambda sig: (0, 0)
    mods["cryptography.hazmat.primitives.ciphers.aead"].AESGCM = object
    mods["cryptography.hazmat.primitives.kdf.hkdf"].HKDF = object
    for n, mod in mods.items():
        monkeypatch.setitem(sys.modules, n, mod)


@pytest.fixture()
def wp(monkeypatch):
    if not HAVE_CRYPTO:
        _stub_cryptography(monkeypatch)
    spec = importlib.util.spec_from_file_location("assistant_webpush_under_test", SCRIPT)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _receiver(wp):
    """A browser-side subscription: P-256 keypair (p256dh = uncompressed point) + 16-byte auth secret."""
    private = ec.generate_private_key(ec.SECP256R1())
    point = private.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    auth = os.urandom(16)
    return private, point, wp.b64url_encode(point), wp.b64url_encode(auth), auth


def _x962(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.X962,
                                   serialization.PublicFormat.UncompressedPoint)


def _rfc_as_private_key(wp) -> ec.EllipticCurvePrivateKey:
    """The RFC's ephemeral application-server key, from its published scalar."""
    key = ec.derive_private_key(int.from_bytes(wp.b64url_decode(RFC_AS_PRIVATE), "big"), ec.SECP256R1())
    assert _x962(key.public_key()) == wp.b64url_decode(RFC_AS_PUBLIC), "the published pair is what we decoded"
    return key


def _pin_randomness(wp, monkeypatch):
    """Drive `encrypt_payload` from the RFC's inputs by pinning its two seams."""
    monkeypatch.setattr(wp, "_new_server_key", lambda: _rfc_as_private_key(wp))
    monkeypatch.setattr(wp, "_new_salt", lambda: wp.b64url_decode(RFC_SALT))


# ── pure helpers (run everywhere) ──────────────────────────────────────────────

def test_b64url_round_trips_every_length_without_padding(wp):
    for n in range(0, 8):
        data = os.urandom(n)
        enc = wp.b64url_encode(data)
        assert "=" not in enc and "+" not in enc and "/" not in enc
        assert wp.b64url_decode(enc) == data
    assert wp.b64url_decode(base64.urlsafe_b64encode(b"padded").decode()) == b"padded"


def test_endpoint_origin_is_the_audience_with_default_ports_stripped(wp):
    assert wp._endpoint_origin("https://fcm.googleapis.com:443/fcm/send/abc") == "https://fcm.googleapis.com"
    assert wp._endpoint_origin("https://updates.push.services.mozilla.com/wpush/v2/x") == "https://updates.push.services.mozilla.com"
    assert wp._endpoint_origin("http://push.local:8443/x") == "http://push.local:8443"


# ── keys and the JWT ───────────────────────────────────────────────────────────

@crypto
def test_generated_keypair_is_p256_and_the_two_halves_match(wp):
    public_b64, private_pem = wp.generate_vapid_keys()
    private = serialization.load_pem_private_key(private_pem.encode(), password=None)
    assert isinstance(private, ec.EllipticCurvePrivateKey) and private.curve.name == "secp256r1"
    # The advertised string is a raw point, decoded here as one — and it must be
    # THE public half of the PEM it was minted with. That equality is what a DER
    # wrapper in its place would break silently.
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), wp.b64url_decode(public_b64))
    assert public.public_numbers() == private.public_key().public_numbers()
    assert wp.generate_vapid_keys()[0] != public_b64, "every call mints a fresh pair"


@crypto
def test_vapid_jwt_names_the_push_origin_the_subject_and_a_bounded_expiry(wp):
    _, private_pem = wp.generate_vapid_keys()
    before = int(time.time())
    token = wp.sign_vapid(private_pem, "https://fcm.googleapis.com", "mailto:ops@example", ttl_seconds=3600)
    header, payload, signature = token.split(".")
    assert json.loads(wp.b64url_decode(header)) == {"typ": "JWT", "alg": "ES256"}
    claims = json.loads(wp.b64url_decode(payload))
    assert claims["aud"] == "https://fcm.googleapis.com" and claims["sub"] == "mailto:ops@example"
    assert before + 3600 <= claims["exp"] <= before + 3600 + 5
    assert len(wp.b64url_decode(signature)) == 64, "RFC 7518 §3.4 — `>= 64` was the weak form that blessed the DER"
    # RFC 8292 §2: "An 'exp' claim MUST NOT be more than 24 hours from the time of
    # the request"; pinned on the default, which is what send_push uses.
    default_claims = json.loads(wp.b64url_decode(wp.sign_vapid(private_pem, "https://fcm.googleapis.com", "mailto:ops@example").split(".")[1]))
    assert default_claims["exp"] - before <= 24 * 3600, "a push service rejects a token further out than this"


@crypto
def test_the_advertised_key_is_the_65_byte_uncompressed_point_a_browser_accepts(wp):
    """The SPKI DER is not a key a browser accepts: the advertised key is the raw point."""
    public_b64, private_pem = wp.generate_vapid_keys()
    raw = wp.b64url_decode(public_b64)
    assert len(raw) == 65 and raw[0] == 0x04, "RFC 8292 §3.2: 'k' is the uncompressed X9.62 point"
    assert raw[1:33] != raw[33:65], "X ‖ Y, not a repeated half-point or a padded DER"
    # The shape the two assertions above refuse: the SubjectPublicKeyInfo DER,
    # the SEQUENCE tag byte and 91 octets.
    der = serialization.load_pem_private_key(private_pem.encode(), password=None).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert (len(der), der[0]) == (91, 0x30) and der[:65] != raw and raw != der[:65]


@crypto
def test_the_jwt_signature_is_raw_r_s_that_verifies_under_the_advertised_key(wp):
    """JWS has no DER encoding: the signature is raw R || S, 32 octets each."""
    public_b64, private_pem = wp.generate_vapid_keys()
    token = wp.sign_vapid(private_pem, "https://push.example", "mailto:ops@example")
    signing_input, signature = token.rsplit(".", 1)
    sig = wp.b64url_decode(signature)
    assert len(sig) == 64, "RFC 7518 §3.4: ES256 = R || S, 32 octets each, leading zeros kept"
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), wp.b64url_decode(public_b64))
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    public.verify(encode_dss_signature(r, s), signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    # The same signature in DER: never 64 octets, so a service doing the §3.4
    # split would read the wrong integers.
    der = encode_dss_signature(r, s)
    assert der[0] == 0x30 and len(der) != 64 and der != sig


# ── RFC 8291 payload encryption ────────────────────────────────────────────────

@crypto
def test_encryption_is_end_to_end_fresh_per_message_and_bound_to_the_receiver(wp):
    _, _, p256dh, auth, _ = _receiver(wp)
    plaintext = json.dumps({"tag": "apr-1", "title": "Approve?"}).encode()
    one, two = wp.encrypt_payload(p256dh, auth, plaintext), wp.encrypt_payload(p256dh, auth, plaintext)
    assert one != two, "ephemeral key + fresh salt per message"
    assert one[:16] != two[:16] and one[21:86] != two[21:86], "both random inputs are per-message, not just one"
    for record in (one, two):
        assert plaintext not in record and b"Approve" not in record, "only ciphertext leaves the process"
        assert len(record) >= 16 + 4 + 1 + 65 + len(plaintext) + 1 + 16
    with pytest.raises(ValueError):
        wp.encrypt_payload(wp.b64url_encode(b"\x04" + b"\x00" * 64), auth, plaintext)  # not a point on P-256


@crypto
def test_the_record_header_is_salt_rs_idlen_keyid_per_rfc_8188(wp, monkeypatch):
    """The header block is salt-first, as RFC 8188 §2.1 lays it out."""
    private, point, p256dh, auth_b64, auth = _receiver(wp)
    _pin_randomness(wp, monkeypatch)  # fixed keyid + salt, so the offsets below are not luck
    record = wp.encrypt_payload(p256dh, auth_b64, b"hello")
    salt, keyid = wp.b64url_decode(RFC_SALT), wp.b64url_decode(RFC_AS_PUBLIC)
    assert record[:16] == salt, "RFC 8188 §2.1: the salt is the first 16 octets"
    assert int.from_bytes(record[16:20], "big") == 4096, "rs follows it, unsigned 32-bit big-endian"
    assert record[20] == 65, "idlen: the key id IS the 65-byte application-server point (RFC 8291 §4)"
    assert record[21:86] == keyid and keyid[0] == 0x04
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), record[21:86])
    assert _strip_padding(_decrypt_as_a_browser_would(wp, record, private, point, auth)) == b"hello"
    # The same bytes laid out keyid-first with idlen=0 last — same receiver, same
    # ciphertext, so the header layout is the only thing that can fail. §2.1 reads
    # a salt of keyid[0:16], an idlen of keyid[20] and a key that is not a point.
    old_shape = keyid + record[:20] + b"\x00" + record[86:]
    assert old_shape[:16] == keyid[:16] != salt
    with pytest.raises((ValueError, InvalidTag)):
        _decrypt_as_a_browser_would(wp, old_shape, private, point, auth)


def _decrypt_as_a_browser_would(wp, record, receiver_private, receiver_point, auth):
    """RFC 8291 §3 + RFC 8188 §2 — what the service worker's push event does.

    Deliberately an independent receiver: its own header offsets, its own HKDF
    calls, nothing shared with `webpush.py`. A mistake in the encryptor shows up
    here as a failed decryption, not as the same mistake twice.
    """
    salt, idlen = record[:16], record[20]
    as_public = record[21:21 + idlen]
    ciphertext = record[21 + idlen:]
    server_public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_public)
    shared = receiver_private.exchange(ec.ECDH(), server_public)
    ikm = HKDF(algorithm=hashes.SHA256(), length=32, salt=auth,
               info=b"WebPush: info\x00" + receiver_point + as_public).derive(shared)
    cek = HKDF(algorithm=hashes.SHA256(), length=16, salt=salt, info=b"Content-Encoding: aes128gcm\x00").derive(ikm)
    nonce = HKDF(algorithm=hashes.SHA256(), length=12, salt=salt, info=b"Content-Encoding: nonce\x00").derive(ikm)
    return AESGCM(cek).decrypt(nonce, ciphertext, None)


def _strip_padding(record_plaintext: bytes) -> bytes:
    """RFC 8188 §2 + RFC 8291 §4: the last octet of the last record is the
    padding delimiter and a receiver MUST discard the message unless it is 0x02.

    The check is not optional: a receiver that skips it accepts records a real
    browser would drop.
    """
    if not record_plaintext or record_plaintext[-1] != 0x02:
        raise ValueError(f"padding delimiter {record_plaintext[-1:]!r} is not 0x02 — RFC 8291 §4: discard")
    return record_plaintext[:-1]


@crypto
def test_a_browser_decrypting_per_the_rfcs_recovers_the_card_and_the_delimiter(wp):
    """The single record ends in the 0x02 padding delimiter, which a receiver requires."""
    private, point, p256dh, auth_b64, auth = _receiver(wp)
    plaintext = json.dumps({"tag": "apr-1", "title": "Approve?", "body": ["x"]}).encode()
    record = wp.encrypt_payload(p256dh, auth_b64, plaintext)
    padded = _decrypt_as_a_browser_would(wp, record, private, point, auth)
    assert padded == plaintext + b"\x02", "RFC 8188 §2: last record ends in the 0x02 delimiter"
    assert _strip_padding(padded) == plaintext, "and the receiver's unwrap returns the card"
    # A record with no delimiter, and a 0x01 delimiter, which RFC 8188 §2 reserves
    # for a non-last record: both are discarded above.
    for wrong in (plaintext, plaintext + b"\x01", plaintext + b"\x00", b""):
        with pytest.raises(ValueError):
            _strip_padding(wrong)


@crypto
def test_a_payload_too_big_for_one_record_is_refused_not_shipped(wp):
    """RFC 8291 §4: one record, and 4096 − 86 − 1 − 16 = 3993 octets of plaintext."""
    _, _, p256dh, auth, _ = _receiver(wp)
    assert len(wp.encrypt_payload(p256dh, auth, b"x" * 3993)) == 86 + 3993 + 1 + 16
    with pytest.raises(ValueError, match="3993"):
        wp.encrypt_payload(p256dh, auth, b"x" * 3994)


@crypto
def test_rfc_8291_appendix_a_ciphertext_is_reproduced_byte_for_byte(wp, monkeypatch):
    """The one check here that does not trust our own two halves.

    RFC 8291 §5 publishes a whole push message body and Appendix A publishes its
    inputs — including the application server's EPHEMERAL ECDH private key and
    the salt. Pinning `webpush.py`'s two random inputs (`_new_server_key`,
    `_new_salt` exist for exactly this) makes the encryptor a pure function of
    the RFC's own data, so a deviation anywhere in the header layout, the three
    HKDF info strings, the padding delimiter or the AES-GCM call is a byte
    mismatch instead of a self-consistent pair of bugs.
    """
    _pin_randomness(wp, monkeypatch)
    record = wp.encrypt_payload(RFC_UA_PUBLIC, RFC_AUTH_SECRET, RFC_PLAINTEXT)
    expected_body = wp.b64url_decode(RFC_BODY)

    assert record[:86] == wp.b64url_decode(RFC_HEADER), "Appendix A's 86-octet header"
    assert record[86:] == wp.b64url_decode(RFC_CIPHERTEXT), "Appendix A's AES-128-GCM output"
    assert record == expected_body, "and the §5 message body, all 144 octets of it"
    assert wp.b64url_encode(record) == RFC_BODY, "the wire form a push service would be handed"

    # …and the receiver half is graded against the RFC too: decrypting the
    # PUBLISHED body gives the PUBLISHED plaintext plus its delimiter.
    ua_private = ec.derive_private_key(int.from_bytes(wp.b64url_decode(RFC_UA_PRIVATE), "big"), ec.SECP256R1())
    padded = _decrypt_as_a_browser_would(wp, expected_body, ua_private,
                                         wp.b64url_decode(RFC_UA_PUBLIC), wp.b64url_decode(RFC_AUTH_SECRET))
    assert _strip_padding(padded) == RFC_PLAINTEXT

    # The negative control: move any single input and the RFC's bytes must NOT
    # come out — proof the assertions above compute something rather than compare
    # constants.
    for label, _alt in (
        ("salt", lambda: wp.encrypt_payload(RFC_UA_PUBLIC, RFC_AUTH_SECRET, RFC_PLAINTEXT)),
    ):
        monkeypatch.setattr(wp, "_new_salt", lambda: bytes([b ^ 0x01 for b in wp.b64url_decode(RFC_SALT)]))
        assert wp.encrypt_payload(RFC_UA_PUBLIC, RFC_AUTH_SECRET, RFC_PLAINTEXT) != expected_body, label
        _pin_randomness(wp, monkeypatch)
    monkeypatch.setattr(wp, "_new_server_key", lambda: ec.generate_private_key(ec.SECP256R1()))
    assert wp.encrypt_payload(RFC_UA_PUBLIC, RFC_AUTH_SECRET, RFC_PLAINTEXT) != expected_body, "ephemeral key"
    _pin_randomness(wp, monkeypatch)
    assert wp.encrypt_payload(RFC_UA_PUBLIC,
                              wp.b64url_encode(bytes([b ^ 1 for b in wp.b64url_decode(RFC_AUTH_SECRET)])),
                              RFC_PLAINTEXT) != expected_body, "auth secret"
    assert wp.encrypt_payload(RFC_UA_PUBLIC, RFC_AUTH_SECRET, RFC_PLAINTEXT + b"!") != expected_body, "plaintext"


# ── send: what actually goes over the wire ─────────────────────────────────────

class _Resp:
    status, reason = 201, "Created"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@crypto
def test_send_push_posts_the_ciphertext_with_vapid_auth_and_ttl_and_never_swallows_a_network_error(wp, monkeypatch):
    _, _, p256dh, auth, _ = _receiver(wp)
    public_b64, private_pem = wp.generate_vapid_keys()
    seen = []

    def fake_urlopen(request, timeout=None):
        seen.append(request)
        return _Resp()

    monkeypatch.setattr(wp.urllib.request, "urlopen", fake_urlopen)
    result = wp.send_push("https://fcm.googleapis.com/fcm/send/abc", p256dh, auth, b'{"tag":"apr-1"}',
                          private_pem, public_b64, "mailto:ops@example", ttl=60, urgency="normal")
    assert result == {"status": 201, "reason": "Created"}
    (req,) = seen
    assert req.full_url == "https://fcm.googleapis.com/fcm/send/abc" and req.get_method() == "POST"
    assert req.get_header("Content-type") == "application/octet-stream"
    assert req.get_header("Content-encoding") == "aes128gcm", "RFC 8291 §4: the only permitted value"
    assert (req.get_header("Ttl"), req.get_header("Urgency")) == ("60", "normal")
    authz = req.get_header("Authorization")
    assert authz.startswith("vapid t=") and authz.endswith(", k=" + public_b64)
    token = authz[len("vapid t="):-len(", k=" + public_b64)]
    assert json.loads(wp.b64url_decode(token.split(".")[1]))["aud"] == "https://fcm.googleapis.com"
    assert len(wp.b64url_decode(public_b64)) == 65, "the 'k' parameter is the point (RFC 8292 §3.2)"
    assert len(wp.b64url_decode(token.rsplit(".", 1)[1])) == 64, "and the JWT signature is raw R||S"
    assert isinstance(req.data, bytes) and b"apr-1" not in req.data
    assert len(req.data) <= 4096, "RFC 8291 §4: a push service need not accept a larger body"
    # A push-service failure propagates so the caller audits a degraded send
    # (never auto-approve).
    monkeypatch.setattr(wp.urllib.request, "urlopen",
                        lambda *a, **k: (_ for _ in ()).throw(urllib.error.URLError("push service down")))
    with pytest.raises(urllib.error.URLError):
        wp.send_push("https://fcm.googleapis.com/fcm/send/abc", p256dh, auth, b"x", private_pem, public_b64, "mailto:ops@example")


@crypto
@pytest.mark.parametrize("subject", ["", None, "ops@example", "mailto:", "http://console.example",
                                     "mailto:two words@example", "mailto:" + "a" * 260])
def test_a_push_is_not_signed_without_a_configured_contact(wp, subject):
    """RFC 8292 section 2.1: the contact is the installation's own. There is no built-in default."""
    _, private_pem = wp.generate_vapid_keys()
    with pytest.raises(ValueError):
        wp.sign_vapid(private_pem, "https://push.example", subject)
