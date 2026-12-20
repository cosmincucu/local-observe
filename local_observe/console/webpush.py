"""Web Push transport — VAPID auth + RFC 8291 E2E payload encryption + send.

This module is the real implementation behind the console's ``send_push`` call: it produces
the actual Web Push protocol bytes, so it may (and does) use ``cryptography`` rather than a
standard-library-only floor.

Two independent properties, both required of every push:

1. **VAPID (RFC 8292)** — every push carries a signed JWT (ES256 over P-256) in
   the ``Authorization`` header, issued against the SAME application-server
   public key the browser subscribed with. The push service verifies the
   signature before delivering, so no third party can spam the operator's
   subscription.
2. **RFC 8291 (``aes128gcm``) E2E payload encryption** — the payload is
   encrypted to the receiver's ``p256dh``/``auth`` keys with an ephemeral P-256
   ECDH + HKDF + AES-128-GCM. The push service only ever sees ciphertext; the
   plaintext ("Approve remediation …") is NEVER stored or readable at rest on
   any relay. This is the E2E half that makes the rail structurally unable to
   show the payload to anyone but the phone.

Endpoints have no standard DNS, so sending is a plain HTTPS POST to the
subscription's ``endpoint`` URL with the payload as the body and
``TTL``/``Urgency`` headers.

Four wire formats are easy to get subtly wrong; each follows its RFC, and the
encryption is pinned by the RFC 8291 Appendix A known-answer vector:

* the application-server key (``applicationServerKey`` and the VAPID ``k``
  parameter) is the 65-octet uncompressed X9.62 point, base64url, unpadded
  (RFC 8292 §3.2/§4.1);
* the JWS ES256 signature is the raw 64-octet ``R‖S``, not the DER
  ``ECDSA-Sig-Value`` (RFC 7518 §3.4);
* the ``aes128gcm`` header block is ``salt(16)‖rs(4)‖idlen(1)‖keyid(idlen)``
  with ``keyid`` = the 65-octet ephemeral point (RFC 8188 §2.1, RFC 8291 §4);
* the plaintext carries the padding-delimiter octet ``0x02`` before encryption
  (RFC 8188 §2, RFC 8291 §4).
"""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.request
from urllib.error import URLError

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_CURVE = ec.SECP256R1()
_IS_INFO = b"WebPush: info\x00"
_CEK_INFO = b"Content-Encoding: aes128gcm\x00"
_NONCE_INFO = b"Content-Encoding: nonce\x00"
# RFC 8291 §4: the keyid "is the uncompressed point form defined in [X9.62]
# (that is, a 65-octet sequence that starts with a 0x04 octet)".
_POINT_LEN = 65
# RFC 8291 §4 / RFC 8188 §2: single record, so its padding delimiter is 0x02.
_LAST_RECORD_DELIMITER = 0x02
_RECORD_SIZE = 4096
# RFC 8291 §4: "A push service is not required to support more than 4096 octets
# of payload body … Absent header (86 octets), padding (minimum 1 octet), and
# expansion for AEAD_AES_128_GCM (16 octets), this equates to, at most, 3993
# octets of plaintext."
_MAX_PLAINTEXT = _RECORD_SIZE - 86 - 1 - 16  # = 3993


def b64url_decode(data: str) -> bytes:
    """URL-safe base64 decode without padding (Web Push key/wire format)."""
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def b64url_encode(data: bytes) -> str:
    """URL-safe base64 encode without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


# -- key management ----------------------------------------------------------


def _public_point(public_key: ec.EllipticCurvePublicKey) -> bytes:
    """The 65-octet uncompressed X9.62 point (``0x04 ‖ X ‖ Y``) of a P-256 key.

    This — not the SubjectPublicKeyInfo DER — is what both the browser and the
    push service are asked to match on. RFC 8292 §3.2: *"The 'k' parameter
    includes an ECDSA public key [FIPS186] in uncompressed form [X9.62] that is
    encoded using base64url encoding [RFC7515]."* §4.1 asks for the same form in
    the subscription body, and the Push API's ``applicationServerKey`` is fed
    straight to that subscription: a DER there is an ``InvalidAccessError``.
    """
    point = public_key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    assert len(point) == _POINT_LEN and point[0] == 0x04  # no compression offered
    return point


def generate_vapid_keys() -> tuple[str, str]:
    """Generate a VAPID application-server keypair.

    Returns ``(public_b64url, private_pem)``. ``public_b64url`` is the 65-byte
    uncompressed X9.62 point, base64url without padding — the exact byte string
    passed to ``pushManager.subscribe({applicationServerKey})`` AND sent as the
    ``k`` parameter of the ``Authorization: vapid`` header, so they must be
    identical (RFC 8292 §3.2 + §4.1). It must not be the 91-byte SPKI DER: no
    browser accepts that in ``applicationServerKey`` (it raises
    ``InvalidAccessError``) and no push service can compare it against a
    subscription. ``private_pem`` is the PKCS8 PEM used to sign each JWT — and
    only that: RFC 8292 §3.2 *"An application server MUST select a different
    private key for the key exchange [RFC8291] and signing the authentication
    token"*, which is why ``encrypt_payload`` mints an ephemeral key per
    message instead of reusing this one.
    """
    private = ec.generate_private_key(_CURVE)
    public_b64url = b64url_encode(_public_point(private.public_key()))
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return public_b64url, private_pem


def _load_private_key(private_pem: str) -> ec.EllipticCurvePrivateKey:
    return serialization.load_pem_private_key(private_pem.encode("ascii"), password=None)


# -- VAPID -------------------------------------------------------------------


def checked_subject(subject: str) -> str:
    """The VAPID contact (RFC 8292 section 2.1) an installation configured, or ``ValueError``.

    A push service uses it to reach the sender about a misbehaving application server, so it
    must be the installation's own ``mailto:`` or ``https:`` contact. There is no default.
    """
    if (not isinstance(subject, str) or len(subject) > 256
            or not subject.startswith(("mailto:", "https://"))
            or len(subject) <= len("mailto:")
            or any(ord(char) <= 32 or ord(char) > 126 for char in subject)):
        raise ValueError("a push contact (mailto: or https: URL) must be configured")
    return subject


def sign_vapid(
    private_pem: str,
    audience: str,
    subject: str,
    ttl_seconds: int = 12 * 3600,
) -> str:
    """Sign a VAPID JWT (ES256) for ``audience`` (the push endpoint origin).

    ``audience`` is the ORIGIN (scheme://host[:port]) of the subscription's
    ``endpoint`` URL — RFC 8292 §2: *"An 'aud' (Audience) claim in the token
    MUST include the Unicode serialization of the origin (Section 6.1 of
    [RFC6454]) of the push resource URL. This binds the token to a specific push
    service"*, which is also why one token serves every message to that push
    service. The push service validates ``aud`` before delivering (RFC 8292 §6
    lists a wrong origin among the conditions it rejects), part of why a relay
    cannot replay one of our pushes elsewhere.

    The default ``ttl_seconds`` (12 h) obeys the same section: *"An 'exp' claim
    MUST NOT be more than 24 hours from the time of the request"*; a push
    service rejects a token further out than that (§6). Nothing here enforces it
    on a caller that passes a bigger number, so raising this default is a
    deliberate edit rather than an accident.
    """
    header = {"typ": "JWT", "alg": "ES256"}
    payload = {"aud": audience, "exp": int(time.time()) + ttl_seconds, "sub": checked_subject(subject)}
    signing_input = (
        b64url_encode(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    )
    der = _load_private_key(private_pem).sign(
        signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256())
    )
    # RFC 7518 §3.4: "Turn R and S into octet sequences in big-endian order,
    # with each array being … 32 octets long. The octet sequence representations
    # MUST NOT be shortened to omit any leading zero octets contained in the
    # values… Concatenate the two octet sequences in the order R and then S… The
    # resulting 64-octet sequence is the JWS Signature value." Validation "MUST"
    # fail on anything but 64 octets. `cryptography` hands back the DER
    # ECDSA-Sig-Value (~70-72 octets), which is not the wire form and must not
    # be sent as the signature.
    r, s = decode_dss_signature(der)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{signing_input}.{b64url_encode(signature)}"


# -- RFC 8291 payload encryption ---------------------------------------------


def _hkdf(prk: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(prk)


def _new_server_key() -> ec.EllipticCurvePrivateKey:
    """One fresh ephemeral P-256 keypair per message (RFC 8291 §3.1).

    A named seam, not an inline call: it is what RFC 8291 Appendix A's
    known-answer test pins (the RFC publishes the sender's private scalar), and
    a random input that cannot be pinned is a random input that cannot be
    checked byte-for-byte.
    """
    return ec.generate_private_key(_CURVE)


def _new_salt() -> bytes:
    """One fresh 16-octet salt per message (RFC 8188 §2.1: the same salt MUST
    NOT be reused for two payload bodies under the same keying material).
    The other seam RFC 8291 Appendix A's known-answer test pins."""
    return os.urandom(16)


def encrypt_payload(p256dh_b64url: str, auth_b64url: str, plaintext: bytes) -> bytes:
    """RFC 8291 (``aes128gcm``) encrypt ``plaintext`` to a push subscription.

    Returns the whole request body the push service will relay: the RFC 8188
    §2.1 header block followed by the single record —

        salt(16) ‖ rs(4, big-endian) ‖ idlen(1)=65 ‖ keyid(65 = as_public) ‖
        AES-128-GCM(plaintext ‖ 0x02)

    i.e. 86 header octets + ciphertext + the 16-octet tag. The receiver's
    browser decrypts it with its own P-256 private key; only ciphertext leaves
    this process.

    Raises ``ValueError`` on a ``p256dh`` that is not a point on P-256, or on a
    plaintext longer than RFC 8291 §4's 3993 octets: this module emits a single
    record (as §4 requires), so a longer card cannot be delivered conformantly
    and must fail here rather than at the phone.
    """
    if len(plaintext) > _MAX_PLAINTEXT:
        raise ValueError(
            f"push plaintext is {len(plaintext)} octets; RFC 8291 §4 caps one single-record "
            f"message at {_MAX_PLAINTEXT} (4096 − 86 header − 1 delimiter − 16 tag)"
        )
    receiver_public = ec.EllipticCurvePublicKey.from_encoded_point(
        _CURVE, b64url_decode(p256dh_b64url)
    )
    # Ephemeral server ECDH keypair — one per message; NOT the VAPID signing key
    # (RFC 8292 §3.2 forbids reusing it for the key exchange).
    server_private = _new_server_key()
    as_public = _public_point(server_private.public_key())
    receiver_raw = _public_point(receiver_public)

    shared_secret = server_private.exchange(ec.ECDH(), receiver_public)

    # PRK_key → IKM: RFC 8291 §3.3/§3.4 — HKDF-SHA-256 over the ECDH shared
    # secret, salted with the 16-octet auth secret, keyed with
    #     key_info = "WebPush: info" || 0x00 || ua_public || as_public
    # (both points uncompressed, 65 octets each; the string itself is NOT
    # NUL-terminated, the 0x00 is a separate octet).
    auth_secret = b64url_decode(auth_b64url)  # 16 octets, RFC 8291 §3.2
    ikm = _hkdf(shared_secret, salt=auth_secret, info=_IS_INFO + receiver_raw + as_public, length=32)

    # RFC 8188 §2.2/§2.3: the content-encryption key and nonce come from that
    # IKM with the per-message salt and the two info strings.
    salt = _new_salt()
    content_encryption_key = _hkdf(ikm, salt, _CEK_INFO, 16)
    nonce = _hkdf(ikm, salt, _NONCE_INFO, 12)
    # RFC 8188 §2: "Each record contains a single padding delimiter octet
    # followed by any number of zero octets. The last record uses a padding
    # delimiter octet set to the value 2" — and RFC 8291 §4 forces a single
    # record, so 0x02 is the last octet of the plaintext. Without it the
    # browser "MUST … discard the message" (RFC 8291 §4).
    padded = plaintext + bytes([_LAST_RECORD_DELIMITER])
    ciphertext = AESGCM(content_encryption_key).encrypt(nonce, padded, None)

    header = salt + _RECORD_SIZE.to_bytes(4, "big") + bytes([len(as_public)]) + as_public
    return header + ciphertext


# -- sending -----------------------------------------------------------------


def send_push(
    endpoint: str,
    p256dh_b64url: str,
    auth_b64url: str,
    plaintext_payload: bytes,
    private_pem: str,
    public_b64url: str,
    subject: str,
    ttl: int = 120,
    urgency: str = "high",
) -> dict:
    """E2E-encrypt + VAPID-sign + deliver one push to ``endpoint``.

    Returns a dict with HTTP status + reason. Raises ``URLError`` on a network
    failure so the caller can audit a degraded send (never auto-approve)."""
    record = encrypt_payload(p256dh_b64url, auth_b64url, plaintext_payload)
    audience = _endpoint_origin(endpoint)
    token = sign_vapid(private_pem, audience, subject)
    request = urllib.request.Request(
        endpoint,
        data=record,
        method="POST",
        headers={
            "Authorization": f"vapid t={token}, k={public_b64url}",
            # RFC 8291 §4: "The Content-Encoding header field therefore has
            # exactly one value, which is 'aes128gcm'." A push service that
            # cannot see it has no way to know what the body is.
            "Content-Encoding": "aes128gcm",
            "Content-Type": "application/octet-stream",
            "TTL": str(ttl),
            "Urgency": urgency,
        },
    )
    with urllib.request.urlopen(request, timeout=10) as resp:  # noqa: S310 (expected https endpoint)
        return {"status": resp.status, "reason": resp.reason}


def _endpoint_origin(endpoint: str) -> str:
    from urllib.parse import urlsplit

    parts = urlsplit(endpoint)
    origin = f"{parts.scheme}://{parts.netloc}"
    if parts.port in (None, 80, 443):
        # strip the default port to match the browser's Origin semantics
        host = parts.hostname
        origin = f"{parts.scheme}://{host}"
    return origin
