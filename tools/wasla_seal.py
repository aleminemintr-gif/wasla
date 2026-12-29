#!/usr/bin/env python3
"""WASLA/1.1 — الأظرفة المختومة.

العميل يختم الدور إلى المفتاح العام للعقل، فلا يرى الجسر إلا حزمة معتمة.
الختم هجين: مفتاح مؤقت X25519 لكل رسالة، ثم HKDF-SHA256، ثم AES-256-GCM.

ثلاث قواعد لا تُخترق هنا:
  • لا سقوط إلى نصّ صريح. أي خطأ في الظرف يرفع SealError.
  • لا يُطبع مفتاح خاص ولا يُسجَّل.
  • المفتاح الخاص لا يُرسل إلى الجسر، ولا يخرج من جهاز من يملكه.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 1
ALG = "X25519-HKDF-SHA256-AES256GCM"
INFO = b"wasla/1.1 sealed envelope"


class SealError(Exception):
    """الظرف غير صالح. لا بديل: لا يُعاد النصّ الصريح أبداً."""


# --------------------------------------------------------------------- base64
def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + pad)
    except Exception as exc:
        raise SealError(f"bad base64: {exc}") from exc


# ----------------------------------------------------------------------- keys
def new_private() -> bytes:
    return X25519PrivateKey.generate().private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_of(private_raw: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(private_raw).public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def key_id(public_raw: bytes) -> str:
    return "wk_" + hashlib.sha256(public_raw).hexdigest()[:16]


def save_private(path: str, private_raw: bytes) -> None:
    """يكتب المفتاح الخاص بصلاحية 0600 ولا يطبعه."""
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"version": VERSION, "alg": ALG,
                   "private_key": b64e(private_raw),
                   "public_key": b64e(public_of(private_raw))}, f)
    os.chmod(path, 0o600)


def load_private(path: str) -> bytes:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    raw = b64d(data["private_key"])
    if len(raw) != 32:
        raise SealError("private key is not 32 bytes")
    return raw


def public_document(path: str) -> dict:
    """ما يُنشر على الجسر: المفتاح العام وحده."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    pub = b64d(data["public_key"])
    return {"v": VERSION, "alg": ALG, "kid": key_id(pub), "public_key": b64e(pub)}


# ------------------------------------------------------------------- envelope
def _derive(shared: bytes, nonce: bytes, kid: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=nonce,
                info=INFO + b"|" + kid.encode()).derive(shared)


def seal_with_ephemeral(recipient_public: bytes, plaintext: bytes, kid: str | None = None):
    """يختم نصّاً، ويعيد الظرف ومعه المفتاح المؤقت الخاص.

    المفتاح المؤقت لا يُرسل: منه يُفتح الجواب الذي يُختم إلى مفتاحه العام.
    """
    if len(recipient_public) != 32:
        raise SealError("recipient public key is not 32 bytes")
    kid = kid or key_id(recipient_public)
    ephemeral_private = new_private()
    ephemeral_public = public_of(ephemeral_private)
    shared = X25519PrivateKey.from_private_bytes(ephemeral_private).exchange(
        X25519PublicKey.from_public_bytes(recipient_public))
    nonce = os.urandom(12)
    key = _derive(shared, nonce, kid)
    aad = f"wasla/1.1|{kid}".encode()
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    envelope = {"v": VERSION, "alg": ALG, "kid": kid,
                "epk": b64e(ephemeral_public), "nonce": b64e(nonce), "ct": b64e(ct)}
    return envelope, ephemeral_private


def seal(recipient_public: bytes, plaintext: bytes, kid: str | None = None) -> dict:
    """يختم نصّاً إلى مفتاح عام. يعيد ظرفاً قابلاً للنقل كما هو."""
    envelope, _ = seal_with_ephemeral(recipient_public, plaintext, kid)
    return envelope


def open_envelope(private_raw: bytes, envelope: dict, expect_kid: str | None = None) -> bytes:
    """يفتح ظرفاً بالمفتاح الخاص. يرفع SealError عند أي خلل، ولا يعيد شيئاً غيره."""
    if not isinstance(envelope, dict):
        raise SealError("envelope is not an object")
    if int(envelope.get("v") or 0) != VERSION:
        raise SealError("unsupported envelope version")
    if envelope.get("alg") != ALG:
        raise SealError("unsupported envelope algorithm")
    kid = str(envelope.get("kid") or "")
    if expect_kid and kid != expect_kid:
        raise SealError("envelope is addressed to another key")
    try:
        ephemeral_public = b64d(envelope["epk"])
        nonce = b64d(envelope["nonce"])
        ct = b64d(envelope["ct"])
    except KeyError as exc:
        raise SealError(f"envelope is missing {exc.args[0]}") from exc
    if len(ephemeral_public) != 32 or len(nonce) != 12:
        raise SealError("bad envelope field sizes")
    shared = X25519PrivateKey.from_private_bytes(private_raw).exchange(
        X25519PublicKey.from_public_bytes(ephemeral_public))
    key = _derive(shared, nonce, kid)
    aad = f"wasla/1.1|{kid}".encode()
    try:
        return AESGCM(key).decrypt(nonce, ct, aad)
    except Exception as exc:
        raise SealError("envelope did not open: wrong key, wrong recipient or tampered") from exc


# ------------------------------------------------------------------- helpers
def seal_json(recipient_public: bytes, obj, kid: str | None = None) -> dict:
    return seal(recipient_public, json.dumps(obj, ensure_ascii=False).encode(), kid)


def open_json(private_raw: bytes, envelope: dict, expect_kid: str | None = None):
    return json.loads(open_envelope(private_raw, envelope, expect_kid).decode())


def fingerprint(envelope: dict) -> str:
    """بصمة الظرف، لتتبّع الدور بلا قراءته."""
    return "env_" + hashlib.sha256(
        json.dumps(envelope, sort_keys=True).encode()).hexdigest()[:16]
