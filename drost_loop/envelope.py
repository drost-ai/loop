"""Signed & Sealed Cryptographic Envelope for Cross-Plane Drost Loop Transport.

Byte-for-byte interoperable with the Node.js Drost Adversarial Loop controller:
- Identity: Ed25519 signing keypair + X25519 key-agreement keypair (raw 32-byte base64url).
- Signature: Ed25519 over domain-separated canonical metadata + canonical JSON body.
- Encryption: Ephemeral X25519 ECDH + HKDF-SHA256(44 bytes, salt=eph_pub||recipient_pub,
  info="drost.loop.envelope.v1") + ChaCha20-Poly1305 AEAD with header AAD.
"""
from __future__ import annotations

import base64
import json
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .contracts import canonical_json, utc_now_iso

FORMAT_LOOP_PUBLIC_IDENTITY = "drost.loop.public-identity.v1"
FORMAT_LOOP_PRIVATE_IDENTITY = "drost.loop.private-identity.v1"
FORMAT_SEALED_ENVELOPE = "drost.loop.sealed-envelope.v1"

ENVELOPE_HKDF_INFO = b"drost.loop.envelope.v1"
SIGNATURE_DOMAIN = "drost.loop.sig.v1"


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - (len(text) % 4)) % 4)
    return base64.urlsafe_b64decode(text + pad)


@dataclass(frozen=True)
class LoopPublicIdentity:
    key_id: str
    role: str
    ed25519_pub_b64u: str
    x25519_pub_b64u: str
    created_at: str
    format: str = FORMAT_LOOP_PUBLIC_IDENTITY

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "key_id": self.key_id,
            "role": self.role,
            "ed25519_pub_b64u": self.ed25519_pub_b64u,
            "x25519_pub_b64u": self.x25519_pub_b64u,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "LoopPublicIdentity":
        if raw.get("format") != FORMAT_LOOP_PUBLIC_IDENTITY:
            raise ValueError(f"unexpected public identity format: {raw.get('format')!r}")
        return cls(
            key_id=str(raw["key_id"]),
            role=str(raw["role"]),
            ed25519_pub_b64u=str(raw["ed25519_pub_b64u"]),
            x25519_pub_b64u=str(raw["x25519_pub_b64u"]),
            created_at=str(raw["created_at"]),
        )


@dataclass(frozen=True)
class LoopPrivateIdentity:
    key_id: str
    role: str
    ed25519_priv_b64u: str
    ed25519_pub_b64u: str
    x25519_priv_b64u: str
    x25519_pub_b64u: str
    created_at: str
    format: str = FORMAT_LOOP_PRIVATE_IDENTITY

    def public_identity(self) -> LoopPublicIdentity:
        return LoopPublicIdentity(
            key_id=self.key_id,
            role=self.role,
            ed25519_pub_b64u=self.ed25519_pub_b64u,
            x25519_pub_b64u=self.x25519_pub_b64u,
            created_at=self.created_at,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "key_id": self.key_id,
            "role": self.role,
            "ed25519_priv_b64u": self.ed25519_priv_b64u,
            "ed25519_pub_b64u": self.ed25519_pub_b64u,
            "x25519_priv_b64u": self.x25519_priv_b64u,
            "x25519_pub_b64u": self.x25519_pub_b64u,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "LoopPrivateIdentity":
        if raw.get("format") != FORMAT_LOOP_PRIVATE_IDENTITY:
            raise ValueError(f"unexpected private identity format: {raw.get('format')!r}")
        return cls(
            key_id=str(raw["key_id"]),
            role=str(raw["role"]),
            ed25519_priv_b64u=str(raw["ed25519_priv_b64u"]),
            ed25519_pub_b64u=str(raw["ed25519_pub_b64u"]),
            x25519_priv_b64u=str(raw["x25519_priv_b64u"]),
            x25519_pub_b64u=str(raw["x25519_pub_b64u"]),
            created_at=str(raw["created_at"]),
        )


def generate_loop_identity(role: str, *, key_id: str | None = None) -> tuple[LoopPrivateIdentity, LoopPublicIdentity]:
    if role not in {"adversarial", "customer"}:
        raise ValueError("role must be 'adversarial' or 'customer'")
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_pub = ed_priv.public_key()
    x_priv = x25519.X25519PrivateKey.generate()
    x_pub = x_priv.public_key()

    ed_priv_raw = ed_priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    ed_pub_raw = ed_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    x_priv_raw = x_priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    x_pub_raw = x_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    created_at = utc_now_iso()
    kid = key_id or f"{role}-{uuid.uuid4().hex[:12]}"
    priv = LoopPrivateIdentity(
        key_id=kid,
        role=role,
        ed25519_priv_b64u=_b64u_encode(ed_priv_raw),
        ed25519_pub_b64u=_b64u_encode(ed_pub_raw),
        x25519_priv_b64u=_b64u_encode(x_priv_raw),
        x25519_pub_b64u=_b64u_encode(x_pub_raw),
        created_at=created_at,
    )
    return priv, priv.public_identity()


def seal_loop_envelope(
    *,
    payload_type: str,
    body: Any,
    sender: LoopPrivateIdentity,
    recipient: LoopPublicIdentity,
    envelope_id: str | None = None,
    issued_at: str | None = None,
) -> dict[str, Any]:
    env_id = envelope_id or f"env_{uuid.uuid4().hex}"
    ts = issued_at or utc_now_iso()
    body_canon = canonical_json(body)
    signing_input = "\n".join(
        [
            SIGNATURE_DOMAIN,
            payload_type,
            env_id,
            sender.key_id,
            recipient.key_id,
            ts,
            body_canon,
        ]
    ).encode("utf-8")

    ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(_b64u_decode(sender.ed25519_priv_b64u))
    sig = ed_priv.sign(signing_input)

    inner = {
        "payload_type": payload_type,
        "envelope_id": env_id,
        "sender_key_id": sender.key_id,
        "recipient_key_id": recipient.key_id,
        "issued_at": ts,
        "body": body,
        "ed25519_sig_b64u": _b64u_encode(sig),
    }
    plaintext = json.dumps(inner, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    recipient_pub_raw = _b64u_decode(recipient.x25519_pub_b64u)
    recipient_x_pub = x25519.X25519PublicKey.from_public_bytes(recipient_pub_raw)
    shared = eph_priv.exchange(recipient_x_pub)

    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=44,
        salt=eph_pub_raw + recipient_pub_raw,
        info=ENVELOPE_HKDF_INFO,
    ).derive(shared)
    key, nonce = derived[:32], derived[32:44]
    aad = f"{FORMAT_SEALED_ENVELOPE}:{env_id}:{sender.key_id}:{recipient.key_id}".encode("utf-8")

    ct_and_tag = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    ciphertext, tag = ct_and_tag[:-16], ct_and_tag[-16:]

    return {
        "format": FORMAT_SEALED_ENVELOPE,
        "envelope_id": env_id,
        "sender_key_id": sender.key_id,
        "recipient_key_id": recipient.key_id,
        "eph_x25519_pub_b64u": _b64u_encode(eph_pub_raw),
        "ciphertext_b64u": _b64u_encode(ciphertext),
        "tag_b64u": _b64u_encode(tag),
    }


def open_loop_envelope(
    *,
    envelope: dict[str, Any],
    recipient: LoopPrivateIdentity,
    expected_sender: LoopPublicIdentity,
    expected_payload_type: str | None = None,
) -> dict[str, Any]:
    if envelope.get("format") != FORMAT_SEALED_ENVELOPE:
        raise ValueError(f"unsupported envelope format: {envelope.get('format')!r}")
    if envelope.get("recipient_key_id") != recipient.key_id:
        raise ValueError(
            f"envelope recipient_key_id {envelope.get('recipient_key_id')!r} != {recipient.key_id!r}"
        )
    if envelope.get("sender_key_id") != expected_sender.key_id:
        raise ValueError(
            f"envelope sender_key_id {envelope.get('sender_key_id')!r} != {expected_sender.key_id!r}"
        )

    env_id = str(envelope["envelope_id"])
    eph_pub_raw = _b64u_decode(str(envelope["eph_x25519_pub_b64u"]))
    recipient_pub_raw = _b64u_decode(recipient.x25519_pub_b64u)
    recipient_x_priv = x25519.X25519PrivateKey.from_private_bytes(_b64u_decode(recipient.x25519_priv_b64u))
    shared = recipient_x_priv.exchange(x25519.X25519PublicKey.from_public_bytes(eph_pub_raw))

    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=44,
        salt=eph_pub_raw + recipient_pub_raw,
        info=ENVELOPE_HKDF_INFO,
    ).derive(shared)
    key, nonce = derived[:32], derived[32:44]
    aad = f"{FORMAT_SEALED_ENVELOPE}:{env_id}:{expected_sender.key_id}:{recipient.key_id}".encode("utf-8")

    ciphertext = _b64u_decode(str(envelope["ciphertext_b64u"]))
    tag = _b64u_decode(str(envelope["tag_b64u"]))
    plaintext = ChaCha20Poly1305(key).decrypt(nonce, ciphertext + tag, aad)

    inner = json.loads(plaintext.decode("utf-8"))
    if (
        inner.get("envelope_id") != env_id
        or inner.get("sender_key_id") != expected_sender.key_id
        or inner.get("recipient_key_id") != recipient.key_id
    ):
        raise ValueError("inner envelope metadata mismatch against AEAD header")
    if expected_payload_type and inner.get("payload_type") != expected_payload_type:
        raise ValueError(
            f"unexpected payload_type {inner.get('payload_type')!r} (expected {expected_payload_type!r})"
        )

    signing_input = "\n".join(
        [
            SIGNATURE_DOMAIN,
            str(inner["payload_type"]),
            env_id,
            expected_sender.key_id,
            recipient.key_id,
            str(inner["issued_at"]),
            canonical_json(inner["body"]),
        ]
    ).encode("utf-8")
    ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(_b64u_decode(expected_sender.ed25519_pub_b64u))
    ed_pub.verify(_b64u_decode(str(inner["ed25519_sig_b64u"])), signing_input)
    return inner
