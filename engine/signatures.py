"""Minimal shared Ed25519 verifier with strict raw public key decoding."""

import base64

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def raw_key(value: str) -> bytes | None:
    try:
        key = base64.b64decode(value, validate=True)
    except ValueError:
        return None
    return key if len(key) == 32 else None


def verify_signature(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    raw = raw_key(public_key_b64)
    if not raw:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(
            base64.b64decode(signature_b64, validate=True), message
        )
    except (ValueError, InvalidSignature):
        return False
    return True
