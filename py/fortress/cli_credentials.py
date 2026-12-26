"""Versioned encryption for the credentials that ``fortress-cli`` stores on a client.

Scheme 1 is a bare base64 string: RSA-OAEP-SHA256 over the secret itself.
Scheme 2 wraps a random AES-256-GCM key with RSA-OAEP-SHA256 and authenticates the
scheme and credential name, so a stored value cannot be moved to another field.
"""

import base64
import binascii
import hashlib
import os
from typing import Any, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CURRENT_SCHEME = 2


class UnknownScheme(Exception):
    """The value was written by a newer client."""


def _oaep() -> padding.OAEP:
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _context(name: str) -> bytes:
    return f"fortress-cli credential v{CURRENT_SCHEME}:{name}".encode()


def scheme_of(stored: Any) -> int:
    if isinstance(stored, str):
        return 1
    if isinstance(stored, dict) and type(stored.get("scheme")) is int:
        return stored["scheme"]
    raise ValueError("Invalid stored credential")


def encrypt(raw: str, public_key: Any, name: str) -> dict:
    key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
    encoded = {
        "key": public_key.encrypt(key, _oaep()), "nonce": nonce,
        "ciphertext": AESGCM(key).encrypt(nonce, raw.encode(), _context(name)),
    }
    return {"scheme": CURRENT_SCHEME, **{field: base64.b64encode(value).decode() for field, value in encoded.items()}}


def decrypt(stored: Union[str, dict], private_key: Any, name: str) -> str:
    """Raises ``ValueError`` when the key does not match or the value was altered."""
    scheme = scheme_of(stored)
    if scheme == 1:
        return private_key.decrypt(base64.b64decode(stored.encode()), _oaep()).decode()
    if scheme != CURRENT_SCHEME:
        raise UnknownScheme(f"Unsupported credential scheme {scheme}")
    try:
        key, nonce, ciphertext = (base64.b64decode(stored[field], validate=True) for field in ("key", "nonce", "ciphertext"))
        return AESGCM(private_key.decrypt(key, _oaep())).decrypt(nonce, ciphertext, _context(name)).decode()
    except (InvalidTag, KeyError, TypeError, binascii.Error) as exc:
        raise ValueError("Stored credential failed authentication") from exc


def fingerprint(public_key: Any) -> str:
    encoded = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(encoded).hexdigest()
