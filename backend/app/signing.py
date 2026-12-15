"""Ed25519 checker key: signs verdicts over canonical JSON.

canonical_json(obj) = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=False).encode("utf-8")
Verifiers should check the signature against the exact `canonical` string the
API returns (re-serialising floats in another language may differ).
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def load_or_create_key(path: Path) -> Ed25519PrivateKey:
    path = Path(path)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:   # another process won the race; use its key
            pass
        else:
            with os.fdopen(fd, "wb") as f:
                f.write(pem)
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{path} is not an Ed25519 private key")
    return key


class Signer:
    def __init__(self, key: Ed25519PrivateKey):
        self._key = key
        self.public_key = key.public_key()

    @property
    def public_key_hex(self) -> str:
        return self.public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    @property
    def public_key_pem(self) -> str:
        return self.public_key.public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def sign(self, payload: dict) -> tuple[str, str]:
        """Returns (canonical_text, signature_hex)."""
        msg = canonical_json(payload)
        return msg.decode("utf-8"), self._key.sign(msg).hex()


def verify(public_key_hex: str, canonical: str | bytes, signature_hex: str) -> bool:
    try:
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        msg = canonical.encode("utf-8") if isinstance(canonical, str) else canonical
        pk.verify(bytes.fromhex(signature_hex), msg)
        return True
    except (InvalidSignature, ValueError):
        return False
