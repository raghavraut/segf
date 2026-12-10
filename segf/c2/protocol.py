"""C2 wire protocol: pre-shared-key bootstrap, per-session AES-256-GCM frames."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from ..util import aes_decrypt, aes_encrypt, b64, unb64


@dataclass
class Envelope:
    """A single encrypted message. `aad` binds ciphertext to its session and sequence."""

    session: int
    seq: int
    blob: bytes

    def to_json(self) -> str:
        return json.dumps({"s": self.session, "q": self.seq, "d": b64(self.blob)})

    @classmethod
    def from_json(cls, text: str) -> "Envelope":
        obj = json.loads(text)
        return cls(int(obj["s"]), int(obj["q"]), unb64(obj["d"]))


def aad(session: int, seq: int) -> bytes:
    return f"segf|{session}|{seq}".encode()


def psk_from(text: str) -> bytes:
    """Accept 64 hex chars, or any passphrase (derived with SHA-256)."""
    text = text.strip()
    try:
        if len(text) == 64:
            return bytes.fromhex(text)
    except ValueError:
        pass
    return hashlib.sha256(text.encode()).digest()


def seal(key: bytes, session: int, seq: int, obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return b64(aes_encrypt(key, raw, aad(session, seq)))


def open_sealed(key: bytes, session: int, seq: int, text: str) -> dict[str, Any]:
    return json.loads(aes_decrypt(key, unb64(text), aad(session, seq)))


def register_frame(psk: bytes, host: str, user: str, key: bytes, hostname: str = "") -> dict[str, str]:
    import secrets as _secrets
    import time as _time

    payload = {
        "host": host,
        "user": user,
        "hostname": hostname,
        "key": b64(key),
        "nonce": _secrets.token_hex(8),
        "ts": _time.time(),
    }
    blob = aes_encrypt(psk, json.dumps(payload).encode(), b"segf|register")
    return {"r": b64(blob)}


def open_register(psk: bytes, frame: dict[str, str]) -> dict[str, Any]:
    return json.loads(aes_decrypt(psk, unb64(frame["r"]), b"segf|register"))
