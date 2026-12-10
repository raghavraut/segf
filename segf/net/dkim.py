"""DKIM signing (RFC 6376, relaxed/relaxed) — deliverability for authorized sends.

If the engagement owns a lookalike or fallback domain, signing with that
domain's selector keeps messages out of spam quarantine long enough to measure
human behaviour, which is the actual point of the exercise.
"""
from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

DEFAULT_SIGNED = ("From", "To", "Subject", "Date", "Message-ID", "MIME-Version",
                  "Content-Type", "Content-Transfer-Encoding")


def _split_message(raw: bytes) -> tuple[list[tuple[str, str]], bytes]:
    if b"\r\n\r\n" in raw:
        head, body = raw.split(b"\r\n\r\n", 1)
    elif b"\n\n" in raw:
        head, body = raw.split(b"\n\n", 1)
    else:
        head, body = raw, b""
    # latin-1 maps bytes 1:1, so 8-bit header bytes survive canonicalization
    # and can be re-encoded losslessly when the hash input is assembled.
    header_blob = head.replace(b"\r\n", b"\n").decode("latin-1")
    headers: list[tuple[str, str]] = []
    for line in header_blob.split("\n"):
        if line[:1] in (" ", "\t") and headers:
            name, value = headers[-1]
            headers[-1] = (name, value + " " + line.strip())
        elif ":" in line:
            name, value = line.split(":", 1)
            headers.append((name.strip(), value.strip()))
    return headers, body


def canonicalize_body(body: bytes) -> bytes:
    """RFC 6376 relaxed body canonicalization (CRLF line endings).

    Collapses runs of WSP to a single SP, strips trailing WSP per line,
    ignores empty lines at the end, and ensures a single trailing CRLF
    for non-empty bodies. Empty body canonicalizes to empty.
    """
    text = body.replace(b"\r\n", b"\n").decode("utf-8", errors="surrogateescape")
    lines = []
    for line in text.split("\n"):
        line = re.sub(r"[ \t]+", " ", line)
        lines.append(line.rstrip(" \t"))
    while lines and lines[-1] == "":
        lines.pop()
    if not lines:
        return b""
    return ("\r\n".join(lines) + "\r\n").encode("utf-8", errors="surrogateescape")


def canonicalize_header(name: str, value: str) -> str:
    value = re.sub(r"\s+", " ", value.strip())
    return f"{name.strip().lower()}:{value}"


@dataclass
class DKIMSigner:
    domain: str
    selector: str
    private_key_pem: bytes
    headers: tuple[str, ...] = DEFAULT_SIGNED
    identity: str = ""

    _key: rsa.RSAPrivateKey = field(init=False, repr=False)

    def __post_init__(self) -> None:
        key = serialization.load_pem_private_key(self.private_key_pem, password=None)
        if not isinstance(key, rsa.RSAPrivateKey):
            raise TypeError("DKIM requires an RSA private key")
        self._key = key

    # ------------------------------------------------------------------ public record
    def public_record(self) -> str:
        pub = self._key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return f"v=DKIM1; k=rsa; p={base64.b64encode(pub).decode()}"

    # ------------------------------------------------------------------ signing
    def sign(self, raw: bytes) -> bytes:
        import time

        headers, body = _split_message(raw)
        body_hash = base64.b64encode(hashlib.sha256(canonicalize_body(body)).digest()).decode()

        lowered = {n.lower(): (n, v) for n, v in headers}
        if "from" not in lowered:
            raise ValueError("DKIM requires a From header (RFC 6376 §5.4)")
        signed_pairs: list[str] = []
        used: list[str] = []
        for name in self.headers:
            item = lowered.get(name.lower())
            if not item:
                continue
            signed_pairs.append(canonicalize_header(*item))
            used.append(name)

        # Build the header from a tag list so inserting i= can never splice
        # into a bh=/d= value that merely contains the substring "b=".
        tags = [
            "v=1", "a=rsa-sha256", "c=relaxed/relaxed", f"d={self.domain}",
            f"s={self.selector}", f"t={int(time.time())}", f"bh={body_hash}",
            f"h={':'.join(used)}",
        ]
        if self.identity:
            tags.append(f"i={self.identity}")
        dkim_value_empty_b = "; ".join(tags) + "; b="
        # RFC 6376 hash input: signed headers in h= order (each CRLF-terminated),
        # then the DKIM-Signature header canonicalized with an empty b= and
        # NO trailing CRLF.
        hash_input = "".join(pair + "\r\n" for pair in signed_pairs)
        hash_input += canonicalize_header("DKIM-Signature", dkim_value_empty_b)
        signature = self._key.sign(hash_input.encode("latin-1"), padding.PKCS1v15(), hashes.SHA256())
        b64 = base64.b64encode(signature).decode()
        header_line = f"DKIM-Signature: {dkim_value_empty_b}{b64}\r\n"
        return header_line.encode() + raw


def generate_keypair(bits: int = 2048) -> tuple[bytes, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    signer = DKIMSigner(domain="example.invalid", selector="segf", private_key_pem=pem)
    return pem, signer.public_record()
