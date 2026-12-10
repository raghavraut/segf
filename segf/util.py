"""Shared primitives: logging, timing, tokens, rate limiting, crypto helpers.

Everything here is deliberately dependency-light so the framework runs on a
bare operator host (Python + cryptography + jinja2 + requests).
"""
from __future__ import annotations

import base64
import contextlib
import datetime as dt
import hashlib
import hmac
import json
import os
import random
import secrets
import string
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

UTC = dt.timezone.utc


# --------------------------------------------------------------------------- paths
def data_dir() -> Path:
    p = Path(os.environ.get("SEF_HOME", Path.home() / ".segf"))
    p.mkdir(parents=True, exist_ok=True)
    return p


def now() -> str:
    return dt.datetime.now(UTC).isoformat(timespec="seconds")


def parse_ts(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        # Naive timestamps are interpreted as UTC (documented, fail-safe for
        # comparisons against aware engagement bounds).
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


# --------------------------------------------------------------------------- ids
ALPHABET = string.ascii_lowercase + string.digits


def token(n: int = 18) -> str:
    """URL-safe, high-entropy tracking token (used in /t/<token> links)."""
    return "".join(secrets.choice(ALPHABET) for _ in range(n))


def session_key() -> bytes:
    return secrets.token_bytes(32)


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def short_hash(*parts: str, n: int = 10) -> str:
    h = hashlib.sha256("|".join(parts).encode()).hexdigest()
    return h[:n]


# --------------------------------------------------------------------------- crypto
def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """nonce(12) || ciphertext+tag"""
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < 28:  # 12-byte nonce + 16-byte GCM tag, empty plaintext minimum
        raise ValueError("ciphertext too short")
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


def hkdf(ikm: bytes, salt: bytes = b"segf", info: bytes = b"k", length: int = 32) -> bytes:
    if not 1 <= length <= 8160:  # 255 blocks of 32 bytes; counter is one byte
        raise ValueError("hkdf length must be between 1 and 8160")
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


# --------------------------------------------------------------------------- randomisation
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
]


def ua() -> str:
    return random.choice(USER_AGENTS)


def jitter(base: float, spread: float = 0.35) -> float:
    """Uniform jitter around a base interval — used by the C2 beacon."""
    lo = max(0.0, base * (1.0 - spread))
    hi = base * (1.0 + spread)
    return random.uniform(lo, hi)


def human_delay(base: float, spread: float = 0.5) -> None:
    """Sleep with jitter. Beats fixed inter-arrival timing that IDS clusters on."""
    time.sleep(jitter(base, spread))


# --------------------------------------------------------------------------- formatting
def render(template: str, values: dict[str, Any]) -> str:
    """Deterministic {placeholder} rendering that tolerates unknown keys."""
    out = template
    for k, v in values.items():
        out = out.replace("{" + k + "}", str(v) if v is not None else "")
    return out


def titlecase_name(email: str) -> str:
    local = email.split("@", 1)[0]
    local = local.split("+", 1)[0]
    parts = [p for p in local.replace("_", ".").replace("-", ".").split(".") if p and not p.isdigit()]
    return " ".join(p.capitalize() for p in parts) or "there"


def domain_of(email: str) -> str:
    return email.rsplit("@", 1)[-1].lower().strip(".")


def csv_rows(path: str | Path) -> list[dict[str, str]]:
    import csv

    with open(path, newline="", encoding="utf-8-sig") as fh:
        return [dict(r) for r in csv.DictReader(fh)]


# --------------------------------------------------------------------------- rate limit
@dataclass
class RateLimiter:
    """Token bucket. `per_minute` is the sustained rate, burst defaults to it."""

    per_minute: float
    burst: float | None = None

    _tokens: float = field(init=False, default=0.0)
    _last: float = field(init=False, default_factory=time.monotonic)
    _lock: threading.Lock = field(init=False, default_factory=threading.Lock)

    def __post_init__(self) -> None:
        if self.per_minute <= 0:
            raise ValueError("per_minute must be > 0")
        if self.burst is None:
            self.burst = max(1.0, self.per_minute)
        if self.burst <= 0:
            raise ValueError("burst must be > 0")
        self._tokens = float(self.burst)

    def take(self, n: float = 1.0) -> float:
        """Reserve n tokens (debt model); returns seconds until the bucket refills to >= 0.

        The reservation is always debited, so repeated immediate calls return
        cumulative waits instead of identical waits that would let sleep-once
        callers burst together.
        """
        if n <= 0 or n > float(self.burst):
            raise ValueError(f"cannot take {n} tokens from a bucket with burst {self.burst}")
        with self._lock:
            t = time.monotonic()
            self._tokens = min(float(self.burst), self._tokens + (t - self._last) * (self.per_minute / 60.0))
            self._last = t
            self._tokens -= n
            if self._tokens >= 0:
                return 0.0
            return -self._tokens * 60.0 / self.per_minute


# --------------------------------------------------------------------------- egress proxies
def resolve_egress_proxy(template: str, person: dict[str, Any] | None = None) -> tuple[str, str]:
    """Fill geo/sticky placeholders in an operator egress-proxy URL template.

    Residential/mobile proxy providers typically accept
    ``http://user-country-US-city-Austin-session-<id>:pass@gate.provider:port``.
    ``{country}``/``{city}``/``{region}`` come from the target person's recon
    meta when known; ``{session}`` is a fresh sticky id per resolution so one
    victim's traffic never shares a gate exit with another's. Returns
    ``(url, session_id)``; empty template -> ``("", "")``.
    """
    t = (template or "").strip()
    if not t:
        return "", ""
    meta: dict[str, Any] = {}
    if person:
        raw_meta = person.get("meta") or {}
        if isinstance(raw_meta, str):
            try:
                raw_meta = json.loads(raw_meta)
            except Exception:
                raw_meta = {}
        if isinstance(raw_meta, dict):
            meta = raw_meta
    geo = meta.get("geo") if isinstance(meta.get("geo"), dict) else {}
    session = token(10)
    values = {
        "country": str(geo.get("country") or meta.get("country", "")).upper(),
        "city": str(geo.get("city") or meta.get("city", "")).replace(" ", "_"),
        "region": str(geo.get("region") or meta.get("region", "")).replace(" ", "_"),
        "session": session,
    }
    for key, val in values.items():
        t = t.replace("{" + key + "}", val)
    return t, session


def proxies_dict(proxy_url: str) -> dict[str, str] | None:
    url = (proxy_url or "").strip()
    if not url:
        return None
    return {"http": url, "https": url}


def redact_secret(ref: str) -> str:
    """One-line evidence form of a token value: length + sha256 prefix."""
    return f"len={len(ref or '')} sha12={hashlib.sha256((ref or '').encode()).hexdigest()[:12]}"


# --------------------------------------------------------------------------- time window
def parse_hhmm(s: str) -> dt.time:
    h, m = s.split(":")
    return dt.time(int(h), int(m))


def within_window(start: str, end: str, at: dt.datetime | None = None,
                  tz: dt.timezone = UTC) -> bool:
    at = at or dt.datetime.now(tz)
    if at.tzinfo is not None:
        at = at.astimezone(tz)
    t = at.timetz().replace(tzinfo=None)
    a, b = parse_hhmm(start), parse_hhmm(end)
    if a <= b:
        return a <= t <= b
    return t >= a or t <= b  # overnight window


# --------------------------------------------------------------------------- logging
class Log:
    """Tee logger: stderr, an audit file, and an optional DB sink for the TUI/report."""

    def __init__(self, path: Path | None = None, sink=None, quiet: bool = False) -> None:
        self.path = path
        self.sink = sink
        self.quiet = quiet
        self._lock = threading.Lock()
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)

    def _emit(self, level: str, source: str, msg: str, **data: Any) -> None:
        rec = {"ts": now(), "level": level, "source": source, "message": msg, "data": data or {}}
        line = f"{rec['ts']} {level:<5} [{source}] {msg}"
        with self._lock:
            if not self.quiet:
                print(line, file=sys.stderr)
            if self.path:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            if self.sink:
                with contextlib.suppress(Exception):
                    self.sink(rec)

    def info(self, source: str, msg: str, **d: Any) -> None:
        self._emit("INFO", source, msg, **d)

    def warn(self, source: str, msg: str, **d: Any) -> None:
        self._emit("WARN", source, msg, **d)

    def error(self, source: str, msg: str, **d: Any) -> None:
        self._emit("ERROR", source, msg, **d)


_LOG: Log | None = None


def log() -> Log:
    global _LOG
    if _LOG is None:
        _LOG = Log(data_dir() / "segf.log")
    return _LOG


def set_log(l: Log) -> None:
    global _LOG
    _LOG = l


# --------------------------------------------------------------------------- misc
class ScopeError(RuntimeError):
    """Raised whenever an action falls outside the signed rules of engagement."""


def chunked(seq: Iterable[Any], size: int) -> Iterator[list[Any]]:
    buf: list[Any] = []
    for item in seq:
        buf.append(item)
        if len(buf) >= size:
            yield buf
            buf = []
    if buf:
        yield buf


def json_dumps(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str)
