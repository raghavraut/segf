"""Rules of engagement: the machine-readable contract that every action passes through.

A scope file is loaded before any collection, delivery or infrastructure is
touched. Every send, every landing request and every beacon registration is
gated against it. Out-of-scope means the framework refuses to act and writes an
audit record — it is not a warning, it is a hard stop.

Example scope.json
------------------
{
  "engagement": "ACME-RT-2026-014",
  "client": "ACME Holdings",
  "authorized_by": "Jane Doe, CISO",
  "authorization_ref": "SOW-2026-014 §3",
  "window": {"start": "2026-01-12T08:00:00+00:00", "end": "2026-02-06T18:00:00+00:00"},
  "send_hours": {"start": "08:00", "end": "18:00", "tz_offset": 0},
  "allowed_domains": ["acme.example"],
  "allowed_hosts": ["*.acme.example", "vpn.acme.example"],
  "allowed_cidrs": ["10.20.0.0/16"],
  "denied_hosts": ["payroll.acme.example", "*.hr.acme.example"],
  "channels": ["email", "sms", "voice", "physical", "usb"],
  "max_recipients": 250,
  "max_rate_per_minute": 20,
  "forbidden_actions": ["destructive_payload", "data_exfiltration_of_pii", "dos"],
  "contacts": ["soc@acme.example"]
}
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .util import ScopeError, UTC, domain_of, log, parse_ts, within_window


def canon_host(value: str, *, allow_glob: bool = False) -> str:
    """One canonicalisation for every allow/deny path.

    Lowercases, strips scheme/port/brackets/trailing root dot, IDNA-encodes
    labels, and rejects empty labels or embedded whitespace. ``*.`` glob
    prefixes are preserved when ``allow_glob`` is set (patterns only).
    """
    if not isinstance(value, str):
        raise ScopeError(f"host must be a string, got {type(value).__name__}")
    v = value.strip().lower()
    prefix = ""
    if v.startswith("*."):
        if not allow_glob:
            raise ScopeError(f"glob pattern not allowed here: {value!r}")
        prefix, v = "*.", v[2:]
    elif v == "*":
        if not allow_glob:
            raise ScopeError("glob pattern not allowed here: '*'")
        return "*"
    if "://" in v:
        import urllib.parse

        v = urllib.parse.urlsplit(v).hostname or ""
    elif "/" in v:
        v = v.split("/", 1)[0]
    # Strip port / brackets. urlsplit handles both IPv4:port and [v6]:port.
    if ":" in v or v.startswith("["):
        import urllib.parse

        host = urllib.parse.urlsplit(f"//{v}").hostname
        if host is None:
            raise ScopeError(f"invalid host: {value!r}")
        v = host.lower()
    v = v.rstrip(".")
    if not v or any(c.isspace() for c in v):
        raise ScopeError(f"invalid host: {value!r}")
    labels = v.split(".")
    if any(not lab for lab in labels):
        raise ScopeError(f"invalid host (empty label): {value!r}")
    out = []
    for lab in labels:
        try:
            out.append(lab.encode("idna").decode("ascii"))
        except (UnicodeError, ValueError) as exc:
            raise ScopeError(f"invalid host label {lab!r}: {exc}") from exc
    return prefix + ".".join(out)


def _str_list(raw: dict[str, Any], key: str, default: list[str]) -> list[str]:
    value = raw.get(key, default)
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ScopeError(f"scope.{key} must be a list of strings")
    return value


def _canon_domains(raw: dict[str, Any], key: str) -> list[str]:
    out = []
    for d in _str_list(raw, key, []):
        if "*" in d or "?" in d:
            raise ScopeError(f"scope.{key} entries must be plain domains, not globs: {d!r}")
        out.append(canon_host(d))
    return out


def _canon_patterns(raw: dict[str, Any], key: str) -> list[str]:
    return [canon_host(h, allow_glob=True) for h in _str_list(raw, key, [])]


def _pattern_zone_covers(pattern: str, host: str) -> bool:
    """True when a host pattern authorises ``host`` as a zone (apex or subdomain)."""
    pattern = canon_host(pattern, allow_glob=True)
    host = canon_host(host)
    if pattern == "*":
        return True
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    if "*" in pattern or "?" in pattern:
        return fnmatch.fnmatchcase(host, pattern)
    return host == pattern


def _load(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise SystemExit("scope file is YAML but PyYAML is not installed; use JSON") from exc
        return yaml.safe_load(text)
    return json.loads(text)


@dataclass
class Scope:
    engagement: str
    client: str
    authorized_by: str
    authorization_ref: str
    window_start: dt.datetime
    window_end: dt.datetime
    allowed_domains: list[str] = field(default_factory=list)
    allowed_hosts: list[str] = field(default_factory=list)
    allowed_cidrs: list[str] = field(default_factory=list)
    denied_hosts: list[str] = field(default_factory=list)
    channels: list[str] = field(default_factory=lambda: ["email"])
    send_hours: dict[str, Any] = field(default_factory=lambda: {"start": "08:00", "end": "18:00", "tz_offset": 0})
    max_recipients: int = 100
    max_rate_per_minute: float = 20
    min_infra_age_days: int = 0
    forbidden_actions: list[str] = field(default_factory=list)
    contacts: list[str] = field(default_factory=list)
    source_path: Path | None = None

    # ------------------------------------------------------------------ loading
    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        p = Path(path)
        raw = _load(p)
        missing = [k for k in ("engagement", "client", "authorized_by", "authorization_ref") if not raw.get(k)]
        if missing:
            raise ScopeError(f"scope file missing mandatory fields: {', '.join(missing)}")
        w = raw.get("window", {})
        start = parse_ts(w.get("start"))
        end = parse_ts(w.get("end"))
        if not start or not end:
            raise ScopeError("scope.window.start/end must be ISO-8601 timestamps")
        if end <= start:
            raise ScopeError("scope window ends before it starts")
        s = cls(
            engagement=raw["engagement"],
            client=raw["client"],
            authorized_by=raw["authorized_by"],
            authorization_ref=raw["authorization_ref"],
            window_start=start,
            window_end=end,
            allowed_domains=_canon_domains(raw, "allowed_domains"),
            allowed_hosts=_canon_patterns(raw, "allowed_hosts"),
            allowed_cidrs=[c.strip() for c in _str_list(raw, "allowed_cidrs", [])],
            denied_hosts=_canon_patterns(raw, "denied_hosts"),
            channels=[c.strip().lower() for c in _str_list(raw, "channels", ["email"])],
            send_hours=raw.get("send_hours", {"start": "08:00", "end": "18:00", "tz_offset": 0}),
            max_recipients=int(raw.get("max_recipients", 100)),
            max_rate_per_minute=float(raw.get("max_rate_per_minute", 20)),
            min_infra_age_days=int(raw.get("min_infra_age_days", 0) or 0),
            forbidden_actions=[f.strip().lower() for f in _str_list(raw, "forbidden_actions", [])],
            contacts=_str_list(raw, "contacts", []),
            source_path=p,
        )
        s._validate_cidrs()
        return s

    def _validate_cidrs(self) -> None:
        if self.min_infra_age_days < 0:
            raise ScopeError("scope.min_infra_age_days must be >= 0")
        for c in self.allowed_cidrs:
            ipaddress.ip_network(c, strict=False)  # raises ValueError on bad input

    # ------------------------------------------------------------------ gates
    def check_live_authorization(self, ref: str | None) -> None:
        """Live actions require re-typing the authorization reference from the RoE."""
        if not ref:
            raise ScopeError(
                "live action requires --authorization '<ref>'; "
                f"the RoE reference on file is '{self.authorization_ref}'"
            )
        if ref.strip() != self.authorization_ref.strip():
            raise ScopeError("authorization reference does not match the scope file")

    def check_window(self, at: dt.datetime | None = None) -> None:
        at = at or dt.datetime.now(UTC)
        if at.tzinfo is None:
            at = at.replace(tzinfo=UTC)
        start = self.window_start if self.window_start.tzinfo else self.window_start.replace(tzinfo=UTC)
        end = self.window_end if self.window_end.tzinfo else self.window_end.replace(tzinfo=UTC)
        if not (start <= at <= end):
            raise ScopeError(
                f"outside engagement window {self.window_start.isoformat()} .. {self.window_end.isoformat()}"
            )

    def check_send_hours(self, at: dt.datetime | None = None) -> None:
        offset = dt.timezone(dt.timedelta(hours=float(self.send_hours.get("tz_offset", 0))))
        at = at or dt.datetime.now(offset)
        if not within_window(self.send_hours.get("start", "00:00"), self.send_hours.get("end", "23:59"), at, offset):
            raise ScopeError(
                f"outside permitted contact hours {self.send_hours.get('start')}–{self.send_hours.get('end')} "
                f"(UTC{self.send_hours.get('tz_offset', 0):+g})"
            )

    def check_channel(self, channel: str) -> None:
        if channel.lower() not in self.channels:
            raise ScopeError(f"channel '{channel}' is not authorized; RoE permits {', '.join(self.channels)}")

    def check_email(self, email: str) -> None:
        if "@" not in email or not email.rsplit("@", 1)[0]:
            raise ScopeError(f"invalid email address: {email!r}")
        dom = canon_host(domain_of(email))
        if self.is_denied(dom):
            raise ScopeError(f"recipient domain {dom} is explicitly denied")
        if self._domain_allowed(dom):
            return
        if self.allowed_hosts and any(_pattern_zone_covers(p, dom) for p in self.allowed_hosts):
            return
        raise ScopeError(f"recipient domain {dom} is outside the authorized domains")

    def check_host(self, host: str) -> None:
        host = canon_host(host)
        if self.is_denied(host):
            raise ScopeError(f"host {host} is explicitly denied")
        if self.allowed_hosts:
            # A non-empty host list is authoritative: the domain list must
            # not resurrect hosts the list excludes.
            if any(fnmatch.fnmatchcase(host, canon_host(p, allow_glob=True)) for p in self.allowed_hosts):
                return
            raise ScopeError(f"host {host} is outside the authorized host list")
        if self.allowed_domains:
            if self._domain_allowed(host):
                return
            raise ScopeError(f"host {host} is outside the authorized domains")
        raise ScopeError("scope authorises no hosts/domains; refusing")

    def check_ip(self, ip: str) -> None:
        addr = ipaddress.ip_address(ip)
        if not self.allowed_cidrs:
            raise ScopeError("no allowed_cidrs configured; IP-level actions are not authorized")
        for c in self.allowed_cidrs:
            if addr in ipaddress.ip_network(c, strict=False):
                return
        raise ScopeError(f"address {ip} is outside the authorized CIDRs")

    def check_action(self, action: str) -> None:
        if action.lower() in self.forbidden_actions:
            raise ScopeError(f"action '{action}' is forbidden by the RoE")

    def check_recipient_count(self, n: int) -> None:
        if n > self.max_recipients:
            raise ScopeError(f"campaign targets {n} recipients; RoE caps at {self.max_recipients}")

    # ------------------------------------------------------------------ predicates
    def is_denied(self, host: str) -> bool:
        try:
            host = canon_host(host)
        except ScopeError:
            return False
        for p in self.denied_hosts:
            pat = canon_host(p, allow_glob=True)
            if pat == "*":
                return True
            if pat.startswith("*."):
                base = pat[2:]
                if host == base or host.endswith("." + base):
                    return True
            elif "*" in pat or "?" in pat:
                if fnmatch.fnmatchcase(host, pat):
                    return True
            elif host == pat or host.endswith("." + pat):
                # An exact denied host denies its whole subtree (fail-safe).
                return True
        return False

    def _domain_allowed(self, host: str) -> bool:
        try:
            host = canon_host(host)
        except ScopeError:
            return False
        if not self.allowed_domains:
            return False
        return any(host == d or host.endswith("." + d)
                   for d in (canon_host(x) for x in self.allowed_domains))

    def in_scope_host(self, host: str) -> bool:
        try:
            self.check_host(host)
            return True
        except ScopeError:
            return False

    # ------------------------------------------------------------------ reporting
    def summary(self) -> dict[str, Any]:
        return {
            "engagement": self.engagement,
            "client": self.client,
            "authorized_by": self.authorized_by,
            "authorization_ref": self.authorization_ref,
            "window": [self.window_start.isoformat(), self.window_end.isoformat()],
            "allowed_domains": self.allowed_domains,
            "allowed_hosts": self.allowed_hosts,
            "allowed_cidrs": self.allowed_cidrs,
            "denied_hosts": self.denied_hosts,
            "channels": self.channels,
            "send_hours": self.send_hours,
            "max_recipients": self.max_recipients,
            "max_rate_per_minute": self.max_rate_per_minute,
            "min_infra_age_days": self.min_infra_age_days,
            "forbidden_actions": self.forbidden_actions,
        }


def load_scope(path: str | Path | None) -> Scope:
    if not path:
        raise ScopeError("no scope file supplied; every engagement requires a signed RoE (--scope)")
    return Scope.load(path)
