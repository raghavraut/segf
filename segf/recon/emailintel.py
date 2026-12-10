"""Mailbox verification and address-pattern discovery against authorized domains.

RCPT probing is loud and provider-specific. This module encodes the limits that
keep a verification run from turning into a volumetric abuse event:

- every address is scope-checked BEFORE any network activity (out-of-scope
  entries are recorded and skipped, never probed, never abort the batch)
- catch-all detection is tri-state and runs before guessing; on a catch-all
  (or indeterminate) domain verification results would be meaningless, so
  addresses are reported ``catch_all``/``unknown`` instead of ``valid``
- MX hosts are tried in preference order; provider is derived from MX
  hostnames only (no full mail-posture evaluation per address)
- effective pacing is the slowest of provider pacing, the requested rate,
  and the RoE ``max_rate_per_minute`` cap; greylisted probes retry once
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Any, Iterable

from ..net import dns
from ..net.smtp import SmtpClient, SmtpConfig
from ..scope import Scope, canon_host
from ..util import RateLimiter, ScopeError, log
from .collect import PATTERNS, candidate_emails, normalize_name_part

# seconds between RCPT probes, by receiving platform. Conservative by design.
PROVIDER_PACING = {
    "microsoft365": 3.0,
    "google_workspace": 2.5,
    "proofpoint": 4.0,
    "mimecast": 4.0,
    "cisco_ironport": 3.5,
    "barracuda": 3.0,
    "self_hosted": 2.0,
    "no_mx": 0.0,
}

# 5xx codes that actually mean "this mailbox does not exist". Syntax/policy/
# sequencing errors (501/503/554) prove nothing about the mailbox.
INVALID_CODES = {550, 551, 553}
GREYLIST_CODES = {450, 451, 452, 421}


@dataclass
class VerifyResult:
    email: str
    status: str          # valid | invalid | catch_all | greylisted | blocked | unknown | out_of_scope
    code: int = 0
    message: str = ""
    mx: str = ""

    def __bool__(self) -> bool:
        return self.status == "valid"


_MX_CACHE: dict[str, tuple[list[str], str]] = {}


def _provider_from_hosts(hosts: list[str]) -> str:
    joined = " ".join(h.lower() for h in hosts)
    table = {
        "protection.outlook": "microsoft365", "mail.protection": "microsoft365",
        "google": "google_workspace", "gmail": "google_workspace",
        "pphosted": "proofpoint", "mimecast": "mimecast", "barracuda": "barracuda",
        "iphmx": "cisco_ironport", "messagelabs": "symantec", "trendmicro": "trend",
    }
    for needle, name in table.items():
        if needle in joined:
            return name
    return "self_hosted" if joined else "no_mx"


def _mx_hosts(domain: str) -> tuple[list[str], str]:
    """Preference-ordered MX hostnames + provider, cached per domain."""
    domain = canon_host(domain)
    if domain in _MX_CACHE:
        return _MX_CACHE[domain]
    hosts = [r["exchange"].rstrip(".") for r in dns.mx(domain) if r.get("exchange")]
    result = (hosts, _provider_from_hosts(hosts))
    _MX_CACHE[domain] = result
    return result


def _mx_target(domain: str) -> tuple[str, str]:
    hosts, provider = _mx_hosts(domain)
    return (hosts[0] if hosts else ""), provider


def _classify(code: int, email: str, msg: str, host: str) -> VerifyResult:
    if code == 250:
        return VerifyResult(email, "valid", code, msg, host)
    if code == 251:
        # User not local / will forward: deliverable, but not proof of mailbox.
        return VerifyResult(email, "unknown", code, f"251 deliverable-unverified: {msg}", host)
    if code in INVALID_CODES:
        return VerifyResult(email, "invalid", code, msg, host)
    if code in GREYLIST_CODES:
        return VerifyResult(email, "greylisted", code, msg, host)
    return VerifyResult(email, "unknown", code, msg, host)


def verify(email: str, scope: Scope, *, helo: str = "", timeout: float = 20.0) -> VerifyResult:
    scope.check_email(email)
    domain = canon_host(email.rsplit("@", 1)[-1])
    hosts, _provider = _mx_hosts(domain)
    if not hosts:
        return VerifyResult(email, "unknown", message="no MX record")
    last_exc: Exception | None = None
    for host in hosts:
        cfg = SmtpConfig(host=host, port=25, security="none",
                         helo=helo or "mail." + domain, timeout=timeout)
        try:
            with SmtpClient(cfg) as client:
                code, msg = client.verify(email)
            return _classify(code, email, msg, host)
        except Exception as exc:  # connectionrefused/timeout: try next MX host
            last_exc = exc
            continue
    return VerifyResult(email, "blocked", message=str(last_exc)[:200] if last_exc else "all MX failed")


def detect_catch_all(domain: str, scope: Scope, *, helo: str = "") -> bool | None:
    """Tri-state catch-all probe: True / False / None (indeterminate).

    Scope-checked first. 250 for a random local part means catch-all; a
    conclusive user-unknown (550/551) means not catch-all; anything else
    (greylisting, policy, timeouts) is indeterminate, never silently False.
    """
    domain = canon_host(domain)
    scope.check_email(f"probe@{domain}")
    hosts, _provider = _mx_hosts(domain)
    if not hosts:
        return None
    local = f"segf-probe-{secrets.token_hex(6)}"
    for host in hosts:
        cfg = SmtpConfig(host=host, port=25, security="none", helo=helo or "mail." + domain)
        try:
            with SmtpClient(cfg) as client:
                code, _msg = client.verify(f"{local}@{domain}")
        except Exception as exc:
            log().warn("emailintel", f"catch-all probe via {host} failed: {exc}")
            continue
        if code == 250:
            return True
        if code in (550, 551):
            return False
        return None  # greylisted/policy/other: indeterminate
    return None


def verify_batch(emails: Iterable[str], scope: Scope, *, per_minute: float = 12.0,
                 max_probes: int = 500, stop_on_catch_all: bool = True,
                 helo: str = "") -> dict[str, Any]:
    # Pre-validate EVERYTHING before any network activity.
    unique = list(dict.fromkeys(e.strip().lower() for e in emails if e and "@" in e))
    results: list[VerifyResult] = []
    in_scope: list[str] = []
    for email in unique[:max_probes]:
        try:
            scope.check_email(email)
            in_scope.append(email)
        except ScopeError as exc:
            results.append(VerifyResult(email, "out_of_scope", message=str(exc)[:160]))

    domains = list(dict.fromkeys(canon_host(e.rsplit("@", 1)[-1]) for e in in_scope))
    catch_all: dict[str, bool | None] = {}
    for domain in domains:
        # Scope window for batch verification (checked per domain, before probes).
        scope.check_window()
        catch_all[domain] = detect_catch_all(domain, scope, helo=helo)

    # Effective pacing: slowest of provider pacing, request, and the RoE cap.
    effective_per_minute = min(float(per_minute), float(scope.max_rate_per_minute))
    limiter = RateLimiter(effective_per_minute)

    def pace(domain: str) -> None:
        _hosts, provider = _mx_hosts(domain)
        provider_delay = PROVIDER_PACING.get(provider, 2.0)
        wait = limiter.take()
        if wait:
            time.sleep(wait)
        if provider_delay > 0:
            time.sleep(provider_delay * 0.25)  # limiter already enforces the cap; provider adds spacing
            time.sleep(provider_delay * 0.75)

    for email in in_scope:
        domain = canon_host(email.rsplit("@", 1)[-1])
        state = catch_all.get(domain)
        if stop_on_catch_all and state is True:
            results.append(VerifyResult(email, "catch_all",
                                         message="domain is catch-all; RCPT result would be meaningless"))
            continue
        if stop_on_catch_all and state is None:
            results.append(VerifyResult(email, "unknown",
                                         message="catch-all status indeterminate; skipping unverifiable probe"))
            continue
        pace(domain)
        res = verify(email, scope, helo=helo)
        if res.status == "greylisted":
            pace(domain)
            retry = verify(email, scope, helo=helo)
            if retry.status != "greylisted":
                res = retry
        results.append(res)

    return {
        "catch_all": catch_all,
        "results": [r.__dict__ for r in results],
        "valid": [r.email for r in results if r.status == "valid"],
        "invalid": [r.email for r in results if r.status == "invalid"],
        "catch_all_domains": [d for d, v in catch_all.items() if v is True],
        "unknown": [r.email for r in results if r.status in ("unknown", "greylisted", "blocked", "catch_all")],
        "out_of_scope": [r.email for r in results if r.status == "out_of_scope"],
    }


def discover_pattern(domain: str, scope: Scope, seeds: list[tuple[str, str]],
                     known: list[str] | None = None, max_candidates: int = 40) -> dict[str, Any]:
    """Infer the local-part template, separating statistics from probe proof.

    `seeds` are (first, last) names; `known` are independently confirmed
    addresses (paired to seeds implicitly by the inference). Probes are only
    generated for seeds actually paired with a confirmed address, and probe
    results never feed back into the statistical guess (that would be
    circular: candidates generated from a guess match it by construction).
    """
    from .collect import PATTERNS, infer_pattern

    domain = canon_host(domain)
    known = [e.strip().lower() for e in (known or [])
             if "@" in e and canon_host(e.rsplit("@", 1)[-1]) == domain]
    if not known:
        return {"pattern": None, "confidence": 0.0, "samples": 0, "note": "no confirmed addresses"}
    guess = infer_pattern(known, domain, seeds)
    if not guess.get("pattern"):
        return {**guess, "verified": [], "probed": 0,
                "probe_rate": 0.0, "note": "statistical inference ambiguous; no probes sent"}

    # Only seeds paired with a confirmed address earn a probe.
    pattern = guess["pattern"]
    paired: list[tuple[str, str]] = []
    for first, last in seeds:
        f, l = normalize_name_part(first), normalize_name_part(last)
        if not f or not l:
            continue
        local = pattern.format(first=f, last=l, f=f[0], l=l[0])
        if any(e.split("@", 1)[0].split("+", 1)[0] == local for e in known):
            paired.append((first, last))
    candidates: list[str] = []
    seen: set[str] = set()
    for first, last in paired:
        for c in candidate_emails(first, last, domain, [pattern]):
            if c not in seen and c not in known:
                seen.add(c)
                candidates.append(c)
    candidates = candidates[:max_candidates]
    if not candidates:
        return {**guess, "verified": [], "probed": 0, "probe_rate": 0.0,
                "note": "no paired seeds available to probe"}
    checks = verify_batch(candidates, scope, per_minute=10)
    valid = checks["valid"]
    probe_rate = round(len(valid) / max(1, len(candidates)), 2)
    return {
        **guess,
        "statistical_confidence": guess["confidence"],
        "verified": valid[:5],
        "probed": len(candidates),
        "probe_rate": probe_rate,
        # Confidence reflects probe confirmation when probes ran, never max().
        "confidence": probe_rate if candidates else guess["confidence"],
        "catch_all_domains": checks["catch_all_domains"],
    }


def pattern_table(first: str, last: str, domain: str) -> list[str]:
    return candidate_emails(first, last, domain, PATTERNS)


def mailbox_provider(domain: str) -> str:
    _hosts, provider = _mx_hosts(canon_host(domain))
    return provider
