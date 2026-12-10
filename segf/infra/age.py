"""Domain-age checks (RDAP) — fresh-domain reputation is the #1 real-world killer.

A lookalike domain registered yesterday trips every gateway's new-domain
heuristic regardless of mail authentication. When the RoE sets
``min_infra_age_days`` the sender refuses live delivery from a landing/sender
domain younger than that (when its age is resolvable).
"""
from __future__ import annotations

import datetime as dt
from typing import Any, Callable

from ..util import log

_cache: dict[str, int | None] = {}


def parse_rdap_age(payload: dict[str, Any], *, at: dt.datetime | None = None) -> int | None:
    """Days since RDAP 'registration' event, or None when absent/unparseable."""
    at = at or dt.datetime.now(dt.timezone.utc)
    for event in payload.get("events") or []:
        if str(event.get("eventAction", "")).lower() not in ("registration", "registered"):
            continue
        raw = str(event.get("eventDate", "") or "")
        try:
            when = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            continue
        if when.tzinfo is None:
            when = when.replace(tzinfo=dt.timezone.utc)
        return max(0, (at - when).days)
    return None


def registrable_domain(host: str) -> str:
    """Last 2 labels (3 for common second-level suffixes)."""
    labels = [p for p in (host or "").strip().lower().rstrip(".").split(".") if p]
    if len(labels) <= 2:
        return ".".join(labels)
    if labels[-1] in ("uk", "au", "nz", "jp", "br") and len(labels[-2]) <= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def domain_age_days(domain: str, *, fetcher: Callable[[str], dict[str, Any]] | None = None,
                    use_cache: bool = True) -> int | None:
    import ipaddress

    raw = (domain or "").strip().lower()
    try:
        ipaddress.ip_address(raw.split(":")[0].strip("[]"))
        return None  # IP literals have no RDAP domain age
    except ValueError:
        pass
    dom = registrable_domain(domain)
    if not dom:
        return None
    if use_cache and dom in _cache:
        return _cache[dom]
    age: int | None = None
    try:
        if fetcher is not None:
            payload = fetcher(dom)
        else:
            import requests

            r = requests.get(f"https://rdap.org/domain/{dom}", timeout=8,
                             headers={"Accept": "application/rdap+json"})
            payload = r.json() if r.status_code == 200 else {}
        age = parse_rdap_age(payload or {})
    except Exception as exc:  # RDAP is best-effort at this layer; callers decide policy
        log().warn("infra", f"domain age lookup failed for {dom}: {exc}")
        age = None
    if use_cache and age is not None:  # never cache a transient miss as "unknown forever"
        _cache[dom] = age
    return age


def check_domain_age(domain: str, min_days: int, *, fetcher: Callable[[str], dict[str, Any]] | None = None) -> dict[str, Any]:
    age = domain_age_days(domain, fetcher=fetcher)
    # Fail-closed when a minimum is configured: unknown age does not pass.
    ok = age is not None and age >= min_days if min_days > 0 else True
    import ipaddress

    try:
        ipaddress.ip_address((domain or "").strip().lower().split(":")[0].strip("[]"))
        label = domain
    except ValueError:
        label = registrable_domain(domain)
    return {"domain": label, "age_days": age, "min_age_days": min_days, "ok": ok}
