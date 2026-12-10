"""Sender-domain deliverability preflight for real-world sends.

A live send fails in predictable, checkable ways when the operator domain has
no SPF authorising the egress IP/relay, no DKIM record for the signing
selector, or a From/d= pair that DMARC counts as unaligned. This module checks
all three against public DNS before a single message leaves, so campaigns are
fixed at the DNS panel instead of dying silently in spam folders.
"""
from __future__ import annotations

from typing import Any

from . import dns as _dns

# Second-level suffixes where the registrable domain is three labels deep.
_MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "com.au", "net.au", "org.au", "co.nz",
    "com.br", "com.cn", "co.jp", "co.kr", "co.in", "com.mx", "com.tw",
    "co.za", "com.sg", "com.hk", "co.il",
}


def org_domain(domain: str) -> str:
    """Registrable (organizational) domain, DMARC relaxed-alignment style."""
    labels = [x for x in (domain or "").strip().lower().rstrip(".").split(".") if x]
    if len(labels) <= 2:
        return ".".join(labels)
    last2 = ".".join(labels[-2:])
    if last2 in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return last2


def dmarc_aligned(from_domain: str, dkim_domain: str = "", spf_from_domain: str = "") -> bool:
    """True when DKIM d= (or envelope MAIL FROM) shares the From org domain."""
    org = org_domain(from_domain)
    if not org:
        return False
    for other in (dkim_domain, spf_from_domain):
        if other and org_domain(other) == org:
            return True
    return False


def validate_sender_alignment(mail_from: str, dkim_domain: str = "") -> None:
    """Raise ScopeError when a DKIM-signed send would fail DMARC alignment."""
    from ..util import ScopeError

    if not dkim_domain:
        return
    from_dom = (mail_from.rsplit("@", 1)[-1] if "@" in mail_from else mail_from).strip()
    if not from_dom or not dmarc_aligned(from_dom, dkim_domain):
        raise ScopeError(
            f"DKIM domain '{dkim_domain}' is not DMARC-aligned with the From domain "
            f"'{from_dom}'; gateways will treat the mail as unauthenticated spoofing. "
            "Sign with the From domain (or a sibling subdomain of it)."
        )


def check_sender_domain(domain: str, *, selector: str = "", dkim_domain: str = "",
                        server: str | None = None) -> dict[str, Any]:
    """DNS preflight for one operator (sender) domain. Never raises."""
    domain = (domain or "").strip().lower()
    issues: list[str] = []
    spf_r = _dns.spf(domain, server) if domain else {"record": "", "policy": "none"}
    dmarc_r = _dns.dmarc(domain, server) if domain else {"record": "", "policy": "none", "pct": "100"}
    mx_r = _dns.mx(domain, server) if domain else []
    dkim_r = _dns.dkim(dkim_domain or domain, selector or "segf1", server) if domain else {
        "has_key": False, "record": "", "key_bits": 0, "name": ""}
    aligned = dmarc_aligned(domain, dkim_domain) if dkim_domain else True

    if not spf_r.get("record"):
        issues.append(f"{domain}: no SPF record — receivers cannot authenticate the sending IP")
    elif spf_r.get("policy") in ("none", "permissive", "permerror"):
        issues.append(f"{domain}: SPF policy is '{spf_r.get('policy')}' (record: {spf_r.get('record')!r})")
    if not dmarc_r.get("record"):
        issues.append(f"{domain}: no DMARC record on the *sender* domain — spoof-alignment failures go unreported")
    elif str(dmarc_r.get("policy", "")).lower() == "none":
        issues.append(f"{domain}: DMARC is p=none (monitor only); alignment failures will not be rejected, "
                      "but receivers still score them")
    if selector and not dkim_r.get("has_key"):
        issues.append(f"{dkim_domain or domain}: no DKIM key at selector '{selector}' "
                      f"({dkim_r.get('name')}) — publish the TXT record from `segf dkim genkey`")
    if dkim_domain and not aligned:
        issues.append("From domain and DKIM d= are not DMARC-aligned (different organizational domains)")
    if not mx_r:
        issues.append(f"{domain}: no MX — set one anyway; several checks (and reply handling) expect it")
    return {
        "domain": domain,
        "spf": spf_r, "dmarc": dmarc_r, "mx": mx_r, "dkim": dkim_r,
        "dkim_domain": dkim_domain or domain, "aligned": aligned,
        "issues": issues, "ok": not issues,
    }
