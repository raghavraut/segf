"""Pre-dispatch critic: deterministic verifier that audits every outbound
message before it leaves. Blocks OpSec leaks and spam-trigger overload,
flags hallucinated claims (amounts/tickets/dates/names not in the committed
ledger) and tone drift. Runs on BOTH generated and templated touches."""
from __future__ import annotations

from dataclasses import dataclass, field

from ..pretext.engine import lint_text
from .memory import extract_claims

_OPSEC_LEAKS = [
    "segf", "red team", "red-team", "redteam", "phishing simulation",
    "social engineering engagement", "authorized engagement", "sow-",
    "scope file", "rules of engagement",
]
_ALWAYS_OK_NAMES = {"microsoft", "teams", "sharepoint", "onedrive", "outlook"}


@dataclass
class Verdict:
    status: str = "pass"            # pass | warn | block
    findings: list[str] = field(default_factory=list)


def audit(*, subject: str = "", body: str = "", channel: str = "email",
          persona: dict | None = None, facts: dict[str, str] | None = None,
          person_name: str = "", org_name: str = "") -> Verdict:
    findings: list[str] = []
    blocked = False
    text = f"{subject}\n{body}"
    low = text.lower()
    for leak in _OPSEC_LEAKS:
        if leak in low:
            findings.append(f"opsec leak: {leak!r} would expose the engagement")
            blocked = True
    lint = lint_text(subject, body)
    if lint["spam_score"] > 6:
        findings.append(f"spam score {lint['spam_score']} too high: {lint['spam_hits']}")
        blocked = True
    elif lint["spam_score"] > 3:
        findings.append(f"spam score {lint['spam_score']}: {lint['spam_hits']}")
    caps = sum(1 for c in subject if c.isupper()) / max(1, len([c for c in subject if c.isalpha()]))
    if caps > 0.5 and len(subject) > 8:
        findings.append("subject is mostly CAPS (tone drift)")
    if text.count("!") > 2:
        findings.append("excessive exclamation (tone drift)")
    # Hallucinated-claim check against the committed ledger.
    known_values = set((facts or {}).values())
    known_text = " ".join([str(v) for v in known_values] +
                          [person_name, org_name, (persona or {}).get("sender_name", "")])
    for kind, value in extract_claims(text):
        if kind == "name" and value.lower() in _ALWAYS_OK_NAMES:
            continue
        if value in known_values or value in known_text:
            continue
        if kind == "name":
            first = value.split()[0]
            if first in known_text:
                continue
        findings.append(f"uncommitted {kind} claim: {value!r} not in ledger")
    if persona and channel == "email" and body:
        sig_name = (persona.get("sender_name") or "")
        if sig_name and sig_name not in body and "—" in body:
            findings.append("signature name does not match persona")
    if blocked:
        return Verdict("block", findings)
    if findings:
        return Verdict("warn", findings)
    return Verdict("pass", findings)
