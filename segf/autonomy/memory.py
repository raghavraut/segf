"""Structured claim ledger (episodic memory) + generation context.

Every fabricated-but-committed detail (ticket reference, vendor name,
meeting time, amount) lands here BEFORE it is used in an outbound message,
and outbound generation retrieves from here — which is what stops the
slow factual drift that kills long-horizon pretexts. Contradictions are
detected at write time and bump thread skepticism via the orchestrator.
"""
from __future__ import annotations

import re
from typing import Any

from ..db import Store

_AMOUNT_RE = re.compile(r"\$\s?\d[\d,]*(?:\.\d{2})?")
_TICKET_RE = re.compile(r"\b[A-Z]{2,}-?\d{3,}\b")
_DATE_RE = re.compile(r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2}(?:st|nd|rd|th)?\b")
_NAME_RE = re.compile(r"\b[A-Z][a-z]+ [A-Z][a-z]+\b")


def extract_claims(text: str) -> list[tuple[str, str]]:
    """Pull checkable claims out of a draft for ledger/critic cross-checks."""
    claims: list[tuple[str, str]] = []
    for m in _AMOUNT_RE.finditer(text or ""):
        claims.append(("amount", m.group(0).strip()))
    for m in _TICKET_RE.finditer(text or ""):
        claims.append(("ticket", m.group(0)))
    for m in _DATE_RE.finditer(text or ""):
        claims.append(("date", m.group(0)))
    for m in _NAME_RE.finditer(text or ""):
        claims.append(("name", m.group(0)))
    # dedupe, keep order
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    for c in claims:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def record_inbound_claims(store: Store, thread_id: int, engagement_id: int,
                          text: str, source: str = "inbound") -> list[dict[str, Any]]:
    """Commit claims extracted from an inbound reply; returns conflict records."""
    conflicts = []
    counts: dict[str, int] = {}
    for kind, value in extract_claims(text):
        counts[kind] = counts.get(kind, 0) + 1
        key = f"{kind}_{counts[kind]}" if kind == "name" else kind
        _fid, conflict = store.add_fact(thread_id, engagement_id, key, value, source=source)
        if conflict:
            conflicts.append({"key": key, "value": value})
    return conflicts


def record_claims(store: Store, thread_id: int, engagement_id: int,
                  claims: dict[str, str], source: str = "planner") -> list[dict[str, Any]]:
    conflicts = []
    for key, value in (claims or {}).items():
        _fid, conflict = store.add_fact(thread_id, engagement_id, str(key), str(value), source=source)
        if conflict:
            conflicts.append({"key": str(key), "value": str(value)})
    return conflicts


def facts_map(store: Store, thread_id: int) -> dict[str, str]:
    return {f["key"]: f["value"] for f in store.facts(thread_id)}


def context_for_generation(store: Store, thread: dict[str, Any], *, max_touches: int = 6) -> str:
    """Compressed episodic context: committed facts + recent touch subjects.
    Injected into generation so threads stay internally consistent."""
    facts = facts_map(store, int(thread["id"]))
    lines = []
    if facts:
        lines.append("Committed facts (use exactly these, invent no others):")
        for k in sorted(facts):
            lines.append(f"- {k}: {facts[k]}")
    touches = store.touches(int(thread["id"]))[-max_touches:]
    if touches:
        lines.append("Recent touches:")
        for t in touches:
            lines.append(f"- [{t['direction']}/{t['channel']}/{t['step']}] {t.get('subject') or t.get('body', '')[:80]}")
    lines.append(f"Thread state: {thread.get('state')} compliance={float(thread.get('compliance') or 0):.2f} "
                 f"skepticism={float(thread.get('skepticism') or 0):.2f}")
    return "\n".join(lines)
