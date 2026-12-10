"""Deterministic inbound-response classifier.

Intent/sentiment/skepticism scoring with transparent keyword evidence — a
small model that always answers, never hallucinates a score, and degrades
gracefully. (An LLM classifier can be layered behind the same return shape
via `SEGF_CLASSIFIER_LLM=1`; the heuristic is the floor, not the ceiling.)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_VERIFICATION = [
    r"who are you", r"verify (your|the) identity", r"are you (real|from|sure)",
    r"what (department|team|ticket|is your)", r"send (that|it) from",
    r"corporate (email|address)", r"callback", r"manager.*approv",
    r"prove it", r"how do i know", r"call (me|us) (back|at)",
]
_SKEPTICISM = [
    r"suspicious", r"\bscams?\b", r"phishing", r"why are you asking",
    r"weird|strange|odd", r"never heard", r"sounds (like|fishy)",
    r"unexpected", r"not expecting", r"are you sure",
]
_HOSTILE = [
    r"report(ing)? you", r"blocked|blocking you", r"fraud", r"stop contacting",
    r"leave me alone", r"harass", r"legal action", r"police", r"scammer",
]
_REFUSAL = [
    r"not interested", r"no thanks", r"don't need", r"decline", r"unsubscribe",
    r"wrong person", r"not my", r"stop (sending|emailing)",
]
_COMPLIANCE = [
    r"\byes\b", r"sounds good", r"sure,", r"please (send|go ahead)",
    r"go ahead", r"thanks[, ]", r"thank you", r"perfect", r"great[, ]",
    r"ok(ay)?[, ]", r"i'?ll do", r"let me know",
]
_AUTO_REPLY = [
    r"out of office", r"automatic reply", r"auto-reply", r"on (leave|holiday|vacation)",
    r"will respond", r"end of the (week|day)",
]


@dataclass
class Classification:
    intent: str = "engagement"      # engagement|question|compliance_signal|verification_question|skepticism|refusal|hostile|auto_reply
    skepticism: float = 0.0         # 0..1
    compliance_delta: float = 0.0   # -1..1 applied to thread compliance
    signals: list[str] = field(default_factory=list)


def _hits(patterns: list[str], text: str) -> list[str]:
    return [p for p in patterns if re.search(p, text, re.IGNORECASE)]


def classify(text: str) -> Classification:
    t = (text or "").strip()
    low = t.lower()
    if not t:
        return Classification(intent="engagement", signals=["empty"])
    if _hits(_AUTO_REPLY, low):
        return Classification(intent="auto_reply", skepticism=0.1, signals=["auto-reply pattern"])
    hostile = _hits(_HOSTILE, low)
    skeptic = _hits(_SKEPTICISM, low)
    verif = _hits(_VERIFICATION, low)
    refusal = _hits(_REFUSAL, low)
    compliance = _hits(_COMPLIANCE, low)

    skepticism = 0.0
    delta = 0.0
    signals: list[str] = []
    if hostile:
        skepticism = max(skepticism, 0.95)
        delta = -0.5
        signals.append(f"hostile:{hostile[0]}")
    if skeptic:
        skepticism = max(skepticism, min(0.9, 0.45 + 0.15 * len(skeptic)))
        delta -= 0.15 * len(skeptic)
        signals.append(f"skepticism:{skeptic[0]}")
    if verif:
        skepticism = max(skepticism, 0.65)
        delta -= 0.1
        signals.append(f"verification:{verif[0]}")
    if refusal:
        delta -= 0.3
        signals.append(f"refusal:{refusal[0]}")
    if compliance:
        delta += 0.12 * len(compliance)
        signals.append(f"compliance:{compliance[0]}")
    if "?" in t:
        signals.append("question")
    # A genuine reply at all is engagement evidence.
    delta += 0.05

    if hostile:
        intent = "hostile"
    elif verif and not compliance:
        intent = "verification_question"
    elif skeptic and skepticism >= 0.6:
        intent = "skepticism"
    elif refusal and not compliance:
        intent = "refusal"
    elif compliance:
        intent = "compliance_signal"
    elif "?" in t:
        intent = "question"
    else:
        intent = "engagement"
    return Classification(intent=intent,
                          skepticism=max(0.0, min(1.0, skepticism)),
                          compliance_delta=max(-1.0, min(1.0, delta)),
                          signals=signals)
