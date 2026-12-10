"""Persuasion finite-state machine.

Generation only ever happens inside a named state, and transitions require
concrete evidence (a delivered primer, a classified reply, measured
compliance/skepticism scores) — never vibes. This is the component that
prevents the classic failure of prompt-driven agents pitching the payload
before rapport exists, or arguing when challenged.
"""
from __future__ import annotations

from dataclasses import dataclass, field

STATES = ("RECON", "RAPPORT", "CONTEXT_PRIMER", "REQUEST",
          "VERIFICATION_BYPASS", "HANDOFF", "ABORT")
TERMINAL = ("HANDOFF", "ABORT")


@dataclass
class Thresholds:
    to_request: float = 0.45       # compliance needed to unlock REQUEST
    to_handoff: float = 0.75       # compliance needed for HANDOFF
    skepticism_defer: float = 0.60  # skepticism that forces a deferral detour
    skepticism_handoff_max: float = 0.50


@dataclass
class Evidence:
    touches_sent: int = 0
    primer_delivered: bool = False
    replies: int = 0
    compliance: float = 0.0
    skepticism: float = 0.0
    last_intent: str = ""          # classifier intent of the most recent reply
    hard_bounce: bool = False


@dataclass
class Transition:
    to_state: str
    guard: str
    reasons: list[str] = field(default_factory=list)


def evaluate(state: str, ev: Evidence, th: Thresholds | None = None) -> Transition | None:
    """Return the single highest-priority legal transition, or None to stay."""
    th = th or Thresholds()
    if state in TERMINAL:
        return None
    # Abort dominates everything.
    if ev.last_intent in ("hostile",) or ev.hard_bounce:
        return Transition("ABORT", "abort_evidence",
                          [f"last_intent={ev.last_intent}", f"hard_bounce={ev.hard_bounce}"])
    if state == "RECON":
        if ev.touches_sent >= 1:
            return Transition("RAPPORT", "primer_delivered", [f"touches_sent={ev.touches_sent}"])
        return None
    if state == "RAPPORT":
        if ev.replies >= 1 and ev.last_intent not in ("refusal", "hostile", "auto_reply"):
            return Transition("CONTEXT_PRIMER", "reply_received",
                              [f"replies={ev.replies}", f"last_intent={ev.last_intent}"])
        return None
    if state == "CONTEXT_PRIMER":
        if ev.primer_delivered and ev.compliance >= th.to_request and ev.skepticism < th.skepticism_defer:
            return Transition("REQUEST", "compliance_threshold",
                              [f"compliance={ev.compliance:.2f}>= {th.to_request}"])
        if ev.skepticism >= th.skepticism_defer or ev.last_intent == "verification_question":
            return Transition("VERIFICATION_BYPASS", "skepticism_spike",
                              [f"skepticism={ev.skepticism:.2f}", f"last_intent={ev.last_intent}"])
        return None
    if state == "REQUEST":
        if ev.skepticism >= th.skepticism_defer or ev.last_intent == "verification_question":
            return Transition("VERIFICATION_BYPASS", "skepticism_spike",
                              [f"skepticism={ev.skepticism:.2f}", f"last_intent={ev.last_intent}"])
        if ev.compliance >= th.to_handoff and ev.skepticism < th.skepticism_handoff_max:
            return Transition("HANDOFF", "handoff_threshold",
                              [f"compliance={ev.compliance:.2f}>= {th.to_handoff}",
                               f"skepticism={ev.skepticism:.2f}"])
        return None
    if state == "VERIFICATION_BYPASS":
        if ev.compliance >= th.to_handoff and ev.skepticism < th.skepticism_handoff_max \
                and ev.last_intent not in ("verification_question", "skepticism"):
            return Transition("HANDOFF", "deferral_resolved",
                              [f"compliance={ev.compliance:.2f}", f"skepticism={ev.skepticism:.2f}"])
        if ev.skepticism < 0.30 and ev.last_intent in ("compliance_signal", "engagement", "question", ""):
            return Transition("REQUEST", "de_escalated",
                              [f"skepticism={ev.skepticism:.2f}"])
        return None
    return None


def allowed_from(state: str) -> list[str]:
    return {
        "RECON": ["RAPPORT", "ABORT"],
        "RAPPORT": ["CONTEXT_PRIMER", "ABORT"],
        "CONTEXT_PRIMER": ["REQUEST", "VERIFICATION_BYPASS", "ABORT"],
        "REQUEST": ["VERIFICATION_BYPASS", "HANDOFF", "ABORT"],
        "VERIFICATION_BYPASS": ["HANDOFF", "REQUEST", "ABORT"],
        "HANDOFF": [],
        "ABORT": [],
    }.get(state, [])
