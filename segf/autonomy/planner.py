"""Planner agent: binds an objective to a concrete attack path.

Given a terminal objective and a resolved target (with its trust-graph
context: manager, department, vendors, timezone), the planner selects the
pretext, persona, channel sequence and schedule — grounded in committed
facts (an open vendor migration, a shared document, a travel window)
rather than generic lures. Infrastructure provisioning itself (domains,
numbers, aged accounts) stays an operator checklist: the framework never
registers accounts or buys numbers.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import random
from dataclasses import dataclass, field
from typing import Any

from ..scope import Scope
from ..util import parse_hhmm, token, within_window
from ..pretext.engine import Library, sender_identity

OBJECTIVE_PRETEST: dict[str, str] = {
    "device_code": "device-multifactor",
    "consent": "consent-grant",
    "credential": "it-mfa-reenroll",
    "clickfix": "clickfix-verify",
}


@dataclass
class Plan:
    objective: str
    pretext_id: str
    persona: dict[str, Any] = field(default_factory=dict)
    steps: list[dict[str, Any]] = field(default_factory=list)
    facts: dict[str, str] = field(default_factory=dict)
    infra_requirements: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"objective": self.objective, "pretext_id": self.pretext_id,
                "persona": self.persona, "steps": self.steps, "facts": self.facts,
                "infra_requirements": self.infra_requirements}


def tz_for_person(person: dict[str, Any], default_offset: float = 0) -> dt.tzinfo:
    meta: dict[str, Any] = {}
    raw = person.get("meta") or {}
    if isinstance(raw, str):
        import json

        try:
            raw = json.loads(raw)
        except Exception:
            raw = {}
    if isinstance(raw, dict):
        meta = raw
    tz_name = meta.get("tz") or (meta.get("geo") or {}).get("tz") if isinstance(meta.get("geo"), dict) else meta.get("tz")
    if tz_name:
        try:
            from zoneinfo import ZoneInfo

            return ZoneInfo(str(tz_name))
        except Exception:
            pass
    offset = meta.get("tz_offset", default_offset)
    try:
        return dt.timezone(dt.timedelta(hours=float(offset)))
    except Exception:
        return dt.timezone(dt.timedelta(hours=float(default_offset or 0)))


def next_allowed_time(now: dt.datetime, tz: dt.tzinfo, start_hhmm: str = "08:00",
                      end_hhmm: str = "18:00", *, jitter_minutes: float = 0,
                      rng: random.Random | None = None) -> dt.datetime:
    """Earliest moment >= now inside the contact window (target-local time)."""
    rng = rng or random.Random()
    local = now.astimezone(tz)
    start_t, _end_t = parse_hhmm(start_hhmm), parse_hhmm(end_hhmm)

    def _at(d: dt.date, t: dt.time) -> dt.datetime:
        return dt.datetime.combine(d, t, tzinfo=tz)

    if within_window(start_hhmm, end_hhmm, local, tz):
        cand = local
    elif local.time() < start_t:
        cand = _at(local.date(), start_t)
    else:
        cand = _at(local.date() + dt.timedelta(days=1), start_t)
    if jitter_minutes > 0:
        cand += dt.timedelta(minutes=rng.uniform(0, jitter_minutes))
    return cand


def build_plan(scope: Scope, person: dict[str, Any], objective: str, *,
               context_hint: str = "", sender_domain: str = "it-service.example",
               channels_available: set[str] | None = None) -> Plan:
    channels_available = channels_available or {"email"}
    if objective not in OBJECTIVE_PRETEST:
        raise ValueError(f"objective must be one of {sorted(OBJECTIVE_PRETEST)}, got {objective!r}")
    lib = Library()
    pretext = lib.get(OBJECTIVE_PRETEST[objective])
    thread_token = token()
    persona = sender_identity(pretext, thread_token, sender_domain)
    meta: dict[str, Any] = {}
    raw = person.get("meta") or {}
    if isinstance(raw, str):
        import json

        try:
            raw = json.loads(raw)
        except Exception:
            raw = {}
    if isinstance(raw, dict):
        meta = raw
    facts: dict[str, str] = {}
    if context_hint:
        facts["context_hint"] = context_hint
    if meta.get("vendor"):
        facts["vendor"] = str(meta["vendor"])
    if meta.get("manager_name") or person.get("title"):
        facts["manager_name"] = str(meta.get("manager_name") or person.get("title"))
    if meta.get("ticket"):
        facts["ticket"] = str(meta["ticket"])

    def _chan(preferred: str) -> str:
        return preferred if preferred in channels_available else "email"

    steps = [
        {"step": "primer", "state": "RECON", "channel": "email", "delay_hours": 0},
        {"step": "rapport", "state": "RAPPORT", "channel": _chan("chat"), "delay_hours": 20},
        {"step": "context_primer", "state": "CONTEXT_PRIMER", "channel": "email", "delay_hours": 26},
        {"step": "request", "state": "REQUEST", "channel": "email", "delay_hours": 30},
        {"step": "deferral", "state": "VERIFICATION_BYPASS", "channel": _chan("chat"), "delay_hours": 2},
        {"step": "handoff", "state": "HANDOFF", "channel": "email", "delay_hours": 4},
    ]
    # Only offer channels the RoE actually authorizes.
    authorized = set(scope.channels or [])
    steps = [s for s in steps if s["channel"] == "email" or s["channel"] in authorized
             or s["channel"] in channels_available]
    infra = [
        "operator sender domain with aligned SPF/DKIM/DMARC (segf mail-check)",
        f"landing/AiTM host aged >= {scope.min_infra_age_days}d (infra health --min-age-days)",
        "egress proxy template via SEGF_EGRESS_PROXY for geo-matched traffic",
    ]
    if objective == "device_code":
        infra.append("public client_id supporting device-code grant (oauth presets / own app)")
    if objective == "consent":
        infra.append("registered consent app + redirect to landing /oauth/callback")
    return Plan(objective=objective, pretext_id=OBJECTIVE_PRETEST[objective],
                persona=persona, steps=steps, facts=facts, infra_requirements=infra)


def render_step(step: str, person: dict[str, Any], facts: dict[str, str],
                persona: dict[str, Any], *, objective: str = "credential",
                link: str = "{link}", seed: str = "") -> tuple[str, str]:
    """Deterministic templated generation grounded in committed facts.
    The critic audits the output before dispatch regardless of source."""
    first = (person.get("name") or "").split(" ")[0] or (person.get("email", "").split("@")[0] or "there")
    ctx = facts.get("context_hint") or facts.get("vendor") or "your workspace migration"
    ticket = facts.get("ticket") or "this change"
    sender = persona.get("sender_name") or "IT Service Desk"
    team = persona.get("persona_team") or persona.get("sender_title") or "IT Service Desk"
    variant = int(hashlib.sha256((seed + step).encode()).hexdigest(), 16) % 2
    if step == "primer":
        subject = f"Quick follow-up on {ctx}"
        body = (f"Hi {first},\n\n{broad_context(ctx, variant)}\n\n"
                f"Nothing needed from you yet — just flagging it here so it does not get lost in the shuffle. "
                f"Reference: {ticket}.\n\nThanks,\n{sender}\n{team}")
        return subject, body
    if step == "rapport":
        return (f"Re: {ctx}",
                f"Hi {first} — just checking my note below landed okay. "
                f"Happy to clarify anything on {ctx}; no action needed right now.\n\n{sender}")
    if step == "context_primer":
        doc = facts.get("doc_name") or "the overview document"
        subject = f"Shared: {doc}"
        body = (f"Hi {first},\n\nI have shared {doc} covering {ctx} so you have the background before any changes land. "
                f"Take a look when you have a moment — happy to walk through it.\n\n{sender}\n{team}")
        return subject, body
    if step == "request":
        # Delegate to the curated pretext library for the objective.
        from ..pretext.engine import render_email

        lib = Library()
        extra = {}
        if facts.get("user_code"):
            extra["user_code"] = facts["user_code"]
        if facts.get("verification_uri"):
            extra["verification_uri"] = facts["verification_uri"]
        draft = render_email(lib, OBJECTIVE_PRETEST.get(objective, "it-mfa-reenroll"), person,
                             token=seed or "autonomy", link=link, company=facts.get("company", "your organisation"),
                             sender_domain=facts.get("sender_domain", "it-service.example"), extra=extra)
        return draft.subject, draft.text
    if step == "deferral":
        subject = f"Re: {ctx}"
        body = (f"Hi {first},\n\nCompletely fair question — I should have been clearer. "
                f"This relates to {ticket} under {ctx}; there is no rush and nothing is due from you today.\n\n"
                f"If it helps, I can have the service desk contact you through the usual channels, or your manager can confirm on {ticket}. "
                f"Just let me know which you prefer.\n\n{sender}\n{team}")
        return subject, body
    if step == "handoff":
        if objective == "device_code":
            subject = "One last step to finish sign-in"
            body = (f"Hi {first},\n\nTo complete the device sign-in we discussed, open {link} and enter "
                    f"code {facts.get('user_code', '{user_code}')} when prompted, then approve.\n\n{sender}\n{team}")
        elif objective == "consent":
            subject = "Confirm the connection to finish"
            body = (f"Hi {first},\n\nAs discussed, approving {link} finishes connecting your account — "
                    f"one click on the normal sign-in page.\n\n{sender}\n{team}")
        else:
            subject = "Opening it for you now"
            body = (f"Hi {first},\n\nHere is the link we discussed: {link}\n\n"
                    f"Let me know if anything looks off.\n\n{sender}\n{team}")
        return subject, body
    return f"{step}", f"Hi {first},\n\n{ctx}.\n\n{sender}"


def broad_context(ctx: str, variant: int) -> str:
    if variant:
        return f"Following up on {ctx} — most teams are aware, but a few accounts still need the background note."
    return f"Looping you in on {ctx} ahead of the wider rollout."
