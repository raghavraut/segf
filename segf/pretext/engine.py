"""Pretext engine: variant selection, personalisation, linting, optional LLM draft.

Variant choice is deterministic per recipient token (so a target always sees
one consistent message and A/B results stay attributable), not random per send.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import random
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import requests

from ..util import UTC, human_delay, log, render, ua

LIB_PATH = Path(__file__).with_name("library.json")

SENDER_NAMES = ["Alex Morgan", "Priya Raman", "Daniel Okafor", "Sofia Lindqvist",
                "Marcus Chen", "Hannah Weiss", "Tomas Alvarez", "Nadia Haddad"]
SENDER_TITLES = ["IT Service Desk", "Identity & Access Team", "Network Operations",
                 "Payroll Services", "People Operations", "Project Coordinator"]
DOC_NAMES = ["Q4_Budget_Final.xlsx", "Org_Chart_2026.pptx", "Vendor_Agreement_v3.docx",
             "Security_Awareness_Update.pdf", "Headcount_Plan.xlsx", "Audit_Findings.docx"]
MEETINGS = ["Weekly Ops Review", "Q4 Planning", "Vendor Steering Committee",
            "Board Pre-read", "Budget Sync", "Architecture Review"]
POLICIES = ["Acceptable Use Policy", "Information Security Policy", "Remote Work Policy",
            "Data Handling Standard", "Expense Policy"]


def _spam_score(subject: str, body: str) -> tuple[int, list[str]]:
    words = ["free", "winner", "urgent!!!", "act now", "limited time", "click here",
             "verify your account", "suspended", "final notice", "risk-free", "guarantee"]
    text = (subject + " " + body).lower()
    hits = [w for w in words if w in text]
    caps = sum(1 for c in subject if c.isupper()) / max(1, len(subject))
    score = len(hits) * 2 + (3 if caps > 0.5 else 0) + (2 if "!!" in subject else 0)
    return min(score, 10), hits


@dataclass
class Draft:
    pretext_id: str
    variant: int
    subject: str
    text: str
    html: str
    link: str
    lint: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"pretext_id": self.pretext_id, "variant": self.variant, "subject": self.subject,
                "text": self.text, "html": self.html, "link": self.link, "lint": self.lint}


class Library:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else LIB_PATH
        blob = json.loads(self.path.read_text(encoding="utf-8"))
        self.pretexts: dict[str, dict[str, Any]] = {p["id"]: p for p in blob["pretexts"]}
        for p in self.pretexts.values():
            p.setdefault("vars", [])
            p.setdefault("subject_variants", [])
            p.setdefault("body_variants", [])
            if p.get("channel") == "email" and (not p["subject_variants"] or not p["body_variants"]):
                raise ValueError(
                    f"pretext '{p['id']}' is an email pretext but has no subject/body variants"
                )

    def get(self, pretext_id: str) -> dict[str, Any]:
        if pretext_id not in self.pretexts:
            raise KeyError(f"unknown pretext '{pretext_id}'; available: {', '.join(self.pretexts)}")
        return self.pretexts[pretext_id]

    def ids(self) -> list[str]:
        return sorted(self.pretexts)

    def by_channel(self, channel: str) -> list[dict[str, Any]]:
        return [p for p in self.pretexts.values() if p["channel"] == channel]


# --------------------------------------------------------------------------- helpers
def pick_variant(token: str, n: int) -> int:
    if n <= 1:
        return 0
    return int(hashlib.sha256(token.encode()).hexdigest(), 16) % n


def business_deadline(days: int = 2, at: dt.datetime | None = None) -> str:
    at = at or dt.datetime.now(UTC)
    d = at.date()
    added = 0
    while added < days:
        d += dt.timedelta(days=1)
        if d.weekday() < 5:
            added += 1
    return d.strftime("%a %d %b")


def ticket_id(seed: str = "") -> str:
    h = hashlib.sha256(seed.encode()).hexdigest()[:6].upper()
    return f"INC-{h}"


def _pick(token: str, field_name: str, options: list[str]) -> str:
    idx = int(hashlib.sha256(f"{token}|{field_name}".encode()).hexdigest(), 16)
    return options[idx % len(options)]


def _device_code_placeholder(token: str) -> str:
    """Deterministic XXXX-XXXX stand-in; real per-target codes come from a
    started device-code flow (sender injects them via `extra`)."""
    h = hashlib.sha256(f"{token}|user_code".encode()).hexdigest().upper()
    raw = "".join(ch for ch in h if ch not in "01")[:8]
    return f"{raw[:4]}-{raw[4:]}"


def sender_identity(pretext: dict[str, Any], token: str, domain: str) -> dict[str, str]:
    idx = int(hashlib.sha256(token.encode()).hexdigest(), 16)
    name = SENDER_NAMES[idx % len(SENDER_NAMES)]
    persona = pretext.get("persona", {})
    return {
        "sender_name": name,
        "sender_title": persona.get("title", ""),
        "persona_team": persona.get("team") or persona.get("title", ""),
        "sender_email": f"{name.split()[0].lower()}.{name.split()[1].lower()}@{domain}",
        "sender_domain": domain,
    }


def personalisation(pretext: dict[str, Any], person: dict[str, Any], *, link: str,
                    company: str, sender: dict[str, str], token: str) -> dict[str, Any]:
    first = (person.get("name") or "").split(" ")[0] or person.get("email", "").split("@")[0]
    return {
        "first_name": first,
        "full_name": person.get("name") or first,
        "company": company,
        "link": link,
        "deadline": business_deadline([1, 2, 3][int(hashlib.sha256(f"{token}|deadline".encode()).hexdigest(), 16) % 3]),
        "ticket": ticket_id(token),
        "doc_name": _pick(token, "doc_name", DOC_NAMES),
        "meeting": _pick(token, "meeting", MEETINGS),
        "policy": _pick(token, "policy", POLICIES),
        "month": (dt.datetime.now(UTC) + dt.timedelta(days=31)).strftime("%B"),
        "invoice": f"INV-{hashlib.sha256(token.encode()).hexdigest()[:6].upper()}",
        "vendor": f"{company} Supplier Services",
        "engagement": "External audit",
        "caller_name": sender["sender_name"],
        "target_name": person.get("name", ""),
        "employee_id": f"E{hashlib.sha256(token.encode()).hexdigest()[:5].upper()}",
        "manager_name": "line manager on file",
        "phone_ext": "x4821",
        "user_code": _device_code_placeholder(token),
        "verification_uri": "https://microsoft.com/devicelogin",
        "verification_url": "https://microsoft.com/devicelogin",
        "app_name": "Microsoft 365",
        **sender,
    }


def html_shell(body_text: str, *, company: str, subject: str, tracking_pixel: str = "",
               brand: str = "") -> str:
    import html as _html

    paragraphs = "".join(
        f"<p style='margin:0 0 14px;line-height:1.55'>{_html.escape(line)}</p>" if line.strip() else "<br/>"
        for line in body_text.splitlines()
    )
    pixel = f"<img src='{_html.escape(tracking_pixel, quote=True)}' width='1' height='1' alt='' style='display:none'/>" if tracking_pixel else ""
    subj = _html.escape(subject)
    comp = _html.escape(company)
    brand_html = _html.escape(brand or company)
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{subj}</title></head>
<body style="margin:0;padding:0;background:#f4f5f7;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif">
<div style="display:none;max-height:0;overflow:hidden">{subj}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f5f7;padding:24px 12px">
<tr><td align="center">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border:1px solid #e3e6ea;border-radius:8px;overflow:hidden">
<tr><td style="padding:18px 24px;border-bottom:1px solid #eef0f3;font-weight:600;color:#1f2937;font-size:15px">{brand_html}</td></tr>
<tr><td style="padding:24px;color:#111827;font-size:14px">{paragraphs}</td></tr>
<tr><td style="padding:16px 24px;border-top:1px solid #eef0f3;color:#6b7280;font-size:12px">
This message was sent to {comp} staff. If you were not expecting it, contact your service desk.</td></tr>
</table></div></td></tr></table>{pixel}
</body></html>"""


# --------------------------------------------------------------------------- render
def render_email(lib: Library, pretext_id: str, person: dict[str, Any], *, token: str,
                 link: str, company: str, sender_domain: str,
                 extra: dict[str, Any] | None = None) -> Draft:
    pretext = lib.get(pretext_id)
    variant = pick_variant(token, max(1, len(pretext["body_variants"])))
    sender = sender_identity(pretext, token, sender_domain)
    values = personalisation(pretext, person, link=link, company=company, sender=sender, token=token)
    values.update(extra or {})
    subject_tpl = pretext["subject_variants"][pick_variant(token + "s", max(1, len(pretext["subject_variants"])))]
    subject = render(subject_tpl, values)
    body = render(pretext["body_variants"][variant], values)
    html = html_shell(body, company=company, subject=subject, brand=pretext.get("persona", {}).get("team", ""))
    score, hits = _spam_score(subject, body)
    missing = [v for v in pretext["vars"] if not values.get(v)]
    lint = {
        "spam_score": score,
        "spam_hits": hits,
        "missing_vars": missing,
        "urgency": pretext.get("urgency"),
        "red_flags": pretext.get("red_flags", []),
        "ok": score <= 3 and not missing,
    }
    return Draft(pretext_id, variant, subject, body, html, link, lint)


def render_vishing(pretext_id: str, person: dict[str, Any], *, company: str,
                   sender_domain: str = "example.invalid", token: str = "v") -> dict[str, Any]:
    lib = Library()
    pretext = lib.get(pretext_id)
    script = pretext.get("vishing")
    if not script:
        raise ValueError(f"pretext '{pretext_id}' has no voice script")
    sender = sender_identity(pretext, token, sender_domain)
    values = personalisation(pretext, person, link="", company=company, sender=sender, token=token)
    return {
        "target": person.get("name") or person.get("email"),
        "phone": person.get("phone", ""),
        "opening": render(script["opening"], values),
        "stages": {k: render(v, values) for k, v in script.items()
                   if k.startswith("stage_") and isinstance(v, str)},
        "close": render(script["close"], values),
        "rules": script.get("rules", []),
        "values": values,
    }


# --------------------------------------------------------------------------- lint only
def lint_text(subject: str, body: str) -> dict[str, Any]:
    score, hits = _spam_score(subject, body)
    links = re.findall(r"https?://[^\s<>\"']+", body)
    return {"spam_score": score, "spam_hits": hits, "links": links,
            "all_caps_words": re.findall(r"\b[A-Z]{5,}\b", subject + " " + body)[:10],
            "ok": score <= 3}


# --------------------------------------------------------------------------- LLM draft
def llm_draft(pretext_id: str, person: dict[str, Any], *, company: str, link: str,
              endpoint: str | None = None, model: str | None = None,
              api_key: str | None = None) -> str:
    """Rewrite the chosen body in a natural voice. Optional; the template is the fallback.

    Point SEGF_LLM_BASE at any OpenAI-compatible endpoint. The system prompt is
    deliberately narrow: no new facts, no threats, no invented internal systems.
    """
    base = endpoint or os.environ.get("SEGF_LLM_BASE", "")
    key = api_key or os.environ.get("SEGF_LLM_KEY", "")
    model = model or os.environ.get("SEGF_LLM_MODEL", "gpt-4o-mini")
    if not base:
        raise RuntimeError("no LLM endpoint configured (SEGF_LLM_BASE)")
    lib = Library()
    pretext = lib.get(pretext_id)
    seed = person.get("email") or person.get("name") or "preview"
    variant = pick_variant(seed, len(pretext["body_variants"]))
    template = pretext["body_variants"][variant]
    system = (
        "You rewrite internal corporate email for a security-awareness exercise. "
        "Preserve every fact, link and instruction in the template. Do not invent systems, names, "
        "amounts or deadlines. Do not add threats. Keep it under 130 words. Plain text only."
    )
    prompt = (
        f"Company: {company}\nRecipient first name: {person.get('name','').split(' ')[0] or 'there'}\n"
        f"Rewrite this template naturally:\n\n{template}\n\nLink placeholder stays exactly {{link}}."
    )
    human_delay(0.2, 0.1)
    r = requests.post(
        base.rstrip("/") + "/chat/completions",
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        json={"model": model, "temperature": 0.7,
              "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}]},
        timeout=60,
    )
    r.raise_for_status()
    text = r.json()["choices"][0]["message"]["content"].strip()
    if "{link}" in text:
        text = text.replace("{link}", link)
    else:
        text += "\n\n" + link
    return text


def preview(lib: Library, pretext_id: str, *, company: str = "Acme Holdings",
            sender_domain: str = "it-service.example") -> Draft:
    person = {"name": "Jordan Ellis", "email": f"jordan.ellis@{company.lower().replace(' ', '')}.example"}
    return render_email(lib, pretext_id, person, token="preview-token", link="https://go.example/t/preview",
                        company=company, sender_domain=sender_domain)
