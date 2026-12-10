"""Campaign assembly and delivery.

Flow: select people -> mint per-person tokens -> render per-variant drafts ->
send one message at a time through an authenticated relay -> mark state.

The sender refuses to run without a live authorization reference that matches
the RoE, and enforces the engagement's rate ceiling and contact window on every
single message, not just at campaign start.

Safety properties enforced here:
- campaign lookup is scoped to the engagement (names collide across engagements)
- ALL recipients are scope-validated before any target/token is minted
- preview/dry-run rendering never mints live targets
- resume only sends to targets whose sent_at is still empty (no duplicates)
- a conditional status claim prevents concurrent duplicate runs
- window/hours are re-checked after rate-limit sleeps, immediately before send
- final campaign status is derived from DB state, even on exceptions
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..db import Store
from ..net.smtp import SmtpClient, SmtpConfig, build_message
from ..pretext.engine import Draft, Library, render_email
from ..scope import Scope
from ..util import RateLimiter, ScopeError, human_delay, log

PIXEL_PATH = "px/{token}.gif"


@dataclass
class SendResult:
    token: str
    email: str
    ok: bool
    detail: str
    subject: str = ""


def _inject_pixel(html: str, base: str, token: str) -> str:
    px = f"{base.rstrip('/')}/px/{token}.gif"
    tag = f'<img src="{px}" width="1" height="1" alt="" style="display:none"/>'
    return html.replace("</body>", tag + "</body>") if "</body>" in html else html + tag


def _resolve_campaign(store: Store, scope: Scope, campaign_name: str) -> tuple[dict, dict]:
    eng = store.engagement(scope.engagement)
    if not eng:
        raise SystemExit(f"engagement '{scope.engagement}' is not registered; run engage create")
    camp = store.campaign(campaign_name, int(eng["id"]))
    if not camp:
        raise SystemExit(f"campaign '{campaign_name}' not found in engagement '{scope.engagement}'")
    return camp, eng


def build_drafts(store: Store, scope: Scope, campaign_name: str, *, base_url: str,
                 limit: int = 0, min_score: float = 0.0, mint: bool = True) -> list[dict[str, Any]]:
    camp, eng = _resolve_campaign(store, scope, campaign_name)
    lib = Library()
    pretext = lib.get(camp["pretext_id"])
    scope.check_channel(pretext["channel"])
    if pretext["channel"] != "email":
        raise ScopeError(f"pretext channel '{pretext['channel']}' is not delivered by the mail sender")

    people = store.people(int(eng["id"]))
    if min_score:
        people = [p for p in people if float(p["score"]) >= min_score]
    if limit:
        people = people[:limit]
    scope.check_recipient_count(len(people))
    # Prevalidate everyone BEFORE minting anything: a mid-loop failure must
    # never leave half the campaign with live tokens.
    for p in people:
        scope.check_email(p["email"])

    existing = {t["person_id"]: t for t in store.targets(int(camp["id"]))}
    sender_domain = base_url.split("//")[-1].split("/")[0].split(":")[0]
    out = []
    for p in people:
        if mint:
            tok = store.add_target(int(camp["id"]), int(p["id"]))
        else:
            tok = hashlib.sha256(f"{camp['id']}|{p['id']}|{p['email']}".encode()).hexdigest()[:18]
        draft = render_email(lib, camp["pretext_id"], p, token=tok,
                             link=f"{base_url.rstrip('/')}/t/{tok}", company=scope.client,
                             sender_domain=sender_domain)
        prior = existing.get(int(p["id"]))
        out.append({"person": p, "token": tok, "draft": draft,
                    "sent_at": prior["sent_at"] if prior else None,
                    "state": prior["state"] if prior else "queued"})
    return out


def preview_campaign(store: Store, scope: Scope, campaign_name: str, *, base_url: str,
                     out_dir: str | Path, limit: int = 5) -> list[Path]:
    drafts = build_drafts(store, scope, campaign_name, base_url=base_url, limit=limit, mint=False)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for item in drafts:
        d: Draft = item["draft"]
        slug = item["person"]["email"].split("@")[0]
        p = out / f"{slug}.html"
        p.write_text(d.html, encoding="utf-8")
        (out / f"{slug}.txt").write_text(f"Subject: {d.subject}\n\n{d.text}\n", encoding="utf-8")
        written.append(p)
    return written


def _derive_status(store: Store, campaign_id: int) -> str:
    rows = store.targets(campaign_id)
    total = len(rows)
    sent = sum(1 for r in rows if r.get("sent_at"))
    if total == 0 or sent == 0:
        return "draft"
    if sent >= total:
        return "sent"
    return "partially_sent"


def send_campaign(store: Store, scope: Scope, campaign_name: str, *,
                  smtp: SmtpConfig, authorization: str, base_url: str,
                  dkim=None, dry_run: bool = True, limit: int = 0,
                  mail_from: str | None = None, reply_to: str = "") -> dict[str, Any]:
    # Live-action gates apply only when mail will actually be delivered.
    if not dry_run:
        scope.check_live_authorization(authorization)
        scope.check_window()
        scope.check_send_hours()
    camp, eng = _resolve_campaign(store, scope, campaign_name)
    if camp["status"] == "sent":
        raise SystemExit("campaign is already marked sent; create a new campaign for a follow-up wave")

    drafts = build_drafts(store, scope, campaign_name, base_url=base_url, limit=limit,
                          mint=not dry_run)
    if dry_run:
        pending = drafts
    else:
        # Resume safety: never re-mail a target that already has sent_at.
        pending = [d for d in drafts if not d.get("sent_at")]
    log().info("sender", f"{len(pending)} drafts prepared",
               campaign=campaign_name, dry_run=dry_run, rate=scope.max_rate_per_minute)

    results: list[SendResult] = []
    if dry_run:
        for item in pending:
            d = item["draft"]
            results.append(SendResult(item["token"], item["person"]["email"], False,
                                      "dry-run (not sent)", d.subject))
        return _summary(campaign_name, results, dry_run=True)

    if not pending:
        store.set_campaign_status(int(camp["id"]), _derive_status(store, int(camp["id"])))
        return _summary(campaign_name, results, dry_run=False)

    if not store.claim_campaign(int(camp["id"])):
        raise SystemExit("campaign is already being sent by another process (status claim failed)")

    limiter = RateLimiter(scope.max_rate_per_minute)
    from_domain = scope.allowed_domains[0] if scope.allowed_domains else "example.invalid"
    from_addr = mail_from or f"it-service@{from_domain}"
    client = SmtpClient(smtp)
    sent = 0
    failures = 0
    try:
        client.connect()
        for item in pending:
            person, tok, draft = item["person"], item["token"], item["draft"]
            scope.check_window()
            scope.check_send_hours()
            wait = limiter.take()
            if wait:
                time.sleep(wait)
            # Sleeps/retries may have crossed the window: re-check right before sending.
            scope.check_window()
            scope.check_send_hours()
            html = _inject_pixel(draft.html, base_url, tok)
            headers = {
                "List-Unsubscribe": f"<mailto:unsubscribe@{from_addr.rsplit('@',1)[-1]}?subject=unsubscribe-{tok}>",
                "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
                "X-Entity-Ref-ID": tok,
            }
            if reply_to:
                headers["Reply-To"] = reply_to
            msg = build_message(
                mail_from=from_addr, to=person["email"], subject=draft.subject,
                body_text=draft.text, body_html=html, headers=headers,
                message_id_domain=from_addr.rsplit("@", 1)[-1], dkim=dkim,
            )
            ok, detail = client.send(from_addr, person["email"], msg, throttle=1.5)
            if ok:
                store.mark_target(tok, "sent_at")
                sent += 1
                human_delay(2.5, 0.7)
            else:
                failures += 1
                log().warn("sender", f"delivery failed for {person['email']}: {detail}")
            results.append(SendResult(tok, person["email"], ok, detail, draft.subject))
    finally:
        client.close()
        # Status always reflects DB reality, including abort/exception paths.
        store.set_campaign_status(int(camp["id"]), _derive_status(store, int(camp["id"])))
    store.event("INFO", "sender", "campaign sent",
                {"campaign": campaign_name, "sent": sent, "failed": failures},
                engagement_id=int(eng["id"]))
    return _summary(campaign_name, results, dry_run=False)


def _summary(campaign_name: str, results: list[SendResult], *, dry_run: bool) -> dict[str, Any]:
    ok = [r for r in results if r.ok]
    return {
        "campaign": campaign_name,
        "dry_run": dry_run,
        "total": len(results),
        "sent": 0 if dry_run else len(ok),
        "failed": 0 if dry_run else len(results) - len(ok),
        "results": [r.__dict__ for r in results],
    }


def export_links(store: Store, campaign_name: str, base_url: str, path: str | Path,
                 engagement_id: int | None = None) -> Path:
    camp = store.campaign(campaign_name, engagement_id)
    if not camp:
        raise SystemExit("campaign not found")
    rows = []
    for t in store.targets(int(camp["id"])):
        if not t.get("sent_at"):
            continue  # only live (actually sent) links are exportable for follow-up
        rows.append({"email": t["email"], "name": t["name"], "token": t["token"],
                     "link": f"{base_url.rstrip('/')}/t/{t['token']}", "state": t["state"]})
    p = Path(path)
    p.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    return p
