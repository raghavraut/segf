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


def _check_infra_age(scope: Scope, domains: Any) -> None:
    """Fail-closed RDAP age gate (IP literals skipped: no registrable domain)."""
    if scope.min_infra_age_days <= 0:
        return
    import ipaddress

    from ..infra.age import check_domain_age, registrable_domain

    seen: set[str] = set()
    for dom in domains or []:
        dom = str(dom or "").strip().lower()
        if not dom or "@" in dom:
            dom = dom.rsplit("@", 1)[-1] if "@" in dom else dom
        if not dom:
            continue
        try:
            ipaddress.ip_address(dom.split(":")[0].strip("[]"))
            continue
        except ValueError:
            pass
        reg = registrable_domain(dom)
        if reg in seen:
            continue
        seen.add(reg)
        res = check_domain_age(reg, scope.min_infra_age_days)
        if res["age_days"] is None:
            raise ScopeError(
                f"cannot verify age of domain {reg} (RDAP lookup failed); "
                f"min_infra_age_days={scope.min_infra_age_days} fails closed — retry or lower the RoE minimum")
        if not res["ok"]:
            raise ScopeError(
                f"domain {reg} is {res['age_days']}d old "
                f"(< min_infra_age_days={scope.min_infra_age_days}); age the infrastructure or lower the RoE minimum")


def build_drafts(store: Store, scope: Scope, campaign_name: str, *, base_url: str,
                 limit: int = 0, min_score: float = 0.0, mint: bool = True,
                 sender_domain: str | None = None, authorization: str | None = None) -> list[dict[str, Any]]:
    camp, eng = _resolve_campaign(store, scope, campaign_name)
    lib = Library()
    pretext = lib.get(camp["pretext_id"])
    scope.check_channel(pretext["channel"])
    if mint and authorization is not None:
        # Minting live tokens is a consequential action: same gates as sending.
        scope.check_live_authorization(authorization)
        scope.check_window()
        scope.check_send_hours()
        import urllib.parse as _up

        _check_infra_age(scope, [_up.urlsplit(base_url).hostname or "", sender_domain or ""])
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
    # The persona's From domain is the OPERATOR (sender) domain — never the
    # landing host and never the target's domain. Falls back to the link host
    # only for previews when no sender domain was configured.
    sender_domain = (sender_domain or base_url.split("//")[-1].split("/")[0].split(":")[0]).strip().lower()
    out = []
    for p in people:
        if mint:
            tok = store.add_target(int(camp["id"]), int(p["id"]))
        else:
            tok = hashlib.sha256(f"{camp['id']}|{p['id']}|{p['email']}".encode()).hexdigest()[:18]
        extra: dict[str, Any] = {}
        pending_flow = store.pending_token_for_person(int(p["id"]))
        if pending_flow and pending_flow.get("user_code"):
            extra = {"user_code": pending_flow["user_code"],
                     "verification_uri": pending_flow.get("verification_uri") or ""}
        draft = render_email(lib, camp["pretext_id"], p, token=tok,
                             link=f"{base_url.rstrip('/')}/t/{tok}", company=scope.client,
                             sender_domain=sender_domain, extra=extra)
        prior = existing.get(int(p["id"]))
        out.append({"person": p, "token": tok, "draft": draft,
                    "sent_at": prior["sent_at"] if prior else None,
                    "state": prior["state"] if prior else "queued"})
    return out


def preview_campaign(store: Store, scope: Scope, campaign_name: str, *, base_url: str,
                     out_dir: str | Path, limit: int = 5,
                     sender_domain: str | None = None) -> list[Path]:
    drafts = build_drafts(store, scope, campaign_name, base_url=base_url, limit=limit, mint=False,
                          sender_domain=sender_domain)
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
                  mail_from: str | None = None, reply_to: str = "",
                  sender_domain: str | None = None, direct_mx: bool = False,
                  strict_mail: bool = False) -> dict[str, Any]:
    # Live-action gates apply only when mail will actually be delivered.
    if not dry_run:
        scope.check_live_authorization(authorization)
        scope.check_window()
        scope.check_send_hours()
    camp, eng = _resolve_campaign(store, scope, campaign_name)
    if camp["status"] == "sent":
        raise SystemExit("campaign is already marked sent; create a new campaign for a follow-up wave")

    # Sender identity resolution (live sends MUST name an operator domain:
    # defaulting the From header to the *target* domain fails DMARC/SPF at
    # every real gateway and reads as naked spoofing in headers).
    dkim_domain = str(getattr(dkim, "domain", "") or "")
    env_domain = ((sender_domain or dkim_domain
                   or ((mail_from or "").rsplit("@", 1)[-1] if mail_from and "@" in mail_from else ""))
                  .strip().lower())
    if not dry_run and not env_domain:
        raise ScopeError(
            "live send requires an operator sender domain: pass --sender-domain, "
            "--dkim-domain (with --dkim-key), or an explicit --mail-from on your own domain")
    from_addr = mail_from or f"it-service@{env_domain or (scope.allowed_domains[0] if scope.allowed_domains else 'example.invalid')}"
    if not dry_run:
        from ..net.mailcheck import validate_sender_alignment
        validate_sender_alignment(from_addr, dkim_domain)

    # Fresh-domain guard (fail-closed): check the ACTUAL From domain, DKIM d=,
    # Reply-To and landing host — never a caller-supplied label that could mask them.
    if not dry_run:
        import urllib.parse

        _check_infra_age(scope, [
            urllib.parse.urlsplit(base_url).hostname or "",
            from_addr.rsplit("@", 1)[-1] if "@" in from_addr else "",
            dkim_domain,
            reply_to.rsplit("@", 1)[-1] if "@" in (reply_to or "") else "",
        ])

    mail_preflight: dict[str, Any] | None = None
    if not dry_run and (strict_mail or dkim is not None):
        from ..net.mailcheck import check_sender_domain
        mail_preflight = check_sender_domain(
            env_domain or from_addr.rsplit("@", 1)[-1],
            selector=str(getattr(dkim, "selector", "") or ""), dkim_domain=dkim_domain)
        for issue in mail_preflight["issues"]:
            log().warn("sender", f"mail preflight: {issue}")
        if strict_mail and mail_preflight["issues"]:
            raise ScopeError("mail preflight failed (strict): " + "; ".join(mail_preflight["issues"]))

    drafts = build_drafts(store, scope, campaign_name, base_url=base_url, limit=limit,
                          mint=not dry_run, sender_domain=env_domain or None,
                          authorization=None if dry_run else authorization)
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
    sent = 0
    failures = 0
    # Transport: one authenticated relay connection (default), or one
    # direct-to-MX connection per recipient domain (--direct-mx). MX-direct
    # needs no relay account but depends on the VPS egress reputation and
    # port-25 availability; messages are still DKIM-signed and DMARC-aligned.
    clients: dict[str, SmtpClient] = {}
    default_client: SmtpClient | None = None

    def client_for(recipient: str) -> SmtpClient:
        nonlocal default_client
        if not direct_mx:
            if default_client is None:
                cfg_obj = smtp
                if not cfg_obj.helo:
                    import dataclasses as _dc

                    cfg_obj = _dc.replace(cfg_obj, helo=env_domain or "localhost")
                default_client = SmtpClient(cfg_obj)
                default_client.connect()
            return default_client
        from ..net.dns import mx as _mx

        domain = recipient.rsplit("@", 1)[-1].lower()
        if domain not in clients:
            records = _mx(domain)
            if not records:
                raise RuntimeError(f"no MX records for recipient domain {domain}")
            cfg = SmtpConfig(host=str(records[0]["exchange"]), port=25,
                             security="none", helo=env_domain)
            c = SmtpClient(cfg)
            c.connect()
            clients[domain] = c
        return clients[domain]

    try:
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
            try:
                client = client_for(person["email"])
                ok, detail = client.send(from_addr, person["email"], msg, throttle=1.5)
            except Exception as exc:  # per-recipient transport failure, campaign continues
                ok, detail = False, f"{type(exc).__name__}: {exc}"
            if ok:
                store.mark_target(tok, "sent_at")
                sent += 1
                human_delay(2.5, 0.7)
            else:
                failures += 1
                log().warn("sender", f"delivery failed for {person['email']}: {detail}")
            results.append(SendResult(tok, person["email"], ok, detail, draft.subject))
    finally:
        for c in list(clients.values()) + ([default_client] if default_client else []):
            try:
                c.close()
            except Exception:
                pass
        # Status always reflects DB reality, including abort/exception paths.
        store.set_campaign_status(int(camp["id"]), _derive_status(store, int(camp["id"])))
    store.event("INFO", "sender", "campaign sent",
                {"campaign": campaign_name, "sent": sent, "failed": failures},
                engagement_id=int(eng["id"]))
    summary = _summary(campaign_name, results, dry_run=False)
    if mail_preflight is not None:
        summary["mail_preflight"] = mail_preflight
    summary["from"] = from_addr
    summary["direct_mx"] = direct_mx
    return summary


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
