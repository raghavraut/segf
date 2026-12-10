"""Illicit-consent-grant flows: PKCE authorize URLs and code redemption."""
from __future__ import annotations

import json
import secrets
from typing import Any

from ..db import Store
from ..util import log, redact_secret
from .providers import Provider, build_consent_url, exchange_auth_code, pkce_pair


def create_consent_flow(store: Store, engagement_id: int, provider: Provider, *,
                        client_id: str, redirect_uri: str, scopes: list[str],
                        login_hint: str = "", campaign_id: int | None = None,
                        person_id: int | None = None, target_token: str = "",
                        endpoint_base: str = "") -> dict[str, Any]:
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(24)
    url = build_consent_url(provider, client_id, redirect_uri, scopes, state, challenge,
                            login_hint=login_hint)
    meta: dict[str, Any] = {"endpoint_base": endpoint_base}
    rid = 0
    if engagement_id:
        rid = store.add_token_record(
            engagement_id, provider.name, "consent_pending",
            campaign_id=campaign_id, person_id=person_id, target_token=target_token,
            client_id=client_id, tenant=provider.tenant, scopes=" ".join(scopes),
            status="pending", state=state, code_verifier=verifier,
            redirect_uri=redirect_uri, meta=meta)
    return {"flow_id": rid, "url": url, "state": state, "code_verifier": verifier,
            "provider": provider.name, "client_id": client_id, "redirect_uri": redirect_uri}


def redeem_consent_code(store: Store, row: dict[str, Any], code: str, *,
                        client_secret: str = "", proxies: str = "", session: Any = None,
                        endpoint_base: str = "") -> dict[str, Any]:
    from .device import provider_for_row

    provider = provider_for_row(row, endpoint_base)
    try:
        token = exchange_auth_code(
            provider, row.get("client_id") or "", code, row.get("redirect_uri") or "",
            code_verifier=row.get("code_verifier") or "", client_secret=client_secret,
            scopes=(row.get("scopes") or "").split() or None, proxies=proxies, session=session)
    except Exception:
        # Release the claim so the flow can be re-linked/redeemed with a fresh code.
        store.update_token_record(int(row["id"]), status="pending",
                                  state=row.get("state") or "")
        raise
    claims = token.pop("claims", {}) if isinstance(token, dict) else {}
    meta = {}
    try:
        meta = json.loads(row.get("meta") or "{}")
    except Exception:
        meta = {}
    if not isinstance(meta, dict):
        meta = {}
    store.update_token_record(
        int(row["id"]), kind="consent", status="complete",
        access_token=token.get("access_token", ""), refresh_token=token.get("refresh_token", ""),
        id_token=token.get("id_token", ""), token_type=token.get("token_type", "Bearer"),
        expires_at=token.get("expires_at"), scopes=token.get("scopes") or row.get("scopes", ""),
        code_verifier="", state="", meta={**meta, "claims_email": claims.get("email") or claims.get("upn") or ""})
    if row.get("target_token"):
        store.mark_target(row["target_token"], "token_at")
    if row.get("campaign_id"):
        store.add_capture(
            int(row["campaign_id"]), "oauth_token",
            {"provider": provider.name, "kind": "consent", "flow_id": int(row["id"]),
             "scopes": token.get("scopes", ""), "expires_at": token.get("expires_at"),
             "access_token": token.get("access_token", ""),
             "refresh_token": token.get("refresh_token", ""),
             "id_token": token.get("id_token", ""),
             "claims_email": claims.get("email") or claims.get("upn") or ""},
            token_=row.get("target_token") or "", person_id=row.get("person_id"))
    store.event("INFO", "consent", "consent grant redeemed — tokens stored",
                {"flow_id": int(row["id"]), "provider": provider.name,
                 "access": redact_secret(token.get("access_token", ""))},
                engagement_id=int(row["engagement_id"]))
    log().info("consent", "consent grant completed", flow=row["id"], provider=provider.name)
    return {"flow_id": int(row["id"]), "status": "complete", "provider": provider.name,
            "scopes": token.get("scopes", ""), "expires_at": token.get("expires_at"),
            "claims_email": claims.get("email") or claims.get("upn") or "",
            "access": redact_secret(token.get("access_token", "")),
            "refresh": redact_secret(token.get("refresh_token", ""))}
