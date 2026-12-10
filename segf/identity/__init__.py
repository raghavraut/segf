"""Token-first identity operations: device-code, consent grants, Graph/Gmail abuse."""
from .providers import (  # noqa: F401
    MICROSOFT_PRESETS, DEFAULT_SCOPES, OAuthError, Provider, await_device_token,
    build_consent_url, exchange_auth_code, exchange_refresh, generate_app_manifest,
    make_provider, parse_id_token_claims, pkce_pair, poll_once, request_device_code,
    revoke_token,
)
