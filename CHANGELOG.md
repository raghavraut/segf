# Changelog

All notable changes to SEF are recorded here. Versioning follows
[Semantic Versioning](https://semver.org/); the authoritative string lives in
both `pyproject.toml` and `segf/__init__.py` (`__version__`), guarded by a
smoke-suite sync check.

## [1.3.1] — identity-leak hardening

- Neutralized framework-branded artifacts: binding cookies renamed
  (`segf_aitm`→`vid`, `segf_t`→`vt`) and the AiTM binding cookie is now
  stripped from upstream-bound Cookie headers (it previously reached the IdP);
  persistence scheduled tasks renamed `SEFBeacon`→`SessionSync` (PS/C#/Python
  implants, neutral state/file names, C# class renamed); DKIM selector default
  `segf1`→`s1`.
- SMTP HELO never falls back to the operator hostname (sender domain or neutral).
- Recon HTTP honours `SEGF_EGRESS_PROXY` so collection does not originate
  from the operator host IP.
- Live CLI commands warn when no egress proxy is configured (direct-egress
  attribution reminder).
- Smoke suite: 158 checks (section 23 identity-leak regressions).

## [1.3.0] — autonomous operations

- Closed-loop autonomy layer (`segf/autonomy/`): event-driven orchestrator
  with continuous OSINT ingestion + entity resolution (`autonomy ingest-osint`),
  trust-graph entry-point suggestions (`autonomy suggest`, reusing the
  recon graph ranker), and per-target threads.
- Persuasion FSM (RECON→RAPPORT→CONTEXT_PRIMER→REQUEST→VERIFICATION_BYPASS→
  HANDOFF/ABORT) with evidence-gated transitions; terminal payloads
  (device-code, consent, landing links) mint only at HANDOFF.
- Dual-layer memory: committed-fact ledger per thread with contradiction
  detection, episodic touch/event history, generation context compression.
- Pre-dispatch critic (OpSec-leak/spam blocks, hallucinated-claim and tone
  warnings) and OpSec watchdog (hostility → persona burn, bounces → throttle).
- Channel bus: email (SMTP+IMAP), Teams via captured token, chat webhooks,
  voice-script rendering, simulator driver; timezone-aware scheduling with
  jitter and minimum inter-touch intervals.
- CLI: `autonomy init-thread/run/status/thread/inject/abort/ingest-osint/suggest`.
  Dry-run by default; `--live` requires the RoE authorization reference.
- Smoke suite: 149 checks (added FSM/classifier/critic/memory units and a
  full simulator-driven loop to HANDOFF/completed).

## [1.2.1] — production hardening

- Ruff lint clean (`F`, `E9` pinned in `pyproject.toml`); 28 unused-import /
  dead-variable findings removed.
- Fixed Gmail dispatch in post-capture playbooks (`body_html` kwarg leaked
  into the Gmail client).
- Playbook runner rejects non-Graph/Gmail token rows (e.g. Okta) with a clean
  scope error instead of opaque API failures; token-refresh failures now
  return a structured error summary (CLI exit 3) instead of a traceback.
- Device-code polling contains provider/construction errors per flow.
- Manual consent redemption now persists the grant (single-use codes must
  never be exchanged and discarded) and can bind to a campaign.
- `tokenops deliver` enforces the RoE channel for every delivery vector.
- Landing `/oauth/callback` rejects consent states belonging to another
  engagement.
- Device flows default to provider scope presets when `--scope` is omitted.
- Smoke suite: 133 checks (added production-hardening sections 19–20:
  fail-closed redaction/age gates, window + ambiguity enforcement, egress
  scheme handling, claim atomicity, C# render validation, cert regeneration).
- Behavior change: `campaign targets` no longer mints live tokens (preview
  tokens only); minting requires the authorized send path.

## [1.2.0] — token-first operations

- Device-code phishing for Microsoft/Google/Okta (`devicecode start/poll`),
  per-target flows bound to landing tokens, landing `device` theme.
- Illicit consent grants: PKCE links, `/oauth/callback` redemption, app
  manifest generator, token refresh/revoke/inventory.
- Post-capture playbook engine over Graph/Gmail (mailbox triage, reply-chain,
  inbox-rule persistence, calendar/Teams/SharePoint lateral delivery).
- AiTM phishlets (sub-filters + token extractors) and geo-matched egress
  proxy CONNECT tunnelling.
- ClickFix landing/lures, quishing QR lures, browser-in-the-browser landing.
- Native C# implant generator/compiler (`beacon-cs`).
- RDAP domain-age guard (`min_infra_age_days`) in sender and infra health.
- Okta MFA push-fatigue runner; five new pretexts (device, consent, ClickFix,
  quishing, AI-voice helpdesk).
- Report: OAuth-token evidence (redacted) + Critical finding.

## [1.1.0] — real-world deployment

Native PowerShell 5.1 implant (protocol v2), multi-host AiTM with token-bound
jars, DMARC-aligned sender domains, fragmented DNS tunnel, HTML-smuggling /
WSF lures, Caddy + systemd deployment kit, scanner filtering, IdP skins.

## [1.0.0]

Initial authorized social-engineering engagement framework: scope/RoE gating,
recon, pretexts, campaign delivery, landing pages, C2, reporting.
