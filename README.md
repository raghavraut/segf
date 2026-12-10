# SEF — Social Engineering Framework

An offline-first framework for **authorized** red-team / social-engineering
engagements: recon, targeting, pretext delivery, credential & AiTM capture,
scoped implant C2, and evidence-based reporting — all gated by a signed
rules-of-engagement (RoE) file.

Every live action (sending mail, serving capture pages against a target,
running the proxy, issuing implant tasks) checks the scope file first.
Out-of-scope domains, hosts, channels, windows and recipient counts are
refused and audit-logged, not warned about.

```
recon ──► people/assets ──► scoring/org-graph ──► pretext campaign ──► landing / AiTM
                                                                          │
C2 (HTTPS + DNS fallback) ◄── lure artefacts (HTA/LNK/ISO/PDF) ◄──────────┘
        │
        └────────────► report (HTML/JSON/graph, passwords redacted)
```

## Install

```bash
python -m pip install -e .
# or just run from the checkout:  python -m segf --help
```

Deps: `cryptography`, `jinja2`, `requests` (Python ≥ 3.11). State lives in
`~/.segf/segf.db` (override with `--db` or `SEF_HOME`).

Global options go **before** the subcommand:

```bash
segf --db ~/.segf/segf.db --scope roe.json <command> ...
```

## Quick start (lab, everything on loopback)

```bash
segf --scope examples/scope.example.json scope-show
segf --scope examples/scope.example.json engage-create
segf --scope examples/scope.example.json recon import-csv examples/people.example.csv
segf --scope examples/scope.example.json score --top 10
segf --scope examples/scope.example.json campaign create wave1 --pretext it-mfa-reenroll

# preview drafts (no mail leaves the host)
segf --scope examples/scope.example.json phish preview wave1 --out-dir drafts/ --limit 5
segf --scope examples/scope.example.json phish send wave1 --base-url http://127.0.0.1:8080 --limit 2   # dry-run

# serve capture pages, then click a tracking link and submit the form
segf --db ~/.segf/segf.db landing-serve --campaign wave1 --host 127.0.0.1 --port 8080

segf --db ~/.segf/segf.db report --engagement ACME-RT-2026-014 --out report.html --graph-dir graph/
```

## Modules

| Area | Code | What it does |
|---|---|---|
| RoE gates | `segf/scope.py` | Mandatory fields, engagement window, contact hours, allowed/denied domains, hosts, CIDRs, channels, recipient & rate caps, `--authorization` re-type for live sends |
| Recon | `segf/recon/collect.py` | DNS inventory, certificate-transparency subdomains (crt.sh), RFC-1035 resolver, SPF/DMARC/DKIM posture + spoof score, site scraping, GitHub org/commit harvesting, robots/sitemap/RDAP/Wayback, email-pattern inference |
| Mailbox intel | `segf/recon/emailintel.py` | Catch-all detection first, then rate-limited RCPT verification per provider pacing; pattern discovery with a few confirmed probes |
| Targeting | `segf/recon/graph.py` | Role/dept/seniority/reachability scoring, crown-jewel mapping, manager-graph paths, DOT/Mermaid export |
| Pretexts | `segf/pretext/` | 10 stock pretexts (MFA re-enrollment, VPN cert, doc share, payroll, BEC remittance, HR policy, calendar, vishing script, smishing, USB), per-token variant assignment, personalisation, spam lint, optional LLM rewrite via any OpenAI-compatible endpoint (`SEGF_LLM_BASE`) |
| Delivery | `segf/phish/sender.py` | Per-recipient tokens, HTML+text MIME, tracking pixel, DKIM signing, auth'd SMTP relay, token-bucket rate limit + jitter, dry-run default |
| Capture | `segf/phish/landing.py` + templates | Login clone and blurred document-preview flow; open/click/credential events per person; awareness (education redirect) or relay mode |
| AiTM | `segf/aitm/proxy.py` | TLS-terminating reverse proxy to the real IdP: rewrites redirects/cookies/bodies, captures bodies + session cookies, replays a captured session against the IdP to prove impact |
| C2 | `segf/c2/` | PSK bootstrap → per-session AES-256-GCM frames with sequence/AA​D replay binding, jittered beacon (`--once` for testing, kill date, sleep/jitter/sysinfo commands), HTTPS tasking with 10-minute dispatched-task retry, DNS TXT tunnel fallback (authoritative server + client) |
| Lures | `segf/lures/gen.py` | PowerShell stagers (TLS 1.2, optional AMSI block) / VBS, HTA, COM-generated LNK, hand-built ISO9660 image, minimal PDF decoy — bundled per engagement |
| Infra | `segf/infra/provision.py` | Generates (never applies) lookalike-domain DNS zone (SPF/DKIM/DMARC-reject/CAA), Caddy/nginx vhosts, teardown notes, health checks |
| Report | `segf/report/report.py` | Funnel metrics, findings with remediation, org model, C2 evidence, full audit timeline; passwords reduced to a digest prefix |

## Scope file

See `examples/scope.example.json`. Mandatory: `engagement`, `client`,
`authorized_by`, `authorization_ref`, `window.start/end`. Live mail also
requires `--authorization <authorization_ref>` exactly as written in the file.

## Safety model (by design)

- No scope file → no engagement, no import, no send, no proxy upstream.
- Denied hosts win over allowed globs; unknown domains fail closed.
- Campaigns cannot be re-sent once marked `sent`; create a new wave instead.
- Implant has no persistence, a bounded `--kill-hours`, and executes only
  operator-issued commands; task output is capped and stored as evidence.
- Reports never contain plaintext passwords.

This is an authorized-testing tool: run it only against organisations and
systems you are contracted to test, within the signed RoE.

## Tests

```bash
python tests/test_smoke.py     # 41 checks, loopback only, temp DB
```

Covers scope gates, import/scoring, DNS codec, DKIM, pretext rendering,
landing capture over HTTP, sender dry-run, C2 register→task→output loopback,
lure bundle + ISO structure, infra zone generation, and report redaction.

## Layout

```
segf/
  cli.py scope.py db.py util.py
  net/     dns.py smtp.py dkim.py web.py
  recon/   collect.py emailintel.py graph.py
  pretext/ engine.py library.json
  phish/   landing.py sender.py templates/
  aitm/    proxy.py
  c2/      protocol.py beacon.py server.py dnschannel.py
  lures/   gen.py
  infra/   provision.py
  report/  report.py
examples/  scope.example.json people.example.csv
tests/     test_smoke.py
```
