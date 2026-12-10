"""Engagement reporting: funnel metrics, evidence, control-gap findings.

The report is deliberately evidence-first: every claim links to a row that a
client can verify in their own logs (message ID, timestamp, source IP).
"""
from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from ..db import Store
from ..recon.graph import build_edges, to_dot, to_mermaid
from ..util import log, now


def _pct(part: int, total: int) -> str:
    return f"{(100.0 * part / total):.1f}%" if total else "—"


def _sha12(value: str) -> str:
    import hashlib

    return hashlib.sha256(str(value).encode()).hexdigest()[:12]


import re as _re_report

_SECRET_KEY_RE = _re_report.compile(
    r"(password|passwd|secret|access_?token|refresh_?token|id_?token|authorization|"
    r"cookie|device_?code|code_?verifier|user_?code|otp|session_?key|api_?key)", _re_report.IGNORECASE)
_URL_IN_TEXT_RE = _re_report.compile(r"https?://[^\s\"'<>]+")
_JWT_RE = _re_report.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_LONG_B64_RE = _re_report.compile(r"[A-Za-z0-9+/=_-]{120,}")


def _strip_url_query(url: str) -> str:
    import urllib.parse

    try:
        p = urllib.parse.urlsplit(str(url))
    except Exception:
        return str(url)[:120]
    if not p.scheme or not p.netloc:
        return str(url)[:120]
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, "", ""))


def _scrub_text(text: str) -> str:
    out = _URL_IN_TEXT_RE.sub(lambda m: _strip_url_query(m.group(0)), text)
    out = _JWT_RE.sub("[jwt redacted]", out)
    out = _LONG_B64_RE.sub(lambda m: f"[redacted len={len(m.group(0))} sha12={_sha12(m.group(0))}]", out)
    return out


def _scrub_obj(value: Any, depth: int = 0) -> Any:
    """Recursive fail-closed scrubber for arbitrary evidence payloads."""
    if depth > 8:
        return "***"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            lk = str(k).lower()
            if lk == "body" and isinstance(v, (str, bytes)):
                text = v.decode("utf-8", "replace") if isinstance(v, bytes) else v
                out["body_length"] = len(text)
                out["body_sha256_prefix"] = _sha12(text)
                continue
            if _SECRET_KEY_RE.search(str(k)) and not lk.endswith(("_sha256_prefix", "_length")):
                if _re_report.search(r"(password|passwd|otp|user_?code)", lk):
                    if isinstance(v, str) and v:
                        out[str(k) + "_length"] = len(v)
                    continue
                if isinstance(v, str) and v:
                    out[str(k) + "_sha256_prefix"] = _sha12(v)
                    out[str(k) + "_length"] = len(v)
                continue
            if (lk.endswith(("url", "uri", "location")) or lk == "final_url") and isinstance(v, str):
                out[k] = _strip_url_query(v)
                continue
            out[k] = _scrub_obj(v, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_scrub_obj(v, depth + 1) for v in value[:50]]
    if isinstance(value, str):
        return _scrub_text(value)
    return value


def _redact_capture(kind: str, data: Any) -> Any:
    """Strip every secret at the gather boundary — HTML and JSON renderers
    below only ever see this redacted form. Fail-closed: known kinds get an
    explicit allowlist, everything else goes through the recursive scrubber.
    Low-entropy secrets (passwords, OTPs, user codes) keep only a length —
    even a truncated SHA-256 prefix is an offline verifier for those."""
    if not isinstance(data, dict):
        return _scrub_obj(data)
    if kind == "credentials":
        return {"login": data.get("login", ""),
                "password_length": len(str(data.get("password", "")))}
    if kind == "aitm_cookies":
        cookies = data.get("cookies") if isinstance(data.get("cookies"), dict) else {}
        return {"path": data.get("path", ""),
                "cookie_names": sorted(cookies),
                "cookie_sha256_prefixes": {k: _sha12(v) for k, v in cookies.items()},
                "jar_cleared": bool(data.get("jar_cleared"))}
    if kind == "otp":
        out = {k: _scrub_obj(v) for k, v in data.items() if k != "code"}
        if data.get("code"):
            out["code_length"] = len(str(data["code"]))
        return out
    if kind in ("aitm_form", "aitm_json"):
        out = {k: _scrub_obj(v) for k, v in data.items() if k != "body"}
        body = str(data.get("body", ""))
        out["body_length"] = len(body)
        out["body_sha256_prefix"] = _sha12(body)
        return out
    if kind == "oauth_token":
        out = {k: data.get(k, "") for k in ("provider", "kind", "flow_id", "scopes", "expires_at", "claims_email")}
        for field in ("access_token", "refresh_token", "id_token"):
            if data.get(field):
                out[field + "_sha256_prefix"] = _sha12(data[field])
                out[field + "_length"] = len(str(data[field]))
        return out
    if kind == "aitm_token_extract":
        tokens = data.get("tokens") if isinstance(data.get("tokens"), dict) else {}
        return {"path": data.get("path", ""),
                "tokens": {k: {"sha256_prefix": _sha12(v), "length": len(str(v))}
                           for k, v in tokens.items()}}
    if kind == "device_code_issued":
        out = {"expires_in": data.get("expires_in", ""), "flow_id": data.get("flow_id", "")}
        if data.get("verification_uri"):
            out["verification_uri"] = _strip_url_query(str(data["verification_uri"]))
        if data.get("user_code"):
            out["user_code_length"] = len(str(data["user_code"]))
        return out
    if kind == "session_replay":
        out = {k: data.get(k, "") for k in ("ok", "status", "cookie_names", "bytes")}
        if data.get("final_url"):
            out["final_url"] = _strip_url_query(str(data["final_url"]))
        if data.get("reason"):
            out["reason"] = _scrub_text(str(data["reason"]))
        return out
    if kind == "mfa_fatigue":
        return {"outcome": data.get("outcome", ""),
                "attempts": len(data.get("attempts") or [])}
    # postcapture_step and every unknown/future kind: recursive scrub.
    return _scrub_obj(data)


def gather(store: Store, engagement_name: str) -> dict[str, Any]:
    eng = store.engagement(engagement_name)
    if not eng:
        raise SystemExit(f"engagement '{engagement_name}' not found")
    eid = int(eng["id"])
    people = store.people(eid)
    campaigns = store.campaigns(eid)
    funnel = []
    for c in campaigns:
        m = store.campaign_metrics(int(c["id"]))
        t = m["targets"]
        funnel.append({
            "name": c["name"], "pretext": c["pretext_id"], "status": c["status"],
            "targets": t["n"] or 0, "sent": t["sent"] or 0, "opened": t["opened"] or 0,
            "clicked": t["clicked"] or 0, "creds": t["creds"] or 0, "mfa": t["mfa"] or 0,
            "tokens": m["captures"].get("oauth_token", 0),
            "captures": m["captures"],
        })
    sessions = [{
        "id": s["id"], "host_label": s["host_label"], "remote_ip": s["remote_ip"],
        "user_agent": s["user_agent"], "first_seen": s["first_seen"],
        "last_seen": s["last_seen"], "last_seq": s.get("last_seq"),
        "key_sha256_prefix": _sha12(s.get("key_b64", "")),
    } for s in store.sessions(eid)]
    tasks = []
    for s in sessions:
        for t in store.tasks(int(s["id"])):
            tasks.append({"session": s["id"], "host": s["host_label"], "cmd": _scrub_text(str(t["cmd"])),
                          "status": t["status"], "output": _scrub_text((t["output"] or "")[:400]),
                          "completed": t["completed_at"]})
    captures = []
    for c in campaigns:
        for cap in store.captures(int(c["id"])):
            try:
                data = json.loads(cap["data"] or "{}")
            except Exception:
                data = {}
            captures.append({"campaign": c["name"], "kind": cap["kind"], "ts": cap["ts"],
                             "ip": cap["remote_ip"], "data": _redact_capture(cap["kind"], data)})
    tokens_out = []
    for trow in store.tokens(eid):
        person = store.person(int(trow["person_id"])) if trow.get("person_id") else None
        meta = {}
        try:
            meta = json.loads(trow.get("meta") or "{}")
        except Exception:
            meta = {}
        tokens_out.append({
            "id": trow["id"], "provider": trow.get("provider", ""), "kind": trow.get("kind", ""),
            "status": trow.get("status", ""), "client_id": trow.get("client_id", ""),
            "scopes": trow.get("scopes", ""), "email": (person or {}).get("email", ""),
            "claims_email": meta.get("claims_email", ""), "expires_at": trow.get("expires_at"),
            "created_at": trow.get("created_at"),
            "access_sha256_prefix": _sha12(trow.get("access_token", "")) if trow.get("access_token") else "",
            "refresh_sha256_prefix": _sha12(trow.get("refresh_token", "")) if trow.get("refresh_token") else "",
            "has_refresh_token": bool(trow.get("refresh_token")),
        })
    scores = [{"email": p["email"], "name": p["name"], "title": p["title"],
               "score": p["score"], "state": ""} for p in people]
    edges = build_edges(people)
    try:
        events = store._rows(
            "SELECT * FROM events WHERE engagement_id=? ORDER BY id DESC LIMIT 300", (eid,))
    except Exception:
        events = []
    for ev in events:
        try:
            ev_data = json.loads(ev.get("data") or "{}")
        except Exception:
            ev_data = {}
        ev["data"] = json.dumps(_scrub_obj(ev_data), ensure_ascii=False)
        ev["message"] = _scrub_text(str(ev.get("message") or ""))
    return {
        "engagement": eng, "people": scores, "campaigns": funnel, "sessions": sessions,
        "tasks": tasks, "captures": captures, "events": events, "tokens": tokens_out,
        "edges": edges, "generated": now(),
    }


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for c in data["campaigns"]:
        if c["sent"] and c["creds"]:
            rate = 100.0 * c["creds"] / c["sent"]
            sev = "High" if rate >= 20 else "Medium" if rate >= 5 else "Low"
            out.append({
                "severity": sev,
                "title": f"Credential disclosure via '{c['pretext']}' pretext",
                "detail": f"{c['creds']} of {c['sent']} recipients ({rate:.0f}%) submitted credentials. "
                          f"Click rate {_pct(c['clicked'], c['sent'])}, open rate {_pct(c['opened'], c['sent'])}.",
                "remediation": "Phishing-resistant MFA (FIDO2) on all accounts; conditional access that blocks "
                               "unmanaged devices; mail gateway URL detonation; quarterly simulation with "
                               "targeted coaching for repeat clickers.",
            })
        if c["sent"] and c["clicked"] and not c["creds"]:
            out.append({
                "severity": "Low",
                "title": f"Click-through without credential disclosure ('{c['pretext']}')",
                "detail": f"{c['clicked']} of {c['sent']} recipients clicked. The link was not converted.",
                "remediation": "Keep URL filtering; investigate why the page failed to convince "
                               "(branding, device posture) only if the objective required capture.",
            })
        if c.get("mfa"):
            out.append({
                "severity": "Critical",
                "title": f"MFA relayed — authenticated session captured ('{c['pretext']}')",
                "detail": f"{c['mfa']} recipient(s) completed MFA through the relay; the resulting "
                          "session cookie is usable without the second factor.",
                "remediation": "Phishing-resistant MFA (FIDO2/passkeys) bound to the origin; token "
                               "binding and short session lifetimes; conditional access requiring "
                               "managed-device signals on session use.",
            })
        if c.get("tokens"):
            out.append({
                "severity": "Critical",
                "title": f"OAuth token captured — refresh grant survives password reset ('{c['pretext']}')",
                "detail": f"{c['tokens']} OAuth token grant(s) captured via token-first flow "
                          f"(device-code / consent). A refresh token remains usable after a "
                          f"password change until the grant itself is revoked.",
                "remediation": "Disable device-code flow where unused; restrict user consent to "
                               "verified publishers with admin approval for mail/file scopes; "
                               "revoke grants (not just sessions) on incident response; alert on "
                               "new enterprise-app consents and token use from anomalous ASNs.",
            })
    done_tasks = [t for t in data["tasks"] if t["status"] == "done" and t.get("completed")]
    queued_tasks = [t for t in data["tasks"] if t["status"] != "done"]
    if done_tasks:
        hosts = len({t["session"] for t in done_tasks})
        out.append({
            "severity": "Critical",
            "title": "Post-exploitation access achieved from a phishing-derived session",
            "detail": f"{len(done_tasks)} operator commands executed (completed) across {hosts} session(s).",
            "remediation": "Session-token protection (token binding), impossible-travel and anomalous "
                           "token reuse detection, EDR behavioural coverage for PowerShell stagers, "
                           "block inbound archives containing LNK/HTA.",
        })
    if queued_tasks:
        out.append({
            "severity": "Info",
            "title": "Operator tasks queued but not executed",
            "detail": f"{len(queued_tasks)} task(s) remain pending/dispatched; no execution is claimed for them.",
            "remediation": "None required for this finding; included so queued work is not mistaken for access.",
        })
    if not out:
        out.append({"severity": "Info", "title": "No successful compromise recorded",
                    "detail": "All delivered lures were either not clicked or did not yield usable access.",
                    "remediation": "Maintain current controls; re-test after the next major change."})
    return out


TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Social Engineering Assessment — {engagement}</title>
<style>
 :root {{ --ink:#111827; --muted:#6b7280; --line:#e5e7eb; --accent:#0f6cbd; --hot:#b42318; --warm:#b54708; --ok:#067647; }}
 * {{ box-sizing:border-box; }}
 body {{ margin:0; font:14px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif; color:var(--ink); background:#f9fafb; }}
 header {{ background:#0b1220; color:#e5e7eb; padding:40px 0 34px; }}
 .wrap {{ max-width:1080px; margin:0 auto; padding:0 24px; }}
 h1 {{ font-size:28px; margin:0 0 6px; letter-spacing:-.02em; }}
 h2 {{ font-size:19px; margin:36px 0 12px; }}
 h3 {{ font-size:15px; margin:22px 0 8px; }}
 .sub {{ color:#9ca3af; font-size:13px; }}
 .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:14px; margin-top:22px; }}
 .kpi {{ background:#fff; border:1px solid var(--line); border-radius:10px; padding:16px 18px; }}
 .kpi .n {{ font-size:26px; font-weight:650; letter-spacing:-.02em; }}
 .kpi .l {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.06em; }}
 table {{ width:100%; border-collapse:collapse; background:#fff; border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
 th,td {{ text-align:left; padding:9px 12px; border-bottom:1px solid var(--line); font-size:13px; vertical-align:top; }}
 th {{ background:#f3f4f6; font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.04em; color:#374151; }}
 tr:last-child td {{ border-bottom:0; }}
 .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; }}
 .Critical {{ background:#fee4e2; color:var(--hot); }} .High {{ background:#fee4e2; color:var(--hot); }}
 .Medium {{ background:#fef0c7; color:var(--warm); }} .Low {{ background:#e0f2fe; color:#026aa2; }}
 .Info {{ background:#dcfae6; color:var(--ok); }}
 .funnel {{ display:flex; gap:8px; margin:10px 0 4px; }}
 .funnel div {{ flex:1; background:#eef2f7; border-radius:6px; padding:9px 10px; }}
 .funnel b {{ display:block; font-size:18px; }}
 .funnel span {{ font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.05em; }}
 .bar {{ height:6px; background:#e5e7eb; border-radius:4px; overflow:hidden; margin-top:6px; }}
 .bar i {{ display:block; height:100%; background:var(--accent); }}
 code {{ background:#f3f4f6; padding:1px 5px; border-radius:4px; font-size:12px; }}
 .muted {{ color:var(--muted); }}
 footer {{ color:var(--muted); font-size:12px; padding:40px 0 60px; }}
 .note {{ background:#fffaeb; border:1px solid #fedf89; border-radius:8px; padding:12px 14px; font-size:13px; }}
 @media print {{ body {{ background:#fff; }} header {{ background:#fff; color:#111827; border-bottom:2px solid #111827; }} }}
</style></head><body>
<header><div class="wrap">
  <h1>Social Engineering Assessment</h1>
  <div class="sub">{engagement} · {client} · authorized by {authorized_by} ({ref}) · {generated}</div>
</div></header>
<div class="wrap">

<div class="grid">
  <div class="kpi"><div class="n">{total_people}</div><div class="l">People in scope model</div></div>
  <div class="kpi"><div class="n">{total_sent}</div><div class="l">Messages delivered</div></div>
  <div class="kpi"><div class="n">{total_clicked}</div><div class="l">Link clicks</div></div>
  <div class="kpi"><div class="n">{total_creds}</div><div class="l">Credential submissions</div></div>
  <div class="kpi"><div class="n">{total_sessions}</div><div class="l">C2 sessions</div></div>
</div>

<h2>Engagement scope</h2>
<div class="note">Testing was limited to the domains, hosts and contact channels recorded in the signed rules of
engagement. Out-of-scope actions are refused by the framework and logged. No production data was exfiltrated;
command output was captured only to demonstrate access.</div>
<table><tr><th>Field</th><th>Value</th></tr>
<tr><td>Authorization reference</td><td><code>{ref}</code></td></tr>
<tr><td>Window</td><td>{window}</td></tr>
<tr><td>Allowed domains</td><td>{domains}</td></tr>
<tr><td>Channels</td><td>{channels}</td></tr>
</table>

<h2>Campaign results</h2>
{campaign_blocks}

<h2>Findings</h2>
{findings_html}

<h2>Target model</h2>
<p class="muted">Scores combine role, seniority, department, reachability and public exposure. Higher scores are
better entry points for the engagement's specific objective, not a judgement of the individual.</p>
<table><tr><th>Score</th><th>Name</th><th>Email</th><th>Title</th></tr>{people_rows}</table>

<h2>Post-exploitation evidence</h2>
{sessions_html}

<h2>Evidence and timeline</h2>
<details><summary>Captured artefacts ({capture_count})</summary>
<table><tr><th>Time</th><th>Campaign</th><th>Kind</th><th>Source IP</th><th>Detail</th></tr>
{capture_rows}</table></details>
<details style="margin-top:12px"><summary>Audit log (last 300 events)</summary>
<table><tr><th>Time</th><th>Level</th><th>Source</th><th>Message</th></tr>{event_rows}</table></details>

<h2>Methodology</h2>
<p>Collection: certificate-transparency enumeration, DNS and mail-security posture analysis, public web and code
repository harvesting, and client-supplied HR data. Delivery: per-recipient tracked links with variant assignment.
Capture: credential landing pages or an AiTM relay for MFA-enrolled tenants, followed by session replay to confirm
impact. Access: a signed, scoped beacon with jittered callbacks and a fixed kill date.</p>

<h2>Remediation roadmap</h2>
<ol>
<li><b>Now:</b> enforce phishing-resistant MFA for privileged and finance roles; block legacy auth.</li>
<li><b>30 days:</b> token-binding / conditional access on session cookies; detonate links at the gateway.</li>
<li><b>90 days:</b> targeted coaching for repeat clickers; callback verification for payment changes.</li>
<li><b>Ongoing:</b> quarterly simulations across email, voice and physical channels with board-level metrics.</li>
</ol>

<footer>Generated by SEF at {generated}. Distribution limited to {client} and the authorizing party.
Passwords, OTPs, session cookies and session keys are never stored in this report; only truncated digests are retained for correlation.</footer>
</div></body></html>
"""


def render_html(data: dict[str, Any], out: str | Path) -> Path:
    eng = data["engagement"]
    block = []
    for c in data["campaigns"]:
        sent = c["sent"] or 0
        block.append(f"""
<h3>{html.escape(c['name'])} <span class="muted">· {html.escape(c['pretext'])} · {html.escape(str(c['status']))}</span></h3>
<div class="funnel">
  <div><b>{sent}</b><span>delivered</span></div>
  <div><b>{c['opened']}</b><span>opened</span></div>
  <div><b>{c['clicked']}</b><span>clicked</span></div>
  <div><b>{c['creds']}</b><span>credentials</span></div>
  <div><b>{c['mfa']}</b><span>MFA relayed</span></div>
</div>
<div class="bar"><i style="width:{100.0 * (c['clicked'] or 0) / sent if sent else 0:.1f}%"></i></div>
<p class="muted">Click rate {_pct(c['clicked'], sent)} · capture rate {_pct(c['creds'], sent)}</p>""")
    _sev = lambda f: html.escape(str(f['severity']), quote=True)  # noqa: E731
    finding_rows = "".join(
        f"<tr><td><span class='badge {_sev(f)}'>{_sev(f)}</span></td>"
        f"<td><b>{html.escape(f['title'])}</b><br><span class='muted'>{html.escape(f['detail'])}</span></td>"
        f"<td>{html.escape(f['remediation'])}</td></tr>" for f in findings(data))

    def _fnum(x: Any) -> float:
        try:
            return float(x)
        except (TypeError, ValueError):
            return 0.0

    people_rows = "".join(
        f"<tr><td>{_fnum(p['score']):.0f}</td><td>{html.escape(p['name'] or '—')}</td>"
        f"<td>{html.escape(p['email'])}</td><td>{html.escape(p['title'] or '—')}</td></tr>"
        for p in sorted(data["people"], key=lambda x: -_fnum(x["score"]))[:40])
    sessions_html = "<p class='muted'>No interactive session was established.</p>"
    if data["tasks"]:
        rows = "".join(
            f"<tr><td>{t['session']}</td><td>{html.escape(t['host'] or '')}</td>"
            f"<td><code>{html.escape(t['cmd'])}</code></td><td>{html.escape(t['status'])}</td>"
            f"<td><code>{html.escape((t['output'] or '').replace(chr(10), ' ')[:160])}</code></td></tr>"
            for t in data["tasks"])
        sessions_html = f"<table><tr><th>Session</th><th>Host</th><th>Command</th><th>Status</th><th>Output</th></tr>{rows}</table>"
    capture_rows = "".join(
        f"<tr><td>{html.escape(str(c['ts'] or '')[:19])}</td><td>{html.escape(c['campaign'])}</td><td>{html.escape(str(c['kind']))}</td>"
        f"<td>{html.escape(c['ip'] or '')}</td><td><code>{html.escape(json.dumps(c['data'])[:220])}</code></td></tr>"
        for c in data["captures"][:200])
    event_rows = "".join(
        f"<tr><td>{html.escape(str(e['ts'] or '')[:19])}</td><td>{html.escape(str(e['level']))}</td><td>{html.escape(e['source'])}</td>"
        f"<td>{html.escape(e['message'])}</td></tr>" for e in data["events"][:300])
    try:
        scope = json.loads(eng["scope_json"] or "{}")
        if not isinstance(scope, dict):
            scope = {}
    except Exception:
        scope = {}
    _jesc = lambda vals: ", ".join(html.escape(str(v)) for v in (vals or []))  # noqa: E731
    page = TEMPLATE.format(
        engagement=html.escape(eng["name"]), client=html.escape(eng["client"]),
        authorized_by=html.escape(eng["authorized_by"]), ref=html.escape(eng["authorization_ref"]),
        generated=html.escape(str(data["generated"])), total_people=len(data["people"]),
        total_sent=sum(c["sent"] for c in data["campaigns"]),
        total_clicked=sum(c["clicked"] for c in data["campaigns"]),
        total_creds=sum(c["creds"] for c in data["campaigns"]),
        total_sessions=len(data["sessions"]),
        window=" → ".join(html.escape(str(w)) for w in (scope.get("window") or [])),
        domains=_jesc(scope.get("allowed_domains")), channels=_jesc(scope.get("channels")),
        campaign_blocks="".join(block) or "<p class='muted'>No campaigns recorded.</p>",
        findings_html=f"<table><tr><th>Severity</th><th>Finding</th><th>Remediation</th></tr>{finding_rows}</table>",
        people_rows=people_rows, sessions_html=sessions_html,
        capture_count=len(data["captures"]), capture_rows=capture_rows, event_rows=event_rows,
    )
    p = Path(out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(page, encoding="utf-8")
    log().info("report", f"written {p}")
    return p


def render_json(data: dict[str, Any], out: str | Path) -> Path:
    safe = {k: v for k, v in data.items() if k != "edges"}
    p = Path(out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(safe, indent=2, default=str), encoding="utf-8")
    return p


def render_graph(data: dict[str, Any], out_dir: str | Path) -> dict[str, str]:
    people = data["people"]
    edges = data["edges"]
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    dot = d / "org.dot"
    mmd = d / "org.mmd"
    def _score(p: dict[str, Any]) -> float:
        try:
            return float(p["score"])
        except (TypeError, ValueError, KeyError):
            return 0.0

    dot.write_text(to_dot(people, edges, {p["email"]: _score(p) for p in people}), encoding="utf-8")
    mmd.write_text(to_mermaid(people, edges, {p["email"]: _score(p) for p in people}), encoding="utf-8")
    return {"dot": str(dot), "mermaid": str(mmd)}
