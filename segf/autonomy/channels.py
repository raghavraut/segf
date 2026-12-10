"""Channel abstraction bus.

Every driver normalizes to two operations — `send(thread, touch)` and
`poll() -> [InboundEvent]` — so the orchestrator treats email, chat and
voice scripts interchangeably. Drivers that cannot poll (webhooks, Teams,
voice) return [] and rely on operator injection (`autonomy inject`) or a
bridged webhook; that limitation is explicit, not hidden.

Email respects the same transport rules as the campaign sender
(DMARC-aligned From, DKIM when configured). Chat drivers: Teams via a
captured Graph token, or any platform accepting a JSON webhook
(Slack/WhatsApp bridges). Voice renders the operator's cloned-voice
script — telephony itself stays with the human operator, deliberately.
"""
from __future__ import annotations

import email as _email_pkg
import email.policy
import imaplib
import json
import os
from dataclasses import dataclass
from typing import Any


class ChannelError(RuntimeError):
    pass


@dataclass
class InboundEvent:
    channel: str
    actor_email: str
    text: str
    subject: str = ""
    message_id: str = ""


class DryRunDriver:
    """Wraps a real driver: records intent, touches nothing."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.name = getattr(inner, "name", "dryrun")

    def send(self, thread: dict[str, Any], touch: dict[str, Any]) -> dict[str, Any]:
        return {"dry_run": True, "channel": self.name}

    def poll(self) -> list[InboundEvent]:
        return []


class EmailDriver:
    name = "email"

    def __init__(self, *, smtp_config: dict[str, Any] | None = None, from_addr: str = "",
                 dkim: Any = None, imap_host: str = "", imap_user: str = "",
                 imap_password_env: str = "", timeout: float = 30.0) -> None:
        self.smtp_config = smtp_config or {}
        self.from_addr = from_addr
        self.dkim = dkim
        self.imap_host = imap_host
        self.imap_user = imap_user
        self.imap_password_env = imap_password_env
        self.timeout = timeout
        self._last_uid = 0

    def send(self, thread: dict[str, Any], touch: dict[str, Any]) -> dict[str, Any]:
        from ..net.smtp import SmtpClient, SmtpConfig, build_message

        person = thread.get("_person") or {}
        to = person.get("email") or touch.get("_to") or ""
        if not to:
            raise ChannelError("email driver: thread has no recipient")
        domain = (self.from_addr.rsplit("@", 1)[-1] if "@" in self.from_addr else "it-service.example")
        msg = build_message(mail_from=self.from_addr, to=to,
                            subject=touch.get("subject") or "(no subject)",
                            body_text=touch.get("body") or "",
                            headers={"X-Entity-Ref-ID": f"thread-{thread.get('id')}"},
                            message_id_domain=domain, dkim=self.dkim)
        cfg = SmtpConfig.from_dict({
            "host": self.smtp_config.get("host", "127.0.0.1"),
            "port": int(self.smtp_config.get("port", 25)),
            "user": self.smtp_config.get("user", ""),
            "password": os.environ.get(self.smtp_config.get("password_env", ""), "")
            if self.smtp_config.get("password_env") else self.smtp_config.get("password", ""),
            "security": self.smtp_config.get("security", "none"),
            "helo": self.smtp_config.get("helo", "") or domain,
        })
        client = SmtpClient(cfg)
        client.connect()
        try:
            ok, detail = client.send(self.from_addr, to, msg, throttle=0)
        finally:
            client.close()
        if not ok:
            raise ChannelError(f"email send failed: {detail}")
        return {"sent_to": to, "detail": detail}

    def poll(self) -> list[InboundEvent]:
        if not self.imap_host:
            return []
        events: list[InboundEvent] = []
        password = os.environ.get(self.imap_password_env or "", "")
        try:
            box = imaplib.IMAP4_SSL(self.imap_host, timeout=self.timeout)
            box.login(self.imap_user, password)
            box.select("INBOX")
            if self._last_uid:
                _typ, data = box.uid("search", None, f"UID {self._last_uid + 1}:*")
            else:
                _typ, data = box.uid("search", None, "UNSEEN")
            uids = (data[0].split() if data and data[0] else [])
            for uid in uids[-25:]:
                _typ, fetched = box.uid("fetch", uid, "(RFC822)")
                raw = fetched[0][1] if fetched and fetched[0] else b""
                msg = _email_pkg.message_from_bytes(raw, policy=email.policy.default)
                body_text = ""
                if msg.is_multipart():
                    for part in msg.walk():
                        if part.get_content_type() == "text/plain":
                            try:
                                body_text = part.get_content()
                            except Exception:
                                body_text = str(part.get_payload(decode=True) or b"")[:2000]
                            break
                else:
                    try:
                        body_text = msg.get_content()
                    except Exception:
                        body_text = str(msg.get_payload(decode=True) or b"")[:2000]
                events.append(InboundEvent(
                    channel="email", actor_email=str(msg.get("From") or ""),
                    text=(body_text or "")[:4000], subject=str(msg.get("Subject") or ""),
                    message_id=str(msg.get("Message-ID") or "")))
                self._last_uid = max(self._last_uid, int(uid))
            box.logout()
        except Exception as exc:
            raise ChannelError(f"imap poll failed: {exc}") from exc
        return events


class WebhookDriver:
    """Generic chat bridge: POST JSON to an operator webhook (Slack/WhatsApp/etc)."""

    def __init__(self, *, url_env: str = "SEGF_CHAT_WEBHOOK", channel: str = "chat") -> None:
        self.url_env = url_env
        self.channel = channel
        self.name = channel

    def send(self, thread: dict[str, Any], touch: dict[str, Any]) -> dict[str, Any]:
        import requests

        url = os.environ.get(self.url_env, "")
        if not url:
            raise ChannelError(f"chat webhook env var {self.url_env} is not set")
        person = thread.get("_person") or {}
        payload = {"thread_id": thread.get("id"), "to": person.get("email", ""),
                   "subject": touch.get("subject", ""), "text": touch.get("body", ""),
                   "step": touch.get("step", "")}
        r = requests.post(url, json=payload, timeout=20)
        if r.status_code >= 400:
            raise ChannelError(f"chat webhook HTTP {r.status_code}: {(r.text or '')[:200]}")
        return {"webhook_status": r.status_code}

    def poll(self) -> list[InboundEvent]:
        return []


class TeamsDriver:
    name = "teams"

    def __init__(self, *, access_token: str, graph_base: str = "") -> None:
        self.access_token = access_token
        self.graph_base = graph_base

    def send(self, thread: dict[str, Any], touch: dict[str, Any]) -> dict[str, Any]:
        from ..identity.graph import GraphClient

        person = thread.get("_person") or {}
        to = person.get("email") or ""
        if not to:
            raise ChannelError("teams driver: thread has no recipient")
        client = GraphClient(self.access_token, base_url=self.graph_base or "https://graph.microsoft.com/v1.0")
        return client.teams_message(recipient=to, text_html=touch.get("body") or "")

    def poll(self) -> list[InboundEvent]:
        return []


class VoiceScriptDriver:
    """Renders the operator's call script; a human places the call in their
    own (optionally cloned) voice. Deliberately no telephony automation."""

    name = "voice"

    def __init__(self, *, pretext_id: str = "vishing-voice-helpdesk") -> None:
        self.pretext_id = pretext_id

    def send(self, thread: dict[str, Any], touch: dict[str, Any]) -> dict[str, Any]:
        from ..pretext.engine import render_vishing

        person = thread.get("_person") or {}
        script = render_vishing(self.pretext_id, person, company="the company")
        return {"script_rendered": True, "opening": script.get("opening", "")[:200]}

    def poll(self) -> list[InboundEvent]:
        return []


class SimulatorDriver:
    """Lab driver: replays scripted inbound replies, one per poll."""

    name = "simulator"

    def __init__(self, replies: list[dict[str, Any]] | None = None, *, channel: str = "email") -> None:
        self.replies = list(replies or [])
        self.channel = channel
        self.sent: list[dict[str, Any]] = []

    def send(self, thread: dict[str, Any], touch: dict[str, Any]) -> dict[str, Any]:
        self.sent.append({"thread_id": thread.get("id"), "step": touch.get("step"),
                          "subject": touch.get("subject", ""), "body": touch.get("body", "")[:500]})
        return {"simulated": True}

    def poll(self) -> list[InboundEvent]:
        if not self.replies:
            return []
        item = self.replies.pop(0)
        return [InboundEvent(channel=str(item.get("channel") or self.channel),
                             actor_email=str(item.get("from") or ""),
                             text=str(item.get("text") or ""), subject=str(item.get("subject") or ""))]


def load_simulator(path: str) -> SimulatorDriver:
    data = json.loads(open(path, encoding="utf-8").read())
    replies = data.get("replies") if isinstance(data, dict) else data
    if not isinstance(replies, list):
        raise ValueError("simulation file must be a list or {replies: [...]}")
    return SimulatorDriver(replies)
