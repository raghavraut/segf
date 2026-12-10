"""SMTP transport: STARTTLS, AUTH, catch-all probing, per-recipient delivery."""
from __future__ import annotations

import smtplib
import ssl
import time
from dataclasses import dataclass
from email.utils import formatdate, make_msgid

from ..util import human_delay, log


@dataclass
class SmtpConfig:
    host: str
    port: int = 587
    user: str = ""
    password: str = ""
    security: str = "starttls"          # starttls | ssl | none
    helo: str = ""
    timeout: float = 30.0

    def __post_init__(self) -> None:
        self.security = str(self.security).lower()
        if self.security not in ("starttls", "ssl", "none"):
            raise ValueError(f"unknown SMTP security mode {self.security!r}; expected starttls|ssl|none")

    @classmethod
    def from_dict(cls, d: dict) -> "SmtpConfig":
        return cls(
            host=d["host"], port=int(d.get("port", 587)), user=d.get("user", ""),
            password=d.get("password", ""), security=d.get("security", "starttls"),
            helo=d.get("helo", ""), timeout=float(d.get("timeout", 30)),
        )


class SmtpError(RuntimeError):
    pass


class SmtpClient:
    """One connection, many transactions. Explicit about every failure mode."""

    def __init__(self, cfg: SmtpConfig) -> None:
        self.cfg = cfg
        self.sock: smtplib.SMTP | None = None

    # ------------------------------------------------------------------ lifecycle
    def connect(self) -> "SmtpClient":
        cfg = self.cfg
        try:
            if cfg.security == "ssl":
                ctx = ssl.create_default_context()
                self.sock = smtplib.SMTP_SSL(cfg.host, cfg.port, timeout=cfg.timeout, context=ctx)
            else:
                self.sock = smtplib.SMTP(cfg.host, cfg.port, timeout=cfg.timeout)
            # Never leak the operator hostname: HELO defaults to a neutral name;
            # callers that know the sender domain pass it explicitly.
            helo_name = cfg.helo or "localhost"
            code, resp = self.sock.ehlo(helo_name)
            if code >= 400:
                raise SmtpError(f"EHLO rejected: {code} {resp!r}")
            if cfg.security == "starttls":
                self.sock.starttls(context=ssl.create_default_context())
                code, resp = self.sock.ehlo(helo_name)
                if code >= 400:
                    raise SmtpError(f"post-TLS EHLO rejected: {code} {resp!r}")
            if cfg.user:
                self.sock.login(cfg.user, cfg.password)
            log().info("smtp", "connected", host=cfg.host, port=cfg.port, security=cfg.security)
            return self
        except Exception as exc:
            self.close()
            raise SmtpError(f"SMTP connect to {cfg.host}:{cfg.port} failed: {exc}") from exc

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.quit()
            except Exception:
                try:
                    self.sock.close()
                except Exception:
                    pass
            self.sock = None

    def __enter__(self) -> "SmtpClient":
        return self.connect()

    def __exit__(self, *exc) -> None:
        self.close()

    # ------------------------------------------------------------------ probing
    def _rset(self) -> None:
        if self.sock:
            try:
                self.sock.rset()
            except Exception:
                pass

    def verify(self, address: str) -> tuple[int, str]:
        """MAIL FROM + RCPT TO without DATA, then RSET.

        Strict servers answer RCPT-without-MAIL-FROM with 503, which would
        misclassify every real mailbox as nonexistent.
        """
        if not self.sock:
            raise SmtpError("not connected")
        domain = address.rsplit("@", 1)[-1] if "@" in address else "probe.invalid"
        try:
            code, msg = self.sock.mail(f"probe@{domain}")
            if code != 250:
                return int(code), msg.decode(errors="replace")
            code, msg = self.sock.rcpt(address)
            return int(code), msg.decode(errors="replace")
        finally:
            self._rset()

    def is_catch_all(self, domain: str) -> bool:
        rcpt = f"segf-probe-{int(time.time())}-{domain.split('.')[0]}@{domain}"
        try:
            code, _ = self.verify(rcpt)
        except Exception as exc:
            log().warn("smtp", f"catch-all probe failed for {domain}: {exc}")
            return False
        return code == 250

    # ------------------------------------------------------------------ delivery
    def send(self, mail_from: str, rcpt: str, message: bytes,
             retries: int = 2, throttle: float = 1.0) -> tuple[bool, str]:
        if not self.sock:
            self.connect()
        assert self.sock is not None
        last = ""
        for attempt in range(retries + 1):
            try:
                code, resp = self.sock.mail(mail_from)
                if code != 250:
                    last = f"MAIL FROM {code} {resp!r}"
                    if 400 <= code < 500:
                        human_delay(throttle)
                        continue
                    return False, last
                code, resp = self.sock.rcpt(rcpt)
                if code not in (250, 251):
                    last = f"RCPT TO {code} {resp!r}"
                    self._rset()
                    if 400 <= code < 500 and attempt < retries:
                        human_delay(throttle)
                        continue
                    return False, last
                code, resp = self.sock.data(message)
                if code == 250:
                    return True, "250 queued"
                last = f"DATA {code} {resp!r}"
                self._rset()
                if 400 <= code < 500 and attempt < retries:
                    human_delay(throttle)
                    continue
                return False, last
            except (smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError, OSError) as exc:
                last = f"{type(exc).__name__}: {exc}"
                self.close()
                if attempt >= retries:
                    break
                human_delay(throttle * 3)
                try:
                    self.connect()
                except SmtpError as exc2:
                    last = str(exc2)
        return False, last


def build_message(*, mail_from: str, to: str, subject: str, body_text: str,
                  body_html: str | None = None, headers: dict[str, str] | None = None,
                  message_id_domain: str | None = None, dkim=None) -> bytes:
    """Assemble a MIME message. `dkim` is a DKIMSigner and is applied last."""
    from email.message import EmailMessage

    msg = EmailMessage()
    msg["From"] = mail_from
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=message_id_domain or mail_from.rsplit("@", 1)[-1])
    msg["MIME-Version"] = "1.0"
    core = {"from", "to", "subject", "date", "message-id", "mime-version", "content-type"}
    for k, v in (headers or {}).items():
        if not v:
            continue
        if k.lower() in core:
            # Replace singletons explicitly instead of crashing on duplicates
            # (EmailMessage raises on a second assignment to the same header).
            if k.lower() == "content-type":
                raise ValueError("Content-Type is set by set_content()/add_alternative(); do not pass it in headers=")
            del msg[k]
            msg[k] = v
        else:
            msg[k] = v
    msg.set_content(body_text)
    if body_html:
        msg.add_alternative(body_html, subtype="html")
    raw = msg.as_bytes()
    if dkim:
        raw = dkim.sign(raw)
    return raw
