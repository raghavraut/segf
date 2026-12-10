"""Infrastructure provisioning for authorized engagements.

Generates — never applies — the artefacts an operator needs on a VPS they own:
DNS zone records for a lookalike domain (SPF/DKIM/DMARC/MX), a Caddy reverse
proxy fronting the landing/AiTM/C2 services, and a health-check runner.

The framework deliberately does not register domains, call cloud APIs, or
touch third-party DNS. That decision stays with the operator holding the RoE.
"""
from __future__ import annotations

import json
import socket
import ssl
from typing import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..net.dkim import DKIMSigner, generate_keypair
from ..scope import Scope
from ..util import log


@dataclass
class InfraPlan:
    domain: str                 # lookalike domain operated for the engagement
    host_ip: str="";            # operator VPS public IP (A record value)
    mail_host: str = "mail"
    selector: str = "segf1"
    landing_port: int = 8080
    aitm_port: int = 8443
    c2_port: int = 9443
    dkim_private_pem: str = ""
    scope: Scope | None = None

    def mail_fqdn(self) -> str:
        return f"{self.mail_host}.{self.domain}"

    def check_scope(self, extra_domains: Iterable[str] = ()) -> None:
        """Refuse to generate records that point delivery infra at a denied domain.

        The lookalike is operator-owned, so it is not required to be in
        allowed_domains (those are the *target* domains). It — and every
        generated vhost domain — must not be a denied host.
        """
        if self.scope is not None:
            from ..util import ScopeError

            for d in (self.domain, *extra_domains):
                if d and self.scope.is_denied(d):
                    raise ScopeError(f"domain {d} is explicitly denied in the RoE")

    # ------------------------------------------------------------------ DNS
    def dns_zone(self) -> list[dict[str, str]]:
        """BIND-style records; also emitted as JSON for registrar APIs."""
        if not self.dkim_private_pem:
            raise ValueError("generate a DKIM key first (dkim_keypair())")
        signer = DKIMSigner(domain=self.domain, selector=self.selector,
                            private_key_pem=self.dkim_private_pem.encode())
        name = self.domain
        records: list[dict[str, str]] = []

        def add(n: str, t: str, v: str, ttl: int = 300) -> None:
            records.append({"name": n, "type": t, "value": v, "ttl": str(ttl)})

        if self.host_ip:
            add(name, "A", self.host_ip)
            add("www", "A", self.host_ip)
            add(self.mail_host, "A", self.host_ip)
            add("ns1", "A", self.host_ip)
        else:
            # CNAME and A cannot coexist on www; only alias when no A emitted.
            add("www", "CNAME", f"{name}.")
        # Nameserver records matching the SOA MNAME (ns1.<domain>).
        add(name, "NS", f"ns1.{name}.")
        # Mail: MX to the operator host, SPF pinned to it, DMARC reject.
        add(name, "MX", f"10 {self.mail_fqdn()}.")
        spf_val = f"v=spf1 a mx -all" if self.host_ip else "v=spf1 mx -all"
        add(name, "TXT", spf_val)
        add(f"{self.selector}._domainkey", "TXT", signer.public_record())
        add("_dmarc", "TXT", "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@" + self.mail_fqdn() + "; pct=100")
        add("mail", "MX", f"10 {self.mail_fqdn()}.")
        # CAA: only Let's Encrypt may issue for the lookalike (operator-owned).
        add(name, "CAA", '0 issue "letsencrypt.org"')
        return records

    def zone_text(self) -> str:
        apex = self.domain
        lines = [f"$ORIGIN {apex}.", f"$TTL 300", "@\tIN\tSOA\tns1." + apex + ". hostmaster." + apex + ". ( 1 300 300 604800 300 )"]
        for r in self.dns_zone():
            name = "@" if r["name"] == apex else r["name"]
            if r["type"] == "TXT":
                # DNS character-strings are capped at 255 octets: chunk long
                # values (DKIM keys) into multiple quoted strings.
                value = r["value"].replace("\\", "\\\\").replace('"', '\\"')
                chunks = [value[i:i + 200] for i in range(0, len(value), 200)] or [""]
                quoted = " ".join(f'"{c}"' for c in chunks)
                lines.append(f"{name}\tIN\tTXT\t{quoted}")
            elif r["type"] == "CAA":
                lines.append(f'{name}\tIN\tCAA\t{r["value"]}')
            else:
                lines.append(f"{name}\tIN\t{r['type']}\t{r['value']}")
        return "\n".join(lines) + "\n"

    # ------------------------------------------------------------------ proxy
    def caddyfile(self, *, landing_domain: str = "", aitm_domain: str = "",
                  c2_domain: str = "", email: str = "", aitm_via_caddy: bool = False) -> str:
        """Caddyfile: automatic Let's Encrypt TLS for the lookalike subdomains.

        Recommended real-world topology: Caddy terminates public TLS (LE certs
        the browser trusts) and reverse-proxies to the backends on localhost.
        AiTM then runs with `--behind-proxy --host 127.0.0.1` and its public
        base stays the https vhost — Caddy's X-Forwarded-For keeps per-victim
        jars/clients accurate. Set aitm_via_caddy=False only when the proxy
        terminates TLS itself with a certbot-issued cert.
        """
        lines: list[str] = []
        if email:
            lines.append(f"{{ email {email} }}")
        if landing_domain:
            lines += [f"{landing_domain} {{", "\treverse_proxy 127.0.0.1:" + str(self.landing_port),
                      "\theader {", "\t\t-Server", "\t\t-X-Content-Type-Options nosniff",
                      "\t}", "}", ""]
        if c2_domain:
            lines += [f"{c2_domain} {{", "\treverse_proxy 127.0.0.1:" + str(self.c2_port),
                      "\theader {", "\t\t-Server", "\t}", "}", ""]
        if aitm_domain and aitm_via_caddy:
            lines += [f"{aitm_domain} {{",
                      "\treverse_proxy 127.0.0.1:" + str(self.aitm_port),
                      "\theader {", "\t\t-Server", "\t}", "}", ""]
        elif aitm_domain:
            lines += ["# AiTM direct TLS: run `segf aitm serve --cert ... --key ...` on this vhost",
                      f"# {aitm_domain} -> upstream IdP, listen :{self.aitm_port}", ""]
        return "\n".join(lines) if lines else "# no vhosts configured\n"

    def nginx_conf(self, *, landing_domain: str = "", c2_domain: str = "",
                   cert_path: str = "/etc/letsencrypt/live", ssl_email: str = "") -> str:
        def server_block(domain: str, port: int) -> str:
            return (
                "server {\n"
                f"    listen 443 ssl http2;\n    server_name {domain};\n"
                f"    ssl_certificate {cert_path}/{domain}/fullchain.pem;\n"
                f"    ssl_certificate_key {cert_path}/{domain}/privkey.pem;\n"
                "    ssl_protocols TLSv1.2 TLSv1.3;\n"
                "    server_tokens off;\n"
                f"    location / {{ proxy_pass http://127.0.0.1:{port}; "
                "proxy_set_header Host $host; proxy_set_header X-Real-IP $remote_addr; "
                "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; "
                "proxy_set_header X-Forwarded-Proto $scheme; }}\n}\n"
            )
        blocks = []
        if landing_domain:
            blocks.append(server_block(landing_domain, self.landing_port))
        if c2_domain:
            blocks.append(server_block(c2_domain, self.c2_port))
        return "\n".join(blocks) if blocks else "# no vhosts configured\n"

    # ------------------------------------------------------------------ output
    def write_all(self, out_dir: str | Path, *, landing_domain: str = "",
                  aitm_domain: str = "", c2_domain: str = "", email: str = "") -> dict[str, str]:
        self.check_scope([d for d in (landing_domain, aitm_domain, c2_domain) if d])
        d = Path(out_dir)
        d.mkdir(parents=True, exist_ok=True)
        out = {
            "zone": d / "zone.txt",
            "dns_records_json": d / "dns_records.json",
            "caddyfile": d / "Caddyfile",
            "nginx_conf": d / "proxy.conf",
            "dkim_private": d / "dkim_private.pem",
            "notes": d / "INFRA_NOTES.md",
        }
        out["zone"].write_text(self.zone_text(), encoding="utf-8")
        out["dns_records_json"].write_text(json.dumps(self.dns_zone(), indent=2), encoding="utf-8")
        out["caddyfile"].write_text(self.caddyfile(landing_domain=landing_domain, aitm_domain=aitm_domain,
                                                   c2_domain=c2_domain, email=email), encoding="utf-8")
        out["nginx_conf"].write_text(self.nginx_conf(landing_domain=landing_domain, c2_domain=c2_domain), encoding="utf-8")
        if self.dkim_private_pem:
            out["dkim_private"].write_text(self.dkim_private_pem, encoding="utf-8")
        out["notes"].write_text(_notes(self), encoding="utf-8")
        log().info("infra", f"provisioning artefacts written to {d}", domain=self.domain)
        return {k: str(v) for k, v in out.items()}


def _notes(plan: InfraPlan) -> str:
    return f"""# Infrastructure notes — {plan.domain}

Operator-owned lookalike domain for the authorized engagement. The *target*
domains live in the signed RoE (`--scope`); this domain is delivery
infrastructure only and must never impersonate a real third party's domain
in a way that exceeds the RoE.

## DNS
Import `zone.txt` / `dns_records.json`. DKIM selector: `{plan.selector}`.
Private key: `dkim_private.pem` — keep it off the mail host until sending,
rotate after the engagement, delete with the zone.

## Services (bind to 127.0.0.1 behind the reverse proxy)
- Landing: `segf --db <db> landing-serve --campaign <name> --host 127.0.0.1 --port {plan.landing_port}`
- C2: `segf c2 serve --host 127.0.0.1 --port {plan.c2_port} --psk <secret>`
- AiTM: `segf aitm serve` terminates TLS on its own vhost; do not stack it
  behind Caddy/nginx.

## Teardown
Delete the zone, revoke certificates, shred `dkim_private.pem` and the
engagement database backup, and cancel any mail relay credentials.
"""


def dkim_keypair() -> tuple[str, str]:
    return generate_keypair()


def make_plan(domain: str, *, host_ip: str = "", selector: str = "segf1",
              scope: Scope | None = None, generate_dkim: bool = True) -> InfraPlan:
    pem, _record = generate_keypair() if generate_dkim else ("", "")
    plan = InfraPlan(domain=domain, host_ip=host_ip, selector=selector,
                     dkim_private_pem=pem.decode() if isinstance(pem, bytes) else pem, scope=scope)
    plan.check_scope()
    return plan


# --------------------------------------------------------------------------- health checks
def tcp_open(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tls_info(host: str, port: int = 443, server_name: str | None = None, timeout: float = 5.0) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    raw = socket.socket()
    raw.settimeout(timeout)  # before wrap: the handshake itself is bounded
    try:
        with ctx.wrap_socket(raw, server_hostname=server_name or host) as s:
            s.connect((host, port))
            cert = s.getpeercert()
            return {"ok": True, "version": s.version(), "cipher": s.cipher(),
                    "subject": cert.get("subject"), "notAfter": cert.get("notAfter")}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}


def health_report(domain: str, *, landing_domain: str = "", c2_domain: str = "",
                  landing_port: int = 8080, c2_port: int = 9443,
                  min_age_days: int = 0) -> dict[str, Any]:
    """DNS + public TLS (443 vhosts) separately from backend reachability.

    Backends bind 127.0.0.1 behind the reverse proxy, so their ports are
    probed on localhost; TLS is probed on the public vhost name at 443.
    """
    from ..net import dns

    report: dict[str, Any] = {"domain": domain, "dns": {}, "tcp": {}, "tls": {}}
    try:
        report["dns"]["mx"] = dns.mx(domain)
        report["dns"]["spf"] = dns.spf(domain)
        report["dns"]["dmarc"] = dns.dmarc(domain)
        report["dns"]["a"] = dns.a(domain)
    except Exception as exc:  # DNS helpers already swallow most errors
        report["dns"]["error"] = str(exc)
    for label, host, port in (("landing", landing_domain or domain, landing_port),
                              ("c2", c2_domain or domain, c2_port)):
        report["tcp"][label] = {"host": "127.0.0.1 (backend)", "port": port,
                                "open": tcp_open("127.0.0.1", port)}
        report["tls"][label] = tls_info(host, 443, host)
    try:
        from .age import check_domain_age

        report["domain_age"] = check_domain_age(domain, min_age_days)
    except Exception as exc:
        report["domain_age"] = {"domain": domain, "error": str(exc)}
    return report


# --------------------------------------------------------------------------- deployment
def systemd_units(plan: InfraPlan, *, db_path: str = "/var/lib/segf/segf.db",
                  scope_path: str = "/etc/segf/scope.json", user: str = "segf",
                  landing_domain: str = "", aitm_domain: str = "", c2_domain: str = "",
                  campaign: str = "", upstream: str = "", public_base: str = "",
                  psk_env: str = "SEGF_C2_PSK") -> dict[str, str]:
    """systemd units for a VPS deployment (Caddy terminates public TLS)."""
    units: dict[str, str] = {}

    def unit(name: str, desc: str, exec_cmd: str, extra_env: str = "") -> str:
        # name is accepted for call-site symmetry; the dict key carries it.
        _ = name
        head = (
            "[Unit]\n"
            f"Description=SEF {desc}\n"
            "After=network.target\n\n"
            "[Service]\n"
            "Type=simple\n"
            f"User={user}\n"
        )
        if extra_env:
            head += f"Environment={extra_env}\n"
        head += (
            f"ExecStart={exec_cmd}\n"
            "Restart=on-failure\n"
            "RestartSec=3\n"
            "NoNewPrivileges=true\n"
            "PrivateTmp=true\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )
        return head

    if landing_domain or campaign:
        units["segf-landing.service"] = unit(
            "landing", "landing pages",
            f"/usr/bin/segf --db {db_path} --scope {scope_path} landing-serve "
            f"--campaign {campaign} --engagement $SEGF_ENGAGEMENT --host 127.0.0.1 "
            f"--port {plan.landing_port} --base-url https://{landing_domain or plan.domain} "
            "--trust-proxy")
    if aitm_domain or upstream:
        units["segf-aitm.service"] = unit(
            "aitm", "AiTM proxy",
            f"/usr/bin/segf --db {db_path} --scope {scope_path} aitm serve "
            f"--upstream {upstream} --public-base {public_base or ('https://' + aitm_domain)} "
            f"--host 127.0.0.1 --port {plan.aitm_port} --behind-proxy --trust-proxy "
            "--authorization $SEGF_AUTHORIZATION",
            extra_env="SEGF_AUTHORIZATION=")
    if c2_domain:
        units["segf-c2.service"] = unit(
            "c2", "C2 server",
            f"/usr/bin/segf --db {db_path} c2 serve --host 127.0.0.1 --port {plan.c2_port} "
            "--psk $SEGF_C2_PSK --trust-proxy",
            extra_env=f"{psk_env}=")
    return units


def write_deploy(plan: InfraPlan, out_dir: str | Path, *, landing_domain: str = "",
                 aitm_domain: str = "", c2_domain: str = "", email: str = "",
                 campaign: str = "", upstream: str = "") -> dict[str, str]:
    """Write Caddyfile + systemd units + install/teardown scripts for a VPS."""
    plan.check_scope([d for d in (landing_domain, aitm_domain, c2_domain) if d])
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    files: dict[str, str] = {}
    caddy = d / "Caddyfile"
    caddy.write_text(plan.caddyfile(landing_domain=landing_domain, aitm_domain=aitm_domain,
                                    c2_domain=c2_domain, email=email, aitm_via_caddy=True),
                     encoding="utf-8")
    files["caddyfile"] = str(caddy)
    units = systemd_units(plan, landing_domain=landing_domain, aitm_domain=aitm_domain,
                          c2_domain=c2_domain, campaign=campaign, upstream=upstream)
    for name, text in units.items():
        p = d / name
        p.write_text(text, encoding="utf-8")
        files[name] = str(p)
    install = d / "install.sh"
    install.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "# Run as root on the VPS. Review every line before executing.\n"
        "apt-get update && apt-get install -y python3 python3-venv sqlite3\n"
        "useradd --system --create-home --home-dir /var/lib/segf segf || true\n"
        "python3 -m venv /opt/segf/venv\n"
        "/opt/segf/venv/bin/pip install /opt/segf-src\n"
        "ln -sf /opt/segf/venv/bin/segf /usr/local/bin/segf\n"
        "mkdir -p /etc/segf /var/lib/segf\n"
        "cp Caddyfile /etc/caddy/Caddyfile\n"
        "cp segf-*.service /etc/systemd/system/ 2>/dev/null || true\n"
        "systemctl daemon-reload\n"
        "systemctl reload caddy || systemctl restart caddy\n"
        "systemctl enable --now " + " ".join(sorted(units)) + "\n"
        "echo 'Done. Publish DNS first (zone.txt), set SEGF_AUTHORIZATION/SEGF_C2_PSK in the unit files, then start services.'\n",
        encoding="utf-8")
    files["install"] = str(install)
    teardown = d / "teardown.sh"
    teardown.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "systemctl disable --now " + " ".join(sorted(units)) + " || true\n"
        "rm -f /etc/systemd/system/segf-*.service\n"
        "systemctl daemon-reload\n"
        "# Then, by hand: delete the DNS zone, revoke LE certs (`certbot revoke` / "
        "Caddy storage), shred /var/lib/segf/segf.db, DKIM keys and the scope file.\n",
        encoding="utf-8")
    files["teardown"] = str(teardown)
    log().info("infra", f"deployment artefacts written to {d}", domain=plan.domain)
    return files
