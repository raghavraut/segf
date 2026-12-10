"""Publicly-trusted TLS for real deployments.

Browsers reject self-signed certs with a warning interstitial — on a real
engagement that warning *is* the detection. Real lookalike vhosts need
Let's Encrypt certificates, obtained one of three ways (all supported here):

1. Caddy in front (recommended): Caddyfile from `segf infra deploy` gets LE
   certs automatically; backends run plain HTTP on localhost behind it
   (`--behind-proxy` for AiTM, plain --host 127.0.0.1 for landing/C2).
2. certbot on the VPS: `segf infra certify <domain> --email ...` shells out;
   services then use `--cert auto:<domain>`.
3. Manual: drop fullchain.pem/privkey.pem anywhere and pass paths directly.

`resolve_cert("auto:<domain>")` finds certs written by (1) Caddy's on-disk
storage or (2) certbot's /etc/letsencrypt/live/<domain>/ layout.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path


def _candidates(domain: str) -> list[tuple[Path, Path]]:
    home = Path.home()
    out: list[tuple[Path, Path]] = []
    env_dir = os.environ.get("SEGF_CERT_DIR")
    roots = []
    if env_dir:
        roots.append(Path(env_dir))
    roots += [
        Path("/etc/letsencrypt/live") / domain,
        home / ".local" / "share" / "caddy" / "certificates" / "acme-v02.api.letsencrypt.org-directory" / domain,
        Path("/var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory") / domain,
        Path.cwd() / "certs" / domain,
    ]
    for root in roots:
        for cert_name, key_name in (("fullchain.pem", "privkey.pem"),
                                    (f"{domain}.crt", f"{domain}.key"),
                                    ("cert.pem", "key.pem")):
            cert, key = root / cert_name, root / key_name
            if cert.exists() and key.exists():
                out.append((cert, key))
    return out


def find_cert(domain: str) -> tuple[str, str] | None:
    found = _candidates(domain)
    return (str(found[0][0]), str(found[0][1])) if found else None


def resolve_cert(spec: str) -> tuple[str, str]:
    """Resolve a --cert spec: 'auto:<domain>' -> LE paths; paths pass through."""
    spec = (spec or "").strip()
    if spec.startswith("auto:"):
        domain = spec[5:].strip()
        found = find_cert(domain)
        if not found:
            raise SystemExit(
                f"no certificate found for '{domain}'. Run `segf infra certify {domain} "
                "--email you@example.com`, or front the service with Caddy "
                "(`segf infra deploy` generates the Caddyfile).")
        return found
    return spec, ""


def obtain_cert(domain: str, email: str, *, method: str = "standalone",
                dns_plugin: str = "") -> dict:
    """Obtain a Let's Encrypt cert via certbot (must run on the VPS as root)."""
    certbot = shutil.which("certbot")
    if not certbot:
        raise SystemExit("certbot not found; install it (apt install certbot) or use Caddy in front")
    if not email:
        raise SystemExit("--email is required for Let's Encrypt registration")
    cmd = [certbot, "certonly", "--non-interactive", "--agree-tos", "-m", email, "-d", domain]
    if method == "standalone":
        cmd += ["--standalone"]
    elif method == "webroot":
        cmd += ["--webroot", "-w", "/var/www/html"]
    elif method == "dns":
        if not dns_plugin:
            raise SystemExit("--dns-plugin is required with --method dns (e.g. dns-cloudflare)")
        cmd += [f"--{dns_plugin}"]
    else:
        raise SystemExit(f"unknown certify method {method!r} (standalone|webroot|dns)")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        raise SystemExit(f"certbot failed:\n{proc.stderr[-2000:]}\n{proc.stdout[-2000:]}")
    found = find_cert(domain)
    if not found:
        raise SystemExit(f"certbot succeeded but no cert found under /etc/letsencrypt/live/{domain}")
    return {"domain": domain, "cert": found[0], "key": found[1], "method": method}
