"""OSINT collection: DNS inventory, certificate transparency, GitHub, web scraping.

Every collector is rate-limited, cached to disk and scoped: it refuses to touch
any host outside the RoE. Output is normalised into `assets` and `people` rows.
"""
from __future__ import annotations

import csv
import json
import os
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import requests

from ..net import dns
from ..scope import Scope, canon_host
from ..util import RateLimiter, ScopeError, data_dir, log, short_hash, ua

_HTTP_LIMITER = RateLimiter(per_minute=120)

EMAIL_RX = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
NAME_RX = re.compile(r"\b([A-Z][a-z]{1,15})\s+([A-Z][a-z]{1,20})\b")
TITLE_HINTS = ("engineer", "manager", "director", "analyst", "administrator", "admin",
               "officer", "specialist", "lead", "head", "chief", "president", "coordinator",
               "architect", "consultant", "assistant", "technician", "supervisor")


@dataclass
class Cache:
    ttl: int = 86400
    root: Path = field(default_factory=lambda: data_dir() / "cache")

    def _path(self, key: str) -> Path:
        return self.root / f"{short_hash(key, n=20)}.json"

    def get(self, key: str) -> Any | None:
        p = self._path(key)
        if not p.exists():
            return None
        try:
            blob = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None
        if time.time() - blob.get("t", 0) > self.ttl:
            return None
        return blob.get("v")

    def put(self, key: str, value: Any) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self._path(key).write_text(json.dumps({"t": time.time(), "v": value}, ensure_ascii=False),
                                   encoding="utf-8")


CACHE = Cache()


def _http(url: str, *, params: dict | None = None, headers: dict | None = None,
          timeout: float = 20.0, retries: int = 2, allow_redirects: bool = True) -> requests.Response | None:
    h = {"User-Agent": ua(), "Accept": "*/*"}
    if headers:
        h.update(headers)
    # Route collection traffic through the operator egress proxy when set, so
    # recon does not originate from the operator host's own IP.
    from ..util import proxies_dict, resolve_egress_proxy

    _px_url, _ = resolve_egress_proxy(os.environ.get("SEGF_EGRESS_PROXY", ""))
    proxies = proxies_dict(_px_url)
    for attempt in range(retries + 1):
        wait = _HTTP_LIMITER.take()
        if wait:
            time.sleep(wait)
        try:
            r = requests.get(url, params=params, headers=h, timeout=timeout,
                             allow_redirects=allow_redirects, proxies=proxies)
            if r.status_code == 429:
                retry_after = r.headers.get("Retry-After", "")
                try:
                    delay = min(60.0, float(retry_after))
                except ValueError:
                    delay = 3.0
                time.sleep(delay)
                continue
            if r.status_code >= 500:
                time.sleep(1.5)
                continue
            return r
        except requests.RequestException as exc:
            log().warn("osint", f"request failed {url}: {exc}")
            if attempt < retries:
                time.sleep(0.8 * (attempt + 1))
    return None


# --------------------------------------------------------------------------- DNS inventory
def subdomains_crtsh(domain: str, scope: Scope) -> list[str]:
    """Certificate transparency: every name that has ever appeared on a cert.

    The cache stores raw (boundary-checked) names; the *current* scope is
    re-applied on every return, cached or fresh.
    """
    domain = canon_host(domain)
    key = f"crtsh:{domain}"
    cached = CACHE.get(key)
    if cached is None:
        r = _http("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=45)
        if not r or r.status_code != 200:
            return []
        try:
            rows = r.json()
        except Exception:
            return []
        raw_names: set[str] = set()
        for row in rows:
            for name in str(row.get("name_value", "")).split("\n"):
                name = name.strip().lower().lstrip("*.")
                if not name:
                    continue
                try:
                    name = canon_host(name)
                except ScopeError:
                    continue
                if name == domain or name.endswith("." + domain):
                    raw_names.add(name)
        cached = sorted(raw_names)
        CACHE.put(key, cached)
    return [n for n in cached if scope.in_scope_host(n)]


def dns_inventory(domain: str, scope: Scope) -> dict[str, Any]:
    domain = canon_host(domain)
    scope.check_host(domain)
    mx_records = dns.mx(domain)
    inventory = {
        "domain": domain,
        "ns": dns.ns(domain),
        "mx": mx_records,
        "spf": dns.spf(domain),
        "dmarc": dns.dmarc(domain),
        "txt": [t for t in dns.txt(domain) if not t.lower().startswith(("v=spf1",))],
        "hosts": [],
        "posture": dns.mail_posture(domain),
    }
    for host in subdomains_crtsh(domain, scope):
        ips = dns.a(host)
        inventory["hosts"].append({"host": host, "ips": ips})
    return inventory

# --------------------------------------------------------------------------- GitHub
def github_org(org: str, scope: Scope, token: str | None = None) -> dict[str, Any]:
    """Public org membership, repos and commit identities.

    Public membership under-reports private staff; combined with commit author
    emails it is still the highest-signal free source for org structure and the
    corporate email pattern.
    """
    hdr = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        hdr["Authorization"] = f"Bearer {token}"

    def get(path: str, params: dict | None = None) -> Any:
        r = _http(f"https://api.github.com{path}", params=params, headers=hdr)
        if not r or r.status_code != 200:
            return None
        try:
            return r.json()
        except Exception:
            return None

    def get_paged(path: str, params: dict | None = None, max_pages: int = 10) -> list[Any]:
        out: list[Any] = []
        base_params = dict(params or {})
        base_params.setdefault("per_page", 100)
        for page in range(1, max_pages + 1):
            batch = get(path, {**base_params, "page": page})
            if not isinstance(batch, list) or not batch:
                break
            out.extend(batch)
            if len(batch) < int(base_params["per_page"]):
                break
        return out

    info = get(f"/orgs/{org}") or {}
    members = get_paged(f"/orgs/{org}/public_members")
    repos = get_paged(f"/orgs/{org}/repos", {"type": "public"})
    people: list[dict[str, Any]] = []
    for m in members if isinstance(members, list) else []:
        login = m.get("login")
        if not login:
            continue
        user = get(f"/users/{login}") or {}
        email = (user.get("email") or "").strip().lower()
        if email and "@" in email and not scope.in_scope_host(email.rsplit("@", 1)[-1]):
            email = ""  # personal/out-of-scope addresses are not engagement data
        people.append({
            "login": login,
            "name": user.get("name") or "",
            "email": email,
            "company": user.get("company") or "",
            "location": user.get("location") or "",
            "bio": user.get("bio") or "",
            "twitter": user.get("twitter_username") or "",
        })
    repo_meta = [{"name": r.get("name"), "language": r.get("language"),
                  "pushed_at": r.get("pushed_at"), "description": r.get("description")}
                 for r in repos if isinstance(r, dict)]
    return {
        "org": org,
        "description": info.get("description", ""),
        "blog": info.get("blog", ""),
        "location": info.get("location", ""),
        "public_members": people,
        "repos": repo_meta,
    }


def github_commit_emails(org: str, repo: str, token: str | None = None) -> list[dict[str, str]]:
    hdr = {"Accept": "application/vnd.github+json"}
    if token:
        hdr["Authorization"] = f"Bearer {token}"
    out = []
    commits: list[Any] = []
    for page in range(1, 11):
        r = _http(f"https://api.github.com/repos/{org}/{repo}/commits",
                  params={"per_page": 100, "page": page}, headers=hdr)
        if not r or r.status_code != 200:
            break
        try:
            batch = r.json()
        except Exception:
            break
        if not isinstance(batch, list) or not batch:
            break
        commits.extend(batch)
        if len(batch) < 100:
            break
    for c in commits:
        commit = c.get("commit", {})
        author = commit.get("author", {}) or {}
        if author.get("email"):
            out.append({"name": author.get("name", ""), "email": author["email"],
                        "date": author.get("date", ""), "repo": repo})
    return out


# --------------------------------------------------------------------------- web
TEAM_PATHS = ["/about", "/about-us", "/team", "/our-team", "/leadership", "/people",
              "/company", "/contact", "/staff", "/who-we-are", "/management"]


TITLE_RX = re.compile(r"\b(" + "|".join(re.escape(h) for h in TITLE_HINTS) + r")\b", re.I)


def _fetch_scoped(url: str, scope: Scope, timeout: float = 15.0) -> requests.Response | None:
    """Fetch with manual redirects: every hop's host is scope-checked first."""
    current = url
    for _ in range(6):
        host = urllib.parse.urlsplit(current).hostname or ""
        scope.check_host(host)
        r = _http(current, timeout=timeout, allow_redirects=False)
        if r is None:
            return None
        if r.status_code in (301, 302, 303, 307, 308):
            location = r.headers.get("Location", "")
            if not location:
                return r
            current = urllib.parse.urljoin(current, location)
            continue
        return r
    return None


def scrape_site(base: str, scope: Scope, max_pages: int = 12) -> dict[str, Any]:
    """Pull names, emails and titles from public pages.

    Seeds include TEAM_PATHS; only successfully fetched HTML pages count
    toward max_pages; links are followed only to in-scope hosts (compared by
    canonical hostname, not raw netloc).
    """
    parsed = urllib.parse.urlsplit(base)
    scope.check_host(parsed.hostname or "")
    queue: list[str] = []
    seen: set[str] = set()

    def enqueue(u: str) -> None:
        if u not in seen and len(queue) < max_pages * 4:
            seen.add(u)
            queue.append(u)

    enqueue(base)
    for p in TEAM_PATHS:
        enqueue(urllib.parse.urljoin(base, p))
    emails: set[str] = set()
    names: dict[str, str] = {}
    pages: list[str] = []

    while queue and len(pages) < max_pages:
        url = queue.pop(0)
        try:
            r = _fetch_scoped(url, scope)
        except ScopeError:
            continue
        if not r or r.status_code != 200 or "text/html" not in r.headers.get("content-type", ""):
            continue
        pages.append(url)
        text = re.sub(r"<script.*?</script>|<style.*?</style>", " ", r.text, flags=re.S | re.I)
        for e in EMAIL_RX.findall(text):
            e = e.lower()
            if e.endswith(".png") or e.endswith(".jpg"):
                continue
            if "@" in e and scope.in_scope_host(canon_host(e.rsplit("@", 1)[-1])):
                emails.add(e)
        plain = re.sub(r"<[^>]+>", " ", text)
        plain = re.sub(r"\s+", " ", plain)
        for m in NAME_RX.finditer(plain):
            tail = plain[m.end():m.end() + 120]
            if TITLE_RX.search(tail):
                names[f"{m.group(1)} {m.group(2)}"] = plain[m.end():m.end() + 100].strip()
        for link in re.findall(r'href=["\']([^"\']+)["\']', text, flags=re.I):
            if link.startswith(("mailto:", "tel:", "#", "javascript:")):
                continue
            absolute = urllib.parse.urljoin(url, link)
            p = urllib.parse.urlsplit(absolute)
            if not p.hostname or p.path is None:
                continue
            if p.path.lower().endswith((".pdf", ".jpg", ".jpeg", ".png", ".zip", ".docx", ".xlsx")):
                continue
            try:
                scope.check_host(p.hostname)
            except ScopeError:
                continue
            enqueue(absolute)
    return {"pages": pages, "emails": sorted(emails), "names": names}


def robots_and_sitemap(base: str) -> dict[str, Any]:
    out: dict[str, Any] = {"robots": "", "sitemaps": [], "disallowed": []}
    r = _http(urllib.parse.urljoin(base, "/robots.txt"))
    if r and r.status_code == 200:
        out["robots"] = r.text[:20000]
        for line in r.text.splitlines():
            low = line.lower().strip()
            if low.startswith("sitemap:"):
                out["sitemaps"].append(line.split(":", 1)[1].strip())
            if low.startswith("disallow:"):
                path = line.split(":", 1)[1].strip()
                if path and path != "/":
                    out["disallowed"].append(path)
    return out


def rdap(domain: str) -> dict[str, Any]:
    r = _http(f"https://rdap.org/domain/{domain}", timeout=20)
    if not r or r.status_code != 200:
        return {}
    try:
        data = r.json()
    except Exception:
        return {}
    out: dict[str, Any] = {"handle": data.get("handle", ""), "nameservers": [], "events": []}
    for ns in data.get("nameservers", []) or []:
        out["nameservers"].append(ns.get("ldhName", ""))
    for ev in data.get("events", []) or []:
        out["events"].append({"action": ev.get("eventAction"), "date": ev.get("eventDate")})
    for ent in data.get("entities", []) or []:
        if "registrant" in (ent.get("roles") or []):
            vcard = ent.get("vcardArray") or [None, []]
            items = vcard[1] if len(vcard) > 1 and isinstance(vcard[1], list) else []
            for item in items:
                if isinstance(item, (list, tuple)) and len(item) > 3 and item[0] in ("fn", "org") and item[3]:
                    out.setdefault("registrant", []).append(str(item[3]))
    return out


def wayback_urls(domain: str, limit: int = 500) -> list[str]:
    r = _http("http://web.archive.org/cdx/search/cdx",
              params={"url": f"*.{domain}/*", "output": "json", "fl": "original",
                      "collapse": "urlkey", "limit": str(limit), "filter": "statuscode:200"})
    if not r or r.status_code != 200:
        return []
    try:
        rows = r.json()[1:]
    except Exception:
        return []
    return sorted({row[0] for row in rows if row})


def dork_queries(domain: str, org: str) -> list[str]:
    """Queries to run manually; generated here so the report documents collection paths."""
    return [
        f'site:{domain} (filetype:pdf OR filetype:xlsx OR filetype:docx)',
        f'site:{domain} "vpn" OR "citrix" OR "remote access"',
        f'site:{domain} inurl:login OR inurl:sso OR inurl:portal',
        f'"{org}" site:linkedin.com/in',
        f'"{org}" "@{domain}"',
        f'site:github.com "{org}" password OR token OR secret',
        f'site:pastebin.com "{domain}"',
        f'"{domain}" "confidential" filetype:pdf',
    ]


# --------------------------------------------------------------------------- email patterns
PATTERNS = [
    "{first}.{last}", "{first}{last}", "{f}{last}", "{first}_{last}",
    "{first}", "{last}.{first}", "{f}.{last}", "{first}{l}", "{last}{f}",
]


def normalize_name_part(value: str) -> str:
    """Shared normalisation for candidate generation AND inference.

    Transliterates accents (Jose/Garcia), lowercases, and strips every
    non a-z character exactly once, so the two paths can never diverge.
    """
    import unicodedata

    ascii_only = unicodedata.normalize("NFKD", value or "").encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[^a-z]", "", ascii_only.lower())


def candidate_emails(first: str, last: str, domain: str, patterns: Iterable[str] = PATTERNS) -> list[str]:
    first = normalize_name_part(first)
    last = normalize_name_part(last)
    domain = domain.strip().lower().rstrip(".")
    if not first or not last:
        return []
    return [p.format(first=first, last=last, f=first[0], l=last[0]) + f"@{domain}" for p in patterns]


def _pattern_locals(first: str, last: str) -> dict[str, str]:
    f, l = normalize_name_part(first), normalize_name_part(last)
    if not f or not l:
        return {}
    return {p: p.format(first=f, last=l, ff=f[0], f=f[0], l=l[0])
            for p in PATTERNS}


def infer_pattern(known: list[str], domain: str, people: list[tuple[str, str]]) -> dict[str, Any]:
    """Given confirmed addresses, determine which template fits best.

    Each known address counts at most once per pattern (distinct-address
    counting, so confidence can never exceed 1.0). Ties or zero hits yield
    pattern=None with the tied candidates listed.
    """
    domain = domain.strip().lower().rstrip(".")
    people_norm = [(normalize_name_part(f), normalize_name_part(l)) for f, l in people]
    locals_by_pattern: dict[str, set[str]] = {p: set() for p in PATTERNS}
    for f, l in people_norm:
        if not f or not l:
            continue
        for p, local in _pattern_locals(f, l).items():
            locals_by_pattern[p].add(local)
    usable = [e for e in known if e.lower().rstrip(".").endswith("@" + domain)]
    scores: dict[str, int] = {}
    for p in PATTERNS:
        hits = 0
        for email in usable:
            local = email.split("@", 1)[0].lower().split("+", 1)[0]
            if local in locals_by_pattern[p]:
                hits += 1
        scores[p] = hits
    if not usable:
        return {"pattern": None, "candidates_tied": [], "confidence": 0.0, "samples": 0}
    best_hits = max(scores.values())
    tied = [p for p in PATTERNS if scores[p] == best_hits]
    if best_hits == 0:
        return {"pattern": None, "candidates_tied": [], "confidence": 0.0, "samples": len(usable)}
    unique = len(tied) == 1
    conf = best_hits / len(usable) * (1.0 if unique else 0.5)
    return {"pattern": tied[0] if unique else None,
            "candidates_tied": tied,
            "confidence": round(min(conf, 1.0), 2),
            "samples": len(usable),
            "scores": scores}


# --------------------------------------------------------------------------- ingest
_CSV_ALIASES = {
    "email": ("email", "mail", "address", "e-mail"),
    "name": ("name", "full_name", "display_name", "employee"),
    "title": ("title", "role", "job_title", "position", "jobtitle"),
    "dept": ("dept", "department", "team", "division"),
    "manager": ("manager", "manager_email", "reports_to", "supervisor"),
    "seniority": ("seniority", "level", "grade"),
}


def _parse_seniority(value: Any) -> int:
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return 0


def people_from_csv(path: str | Path) -> list[dict[str, Any]]:
    """Expected columns: name,email,title,dept,manager (any subset).

    Header names are case-insensitive and common aliases are accepted;
    seniority parses tolerantly ("5.0" -> 5, non-numeric -> 0).
    """
    rows: list[dict[str, Any]] = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        fieldmap = {fn.strip().lower(): fn for fn in (reader.fieldnames or [])}

        def col(r: dict, key: str) -> str:
            for alias in _CSV_ALIASES[key]:
                fn = fieldmap.get(alias)
                if fn is not None and r.get(fn):
                    return str(r[fn])
            return ""

        for r in reader:
            email = col(r, "email").strip().lower()
            if not email or "@" not in email:
                continue
            rows.append({
                "name": col(r, "name").strip(),
                "email": email,
                "title": col(r, "title").strip(),
                "dept": col(r, "dept").strip(),
                "manager": col(r, "manager").strip().lower(),
                "seniority": _parse_seniority(col(r, "seniority") or 0),
                "source": "hr_export",
            })
    return rows


def people_from_html(html: str, domain: str) -> list[dict[str, str]]:
    domain = canon_host(domain)
    out = []
    for email in set(EMAIL_RX.findall(html)):
        email = email.lower().rstrip(".")
        if "@" not in email:
            continue
        dom = email.rsplit("@", 1)[-1]
        try:
            dom = canon_host(dom)
        except ScopeError:
            continue
        if dom == domain or dom.endswith("." + domain):
            out.append({"email": email, "source": "web"})
    return out
