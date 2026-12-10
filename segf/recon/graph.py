"""Target prioritisation and org-graph reasoning.

The question a social engineering engagement actually answers is not "who has
an email address" but "which three people, approached in which order, get us
from a public inbox to the system that matters". This module makes that
reasoning explicit and auditable.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

# role taxonomy -> (weight, reason)
ROLE_SIGNALS: list[tuple[re.Pattern[str], float, str]] = [
    (re.compile(r"\b(ciso|chief information security|security director)\b", re.I), 9.0,
     "security decision-maker; high value but high suspicion"),
    (re.compile(r"\b(cio|chief information officer|cto|chief technology)\b", re.I), 8.5,
     "technology executive; broad administrative reach"),
    (re.compile(r"\b(ceo|chief executive|president|owner|managing director)\b", re.I), 7.0,
     "executive authority; wire/approval pretexts"),
    (re.compile(r"\b(cfo|chief financial|controller|treasurer)\b", re.I), 8.0,
     "financial approval authority"),
    (re.compile(r"\b(help ?desk|service desk|it support|desktop support)\b", re.I), 9.0,
     "holds reset/impersonation workflow — the classic first hop"),
    (re.compile(r"\b(sysadmin|system admin|administrator|infrastructure|network admin)\b", re.I), 8.5,
     "direct privileged access"),
    (re.compile(r"\b(devops|sre|platform engineer|cloud engineer)\b", re.I), 8.0,
     "CI/CD and cloud credentials"),
    (re.compile(r"\b(developer|software engineer|engineer)\b", re.I), 5.5,
     "source access, often weaker MFA posture"),
    (re.compile(r"\b(ap|accounts payable|procurement|purchasing)\b", re.I), 7.5,
     "payment-change and invoice-fraud pretexts"),
    (re.compile(r"\b(hr|human resources|people ops|recruiter)\b", re.I), 7.0,
     "PII access and onboarding workflows"),
    (re.compile(r"\b(executive assistant|ea to|chief of staff)\b", re.I), 7.5,
     "gatekeeper with delegated mailbox access"),
    (re.compile(r"\b(legal|counsel|compliance)\b", re.I), 5.0,
     "document-heavy, urgency-friendly"),
    (re.compile(r"\b(sales|account manager|business development)\b", re.I), 4.0,
     "outbound-facing, habituated to external mail"),
    (re.compile(r"\b(marketing|communications|social media)\b", re.I), 3.5,
     "publishes externally, low privileged"),
]

DEPT_BOOST = {"it": 2.0, "security": 1.5, "finance": 1.5, "hr": 1.0, "engineering": 1.0,
              "legal": 0.5, "sales": 0.0, "marketing": 0.0}

DEPT_SYNONYMS = {
    "information technology": "it", "info tech": "it", "technology": "it", "it": "it",
    "human resources": "hr", "people": "hr", "people ops": "hr", "people operations": "hr", "hr": "hr",
    "finance": "finance", "accounting": "finance", "financial": "finance",
    "engineering": "engineering", "software development": "engineering", "software": "engineering",
    "security": "security", "cybersecurity": "security", "information security": "security",
    "legal": "legal", "compliance": "legal",
    "sales": "sales", "business development": "sales",
    "marketing": "marketing", "communications": "marketing",
    "executive": "executive", "leadership": "executive", "management": "executive",
}


def normalize_dept(dept: str) -> str:
    d = (dept or "").strip().lower()
    if d in DEPT_SYNONYMS:
        return DEPT_SYNONYMS[d]
    for key, canon in DEPT_SYNONYMS.items():
        if key in d:
            return canon
    return d


def _canon_email(email: Any) -> str:
    return str(email or "").strip().lower().rstrip(".")

CROWN_JEWELS = {
    "it": ["identity provider admin", "endpoint management", "backup infrastructure", "network core"],
    "security": ["SIEM", "EDR console", "secrets vault"],
    "finance": ["ERP", "banking portal", "payment approvals"],
    "engineering": ["source control", "CI/CD", "cloud control plane", "artifact registry"],
    "hr": ["HRIS", "payroll", "background-check vendor"],
    "legal": ["contract repository", "litigation hold"],
    "executive": ["board portal", "M&A data room", "email archive"],
}


@dataclass
class Score:
    email: str
    total: float
    factors: dict[str, float] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)
    crown: list[str] = field(default_factory=list)
    dept: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"email": self.email, "score": round(self.total, 1),
                "factors": {k: round(v, 1) for k, v in self.factors.items()},
                "reasons": self.reasons, "crown_jewels": self.crown}


def score_person(person: dict[str, Any], *, verified: bool = False,
                 catch_all: bool = False) -> Score:
    title = person.get("title", "") or ""
    dept = normalize_dept(person.get("dept", "") or "")
    reasons: list[str] = []
    factors: dict[str, float] = {}

    # Evaluate ALL signals and take the strongest; first-match list order
    # must not let a weak early pattern shadow a stronger later one.
    role_points = 0.0
    best_reason = ""
    for rx, weight, reason in ROLE_SIGNALS:
        if rx.search(title) and weight > role_points:
            role_points = weight
            best_reason = reason
    if role_points >= 7.0 and best_reason:
        reasons.append(best_reason)
    factors["role"] = role_points

    try:
        seniority = float(person.get("seniority") or 0)
    except (TypeError, ValueError):
        seniority = 0.0
    seniority = max(0.0, seniority)
    factors["seniority"] = min(seniority * 0.8, 8.0)
    if seniority >= 7:
        reasons.append("senior position widens blast radius if compromised")

    factors["department"] = DEPT_BOOST.get(dept, 0.0)

    reach = 2.0 if person.get("email") else 0.0
    if verified and not catch_all:
        reach += 3.0
        reasons.append("address verified deliverable")
    if catch_all:
        # A catch-all domain proves nothing about this address; discount it.
        reach = max(0.0, reach - 1.5)
        reasons.append("domain is catch-all; address unverifiable")
    factors["reachability"] = reach

    exposure = 1.5 if person.get("source") in ("github", "web", "public") else 0.0
    factors["exposure"] = exposure

    # Coefficients calibrated so ~100 is reachable by a verified senior
    # privileged persona (max ≈ 45+28+6+16.5+3), making the 70/50 display
    # thresholds meaningful. Role and seniority dominate, but a reachable
    # mid-level admin can still outrank an unreachable executive.
    base = (role_points * 5.0 + factors["seniority"] * 3.5 + factors["department"] * 3.0
            + reach * 3.0 + exposure * 2.0)
    total = min(100.0, base)
    crown: list[str] = list(CROWN_JEWELS.get(dept, []))

    def add_crown(keys: Iterable[str]) -> None:
        for k in keys:
            for item in CROWN_JEWELS.get(k, []):
                if item not in crown:
                    crown.append(item)

    if re.search(r"\b(ciso|chief information security|security director)\b", title, re.I):
        add_crown(["security"])
    if re.search(r"\b(cio|cto|chief information officer|chief technology)\b", title, re.I):
        add_crown(["it", "engineering"])
    if re.search(r"\b(cfo|chief financial|controller|treasurer)\b", title, re.I):
        add_crown(["finance"])
    if re.search(r"\b(ceo|chief executive|president|owner|managing director)\b", title, re.I):
        add_crown(["executive"])
    return Score(person.get("email", ""), total, factors, reasons, crown, dept=dept)


def rank(people: Iterable[dict[str, Any]], *, verified: set[str] | None = None,
         catch_all_domains: set[str] | None = None) -> list[Score]:
    verified_c = {_canon_email(e) for e in (verified or set())}
    catch_c = {str(d).strip().lower().rstrip(".") for d in (catch_all_domains or set())}
    out = []
    for p in people:
        email_c = _canon_email(p.get("email", ""))
        dom = email_c.rsplit("@", 1)[-1] if "@" in email_c else ""
        s = score_person(p, verified=email_c in verified_c,
                         catch_all=dom in catch_c)
        out.append(s)
    return sorted(out, key=lambda s: s.total, reverse=True)


# --------------------------------------------------------------------------- graph
@dataclass
class Edge:
    src: str
    dst: str
    kind: str = "manages"


def build_edges(people: Iterable[dict[str, Any]]) -> list[Edge]:
    import json as _json

    people_list = list(people)
    known: dict[str, dict[str, Any]] = {}
    name_index: dict[str, str] = {}
    ambiguous_names: set[str] = set()
    for p in people_list:
        email = _canon_email(p.get("email", ""))
        if email:
            known[email] = p
        nm = (p.get("name") or "").strip().lower()
        if nm:
            if nm in name_index and name_index[nm] != email:
                ambiguous_names.add(nm)
            else:
                name_index[nm] = email
    edges: list[Edge] = []
    for p in people_list:
        meta = p.get("meta") or "{}"
        if isinstance(meta, str):
            try:
                meta = _json.loads(meta)
            except Exception:
                meta = {}
        if not isinstance(meta, dict):
            meta = {}
        manager = str(meta.get("manager") or "").strip().lower()
        dst = _canon_email(p.get("email", ""))
        if not manager or not dst:
            continue
        src = ""
        if "@" in manager and manager in known:
            src = manager
        elif manager in name_index and manager not in ambiguous_names:
            src = name_index[manager]
        if src and src != dst:  # skip self-management loops
            edges.append(Edge(src, dst, "manages"))
    return edges


def neighbours(edges: list[Edge]) -> dict[str, list[tuple[str, str]]]:
    adj: dict[str, list[tuple[str, str]]] = {}
    for e in edges:
        src, dst = _canon_email(e.src), _canon_email(e.dst)
        adj.setdefault(src, []).append((dst, e.kind))
        adj.setdefault(dst, []).append((src, "reports_to"))
    return adj


def path_to(edges: list[Edge], start: str, target: str, max_depth: int = 6) -> list[str]:
    """Shortest social path between two identities (BFS), canonicalised."""
    start, target = _canon_email(start), _canon_email(target)
    adj = neighbours(edges)
    if start == target:
        return [start] if start in adj else []
    if start not in adj:
        return []
    queue: list[list[str]] = [[start]]
    seen = {start}
    while queue:
        path = queue.pop(0)
        if len(path) - 1 >= max_depth:
            continue
        for nxt, _ in adj.get(path[-1], []):
            if nxt in seen:
                continue
            if nxt == target:
                return path + [nxt]
            seen.add(nxt)
            queue.append(path + [nxt])
    return []


def influence(edges: list[Edge]) -> dict[str, int]:
    """In-degree = number of direct reports; a proxy for gatekeeping power."""
    counts: dict[str, int] = {}
    for e in edges:
        counts[e.src] = counts.get(e.src, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: kv[1], reverse=True))


def _dot_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def to_dot(people: Iterable[dict[str, Any]], edges: list[Edge], scores: dict[str, float] | None = None) -> str:
    people_list = list(people)
    score_map = {_canon_email(k): float(v) for k, v in (scores or {}).items()}
    lines = ["digraph org {", '  rankdir=LR; node [shape=box, style=rounded, fontname="Inter"];']
    for p in people_list:
        email = p.get("email", "")
        label = (p.get("name") or email.split("@")[0]) + "\\n" + (p.get("title") or "")[:40]
        s = score_map.get(_canon_email(email), 0)
        colour = "#f8d7da" if s >= 70 else "#fff3cd" if s >= 50 else "#e2e3e5"
        lines.append(f'  "{_dot_escape(email)}" [label="{_dot_escape(label)}", fillcolor="{colour}", style="rounded,filled"];')
    for e in edges:
        lines.append(f'  "{_dot_escape(e.src)}" -> "{_dot_escape(e.dst)}" [label="{_dot_escape(e.kind)}"];')
    lines.append("}")
    return "\n".join(lines)


def to_mermaid(people: Iterable[dict[str, Any]], edges: list[Edge], scores: dict[str, float] | None = None) -> str:
    people_list = list(people)
    score_map = {_canon_email(k): float(v) for k, v in (scores or {}).items()}
    ids = {_canon_email(p.get("email", "")): f"p{i}" for i, p in enumerate(people_list)}
    lines = ["graph LR"]
    for p in people_list:
        email = p.get("email", "")
        raw_label = (p.get("name") or email.split("@")[0]) + "<br/>" + (p.get("title") or "")[:40]
        label = raw_label.replace('"', "").replace("[", "(").replace("]", ")")
        s = score_map.get(_canon_email(email), 0)
        cls = "hot" if s >= 70 else "warm" if s >= 50 else "cold"
        lines.append(f'  {ids[_canon_email(email)]}["{label}"]:::{cls}')
    for e in edges:
        src, dst = _canon_email(e.src), _canon_email(e.dst)
        if src in ids and dst in ids:
            lines.append(f"  {ids[src]} --> {ids[dst]}")
    lines += ["  classDef hot fill:#f8d7da,stroke:#b02a37",
              "  classDef warm fill:#fff3cd,stroke:#997404",
              "  classDef cold fill:#e2e3e5,stroke:#6c757d"]
    return "\n".join(lines)


def attack_path(people: list[dict[str, Any]], scores: list[Score], edges: list[Edge],
                max_hops: int = 3) -> list[dict[str, Any]]:
    """Rank short social paths from high-scoring, reachable personas to crown-jewel roles.

    Crown eligibility uses the scores actually passed in (with their
    verified/catch-all adjustments), never a bonus-less recomputation.
    Ranking is by entry score first; paths are deduped by target.
    """
    by_email = {_canon_email(p.get("email", "")): p for p in people}
    score_by_email = {_canon_email(s.email): s for s in scores}
    crown_emails = [
        email for email, p in by_email.items()
        if email and score_by_email.get(email) is not None
        and score_by_email[email].total >= 55
        and score_person(p).crown
    ]
    paths = []
    for s in scores[:25]:
        entry = _canon_email(s.email)
        for target in crown_emails:
            if entry == target:
                continue
            p = path_to(edges, entry, target, max_depth=max_hops)
            if p:
                paths.append({
                    "entry": s.email,
                    "entry_score": round(s.total, 1),
                    "target": target,
                    "path": p,
                    "hops": len(p) - 1,
                    "narrative": _narrate(p, by_email),
                })
    paths.sort(key=lambda x: (-x["entry_score"], x["hops"]))
    deduped: list[dict[str, Any]] = []
    seen_targets: set[str] = set()
    for item in paths:
        if item["target"] in seen_targets:
            continue
        seen_targets.add(item["target"])
        deduped.append(item)
    return deduped[:10]


def _narrate(path: list[str], people: dict[str, Any]) -> str:
    bits = []
    for email in path:
        p = people.get(email, {})
        bits.append(f"{p.get('name') or email} ({p.get('title') or 'unknown role'})")
    return " → ".join(bits)


# --------------------------------------------------------------------------- budget
def coverage_plan(scores: list[Score], budget: int) -> list[Score]:
    """Greedy knapsack over expected value per contact attempt."""
    ranked = sorted(scores, key=lambda s: s.total, reverse=True)
    picked: list[Score] = []
    seen_depts: dict[str, int] = {}
    cap = max(1, math.ceil(budget * 0.4))
    for s in ranked:
        if len(picked) >= budget:
            break
        # diversity: cap 40% of the send at any one department
        bucket = s.dept or "general"
        if seen_depts.get(bucket, 0) >= cap:
            continue
        picked.append(s)
        seen_depts[bucket] = seen_depts.get(bucket, 0) + 1
    # Fill any slots the diversity cap starved, ignoring the cap.
    if len(picked) < budget:
        chosen = {id(s) for s in picked}
        for s in ranked:
            if len(picked) >= budget:
                break
            if id(s) not in chosen:
                picked.append(s)
                chosen.add(id(s))
    return picked
