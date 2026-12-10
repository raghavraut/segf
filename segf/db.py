"""SQLite persistence: engagements, people, campaigns, targets, captures, C2."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable

from .util import data_dir, now, token

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS engagements (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    client TEXT NOT NULL,
    authorized_by TEXT NOT NULL,
    authorization_ref TEXT NOT NULL,
    window_start TEXT NOT NULL,
    window_end TEXT NOT NULL,
    scope_path TEXT,
    scope_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    meta TEXT DEFAULT '{}',
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, kind, value)
);

CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    name TEXT DEFAULT '',
    email TEXT NOT NULL,
    title TEXT DEFAULT '',
    dept TEXT DEFAULT '',
    seniority INTEGER DEFAULT 0,
    source TEXT DEFAULT '',
    meta TEXT DEFAULT '{}',
    score REAL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, email)
);

CREATE TABLE IF NOT EXISTS campaigns (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    pretext_id TEXT NOT NULL,
    landing_base TEXT DEFAULT '',
    status TEXT DEFAULT 'draft',
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, name)
);

CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY,
    campaign_id INTEGER NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    token TEXT UNIQUE NOT NULL,
    state TEXT DEFAULT 'queued',
    sent_at TEXT, opened_at TEXT, clicked_at TEXT, cred_at TEXT, otp_at TEXT, token_at TEXT,
    UNIQUE(campaign_id, person_id)
);

CREATE TABLE IF NOT EXISTS captures (
    id INTEGER PRIMARY KEY,
    campaign_id INTEGER NOT NULL,
    person_id INTEGER,
    token TEXT,
    kind TEXT NOT NULL,
    remote_ip TEXT DEFAULT '',
    user_agent TEXT DEFAULT '',
    data TEXT DEFAULT '{}',
    ts TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS c2_sessions (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL,
    host_label TEXT DEFAULT '',
    remote_ip TEXT DEFAULT '',
    user_agent TEXT DEFAULT '',
    key_b64 TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    last_seq INTEGER DEFAULT -1
);

CREATE TABLE IF NOT EXISTS c2_tasks (
    id INTEGER PRIMARY KEY,
    session_id INTEGER NOT NULL REFERENCES c2_sessions(id) ON DELETE CASCADE,
    cmd TEXT NOT NULL,
    status TEXT DEFAULT 'pending',
    output TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    dispatched_at TEXT,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER,
    ts TEXT NOT NULL,
    level TEXT NOT NULL,
    source TEXT NOT NULL,
    message TEXT NOT NULL,
    data TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL,
    campaign_id INTEGER,
    person_id INTEGER,
    target_token TEXT DEFAULT '',
    provider TEXT NOT NULL,
    kind TEXT NOT NULL,
    client_id TEXT DEFAULT '',
    tenant TEXT DEFAULT '',
    scopes TEXT DEFAULT '',
    status TEXT DEFAULT 'pending',
    access_token TEXT DEFAULT '',
    refresh_token TEXT DEFAULT '',
    id_token TEXT DEFAULT '',
    token_type TEXT DEFAULT '',
    expires_at TEXT,
    user_code TEXT DEFAULT '',
    device_code TEXT DEFAULT '',
    verification_uri TEXT DEFAULT '',
    state TEXT DEFAULT '',
    code_verifier TEXT DEFAULT '',
    redirect_uri TEXT DEFAULT '',
    meta TEXT DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS autonomy_events (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL,
    thread_id INTEGER,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    source TEXT DEFAULT '',
    channel TEXT DEFAULT '',
    actor_email TEXT DEFAULT '',
    payload TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS autonomy_threads (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL,
    campaign_id INTEGER,
    person_id INTEGER NOT NULL,
    objective TEXT NOT NULL,
    channel_seq TEXT DEFAULT '',
    state TEXT DEFAULT 'RECON',
    status TEXT DEFAULT 'active',
    persona TEXT DEFAULT '{}',
    plan TEXT DEFAULT '{}',
    compliance REAL DEFAULT 0.0,
    skepticism REAL DEFAULT 0.0,
    critic_blocks INTEGER DEFAULT 0,
    state_history TEXT DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS autonomy_facts (
    id INTEGER PRIMARY KEY,
    thread_id INTEGER NOT NULL REFERENCES autonomy_threads(id) ON DELETE CASCADE,
    engagement_id INTEGER NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(thread_id, key)
);

CREATE TABLE IF NOT EXISTS autonomy_touches (
    id INTEGER PRIMARY KEY,
    thread_id INTEGER NOT NULL REFERENCES autonomy_threads(id) ON DELETE CASCADE,
    engagement_id INTEGER NOT NULL,
    step TEXT NOT NULL,
    state TEXT NOT NULL,
    channel TEXT NOT NULL,
    direction TEXT DEFAULT 'out',
    subject TEXT DEFAULT '',
    body TEXT DEFAULT '',
    status TEXT DEFAULT 'scheduled',
    scheduled_at TEXT,
    sent_at TEXT,
    detail TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_targets_campaign ON targets(campaign_id);
CREATE INDEX IF NOT EXISTS idx_captures_campaign ON captures(campaign_id);
CREATE INDEX IF NOT EXISTS idx_tasks_session ON c2_tasks(session_id, status);
CREATE INDEX IF NOT EXISTS idx_oauth_state ON oauth_tokens(state);
CREATE INDEX IF NOT EXISTS idx_oauth_person_status ON oauth_tokens(person_id, status);
"""


class Store:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else data_dir() / "segf.db"
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            # Additive migrations for databases created by older versions.
            # Guard each ALTER so two processes opening an old DB concurrently
            # don't crash on the duplicate-column race.
            for table, col, ddl in (
                ("c2_tasks", "dispatched_at", "ALTER TABLE c2_tasks ADD COLUMN dispatched_at TEXT"),
                ("c2_sessions", "last_seq", "ALTER TABLE c2_sessions ADD COLUMN last_seq INTEGER DEFAULT -1"),
                ("events", "engagement_id", "ALTER TABLE events ADD COLUMN engagement_id INTEGER"),
                ("targets", "token_at", "ALTER TABLE targets ADD COLUMN token_at TEXT"),
            ):
                cols = [r[1] for r in self._conn.execute(f"PRAGMA table_info({table})")]
                if cols and col not in cols:
                    try:
                        self._conn.execute(ddl)
                    except sqlite3.OperationalError:
                        pass  # another process added it first
            self._conn.commit()
        # DB holds live refresh tokens; tighten permissions where supported.
        try:
            import os as _os

            _os.chmod(self.path, 0o600)
        except Exception:
            pass

    # ------------------------------------------------------------------ plumbing
    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _exec(self, sql: str, args: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, tuple(args))
            self._conn.commit()
            return cur

    def _rows(self, sql: str, args: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, tuple(args)).fetchall()]

    def _one(self, sql: str, args: Iterable[Any] = ()) -> dict[str, Any] | None:
        r = self._rows(sql, args)
        return r[0] if r else None

    def event(self, level: str, source: str, message: str, data: dict | None = None,
              engagement_id: int | None = None) -> None:
        self._exec(
            "INSERT INTO events(engagement_id, ts, level, source, message, data) VALUES (?,?,?,?,?,?)",
            (engagement_id, now(), level, source, message, json.dumps(data or {}, ensure_ascii=False)),
        )

    # ------------------------------------------------------------------ engagements
    def create_engagement(self, scope) -> int:
        s = scope.summary()
        existing = self._one("SELECT id FROM engagements WHERE name=?", (scope.engagement,))
        if existing:
            self._exec(
                """UPDATE engagements SET client=?, authorized_by=?, authorization_ref=?,
                   window_start=?, window_end=?, scope_json=?, scope_path=? WHERE id=?""",
                (scope.client, scope.authorized_by, scope.authorization_ref,
                 scope.window_start.isoformat(), scope.window_end.isoformat(),
                 json.dumps(s, ensure_ascii=False), str(scope.source_path or ""), existing["id"]),
            )
            return int(existing["id"])
        cur = self._exec(
            """INSERT INTO engagements(name, client, authorized_by, authorization_ref,
                                       window_start, window_end, scope_path, scope_json, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                scope.engagement, scope.client, scope.authorized_by, scope.authorization_ref,
                scope.window_start.isoformat(), scope.window_end.isoformat(),
                str(scope.source_path or ""), json.dumps(s, ensure_ascii=False), now(),
            ),
        )
        return int(cur.lastrowid)

    def engagement(self, name: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM engagements WHERE name=?", (name,))

    def engagements(self) -> list[dict[str, Any]]:
        return self._rows("SELECT id, name, client, authorization_ref, created_at FROM engagements ORDER BY id")

    # ------------------------------------------------------------------ assets
    def add_asset(self, engagement_id: int, kind: str, value: str, meta: dict | None = None) -> None:
        self._exec(
            "INSERT OR IGNORE INTO assets(engagement_id, kind, value, meta, created_at) VALUES (?,?,?,?,?)",
            (engagement_id, kind, value, json.dumps(meta or {}, ensure_ascii=False), now()),
        )

    def assets(self, engagement_id: int, kind: str | None = None) -> list[dict[str, Any]]:
        if kind:
            return self._rows("SELECT * FROM assets WHERE engagement_id=? AND kind=?", (engagement_id, kind))
        return self._rows("SELECT * FROM assets WHERE engagement_id=?", (engagement_id,))

    # ------------------------------------------------------------------ people
    def upsert_person(self, engagement_id: int, email: str, **f: Any) -> int:
        email = email.strip().lower()
        f.pop("email", None)  # guard the IntegrityError fallback recursion below
        meta = f.pop("meta", None)
        row = self._one("SELECT id FROM people WHERE engagement_id=? AND email=?", (engagement_id, email))
        if row:
            sets, args = [], []
            for k in ("name", "title", "dept", "seniority", "source", "score"):
                if k in f and f[k] not in (None, ""):
                    sets.append(f"{k}=?")
                    args.append(f[k])
            if meta is not None:
                sets.append("meta=?")
                args.append(json.dumps(meta, ensure_ascii=False))
            if sets:
                args.append(row["id"])
                self._exec(f"UPDATE people SET {', '.join(sets)} WHERE id=?", args)
            return int(row["id"])
        try:
            cur = self._exec(
                """INSERT INTO people(engagement_id, name, email, title, dept, seniority, source, meta, score, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    engagement_id, f.get("name", ""), email, f.get("title", ""), f.get("dept", ""),
                    int(f.get("seniority", 0) or 0), f.get("source", ""),
                    json.dumps(meta or {}, ensure_ascii=False), float(f.get("score", 0.0) or 0.0), now(),
                ),
            )
            return int(cur.lastrowid)
        except sqlite3.IntegrityError:
            # Lost a race with another writer between SELECT and INSERT; update instead.
            row = self._one("SELECT id FROM people WHERE engagement_id=? AND email=?", (engagement_id, email))
            if row is None:
                raise
            return self.upsert_person(engagement_id, email, meta=meta, **f)

    def people(self, engagement_id: int, limit: int = 10000) -> list[dict[str, Any]]:
        return self._rows(
            "SELECT * FROM people WHERE engagement_id=? ORDER BY score DESC, seniority DESC LIMIT ?",
            (engagement_id, limit),
        )

    def person(self, person_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM people WHERE id=?", (person_id,))

    def person_by_email(self, engagement_id: int, email: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM people WHERE engagement_id=? AND email=?", (engagement_id, email.lower()))

    # ------------------------------------------------------------------ campaigns
    def create_campaign(self, engagement_id: int, name: str, pretext_id: str,
                        landing_base: str = "") -> int:
        row = self._one("SELECT * FROM campaigns WHERE engagement_id=? AND name=?", (engagement_id, name))
        if row:
            if (row["pretext_id"] != pretext_id or row["landing_base"] != landing_base):
                n_targets = self._one("SELECT COUNT(*) n FROM targets WHERE campaign_id=?", (row["id"],))["n"]
                if n_targets:
                    raise ValueError(
                        f"campaign '{name}' already has {n_targets} targets; changing its pretext/landing base "
                        "would misattribute existing evidence — create a new campaign name instead"
                    )
                self._exec("UPDATE campaigns SET pretext_id=?, landing_base=? WHERE id=?",
                           (pretext_id, landing_base, row["id"]))
            return int(row["id"])
        cur = self._exec(
            "INSERT INTO campaigns(engagement_id, name, pretext_id, landing_base, created_at) VALUES (?,?,?,?,?)",
            (engagement_id, name, pretext_id, landing_base, now()),
        )
        return int(cur.lastrowid)

    def campaign(self, name: str, engagement_id: int | None = None) -> dict[str, Any] | None:
        """Campaign names are only unique per engagement; scope the lookup when known."""
        if engagement_id is not None:
            return self._one("SELECT * FROM campaigns WHERE engagement_id=? AND name=?", (engagement_id, name))
        return self._one("SELECT * FROM campaigns WHERE name=? ORDER BY id DESC LIMIT 1", (name,))

    def campaigns_named(self, name: str) -> list[dict[str, Any]]:
        """All campaigns with this name across engagements (ambiguity checks)."""
        return self._rows("SELECT * FROM campaigns WHERE name=? ORDER BY id", (name,))

    def claim_campaign(self, campaign_id: int) -> bool:
        """Conditional draft/partially_sent -> sending transition. True if this caller claimed it."""
        cur = self._exec(
            "UPDATE campaigns SET status='sending' WHERE id=? AND status IN ('draft','partially_sent')",
            (campaign_id,),
        )
        return cur.rowcount == 1

    def campaigns(self, engagement_id: int) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM campaigns WHERE engagement_id=? ORDER BY id", (engagement_id,))

    def set_campaign_status(self, campaign_id: int, status: str) -> None:
        self._exec("UPDATE campaigns SET status=? WHERE id=?", (status, campaign_id))

    # ------------------------------------------------------------------ targets
    def add_target(self, campaign_id: int, person_id: int) -> str:
        tok = token()
        self._exec(
            "INSERT OR IGNORE INTO targets(campaign_id, person_id, token) VALUES (?,?,?)",
            (campaign_id, person_id, tok),
        )
        row = self._one("SELECT token FROM targets WHERE campaign_id=? AND person_id=?", (campaign_id, person_id))
        return row["token"] if row else tok

    def targets(self, campaign_id: int) -> list[dict[str, Any]]:
        return self._rows(
            """SELECT t.*, p.email, p.name, p.title, p.dept, p.seniority
               FROM targets t JOIN people p ON p.id=t.person_id
               WHERE t.campaign_id=? ORDER BY p.score DESC""",
            (campaign_id,),
        )

    def target_by_token(self, tok: str) -> dict[str, Any] | None:
        return self._one(
            """SELECT t.*, p.email, p.name, p.title, p.dept, p.seniority, c.name AS campaign_name,
                      c.landing_base, c.engagement_id
               FROM targets t JOIN people p ON p.id=t.person_id JOIN campaigns c ON c.id=t.campaign_id
               WHERE t.token=?""",
            (tok,),
        )

    _STATE_RANK = {"queued": 0, "sent": 1, "opened": 2, "clicked": 3, "credentials": 4, "mfa": 5, "token": 6}

    def mark_target(self, tok: str, field: str) -> None:
        allowed = {"sent_at", "opened_at", "clicked_at", "cred_at", "otp_at", "token_at"}
        if field not in allowed:
            raise ValueError(field)
        state = {"sent_at": "sent", "opened_at": "opened", "clicked_at": "clicked",
                 "cred_at": "credentials", "otp_at": "mfa", "token_at": "token"}[field]
        rank = self._STATE_RANK[state]
        rank_case = ("CASE state WHEN 'queued' THEN 0 WHEN 'sent' THEN 1 WHEN 'opened' THEN 2 "
                     "WHEN 'clicked' THEN 3 WHEN 'credentials' THEN 4 WHEN 'mfa' THEN 5 WHEN 'token' THEN 6 ELSE 0 END")
        self._exec(
            f"UPDATE targets SET {field}=COALESCE({field}, ?), "
            f"state=CASE WHEN {rank_case} < ? THEN ? ELSE state END WHERE token=?",
            (now(), rank, state, tok),
        )

    # ------------------------------------------------------------------ captures
    def add_capture(self, campaign_id: int, kind: str, data: dict, token_: str = "",
                    person_id: int | None = None, ip: str = "", ua: str = "") -> int:
        cur = self._exec(
            """INSERT INTO captures(campaign_id, person_id, token, kind, remote_ip, user_agent, data, ts)
               VALUES (?,?,?,?,?,?,?,?)""",
            (campaign_id, person_id, token_, kind, ip, ua,
             json.dumps(data, ensure_ascii=False), now()),
        )
        return int(cur.lastrowid)

    def captures(self, campaign_id: int | None = None) -> list[dict[str, Any]]:
        if campaign_id:
            return self._rows("SELECT * FROM captures WHERE campaign_id=? ORDER BY id", (campaign_id,))
        return self._rows("SELECT * FROM captures ORDER BY id DESC LIMIT 500")

    def capture_exists(self, campaign_id: int, token_: str, kind: str) -> bool:
        return self._one(
            "SELECT 1 one FROM captures WHERE campaign_id=? AND token=? AND kind=? LIMIT 1",
            (campaign_id, token_, kind),
        ) is not None

    def add_capture_once(self, campaign_id: int, kind: str, data: dict, token_: str = "",
                         person_id: int | None = None, ip: str = "", ua: str = "") -> bool:
        """Atomic dedupe insert for (campaign, token, kind): one capture per
        recipient transition even under concurrent hits. Returns True if inserted."""
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO captures(campaign_id, person_id, token, kind, remote_ip, user_agent, data, ts)
                   SELECT ?,?,?,?,?,?,?,?
                   WHERE NOT EXISTS (SELECT 1 FROM captures WHERE campaign_id=? AND token=? AND kind=?)""",
                (campaign_id, person_id, token_, kind, ip, ua,
                 json.dumps(data, ensure_ascii=False), now(), campaign_id, token_, kind),
            )
            self._conn.commit()
            return cur.rowcount == 1

    # ------------------------------------------------------------------ c2
    def create_session(self, engagement_id: int, key_b64: str, host_label: str = "",
                       remote_ip: str = "", ua: str = "") -> int:
        ts = now()
        cur = self._exec(
            """INSERT INTO c2_sessions(engagement_id, host_label, remote_ip, user_agent, key_b64,
                                       first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?)""",
            (engagement_id, host_label, remote_ip, ua, key_b64, ts, ts),
        )
        return int(cur.lastrowid)

    def touch_session(self, sid: int, remote_ip: str = "") -> None:
        self._exec("UPDATE c2_sessions SET last_seen=?, remote_ip=COALESCE(NULLIF(?,''), remote_ip) WHERE id=?",
                   (now(), remote_ip, sid))

    def session(self, sid: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM c2_sessions WHERE id=?", (sid,))

    def session_by_key(self, key_b64: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM c2_sessions WHERE key_b64=? ORDER BY id DESC LIMIT 1", (key_b64,))

    def set_last_seq(self, sid: int, seq: int) -> None:
        self._exec("UPDATE c2_sessions SET last_seq=? WHERE id=?", (seq, sid))

    def sessions(self, engagement_id: int | None = None) -> list[dict[str, Any]]:
        if engagement_id:
            return self._rows("SELECT * FROM c2_sessions WHERE engagement_id=? ORDER BY id", (engagement_id,))
        return self._rows("SELECT * FROM c2_sessions ORDER BY id DESC")

    def add_task(self, sid: int, cmd: str) -> int:
        cur = self._exec("INSERT INTO c2_tasks(session_id, cmd, created_at) VALUES (?,?,?)", (sid, cmd, now()))
        return int(cur.lastrowid)

    def due_tasks(self, sid: int) -> list[dict[str, Any]]:
        """Pending work plus anything dispatched but never acknowledged (10-minute retry).

        Dispatched rows with a missing/unparseable timestamp are treated as
        due — stranded work must never silently disappear.
        """
        import datetime as _dt

        from .util import parse_ts

        rows = self._rows(
            "SELECT * FROM c2_tasks WHERE session_id=? AND status IN ('pending','dispatched') ORDER BY id",
            (sid,),
        )
        cutoff = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(minutes=10)
        out = []
        for r in rows:
            if r["status"] == "pending":
                out.append(r)
                continue
            ts = parse_ts(r.get("dispatched_at"))
            if ts is None or ts < cutoff:
                out.append(r)
        return out

    def mark_dispatched(self, task_id: int) -> None:
        from .util import now as _now

        self._exec("UPDATE c2_tasks SET status='dispatched', dispatched_at=? WHERE id=?", (_now(), task_id))

    def complete_task(self, task_id: int, output: str) -> None:
        self._exec("UPDATE c2_tasks SET status='done', output=?, completed_at=? WHERE id=?",
                   (output, now(), task_id))

    def complete_task_scoped(self, task_id: int, sid: int, output: str) -> bool:
        """Complete only a task that belongs to this session and is awaiting output."""
        cur = self._exec(
            """UPDATE c2_tasks SET status='done', output=?, completed_at=?
               WHERE id=? AND session_id=? AND status='dispatched'""",
            (output, now(), task_id, sid),
        )
        return cur.rowcount == 1

    def task_status(self, task_id: int) -> dict[str, Any] | None:
        return self._one("SELECT id, session_id, status FROM c2_tasks WHERE id=?", (task_id,))

    def tasks(self, sid: int) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM c2_tasks WHERE session_id=? ORDER BY id", (sid,))

    # ------------------------------------------------------------------ oauth tokens
    _TOKEN_COLS = {"campaign_id", "person_id", "target_token", "provider", "kind", "client_id",
                   "tenant", "scopes", "status", "access_token", "refresh_token", "id_token",
                   "token_type", "expires_at", "user_code", "device_code", "verification_uri",
                   "state", "code_verifier", "redirect_uri", "meta", "last_used_at"}

    def add_token_record(self, engagement_id: int, provider: str, kind: str, **f: Any) -> int:
        cols = {k: v for k, v in f.items() if k in self._TOKEN_COLS}
        names = ["engagement_id", "provider", "kind"] + sorted(cols)
        vals = [engagement_id, provider, kind] + [
            json.dumps(cols[k], ensure_ascii=False) if k == "meta" and isinstance(cols[k], dict)
            else cols[k] for k in sorted(cols)]
        stamp = now()
        names += ["created_at", "updated_at"]
        vals += [stamp, stamp]
        cur = self._exec(
            f"INSERT INTO oauth_tokens({','.join(names)}) VALUES ({','.join('?' * len(names))})", vals)
        return int(cur.lastrowid)

    def update_token_record(self, token_id: int, **f: Any) -> None:
        cols = {k: v for k, v in f.items() if k in self._TOKEN_COLS}
        if not cols:
            return
        sets, args = [], []
        for k, v in cols.items():
            if k == "meta" and isinstance(v, dict):
                v = json.dumps(v, ensure_ascii=False)
            sets.append(f"{k}=?")
            args.append(v)
        sets.append("updated_at=?")
        args.append(now())
        args.append(token_id)
        self._exec(f"UPDATE oauth_tokens SET {', '.join(sets)} WHERE id=?", args)

    def token_record(self, token_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM oauth_tokens WHERE id=?", (token_id,))

    def tokens(self, engagement_id: int | None = None, campaign_id: int | None = None) -> list[dict[str, Any]]:
        sql, args = "SELECT * FROM oauth_tokens WHERE 1=1", []
        if engagement_id is not None:
            sql += " AND engagement_id=?"
            args.append(engagement_id)
        if campaign_id is not None:
            sql += " AND campaign_id=?"
            args.append(campaign_id)
        return self._rows(sql + " ORDER BY id", args)

    def token_by_state(self, state: str) -> dict[str, Any] | None:
        if not state:
            return None
        import datetime as _dt

        cutoff = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(hours=24)).isoformat(timespec="seconds")
        return self._one(
            "SELECT * FROM oauth_tokens WHERE state=? AND status='pending' AND created_at>=? ORDER BY id DESC LIMIT 1",
            (state, cutoff))

    def claim_token_record(self, token_id: int) -> dict[str, Any] | None:
        """Atomically pending -> redeeming. Returns the pre-claim row (state and
        verifier included) to exactly one caller; others get None."""
        with self._lock:
            _r = self._conn.execute("SELECT * FROM oauth_tokens WHERE id=?", (token_id,)).fetchone()
            row = dict(_r) if _r else None
            if not row or row.get("status") != "pending":
                return None
            cur = self._conn.execute(
                "UPDATE oauth_tokens SET status='redeeming', updated_at=? WHERE id=? AND status='pending'",
                (now(), token_id))
            self._conn.commit()
            if cur.rowcount != 1:
                return None
            return row

    def pending_token_for_person(self, person_id: int, *, campaign_id: int | None = None,
                                 target_token: str = "", kind: str = "device_pending") -> dict[str, Any] | None:
        sql = "SELECT * FROM oauth_tokens WHERE person_id=? AND status='pending' AND kind=?"
        args: list[Any] = [person_id, kind]
        if campaign_id is not None:
            sql += " AND campaign_id=?"
            args.append(campaign_id)
        if target_token:
            sql += " AND target_token=?"
            args.append(target_token)
        return self._one(sql + " ORDER BY id DESC LIMIT 1", args)

    def latest_token_for_person(self, person_id: int, provider: str | None = None) -> dict[str, Any] | None:
        sql = "SELECT * FROM oauth_tokens WHERE person_id=? AND status='complete' AND access_token!=''"
        args: list[Any] = [person_id]
        if provider:
            sql += " AND provider=?"
            args.append(provider)
        return self._one(sql + " ORDER BY id DESC LIMIT 1", args)

    # ------------------------------------------------------------------ autonomy (1.3)
    def add_autonomy_event(self, engagement_id: int, kind: str, *, thread_id: int | None = None,
                           source: str = "", channel: str = "", actor_email: str = "",
                           payload: dict | None = None) -> int:
        cur = self._exec(
            "INSERT INTO autonomy_events(engagement_id, thread_id, ts, kind, source, channel, actor_email, payload) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (engagement_id, thread_id, now(), kind, source, channel, actor_email,
             json.dumps(payload or {}, ensure_ascii=False)))
        return int(cur.lastrowid)

    def autonomy_events(self, engagement_id: int, *, thread_id: int | None = None,
                        since: str = "", limit: int = 500) -> list[dict[str, Any]]:
        sql = "SELECT * FROM autonomy_events WHERE engagement_id=?"
        args: list[Any] = [engagement_id]
        if thread_id is not None:
            sql += " AND thread_id=?"
            args.append(thread_id)
        if since:
            sql += " AND ts>=?"
            args.append(since)
        return self._rows(sql + " ORDER BY id DESC LIMIT ?", args + [limit])

    def add_thread(self, engagement_id: int, person_id: int, objective: str, *,
                   campaign_id: int | None = None, channel_seq: str = "", persona: dict | None = None,
                   plan: dict | None = None) -> int:
        stamp = now()
        cur = self._exec(
            "INSERT INTO autonomy_threads(engagement_id, campaign_id, person_id, objective, channel_seq, "
            "persona, plan, compliance, skepticism, critic_blocks, state_history, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,0.0,0.0,0,'[]',?,?)",
            (engagement_id, campaign_id, person_id, objective, channel_seq,
             json.dumps(persona or {}, ensure_ascii=False), json.dumps(plan or {}, ensure_ascii=False),
             stamp, stamp))
        return int(cur.lastrowid)

    def thread(self, thread_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM autonomy_threads WHERE id=?", (thread_id,))

    def threads(self, engagement_id: int, *, status: str = "") -> list[dict[str, Any]]:
        sql = "SELECT * FROM autonomy_threads WHERE engagement_id=?"
        args: list[Any] = [engagement_id]
        if status:
            sql += " AND status=?"
            args.append(status)
        return self._rows(sql + " ORDER BY id", args)

    _THREAD_COLS = {"campaign_id", "state", "status", "persona", "plan", "compliance",
                    "skepticism", "critic_blocks", "state_history"}

    def update_thread(self, thread_id: int, **f: Any) -> None:
        cols = {k: v for k, v in f.items() if k in self._THREAD_COLS}
        if not cols:
            return
        sets, args = [], []
        for k, v in cols.items():
            if k in ("persona", "plan", "state_history") and isinstance(v, (dict, list)):
                v = json.dumps(v, ensure_ascii=False)
            sets.append(f"{k}=?")
            args.append(v)
        sets.append("updated_at=?")
        args.append(now())
        args.append(thread_id)
        self._exec(f"UPDATE autonomy_threads SET {', '.join(sets)} WHERE id=?", args)

    def add_fact(self, thread_id: int, engagement_id: int, key: str, value: str,
                 source: str = "") -> tuple[int, bool]:
        """Returns (fact_id, conflict) — conflict when the key already holds a different value."""
        existing = self._one(
            "SELECT id, value FROM autonomy_facts WHERE thread_id=? AND key=?", (thread_id, key))
        if existing:
            return int(existing["id"]), str(existing["value"]) != str(value)
        cur = self._exec(
            "INSERT INTO autonomy_facts(thread_id, engagement_id, key, value, source, created_at) VALUES (?,?,?,?,?,?)",
            (thread_id, engagement_id, key, str(value), source, now()))
        return int(cur.lastrowid), False

    def facts(self, thread_id: int) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM autonomy_facts WHERE thread_id=? ORDER BY id", (thread_id,))

    def add_touch(self, thread_id: int, engagement_id: int, *, step: str, state: str, channel: str,
                  direction: str = "out", subject: str = "", body: str = "",
                  scheduled_at: str | None = None) -> int:
        cur = self._exec(
            "INSERT INTO autonomy_touches(thread_id, engagement_id, step, state, channel, direction, subject, body, "
            "status, scheduled_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (thread_id, engagement_id, step, state, channel, direction, subject, body,
             "scheduled", scheduled_at, now()))
        return int(cur.lastrowid)

    def touches(self, thread_id: int) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM autonomy_touches WHERE thread_id=? ORDER BY id", (thread_id,))

    def due_touches(self, engagement_id: int, at: str) -> list[dict[str, Any]]:
        return self._rows(
            "SELECT * FROM autonomy_touches WHERE engagement_id=? AND status='scheduled' "
            "AND (scheduled_at IS NULL OR scheduled_at<=?) ORDER BY scheduled_at, id", (engagement_id, at))

    def update_touch(self, touch_id: int, **f: Any) -> None:
        allowed = {"status", "subject", "body", "scheduled_at", "sent_at", "detail"}
        cols = {k: v for k, v in f.items() if k in allowed}
        if not cols:
            return
        sets = [f"{k}=?" for k in cols]
        args = list(cols.values()) + [touch_id]
        self._exec(f"UPDATE autonomy_touches SET {', '.join(sets)} WHERE id=?", args)

    # ------------------------------------------------------------------ reporting
    def campaign_metrics(self, campaign_id: int) -> dict[str, Any]:
        c = self._one("SELECT * FROM campaigns WHERE id=?", (campaign_id,))
        if not c:
            raise KeyError(campaign_id)
        t = self._rows(
            """SELECT COUNT(*) n,
                      SUM(sent_at IS NOT NULL) sent,
                      SUM(opened_at IS NOT NULL) opened,
                      SUM(clicked_at IS NOT NULL) clicked,
                      SUM(cred_at IS NOT NULL) creds,
                      SUM(otp_at IS NOT NULL) mfa
               FROM targets WHERE campaign_id=?""",
            (campaign_id,),
        )[0]
        caps = self._rows(
            "SELECT kind, COUNT(*) n FROM captures WHERE campaign_id=? GROUP BY kind", (campaign_id,)
        )
        return {"campaign": c, "targets": t, "captures": {r["kind"]: r["n"] for r in caps}}
