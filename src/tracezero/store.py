"""DuckDB persistence for scan history.

Keeps a compact relational representation (fast correlation queries) plus the
raw JSON blob per session (auditability).
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

import duckdb

from tracezero.config import data_home
from tracezero.models import ProbeResult, Session

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id  VARCHAR PRIMARY KEY,
    started_at  TIMESTAMP,
    finished_at TIMESTAMP,
    profile     VARCHAR,
    exit_ip     VARCHAR,
    exit_asn    INTEGER,
    country     VARCHAR,
    via_proxy   VARCHAR,
    tags        VARCHAR,   -- JSON list
    raw         VARCHAR    -- full Session dump
);

CREATE TABLE IF NOT EXISTS fingerprints (
    session_id VARCHAR,
    vector     VARCHAR,
    hash       VARCHAR,
    severity   VARCHAR,
    features   VARCHAR,   -- JSON
    PRIMARY KEY (session_id, vector)
);

CREATE INDEX IF NOT EXISTS fp_hash_idx ON fingerprints(hash);
CREATE INDEX IF NOT EXISTS fp_vector_idx ON fingerprints(vector);
"""


class Store:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or (data_home() / "history.duckdb")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = duckdb.connect(str(self.path))
        self.db.execute(_SCHEMA)

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # --- write -----------------------------------------------------------

    def save_session(self, session: Session) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                session.session_id,
                session.started_at,
                session.finished_at,
                session.profile,
                session.exit_ip,
                session.exit_asn,
                session.country,
                session.via_proxy,
                json.dumps(session.tags),
                session.model_dump_json(),
            ],
        )
        for r in session.results:
            self.db.execute(
                "INSERT OR REPLACE INTO fingerprints VALUES (?, ?, ?, ?, ?)",
                [
                    session.session_id,
                    r.name,
                    r.hash or "",
                    r.severity,
                    json.dumps(r.features, default=str),
                ],
            )

    # --- read ------------------------------------------------------------

    def list_sessions(self, profile: str | None = None, limit: int = 100) -> list[Session]:
        q = "SELECT raw FROM sessions"
        args: list[object] = []
        if profile:
            q += " WHERE profile = ?"
            args.append(profile)
        q += " ORDER BY started_at DESC LIMIT ?"
        args.append(limit)
        rows = self.db.execute(q, args).fetchall()
        return [Session.model_validate_json(r[0]) for r in rows]

    def latest(self, profile: str | None = None) -> Session | None:
        rows = self.list_sessions(profile=profile, limit=1)
        return rows[0] if rows else None

    def hashes_by_vector(self) -> dict[str, dict[str, list[str]]]:
        """Return {vector: {hash: [session_id, ...]}} for correlation."""
        out: dict[str, dict[str, list[str]]] = {}
        for sid, vector, h in self.db.execute(
            "SELECT session_id, vector, hash FROM fingerprints WHERE hash <> ''"
        ).fetchall():
            out.setdefault(vector, {}).setdefault(h, []).append(sid)
        return out

    def shared_hashes(
        self, session: Session, exclude_self: bool = True
    ) -> Iterable[tuple[str, str, list[str]]]:
        """Yield (vector, hash, [prior session_ids]) that overlap with the given session."""
        me = session.session_id
        for r in session.results:
            if not r.hash:
                continue
            rows = self.db.execute(
                "SELECT session_id FROM fingerprints WHERE vector = ? AND hash = ?",
                [r.name, r.hash],
            ).fetchall()
            others = [x[0] for x in rows if not (exclude_self and x[0] == me)]
            if others:
                yield r.name, r.hash, others

    # --- admin -----------------------------------------------------------

    def count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]

    def wipe(self) -> None:
        self.db.execute("DELETE FROM fingerprints")
        self.db.execute("DELETE FROM sessions")


def _dump(obj: ProbeResult | Session) -> str:
    return obj.model_dump_json()
