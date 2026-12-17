"""Pydantic models shared across probes, correlator, and reporters."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

Severity = Literal["info", "low", "medium", "high", "critical"]


def _now() -> datetime:
    return datetime.now(UTC)


def stable_hash(value: Any) -> str:
    """Deterministic short hash of any JSON-serialisable value."""
    import json

    blob = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(blob).hexdigest()[:16]


class ProbeResult(BaseModel):
    """The output of a single probe run.

    `hash` is the stable identifier used by the correlator for cross-session
    matching. Two sessions that share a `hash` for a vector are considered
    linkable *on that vector*.
    """

    name: str
    version: str = "1"
    ok: bool = True
    severity: Severity = "info"
    summary: str = ""
    hash: str | None = None
    features: dict[str, Any] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    duration_ms: int = 0
    timestamp: datetime = Field(default_factory=_now)

    @field_validator("hash")
    @classmethod
    def _short(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return v[:64]


class Session(BaseModel):
    """A full scan: identity of the run + all probe results."""

    session_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    started_at: datetime = Field(default_factory=_now)
    finished_at: datetime | None = None
    profile: str = "default"
    exit_ip: str | None = None
    exit_asn: int | None = None
    country: str | None = None
    via_proxy: str | None = None
    results: list[ProbeResult] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)

    def by_name(self, name: str) -> ProbeResult | None:
        return next((r for r in self.results if r.name == name), None)


class LinkPair(BaseModel):
    """A linkability finding between two sessions."""

    a: str
    b: str
    score: float  # 0.0 - 1.0
    shared_vectors: list[str] = Field(default_factory=list)
    notes: str = ""


class DriftReport(BaseModel):
    """Summary of posture changes since the previous scan."""

    baseline: str
    current: str
    changed_vectors: list[str] = Field(default_factory=list)
    new_leaks: list[ProbeResult] = Field(default_factory=list)
    resolved_leaks: list[str] = Field(default_factory=list)
    linkability_to_baseline: float = 0.0
