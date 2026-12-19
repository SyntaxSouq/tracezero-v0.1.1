"""JSON reporter — the default output format.

Structured so other tools can consume it (Grafana, jq, CI pipelines)."""

from __future__ import annotations

import json
from pathlib import Path

from tracezero import __version__
from tracezero.models import DriftReport, LinkPair, Session


def to_json(
    session: Session,
    links: list[LinkPair] | None = None,
    drift_report: DriftReport | None = None,
) -> dict:
    payload = {
        "tool": "tracezero",
        "version": __version__,
        "session": json.loads(session.model_dump_json()),
        "linkability": [json.loads(p.model_dump_json()) for p in (links or [])],
        "drift": json.loads(drift_report.model_dump_json()) if drift_report else None,
    }
    return payload


def write(session: Session, path: Path, **kwargs) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(to_json(session, **kwargs), indent=2, default=str))
    return path
