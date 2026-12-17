"""Smoke tests — no network calls.

These verify the wiring: CLI entrypoint loads, profiles parse, models serialise,
correlator computes sensible scores, and the store round-trips sessions.
Real probe behaviour is exercised by integration tests behind a marker.
"""

from __future__ import annotations

import subprocess
import sys


def test_import_and_version() -> None:
    import tracezero

    assert tracezero.__version__ == "0.1.1"


def test_cli_help() -> None:
    r = subprocess.run(
        [sys.executable, "-m", "tracezero", "--help"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r.returncode == 0, r.stderr
    for word in ("scan", "compare", "list", "doctor"):
        assert word in r.stdout


def test_profiles_load() -> None:
    from tracezero.config import Profile

    default = Profile.load("default")
    tor = Profile.load("tor")
    assert default.name == "default"
    assert tor.proxy.url and "socks5" in tor.proxy.url
    assert "tls_fingerprint" in default.probes


def test_correlator_matches_identical_vectors() -> None:
    from tracezero.correlator import linkability
    from tracezero.models import ProbeResult, Session

    a = Session(profile="t", results=[ProbeResult(name="tls_fingerprint", hash="aaa")])
    b = Session(profile="t", results=[ProbeResult(name="tls_fingerprint", hash="aaa")])
    pair = linkability(a, b)
    assert pair.score == 1.0
    assert pair.shared_vectors == ["tls_fingerprint"]


def test_correlator_scores_zero_for_disjoint() -> None:
    from tracezero.correlator import linkability
    from tracezero.models import ProbeResult, Session

    a = Session(profile="t", results=[ProbeResult(name="tls_fingerprint", hash="aaa")])
    b = Session(profile="t", results=[ProbeResult(name="tls_fingerprint", hash="bbb")])
    assert linkability(a, b).score == 0.0


def test_store_roundtrip(tmp_path) -> None:
    from tracezero.models import ProbeResult, Session
    from tracezero.store import Store

    db = tmp_path / "hist.duckdb"
    session = Session(
        profile="default",
        exit_ip="1.2.3.4",
        results=[ProbeResult(name="ip_geo", hash="xyz123")],
    )
    with Store(path=db) as store:
        store.save_session(session)
        again = store.latest(profile="default")
        assert again is not None
        assert again.session_id == session.session_id
        assert again.results[0].hash == "xyz123"
