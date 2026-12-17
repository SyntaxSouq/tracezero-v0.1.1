"""Correlator — TraceZero's unique differentiator.

Given a set of sessions (either the current scan vs. stored history, or two
arbitrary sessions), compute a **linkability score** in [0, 1] reflecting how
identifiable two appearances are to a passive observer.

Simple v1 algorithm:
  1. For every vector, check if the two sessions share the same hash.
  2. Weight vectors by their *informativeness* (JA3, canvas, headers are
     strong; IP, city are weak because they naturally rotate).
  3. Score = sum(matched_weight) / sum(total_weight).

Weights are tunable via `profile.thresholds.vector_weights`.
"""

from __future__ import annotations

from tracezero.models import DriftReport, LinkPair, ProbeResult, Session

# Higher weight = stronger identifier. 1.0 = decisive, 0.1 = weak signal.
DEFAULT_WEIGHTS: dict[str, float] = {
    "tls_fingerprint": 1.0,  # JA3 is very hard to randomise
    "http_headers": 0.7,
    "canvas": 1.0,
    "audio": 0.9,
    "webgl": 0.9,
    "webrtc": 0.8,
    "dns_leak": 0.5,
    "ipv6_leak": 0.6,
    "ip_geo": 0.2,  # ASN alone is a weak signal
}


def linkability(
    a: Session,
    b: Session,
    weights: dict[str, float] | None = None,
) -> LinkPair:
    w = weights or DEFAULT_WEIGHTS
    matched_weight = 0.0
    total_weight = 0.0
    matched_vectors: list[str] = []

    names = {r.name for r in a.results} | {r.name for r in b.results}
    for name in names:
        weight = w.get(name, 0.5)
        total_weight += weight
        ra = a.by_name(name)
        rb = b.by_name(name)
        if ra and rb and ra.hash and rb.hash and ra.hash == rb.hash:
            matched_weight += weight
            matched_vectors.append(name)

    score = matched_weight / total_weight if total_weight else 0.0
    return LinkPair(
        a=a.session_id,
        b=b.session_id,
        score=round(score, 4),
        shared_vectors=sorted(matched_vectors),
        notes=f"{len(matched_vectors)}/{len(names)} vectors identical",
    )


def drift(
    baseline: Session,
    current: Session,
    weights: dict[str, float] | None = None,
) -> DriftReport:
    """Report which probe outputs changed between two sessions."""
    pair = linkability(baseline, current, weights=weights)
    changed: list[str] = []
    new_leaks: list[ProbeResult] = []
    resolved: list[str] = []

    for name in {r.name for r in baseline.results} | {r.name for r in current.results}:
        ra = baseline.by_name(name)
        rb = current.by_name(name)
        if (ra and ra.hash) != (rb and rb.hash):
            changed.append(name)
        if (
            rb
            and rb.severity in ("medium", "high", "critical")
            and (not ra or ra.severity == "info")
        ):
            new_leaks.append(rb)
        if (
            ra
            and ra.severity in ("medium", "high", "critical")
            and (not rb or rb.severity == "info")
        ):
            resolved.append(name)

    return DriftReport(
        baseline=baseline.session_id,
        current=current.session_id,
        changed_vectors=sorted(changed),
        new_leaks=new_leaks,
        resolved_leaks=resolved,
        linkability_to_baseline=pair.score,
    )


def correlate_with_history(
    session: Session,
    history: list[Session],
    weights: dict[str, float] | None = None,
    threshold: float = 0.4,
) -> list[LinkPair]:
    """Return every prior session that looks linkable to this one."""
    pairs: list[LinkPair] = []
    for prior in history:
        if prior.session_id == session.session_id:
            continue
        pair = linkability(session, prior, weights=weights)
        if pair.score >= threshold:
            pairs.append(pair)
    return sorted(pairs, key=lambda p: -p.score)
