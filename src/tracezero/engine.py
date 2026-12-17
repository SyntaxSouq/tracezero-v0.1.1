"""Scan engine — orchestrates probes concurrently and builds a Session."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import httpx

from tracezero.config import Profile
from tracezero.integrations import shadowshift
from tracezero.models import Session
from tracezero.probes import ALL_PROBES, PROBE_INDEX, ProbeContext


def _build_client(profile: Profile) -> httpx.AsyncClient:
    proxy = profile.proxy.url or None
    kwargs = {
        "timeout": httpx.Timeout(15.0, connect=8.0),
        "follow_redirects": True,
        "headers": {"User-Agent": profile.options.get("user_agent", "TraceZero/0.1")},
    }
    if proxy:
        # httpx >=0.28 uses `proxy=`; older uses `proxies=`. Support both.
        try:
            return httpx.AsyncClient(proxy=proxy, **kwargs)
        except TypeError:
            return httpx.AsyncClient(proxies=proxy, **kwargs)
    return httpx.AsyncClient(**kwargs)


async def run_scan(
    profile: Profile,
    only: list[str] | None = None,
    rotate_before: bool = False,
    rotate_after_each: bool = False,
    verbose_cb=None,
) -> Session:
    """Execute the selected probes concurrently and return a `Session`."""
    chosen = (
        [PROBE_INDEX[n] for n in (only or profile.probes or [])]
        if (only or profile.probes)
        else list(ALL_PROBES)
    )
    if not chosen:
        chosen = list(ALL_PROBES)

    session = Session(profile=profile.name)

    if rotate_before:
        outcome = shadowshift.rotate_once()
        if verbose_cb:
            verbose_cb(
                f"[rotate-before] {outcome.method}: rotated={outcome.rotated} {outcome.detail}"
            )

    async with _build_client(profile) as client:
        ctx = ProbeContext(http=client, profile=profile, options=dict(profile.options))

        async def _run(probe):
            r = await probe.safe_run(ctx)
            if verbose_cb:
                tick = "✓" if r.ok else "!"
                verbose_cb(f"  {tick} {r.name:<18} {r.severity:<8} {r.summary[:80]}")
            return r

        # Rotate-after-each is a debug mode; sequential execution keeps it deterministic.
        if rotate_after_each:
            for p in chosen:
                session.results.append(await _run(p))
                shadowshift.rotate_once()
        else:
            session.results.extend(await asyncio.gather(*[_run(p) for p in chosen]))

    # Stamp session-level metadata from the ip_geo result if present.
    ipr = session.by_name("ip_geo")
    if ipr and ipr.features:
        session.exit_ip = ipr.features.get("ip")
        session.country = ipr.features.get("country")
        asn = ipr.features.get("asn")
        try:
            session.exit_asn = int(str(asn).lstrip("AS")) if asn else None
        except (TypeError, ValueError):
            session.exit_asn = None
    if profile.proxy.url:
        session.via_proxy = profile.proxy.url

    session.finished_at = datetime.now(UTC)
    return session


def list_outbound_endpoints(profile: Profile, only: list[str] | None = None) -> list[str]:
    """Return every URL TraceZero will contact for the chosen probe set."""
    chosen = (
        [PROBE_INDEX[n] for n in (only or profile.probes or [])]
        if (only or profile.probes)
        else list(ALL_PROBES)
    )
    urls: set[str] = set()
    for p in chosen:
        urls.update(p.endpoints)
    return sorted(urls)
