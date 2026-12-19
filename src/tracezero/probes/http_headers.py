"""HTTP header fingerprint probe.

Every HTTP request leaks an *ordering* and *content* fingerprint of your
headers. Chrome, Firefox, Tor Browser, and curl each produce distinct
signatures that anti-bot systems match against to identify your client even
when the IP changes.

We send a request to an echo service, then hash the tuple
    (ordered_header_names, user_agent_family, accept_language_pattern)
This produces a stable identifier across sessions unless the user actively
randomises it.

Two echo services are tried in order: anyone can be slow or rate-limited, and
a single timeout used to fail the whole probe. Both services report headers in
their original order; names are normalised to Title-Case so the fingerprint
does not depend on which service answered.
"""

from __future__ import annotations

from tracezero.models import ProbeResult
from tracezero.probes.base import BaseProbe, ProbeContext

# tls.peet.ws answers fast and is the project's natural home; httpbin.org is
# the conventional fallback.
ENDPOINTS = (
    "https://tls.peet.ws/api/all",
    "https://httpbin.org/headers",
)
REQUEST_TIMEOUT = 10.0


def _canonical_name(name: str) -> str:
    return "-".join(part.capitalize() for part in name.strip().split("-"))


def _from_pairs(pairs: list[str]) -> dict[str, str]:
    """Parse ["Name: value", ...] into an ordered dict, skipping HTTP/2 pseudo-headers."""
    headers: dict[str, str] = {}
    for entry in pairs:
        if not isinstance(entry, str) or entry.startswith(":"):
            continue
        name, sep, value = entry.partition(":")
        if not sep or not name.strip():
            continue
        headers[_canonical_name(name)] = value.strip()
    return headers


def extract_headers(payload: object) -> dict[str, str]:
    """Return ordered, Title-Cased headers from a tls.peet.ws or httpbin payload."""
    if not isinstance(payload, dict):
        return {}

    # httpbin.org/headers -> {"headers": {"User-Agent": ...}}
    direct = payload.get("headers")
    if isinstance(direct, dict):
        return {_canonical_name(str(k)): str(v) for k, v in direct.items()}

    # tls.peet.ws over HTTP/1.1 -> {"http1": {"headers": ["Host: ...", ...]}}
    http1 = payload.get("http1")
    if isinstance(http1, dict) and isinstance(http1.get("headers"), list):
        headers = _from_pairs(http1["headers"])
        if headers:
            return headers

    # tls.peet.ws over HTTP/2 -> {"http2": {"sent_frames": [{"frame_type": "HEADERS", ...}]}}
    http2 = payload.get("http2")
    frames = http2.get("sent_frames") if isinstance(http2, dict) else None
    for frame in frames if isinstance(frames, list) else []:
        if not isinstance(frame, dict) or frame.get("frame_type") != "HEADERS":
            continue
        headers = _from_pairs(frame.get("headers", []))
        if headers:
            return headers

    return {}


class HttpHeadersProbe(BaseProbe):
    name = "http_headers"
    version = "1"
    description = "Audits HTTP header order + values for fingerprintable patterns."
    endpoints = ENDPOINTS

    async def _fetch(self, ctx: ProbeContext) -> tuple[str, dict[str, str]]:
        failures: list[str] = []
        for url in ENDPOINTS:
            try:
                response = await ctx.http.get(url, timeout=REQUEST_TIMEOUT)
                response.raise_for_status()
                headers = extract_headers(response.json())
            except Exception as exc:  # noqa: BLE001 - try the next echo service
                failures.append(f"{url}: {type(exc).__name__}")
                continue
            if headers:
                return url, headers
            failures.append(f"{url}: no headers in response")
        raise RuntimeError("no header echo endpoint answered (" + "; ".join(failures) + ")")

    async def run(self, ctx: ProbeContext) -> ProbeResult:
        source, headers = await self._fetch(ctx)

        ordered = list(headers.keys())
        ua = headers.get("User-Agent", "")
        accept_lang = headers.get("Accept-Language", "")

        # Guess browser family from UA
        family = "unknown"
        for marker in ("Firefox", "Chrome", "Safari", "Edg", "curl", "python-httpx"):
            if marker.lower() in ua.lower():
                family = marker.lower()
                break

        # Signals of misconfiguration:
        issues: list[str] = []
        if family == "unknown":
            issues.append("unrecognised User-Agent")
        if "python-httpx" in ua.lower():
            issues.append("TraceZero's own HTTP client is visible — configure a real UA")
        if not accept_lang:
            issues.append("missing Accept-Language")

        stable = f"{family}|{'|'.join(ordered)}|{accept_lang}"
        severity = "medium" if issues else "info"
        summary = f"HTTP headers look like '{family}'" + (
            "  issues: " + "; ".join(issues) if issues else ""
        )

        return self.make_result(
            summary=summary,
            severity=severity,
            features={
                "family": family,
                "user_agent": ua,
                "header_order": ordered,
                "accept_language": accept_lang,
                "issues": issues,
                "source": source,
            },
            stable_key=stable,
            evidence={"source": source, "raw": headers},
        )
