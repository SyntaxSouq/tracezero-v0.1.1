"""HTTP header fingerprint probe.

Every HTTP request leaks an *ordering* and *content* fingerprint of your
headers. Chrome, Firefox, Tor Browser, and curl each produce distinct
signatures that anti-bot systems match against to identify your client even
when the IP changes.

We send a request to an echo service, then hash the tuple
    (ordered_header_names, user_agent_family, accept_language_pattern)
This produces a stable identifier across sessions unless the user actively
randomises it.
"""

from __future__ import annotations

from tracezero.models import ProbeResult
from tracezero.probes.base import BaseProbe, ProbeContext

ENDPOINTS = (
    "https://tls.peet.ws/api/all",
    "https://httpbin.org/headers",  # lightweight fallback
)


class HttpHeadersProbe(BaseProbe):
    name = "http_headers"
    version = "1"
    description = "Audits HTTP header order + values for fingerprintable patterns."
    endpoints = ENDPOINTS

    async def run(self, ctx: ProbeContext) -> ProbeResult:
        r = await ctx.http.get("https://httpbin.org/headers", timeout=10.0)
        r.raise_for_status()
        payload = r.json()
        headers = payload.get("headers", {}) if isinstance(payload, dict) else {}

        # Order is preserved by httpbin's underlying parser for most cases.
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
            },
            stable_key=stable,
            evidence={"raw": headers},
        )
