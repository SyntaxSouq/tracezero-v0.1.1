"""TLS fingerprint (JA3 / JA4) probe.

Uses the free tls.peet.ws echo service (open source, self-hostable) to reflect
back the JA3/JA4 hash the server observes for our ClientHello. If two sessions
share a JA3 hash across different exit IPs, an adversary observing the target
server can trivially link them.

Alternative: host your own copy of tls.peet.ws or `amin/tlsdump` and set
`options.tls_endpoint` in the profile.
"""

from __future__ import annotations

from tracezero.models import ProbeResult
from tracezero.probes.base import BaseProbe, ProbeContext

DEFAULT_ENDPOINT = "https://tls.peet.ws/api/all"


class TlsFingerprintProbe(BaseProbe):
    name = "tls_fingerprint"
    version = "1"
    description = "Captures JA3/JA4 hash observed by a TLS server; stable across IP rotation."
    endpoints = (DEFAULT_ENDPOINT,)

    async def run(self, ctx: ProbeContext) -> ProbeResult:
        endpoint = ctx.options.get("tls_endpoint", DEFAULT_ENDPOINT)
        r = await ctx.http.get(endpoint, timeout=12.0)
        r.raise_for_status()
        data = r.json()

        tls_block = data.get("tls", {}) if isinstance(data, dict) else {}
        ja3 = tls_block.get("ja3_hash") or (data.get("tls_client", {}) or {}).get("ja3", "")
        ja4 = tls_block.get("ja4") or (data.get("tls_client", {}) or {}).get("ja4", "")
        peet = data.get("peetprint") if isinstance(data, dict) else None
        http2_fp = data.get("http2", {}).get("fingerprint") if isinstance(data, dict) else None
        user_agent = data.get("user_agent", "") if isinstance(data, dict) else ""
        ip = data.get("ip", "") if isinstance(data, dict) else ""

        if not ja3 and not ja4:
            return self.make_result(
                summary="tls.peet.ws did not return a JA3/JA4 hash",
                severity="medium",
                features={"raw_keys": list(data.keys()) if isinstance(data, dict) else None},
                evidence=data if isinstance(data, dict) else {},
            )

        # The JA3 hash IS the stable identifier — use it directly as the vector hash.
        stable = ja3 or ja4

        summary = f"JA3={ja3[:16]}…  JA4={ja4 or 'n/a'}  (from {ip})"
        return self.make_result(
            summary=summary,
            severity="low" if ja3 else "info",
            features={
                "ja3": ja3,
                "ja4": ja4,
                "peetprint": peet,
                "http2_fingerprint": http2_fp,
                "observed_ip": ip,
                "observed_ua": user_agent,
            },
            stable_key=stable,
        )
