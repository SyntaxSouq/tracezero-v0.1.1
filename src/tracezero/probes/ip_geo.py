"""Public IP + geolocation probe.

Uses two independent echo services so a *disagreement* between them hints at
split-tunnel routing (a common VPN failure mode). The stable hash is the
ASN + country tuple — not the raw IP — so we detect "same exit infrastructure"
across rotations, without locking onto per-session exit IPs.
"""

from __future__ import annotations

from tracezero.models import ProbeResult
from tracezero.probes.base import BaseProbe, ProbeContext

ENDPOINTS = (
    "https://ipinfo.io/json",
    "https://api.ip.sb/geoip",
)


class IpGeoProbe(BaseProbe):
    name = "ip_geo"
    version = "1"
    description = "Exit IP, ASN and country via two independent echo services."
    endpoints = ENDPOINTS

    async def run(self, ctx: ProbeContext) -> ProbeResult:
        async def _fetch(url: str) -> dict:
            r = await ctx.http.get(url, timeout=10.0)
            r.raise_for_status()
            return r.json()

        a = await _fetch(ENDPOINTS[0])
        b = await _fetch(ENDPOINTS[1])

        ip_a = a.get("ip")
        ip_b = b.get("ip")
        mismatch = bool(ip_a and ip_b and ip_a != ip_b)

        asn_a = a.get("org", "").split(";")[0].split()[-1] if a.get("org") else None
        asn_b = str(b.get("asn") or b.get("organization") or "")
        country_a = a.get("country")
        country_b = b.get("country_code") or b.get("country")

        # Stable identifier = ASN + country, *not* the raw IP.
        stable = f"{asn_a or asn_b}|{country_a or country_b}"
        severity = "high" if mismatch else "info"
        summary = f"Exit {ip_a} (ASN {asn_a or asn_b}, {country_a or country_b})" + (
            "  [MISMATCH across echo services]" if mismatch else ""
        )
        return self.make_result(
            summary=summary,
            severity=severity,
            features={
                "ip": ip_a or ip_b,
                "asn": asn_a or asn_b,
                "country": country_a or country_b,
                "org": a.get("org"),
                "city": a.get("city"),
                "mismatch": mismatch,
            },
            stable_key=stable,
            evidence={"ipinfo": a, "ip_sb": b},
        )
