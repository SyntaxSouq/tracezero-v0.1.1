"""IPv6 side-channel probe.

Many VPN/Tor setups tunnel IPv4 only. If the host still has a routable IPv6
address, HTTP requests may escape over v6 in clear of the tunnel — exposing
the real ISP-allocated prefix.

We compare the IPv4 exit (from `ip_geo`) with a query to an IPv6-only
endpoint. If we get an IPv6 response *and* the tunnel is supposed to be v4-only,
that's a leak.
"""

from __future__ import annotations

from tracezero.models import ProbeResult
from tracezero.probes.base import BaseProbe, ProbeContext

ENDPOINTS = (
    "https://api6.ipify.org/?format=json",
    "https://ipinfo.io/json",  # also returns `ip` field; some resolvers return AAAA
)


class Ipv6LeakProbe(BaseProbe):
    name = "ipv6_leak"
    version = "1"
    description = "Detects a routable IPv6 address that bypasses the v4-only tunnel."
    endpoints = ENDPOINTS

    async def run(self, ctx: ProbeContext) -> ProbeResult:
        v6 = None
        try:
            r = await ctx.http.get(ENDPOINTS[0], timeout=6.0)
            if r.status_code == 200:
                v6 = (r.json() or {}).get("ip")
        except Exception:  # noqa: BLE001 - absent v6 route is a normal, good outcome
            v6 = None

        expect_tunnel_v6 = bool(ctx.options.get("expect_ipv6", False))
        leaked = bool(v6) and not expect_tunnel_v6

        # Stable hash = the /64 network portion (real identifier that persists across DHCPv6 changes)
        stable = ""
        if v6:
            parts = v6.split(":")
            stable = ":".join(parts[:4])

        severity = "high" if leaked else "info"
        summary = (f"IPv6: {v6}" if v6 else "No routable IPv6 detected") + (
            "  LEAKED outside tunnel" if leaked else ""
        )

        return self.make_result(
            summary=summary,
            severity=severity,
            features={
                "ipv6": v6,
                "leaked": leaked,
                "expect_ipv6": expect_tunnel_v6,
            },
            stable_key=stable or "no-ipv6",
        )
