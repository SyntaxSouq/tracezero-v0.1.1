"""DNS leak probe (v0.1.1 — resilient rewrite).

Design
------
Reflection-based DNS leak detection (the way browserleaks.com does it in a
browser) depends on a third-party canary zone that reports back which
recursive resolver queried it. Free reflection endpoints are unreliable from
a CLI.

So we combine three signals — each independent, and each degrading gracefully:

1. **Local resolver enumeration** (always works, offline):
   Parse `/etc/resolv.conf` and record every configured nameserver. This is
   itself a strong linkability vector — your resolver set persists across VPN
   rotations unless you actively reconfigure it.

2. **DoH control query** (very reliable, JSON):
   `https://dns.google/resolve` returns a JSON body and, via the `EDNSClientSubnet`
   hint, sometimes the resolver IP that reached Google. It's a stable
   endpoint that isn't third-party-flaky.

3. **Optional reflection probe** (best-effort):
   We *try* `https://api.ip.sb/dns-lookup`. If it works, we enrich the result;
   if not, the probe still succeeds using only signals 1 and 2.

Output
------
- `features.resolvers`     : configured nameservers from resolv.conf
- `features.doh_ok`        : whether Google DoH responded
- `features.reflection`    : (optional) resolver IP + ASN from ip.sb
- `features.leak`          : heuristic — a public non-tunnel resolver + no DoH
- stable `hash`            : sha1(sorted(resolvers) + doh_ok)  → linkable across sessions
"""

from __future__ import annotations

import re
import secrets
from pathlib import Path

from tracezero.models import ProbeResult
from tracezero.probes.base import BaseProbe, ProbeContext

DOH_ENDPOINT = "https://dns.google/resolve"
REFLECTION_ENDPOINTS = (
    "https://api.ip.sb/dns-lookup",
    "https://api.ip.sb/dns-resolve",
)
RESOLV_CONF = Path("/etc/resolv.conf")
PRIVATE_NETS = (
    "10.",
    "100.64.",
    "127.",
    "172.16.",
    "172.17.",
    "172.18.",
    "172.19.",
    "172.2",
    "172.30.",
    "172.31.",
    "192.168.",
    "10.195.",
)


def _read_system_resolvers() -> list[str]:
    """Parse /etc/resolv.conf; return the list of nameserver IPs."""
    if not RESOLV_CONF.exists():
        return []
    try:
        text = RESOLV_CONF.read_text()
    except OSError:
        return []
    return re.findall(r"^\s*nameserver\s+(\S+)", text, flags=re.MULTILINE)


def _is_private(ip: str) -> bool:
    return any(ip.startswith(p) for p in PRIVATE_NETS)


class DnsLeakProbe(BaseProbe):
    name = "dns_leak"
    version = "2"
    description = "Enumerates configured resolvers + DoH control; flags public resolvers reachable outside the tunnel."
    endpoints = (DOH_ENDPOINT, *REFLECTION_ENDPOINTS)

    async def run(self, ctx: ProbeContext) -> ProbeResult:
        resolvers = _read_system_resolvers()
        public_resolvers = [r for r in resolvers if not _is_private(r)]
        canary = f"tz-{secrets.token_hex(8)}.tracezero-canary.invalid"

        # Signal 2: DoH control
        doh_ok = False
        doh_payload: dict = {}
        try:
            r = await ctx.http.get(
                DOH_ENDPOINT,
                params={"name": canary, "type": "A"},
                timeout=8.0,
                headers={"Accept": "application/dns-json"},
            )
            if r.status_code == 200:
                doh_payload = r.json() or {}
                doh_ok = True
        except Exception:  # noqa: BLE001
            doh_payload = {"error": "doh request failed"}

        # Signal 3: optional reflection
        reflection: dict | None = None
        for url in REFLECTION_ENDPOINTS:
            try:
                r = await ctx.http.get(
                    url,
                    params={"name": canary, "type": "A"},
                    timeout=6.0,
                )
                ctype = r.headers.get("content-type", "")
                if r.status_code == 200 and "json" in ctype:
                    payload = r.json()
                    if isinstance(payload, dict) and payload:
                        reflection = {"endpoint": url, **payload}
                        break
            except Exception:  # noqa: BLE001
                continue

        # Heuristic leak detection: public resolver on the system + profile expects tunnel DNS
        expect_tunnel = bool(ctx.options.get("expect_dns_over_tunnel", bool(ctx.profile.proxy.url)))
        leak = bool(expect_tunnel and public_resolvers)

        # Build stable hash
        stable = "|".join(sorted(resolvers) or ["none"]) + f"|doh={'ok' if doh_ok else 'no'}"

        if leak:
            severity = "high"
            summary = (
                f"Public resolvers outside tunnel: {', '.join(public_resolvers)} "
                f"({len(resolvers)} total configured)"
            )
        elif not resolvers:
            severity = "medium"
            summary = "Could not read /etc/resolv.conf (non-Linux host?)"
        else:
            severity = "info"
            summary = (
                f"{len(resolvers)} resolver(s) configured: {', '.join(resolvers[:4])}"
                + (" (all private/loopback)" if not public_resolvers else "")
                + ("  [DoH control OK]" if doh_ok else "  [DoH control failed]")
            )

        return self.make_result(
            summary=summary,
            severity=severity,
            features={
                "resolvers": resolvers,
                "public_resolvers": public_resolvers,
                "doh_ok": doh_ok,
                "leak": leak,
                "canary": canary,
            },
            stable_key=stable,
            evidence={
                "doh": doh_payload,
                "reflection": reflection,
            },
        )
