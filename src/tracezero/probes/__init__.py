"""Probe registry.

`ALL_PROBES` is the canonical list used by the CLI when no explicit probe
filter is supplied. Adding a new probe = one import + one entry.
"""

from __future__ import annotations

from tracezero.probes.base import BaseProbe, ProbeContext
from tracezero.probes.dns_leak import DnsLeakProbe
from tracezero.probes.http_headers import HttpHeadersProbe
from tracezero.probes.ip_geo import IpGeoProbe
from tracezero.probes.ipv6_leak import Ipv6LeakProbe
from tracezero.probes.tls_fingerprint import TlsFingerprintProbe

ALL_PROBES: tuple[BaseProbe, ...] = (
    IpGeoProbe(),
    DnsLeakProbe(),
    Ipv6LeakProbe(),
    HttpHeadersProbe(),
    TlsFingerprintProbe(),
)


PROBE_INDEX: dict[str, BaseProbe] = {p.name: p for p in ALL_PROBES}


__all__ = [
    "ALL_PROBES",
    "PROBE_INDEX",
    "BaseProbe",
    "ProbeContext",
]
