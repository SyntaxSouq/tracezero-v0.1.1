"""Probe plugin ABI.

Every probe inherits from `BaseProbe` and returns a `ProbeResult`. Probes must:

- Declare `name` (unique, snake_case), `version`, and outbound `endpoints`.
- Be idempotent given the same network conditions.
- Produce a stable `hash` field on the result when the underlying identifier
  is invariant across sessions (that hash is what the correlator uses).
"""

from __future__ import annotations

import abc
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from tracezero.models import ProbeResult, Severity, stable_hash


@dataclass
class ProbeContext:
    """Passed to every probe. Encapsulates shared HTTP clients + options."""

    http: httpx.AsyncClient
    profile: Any = None
    options: dict[str, Any] = field(default_factory=dict)


class BaseProbe(abc.ABC):
    name: str = "base"
    version: str = "1"
    description: str = ""
    endpoints: tuple[str, ...] = ()

    @abc.abstractmethod
    async def run(self, ctx: ProbeContext) -> ProbeResult:  # pragma: no cover - interface
        raise NotImplementedError

    async def safe_run(self, ctx: ProbeContext) -> ProbeResult:
        """Wrap `run` with timing + exception capture so one bad probe
        never aborts the whole scan."""
        t0 = time.perf_counter()
        try:
            result = await self.run(ctx)
        except Exception as exc:  # noqa: BLE001 - probes must never crash the scan
            result = ProbeResult(
                name=self.name,
                version=self.version,
                ok=False,
                severity="medium",
                summary=f"{type(exc).__name__}: {exc}",
                error=str(exc),
            )
        result.duration_ms = int((time.perf_counter() - t0) * 1000)
        return result

    # helpers ---------------------------------------------------------------

    def make_result(
        self,
        *,
        summary: str,
        features: dict[str, Any],
        severity: Severity = "info",
        stable_key: str | None = None,
        evidence: dict[str, Any] | None = None,
    ) -> ProbeResult:
        h = (
            stable_hash(stable_key if stable_key is not None else features)
            if stable_key or features
            else None
        )
        return ProbeResult(
            name=self.name,
            version=self.version,
            severity=severity,
            summary=summary,
            hash=h,
            features=features,
            evidence=evidence or {},
        )
