"""ShadowShift integration.

ShadowShift (github.com/SyntaxSouq/ShadowShift) is an automated Tor IP
rotator for Linux. TraceZero uses it to:

1. Rotate the Tor circuit *between* probes inside a single scan so we can
   observe whether fingerprints persist across exit changes (that is the
   whole point of the "drift" story).
2. Trigger a rotation *after* a scan if the previous run was flagged as
   linkable, then immediately re-scan to verify.

We support two invocation modes:

- **CLI** (default): shell out to `shadowshift rotate` if it's on PATH.
- **ControlPort** (advanced): if `stem` is installed and the profile
  declares `proxy.tor_control`, use the Tor controller directly.

Everything falls back gracefully — if neither is available the caller
just gets `Rotated=False` and TraceZero continues without rotation.
"""

from __future__ import annotations

import contextlib
import shutil
import subprocess
from dataclasses import dataclass


@dataclass
class RotateOutcome:
    rotated: bool
    method: str
    detail: str = ""


def _has_cli(name: str = "shadowshift") -> bool:
    return shutil.which(name) is not None


def rotate_once(timeout: float = 15.0) -> RotateOutcome:
    """Best-effort circuit rotation.

    Order of preference:
      1. `shadowshift rotate` (system-wide; requires ShadowShift installed)
      2. Direct `stem` NEWNYM via Tor ControlPort
      3. No-op
    """
    if _has_cli():
        try:
            r = subprocess.run(
                ["shadowshift", "rotate"],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return RotateOutcome(
                rotated=(r.returncode == 0),
                method="shadowshift-cli",
                detail=(r.stdout or r.stderr).strip()[:200],
            )
        except Exception as exc:  # noqa: BLE001
            return RotateOutcome(rotated=False, method="shadowshift-cli", detail=str(exc))

    # Fallback: try stem directly
    try:
        from stem.control import Controller  # type: ignore

        with Controller.from_port(port=9051) as controller:
            # No cookie configured is fine; try an unauthenticated NEWNYM.
            with contextlib.suppress(Exception):
                controller.authenticate()
            controller.signal("NEWNYM")
            return RotateOutcome(rotated=True, method="stem", detail="NEWNYM signal sent")
    except Exception:  # noqa: BLE001
        return RotateOutcome(
            rotated=False,
            method="none",
            detail="ShadowShift CLI not found and stem unavailable; skipping rotation",
        )


def available() -> dict[str, bool]:
    """Cheap capability probe used by `tracezero doctor`."""
    has_stem = False
    try:
        import stem  # noqa: F401

        has_stem = True
    except ImportError:
        pass
    return {"shadowshift_cli": _has_cli(), "stem": has_stem}
