"""TraceZero — continuous privacy-posture validator.

Detects leaks (DNS, WebRTC, IPv6, TLS fingerprint, HTTP headers) and — more
importantly — correlates them across sessions so you can see whether your
anonymity stack is actually unlinkable over time.

Public API surface used by the CLI, tests, and plugin authors.
"""

from __future__ import annotations

__version__ = "0.1.1"
__all__ = ["__version__"]
