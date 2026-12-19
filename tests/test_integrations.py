"""Tests for the ShadowShift integration and JSON reporter version (no network)."""

from __future__ import annotations

import sys
from unittest import mock

from tracezero.integrations import shadowshift


class _Completed:
    def __init__(self, returncode: int, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_rotate_once_uses_shadowshift_rotate_success() -> None:
    done = _Completed(0, "[+] New Tor identity requested via unix:/run/tor/control\n")
    with (
        mock.patch.object(shadowshift, "_has_cli", return_value=True),
        mock.patch.object(shadowshift.subprocess, "run", return_value=done) as run,
    ):
        outcome = shadowshift.rotate_once()

    assert outcome.rotated is True
    assert outcome.method == "shadowshift-cli"
    assert "New Tor identity requested" in outcome.detail
    run.assert_called_once()
    assert run.call_args.args[0] == ["shadowshift", "rotate"]


def test_rotate_once_falls_back_when_cli_fails() -> None:
    failed = _Completed(1, stderr="shadowshift: error: argument COMMAND: invalid choice: 'rotate'")
    with (
        mock.patch.object(shadowshift, "_has_cli", return_value=True),
        mock.patch.object(shadowshift.subprocess, "run", return_value=failed),
        mock.patch.dict(sys.modules, {"stem": None, "stem.control": None}),
    ):
        outcome = shadowshift.rotate_once()

    assert outcome.rotated is False
    assert outcome.method == "none"
    assert "shadowshift rotate failed" in outcome.detail
    assert "invalid choice" in outcome.detail


def test_rotate_once_without_cli_or_stem() -> None:
    with (
        mock.patch.object(shadowshift, "_has_cli", return_value=False),
        mock.patch.dict(sys.modules, {"stem": None, "stem.control": None}),
    ):
        outcome = shadowshift.rotate_once()

    assert outcome.rotated is False
    assert outcome.method == "none"
    assert "ShadowShift CLI not found" in outcome.detail


def test_json_report_version_matches_package() -> None:
    import tracezero
    from tracezero.models import Session
    from tracezero.reporters.json_report import to_json

    payload = to_json(Session(profile="t"))
    assert payload["version"] == tracezero.__version__ == "0.1.1"
