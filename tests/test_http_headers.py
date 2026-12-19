"""Unit tests for the http_headers probe (no network)."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from tracezero.probes.http_headers import ENDPOINTS, HttpHeadersProbe, extract_headers


def test_extract_httpbin_payload() -> None:
    payload = {
        "headers": {
            "User-Agent": "python-httpx/0.28",
            "Accept": "*/*",
            "Accept-Language": "en-US",
        }
    }
    headers = extract_headers(payload)
    assert list(headers) == ["User-Agent", "Accept", "Accept-Language"]
    assert headers["User-Agent"] == "python-httpx/0.28"


def test_extract_peet_http2_payload_skips_pseudo_headers() -> None:
    payload = {
        "http2": {
            "sent_frames": [
                {"frame_type": "SETTINGS"},
                {
                    "frame_type": "HEADERS",
                    "headers": [
                        ":method: GET",
                        ":path: /api/all",
                        "user-agent: curl/8.5.0",
                        "accept-language: en-US",
                        "accept: */*",
                    ],
                },
            ]
        }
    }
    headers = extract_headers(payload)
    assert list(headers) == ["User-Agent", "Accept-Language", "Accept"]
    assert headers["User-Agent"] == "curl/8.5.0"


def test_extract_peet_http1_payload() -> None:
    payload = {
        "http1": {
            "headers": [
                "Host: tls.peet.ws",
                "User-Agent: curl/8.5.0",
                "Accept-Language: fr",
            ]
        }
    }
    headers = extract_headers(payload)
    assert list(headers) == ["Host", "User-Agent", "Accept-Language"]


def test_extract_rejects_unknown_payloads() -> None:
    assert extract_headers({"foo": "bar"}) == {}
    assert extract_headers(None) == {}
    assert extract_headers({"http2": {"sent_frames": []}}) == {}


class _FakeResponse:
    def __init__(self, payload: object) -> None:
        self._payload = payload

    def raise_for_status(self) -> None:
        pass

    def json(self) -> object:
        return self._payload


class _FakeClient:
    def __init__(self, responses: list[object]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[str, float | None]] = []

    async def get(self, url: str, timeout: float | None = None) -> _FakeResponse:
        self.calls.append((url, timeout))
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        assert isinstance(item, _FakeResponse)
        return item


def _context(client: _FakeClient) -> SimpleNamespace:
    return SimpleNamespace(http=client, profile=None, options={})


def test_probe_falls_back_to_second_endpoint() -> None:
    client = _FakeClient(
        [
            ConnectionError("first endpoint timed out"),
            _FakeResponse(
                {
                    "headers": {
                        "User-Agent": "Mozilla/5.0 Firefox/130.0",
                        "Accept-Language": "en-US,en;q=0.5",
                    }
                }
            ),
        ]
    )
    result = asyncio.run(HttpHeadersProbe().run(_context(client)))

    assert result.severity == "info"
    assert result.features["source"] == ENDPOINTS[1]
    assert result.features["family"] == "firefox"
    assert result.features["header_order"] == ["User-Agent", "Accept-Language"]
    assert client.calls == [(ENDPOINTS[0], 10.0), (ENDPOINTS[1], 10.0)]


def test_probe_reports_every_endpoint_failure() -> None:
    client = _FakeClient([ConnectionError("a"), TimeoutError("b")])
    with pytest.raises(RuntimeError) as excinfo:
        asyncio.run(HttpHeadersProbe().run(_context(client)))

    message = str(excinfo.value)
    assert "no header echo endpoint answered" in message
    assert ENDPOINTS[0] in message
    assert ENDPOINTS[1] in message
