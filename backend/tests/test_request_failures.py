"""Tests for request timeouts, blocked cross-origin redirects, partial scan preservation, and coverage gaps."""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from scanner.checks import web_002
from scanner.engine import AssessmentEngine
from scanner.http_client import SafeHttpClient
from scanner.models import ScanConfig


class FakeRawHeaders:
    def __init__(self, set_cookies=None):
        self._set_cookies = list(set_cookies or [])

    def getlist(self, name):
        return self._set_cookies if name.lower() == "set-cookie" else []


class FakeRaw:
    def __init__(self, set_cookies=None):
        self.headers = FakeRawHeaders(set_cookies)


class FakeResponse:
    def __init__(self, status_code, body="", headers=None):
        self.status_code = status_code
        self.text = body if isinstance(body, str) else json.dumps(body)
        self.headers = headers or {}
        self.raw = FakeRaw()


class FakeSession:
    def __init__(self, handler):
        self._handler = handler
        self.cookies = {}

    def request(self, method, url, **kwargs):
        return self._handler(method, url, kwargs)


def _config():
    return ScanConfig(
        target_origin="http://127.0.0.1:8081",
        scan_mode="public",
        paths={
            "catalog": "/catalog",
            "login": "/login",
            "whoami": "/whoami",
            "private_profile": "/private/profile",
            "admin": "/admin",
            "diagnostics": "/diagnostics",
        },
        login_url="/login",
        verify_endpoint="/whoami",
    )


def test_request_timeout_or_connection_failure():
    def timeout_handler(method, url, kwargs):
        raise TimeoutError("Read timed out")

    client = SafeHttpClient("http://127.0.0.1:8081", session=FakeSession(timeout_handler))
    finding = web_002.run(client, _config())
    assert finding.status == "error"
    assert "TimeoutError" in finding.evidence


def test_redirect_to_unauthorized_origin_is_blocked():
    def redirect_handler(method, url, kwargs):
        return FakeResponse(302, "", headers={"Location": "http://example.com/evil"})

    client = SafeHttpClient("http://127.0.0.1:8081", session=FakeSession(redirect_handler))
    finding = web_002.run(client, _config())
    assert finding.status == "error"
    assert "authorized origin" in finding.evidence.lower()


def test_previously_completed_results_preserved_after_later_failure():
    def mixed_handler(method, url, kwargs):
        if url.endswith("/catalog"):
            return FakeResponse(
                200,
                "ok",
                headers={
                    "Content-Security-Policy": "frame-ancestors 'none'",
                    "X-Content-Type-Options": "nosniff",
                },
            )
        if url.endswith("/private/profile"):
            return FakeResponse(401, {"error": "unauthorized"})
        if url.endswith("/diagnostics"):
            raise ConnectionError("Connection reset")
        return FakeResponse(404)

    engine = AssessmentEngine(
        client_factory=lambda origin, timeout, max_redirs: SafeHttpClient(
            origin, timeout_seconds=timeout, max_redirects=max_redirs, session=FakeSession(mixed_handler)
        )
    )
    record = engine.run_scan(_config())
    by_id = {f.check_id: f for f in record.findings}
    assert record.status == "partial"
    assert by_id["WEB-001"].status == "pass"
    assert by_id["WEB-002"].status == "pass"
    assert by_id["WEB-005"].status == "pass"
    assert by_id["WEB-008"].status == "error"


def test_missing_resource_produces_coverage_gap():
    client = SafeHttpClient(
        "http://127.0.0.1:8081",
        session=FakeSession(lambda m, u, k: FakeResponse(404, {"error": "not found"})),
    )
    finding = web_002.run(client, _config())
    assert finding.status == "inconclusive"
    assert "coverage gap" in finding.explanation.lower()
