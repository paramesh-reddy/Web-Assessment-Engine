"""Unit tests covering all eight independent security checks (WEB-001 through WEB-008)."""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from reports.csv_report import render_csv_report, sanitize_csv_cell
from reports.html_report import render_html_report
from scanner.authentication import AuthResult
from scanner.checks import web_001, web_002, web_003, web_004, web_005, web_006, web_007, web_008
from scanner.http_client import CookieMetadata, SafeHttpClient
from scanner.models import ScanConfig


class FakeRawHeaders:
    def __init__(self, set_cookies):
        self._set_cookies = list(set_cookies)

    def getlist(self, name):
        return self._set_cookies if name.lower() == "set-cookie" else []


class FakeRaw:
    def __init__(self, set_cookies):
        self.headers = FakeRawHeaders(set_cookies)


class FakeResponse:
    def __init__(self, status_code, body="", headers=None, set_cookies=None):
        self.status_code = status_code
        self.text = body if isinstance(body, str) else json.dumps(body)
        self.headers = headers or {}
        self.raw = FakeRaw(set_cookies or [])


class FakeSession:
    def __init__(self, handler):
        self._handler = handler
        self.cookies = {}

    def request(self, method, url, **kwargs):
        return self._handler(method, url, kwargs)


def _config():
    return ScanConfig(
        target_origin="http://127.0.0.1:8082",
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
        session_cookie_name="session",
    )


def test_web_001_secure_response():
    client = SafeHttpClient(
        "http://127.0.0.1:8082",
        session=FakeSession(lambda m, u, k: FakeResponse(200, "ok", {"Content-Security-Policy": "frame-ancestors 'none'"})),
    )
    finding = web_001.run(client, _config())
    assert finding.status == "pass"


def test_web_001_insecure_response():
    client = SafeHttpClient(
        "http://127.0.0.1:8082",
        session=FakeSession(lambda m, u, k: FakeResponse(200, "ok", {})),
    )
    finding = web_001.run(client, _config())
    assert finding.status == "fail"
    assert finding.severity == "Medium"
    assert finding.rationale


def test_web_002_secure_response():
    client = SafeHttpClient(
        "http://127.0.0.1:8082",
        session=FakeSession(lambda m, u, k: FakeResponse(200, "ok", {"X-Content-Type-Options": "nosniff"})),
    )
    finding = web_002.run(client, _config())
    assert finding.status == "pass"


def test_web_002_insecure_response():
    client = SafeHttpClient(
        "http://127.0.0.1:8082",
        session=FakeSession(lambda m, u, k: FakeResponse(200, "ok", {"X-Content-Type-Options": "allow"})),
    )
    finding = web_002.run(client, _config())
    assert finding.status == "fail"
    assert finding.severity


def test_web_003_httponly_cookie():
    secure_auth = AuthResult(
        authenticated=True,
        verified=True,
        reason="ok",
        cookie_metadata=CookieMetadata(name="session", http_only=True, secure=True, same_site="Strict"),
    )
    assert web_003.run(secure_auth, _config()).status == "pass"

    insecure_auth = AuthResult(
        authenticated=True,
        verified=True,
        reason="ok",
        cookie_metadata=CookieMetadata(name="session", http_only=False, secure=False, same_site=None),
    )
    assert web_003.run(insecure_auth, _config()).status == "fail"


def test_web_004_samesite_cookie():
    lax_auth = AuthResult(
        authenticated=True,
        verified=True,
        reason="ok",
        cookie_metadata=CookieMetadata(name="session", http_only=True, secure=True, same_site="Lax"),
    )
    assert web_004.run(lax_auth, _config()).status == "pass"

    none_auth = AuthResult(
        authenticated=True,
        verified=True,
        reason="ok",
        cookie_metadata=CookieMetadata(name="session", http_only=True, secure=True, same_site="None"),
    )
    assert web_004.run(none_auth, _config()).status == "fail"


def test_web_005_authentication_enforced():
    denied = SafeHttpClient(
        "http://127.0.0.1:8082",
        session=FakeSession(lambda m, u, k: FakeResponse(401, {"error": "unauthorized"})),
    )
    assert web_005.run(denied, _config()).status == "pass"

    exposed = SafeHttpClient(
        "http://127.0.0.1:8082",
        session=FakeSession(lambda m, u, k: FakeResponse(200, {"profile": {"email": "a@lab.local"}})),
    )
    assert web_005.run(exposed, _config()).status == "fail"


def test_web_006_role_enforcement():
    admin_client = SafeHttpClient(
        "http://127.0.0.1:8082",
        session=FakeSession(lambda m, u, k: FakeResponse(200, {"admin_record": "ok"})),
    )
    analyst_denied = SafeHttpClient(
        "http://127.0.0.1:8082",
        session=FakeSession(lambda m, u, k: FakeResponse(403, {"error": "forbidden"})),
    )
    analyst_exposed = SafeHttpClient(
        "http://127.0.0.1:8082",
        session=FakeSession(lambda m, u, k: FakeResponse(200, {"admin_record": "ok"})),
    )
    verified = AuthResult(authenticated=True, verified=True, reason="ok")
    assert web_006.run(analyst_denied, admin_client, verified, verified, _config()).status == "pass"
    assert web_006.run(analyst_exposed, admin_client, verified, verified, _config()).status == "fail"


def test_web_007_no_store_caching():
    verified = AuthResult(authenticated=True, verified=True, reason="ok")
    pass_client = SafeHttpClient(
        "http://127.0.0.1:8082",
        session=FakeSession(lambda m, u, k: FakeResponse(200, {"profile": {}}, {"Cache-Control": "no-store, private"})),
    )
    fail_client = SafeHttpClient(
        "http://127.0.0.1:8082",
        session=FakeSession(lambda m, u, k: FakeResponse(200, {"profile": {}}, {"Cache-Control": "public, max-age=60"})),
    )
    assert web_007.run(pass_client, verified, _config()).status == "pass"
    assert web_007.run(fail_client, verified, _config()).status == "fail"


def test_web_008_diagnostic_disclosure():
    generic_500 = SafeHttpClient(
        "http://127.0.0.1:8082",
        session=FakeSession(lambda m, u, k: FakeResponse(500, {"error": "Internal error"})),
    )
    # HTTP 500 alone must NOT fail!
    assert web_008.run(generic_500, _config()).status == "pass"

    leaked_trace = SafeHttpClient(
        "http://127.0.0.1:8082",
        session=FakeSession(lambda m, u, k: FakeResponse(500, {"error": "boom", "debug_trace": "line 1"})),
    )
    assert web_008.run(leaked_trace, _config()).status == "fail"


def test_report_escaping_and_csv_sanitization():
    assert sanitize_csv_cell("=CMD|' /C calc'!A0").startswith("'")
    sample_scan = {
        "scan_id": "test-1234",
        "target_origin": "http://127.0.0.1:8081",
        "scan_mode": "public",
        "status": "completed",
        "started_at": "2026-01-01T00:00:00Z",
        "completed_at": "2026-01-01T00:00:01Z",
        "summary": {"total_checks": 1, "passed": 0, "failed": 1, "inconclusive": 0, "error": 0, "security_score": 0},
        "findings": [
            {
                "check_id": "WEB-001",
                "title": "Framing protection",
                "resource": "/catalog",
                "auth_context": "public",
                "status": "fail",
                "severity": "Medium",
                "evidence": "<script>alert(1)</script>",
                "explanation": "=SUM(1,2)",
                "remediation": "Set header",
                "rationale": "Clickjacking",
            }
        ],
    }
    html_out = render_html_report(sample_scan)
    assert "<script>" not in html_out
    assert "&lt;script&gt;" in html_out
    csv_out = render_csv_report(sample_scan)
    assert "'=SUM(1,2)" in csv_out
