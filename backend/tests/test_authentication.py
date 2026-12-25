"""Tests for authentication flow, session verification, and cookie metadata parsing."""

from __future__ import annotations

import json
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from scanner.authentication import authenticate_session
from scanner.http_client import SafeHttpClient
from scanner.models import CredentialConfig, ScanConfig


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


def _make_config(origin="http://127.0.0.1:8081"):
    return ScanConfig(
        target_origin=origin,
        login_url="/login",
        verify_endpoint="/whoami",
        session_cookie_name="session",
    )


def test_successful_login():
    def handler(method, url, kwargs):
        if method == "POST" and url.endswith("/login"):
            return FakeResponse(
                302,
                headers={"Location": "/catalog"},
                set_cookies=["session=abc123token; HttpOnly; SameSite=Lax; Path=/"],
            )
        if method == "GET" and url.endswith("/whoami"):
            return FakeResponse(200, {"authenticated": True, "username": "analyst"})
        return FakeResponse(404)

    client = SafeHttpClient("http://127.0.0.1:8081", session=FakeSession(handler))
    result = authenticate_session(
        client, _make_config(), CredentialConfig("analyst", "analyst-lab"), role_label="analyst"
    )
    assert result.authenticated is True
    assert result.verified is True
    assert result.cookie_metadata is not None
    assert result.cookie_metadata.http_only is True
    assert result.cookie_metadata.same_site == "Lax"
    # Ensure no raw token value is stored on metadata
    assert not hasattr(result.cookie_metadata, "value")


def test_failed_login():
    def handler(method, url, kwargs):
        if method == "POST" and url.endswith("/login"):
            return FakeResponse(401, {"authenticated": False, "error": "Invalid credentials"})
        return FakeResponse(401, {"authenticated": False})

    client = SafeHttpClient("http://127.0.0.1:8081", session=FakeSession(handler))
    result = authenticate_session(
        client, _make_config(), CredentialConfig("analyst", "wrong-password"), role_label="analyst"
    )
    assert result.authenticated is False
    assert result.verified is False
    assert "401" in result.reason
    assert "wrong-password" not in result.reason


def test_lab_contract_login_and_whoami_role():
    def handler(method, url, kwargs):
        if method == "POST" and url.endswith("/login"):
            return FakeResponse(
                200,
                {"authenticated": True},
                set_cookies=["lab_session=tok123; Path=/; SameSite=Lax"],
            )
        if method == "GET" and url.endswith("/whoami"):
            return FakeResponse(200, {"role": "analyst"})
        return FakeResponse(404)

    cfg = ScanConfig(
        target_origin="http://127.0.0.1:8081",
        login_url="/login",
        verify_endpoint="/whoami",
        session_cookie_name="lab_session",
    )
    client = SafeHttpClient("http://127.0.0.1:8081", session=FakeSession(handler))
    result = authenticate_session(client, cfg, CredentialConfig("analyst", "analyst-lab"), role_label="analyst")
    assert result.authenticated is True
    assert result.verified is True
    assert result.cookie_metadata is not None
    assert result.cookie_metadata.http_only is False
    assert result.cookie_metadata.same_site == "Lax"


def test_lab_contract_http_200_rejected_login():
    def handler(method, url, kwargs):
        if method == "POST" and url.endswith("/login"):
            return FakeResponse(200, {"authenticated": False})
        raise AssertionError("Should not call /whoami when authenticated=false")

    cfg = ScanConfig(
        target_origin="http://127.0.0.1:8081",
        login_url="/login",
        verify_endpoint="/whoami",
        session_cookie_name="lab_session",
    )
    client = SafeHttpClient("http://127.0.0.1:8081", session=FakeSession(handler))
    result = authenticate_session(client, cfg, CredentialConfig("analyst", "bad-pass"), role_label="analyst")
    assert result.authenticated is False
    assert result.verified is False
    assert "authenticated=false" in result.reason
    assert "bad-pass" not in result.reason
