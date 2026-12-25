"""Session authentication and verification without credential logging or brute-forcing."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Optional

from .http_client import (
    CookieMetadata,
    OriginViolationError,
    RequestExecutionError,
    SafeHttpClient,
)
from .models import CredentialConfig, ScanConfig


@dataclass
class AuthResult:
    authenticated: bool
    verified: bool
    reason: str
    cookie_metadata: Optional[CookieMetadata] = None
    login_status: Optional[int] = None
    verify_status: Optional[int] = None
    error: bool = False


def authenticate_session(
    client: SafeHttpClient,
    config: ScanConfig,
    credentials: CredentialConfig,
    role_label: str = "analyst",
) -> AuthResult:
    """Perform a single form POST login and confirm the session via verify_endpoint.

    Never retries or brute-forces credentials. Never logs passwords or cookie values.
    """
    if not credentials.is_configured():
        return AuthResult(
            authenticated=False,
            verified=False,
            reason=f"{role_label.capitalize()} credentials were not supplied in scan configuration.",
        )

    payload = {
        config.username_field: credentials.username,
        config.password_field: credentials.password,
    }

    try:
        login_resp = client.post(config.login_url, data=payload, follow_redirects=False)
    except OriginViolationError as exc:
        return AuthResult(
            authenticated=False,
            verified=False,
            reason=f"Login blocked by origin policy: {exc}",
            error=True,
        )
    except RequestExecutionError as exc:
        return AuthResult(
            authenticated=False,
            verified=False,
            reason=f"Login request failed: {exc}",
            error=True,
        )

    if login_resp.status_code in (401, 403):
        return AuthResult(
            authenticated=False,
            verified=False,
            reason=f"Login rejected for {role_label} account (HTTP {login_resp.status_code}).",
            login_status=login_resp.status_code,
        )

    if login_resp.status_code == 404:
        return AuthResult(
            authenticated=False,
            verified=False,
            reason=f"Login endpoint returned HTTP 404 (coverage gap).",
            login_status=login_resp.status_code,
        )

    if login_resp.status_code >= 500:
        return AuthResult(
            authenticated=False,
            verified=False,
            reason=f"Login endpoint returned HTTP {login_resp.status_code}.",
            login_status=login_resp.status_code,
        )

    if _response_rejects_login(login_resp.text):
        return AuthResult(
            authenticated=False,
            verified=False,
            reason=f"Login rejected for {role_label} account (authenticated=false).",
            login_status=login_resp.status_code,
        )

    cookie_meta = client.get_cookie_metadata(config.session_cookie_name)

    try:
        verify_resp = client.get(config.verify_endpoint, follow_redirects=True)
    except OriginViolationError as exc:
        return AuthResult(
            authenticated=False,
            verified=False,
            reason=f"Session verification blocked by origin policy: {exc}",
            cookie_metadata=cookie_meta,
            login_status=login_resp.status_code,
            error=True,
        )
    except RequestExecutionError as exc:
        return AuthResult(
            authenticated=False,
            verified=False,
            reason=f"Session verification request failed: {exc}",
            cookie_metadata=cookie_meta,
            login_status=login_resp.status_code,
            error=True,
        )

    if verify_resp.status_code != 200:
        return AuthResult(
            authenticated=False,
            verified=False,
            reason=(
                f"Session verification at {config.verify_endpoint} returned HTTP {verify_resp.status_code}; "
                "authenticated state could not be confirmed."
            ),
            cookie_metadata=cookie_meta,
            login_status=login_resp.status_code,
            verify_status=verify_resp.status_code,
        )

    verified = _response_confirms_user(verify_resp.text, credentials.username, role_label)
    if not verified:
        return AuthResult(
            authenticated=False,
            verified=False,
            reason=(
                f"Session verification endpoint {config.verify_endpoint} returned HTTP 200 "
                "but did not confirm an authenticated session."
            ),
            cookie_metadata=cookie_meta,
            login_status=login_resp.status_code,
            verify_status=verify_resp.status_code,
        )

    return AuthResult(
        authenticated=True,
        verified=True,
        reason=f"Authenticated and verified {role_label} session via {config.verify_endpoint}.",
        cookie_metadata=cookie_meta,
        login_status=login_resp.status_code,
        verify_status=verify_resp.status_code,
    )


def _response_rejects_login(body: str) -> bool:
    if not body:
        return False
    try:
        data = json.loads(body)
        if isinstance(data, dict) and data.get("authenticated") is False:
            return True
    except (ValueError, TypeError):
        pass
    return False


def _response_confirms_user(body: str, expected_username: str, role_label: str = "") -> bool:
    """Confirm JSON or text body indicates an active authenticated session."""
    if not body:
        return False
    lower_expected = expected_username.lower()
    lower_role = role_label.lower()
    try:
        data = json.loads(body)
        if isinstance(data, dict):
            if data.get("authenticated") is False:
                return False
            if data.get("authenticated") is True:
                return True
            role_val = data.get("role")
            if isinstance(role_val, str) and role_val.strip():
                if not lower_role or role_val.strip().lower() in (lower_role, lower_expected):
                    return True
            for key in ("username", "user", "sub", "identity"):
                val = data.get(key)
                if isinstance(val, str) and val.lower() == lower_expected:
                    return True
                if isinstance(val, dict):
                    nested_user = val.get("username") or val.get("user")
                    if isinstance(nested_user, str) and nested_user.lower() == lower_expected:
                        return True
            return False
    except (ValueError, TypeError):
        pass

    lower_body = body.lower()
    if "not authenticated" in lower_body or "unauthenticated" in lower_body:
        return False
    return lower_expected in lower_body
