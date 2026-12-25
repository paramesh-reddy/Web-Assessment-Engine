"""WEB-003: Session Cookie HttpOnly check."""

from __future__ import annotations

from ..authentication import AuthResult
from ..models import Finding, ScanConfig

CHECK_ID = "WEB-003"
TITLE = "Session cookie HttpOnly"


def run(analyst_auth: AuthResult, config: ScanConfig) -> Finding:
    resource = config.login_url
    cookie_name = config.session_cookie_name

    if analyst_auth.error:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="error",
            evidence=analyst_auth.reason,
            explanation="Authentication request encountered a transport or origin error.",
        )

    if not analyst_auth.verified:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="inconclusive",
            evidence=analyst_auth.reason,
            explanation="Login could not be verified, so the session cookie HttpOnly attribute cannot be assessed reliably.",
        )

    meta = analyst_auth.cookie_metadata
    if meta is None:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="inconclusive",
            evidence=f"Configured cookie '{cookie_name}' not observed in login response Set-Cookie headers.",
            explanation="The configured session cookie name did not appear in the Set-Cookie metadata during login.",
        )

    if meta.http_only:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="pass",
            evidence=f"Cookie '{cookie_name}': HttpOnly=present (value redacted)",
            explanation="Configured session cookie includes the HttpOnly attribute, preventing JavaScript access via document.cookie.",
        )

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        resource=resource,
        auth_context="analyst",
        status="fail",
        evidence=f"Cookie '{cookie_name}': HttpOnly=missing (value redacted)",
        explanation="Configured session cookie is missing the HttpOnly attribute.",
        remediation=f"Set the HttpOnly flag when issuing the '{cookie_name}' session cookie.",
        severity="Medium",
        rationale="Without HttpOnly, client-side scripts (including XSS payloads) can read and exfiltrate the session identifier.",
    )
