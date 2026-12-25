"""WEB-004: Session Cookie SameSite check."""

from __future__ import annotations

from ..authentication import AuthResult
from ..models import Finding, ScanConfig

CHECK_ID = "WEB-004"
TITLE = "Session cookie SameSite"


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
            explanation="Login could not be verified, so the session cookie SameSite attribute cannot be assessed reliably.",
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

    raw_samesite = meta.same_site
    norm_samesite = raw_samesite.strip().lower() if raw_samesite else ""

    if norm_samesite in ("lax", "strict"):
        limitation = (
            "SameSite=Strict blocks cookies on all cross-site requests. "
            if norm_samesite == "strict"
            else "Limitation: SameSite=Lax still transmits the cookie on top-level cross-site GET navigations. "
        )
        limitation += "SameSite does not protect against same-site subdomain attacks or replace anti-CSRF tokens."
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="pass",
            evidence=f"Cookie '{cookie_name}': SameSite={raw_samesite} (value redacted)",
            explanation=limitation,
        )

    observed = f"SameSite={raw_samesite}" if raw_samesite else "SameSite=missing"
    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        resource=resource,
        auth_context="analyst",
        status="fail",
        evidence=f"Cookie '{cookie_name}': {observed} (value redacted)",
        explanation=(
            "Configured session cookie does not enforce SameSite=Lax or SameSite=Strict. "
            "Policy limitation: missing attributes rely on inconsistent browser defaults, and SameSite=None sends cookies cross-site."
        ),
        remediation=f"Configure '{cookie_name}' with SameSite=Lax or SameSite=Strict and pair state-changing routes with anti-CSRF tokens.",
        severity="Medium",
        rationale="Missing or permissive SameSite attributes increase exposure to cross-site request forgery attacks.",
    )
