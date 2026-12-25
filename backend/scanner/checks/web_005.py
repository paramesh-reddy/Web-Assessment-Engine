"""WEB-005: Authentication Enforcement check."""

from __future__ import annotations

import json
from urllib.parse import urlparse

from config import PROTECTED_PROFILE_INDICATORS
from ..http_client import OriginViolationError, RequestExecutionError, SafeHttpClient
from ..models import Finding, ScanConfig

CHECK_ID = "WEB-005"
TITLE = "Authentication enforcement"


def _contains_protected_profile(body: str) -> bool:
    if not body:
        return False
    try:
        parsed = json.loads(body)
        if isinstance(parsed, dict):
            keys = {str(k).lower() for k in parsed.keys()}
            if keys & PROTECTED_PROFILE_INDICATORS:
                return True
            for val in parsed.values():
                if isinstance(val, dict) and ({str(k).lower() for k in val.keys()} & PROTECTED_PROFILE_INDICATORS):
                    return True
            return False
    except (ValueError, TypeError):
        pass

    lower = body.lower()
    matched = [indicator for indicator in ("email", "profile", "account_id", "department", "role") if indicator in lower]
    return len(matched) >= 2


def run(public_client: SafeHttpClient, config: ScanConfig) -> Finding:
    resource = config.paths.get("private_profile", "/private/profile")
    try:
        resp = public_client.get(resource, follow_redirects=False)
    except (OriginViolationError, RequestExecutionError) as exc:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="public",
            status="error",
            evidence=str(exc),
            explanation="Unable to request private profile endpoint due to a transport or origin error.",
        )

    if resp.status_code in (401, 403):
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="public",
            status="pass",
            evidence=f"HTTP {resp.status_code}",
            explanation="Unauthenticated request to protected profile resource was denied.",
        )

    if resp.status_code in (301, 302, 303, 307, 308):
        location = resp.get_header("Location") or ""
        loc_path = urlparse(location).path
        login_path = urlparse(config.login_url).path
        if loc_path and login_path and loc_path.rstrip("/") == login_path.rstrip("/"):
            return Finding(
                check_id=CHECK_ID,
                title=TITLE,
                resource=resource,
                auth_context="public",
                status="pass",
                evidence=f"HTTP {resp.status_code} redirect to {loc_path}",
                explanation="Unauthenticated request was redirected to the configured login endpoint.",
            )
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="public",
            status="inconclusive",
            evidence=f"HTTP {resp.status_code} redirect to {location or 'unspecified'}",
            explanation="Redirect destination did not clearly match the configured login endpoint.",
        )

    if resp.status_code in (404, 410):
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="public",
            status="inconclusive",
            evidence=f"HTTP {resp.status_code}",
            explanation="Protected profile resource is missing (coverage gap); authentication enforcement could not be confirmed.",
        )

    if resp.status_code == 200 and _contains_protected_profile(resp.text):
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="public",
            status="fail",
            evidence="HTTP 200 with protected synthetic profile fields returned unauthenticated",
            explanation="Unauthenticated request received sensitive synthetic profile information instead of an authentication denial.",
            remediation="Require a verified server-side session before returning protected profile data, responding with HTTP 401 or redirecting to login.",
            severity="High",
            rationale="Missing authentication checks expose private user records to anonymous callers.",
        )

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        resource=resource,
        auth_context="public",
        status="inconclusive",
        evidence=f"HTTP {resp.status_code}",
        explanation="Response neither denied access clearly nor exposed recognizable synthetic profile fields.",
    )
