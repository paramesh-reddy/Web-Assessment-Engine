"""WEB-006: Role Enforcement check."""

from __future__ import annotations

import json

from config import ADMIN_RECORD_INDICATORS
from ..authentication import AuthResult
from ..http_client import OriginViolationError, RequestExecutionError, SafeHttpClient
from ..models import Finding, ScanConfig

CHECK_ID = "WEB-006"
TITLE = "Role enforcement"


def _contains_admin_record(body: str) -> bool:
    if not body:
        return False
    try:
        parsed = json.loads(body)
        if isinstance(parsed, dict):
            keys = {str(k).lower() for k in parsed.keys()}
            if keys & ADMIN_RECORD_INDICATORS:
                return True
            for val in parsed.values():
                if isinstance(val, dict) and ({str(k).lower() for k in val.keys()} & ADMIN_RECORD_INDICATORS):
                    return True
            return bool(parsed.get("admin") is True or parsed.get("role") == "admin")
    except (ValueError, TypeError):
        pass

    lower = body.lower()
    return any(term in lower for term in ("admin_record", "admin_only", "administrator-only", "audit_log", "system_settings"))


def run(
    analyst_client: SafeHttpClient,
    admin_client: SafeHttpClient,
    analyst_auth: AuthResult,
    admin_auth: AuthResult,
    config: ScanConfig,
) -> Finding:
    resource = config.paths.get("admin", "/admin")

    if admin_auth.error:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="admin/analyst",
            status="error",
            evidence=admin_auth.reason,
            explanation="Admin authentication encountered a transport or origin error.",
        )

    if not admin_auth.verified:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="admin/analyst",
            status="inconclusive",
            evidence=admin_auth.reason,
            explanation="Admin session could not be verified, so baseline admin access to /admin could not be established.",
        )

    # Step 1: Verify admin can access the protected resource.
    try:
        admin_resp = admin_client.get(resource, follow_redirects=False)
    except (OriginViolationError, RequestExecutionError) as exc:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="admin",
            status="error",
            evidence=str(exc),
            explanation="Admin verification request failed due to a transport or origin error.",
        )

    if admin_resp.status_code != 200 or not _contains_admin_record(admin_resp.text):
        reason = (
            f"Admin baseline request returned HTTP {admin_resp.status_code}; "
            "coverage gap or unexpected response prevented verifying admin access."
        )
        if admin_resp.status_code == 200:
            reason = "Admin request returned HTTP 200 but did not contain an identifiable administrator-only record."
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="admin",
            status="inconclusive",
            evidence=f"Admin HTTP {admin_resp.status_code}",
            explanation=reason,
        )

    if analyst_auth.error:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="error",
            evidence=analyst_auth.reason,
            explanation="Analyst authentication encountered a transport or origin error.",
        )

    if not analyst_auth.verified:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="inconclusive",
            evidence=analyst_auth.reason,
            explanation="Analyst session could not be verified, so role boundary enforcement could not be tested.",
        )

    # Step 2: Verify analyst is denied the administrator-only record.
    try:
        analyst_resp = analyst_client.get(resource, follow_redirects=False)
    except (OriginViolationError, RequestExecutionError) as exc:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="error",
            evidence=str(exc),
            explanation="Analyst role-boundary request failed due to a transport or origin error.",
        )

    if analyst_resp.status_code in (401, 403):
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="pass",
            evidence=f"Admin HTTP 200 (record verified); Analyst HTTP {analyst_resp.status_code} (denied)",
            explanation="Administrator accessed the protected record while the lower-privileged analyst session was denied.",
        )

    if analyst_resp.status_code == 200 and _contains_admin_record(analyst_resp.text):
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="fail",
            evidence="Admin HTTP 200 (record verified); Analyst HTTP 200 (protected record exposed)",
            explanation="Analyst session received the administrator-only record from the protected admin endpoint.",
            remediation="Enforce server-side role authorization on all admin endpoints and return HTTP 403 for non-admin sessions.",
            severity="High",
            rationale="Broken function-level authorization allows standard users to access privileged administrative records.",
        )

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        resource=resource,
        auth_context="analyst",
        status="inconclusive",
        evidence=f"Admin HTTP 200; Analyst HTTP {analyst_resp.status_code}",
        explanation="Analyst response neither clearly denied access nor exposed the protected administrator record.",
    )
