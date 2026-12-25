"""WEB-007: Sensitive Response Caching check."""

from __future__ import annotations

from config import is_public_resource
from ..authentication import AuthResult
from ..http_client import OriginViolationError, RequestExecutionError, SafeHttpClient
from ..models import Finding, ScanConfig

CHECK_ID = "WEB-007"
TITLE = "Sensitive response caching"


def _has_no_store(cache_control: str) -> bool:
    directives = [part.strip().lower().split("=", 1)[0] for part in cache_control.split(",") if part.strip()]
    return "no-store" in directives


def run(analyst_client: SafeHttpClient, analyst_auth: AuthResult, config: ScanConfig) -> Finding:
    resource = config.paths.get("private_profile", "/private/profile")
    public_paths = {
        config.paths.get("catalog", "/catalog"),
        config.paths.get("diagnostics", "/diagnostics"),
        config.login_url,
    }

    if is_public_resource(resource, public_paths):
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="not_applicable",
            evidence="Configured path is designated as a public resource.",
            explanation="Sensitive caching checks apply only to authenticated private resources, not public resources.",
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
            explanation="Authenticated analyst session could not be verified; sensitive response caching cannot be evaluated.",
        )

    try:
        resp = analyst_client.get(resource)
    except (OriginViolationError, RequestExecutionError) as exc:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="error",
            evidence=str(exc),
            explanation="Request to private profile resource failed due to a transport or origin error.",
        )

    if resp.status_code in (404, 410):
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="inconclusive",
            evidence=f"HTTP {resp.status_code}",
            explanation="Private profile resource is missing (coverage gap); Cache-Control could not be evaluated.",
        )

    if resp.status_code != 200:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="inconclusive",
            evidence=f"HTTP {resp.status_code}",
            explanation="Authenticated request did not return HTTP 200 with sensitive content.",
        )

    cache_control = resp.get_header("Cache-Control")
    if cache_control and _has_no_store(cache_control):
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="analyst",
            status="pass",
            evidence=f"Cache-Control: {cache_control.strip()}",
            explanation="Cache-Control includes the no-store directive for this authenticated sensitive response.",
        )

    evidence = f"Cache-Control: {cache_control.strip()}" if cache_control else "Cache-Control: missing"
    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        resource=resource,
        auth_context="analyst",
        status="fail",
        evidence=evidence,
        explanation="Authenticated sensitive response is missing the required Cache-Control: no-store directive.",
        remediation="Return 'Cache-Control: no-store, private' on all authenticated responses containing sensitive data.",
        severity="Medium",
        rationale="Without no-store, browsers or shared caches may persist private user data on disk after logout.",
    )
