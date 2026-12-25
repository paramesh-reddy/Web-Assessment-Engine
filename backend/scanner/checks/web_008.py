"""WEB-008: Diagnostic Disclosure check."""

from __future__ import annotations

import json
from typing import Any

from ..http_client import OriginViolationError, RequestExecutionError, SafeHttpClient
from ..models import Finding, ScanConfig

CHECK_ID = "WEB-008"
TITLE = "Diagnostic disclosure"


def _has_debug_trace_key(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() == "debug_trace":
                return True
            if _has_debug_trace_key(v):
                return True
    elif isinstance(obj, list):
        return any(_has_debug_trace_key(item) for item in obj)
    return False


def _exposes_debug_trace(body: str) -> bool:
    if not body:
        return False
    try:
        parsed = json.loads(body)
        return _has_debug_trace_key(parsed)
    except (ValueError, TypeError):
        return "debug_trace" in body.lower()


def run(public_client: SafeHttpClient, config: ScanConfig) -> Finding:
    resource = config.paths.get("diagnostics", "/diagnostics")
    try:
        resp = public_client.get(resource)
    except (OriginViolationError, RequestExecutionError) as exc:
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="public",
            status="error",
            evidence=str(exc),
            explanation="Unable to retrieve diagnostics endpoint due to a request or origin error.",
        )

    if resp.status_code in (404, 410):
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="public",
            status="inconclusive",
            evidence=f"HTTP {resp.status_code}",
            explanation="Diagnostics endpoint is missing (coverage gap); error disclosure could not be assessed.",
        )

    if _exposes_debug_trace(resp.text):
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="public",
            status="fail",
            evidence=f"HTTP {resp.status_code}; synthetic debug_trace field exposed",
            explanation="Response body exposed internal diagnostic data via the debug_trace field.",
            remediation="Return generic error messages to callers and write stack traces strictly to protected server-side logs.",
            severity="Medium",
            rationale="Verbose diagnostic fields reveal internal file paths, frameworks, and runtime state to untrusted users.",
        )

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        resource=resource,
        auth_context="public",
        status="pass",
        evidence=f"HTTP {resp.status_code}; no debug_trace field observed",
        explanation="Endpoint returned a response without exposing the synthetic debug_trace field. Note: HTTP 500 alone does not fail this check.",
    )
