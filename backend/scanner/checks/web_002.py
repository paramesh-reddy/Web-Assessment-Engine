"""WEB-002: MIME Sniffing Protection check."""

from __future__ import annotations

from ..http_client import OriginViolationError, RequestExecutionError, SafeHttpClient
from ..models import Finding, ScanConfig

CHECK_ID = "WEB-002"
TITLE = "MIME sniffing protection"


def run(public_client: SafeHttpClient, config: ScanConfig) -> Finding:
    resource = config.paths.get("catalog", "/catalog")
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
            explanation="Unable to retrieve target resource due to a request or origin error.",
        )

    if resp.status_code in (404, 410):
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="public",
            status="inconclusive",
            evidence=f"HTTP {resp.status_code}",
            explanation="Target resource is missing (coverage gap); X-Content-Type-Options could not be evaluated.",
        )

    header_val = resp.get_header("X-Content-Type-Options")
    normalized = header_val.strip().lower() if header_val is not None else ""

    if normalized == "nosniff":
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="public",
            status="pass",
            evidence="X-Content-Type-Options: nosniff",
            explanation="Required header present with exact nosniff directive.",
        )

    evidence = f"X-Content-Type-Options: {header_val.strip()}" if header_val else "X-Content-Type-Options: missing"
    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        resource=resource,
        auth_context="public",
        status="fail",
        evidence=evidence,
        explanation="X-Content-Type-Options is missing or does not equal 'nosniff'.",
        remediation="Add the response header 'X-Content-Type-Options: nosniff' across application responses.",
        severity="Low",
        rationale="Without nosniff, browsers may MIME-sniff non-executable responses and interpret them as scripts or HTML.",
    )
