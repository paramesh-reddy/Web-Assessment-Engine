"""WEB-001: Framing Protection check."""

from __future__ import annotations

import re
from typing import Optional

from ..http_client import OriginViolationError, RequestExecutionError, SafeHttpClient
from ..models import Finding, ScanConfig

CHECK_ID = "WEB-001"
TITLE = "Framing protection"


def _parse_frame_ancestors(csp_header: Optional[str]) -> Optional[str]:
    if not csp_header:
        return None
    for directive in csp_header.split(";"):
        stripped = directive.strip()
        if stripped.lower().startswith("frame-ancestors"):
            parts = stripped.split(None, 1)
            return parts[1].strip() if len(parts) > 1 else ""
    return None


def _is_restrictive_frame_ancestors(value: str) -> bool:
    tokens = [t.strip().lower() for t in re.split(r"\s+", value.strip()) if t.strip()]
    if not tokens:
        return False
    permissive = {"*", "http:", "https:", "data:"}
    if any(tok in permissive for tok in tokens):
        return False
    # Blocks framing if set to 'none', 'self', or explicit origin list without wildcards.
    if "'none'" in tokens and len(tokens) == 1:
        return True
    if "'self'" in tokens:
        return True
    return all(tok.startswith(("http://", "https://")) and "*" not in tok for tok in tokens)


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
            explanation="Target resource is missing (coverage gap); framing headers could not be evaluated.",
        )

    csp = resp.get_header("Content-Security-Policy")
    xfo = resp.get_header("X-Frame-Options")
    frame_ancestors = _parse_frame_ancestors(csp)
    xfo_norm = xfo.strip().upper() if xfo else None

    evidence_parts = []
    evidence_parts.append(
        f"CSP frame-ancestors: {frame_ancestors}" if frame_ancestors is not None else "CSP frame-ancestors: missing"
    )
    evidence_parts.append(f"X-Frame-Options: {xfo.strip()}" if xfo else "X-Frame-Options: missing")
    evidence = "; ".join(evidence_parts)

    if frame_ancestors is not None:
        if _is_restrictive_frame_ancestors(frame_ancestors):
            limitation = (
                "Enforced CSP frame-ancestors blocks framing. Note: report-only CSP headers are ignored, "
                "and modern browsers prioritize frame-ancestors over X-Frame-Options."
            )
            if frame_ancestors.strip().lower() == "'self'":
                limitation += " Allowing 'self' permits same-origin framing."
            return Finding(
                check_id=CHECK_ID,
                title=TITLE,
                resource=resource,
                auth_context="public",
                status="pass",
                evidence=evidence,
                explanation=limitation,
            )
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="public",
            status="fail",
            evidence=evidence,
            explanation=(
                "An enforced CSP frame-ancestors directive is present but overly permissive. "
                "Modern browsers honor CSP frame-ancestors over X-Frame-Options."
            ),
            remediation="Set Content-Security-Policy: frame-ancestors 'none' (or 'self' if same-origin framing is required).",
            severity="Medium",
            rationale="Permissive framing policies expose users to clickjacking via malicious third-party iframes.",
        )

    if xfo_norm in ("DENY", "SAMEORIGIN"):
        note = "X-Frame-Options is set to " + xfo_norm + ". "
        note += (
            "Limitation: X-Frame-Options cannot express multiple allowed origins and is superseded "
            "by CSP frame-ancestors in modern browsers."
        )
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            resource=resource,
            auth_context="public",
            status="pass",
            evidence=evidence,
            explanation=note,
        )

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        resource=resource,
        auth_context="public",
        status="fail",
        evidence=evidence,
        explanation="Neither an enforced restrictive CSP frame-ancestors directive nor X-Frame-Options DENY/SAMEORIGIN was observed.",
        remediation=(
            "Configure Content-Security-Policy: frame-ancestors 'none' (or 'self') and optionally include "
            "X-Frame-Options: DENY for legacy browser support."
        ),
        severity="Medium",
        rationale="Without framing restrictions, attackers can embed the page in a cross-origin frame to trick users into unintended clicks.",
    )
