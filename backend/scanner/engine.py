"""Assessment engine orchestrating Public and Full scans with isolated sessions."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Callable, List, Optional

from .authentication import AuthResult, authenticate_session
from .checks import web_001, web_002, web_003, web_004, web_005, web_006, web_007, web_008
from .http_client import SafeHttpClient
from .models import Finding, ScanConfig, ScanRecord, compute_summary

ClientFactory = Callable[[str, float, int], SafeHttpClient]


def _default_client_factory(origin: str, timeout_seconds: float, max_redirects: int) -> SafeHttpClient:
    return SafeHttpClient(origin, timeout_seconds=timeout_seconds, max_redirects=max_redirects)


def determine_final_status(findings: List[Finding]) -> str:
    if not findings:
        return "failed"
    error_count = sum(1 for f in findings if f.status == "error")
    if error_count == 0:
        return "completed"
    if error_count == len(findings):
        return "failed"
    return "partial"


class AssessmentEngine:
    """Runs authorized security checks independently while preserving completed results."""

    def __init__(self, client_factory: Optional[ClientFactory] = None) -> None:
        self._client_factory = client_factory or _default_client_factory

    def _safe_run(
        self,
        check_id: str,
        title: str,
        resource: str,
        auth_context: str,
        fn: Callable[[], Finding],
    ) -> Finding:
        try:
            return fn()
        except Exception as exc:
            return Finding(
                check_id=check_id,
                title=title,
                resource=resource,
                auth_context=auth_context,
                status="error",
                evidence=f"Unexpected error during check execution: {type(exc).__name__}",
                explanation="The check encountered an unexpected runtime failure; other completed checks were preserved.",
            )

    def run_scan(self, config: ScanConfig, scan_id: Optional[str] = None) -> ScanRecord:
        rid = scan_id or str(uuid.uuid4())
        started_at = datetime.now(timezone.utc).isoformat()
        findings: List[Finding] = []

        # Separate isolated HTTP client sessions for public, analyst, and admin contexts.
        public_client = self._client_factory(
            config.target_origin, config.timeout_seconds, config.max_redirects
        )

        # Public checks run in both Public and Full modes.
        findings.append(
            self._safe_run(
                web_001.CHECK_ID,
                web_001.TITLE,
                config.paths.get("catalog", "/catalog"),
                "public",
                lambda: web_001.run(public_client, config),
            )
        )
        findings.append(
            self._safe_run(
                web_002.CHECK_ID,
                web_002.TITLE,
                config.paths.get("catalog", "/catalog"),
                "public",
                lambda: web_002.run(public_client, config),
            )
        )

        analyst_client: Optional[SafeHttpClient] = None
        analyst_auth: Optional[AuthResult] = None
        admin_client: Optional[SafeHttpClient] = None
        admin_auth: Optional[AuthResult] = None

        if config.scan_mode == "full":
            analyst_client = self._client_factory(
                config.target_origin, config.timeout_seconds, config.max_redirects
            )
            analyst_auth = authenticate_session(analyst_client, config, config.analyst, role_label="analyst")

            findings.append(
                self._safe_run(
                    web_003.CHECK_ID,
                    web_003.TITLE,
                    config.login_url,
                    "analyst",
                    lambda: web_003.run(analyst_auth, config),
                )
            )
            findings.append(
                self._safe_run(
                    web_004.CHECK_ID,
                    web_004.TITLE,
                    config.login_url,
                    "analyst",
                    lambda: web_004.run(analyst_auth, config),
                )
            )

        findings.append(
            self._safe_run(
                web_005.CHECK_ID,
                web_005.TITLE,
                config.paths.get("private_profile", "/private/profile"),
                "public",
                lambda: web_005.run(public_client, config),
            )
        )

        if config.scan_mode == "full":
            admin_client = self._client_factory(
                config.target_origin, config.timeout_seconds, config.max_redirects
            )
            admin_auth = authenticate_session(admin_client, config, config.admin, role_label="admin")

            assert analyst_client is not None and analyst_auth is not None
            findings.append(
                self._safe_run(
                    web_006.CHECK_ID,
                    web_006.TITLE,
                    config.paths.get("admin", "/admin"),
                    "admin/analyst",
                    lambda: web_006.run(analyst_client, admin_client, analyst_auth, admin_auth, config),
                )
            )
            findings.append(
                self._safe_run(
                    web_007.CHECK_ID,
                    web_007.TITLE,
                    config.paths.get("private_profile", "/private/profile"),
                    "analyst",
                    lambda: web_007.run(analyst_client, analyst_auth, config),
                )
            )

        findings.append(
            self._safe_run(
                web_008.CHECK_ID,
                web_008.TITLE,
                config.paths.get("diagnostics", "/diagnostics"),
                "public",
                lambda: web_008.run(public_client, config),
            )
        )

        # Keep consistent ordering by check ID.
        findings.sort(key=lambda item: item.check_id)
        summary = compute_summary(findings)
        final_status = determine_final_status(findings)
        completed_at = datetime.now(timezone.utc).isoformat()

        return ScanRecord(
            scan_id=rid,
            target_origin=config.target_origin,
            scan_mode=config.scan_mode,
            status=final_status,
            started_at=started_at,
            completed_at=completed_at,
            config=config.to_safe_dict(),
            summary=summary,
            findings=findings,
        )
