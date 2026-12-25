"""Data models for scan configuration, findings, and assessment results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


VALID_RESULT_STATUSES = {"pass", "fail", "inconclusive", "error", "not_applicable"}
VALID_SCAN_STATUSES = {"queued", "running", "completed", "partial", "failed"}
VALID_SCAN_MODES = {"public", "full"}


@dataclass
class CredentialConfig:
    username: str = ""
    password: str = ""

    def is_configured(self) -> bool:
        return bool(self.username and self.password)


@dataclass
class ScanConfig:
    target_origin: str
    scan_mode: str = "full"
    paths: Dict[str, str] = field(default_factory=dict)
    login_url: str = "/login"
    username_field: str = "username"
    password_field: str = "password"
    session_cookie_name: str = "lab_session"
    verify_endpoint: str = "/whoami"
    analyst: CredentialConfig = field(default_factory=CredentialConfig)
    admin: CredentialConfig = field(default_factory=CredentialConfig)
    timeout_seconds: float = 5.0
    max_redirects: int = 5

    def to_safe_dict(self) -> Dict[str, Any]:
        """Serialize configuration with all credentials removed."""
        return {
            "target_origin": self.target_origin,
            "scan_mode": self.scan_mode,
            "paths": dict(self.paths),
            "login_url": self.login_url,
            "username_field": self.username_field,
            "password_field": self.password_field,
            "session_cookie_name": self.session_cookie_name,
            "verify_endpoint": self.verify_endpoint,
            "analyst_configured": self.analyst.is_configured(),
            "admin_configured": self.admin.is_configured(),
            "timeout_seconds": self.timeout_seconds,
        }


@dataclass
class Finding:
    check_id: str
    title: str
    resource: str
    auth_context: str
    status: str
    evidence: str
    explanation: str
    remediation: str = ""
    severity: str = ""
    rationale: str = ""

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


@dataclass
class ScanSummary:
    total_checks: int
    passed: int
    failed: int
    inconclusive: int
    error: int
    not_applicable: int
    security_score: Optional[int]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanRecord:
    scan_id: str
    target_origin: str
    scan_mode: str
    status: str
    started_at: str
    completed_at: Optional[str]
    config: Dict[str, Any]
    summary: ScanSummary
    findings: List[Finding]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target_origin": self.target_origin,
            "scan_mode": self.scan_mode,
            "status": self.status,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "config": self.config,
            "summary": self.summary.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }


def compute_summary(findings: List[Finding]) -> ScanSummary:
    passed = sum(1 for f in findings if f.status == "pass")
    failed = sum(1 for f in findings if f.status == "fail")
    inconclusive = sum(1 for f in findings if f.status == "inconclusive")
    error = sum(1 for f in findings if f.status == "error")
    not_applicable = sum(1 for f in findings if f.status == "not_applicable")
    applicable = passed + failed
    score = round((passed / applicable) * 100) if applicable > 0 else None
    return ScanSummary(
        total_checks=len(findings),
        passed=passed,
        failed=failed,
        inconclusive=inconclusive,
        error=error,
        not_applicable=not_applicable,
        security_score=score,
    )
