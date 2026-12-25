"""CSV report generator with spreadsheet formula-injection protection."""

from __future__ import annotations

import csv
import io
from typing import Any, Dict

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

CSV_COLUMNS = [
    "scan_id",
    "target_origin",
    "scan_mode",
    "scan_status",
    "check_id",
    "title",
    "resource",
    "auth_context",
    "status",
    "severity",
    "evidence",
    "explanation",
    "remediation",
    "rationale",
]


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula triggers by prefixing a leading single quote."""
    text = "" if value is None else str(value)
    stripped = text.lstrip(" ")
    if stripped.startswith(FORMULA_PREFIXES):
        return f"'{text}"
    return text


def render_csv_report(scan: Dict[str, Any]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)

    for finding in scan.get("findings", []):
        row = [
            scan.get("scan_id", ""),
            scan.get("target_origin", ""),
            scan.get("scan_mode", ""),
            scan.get("status", ""),
            finding.get("check_id", ""),
            finding.get("title", ""),
            finding.get("resource", ""),
            finding.get("auth_context", ""),
            finding.get("status", ""),
            finding.get("severity", ""),
            finding.get("evidence", ""),
            finding.get("explanation", ""),
            finding.get("remediation", ""),
            finding.get("rationale", ""),
        ]
        writer.writerow([sanitize_csv_cell(cell) for cell in row])

    return buffer.getvalue()
