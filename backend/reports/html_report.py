"""Safe HTML report generator with strict HTML escaping."""

from __future__ import annotations

import html
from typing import Any, Dict


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def render_html_report(scan: Dict[str, Any]) -> str:
    summary = scan.get("summary", {})
    findings = scan.get("findings", [])
    score = summary.get("security_score")
    score_display = f"{score}%" if score is not None else "N/A"

    rows = []
    for f in findings:
        status = str(f.get("status", "")).lower()
        status_class = {
            "pass": "status-pass",
            "fail": "status-fail",
            "inconclusive": "status-inconclusive",
            "error": "status-error",
            "not_applicable": "status-na",
        }.get(status, "status-na")

        rows.append(
            f"""
            <tr>
              <td class="mono">{_esc(f.get("check_id"))}</td>
              <td><strong>{_esc(f.get("title"))}</strong><div class="sub">{_esc(f.get("explanation"))}</div></td>
              <td class="mono">{_esc(f.get("resource"))}</td>
              <td>{_esc(f.get("auth_context"))}</td>
              <td><span class="status {status_class}">{_esc(f.get("status"))}</span></td>
              <td>{_esc(f.get("severity") or "—")}</td>
              <td class="mono small">{_esc(f.get("evidence"))}</td>
              <td>{_esc(f.get("remediation") or "—")}{f'<div class="sub"><strong>Rationale:</strong> {_esc(f.get("rationale"))}</div>' if f.get("rationale") else ""}</td>
            </tr>
            """
        )

    rows_html = "\n".join(rows) if rows else '<tr><td colspan="8">No findings recorded.</td></tr>'

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Security Assessment Report - {_esc(scan.get("scan_id"))}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    header {{ border-bottom: 1px solid #334155; padding-bottom: 20px; margin-bottom: 24px; }}
    h1 {{ margin: 0 0 8px 0; font-size: 24px; color: #f8fafc; }}
    .meta {{ color: #94a3b8; font-size: 13px; }}
    .grid {{ display: grid; grid-template-columns: repeat(6, 1fr); gap: 12px; margin-bottom: 28px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; }}
    .card .label {{ font-size: 11px; color: #94a3b8; margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.04em; }}
    .card .val {{ font-size: 22px; font-weight: 700; color: #f8fafc; font-variant-numeric: tabular-nums; }}
    table {{ width: 100%; border-collapse: collapse; background: #111827; border: 1px solid #334155; font-size: 13px; }}
    th, td {{ text-align: left; padding: 12px; border-bottom: 1px solid #1f2937; vertical-align: top; }}
    th {{ background: #1e293b; color: #cbd5e1; font-weight: 600; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
    .small {{ font-size: 12px; word-break: break-word; }}
    .sub {{ color: #94a3b8; font-size: 12px; margin-top: 4px; }}
    .status {{ font-weight: 600; text-transform: uppercase; font-size: 11px; }}
    .status-pass {{ color: #4ade80; }}
    .status-fail {{ color: #f87171; }}
    .status-inconclusive {{ color: #fbbf24; }}
    .status-error {{ color: #fb923c; }}
    .status-na {{ color: #94a3b8; }}
    footer {{ margin-top: 24px; color: #64748b; font-size: 12px; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>SecOps Web Application Security Assessment Report</h1>
      <div class="meta">
        Scan ID: {_esc(scan.get("scan_id"))} &middot;
        Target: {_esc(scan.get("target_origin"))} &middot;
        Mode: {_esc(scan.get("scan_mode"))} &middot;
        Status: {_esc(scan.get("status"))} &middot;
        Completed: {_esc(scan.get("completed_at") or scan.get("started_at"))}
      </div>
    </header>
    <section class="grid">
      <div class="card"><div class="label">Score</div><div class="val">{_esc(score_display)}</div></div>
      <div class="card"><div class="label">Total</div><div class="val">{_esc(summary.get("total_checks", 0))}</div></div>
      <div class="card"><div class="label">Pass</div><div class="val">{_esc(summary.get("passed", 0))}</div></div>
      <div class="card"><div class="label">Fail</div><div class="val">{_esc(summary.get("failed", 0))}</div></div>
      <div class="card"><div class="label">Inconclusive</div><div class="val">{_esc(summary.get("inconclusive", 0))}</div></div>
      <div class="card"><div class="label">Error</div><div class="val">{_esc(summary.get("error", 0))}</div></div>
    </section>
    <table>
      <thead>
        <tr>
          <th>Check</th>
          <th>Title &amp; Explanation</th>
          <th>Resource</th>
          <th>Context</th>
          <th>Status</th>
          <th>Severity</th>
          <th>Evidence</th>
          <th>Remediation</th>
        </tr>
      </thead>
      <tbody>
        {rows_html}
      </tbody>
    </table>
    <footer>
      Authentication credentials, cookies, and session token values are excluded from this report.
      Generated from the exact same finding data served by the JSON and CSV endpoints.
    </footer>
  </div>
</body>
</html>
"""
