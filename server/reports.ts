import type {ScanRecord} from './types.ts';

function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function sanitizeCsvCell(value: unknown): string {
  const text = String(value ?? '');
  const trimmedStart = text.replace(/^ +/, '');
  if (/^[=+\-@\t\r]/.test(trimmedStart)) {
    return `'${text}`;
  }
  return text;
}

function csvEscapeField(value: unknown): string {
  const safe = sanitizeCsvCell(value);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replaceAll('"', '""')}"`;
  }
  return safe;
}

export function renderHtmlReport(scan: ScanRecord): string {
  const scoreDisplay = scan.summary.security_score !== null ? `${scan.summary.security_score}%` : 'N/A';

  const rows = scan.findings
    .map((f) => {
      const statusClass =
        {
          pass: 'status-pass',
          fail: 'status-fail',
          inconclusive: 'status-inconclusive',
          error: 'status-error',
          not_applicable: 'status-na',
        }[f.status] ?? 'status-na';

      const rationaleHtml = f.rationale
        ? `<div class="sub"><strong>Rationale:</strong> ${escapeHtml(f.rationale)}</div>`
        : '';

      return `
        <tr>
          <td class="mono">${escapeHtml(f.check_id)}</td>
          <td><strong>${escapeHtml(f.title)}</strong><div class="sub">${escapeHtml(f.explanation)}</div></td>
          <td class="mono">${escapeHtml(f.resource)}</td>
          <td>${escapeHtml(f.auth_context)}</td>
          <td><span class="status ${statusClass}">${escapeHtml(f.status)}</span></td>
          <td>${escapeHtml(f.severity || '—')}</td>
          <td class="mono small">${escapeHtml(f.evidence)}</td>
          <td>${escapeHtml(f.remediation || '—')}${rationaleHtml}</td>
        </tr>`;
    })
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Security Assessment Report - ${escapeHtml(scan.scan_id)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; }
    .container { max-width: 1200px; margin: 0 auto; }
    header { border-bottom: 1px solid #334155; padding-bottom: 20px; margin-bottom: 24px; }
    h1 { margin: 0 0 8px 0; font-size: 24px; color: #f8fafc; }
    .meta { color: #94a3b8; font-size: 13px; }
    .grid { display: grid; grid-template-columns: repeat(6, 1fr); gap: 12px; margin-bottom: 28px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; }
    .card .label { font-size: 11px; color: #94a3b8; margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.04em; }
    .card .val { font-size: 22px; font-weight: 700; color: #f8fafc; font-variant-numeric: tabular-nums; }
    table { width: 100%; border-collapse: collapse; background: #111827; border: 1px solid #334155; font-size: 13px; }
    th, td { text-align: left; padding: 12px; border-bottom: 1px solid #1f2937; vertical-align: top; }
    th { background: #1e293b; color: #cbd5e1; font-weight: 600; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    .small { font-size: 12px; word-break: break-word; }
    .sub { color: #94a3b8; font-size: 12px; margin-top: 4px; }
    .status { font-weight: 600; text-transform: uppercase; font-size: 11px; }
    .status-pass { color: #4ade80; }
    .status-fail { color: #f87171; }
    .status-inconclusive { color: #fbbf24; }
    .status-error { color: #fb923c; }
    .status-na { color: #94a3b8; }
    footer { margin-top: 24px; color: #64748b; font-size: 12px; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>SecOps Web Application Security Assessment Report</h1>
      <div class="meta">
        Scan ID: ${escapeHtml(scan.scan_id)} &middot;
        Target: ${escapeHtml(scan.target_origin)} &middot;
        Mode: ${escapeHtml(scan.scan_mode)} &middot;
        Status: ${escapeHtml(scan.status)} &middot;
        Completed: ${escapeHtml(scan.completed_at)}
      </div>
    </header>
    <section class="grid">
      <div class="card"><div class="label">Score</div><div class="val">${escapeHtml(scoreDisplay)}</div></div>
      <div class="card"><div class="label">Total</div><div class="val">${escapeHtml(scan.summary.total_checks)}</div></div>
      <div class="card"><div class="label">Pass</div><div class="val">${escapeHtml(scan.summary.passed)}</div></div>
      <div class="card"><div class="label">Fail</div><div class="val">${escapeHtml(scan.summary.failed)}</div></div>
      <div class="card"><div class="label">Inconclusive</div><div class="val">${escapeHtml(scan.summary.inconclusive)}</div></div>
      <div class="card"><div class="label">Error</div><div class="val">${escapeHtml(scan.summary.error)}</div></div>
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
        ${rows || '<tr><td colspan="8">No findings recorded.</td></tr>'}
      </tbody>
    </table>
    <footer>
      Authentication credentials, cookies, and session token values are excluded from this report.
      Generated from the exact same finding data served by the JSON and CSV endpoints.
    </footer>
  </div>
</body>
</html>`;
}

export function renderCsvReport(scan: ScanRecord): string {
  const columns = [
    'scan_id',
    'target_origin',
    'scan_mode',
    'scan_status',
    'check_id',
    'title',
    'resource',
    'auth_context',
    'status',
    'severity',
    'evidence',
    'explanation',
    'remediation',
    'rationale',
  ];

  const lines = [columns.join(',')];
  for (const f of scan.findings) {
    lines.push(
      [
        scan.scan_id,
        scan.target_origin,
        scan.scan_mode,
        scan.status,
        f.check_id,
        f.title,
        f.resource,
        f.auth_context,
        f.status,
        f.severity,
        f.evidence,
        f.explanation,
        f.remediation,
        f.rationale,
      ]
        .map(csvEscapeField)
        .join(','),
    );
  }
  return `${lines.join('\r\n')}\r\n`;
}
