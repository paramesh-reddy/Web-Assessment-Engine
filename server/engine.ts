import crypto from 'node:crypto';
import {authenticateSession} from './authentication.ts';
import {runWeb001} from './checks/web001.ts';
import {runWeb002} from './checks/web002.ts';
import {runWeb003} from './checks/web003.ts';
import {runWeb004} from './checks/web004.ts';
import {runWeb005} from './checks/web005.ts';
import {runWeb006} from './checks/web006.ts';
import {runWeb007} from './checks/web007.ts';
import {runWeb008} from './checks/web008.ts';
import {SafeHttpClient} from './httpClient.ts';
import type {Finding, SafeScanConfig, ScanConfig, ScanRecord, ScanStatus, ScanSummary} from './types.ts';

function computeSummary(findings: Finding[]): ScanSummary {
  const passed = findings.filter((f) => f.status === 'pass').length;
  const failed = findings.filter((f) => f.status === 'fail').length;
  const inconclusive = findings.filter((f) => f.status === 'inconclusive').length;
  const error = findings.filter((f) => f.status === 'error').length;
  const not_applicable = findings.filter((f) => f.status === 'not_applicable').length;
  const applicable = passed + failed;
  return {
    total_checks: findings.length,
    passed,
    failed,
    inconclusive,
    error,
    not_applicable,
    security_score: applicable > 0 ? Math.round((passed / applicable) * 100) : null,
  };
}

function determineFinalStatus(findings: Finding[]): ScanStatus {
  if (findings.length === 0) return 'failed';
  const errorCount = findings.filter((f) => f.status === 'error').length;
  if (errorCount === 0) return 'completed';
  if (errorCount === findings.length) return 'failed';
  return 'partial';
}

function toSafeConfig(config: ScanConfig): SafeScanConfig {
  return {
    target_origin: config.target_origin,
    scan_mode: config.scan_mode,
    paths: {...config.paths},
    login_url: config.login_url,
    username_field: config.username_field,
    password_field: config.password_field,
    session_cookie_name: config.session_cookie_name,
    verify_endpoint: config.verify_endpoint,
    analyst_configured: Boolean(config.analyst.username && config.analyst.password),
    admin_configured: Boolean(config.admin.username && config.admin.password),
    timeout_seconds: config.timeout_seconds,
  };
}

async function safeRun(
  checkId: string,
  title: string,
  resource: string,
  authContext: string,
  fn: () => Promise<Finding> | Finding,
): Promise<Finding> {
  try {
    return await fn();
  } catch (err) {
    return {
      check_id: checkId,
      title,
      resource,
      auth_context: authContext,
      status: 'error',
      evidence: `Unexpected error during check execution: ${err instanceof Error ? err.name : 'Error'}`,
      explanation: 'The check encountered an unexpected runtime failure; other completed checks were preserved.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }
}

export async function runAssessmentScan(config: ScanConfig): Promise<ScanRecord> {
  const scanId = crypto.randomUUID();
  const startedAt = new Date().toISOString();
  const findings: Finding[] = [];

  // Separate isolated HTTP clients per privilege context.
  const publicClient = new SafeHttpClient(config.target_origin, config.timeout_seconds, config.max_redirects);

  findings.push(await safeRun('WEB-001', 'Framing protection', config.paths.catalog, 'public', () => runWeb001(publicClient, config)));
  findings.push(await safeRun('WEB-002', 'MIME sniffing protection', config.paths.catalog, 'public', () => runWeb002(publicClient, config)));

  if (config.scan_mode === 'full') {
    const analystClient = new SafeHttpClient(config.target_origin, config.timeout_seconds, config.max_redirects);
    const analystAuth = await authenticateSession(analystClient, config, config.analyst, 'analyst');

    findings.push(await safeRun('WEB-003', 'Session cookie HttpOnly', config.login_url, 'analyst', () => runWeb003(analystAuth, config)));
    findings.push(await safeRun('WEB-004', 'Session cookie SameSite', config.login_url, 'analyst', () => runWeb004(analystAuth, config)));

    findings.push(await safeRun('WEB-005', 'Authentication enforcement', config.paths.private_profile, 'public', () => runWeb005(publicClient, config)));

    const adminClient = new SafeHttpClient(config.target_origin, config.timeout_seconds, config.max_redirects);
    const adminAuth = await authenticateSession(adminClient, config, config.admin, 'admin');

    findings.push(
      await safeRun('WEB-006', 'Role enforcement', config.paths.admin, 'admin/analyst', () =>
        runWeb006(analystClient, adminClient, analystAuth, adminAuth, config),
      ),
    );
    findings.push(
      await safeRun('WEB-007', 'Sensitive response caching', config.paths.private_profile, 'analyst', () =>
        runWeb007(analystClient, analystAuth, config),
      ),
    );
  } else {
    findings.push(await safeRun('WEB-005', 'Authentication enforcement', config.paths.private_profile, 'public', () => runWeb005(publicClient, config)));
  }

  findings.push(await safeRun('WEB-008', 'Diagnostic disclosure', config.paths.diagnostics, 'public', () => runWeb008(publicClient, config)));

  findings.sort((a, b) => a.check_id.localeCompare(b.check_id));

  return {
    scan_id: scanId,
    target_origin: config.target_origin,
    scan_mode: config.scan_mode,
    status: determineFinalStatus(findings),
    started_at: startedAt,
    completed_at: new Date().toISOString(),
    config: toSafeConfig(config),
    summary: computeSummary(findings),
    findings,
  };
}
