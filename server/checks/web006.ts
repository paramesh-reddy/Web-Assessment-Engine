import {ADMIN_RECORD_INDICATORS} from '../config.ts';
import type {SafeHttpClient} from '../httpClient.ts';
import type {AuthResult, Finding, ScanConfig} from '../types.ts';

function containsAdminRecord(body: string): boolean {
  if (!body) return false;
  try {
    const parsed = JSON.parse(body) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      for (const [k, v] of Object.entries(obj)) {
        if (ADMIN_RECORD_INDICATORS.has(k.toLowerCase())) return true;
        if (v && typeof v === 'object' && !Array.isArray(v)) {
          if (Object.keys(v as Record<string, unknown>).some((nk) => ADMIN_RECORD_INDICATORS.has(nk.toLowerCase()))) {
            return true;
          }
        }
      }
      return obj.admin === true || obj.role === 'admin';
    }
  } catch {
    // Fall through.
  }
  const lower = body.toLowerCase();
  return ['admin_record', 'admin_only', 'administrator-only', 'audit_log', 'system_settings'].some((t) =>
    lower.includes(t),
  );
}

export async function runWeb006(
  analystClient: SafeHttpClient,
  adminClient: SafeHttpClient,
  analystAuth: AuthResult,
  adminAuth: AuthResult,
  config: ScanConfig,
): Promise<Finding> {
  const resource = config.paths.admin;

  if (adminAuth.error) {
    return {
      check_id: 'WEB-006',
      title: 'Role enforcement',
      resource,
      auth_context: 'admin/analyst',
      status: 'error',
      evidence: adminAuth.reason,
      explanation: 'Admin authentication encountered a transport or origin error.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }

  if (!adminAuth.verified) {
    return {
      check_id: 'WEB-006',
      title: 'Role enforcement',
      resource,
      auth_context: 'admin/analyst',
      status: 'inconclusive',
      evidence: adminAuth.reason,
      explanation: 'Admin session could not be verified, so baseline admin access to /admin could not be established.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }

  try {
    const adminResp = await adminClient.get(resource, false);
    if (adminResp.statusCode !== 200 || !containsAdminRecord(adminResp.text)) {
      const reason =
        adminResp.statusCode === 200
          ? 'Admin request returned HTTP 200 but did not contain an identifiable administrator-only record.'
          : `Admin baseline request returned HTTP ${adminResp.statusCode}; coverage gap or unexpected response prevented verifying admin access.`;
      return {
        check_id: 'WEB-006',
        title: 'Role enforcement',
        resource,
        auth_context: 'admin',
        status: 'inconclusive',
        evidence: `Admin HTTP ${adminResp.statusCode}`,
        explanation: reason,
        remediation: '',
        severity: '',
        rationale: '',
      };
    }
  } catch (err) {
    return {
      check_id: 'WEB-006',
      title: 'Role enforcement',
      resource,
      auth_context: 'admin',
      status: 'error',
      evidence: err instanceof Error ? err.message : 'Request failed',
      explanation: 'Admin verification request failed due to a transport or origin error.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }

  if (analystAuth.error) {
    return {
      check_id: 'WEB-006',
      title: 'Role enforcement',
      resource,
      auth_context: 'analyst',
      status: 'error',
      evidence: analystAuth.reason,
      explanation: 'Analyst authentication encountered a transport or origin error.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }

  if (!analystAuth.verified) {
    return {
      check_id: 'WEB-006',
      title: 'Role enforcement',
      resource,
      auth_context: 'analyst',
      status: 'inconclusive',
      evidence: analystAuth.reason,
      explanation: 'Analyst session could not be verified, so role boundary enforcement could not be tested.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }

  try {
    const analystResp = await analystClient.get(resource, false);
    if (analystResp.statusCode === 401 || analystResp.statusCode === 403) {
      return {
        check_id: 'WEB-006',
        title: 'Role enforcement',
        resource,
        auth_context: 'analyst',
        status: 'pass',
        evidence: `Admin HTTP 200 (record verified); Analyst HTTP ${analystResp.statusCode} (denied)`,
        explanation: 'Administrator accessed the protected record while the lower-privileged analyst session was denied.',
        remediation: '',
        severity: '',
        rationale: '',
      };
    }

    if (analystResp.statusCode === 200 && containsAdminRecord(analystResp.text)) {
      return {
        check_id: 'WEB-006',
        title: 'Role enforcement',
        resource,
        auth_context: 'analyst',
        status: 'fail',
        evidence: 'Admin HTTP 200 (record verified); Analyst HTTP 200 (protected record exposed)',
        explanation: 'Analyst session received the administrator-only record from the protected admin endpoint.',
        remediation: 'Enforce server-side role authorization on all admin endpoints and return HTTP 403 for non-admin sessions.',
        severity: 'High',
        rationale: 'Broken function-level authorization allows standard users to access privileged administrative records.',
      };
    }

    return {
      check_id: 'WEB-006',
      title: 'Role enforcement',
      resource,
      auth_context: 'analyst',
      status: 'inconclusive',
      evidence: `Admin HTTP 200; Analyst HTTP ${analystResp.statusCode}`,
      explanation: 'Analyst response neither clearly denied access nor exposed the protected administrator record.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  } catch (err) {
    return {
      check_id: 'WEB-006',
      title: 'Role enforcement',
      resource,
      auth_context: 'analyst',
      status: 'error',
      evidence: err instanceof Error ? err.message : 'Request failed',
      explanation: 'Analyst role-boundary request failed due to a transport or origin error.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }
}
