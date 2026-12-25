import {PROTECTED_PROFILE_INDICATORS} from '../config.ts';
import type {SafeHttpClient} from '../httpClient.ts';
import type {Finding, ScanConfig} from '../types.ts';

function containsProtectedProfile(body: string): boolean {
  if (!body) return false;
  try {
    const parsed = JSON.parse(body) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      for (const [k, v] of Object.entries(obj)) {
        if (PROTECTED_PROFILE_INDICATORS.has(k.toLowerCase())) return true;
        if (v && typeof v === 'object' && !Array.isArray(v)) {
          if (Object.keys(v as Record<string, unknown>).some((nk) => PROTECTED_PROFILE_INDICATORS.has(nk.toLowerCase()))) {
            return true;
          }
        }
      }
      return false;
    }
  } catch {
    // Fall through to text check.
  }

  const lower = body.toLowerCase();
  const hits = ['email', 'profile', 'account_id', 'department', 'role'].filter((t) => lower.includes(t));
  return hits.length >= 2;
}

export async function runWeb005(client: SafeHttpClient, config: ScanConfig): Promise<Finding> {
  const resource = config.paths.private_profile;
  try {
    const resp = await client.get(resource, false);

    if (resp.statusCode === 401 || resp.statusCode === 403) {
      return {
        check_id: 'WEB-005',
        title: 'Authentication enforcement',
        resource,
        auth_context: 'public',
        status: 'pass',
        evidence: `HTTP ${resp.statusCode}`,
        explanation: 'Unauthenticated request to protected profile resource was denied.',
        remediation: '',
        severity: '',
        rationale: '',
      };
    }

    if ([301, 302, 303, 307, 308].includes(resp.statusCode)) {
      const location = resp.headers.location || '';
      try {
        const locPath = new URL(location, config.target_origin).pathname.replace(/\/+$/, '');
        const loginPath = new URL(config.login_url, config.target_origin).pathname.replace(/\/+$/, '');
        if (locPath && locPath === loginPath) {
          return {
            check_id: 'WEB-005',
            title: 'Authentication enforcement',
            resource,
            auth_context: 'public',
            status: 'pass',
            evidence: `HTTP ${resp.statusCode} redirect to ${locPath}`,
            explanation: 'Unauthenticated request was redirected to the configured login endpoint.',
            remediation: '',
            severity: '',
            rationale: '',
          };
        }
      } catch {
        // Invalid location handled below.
      }
      return {
        check_id: 'WEB-005',
        title: 'Authentication enforcement',
        resource,
        auth_context: 'public',
        status: 'inconclusive',
        evidence: `HTTP ${resp.statusCode} redirect to ${location || 'unspecified'}`,
        explanation: 'Redirect destination did not clearly match the configured login endpoint.',
        remediation: '',
        severity: '',
        rationale: '',
      };
    }

    if (resp.statusCode === 404 || resp.statusCode === 410) {
      return {
        check_id: 'WEB-005',
        title: 'Authentication enforcement',
        resource,
        auth_context: 'public',
        status: 'inconclusive',
        evidence: `HTTP ${resp.statusCode}`,
        explanation: 'Protected profile resource is missing (coverage gap); authentication enforcement could not be confirmed.',
        remediation: '',
        severity: '',
        rationale: '',
      };
    }

    if (resp.statusCode === 200 && containsProtectedProfile(resp.text)) {
      return {
        check_id: 'WEB-005',
        title: 'Authentication enforcement',
        resource,
        auth_context: 'public',
        status: 'fail',
        evidence: 'HTTP 200 with protected synthetic profile fields returned unauthenticated',
        explanation: 'Unauthenticated request received sensitive synthetic profile information instead of an authentication denial.',
        remediation:
          'Require a verified server-side session before returning protected profile data, responding with HTTP 401 or redirecting to login.',
        severity: 'High',
        rationale: 'Missing authentication checks expose private user records to anonymous callers.',
      };
    }

    return {
      check_id: 'WEB-005',
      title: 'Authentication enforcement',
      resource,
      auth_context: 'public',
      status: 'inconclusive',
      evidence: `HTTP ${resp.statusCode}`,
      explanation: 'Response neither denied access clearly nor exposed recognizable synthetic profile fields.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  } catch (err) {
    return {
      check_id: 'WEB-005',
      title: 'Authentication enforcement',
      resource,
      auth_context: 'public',
      status: 'error',
      evidence: err instanceof Error ? err.message : 'Request failed',
      explanation: 'Unable to request private profile endpoint due to a transport or origin error.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }
}
