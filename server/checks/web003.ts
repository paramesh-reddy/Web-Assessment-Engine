import type {AuthResult, Finding, ScanConfig} from '../types.ts';

export function runWeb003(analystAuth: AuthResult, config: ScanConfig): Finding {
  const resource = config.login_url;
  const cookieName = config.session_cookie_name;

  if (analystAuth.error) {
    return {
      check_id: 'WEB-003',
      title: 'Session cookie HttpOnly',
      resource,
      auth_context: 'analyst',
      status: 'error',
      evidence: analystAuth.reason,
      explanation: 'Authentication request encountered a transport or origin error.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }

  if (!analystAuth.verified) {
    return {
      check_id: 'WEB-003',
      title: 'Session cookie HttpOnly',
      resource,
      auth_context: 'analyst',
      status: 'inconclusive',
      evidence: analystAuth.reason,
      explanation: 'Login could not be verified, so the session cookie HttpOnly attribute cannot be assessed reliably.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }

  const meta = analystAuth.cookieMetadata;
  if (!meta) {
    return {
      check_id: 'WEB-003',
      title: 'Session cookie HttpOnly',
      resource,
      auth_context: 'analyst',
      status: 'inconclusive',
      evidence: `Configured cookie '${cookieName}' not observed in login response Set-Cookie headers.`,
      explanation: 'The configured session cookie name did not appear in the Set-Cookie metadata during login.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }

  if (meta.httpOnly) {
    return {
      check_id: 'WEB-003',
      title: 'Session cookie HttpOnly',
      resource,
      auth_context: 'analyst',
      status: 'pass',
      evidence: `Cookie '${cookieName}': HttpOnly=present (value redacted)`,
      explanation: 'Configured session cookie includes the HttpOnly attribute, preventing JavaScript access via document.cookie.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }

  return {
    check_id: 'WEB-003',
    title: 'Session cookie HttpOnly',
    resource,
    auth_context: 'analyst',
    status: 'fail',
    evidence: `Cookie '${cookieName}': HttpOnly=missing (value redacted)`,
    explanation: 'Configured session cookie is missing the HttpOnly attribute.',
    remediation: `Set the HttpOnly flag when issuing the '${cookieName}' session cookie.`,
    severity: 'Medium',
    rationale: 'Without HttpOnly, client-side scripts (including XSS payloads) can read and exfiltrate the session identifier.',
  };
}
