import type {AuthResult, Finding, ScanConfig} from '../types.ts';

export function runWeb004(analystAuth: AuthResult, config: ScanConfig): Finding {
  const resource = config.login_url;
  const cookieName = config.session_cookie_name;

  if (analystAuth.error) {
    return {
      check_id: 'WEB-004',
      title: 'Session cookie SameSite',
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
      check_id: 'WEB-004',
      title: 'Session cookie SameSite',
      resource,
      auth_context: 'analyst',
      status: 'inconclusive',
      evidence: analystAuth.reason,
      explanation: 'Login could not be verified, so the session cookie SameSite attribute cannot be assessed reliably.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }

  const meta = analystAuth.cookieMetadata;
  if (!meta) {
    return {
      check_id: 'WEB-004',
      title: 'Session cookie SameSite',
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

  const raw = meta.sameSite;
  const norm = raw ? raw.trim().toLowerCase() : '';

  if (norm === 'lax' || norm === 'strict') {
    const limitation =
      norm === 'strict'
        ? 'SameSite=Strict blocks cookies on all cross-site requests. SameSite does not protect against same-site subdomain attacks or replace anti-CSRF tokens.'
        : 'Limitation: SameSite=Lax still transmits the cookie on top-level cross-site GET navigations. SameSite does not protect against same-site subdomain attacks or replace anti-CSRF tokens.';
    return {
      check_id: 'WEB-004',
      title: 'Session cookie SameSite',
      resource,
      auth_context: 'analyst',
      status: 'pass',
      evidence: `Cookie '${cookieName}': SameSite=${raw} (value redacted)`,
      explanation: limitation,
      remediation: '',
      severity: '',
      rationale: '',
    };
  }

  return {
    check_id: 'WEB-004',
    title: 'Session cookie SameSite',
    resource,
    auth_context: 'analyst',
    status: 'fail',
    evidence: `Cookie '${cookieName}': ${raw ? `SameSite=${raw}` : 'SameSite=missing'} (value redacted)`,
    explanation:
      'Configured session cookie does not enforce SameSite=Lax or SameSite=Strict. Policy limitation: missing attributes rely on inconsistent browser defaults, and SameSite=None sends cookies cross-site.',
    remediation: `Configure '${cookieName}' with SameSite=Lax or SameSite=Strict and pair state-changing routes with anti-CSRF tokens.`,
    severity: 'Medium',
    rationale: 'Missing or permissive SameSite attributes increase exposure to cross-site request forgery attacks.',
  };
}
