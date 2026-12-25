import type {SafeHttpClient} from '../httpClient.ts';
import type {Finding, ScanConfig} from '../types.ts';

function parseFrameAncestors(csp: string | undefined): string | null {
  if (!csp) return null;
  for (const directive of csp.split(';')) {
    const trimmed = directive.trim();
    if (trimmed.toLowerCase().startsWith('frame-ancestors')) {
      const rest = trimmed.slice('frame-ancestors'.length).trim();
      return rest;
    }
  }
  return null;
}

function isRestrictiveFrameAncestors(value: string): boolean {
  const tokens = value
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (tokens.length === 0) return false;
  if (tokens.some((t) => ['*', 'http:', 'https:', 'data:'].includes(t))) return false;
  if (tokens.length === 1 && tokens[0] === "'none'") return true;
  if (tokens.includes("'self'")) return true;
  return tokens.every((t) => (t.startsWith('http://') || t.startsWith('https://')) && !t.includes('*'));
}

export async function runWeb001(client: SafeHttpClient, config: ScanConfig): Promise<Finding> {
  const resource = config.paths.catalog;
  try {
    const resp = await client.get(resource);
    if (resp.statusCode === 404 || resp.statusCode === 410) {
      return {
        check_id: 'WEB-001',
        title: 'Framing protection',
        resource,
        auth_context: 'public',
        status: 'inconclusive',
        evidence: `HTTP ${resp.statusCode}`,
        explanation: 'Target resource is missing (coverage gap); framing headers could not be evaluated.',
        remediation: '',
        severity: '',
        rationale: '',
      };
    }

    const csp = resp.headers['content-security-policy'];
    const xfo = resp.headers['x-frame-options'];
    const frameAncestors = parseFrameAncestors(csp);
    const xfoNorm = xfo ? xfo.trim().toUpperCase() : null;

    const evidence = [
      frameAncestors !== null ? `CSP frame-ancestors: ${frameAncestors}` : 'CSP frame-ancestors: missing',
      xfo ? `X-Frame-Options: ${xfo.trim()}` : 'X-Frame-Options: missing',
    ].join('; ');

    if (frameAncestors !== null) {
      if (isRestrictiveFrameAncestors(frameAncestors)) {
        let note =
          'Enforced CSP frame-ancestors blocks framing. Note: report-only CSP headers are ignored, and modern browsers prioritize frame-ancestors over X-Frame-Options.';
        if (frameAncestors.trim().toLowerCase() === "'self'") {
          note += " Allowing 'self' permits same-origin framing.";
        }
        return {
          check_id: 'WEB-001',
          title: 'Framing protection',
          resource,
          auth_context: 'public',
          status: 'pass',
          evidence,
          explanation: note,
          remediation: '',
          severity: '',
          rationale: '',
        };
      }
      return {
        check_id: 'WEB-001',
        title: 'Framing protection',
        resource,
        auth_context: 'public',
        status: 'fail',
        evidence,
        explanation:
          'An enforced CSP frame-ancestors directive is present but overly permissive. Modern browsers honor CSP frame-ancestors over X-Frame-Options.',
        remediation: "Set Content-Security-Policy: frame-ancestors 'none' (or 'self' if same-origin framing is required).",
        severity: 'Medium',
        rationale: 'Permissive framing policies expose users to clickjacking via malicious third-party iframes.',
      };
    }

    if (xfoNorm === 'DENY' || xfoNorm === 'SAMEORIGIN') {
      return {
        check_id: 'WEB-001',
        title: 'Framing protection',
        resource,
        auth_context: 'public',
        status: 'pass',
        evidence,
        explanation: `X-Frame-Options is set to ${xfoNorm}. Limitation: X-Frame-Options cannot express multiple allowed origins and is superseded by CSP frame-ancestors in modern browsers.`,
        remediation: '',
        severity: '',
        rationale: '',
      };
    }

    return {
      check_id: 'WEB-001',
      title: 'Framing protection',
      resource,
      auth_context: 'public',
      status: 'fail',
      evidence,
      explanation:
        'Neither an enforced restrictive CSP frame-ancestors directive nor X-Frame-Options DENY/SAMEORIGIN was observed.',
      remediation:
        "Configure Content-Security-Policy: frame-ancestors 'none' (or 'self') and optionally include X-Frame-Options: DENY for legacy browser support.",
      severity: 'Medium',
      rationale: 'Without framing restrictions, attackers can embed the page in a cross-origin frame to trick users into unintended clicks.',
    };
  } catch (err) {
    return {
      check_id: 'WEB-001',
      title: 'Framing protection',
      resource,
      auth_context: 'public',
      status: 'error',
      evidence: err instanceof Error ? err.message : 'Request failed',
      explanation: 'Unable to retrieve target resource due to a request or origin error.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }
}
