import type {SafeHttpClient} from '../httpClient.ts';
import type {Finding, ScanConfig} from '../types.ts';

export async function runWeb002(client: SafeHttpClient, config: ScanConfig): Promise<Finding> {
  const resource = config.paths.catalog;
  try {
    const resp = await client.get(resource);
    if (resp.statusCode === 404 || resp.statusCode === 410) {
      return {
        check_id: 'WEB-002',
        title: 'MIME sniffing protection',
        resource,
        auth_context: 'public',
        status: 'inconclusive',
        evidence: `HTTP ${resp.statusCode}`,
        explanation: 'Target resource is missing (coverage gap); X-Content-Type-Options could not be evaluated.',
        remediation: '',
        severity: '',
        rationale: '',
      };
    }

    const headerVal = resp.headers['x-content-type-options'];
    const normalized = headerVal ? headerVal.trim().toLowerCase() : '';

    if (normalized === 'nosniff') {
      return {
        check_id: 'WEB-002',
        title: 'MIME sniffing protection',
        resource,
        auth_context: 'public',
        status: 'pass',
        evidence: 'X-Content-Type-Options: nosniff',
        explanation: 'Required header present with exact nosniff directive.',
        remediation: '',
        severity: '',
        rationale: '',
      };
    }

    return {
      check_id: 'WEB-002',
      title: 'MIME sniffing protection',
      resource,
      auth_context: 'public',
      status: 'fail',
      evidence: headerVal ? `X-Content-Type-Options: ${headerVal.trim()}` : 'X-Content-Type-Options: missing',
      explanation: "X-Content-Type-Options is missing or does not equal 'nosniff'.",
      remediation: "Add the response header 'X-Content-Type-Options: nosniff' across application responses.",
      severity: 'Low',
      rationale: 'Without nosniff, browsers may MIME-sniff non-executable responses and interpret them as scripts or HTML.',
    };
  } catch (err) {
    return {
      check_id: 'WEB-002',
      title: 'MIME sniffing protection',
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
