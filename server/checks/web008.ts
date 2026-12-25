import type {SafeHttpClient} from '../httpClient.ts';
import type {Finding, ScanConfig} from '../types.ts';

function hasDebugTraceKey(value: unknown): boolean {
  if (Array.isArray(value)) {
    return value.some((item) => hasDebugTraceKey(item));
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k.toLowerCase() === 'debug_trace') return true;
      if (hasDebugTraceKey(v)) return true;
    }
  }
  return false;
}

function exposesDebugTrace(body: string): boolean {
  if (!body) return false;
  try {
    return hasDebugTraceKey(JSON.parse(body));
  } catch {
    return body.toLowerCase().includes('debug_trace');
  }
}

export async function runWeb008(client: SafeHttpClient, config: ScanConfig): Promise<Finding> {
  const resource = config.paths.diagnostics;
  try {
    const resp = await client.get(resource);
    if (resp.statusCode === 404 || resp.statusCode === 410) {
      return {
        check_id: 'WEB-008',
        title: 'Diagnostic disclosure',
        resource,
        auth_context: 'public',
        status: 'inconclusive',
        evidence: `HTTP ${resp.statusCode}`,
        explanation: 'Diagnostics endpoint is missing (coverage gap); error disclosure could not be assessed.',
        remediation: '',
        severity: '',
        rationale: '',
      };
    }

    if (exposesDebugTrace(resp.text)) {
      return {
        check_id: 'WEB-008',
        title: 'Diagnostic disclosure',
        resource,
        auth_context: 'public',
        status: 'fail',
        evidence: `HTTP ${resp.statusCode}; synthetic debug_trace field exposed`,
        explanation: 'Response body exposed internal diagnostic data via the debug_trace field.',
        remediation:
          'Return generic error messages to callers and write stack traces strictly to protected server-side logs.',
        severity: 'Medium',
        rationale: 'Verbose diagnostic fields reveal internal file paths, frameworks, and runtime state to untrusted users.',
      };
    }

    return {
      check_id: 'WEB-008',
      title: 'Diagnostic disclosure',
      resource,
      auth_context: 'public',
      status: 'pass',
      evidence: `HTTP ${resp.statusCode}; no debug_trace field observed`,
      explanation:
        'Endpoint returned a response without exposing the synthetic debug_trace field. Note: HTTP 500 alone does not fail this check.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  } catch (err) {
    return {
      check_id: 'WEB-008',
      title: 'Diagnostic disclosure',
      resource,
      auth_context: 'public',
      status: 'error',
      evidence: err instanceof Error ? err.message : 'Request failed',
      explanation: 'Unable to retrieve diagnostics endpoint due to a request or origin error.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }
}
