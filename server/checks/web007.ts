import {isPublicResource} from '../config.ts';
import type {SafeHttpClient} from '../httpClient.ts';
import type {AuthResult, Finding, ScanConfig} from '../types.ts';

function hasNoStore(cacheControl: string): boolean {
  return cacheControl
    .split(',')
    .map((part) => part.trim().toLowerCase().split('=', 1)[0])
    .includes('no-store');
}

export async function runWeb007(
  analystClient: SafeHttpClient,
  analystAuth: AuthResult,
  config: ScanConfig,
): Promise<Finding> {
  const resource = config.paths.private_profile;
  const publicPaths = [config.paths.catalog, config.paths.diagnostics, config.login_url];

  if (isPublicResource(resource, publicPaths)) {
    return {
      check_id: 'WEB-007',
      title: 'Sensitive response caching',
      resource,
      auth_context: 'analyst',
      status: 'not_applicable',
      evidence: 'Configured path is designated as a public resource.',
      explanation: 'Sensitive caching checks apply only to authenticated private resources, not public resources.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }

  if (analystAuth.error) {
    return {
      check_id: 'WEB-007',
      title: 'Sensitive response caching',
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
      check_id: 'WEB-007',
      title: 'Sensitive response caching',
      resource,
      auth_context: 'analyst',
      status: 'inconclusive',
      evidence: analystAuth.reason,
      explanation: 'Authenticated analyst session could not be verified; sensitive response caching cannot be evaluated.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }

  try {
    const resp = await analystClient.get(resource);
    if (resp.statusCode === 404 || resp.statusCode === 410) {
      return {
        check_id: 'WEB-007',
        title: 'Sensitive response caching',
        resource,
        auth_context: 'analyst',
        status: 'inconclusive',
        evidence: `HTTP ${resp.statusCode}`,
        explanation: 'Private profile resource is missing (coverage gap); Cache-Control could not be evaluated.',
        remediation: '',
        severity: '',
        rationale: '',
      };
    }

    if (resp.statusCode !== 200) {
      return {
        check_id: 'WEB-007',
        title: 'Sensitive response caching',
        resource,
        auth_context: 'analyst',
        status: 'inconclusive',
        evidence: `HTTP ${resp.statusCode}`,
        explanation: 'Authenticated request did not return HTTP 200 with sensitive content.',
        remediation: '',
        severity: '',
        rationale: '',
      };
    }

    const cacheControl = resp.headers['cache-control'];
    if (cacheControl && hasNoStore(cacheControl)) {
      return {
        check_id: 'WEB-007',
        title: 'Sensitive response caching',
        resource,
        auth_context: 'analyst',
        status: 'pass',
        evidence: `Cache-Control: ${cacheControl.trim()}`,
        explanation: 'Cache-Control includes the no-store directive for this authenticated sensitive response.',
        remediation: '',
        severity: '',
        rationale: '',
      };
    }

    return {
      check_id: 'WEB-007',
      title: 'Sensitive response caching',
      resource,
      auth_context: 'analyst',
      status: 'fail',
      evidence: cacheControl ? `Cache-Control: ${cacheControl.trim()}` : 'Cache-Control: missing',
      explanation: 'Authenticated sensitive response is missing the required Cache-Control: no-store directive.',
      remediation: "Return 'Cache-Control: no-store, private' on all authenticated responses containing sensitive data.",
      severity: 'Medium',
      rationale: 'Without no-store, browsers or shared caches may persist private user data on disk after logout.',
    };
  } catch (err) {
    return {
      check_id: 'WEB-007',
      title: 'Sensitive response caching',
      resource,
      auth_context: 'analyst',
      status: 'error',
      evidence: err instanceof Error ? err.message : 'Request failed',
      explanation: 'Request to private profile resource failed due to a transport or origin error.',
      remediation: '',
      severity: '',
      rationale: '',
    };
  }
}
