import {OriginViolationError, RequestExecutionError, SafeHttpClient} from './httpClient.ts';
import type {AuthResult, CredentialConfig, ScanConfig} from './types.ts';

function responseRejectsLogin(body: string): boolean {
  if (!body) return false;
  try {
    const data = JSON.parse(body) as Record<string, unknown>;
    return Boolean(data && typeof data === 'object' && !Array.isArray(data) && data.authenticated === false);
  } catch {
    return false;
  }
}

function responseConfirmsUser(body: string, expectedUsername: string, roleLabel = ''): boolean {
  if (!body) return false;
  const expected = expectedUsername.toLowerCase();
  const expectedRole = roleLabel.toLowerCase();
  try {
    const data = JSON.parse(body) as Record<string, unknown>;
    if (data && typeof data === 'object' && !Array.isArray(data)) {
      if (data.authenticated === false) return false;
      if (data.authenticated === true) return true;
      if (typeof data.role === 'string' && data.role.trim()) {
        const normRole = data.role.trim().toLowerCase();
        if (!expectedRole || normRole === expectedRole || normRole === expected) return true;
      }
      for (const key of ['username', 'user', 'sub', 'identity']) {
        const value = data[key];
        if (typeof value === 'string' && value.toLowerCase() === expected) return true;
        if (value && typeof value === 'object') {
          const nested = value as Record<string, unknown>;
          const nestedName = nested.username ?? nested.user;
          if (typeof nestedName === 'string' && nestedName.toLowerCase() === expected) return true;
        }
      }
      return false;
    }
  } catch {
    // Fall through to text check.
  }

  const lower = body.toLowerCase();
  if (lower.includes('not authenticated') || lower.includes('unauthenticated')) return false;
  return lower.includes(expected);
}

export async function authenticateSession(
  client: SafeHttpClient,
  config: ScanConfig,
  credentials: CredentialConfig,
  roleLabel: string,
): Promise<AuthResult> {
  if (!credentials.username || !credentials.password) {
    return {
      authenticated: false,
      verified: false,
      reason: `${roleLabel.charAt(0).toUpperCase() + roleLabel.slice(1)} credentials were not supplied in scan configuration.`,
      cookieMetadata: null,
    };
  }

  const payload: Record<string, string> = {
    [config.username_field]: credentials.username,
    [config.password_field]: credentials.password,
  };

  let loginStatus: number;
  let loginBody = '';
  try {
    const loginResp = await client.postForm(config.login_url, payload, false);
    loginStatus = loginResp.statusCode;
    loginBody = loginResp.text;
  } catch (err) {
    const msg =
      err instanceof OriginViolationError
        ? `Login blocked by origin policy: ${err.message}`
        : `Login request failed: ${err instanceof RequestExecutionError ? err.message : 'RequestError'}`;
    return {authenticated: false, verified: false, reason: msg, cookieMetadata: null, error: true};
  }

  if (loginStatus === 401 || loginStatus === 403) {
    return {
      authenticated: false,
      verified: false,
      reason: `Login rejected for ${roleLabel} account (HTTP ${loginStatus}).`,
      cookieMetadata: null,
      loginStatus,
    };
  }
  if (loginStatus === 404) {
    return {
      authenticated: false,
      verified: false,
      reason: 'Login endpoint returned HTTP 404 (coverage gap).',
      cookieMetadata: null,
      loginStatus,
    };
  }
  if (loginStatus >= 500) {
    return {
      authenticated: false,
      verified: false,
      reason: `Login endpoint returned HTTP ${loginStatus}.`,
      cookieMetadata: null,
      loginStatus,
    };
  }
  if (responseRejectsLogin(loginBody)) {
    return {
      authenticated: false,
      verified: false,
      reason: `Login rejected for ${roleLabel} account (authenticated=false).`,
      cookieMetadata: null,
      loginStatus,
    };
  }

  const cookieMetadata = client.getCookieMetadata(config.session_cookie_name);

  try {
    const verifyResp = await client.get(config.verify_endpoint, true);
    if (verifyResp.statusCode !== 200) {
      return {
        authenticated: false,
        verified: false,
        reason: `Session verification at ${config.verify_endpoint} returned HTTP ${verifyResp.statusCode}; authenticated state could not be confirmed.`,
        cookieMetadata,
        loginStatus,
        verifyStatus: verifyResp.statusCode,
      };
    }
    if (!responseConfirmsUser(verifyResp.text, credentials.username, roleLabel)) {
      return {
        authenticated: false,
        verified: false,
        reason: `Session verification endpoint ${config.verify_endpoint} returned HTTP 200 but did not confirm an authenticated session.`,
        cookieMetadata,
        loginStatus,
        verifyStatus: verifyResp.statusCode,
      };
    }
    return {
      authenticated: true,
      verified: true,
      reason: `Authenticated and verified ${roleLabel} session via ${config.verify_endpoint}.`,
      cookieMetadata,
      loginStatus,
      verifyStatus: verifyResp.statusCode,
    };
  } catch (err) {
    const msg =
      err instanceof OriginViolationError
        ? `Session verification blocked by origin policy: ${err.message}`
        : `Session verification request failed: ${err instanceof RequestExecutionError ? err.message : 'RequestError'}`;
    return {
      authenticated: false,
      verified: false,
      reason: msg,
      cookieMetadata,
      loginStatus,
      error: true,
    };
  }
}
