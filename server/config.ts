import type {ResourcePaths, ScanConfig, ScanMode} from './types.ts';

export const DEFAULT_PATHS: ResourcePaths = {
  catalog: '/catalog',
  login: '/login',
  whoami: '/whoami',
  private_profile: '/private/profile',
  admin: '/admin',
  diagnostics: '/diagnostics',
};

export const DEFAULT_ALLOWED_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

export const DEFAULT_TIMEOUT_SECONDS = Math.max(
  0.5,
  Math.min(Number(process.env.SCAN_TIMEOUT_SECONDS || 5), 30),
);
export const DEFAULT_MAX_REDIRECTS = 5;
export const DEFAULT_DB_PATH = process.env.SCAN_DB_PATH || 'data/secops.db';

const ENV_ALLOWED_ORIGINS = new Set(
  (process.env.ALLOWED_TARGET_ORIGINS || '')
    .split(',')
    .map((s) => s.trim().replace(/\/+$/, ''))
    .filter(Boolean),
);

export const PROTECTED_PROFILE_INDICATORS = new Set([
  'email',
  'username',
  'user',
  'profile',
  'role',
  'account_id',
  'full_name',
  'display_name',
  'department',
  'private_profile',
]);

export const ADMIN_RECORD_INDICATORS = new Set([
  'admin_record',
  'admin_only',
  'audit_log',
  'role_config',
  'users',
  'admin_panel',
  'system_settings',
  'privileged_records',
  'secret_note',
  'administrator',
]);

export function normalizeOrigin(rawUrl: string): string {
  if (!rawUrl || typeof rawUrl !== 'string') {
    throw new Error('Target origin must be a non-empty URL string.');
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Target origin must be a valid URL such as http://127.0.0.1:8081.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Target origin must use http:// or https://.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Target origin must not embed credentials.');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('Target origin must not contain query parameters or fragments.');
  }
  if (parsed.pathname !== '/' && parsed.pathname !== '') {
    throw new Error('Target origin must specify only scheme, host, and optional port.');
  }

  const normalized = parsed.origin;
  const hostname = parsed.hostname.toLowerCase();

  if (!ENV_ALLOWED_ORIGINS.has(normalized) && !DEFAULT_ALLOWED_HOSTS.has(hostname)) {
    throw new Error(
      'Only authorized loopback lab origins (127.0.0.1, localhost, ::1) or explicitly configured ALLOWED_TARGET_ORIGINS may be assessed.',
    );
  }
  return normalized;
}

export function validateResourcePath(rawPath: string, label: string): string {
  if (!rawPath || typeof rawPath !== 'string') {
    throw new Error(`${label} must be a non-empty string.`);
  }
  const cleaned = rawPath.trim();
  if (!cleaned.startsWith('/') || cleaned.startsWith('//')) {
    throw new Error(`${label} must start with a single '/'.`);
  }
  if (cleaned.includes('://') || cleaned.includes('\\') || /[\r\n\0]/.test(cleaned)) {
    throw new Error(`${label} must be a valid relative path on the target origin.`);
  }
  return cleaned;
}

export function parseScanConfig(payload: Record<string, unknown>): ScanConfig {
  const target_origin = normalizeOrigin(String(payload.target_origin ?? ''));

  const modeRaw = String(payload.scan_mode ?? 'full').trim().toLowerCase();
  if (modeRaw !== 'public' && modeRaw !== 'full') {
    throw new Error("scan_mode must be 'public' or 'full'.");
  }
  const scan_mode: ScanMode = modeRaw;

  const rawPaths =
    payload.paths && typeof payload.paths === 'object' && !Array.isArray(payload.paths)
      ? (payload.paths as Record<string, unknown>)
      : {};

  const paths: ResourcePaths = {
    catalog: validateResourcePath(String(rawPaths.catalog ?? DEFAULT_PATHS.catalog), 'paths.catalog'),
    login: validateResourcePath(String(rawPaths.login ?? DEFAULT_PATHS.login), 'paths.login'),
    whoami: validateResourcePath(String(rawPaths.whoami ?? DEFAULT_PATHS.whoami), 'paths.whoami'),
    private_profile: validateResourcePath(
      String(rawPaths.private_profile ?? DEFAULT_PATHS.private_profile),
      'paths.private_profile',
    ),
    admin: validateResourcePath(String(rawPaths.admin ?? DEFAULT_PATHS.admin), 'paths.admin'),
    diagnostics: validateResourcePath(String(rawPaths.diagnostics ?? DEFAULT_PATHS.diagnostics), 'paths.diagnostics'),
  };

  const login_url = validateResourcePath(String(payload.login_url ?? paths.login), 'login_url');
  const verify_endpoint = validateResourcePath(String(payload.verify_endpoint ?? paths.whoami), 'verify_endpoint');

  const username_field = String(payload.username_field ?? 'username').trim();
  const password_field = String(payload.password_field ?? 'password').trim();
  const session_cookie_name = String(payload.session_cookie_name ?? 'lab_session').trim();
  if (!username_field || !password_field || !session_cookie_name) {
    throw new Error('Form field names and session cookie name must be non-empty.');
  }

  // Credentials come strictly from request payload configuration, never hardcoded.
  const analystUsername = String(payload.username ?? payload.analyst_username ?? '');
  const analystPassword = String(payload.password ?? payload.analyst_password ?? '');
  const adminUsername = String(payload.admin_username ?? '');
  const adminPassword = String(payload.admin_password ?? '');

  const rawTimeout = payload.timeout_seconds ?? DEFAULT_TIMEOUT_SECONDS;
  const timeoutNum = Number(rawTimeout);
  if (!Number.isFinite(timeoutNum)) {
    throw new Error('timeout_seconds must be a number.');
  }

  return {
    target_origin,
    scan_mode,
    paths,
    login_url,
    username_field,
    password_field,
    session_cookie_name,
    verify_endpoint,
    analyst: {username: analystUsername, password: analystPassword},
    admin: {username: adminUsername, password: adminPassword},
    timeout_seconds: Math.max(0.5, Math.min(timeoutNum, 30)),
    max_redirects: DEFAULT_MAX_REDIRECTS,
  };
}

export function isPublicResource(path: string, publicPaths: string[]): boolean {
  const norm = (p: string) => p.split('?', 1)[0].replace(/\/+$/, '') || '/';
  const target = norm(path);
  return publicPaths.some((pub) => norm(pub) === target);
}
