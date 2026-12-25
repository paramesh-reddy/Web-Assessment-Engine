export type ResultStatus = 'pass' | 'fail' | 'inconclusive' | 'error' | 'not_applicable';
export type ScanStatus = 'completed' | 'partial' | 'failed';
export type ScanMode = 'public' | 'full';

export interface ResourcePaths {
  catalog: string;
  login: string;
  whoami: string;
  private_profile: string;
  admin: string;
  diagnostics: string;
}

export interface CredentialConfig {
  username: string;
  password: string;
}

export interface ScanConfig {
  target_origin: string;
  scan_mode: ScanMode;
  paths: ResourcePaths;
  login_url: string;
  username_field: string;
  password_field: string;
  session_cookie_name: string;
  verify_endpoint: string;
  analyst: CredentialConfig;
  admin: CredentialConfig;
  timeout_seconds: number;
  max_redirects: number;
}

export interface SafeScanConfig {
  target_origin: string;
  scan_mode: ScanMode;
  paths: ResourcePaths;
  login_url: string;
  username_field: string;
  password_field: string;
  session_cookie_name: string;
  verify_endpoint: string;
  analyst_configured: boolean;
  admin_configured: boolean;
  timeout_seconds: number;
}

export interface Finding {
  check_id: string;
  title: string;
  resource: string;
  auth_context: string;
  status: ResultStatus;
  evidence: string;
  explanation: string;
  remediation: string;
  severity: string;
  rationale: string;
}

export interface ScanSummary {
  total_checks: number;
  passed: number;
  failed: number;
  inconclusive: number;
  error: number;
  not_applicable: number;
  security_score: number | null;
}

export interface ScanRecord {
  scan_id: string;
  target_origin: string;
  scan_mode: ScanMode;
  status: ScanStatus;
  started_at: string;
  completed_at: string;
  config: SafeScanConfig;
  summary: ScanSummary;
  findings: Finding[];
}

export interface CookieMetadata {
  name: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite: string | null;
}

export interface SafeHttpResponse {
  statusCode: number;
  headers: Record<string, string>;
  setCookies: string[];
  text: string;
  url: string;
  redirectHistory: string[];
}

export interface AuthResult {
  authenticated: boolean;
  verified: boolean;
  reason: string;
  cookieMetadata: CookieMetadata | null;
  loginStatus?: number;
  verifyStatus?: number;
  error?: boolean;
}
