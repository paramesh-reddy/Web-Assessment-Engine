export type ResultStatus = 'pass' | 'fail' | 'inconclusive' | 'error' | 'not_applicable';
export type ScanStatus = 'completed' | 'partial' | 'failed';
export type ScanMode = 'public' | 'full';
export type PageKey = 'dashboard' | 'new-scan' | 'results' | 'reports';

export interface ResourcePaths {
  catalog: string;
  login: string;
  whoami: string;
  private_profile: string;
  admin: string;
  diagnostics: string;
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

export interface StartScanPayload {
  target_origin: string;
  scan_mode: ScanMode;
  paths: ResourcePaths;
  login_url: string;
  username_field: string;
  password_field: string;
  session_cookie_name: string;
  verify_endpoint: string;
  username: string;
  password: string;
  admin_username: string;
  admin_password: string;
  timeout_seconds: number;
}
