import {Loader2, Play, Shield} from 'lucide-react';
import {type FormEvent, useState} from 'react';
import {startScan} from '../services/api.ts';
import type {ResourcePaths, ScanMode, ScanRecord} from '../types.ts';

interface NewScanPageProps {
  onScanComplete: (record: ScanRecord) => void;
}

const DEFAULT_PATHS: ResourcePaths = {
  catalog: '/catalog',
  login: '/login',
  whoami: '/whoami',
  private_profile: '/private/profile',
  admin: '/admin',
  diagnostics: '/diagnostics',
};

export function NewScanPage({onScanComplete}: NewScanPageProps) {
  const [targetOrigin, setTargetOrigin] = useState('http://127.0.0.1:8081');
  const [scanMode, setScanMode] = useState<ScanMode>('full');
  const [paths, setPaths] = useState<ResourcePaths>(DEFAULT_PATHS);
  const [loginUrl, setLoginUrl] = useState('/login');
  const [verifyEndpoint, setVerifyEndpoint] = useState('/whoami');
  const [usernameField, setUsernameField] = useState('username');
  const [passwordField, setPasswordField] = useState('password');
  const [sessionCookieName, setSessionCookieName] = useState('lab_session');
  const [analystUsername, setAnalystUsername] = useState('');
  const [analystPassword, setAnalystPassword] = useState('');
  const [adminUsername, setAdminUsername] = useState('');
  const [adminPassword, setAdminPassword] = useState('');
  const [timeoutSeconds, setTimeoutSeconds] = useState('5');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const record = await startScan({
        target_origin: targetOrigin.trim(),
        scan_mode: scanMode,
        paths,
        login_url: loginUrl.trim(),
        verify_endpoint: verifyEndpoint.trim(),
        username_field: usernameField.trim(),
        password_field: passwordField.trim(),
        session_cookie_name: sessionCookieName.trim(),
        username: analystUsername,
        password: analystPassword,
        admin_username: adminUsername,
        admin_password: adminPassword,
        timeout_seconds: Number(timeoutSeconds) || 5,
      });
      onScanComplete(record);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to execute scan.');
    } finally {
      setSubmitting(false);
    }
  };

  const updatePath = (key: keyof ResourcePaths, value: string) => {
    setPaths((prev) => ({...prev, [key]: value}));
  };

  return (
    <form onSubmit={handleSubmit} className="mx-auto max-w-4xl space-y-6">
      <div className="rounded-lg border border-slate-800/90 bg-[#101726] p-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Target Configuration</h2>
            <p className="mt-1 text-xs text-slate-400">
              Only authorized loopback comparison labs are permitted. Out-of-origin redirects are strictly blocked.
            </p>
          </div>
          <div className="flex items-center gap-1 rounded-md bg-[#0b1120] p-1">
            <button
              type="button"
              onClick={() => setTargetOrigin('http://127.0.0.1:8081')}
              className={`rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                targetOrigin === 'http://127.0.0.1:8081'
                  ? 'bg-blue-600/20 text-blue-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Mixed Lab :8081
            </button>
            <button
              type="button"
              onClick={() => setTargetOrigin('http://127.0.0.1:8082')}
              className={`rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                targetOrigin === 'http://127.0.0.1:8082'
                  ? 'bg-violet-600/20 text-violet-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Secure Lab :8082
            </button>
          </div>
        </div>

        <div className="mt-5 grid gap-4 sm:grid-cols-3">
          <div className="sm:col-span-2">
            <label htmlFor="targetOrigin" className="block text-xs font-medium text-slate-300">
              Authorized Target Origin
            </label>
            <input
              id="targetOrigin"
              type="url"
              required
              value={targetOrigin}
              onChange={(e) => setTargetOrigin(e.target.value)}
              placeholder="http://127.0.0.1:8081"
              className="mt-1.5 w-full rounded-md border border-slate-700/80 bg-[#0b1120] px-3 py-2 font-mono text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="timeoutSeconds" className="block text-xs font-medium text-slate-300">
              Request Timeout (s)
            </label>
            <input
              id="timeoutSeconds"
              type="number"
              min="0.5"
              max="30"
              step="0.5"
              value={timeoutSeconds}
              onChange={(e) => setTimeoutSeconds(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-slate-700/80 bg-[#0b1120] px-3 py-2 font-mono text-sm text-slate-100 tabular-nums focus:border-blue-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="mt-5">
          <div className="text-xs font-medium text-slate-300">Scan Mode</div>
          <div className="mt-2 grid gap-3 sm:grid-cols-2">
            <button
              type="button"
              onClick={() => setScanMode('public')}
              className={`rounded-md border p-4 text-left transition-colors ${
                scanMode === 'public'
                  ? 'border-blue-500 bg-blue-600/10'
                  : 'border-slate-800 bg-[#0b1120] hover:border-slate-700'
              }`}
            >
              <div className="text-sm font-semibold text-slate-100">Public Scan</div>
              <p className="mt-1 text-xs text-slate-400">
                Runs 4 unauthenticated checks: WEB-001, WEB-002, WEB-005, and WEB-008.
              </p>
            </button>
            <button
              type="button"
              onClick={() => setScanMode('full')}
              className={`rounded-md border p-4 text-left transition-colors ${
                scanMode === 'full'
                  ? 'border-violet-500 bg-violet-600/10'
                  : 'border-slate-800 bg-[#0b1120] hover:border-slate-700'
              }`}
            >
              <div className="text-sm font-semibold text-slate-100">Full Scan</div>
              <p className="mt-1 text-xs text-slate-400">
                Runs all 8 checks across isolated public, analyst, and admin sessions.
              </p>
            </button>
          </div>
        </div>
      </div>

      <div className="rounded-lg border border-slate-800/90 bg-[#101726] p-6">
        <h2 className="text-base font-semibold text-slate-100">Resource Paths</h2>
        <p className="mt-1 text-xs text-slate-400">
          Relative paths resolved strictly against the configured target origin.
        </p>

        <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {(
            [
              ['catalog', 'Catalog (WEB-001, WEB-002)'],
              ['login', 'Login Endpoint'],
              ['whoami', 'Session Verify Endpoint'],
              ['private_profile', 'Private Profile (WEB-005, WEB-007)'],
              ['admin', 'Admin Endpoint (WEB-006)'],
              ['diagnostics', 'Diagnostics (WEB-008)'],
            ] as Array<[keyof ResourcePaths, string]>
          ).map(([key, label]) => (
            <div key={key}>
              <label htmlFor={`path-${key}`} className="block text-xs font-medium text-slate-300">
                {label}
              </label>
              <input
                id={`path-${key}`}
                type="text"
                required
                value={paths[key]}
                onChange={(e) => {
                  updatePath(key, e.target.value);
                  if (key === 'login') setLoginUrl(e.target.value);
                  if (key === 'whoami') setVerifyEndpoint(e.target.value);
                }}
                className="mt-1.5 w-full rounded-md border border-slate-700/80 bg-[#0b1120] px-3 py-2 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-lg border border-slate-800/90 bg-[#101726] p-6">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Authentication &amp; Session Settings</h2>
            <p className="mt-1 text-xs text-slate-400">
              Credentials are sent only for this scan and are never logged, saved, or included in reports.
            </p>
          </div>
          <Shield className="h-4 w-4 shrink-0 text-slate-500" />
        </div>

        <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <div>
            <label htmlFor="loginUrl" className="block text-xs font-medium text-slate-300">
              Login URL Path
            </label>
            <input
              id="loginUrl"
              type="text"
              required
              value={loginUrl}
              onChange={(e) => setLoginUrl(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-slate-700/80 bg-[#0b1120] px-3 py-2 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="verifyEndpoint" className="block text-xs font-medium text-slate-300">
              Session Verification Endpoint
            </label>
            <input
              id="verifyEndpoint"
              type="text"
              required
              value={verifyEndpoint}
              onChange={(e) => setVerifyEndpoint(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-slate-700/80 bg-[#0b1120] px-3 py-2 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="cookieName" className="block text-xs font-medium text-slate-300">
              Session Cookie Name
            </label>
            <input
              id="cookieName"
              type="text"
              required
              value={sessionCookieName}
              onChange={(e) => setSessionCookieName(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-slate-700/80 bg-[#0b1120] px-3 py-2 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="usernameField" className="block text-xs font-medium text-slate-300">
              Username Form Field Name
            </label>
            <input
              id="usernameField"
              type="text"
              required
              value={usernameField}
              onChange={(e) => setUsernameField(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-slate-700/80 bg-[#0b1120] px-3 py-2 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="passwordField" className="block text-xs font-medium text-slate-300">
              Password Form Field Name
            </label>
            <input
              id="passwordField"
              type="text"
              required
              value={passwordField}
              onChange={(e) => setPasswordField(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-slate-700/80 bg-[#0b1120] px-3 py-2 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="mt-5 border-t border-slate-800/80 pt-5">
          <p className="mb-3 text-xs text-slate-400">
            For Full Scan authentication checks (WEB-003, WEB-004, WEB-006, WEB-007), enter the authorized lab accounts below. Leaving credentials blank marks authenticated checks inconclusive.
          </p>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-3">
              <div className="text-xs font-medium text-slate-200">Analyst Account</div>
              <input
                type="text"
                autoComplete="off"
                value={analystUsername}
                onChange={(e) => setAnalystUsername(e.target.value)}
                placeholder="Username (e.g. analyst)"
                className="w-full rounded-md border border-slate-700/80 bg-[#0b1120] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
              <input
                type="password"
                autoComplete="new-password"
                value={analystPassword}
                onChange={(e) => setAnalystPassword(e.target.value)}
                placeholder="Password"
                className="w-full rounded-md border border-slate-700/80 bg-[#0b1120] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>
            <div className="space-y-3">
              <div className="text-xs font-medium text-slate-200">Admin Account (WEB-006 Role Check)</div>
              <input
                type="text"
                autoComplete="off"
                value={adminUsername}
                onChange={(e) => setAdminUsername(e.target.value)}
                placeholder="Username (e.g. admin)"
                className="w-full rounded-md border border-slate-700/80 bg-[#0b1120] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
              <input
                type="password"
                autoComplete="new-password"
                value={adminPassword}
                onChange={(e) => setAdminPassword(e.target.value)}
                placeholder="Password"
                className="w-full rounded-md border border-slate-700/80 bg-[#0b1120] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-950/30 p-4 text-sm text-rose-200">
          {error}
        </div>
      )}

      <div className="flex items-center justify-end gap-3">
        <button
          type="submit"
          disabled={submitting}
          className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-6 py-2.5 text-sm font-medium text-white transition-colors hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {submitting ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" />
              Running Assessment...
            </>
          ) : (
            <>
              <Play className="h-4 w-4" />
              Start Scan
            </>
          )}
        </button>
      </div>
    </form>
  );
}
