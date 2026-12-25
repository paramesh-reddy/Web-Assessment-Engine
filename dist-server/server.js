// server.ts
import "dotenv/config";
import express from "express";
import path2 from "node:path";
import { fileURLToPath } from "node:url";

// server/config.ts
var DEFAULT_PATHS = {
  catalog: "/catalog",
  login: "/login",
  whoami: "/whoami",
  private_profile: "/private/profile",
  admin: "/admin",
  diagnostics: "/diagnostics"
};
var DEFAULT_ALLOWED_HOSTS = /* @__PURE__ */ new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);
var DEFAULT_TIMEOUT_SECONDS = Math.max(
  0.5,
  Math.min(Number(process.env.SCAN_TIMEOUT_SECONDS || 5), 30)
);
var DEFAULT_MAX_REDIRECTS = 5;
var DEFAULT_DB_PATH = process.env.SCAN_DB_PATH || "data/secops.db";
var ENV_ALLOWED_ORIGINS = new Set(
  (process.env.ALLOWED_TARGET_ORIGINS || "").split(",").map((s) => s.trim().replace(/\/+$/, "")).filter(Boolean)
);
var PROTECTED_PROFILE_INDICATORS = /* @__PURE__ */ new Set([
  "email",
  "username",
  "user",
  "profile",
  "role",
  "account_id",
  "full_name",
  "display_name",
  "department",
  "private_profile"
]);
var ADMIN_RECORD_INDICATORS = /* @__PURE__ */ new Set([
  "admin_record",
  "admin_only",
  "audit_log",
  "role_config",
  "users",
  "admin_panel",
  "system_settings",
  "privileged_records",
  "secret_note",
  "administrator"
]);
function normalizeOrigin(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    throw new Error("Target origin must be a non-empty URL string.");
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error("Target origin must be a valid URL such as http://127.0.0.1:8081.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Target origin must use http:// or https://.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Target origin must not embed credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("Target origin must not contain query parameters or fragments.");
  }
  if (parsed.pathname !== "/" && parsed.pathname !== "") {
    throw new Error("Target origin must specify only scheme, host, and optional port.");
  }
  const normalized = parsed.origin;
  const hostname = parsed.hostname.toLowerCase();
  if (!ENV_ALLOWED_ORIGINS.has(normalized) && !DEFAULT_ALLOWED_HOSTS.has(hostname)) {
    throw new Error(
      "Only authorized loopback lab origins (127.0.0.1, localhost, ::1) or explicitly configured ALLOWED_TARGET_ORIGINS may be assessed."
    );
  }
  return normalized;
}
function validateResourcePath(rawPath, label) {
  if (!rawPath || typeof rawPath !== "string") {
    throw new Error(`${label} must be a non-empty string.`);
  }
  const cleaned = rawPath.trim();
  if (!cleaned.startsWith("/") || cleaned.startsWith("//")) {
    throw new Error(`${label} must start with a single '/'.`);
  }
  if (cleaned.includes("://") || cleaned.includes("\\") || /[\r\n\0]/.test(cleaned)) {
    throw new Error(`${label} must be a valid relative path on the target origin.`);
  }
  return cleaned;
}
function parseScanConfig(payload) {
  const target_origin = normalizeOrigin(String(payload.target_origin ?? ""));
  const modeRaw = String(payload.scan_mode ?? "full").trim().toLowerCase();
  if (modeRaw !== "public" && modeRaw !== "full") {
    throw new Error("scan_mode must be 'public' or 'full'.");
  }
  const scan_mode = modeRaw;
  const rawPaths = payload.paths && typeof payload.paths === "object" && !Array.isArray(payload.paths) ? payload.paths : {};
  const paths = {
    catalog: validateResourcePath(String(rawPaths.catalog ?? DEFAULT_PATHS.catalog), "paths.catalog"),
    login: validateResourcePath(String(rawPaths.login ?? DEFAULT_PATHS.login), "paths.login"),
    whoami: validateResourcePath(String(rawPaths.whoami ?? DEFAULT_PATHS.whoami), "paths.whoami"),
    private_profile: validateResourcePath(
      String(rawPaths.private_profile ?? DEFAULT_PATHS.private_profile),
      "paths.private_profile"
    ),
    admin: validateResourcePath(String(rawPaths.admin ?? DEFAULT_PATHS.admin), "paths.admin"),
    diagnostics: validateResourcePath(String(rawPaths.diagnostics ?? DEFAULT_PATHS.diagnostics), "paths.diagnostics")
  };
  const login_url = validateResourcePath(String(payload.login_url ?? paths.login), "login_url");
  const verify_endpoint = validateResourcePath(String(payload.verify_endpoint ?? paths.whoami), "verify_endpoint");
  const username_field = String(payload.username_field ?? "username").trim();
  const password_field = String(payload.password_field ?? "password").trim();
  const session_cookie_name = String(payload.session_cookie_name ?? "lab_session").trim();
  if (!username_field || !password_field || !session_cookie_name) {
    throw new Error("Form field names and session cookie name must be non-empty.");
  }
  const analystUsername = String(payload.username ?? payload.analyst_username ?? "");
  const analystPassword = String(payload.password ?? payload.analyst_password ?? "");
  const adminUsername = String(payload.admin_username ?? "");
  const adminPassword = String(payload.admin_password ?? "");
  const rawTimeout = payload.timeout_seconds ?? DEFAULT_TIMEOUT_SECONDS;
  const timeoutNum = Number(rawTimeout);
  if (!Number.isFinite(timeoutNum)) {
    throw new Error("timeout_seconds must be a number.");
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
    analyst: { username: analystUsername, password: analystPassword },
    admin: { username: adminUsername, password: adminPassword },
    timeout_seconds: Math.max(0.5, Math.min(timeoutNum, 30)),
    max_redirects: DEFAULT_MAX_REDIRECTS
  };
}
function isPublicResource(path3, publicPaths) {
  const norm = (p) => p.split("?", 1)[0].replace(/\/+$/, "") || "/";
  const target = norm(path3);
  return publicPaths.some((pub) => norm(pub) === target);
}

// server/engine.ts
import crypto from "node:crypto";

// server/httpClient.ts
import http from "node:http";
import https from "node:https";
var OriginViolationError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "OriginViolationError";
  }
};
var RequestExecutionError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "RequestExecutionError";
  }
};
function extractOrigin(rawUrl) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new OriginViolationError(`Unsupported URL scheme: ${parsed.protocol}`);
  }
  return parsed.origin;
}
function parseSetCookieMetadata(rawHeaders) {
  const metadata = [];
  const valuesForJar = {};
  for (const raw of rawHeaders) {
    if (!raw || !raw.includes("=")) continue;
    const parts = raw.split(";").map((s) => s.trim());
    const eqIndex = parts[0].indexOf("=");
    if (eqIndex <= 0) continue;
    const name = parts[0].slice(0, eqIndex).trim();
    const val = parts[0].slice(eqIndex + 1).trim();
    if (!name) continue;
    let httpOnly = false;
    let secure = false;
    let sameSite = null;
    for (const attr of parts.slice(1)) {
      const lower = attr.toLowerCase();
      if (lower === "httponly") {
        httpOnly = true;
      } else if (lower === "secure") {
        secure = true;
      } else if (lower.startsWith("samesite=")) {
        sameSite = attr.slice(attr.indexOf("=") + 1).trim();
      }
    }
    metadata.push({ name, httpOnly, secure, sameSite });
    valuesForJar[name] = val;
  }
  return { metadata, valuesForJar };
}
var SafeHttpClient = class {
  constructor(authorizedOrigin, timeoutSeconds = 5, maxRedirects = 5) {
    this.cookieJar = /* @__PURE__ */ new Map();
    this.cookieMeta = /* @__PURE__ */ new Map();
    this.authorizedOrigin = extractOrigin(authorizedOrigin);
    this.timeoutMs = Math.round(Math.max(500, Math.min(timeoutSeconds * 1e3, 3e4)));
    this.maxRedirects = Math.max(0, Math.min(maxRedirects, 10));
  }
  resolveAndValidate(pathOrUrl, baseUrl) {
    let resolved;
    try {
      resolved = new URL(pathOrUrl, baseUrl || this.authorizedOrigin);
    } catch {
      throw new OriginViolationError(`Invalid destination URL: ${pathOrUrl}`);
    }
    if (resolved.protocol !== "http:" && resolved.protocol !== "https:") {
      throw new OriginViolationError(`Blocked unsupported redirect/request scheme: ${resolved.protocol}`);
    }
    if (resolved.origin !== this.authorizedOrigin) {
      throw new OriginViolationError(
        `Blocked outbound request outside authorized origin (${this.authorizedOrigin}): ${resolved.origin}`
      );
    }
    return resolved.toString();
  }
  getCookieMetadata(name) {
    return this.cookieMeta.get(name) ?? null;
  }
  buildCookieHeader() {
    if (this.cookieJar.size === 0) return void 0;
    return Array.from(this.cookieJar.entries()).map(([k, v]) => `${k}=${v}`).join("; ");
  }
  sendOnce(method, targetUrl, body, extraHeaders) {
    return new Promise((resolve, reject) => {
      const parsed = new URL(targetUrl);
      const transport = parsed.protocol === "https:" ? https : http;
      const headers = { ...extraHeaders };
      const cookieHeader = this.buildCookieHeader();
      if (cookieHeader) {
        headers.Cookie = cookieHeader;
      }
      if (body !== void 0) {
        headers["Content-Length"] = String(Buffer.byteLength(body));
      }
      const req = transport.request(
        parsed,
        {
          method,
          headers,
          timeout: this.timeoutMs
        },
        (res) => {
          const chunks = [];
          let totalBytes = 0;
          const MAX_BYTES = 2 * 1024 * 1024;
          res.on("data", (chunk) => {
            totalBytes += chunk.length;
            if (totalBytes <= MAX_BYTES) {
              chunks.push(chunk);
            }
          });
          res.on("end", () => {
            const rawSetCookie = res.headers["set-cookie"];
            const setCookies = Array.isArray(rawSetCookie) ? rawSetCookie : rawSetCookie ? [rawSetCookie] : [];
            const flatHeaders = {};
            for (const [k, v] of Object.entries(res.headers)) {
              if (k.toLowerCase() === "set-cookie") continue;
              if (Array.isArray(v)) {
                flatHeaders[k.toLowerCase()] = v.join(", ");
              } else if (v !== void 0) {
                flatHeaders[k.toLowerCase()] = String(v);
              }
            }
            resolve({
              statusCode: res.statusCode ?? 0,
              headers: flatHeaders,
              setCookies,
              text: Buffer.concat(chunks).toString("utf-8")
            });
          });
        }
      );
      req.on("timeout", () => {
        req.destroy(new RequestExecutionError(`Request timed out after ${this.timeoutMs}ms for ${targetUrl}`));
      });
      req.on("error", (err) => {
        if (err instanceof RequestExecutionError || err instanceof OriginViolationError) {
          reject(err);
        } else {
          reject(new RequestExecutionError(`Connection failed for ${targetUrl}: ${err.name || "Error"}`));
        }
      });
      if (body !== void 0) {
        req.write(body);
      }
      req.end();
    });
  }
  async request(method, pathOrUrl, options) {
    const followRedirects = options?.followRedirects ?? true;
    let currentUrl = this.resolveAndValidate(pathOrUrl);
    let currentMethod = method.toUpperCase();
    let body;
    let headers = {};
    if (options?.formData) {
      const params = new URLSearchParams(options.formData);
      body = params.toString();
      headers["Content-Type"] = "application/x-www-form-urlencoded";
    }
    const redirectHistory = [];
    const collectedSetCookies = [];
    for (let hop = 0; hop <= this.maxRedirects; hop += 1) {
      const resp = await this.sendOnce(currentMethod, currentUrl, body, headers);
      const { metadata, valuesForJar } = parseSetCookieMetadata(resp.setCookies);
      for (const m of metadata) {
        this.cookieMeta.set(m.name, m);
      }
      for (const [k, v] of Object.entries(valuesForJar)) {
        this.cookieJar.set(k, v);
      }
      collectedSetCookies.push(...resp.setCookies);
      const location = resp.headers.location;
      if (followRedirects && [301, 302, 303, 307, 308].includes(resp.statusCode) && location) {
        const nextUrl = this.resolveAndValidate(location, currentUrl);
        redirectHistory.push(nextUrl);
        currentUrl = nextUrl;
        if ([301, 302, 303].includes(resp.statusCode) && currentMethod !== "GET" && currentMethod !== "HEAD") {
          currentMethod = "GET";
          body = void 0;
          headers = {};
        }
        continue;
      }
      return {
        statusCode: resp.statusCode,
        headers: resp.headers,
        setCookies: collectedSetCookies,
        text: resp.text,
        url: currentUrl,
        redirectHistory
      };
    }
    throw new RequestExecutionError(`Exceeded maximum redirect hops (${this.maxRedirects}) on authorized origin.`);
  }
  get(pathOrUrl, followRedirects = true) {
    return this.request("GET", pathOrUrl, { followRedirects });
  }
  postForm(pathOrUrl, formData, followRedirects = false) {
    return this.request("POST", pathOrUrl, { formData, followRedirects });
  }
};

// server/authentication.ts
function responseRejectsLogin(body) {
  if (!body) return false;
  try {
    const data = JSON.parse(body);
    return Boolean(data && typeof data === "object" && !Array.isArray(data) && data.authenticated === false);
  } catch {
    return false;
  }
}
function responseConfirmsUser(body, expectedUsername, roleLabel = "") {
  if (!body) return false;
  const expected = expectedUsername.toLowerCase();
  const expectedRole = roleLabel.toLowerCase();
  try {
    const data = JSON.parse(body);
    if (data && typeof data === "object" && !Array.isArray(data)) {
      if (data.authenticated === false) return false;
      if (data.authenticated === true) return true;
      if (typeof data.role === "string" && data.role.trim()) {
        const normRole = data.role.trim().toLowerCase();
        if (!expectedRole || normRole === expectedRole || normRole === expected) return true;
      }
      for (const key of ["username", "user", "sub", "identity"]) {
        const value = data[key];
        if (typeof value === "string" && value.toLowerCase() === expected) return true;
        if (value && typeof value === "object") {
          const nested = value;
          const nestedName = nested.username ?? nested.user;
          if (typeof nestedName === "string" && nestedName.toLowerCase() === expected) return true;
        }
      }
      return false;
    }
  } catch {
  }
  const lower = body.toLowerCase();
  if (lower.includes("not authenticated") || lower.includes("unauthenticated")) return false;
  return lower.includes(expected);
}
async function authenticateSession(client, config, credentials, roleLabel) {
  if (!credentials.username || !credentials.password) {
    return {
      authenticated: false,
      verified: false,
      reason: `${roleLabel.charAt(0).toUpperCase() + roleLabel.slice(1)} credentials were not supplied in scan configuration.`,
      cookieMetadata: null
    };
  }
  const payload = {
    [config.username_field]: credentials.username,
    [config.password_field]: credentials.password
  };
  let loginStatus;
  let loginBody = "";
  try {
    const loginResp = await client.postForm(config.login_url, payload, false);
    loginStatus = loginResp.statusCode;
    loginBody = loginResp.text;
  } catch (err) {
    const msg = err instanceof OriginViolationError ? `Login blocked by origin policy: ${err.message}` : `Login request failed: ${err instanceof RequestExecutionError ? err.message : "RequestError"}`;
    return { authenticated: false, verified: false, reason: msg, cookieMetadata: null, error: true };
  }
  if (loginStatus === 401 || loginStatus === 403) {
    return {
      authenticated: false,
      verified: false,
      reason: `Login rejected for ${roleLabel} account (HTTP ${loginStatus}).`,
      cookieMetadata: null,
      loginStatus
    };
  }
  if (loginStatus === 404) {
    return {
      authenticated: false,
      verified: false,
      reason: "Login endpoint returned HTTP 404 (coverage gap).",
      cookieMetadata: null,
      loginStatus
    };
  }
  if (loginStatus >= 500) {
    return {
      authenticated: false,
      verified: false,
      reason: `Login endpoint returned HTTP ${loginStatus}.`,
      cookieMetadata: null,
      loginStatus
    };
  }
  if (responseRejectsLogin(loginBody)) {
    return {
      authenticated: false,
      verified: false,
      reason: `Login rejected for ${roleLabel} account (authenticated=false).`,
      cookieMetadata: null,
      loginStatus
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
        verifyStatus: verifyResp.statusCode
      };
    }
    if (!responseConfirmsUser(verifyResp.text, credentials.username, roleLabel)) {
      return {
        authenticated: false,
        verified: false,
        reason: `Session verification endpoint ${config.verify_endpoint} returned HTTP 200 but did not confirm an authenticated session.`,
        cookieMetadata,
        loginStatus,
        verifyStatus: verifyResp.statusCode
      };
    }
    return {
      authenticated: true,
      verified: true,
      reason: `Authenticated and verified ${roleLabel} session via ${config.verify_endpoint}.`,
      cookieMetadata,
      loginStatus,
      verifyStatus: verifyResp.statusCode
    };
  } catch (err) {
    const msg = err instanceof OriginViolationError ? `Session verification blocked by origin policy: ${err.message}` : `Session verification request failed: ${err instanceof RequestExecutionError ? err.message : "RequestError"}`;
    return {
      authenticated: false,
      verified: false,
      reason: msg,
      cookieMetadata,
      loginStatus,
      error: true
    };
  }
}

// server/checks/web001.ts
function parseFrameAncestors(csp) {
  if (!csp) return null;
  for (const directive of csp.split(";")) {
    const trimmed = directive.trim();
    if (trimmed.toLowerCase().startsWith("frame-ancestors")) {
      const rest = trimmed.slice("frame-ancestors".length).trim();
      return rest;
    }
  }
  return null;
}
function isRestrictiveFrameAncestors(value) {
  const tokens = value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return false;
  if (tokens.some((t) => ["*", "http:", "https:", "data:"].includes(t))) return false;
  if (tokens.length === 1 && tokens[0] === "'none'") return true;
  if (tokens.includes("'self'")) return true;
  return tokens.every((t) => (t.startsWith("http://") || t.startsWith("https://")) && !t.includes("*"));
}
async function runWeb001(client, config) {
  const resource = config.paths.catalog;
  try {
    const resp = await client.get(resource);
    if (resp.statusCode === 404 || resp.statusCode === 410) {
      return {
        check_id: "WEB-001",
        title: "Framing protection",
        resource,
        auth_context: "public",
        status: "inconclusive",
        evidence: `HTTP ${resp.statusCode}`,
        explanation: "Target resource is missing (coverage gap); framing headers could not be evaluated.",
        remediation: "",
        severity: "",
        rationale: ""
      };
    }
    const csp = resp.headers["content-security-policy"];
    const xfo = resp.headers["x-frame-options"];
    const frameAncestors = parseFrameAncestors(csp);
    const xfoNorm = xfo ? xfo.trim().toUpperCase() : null;
    const evidence = [
      frameAncestors !== null ? `CSP frame-ancestors: ${frameAncestors}` : "CSP frame-ancestors: missing",
      xfo ? `X-Frame-Options: ${xfo.trim()}` : "X-Frame-Options: missing"
    ].join("; ");
    if (frameAncestors !== null) {
      if (isRestrictiveFrameAncestors(frameAncestors)) {
        let note = "Enforced CSP frame-ancestors blocks framing. Note: report-only CSP headers are ignored, and modern browsers prioritize frame-ancestors over X-Frame-Options.";
        if (frameAncestors.trim().toLowerCase() === "'self'") {
          note += " Allowing 'self' permits same-origin framing.";
        }
        return {
          check_id: "WEB-001",
          title: "Framing protection",
          resource,
          auth_context: "public",
          status: "pass",
          evidence,
          explanation: note,
          remediation: "",
          severity: "",
          rationale: ""
        };
      }
      return {
        check_id: "WEB-001",
        title: "Framing protection",
        resource,
        auth_context: "public",
        status: "fail",
        evidence,
        explanation: "An enforced CSP frame-ancestors directive is present but overly permissive. Modern browsers honor CSP frame-ancestors over X-Frame-Options.",
        remediation: "Set Content-Security-Policy: frame-ancestors 'none' (or 'self' if same-origin framing is required).",
        severity: "Medium",
        rationale: "Permissive framing policies expose users to clickjacking via malicious third-party iframes."
      };
    }
    if (xfoNorm === "DENY" || xfoNorm === "SAMEORIGIN") {
      return {
        check_id: "WEB-001",
        title: "Framing protection",
        resource,
        auth_context: "public",
        status: "pass",
        evidence,
        explanation: `X-Frame-Options is set to ${xfoNorm}. Limitation: X-Frame-Options cannot express multiple allowed origins and is superseded by CSP frame-ancestors in modern browsers.`,
        remediation: "",
        severity: "",
        rationale: ""
      };
    }
    return {
      check_id: "WEB-001",
      title: "Framing protection",
      resource,
      auth_context: "public",
      status: "fail",
      evidence,
      explanation: "Neither an enforced restrictive CSP frame-ancestors directive nor X-Frame-Options DENY/SAMEORIGIN was observed.",
      remediation: "Configure Content-Security-Policy: frame-ancestors 'none' (or 'self') and optionally include X-Frame-Options: DENY for legacy browser support.",
      severity: "Medium",
      rationale: "Without framing restrictions, attackers can embed the page in a cross-origin frame to trick users into unintended clicks."
    };
  } catch (err) {
    return {
      check_id: "WEB-001",
      title: "Framing protection",
      resource,
      auth_context: "public",
      status: "error",
      evidence: err instanceof Error ? err.message : "Request failed",
      explanation: "Unable to retrieve target resource due to a request or origin error.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
}

// server/checks/web002.ts
async function runWeb002(client, config) {
  const resource = config.paths.catalog;
  try {
    const resp = await client.get(resource);
    if (resp.statusCode === 404 || resp.statusCode === 410) {
      return {
        check_id: "WEB-002",
        title: "MIME sniffing protection",
        resource,
        auth_context: "public",
        status: "inconclusive",
        evidence: `HTTP ${resp.statusCode}`,
        explanation: "Target resource is missing (coverage gap); X-Content-Type-Options could not be evaluated.",
        remediation: "",
        severity: "",
        rationale: ""
      };
    }
    const headerVal = resp.headers["x-content-type-options"];
    const normalized = headerVal ? headerVal.trim().toLowerCase() : "";
    if (normalized === "nosniff") {
      return {
        check_id: "WEB-002",
        title: "MIME sniffing protection",
        resource,
        auth_context: "public",
        status: "pass",
        evidence: "X-Content-Type-Options: nosniff",
        explanation: "Required header present with exact nosniff directive.",
        remediation: "",
        severity: "",
        rationale: ""
      };
    }
    return {
      check_id: "WEB-002",
      title: "MIME sniffing protection",
      resource,
      auth_context: "public",
      status: "fail",
      evidence: headerVal ? `X-Content-Type-Options: ${headerVal.trim()}` : "X-Content-Type-Options: missing",
      explanation: "X-Content-Type-Options is missing or does not equal 'nosniff'.",
      remediation: "Add the response header 'X-Content-Type-Options: nosniff' across application responses.",
      severity: "Low",
      rationale: "Without nosniff, browsers may MIME-sniff non-executable responses and interpret them as scripts or HTML."
    };
  } catch (err) {
    return {
      check_id: "WEB-002",
      title: "MIME sniffing protection",
      resource,
      auth_context: "public",
      status: "error",
      evidence: err instanceof Error ? err.message : "Request failed",
      explanation: "Unable to retrieve target resource due to a request or origin error.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
}

// server/checks/web003.ts
function runWeb003(analystAuth, config) {
  const resource = config.login_url;
  const cookieName = config.session_cookie_name;
  if (analystAuth.error) {
    return {
      check_id: "WEB-003",
      title: "Session cookie HttpOnly",
      resource,
      auth_context: "analyst",
      status: "error",
      evidence: analystAuth.reason,
      explanation: "Authentication request encountered a transport or origin error.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  if (!analystAuth.verified) {
    return {
      check_id: "WEB-003",
      title: "Session cookie HttpOnly",
      resource,
      auth_context: "analyst",
      status: "inconclusive",
      evidence: analystAuth.reason,
      explanation: "Login could not be verified, so the session cookie HttpOnly attribute cannot be assessed reliably.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  const meta = analystAuth.cookieMetadata;
  if (!meta) {
    return {
      check_id: "WEB-003",
      title: "Session cookie HttpOnly",
      resource,
      auth_context: "analyst",
      status: "inconclusive",
      evidence: `Configured cookie '${cookieName}' not observed in login response Set-Cookie headers.`,
      explanation: "The configured session cookie name did not appear in the Set-Cookie metadata during login.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  if (meta.httpOnly) {
    return {
      check_id: "WEB-003",
      title: "Session cookie HttpOnly",
      resource,
      auth_context: "analyst",
      status: "pass",
      evidence: `Cookie '${cookieName}': HttpOnly=present (value redacted)`,
      explanation: "Configured session cookie includes the HttpOnly attribute, preventing JavaScript access via document.cookie.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  return {
    check_id: "WEB-003",
    title: "Session cookie HttpOnly",
    resource,
    auth_context: "analyst",
    status: "fail",
    evidence: `Cookie '${cookieName}': HttpOnly=missing (value redacted)`,
    explanation: "Configured session cookie is missing the HttpOnly attribute.",
    remediation: `Set the HttpOnly flag when issuing the '${cookieName}' session cookie.`,
    severity: "Medium",
    rationale: "Without HttpOnly, client-side scripts (including XSS payloads) can read and exfiltrate the session identifier."
  };
}

// server/checks/web004.ts
function runWeb004(analystAuth, config) {
  const resource = config.login_url;
  const cookieName = config.session_cookie_name;
  if (analystAuth.error) {
    return {
      check_id: "WEB-004",
      title: "Session cookie SameSite",
      resource,
      auth_context: "analyst",
      status: "error",
      evidence: analystAuth.reason,
      explanation: "Authentication request encountered a transport or origin error.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  if (!analystAuth.verified) {
    return {
      check_id: "WEB-004",
      title: "Session cookie SameSite",
      resource,
      auth_context: "analyst",
      status: "inconclusive",
      evidence: analystAuth.reason,
      explanation: "Login could not be verified, so the session cookie SameSite attribute cannot be assessed reliably.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  const meta = analystAuth.cookieMetadata;
  if (!meta) {
    return {
      check_id: "WEB-004",
      title: "Session cookie SameSite",
      resource,
      auth_context: "analyst",
      status: "inconclusive",
      evidence: `Configured cookie '${cookieName}' not observed in login response Set-Cookie headers.`,
      explanation: "The configured session cookie name did not appear in the Set-Cookie metadata during login.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  const raw = meta.sameSite;
  const norm = raw ? raw.trim().toLowerCase() : "";
  if (norm === "lax" || norm === "strict") {
    const limitation = norm === "strict" ? "SameSite=Strict blocks cookies on all cross-site requests. SameSite does not protect against same-site subdomain attacks or replace anti-CSRF tokens." : "Limitation: SameSite=Lax still transmits the cookie on top-level cross-site GET navigations. SameSite does not protect against same-site subdomain attacks or replace anti-CSRF tokens.";
    return {
      check_id: "WEB-004",
      title: "Session cookie SameSite",
      resource,
      auth_context: "analyst",
      status: "pass",
      evidence: `Cookie '${cookieName}': SameSite=${raw} (value redacted)`,
      explanation: limitation,
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  return {
    check_id: "WEB-004",
    title: "Session cookie SameSite",
    resource,
    auth_context: "analyst",
    status: "fail",
    evidence: `Cookie '${cookieName}': ${raw ? `SameSite=${raw}` : "SameSite=missing"} (value redacted)`,
    explanation: "Configured session cookie does not enforce SameSite=Lax or SameSite=Strict. Policy limitation: missing attributes rely on inconsistent browser defaults, and SameSite=None sends cookies cross-site.",
    remediation: `Configure '${cookieName}' with SameSite=Lax or SameSite=Strict and pair state-changing routes with anti-CSRF tokens.`,
    severity: "Medium",
    rationale: "Missing or permissive SameSite attributes increase exposure to cross-site request forgery attacks."
  };
}

// server/checks/web005.ts
function containsProtectedProfile(body) {
  if (!body) return false;
  try {
    const parsed = JSON.parse(body);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const obj = parsed;
      for (const [k, v] of Object.entries(obj)) {
        if (PROTECTED_PROFILE_INDICATORS.has(k.toLowerCase())) return true;
        if (v && typeof v === "object" && !Array.isArray(v)) {
          if (Object.keys(v).some((nk) => PROTECTED_PROFILE_INDICATORS.has(nk.toLowerCase()))) {
            return true;
          }
        }
      }
      return false;
    }
  } catch {
  }
  const lower = body.toLowerCase();
  const hits = ["email", "profile", "account_id", "department", "role"].filter((t) => lower.includes(t));
  return hits.length >= 2;
}
async function runWeb005(client, config) {
  const resource = config.paths.private_profile;
  try {
    const resp = await client.get(resource, false);
    if (resp.statusCode === 401 || resp.statusCode === 403) {
      return {
        check_id: "WEB-005",
        title: "Authentication enforcement",
        resource,
        auth_context: "public",
        status: "pass",
        evidence: `HTTP ${resp.statusCode}`,
        explanation: "Unauthenticated request to protected profile resource was denied.",
        remediation: "",
        severity: "",
        rationale: ""
      };
    }
    if ([301, 302, 303, 307, 308].includes(resp.statusCode)) {
      const location = resp.headers.location || "";
      try {
        const locPath = new URL(location, config.target_origin).pathname.replace(/\/+$/, "");
        const loginPath = new URL(config.login_url, config.target_origin).pathname.replace(/\/+$/, "");
        if (locPath && locPath === loginPath) {
          return {
            check_id: "WEB-005",
            title: "Authentication enforcement",
            resource,
            auth_context: "public",
            status: "pass",
            evidence: `HTTP ${resp.statusCode} redirect to ${locPath}`,
            explanation: "Unauthenticated request was redirected to the configured login endpoint.",
            remediation: "",
            severity: "",
            rationale: ""
          };
        }
      } catch {
      }
      return {
        check_id: "WEB-005",
        title: "Authentication enforcement",
        resource,
        auth_context: "public",
        status: "inconclusive",
        evidence: `HTTP ${resp.statusCode} redirect to ${location || "unspecified"}`,
        explanation: "Redirect destination did not clearly match the configured login endpoint.",
        remediation: "",
        severity: "",
        rationale: ""
      };
    }
    if (resp.statusCode === 404 || resp.statusCode === 410) {
      return {
        check_id: "WEB-005",
        title: "Authentication enforcement",
        resource,
        auth_context: "public",
        status: "inconclusive",
        evidence: `HTTP ${resp.statusCode}`,
        explanation: "Protected profile resource is missing (coverage gap); authentication enforcement could not be confirmed.",
        remediation: "",
        severity: "",
        rationale: ""
      };
    }
    if (resp.statusCode === 200 && containsProtectedProfile(resp.text)) {
      return {
        check_id: "WEB-005",
        title: "Authentication enforcement",
        resource,
        auth_context: "public",
        status: "fail",
        evidence: "HTTP 200 with protected synthetic profile fields returned unauthenticated",
        explanation: "Unauthenticated request received sensitive synthetic profile information instead of an authentication denial.",
        remediation: "Require a verified server-side session before returning protected profile data, responding with HTTP 401 or redirecting to login.",
        severity: "High",
        rationale: "Missing authentication checks expose private user records to anonymous callers."
      };
    }
    return {
      check_id: "WEB-005",
      title: "Authentication enforcement",
      resource,
      auth_context: "public",
      status: "inconclusive",
      evidence: `HTTP ${resp.statusCode}`,
      explanation: "Response neither denied access clearly nor exposed recognizable synthetic profile fields.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  } catch (err) {
    return {
      check_id: "WEB-005",
      title: "Authentication enforcement",
      resource,
      auth_context: "public",
      status: "error",
      evidence: err instanceof Error ? err.message : "Request failed",
      explanation: "Unable to request private profile endpoint due to a transport or origin error.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
}

// server/checks/web006.ts
function containsAdminRecord(body) {
  if (!body) return false;
  try {
    const parsed = JSON.parse(body);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const obj = parsed;
      for (const [k, v] of Object.entries(obj)) {
        if (ADMIN_RECORD_INDICATORS.has(k.toLowerCase())) return true;
        if (v && typeof v === "object" && !Array.isArray(v)) {
          if (Object.keys(v).some((nk) => ADMIN_RECORD_INDICATORS.has(nk.toLowerCase()))) {
            return true;
          }
        }
      }
      return obj.admin === true || obj.role === "admin";
    }
  } catch {
  }
  const lower = body.toLowerCase();
  return ["admin_record", "admin_only", "administrator-only", "audit_log", "system_settings"].some(
    (t) => lower.includes(t)
  );
}
async function runWeb006(analystClient, adminClient, analystAuth, adminAuth, config) {
  const resource = config.paths.admin;
  if (adminAuth.error) {
    return {
      check_id: "WEB-006",
      title: "Role enforcement",
      resource,
      auth_context: "admin/analyst",
      status: "error",
      evidence: adminAuth.reason,
      explanation: "Admin authentication encountered a transport or origin error.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  if (!adminAuth.verified) {
    return {
      check_id: "WEB-006",
      title: "Role enforcement",
      resource,
      auth_context: "admin/analyst",
      status: "inconclusive",
      evidence: adminAuth.reason,
      explanation: "Admin session could not be verified, so baseline admin access to /admin could not be established.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  try {
    const adminResp = await adminClient.get(resource, false);
    if (adminResp.statusCode !== 200 || !containsAdminRecord(adminResp.text)) {
      const reason = adminResp.statusCode === 200 ? "Admin request returned HTTP 200 but did not contain an identifiable administrator-only record." : `Admin baseline request returned HTTP ${adminResp.statusCode}; coverage gap or unexpected response prevented verifying admin access.`;
      return {
        check_id: "WEB-006",
        title: "Role enforcement",
        resource,
        auth_context: "admin",
        status: "inconclusive",
        evidence: `Admin HTTP ${adminResp.statusCode}`,
        explanation: reason,
        remediation: "",
        severity: "",
        rationale: ""
      };
    }
  } catch (err) {
    return {
      check_id: "WEB-006",
      title: "Role enforcement",
      resource,
      auth_context: "admin",
      status: "error",
      evidence: err instanceof Error ? err.message : "Request failed",
      explanation: "Admin verification request failed due to a transport or origin error.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  if (analystAuth.error) {
    return {
      check_id: "WEB-006",
      title: "Role enforcement",
      resource,
      auth_context: "analyst",
      status: "error",
      evidence: analystAuth.reason,
      explanation: "Analyst authentication encountered a transport or origin error.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  if (!analystAuth.verified) {
    return {
      check_id: "WEB-006",
      title: "Role enforcement",
      resource,
      auth_context: "analyst",
      status: "inconclusive",
      evidence: analystAuth.reason,
      explanation: "Analyst session could not be verified, so role boundary enforcement could not be tested.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  try {
    const analystResp = await analystClient.get(resource, false);
    if (analystResp.statusCode === 401 || analystResp.statusCode === 403) {
      return {
        check_id: "WEB-006",
        title: "Role enforcement",
        resource,
        auth_context: "analyst",
        status: "pass",
        evidence: `Admin HTTP 200 (record verified); Analyst HTTP ${analystResp.statusCode} (denied)`,
        explanation: "Administrator accessed the protected record while the lower-privileged analyst session was denied.",
        remediation: "",
        severity: "",
        rationale: ""
      };
    }
    if (analystResp.statusCode === 200 && containsAdminRecord(analystResp.text)) {
      return {
        check_id: "WEB-006",
        title: "Role enforcement",
        resource,
        auth_context: "analyst",
        status: "fail",
        evidence: "Admin HTTP 200 (record verified); Analyst HTTP 200 (protected record exposed)",
        explanation: "Analyst session received the administrator-only record from the protected admin endpoint.",
        remediation: "Enforce server-side role authorization on all admin endpoints and return HTTP 403 for non-admin sessions.",
        severity: "High",
        rationale: "Broken function-level authorization allows standard users to access privileged administrative records."
      };
    }
    return {
      check_id: "WEB-006",
      title: "Role enforcement",
      resource,
      auth_context: "analyst",
      status: "inconclusive",
      evidence: `Admin HTTP 200; Analyst HTTP ${analystResp.statusCode}`,
      explanation: "Analyst response neither clearly denied access nor exposed the protected administrator record.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  } catch (err) {
    return {
      check_id: "WEB-006",
      title: "Role enforcement",
      resource,
      auth_context: "analyst",
      status: "error",
      evidence: err instanceof Error ? err.message : "Request failed",
      explanation: "Analyst role-boundary request failed due to a transport or origin error.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
}

// server/checks/web007.ts
function hasNoStore(cacheControl) {
  return cacheControl.split(",").map((part) => part.trim().toLowerCase().split("=", 1)[0]).includes("no-store");
}
async function runWeb007(analystClient, analystAuth, config) {
  const resource = config.paths.private_profile;
  const publicPaths = [config.paths.catalog, config.paths.diagnostics, config.login_url];
  if (isPublicResource(resource, publicPaths)) {
    return {
      check_id: "WEB-007",
      title: "Sensitive response caching",
      resource,
      auth_context: "analyst",
      status: "not_applicable",
      evidence: "Configured path is designated as a public resource.",
      explanation: "Sensitive caching checks apply only to authenticated private resources, not public resources.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  if (analystAuth.error) {
    return {
      check_id: "WEB-007",
      title: "Sensitive response caching",
      resource,
      auth_context: "analyst",
      status: "error",
      evidence: analystAuth.reason,
      explanation: "Analyst authentication encountered a transport or origin error.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  if (!analystAuth.verified) {
    return {
      check_id: "WEB-007",
      title: "Sensitive response caching",
      resource,
      auth_context: "analyst",
      status: "inconclusive",
      evidence: analystAuth.reason,
      explanation: "Authenticated analyst session could not be verified; sensitive response caching cannot be evaluated.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
  try {
    const resp = await analystClient.get(resource);
    if (resp.statusCode === 404 || resp.statusCode === 410) {
      return {
        check_id: "WEB-007",
        title: "Sensitive response caching",
        resource,
        auth_context: "analyst",
        status: "inconclusive",
        evidence: `HTTP ${resp.statusCode}`,
        explanation: "Private profile resource is missing (coverage gap); Cache-Control could not be evaluated.",
        remediation: "",
        severity: "",
        rationale: ""
      };
    }
    if (resp.statusCode !== 200) {
      return {
        check_id: "WEB-007",
        title: "Sensitive response caching",
        resource,
        auth_context: "analyst",
        status: "inconclusive",
        evidence: `HTTP ${resp.statusCode}`,
        explanation: "Authenticated request did not return HTTP 200 with sensitive content.",
        remediation: "",
        severity: "",
        rationale: ""
      };
    }
    const cacheControl = resp.headers["cache-control"];
    if (cacheControl && hasNoStore(cacheControl)) {
      return {
        check_id: "WEB-007",
        title: "Sensitive response caching",
        resource,
        auth_context: "analyst",
        status: "pass",
        evidence: `Cache-Control: ${cacheControl.trim()}`,
        explanation: "Cache-Control includes the no-store directive for this authenticated sensitive response.",
        remediation: "",
        severity: "",
        rationale: ""
      };
    }
    return {
      check_id: "WEB-007",
      title: "Sensitive response caching",
      resource,
      auth_context: "analyst",
      status: "fail",
      evidence: cacheControl ? `Cache-Control: ${cacheControl.trim()}` : "Cache-Control: missing",
      explanation: "Authenticated sensitive response is missing the required Cache-Control: no-store directive.",
      remediation: "Return 'Cache-Control: no-store, private' on all authenticated responses containing sensitive data.",
      severity: "Medium",
      rationale: "Without no-store, browsers or shared caches may persist private user data on disk after logout."
    };
  } catch (err) {
    return {
      check_id: "WEB-007",
      title: "Sensitive response caching",
      resource,
      auth_context: "analyst",
      status: "error",
      evidence: err instanceof Error ? err.message : "Request failed",
      explanation: "Request to private profile resource failed due to a transport or origin error.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
}

// server/checks/web008.ts
function hasDebugTraceKey(value) {
  if (Array.isArray(value)) {
    return value.some((item) => hasDebugTraceKey(item));
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      if (k.toLowerCase() === "debug_trace") return true;
      if (hasDebugTraceKey(v)) return true;
    }
  }
  return false;
}
function exposesDebugTrace(body) {
  if (!body) return false;
  try {
    return hasDebugTraceKey(JSON.parse(body));
  } catch {
    return body.toLowerCase().includes("debug_trace");
  }
}
async function runWeb008(client, config) {
  const resource = config.paths.diagnostics;
  try {
    const resp = await client.get(resource);
    if (resp.statusCode === 404 || resp.statusCode === 410) {
      return {
        check_id: "WEB-008",
        title: "Diagnostic disclosure",
        resource,
        auth_context: "public",
        status: "inconclusive",
        evidence: `HTTP ${resp.statusCode}`,
        explanation: "Diagnostics endpoint is missing (coverage gap); error disclosure could not be assessed.",
        remediation: "",
        severity: "",
        rationale: ""
      };
    }
    if (exposesDebugTrace(resp.text)) {
      return {
        check_id: "WEB-008",
        title: "Diagnostic disclosure",
        resource,
        auth_context: "public",
        status: "fail",
        evidence: `HTTP ${resp.statusCode}; synthetic debug_trace field exposed`,
        explanation: "Response body exposed internal diagnostic data via the debug_trace field.",
        remediation: "Return generic error messages to callers and write stack traces strictly to protected server-side logs.",
        severity: "Medium",
        rationale: "Verbose diagnostic fields reveal internal file paths, frameworks, and runtime state to untrusted users."
      };
    }
    return {
      check_id: "WEB-008",
      title: "Diagnostic disclosure",
      resource,
      auth_context: "public",
      status: "pass",
      evidence: `HTTP ${resp.statusCode}; no debug_trace field observed`,
      explanation: "Endpoint returned a response without exposing the synthetic debug_trace field. Note: HTTP 500 alone does not fail this check.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  } catch (err) {
    return {
      check_id: "WEB-008",
      title: "Diagnostic disclosure",
      resource,
      auth_context: "public",
      status: "error",
      evidence: err instanceof Error ? err.message : "Request failed",
      explanation: "Unable to retrieve diagnostics endpoint due to a request or origin error.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
}

// server/engine.ts
function computeSummary(findings) {
  const passed = findings.filter((f) => f.status === "pass").length;
  const failed = findings.filter((f) => f.status === "fail").length;
  const inconclusive = findings.filter((f) => f.status === "inconclusive").length;
  const error = findings.filter((f) => f.status === "error").length;
  const not_applicable = findings.filter((f) => f.status === "not_applicable").length;
  const applicable = passed + failed;
  return {
    total_checks: findings.length,
    passed,
    failed,
    inconclusive,
    error,
    not_applicable,
    security_score: applicable > 0 ? Math.round(passed / applicable * 100) : null
  };
}
function determineFinalStatus(findings) {
  if (findings.length === 0) return "failed";
  const errorCount = findings.filter((f) => f.status === "error").length;
  if (errorCount === 0) return "completed";
  if (errorCount === findings.length) return "failed";
  return "partial";
}
function toSafeConfig(config) {
  return {
    target_origin: config.target_origin,
    scan_mode: config.scan_mode,
    paths: { ...config.paths },
    login_url: config.login_url,
    username_field: config.username_field,
    password_field: config.password_field,
    session_cookie_name: config.session_cookie_name,
    verify_endpoint: config.verify_endpoint,
    analyst_configured: Boolean(config.analyst.username && config.analyst.password),
    admin_configured: Boolean(config.admin.username && config.admin.password),
    timeout_seconds: config.timeout_seconds
  };
}
async function safeRun(checkId, title, resource, authContext, fn) {
  try {
    return await fn();
  } catch (err) {
    return {
      check_id: checkId,
      title,
      resource,
      auth_context: authContext,
      status: "error",
      evidence: `Unexpected error during check execution: ${err instanceof Error ? err.name : "Error"}`,
      explanation: "The check encountered an unexpected runtime failure; other completed checks were preserved.",
      remediation: "",
      severity: "",
      rationale: ""
    };
  }
}
async function runAssessmentScan(config) {
  const scanId = crypto.randomUUID();
  const startedAt = (/* @__PURE__ */ new Date()).toISOString();
  const findings = [];
  const publicClient = new SafeHttpClient(config.target_origin, config.timeout_seconds, config.max_redirects);
  findings.push(await safeRun("WEB-001", "Framing protection", config.paths.catalog, "public", () => runWeb001(publicClient, config)));
  findings.push(await safeRun("WEB-002", "MIME sniffing protection", config.paths.catalog, "public", () => runWeb002(publicClient, config)));
  if (config.scan_mode === "full") {
    const analystClient = new SafeHttpClient(config.target_origin, config.timeout_seconds, config.max_redirects);
    const analystAuth = await authenticateSession(analystClient, config, config.analyst, "analyst");
    findings.push(await safeRun("WEB-003", "Session cookie HttpOnly", config.login_url, "analyst", () => runWeb003(analystAuth, config)));
    findings.push(await safeRun("WEB-004", "Session cookie SameSite", config.login_url, "analyst", () => runWeb004(analystAuth, config)));
    findings.push(await safeRun("WEB-005", "Authentication enforcement", config.paths.private_profile, "public", () => runWeb005(publicClient, config)));
    const adminClient = new SafeHttpClient(config.target_origin, config.timeout_seconds, config.max_redirects);
    const adminAuth = await authenticateSession(adminClient, config, config.admin, "admin");
    findings.push(
      await safeRun(
        "WEB-006",
        "Role enforcement",
        config.paths.admin,
        "admin/analyst",
        () => runWeb006(analystClient, adminClient, analystAuth, adminAuth, config)
      )
    );
    findings.push(
      await safeRun(
        "WEB-007",
        "Sensitive response caching",
        config.paths.private_profile,
        "analyst",
        () => runWeb007(analystClient, analystAuth, config)
      )
    );
  } else {
    findings.push(await safeRun("WEB-005", "Authentication enforcement", config.paths.private_profile, "public", () => runWeb005(publicClient, config)));
  }
  findings.push(await safeRun("WEB-008", "Diagnostic disclosure", config.paths.diagnostics, "public", () => runWeb008(publicClient, config)));
  findings.sort((a, b) => a.check_id.localeCompare(b.check_id));
  return {
    scan_id: scanId,
    target_origin: config.target_origin,
    scan_mode: config.scan_mode,
    status: determineFinalStatus(findings),
    started_at: startedAt,
    completed_at: (/* @__PURE__ */ new Date()).toISOString(),
    config: toSafeConfig(config),
    summary: computeSummary(findings),
    findings
  };
}

// server/labs.ts
import crypto2 from "node:crypto";
import http2 from "node:http";
function parseCookies(cookieHeader) {
  const result = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      result[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
  }
  return result;
}
function createLabServer(variant) {
  const mixed = variant === "mixed";
  const sessions = /* @__PURE__ */ new Map();
  const analystUser = process.env.LAB_ANALYST_USER || "analyst";
  const analystPass = process.env.LAB_ANALYST_PASS || "analyst-lab";
  const adminUser = process.env.LAB_ADMIN_USER || "admin";
  const adminPass = process.env.LAB_ADMIN_PASS || "admin-lab";
  return http2.createServer((req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    const cookies = parseCookies(req.headers.cookie);
    const sessionToken = cookies.lab_session;
    const session = sessionToken ? sessions.get(sessionToken) : void 0;
    const send = (status, body, extraHeaders, contentType = "application/json") => {
      const payload = contentType === "application/json" ? JSON.stringify(body) : String(body);
      const headers = {
        "Content-Type": contentType,
        "Content-Length": String(Buffer.byteLength(payload))
      };
      if (extraHeaders) {
        Object.assign(headers, extraHeaders);
      }
      res.writeHead(status, headers);
      res.end(payload);
    };
    if (req.method === "POST" && url.pathname === "/login") {
      let body = "";
      req.on("data", (chunk) => {
        if (body.length < 4096) body += chunk.toString("utf-8");
      });
      req.on("end", () => {
        const params = new URLSearchParams(body);
        const username = params.get("username") || "";
        const password = params.get("password") || "";
        let role = null;
        if (username === analystUser && password === analystPass) role = "analyst";
        else if (username === adminUser && password === adminPass) role = "admin";
        if (!role) {
          send(200, { authenticated: false });
          return;
        }
        const token = crypto2.randomBytes(24).toString("base64url");
        sessions.set(token, { username, role });
        const flags = `; Path=/; SameSite=Lax${mixed ? "" : "; HttpOnly"}`;
        send(200, { authenticated: true }, { "Set-Cookie": `lab_session=${token}${flags}` });
      });
      return;
    }
    if (req.method === "GET" && url.pathname === "/") {
      send(200, "<h1>Assessment Lab</h1><a href='/catalog'>Catalog</a>", void 0, "text/html");
      return;
    }
    if (req.method === "GET" && url.pathname === "/login") {
      send(
        200,
        "<form method='post'><input name='username'><input name='password' type='password'><button>Login</button></form>",
        void 0,
        "text/html"
      );
      return;
    }
    if (req.method === "GET" && url.pathname === "/whoami") {
      send(session ? 200 : 401, { role: session ? session.role : null });
      return;
    }
    if (req.method === "GET" && url.pathname === "/catalog") {
      send(
        200,
        "<h1>Public catalog</h1>",
        {
          "Content-Security-Policy": "frame-ancestors 'none'",
          "X-Content-Type-Options": "nosniff"
        },
        "text/html"
      );
      return;
    }
    if (req.method === "GET" && url.pathname === "/private/profile") {
      if (!session) {
        send(401, { error: "authentication_required" });
        return;
      }
      send(200, { profile: "Synthetic profile" }, { "Cache-Control": mixed ? "public, max-age=60" : "no-store" });
      return;
    }
    if (req.method === "GET" && url.pathname === "/admin") {
      const role = session?.role;
      if (role !== "admin" && !(mixed && role === "analyst")) {
        send(role ? 403 : 401, { error: "access_denied" });
        return;
      }
      send(200, { admin_record: "Synthetic restricted record" });
      return;
    }
    if (req.method === "GET" && url.pathname === "/diagnostics") {
      if (mixed) {
        send(500, { debug_trace: "Synthetic diagnostic trace" });
      } else {
        send(500, { error: "internal_error" });
      }
      return;
    }
    send(404, { error: "not_found" });
  });
}
function listenSafely(server, port, label) {
  server.on("error", (err) => {
    if (err.code === "EADDRINUSE") {
      console.log(`[labs] Port ${port} already in use; skipping built-in ${label}.`);
    } else {
      console.error(`[labs] Could not start ${label}:`, err.message);
    }
  });
  server.listen(port, "127.0.0.1", () => {
    console.log(`[labs] ${label} listening on http://127.0.0.1:${port}`);
  });
}
function startLocalComparisonLabs() {
  if (process.env.DISABLE_EMBEDDED_LABS === "true") return;
  listenSafely(createLabServer("mixed"), 8081, "Mixed comparison lab");
  listenSafely(createLabServer("secure"), 8082, "Secure comparison lab");
}

// server/reports.ts
function escapeHtml(value) {
  return String(value ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}
function sanitizeCsvCell(value) {
  const text = String(value ?? "");
  const trimmedStart = text.replace(/^ +/, "");
  if (/^[=+\-@\t\r]/.test(trimmedStart)) {
    return `'${text}`;
  }
  return text;
}
function csvEscapeField(value) {
  const safe = sanitizeCsvCell(value);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replaceAll('"', '""')}"`;
  }
  return safe;
}
function renderHtmlReport(scan) {
  const scoreDisplay = scan.summary.security_score !== null ? `${scan.summary.security_score}%` : "N/A";
  const rows = scan.findings.map((f) => {
    const statusClass = {
      pass: "status-pass",
      fail: "status-fail",
      inconclusive: "status-inconclusive",
      error: "status-error",
      not_applicable: "status-na"
    }[f.status] ?? "status-na";
    const rationaleHtml = f.rationale ? `<div class="sub"><strong>Rationale:</strong> ${escapeHtml(f.rationale)}</div>` : "";
    return `
        <tr>
          <td class="mono">${escapeHtml(f.check_id)}</td>
          <td><strong>${escapeHtml(f.title)}</strong><div class="sub">${escapeHtml(f.explanation)}</div></td>
          <td class="mono">${escapeHtml(f.resource)}</td>
          <td>${escapeHtml(f.auth_context)}</td>
          <td><span class="status ${statusClass}">${escapeHtml(f.status)}</span></td>
          <td>${escapeHtml(f.severity || "\u2014")}</td>
          <td class="mono small">${escapeHtml(f.evidence)}</td>
          <td>${escapeHtml(f.remediation || "\u2014")}${rationaleHtml}</td>
        </tr>`;
  }).join("\n");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Security Assessment Report - ${escapeHtml(scan.scan_id)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; }
    .container { max-width: 1200px; margin: 0 auto; }
    header { border-bottom: 1px solid #334155; padding-bottom: 20px; margin-bottom: 24px; }
    h1 { margin: 0 0 8px 0; font-size: 24px; color: #f8fafc; }
    .meta { color: #94a3b8; font-size: 13px; }
    .grid { display: grid; grid-template-columns: repeat(6, 1fr); gap: 12px; margin-bottom: 28px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; }
    .card .label { font-size: 11px; color: #94a3b8; margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.04em; }
    .card .val { font-size: 22px; font-weight: 700; color: #f8fafc; font-variant-numeric: tabular-nums; }
    table { width: 100%; border-collapse: collapse; background: #111827; border: 1px solid #334155; font-size: 13px; }
    th, td { text-align: left; padding: 12px; border-bottom: 1px solid #1f2937; vertical-align: top; }
    th { background: #1e293b; color: #cbd5e1; font-weight: 600; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    .small { font-size: 12px; word-break: break-word; }
    .sub { color: #94a3b8; font-size: 12px; margin-top: 4px; }
    .status { font-weight: 600; text-transform: uppercase; font-size: 11px; }
    .status-pass { color: #4ade80; }
    .status-fail { color: #f87171; }
    .status-inconclusive { color: #fbbf24; }
    .status-error { color: #fb923c; }
    .status-na { color: #94a3b8; }
    footer { margin-top: 24px; color: #64748b; font-size: 12px; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>SecOps Web Application Security Assessment Report</h1>
      <div class="meta">
        Scan ID: ${escapeHtml(scan.scan_id)} &middot;
        Target: ${escapeHtml(scan.target_origin)} &middot;
        Mode: ${escapeHtml(scan.scan_mode)} &middot;
        Status: ${escapeHtml(scan.status)} &middot;
        Completed: ${escapeHtml(scan.completed_at)}
      </div>
    </header>
    <section class="grid">
      <div class="card"><div class="label">Score</div><div class="val">${escapeHtml(scoreDisplay)}</div></div>
      <div class="card"><div class="label">Total</div><div class="val">${escapeHtml(scan.summary.total_checks)}</div></div>
      <div class="card"><div class="label">Pass</div><div class="val">${escapeHtml(scan.summary.passed)}</div></div>
      <div class="card"><div class="label">Fail</div><div class="val">${escapeHtml(scan.summary.failed)}</div></div>
      <div class="card"><div class="label">Inconclusive</div><div class="val">${escapeHtml(scan.summary.inconclusive)}</div></div>
      <div class="card"><div class="label">Error</div><div class="val">${escapeHtml(scan.summary.error)}</div></div>
    </section>
    <table>
      <thead>
        <tr>
          <th>Check</th>
          <th>Title &amp; Explanation</th>
          <th>Resource</th>
          <th>Context</th>
          <th>Status</th>
          <th>Severity</th>
          <th>Evidence</th>
          <th>Remediation</th>
        </tr>
      </thead>
      <tbody>
        ${rows || '<tr><td colspan="8">No findings recorded.</td></tr>'}
      </tbody>
    </table>
    <footer>
      Authentication credentials, cookies, and session token values are excluded from this report.
      Generated from the exact same finding data served by the JSON and CSV endpoints.
    </footer>
  </div>
</body>
</html>`;
}
function renderCsvReport(scan) {
  const columns = [
    "scan_id",
    "target_origin",
    "scan_mode",
    "scan_status",
    "check_id",
    "title",
    "resource",
    "auth_context",
    "status",
    "severity",
    "evidence",
    "explanation",
    "remediation",
    "rationale"
  ];
  const lines = [columns.join(",")];
  for (const f of scan.findings) {
    lines.push(
      [
        scan.scan_id,
        scan.target_origin,
        scan.scan_mode,
        scan.status,
        f.check_id,
        f.title,
        f.resource,
        f.auth_context,
        f.status,
        f.severity,
        f.evidence,
        f.explanation,
        f.remediation,
        f.rationale
      ].map(csvEscapeField).join(",")
    );
  }
  return `${lines.join("\r\n")}\r
`;
}

// server/storage.ts
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
var ScanStorage = class {
  constructor(dbPath) {
    const resolved = path.resolve(dbPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    this.db = new DatabaseSync(resolved);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS scans (
        scan_id TEXT PRIMARY KEY,
        target_origin TEXT NOT NULL,
        scan_mode TEXT NOT NULL,
        status TEXT NOT NULL,
        started_at TEXT NOT NULL,
        completed_at TEXT NOT NULL,
        config_json TEXT NOT NULL,
        summary_json TEXT NOT NULL,
        findings_json TEXT NOT NULL
      )
    `);
  }
  save(record) {
    const stmt = this.db.prepare(`
      INSERT INTO scans (
        scan_id, target_origin, scan_mode, status,
        started_at, completed_at, config_json, summary_json, findings_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(scan_id) DO UPDATE SET
        status = excluded.status,
        completed_at = excluded.completed_at,
        summary_json = excluded.summary_json,
        findings_json = excluded.findings_json
    `);
    stmt.run(
      record.scan_id,
      record.target_origin,
      record.scan_mode,
      record.status,
      record.started_at,
      record.completed_at,
      JSON.stringify(record.config),
      JSON.stringify(record.summary),
      JSON.stringify(record.findings)
    );
  }
  get(scanId) {
    const stmt = this.db.prepare("SELECT * FROM scans WHERE scan_id = ?");
    const row = stmt.get(scanId);
    return row ? this.rowToRecord(row) : null;
  }
  listAll() {
    const stmt = this.db.prepare("SELECT * FROM scans ORDER BY started_at DESC");
    const rows = stmt.all();
    return rows.map((row) => this.rowToRecord(row));
  }
  rowToRecord(row) {
    return {
      scan_id: row.scan_id,
      target_origin: row.target_origin,
      scan_mode: row.scan_mode,
      status: row.status,
      started_at: row.started_at,
      completed_at: row.completed_at,
      config: JSON.parse(row.config_json),
      summary: JSON.parse(row.summary_json),
      findings: JSON.parse(row.findings_json)
    };
  }
};

// server.ts
var __filename = fileURLToPath(import.meta.url);
var __dirname = path2.dirname(__filename);
var SCAN_ID_RE = /^[a-zA-Z0-9-]{6,64}$/;
async function startServer() {
  const app = express();
  const storage = new ScanStorage(DEFAULT_DB_PATH);
  app.disable("x-powered-by");
  app.use(express.json({ limit: "128kb" }));
  app.get("/api/health", (_req, res) => {
    res.json({ status: "ok", service: "secops-assessment-engine" });
  });
  app.get("/api/scans", (_req, res) => {
    res.json({ scans: storage.listAll() });
  });
  app.get("/api/scans/:scanId", (req, res) => {
    const { scanId } = req.params;
    if (!SCAN_ID_RE.test(scanId)) {
      res.status(400).json({ error: "Invalid scan_id format." });
      return;
    }
    const record = storage.get(scanId);
    if (!record) {
      res.status(404).json({ error: "Scan not found." });
      return;
    }
    res.json(record);
  });
  app.post("/api/scans", async (req, res) => {
    if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
      res.status(400).json({ error: "Request body must be a JSON object." });
      return;
    }
    let config;
    try {
      config = parseScanConfig(req.body);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : "Invalid scan configuration." });
      return;
    }
    try {
      const record = await runAssessmentScan(config);
      storage.save(record);
      res.status(201).json(record);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : "Assessment execution failed." });
    }
  });
  app.get("/api/scans/:scanId/report/html", (req, res) => {
    const { scanId } = req.params;
    if (!SCAN_ID_RE.test(scanId)) {
      res.status(400).json({ error: "Invalid scan_id format." });
      return;
    }
    const record = storage.get(scanId);
    if (!record) {
      res.status(404).json({ error: "Scan not found." });
      return;
    }
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="secops-report-${scanId}.html"`);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'");
    res.send(renderHtmlReport(record));
  });
  app.get("/api/scans/:scanId/report/csv", (req, res) => {
    const { scanId } = req.params;
    if (!SCAN_ID_RE.test(scanId)) {
      res.status(400).json({ error: "Invalid scan_id format." });
      return;
    }
    const record = storage.get(scanId);
    if (!record) {
      res.status(404).json({ error: "Scan not found." });
      return;
    }
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="secops-report-${scanId}.csv"`);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.send(renderCsvReport(record));
  });
  startLocalComparisonLabs();
  const isProd = process.env.NODE_ENV === "production" || __dirname.endsWith("dist-server");
  if (!isProd) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa"
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path2.resolve(process.cwd(), "dist");
    app.use(express.static(distDir));
    app.get("*", (req, res, next) => {
      if (req.path.startsWith("/api/")) {
        next();
        return;
      }
      res.sendFile(path2.join(distDir, "index.html"));
    });
  }
  const port = Number(process.env.PORT || 3e3);
  app.listen(port, "0.0.0.0", () => {
    console.log(`SecOps Web Assessment Engine running on http://0.0.0.0:${port}`);
  });
}
startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});
