import http from 'node:http';
import https from 'node:https';
import type {CookieMetadata, SafeHttpResponse} from './types.ts';

export class OriginViolationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OriginViolationError';
  }
}

export class RequestExecutionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RequestExecutionError';
  }
}

function extractOrigin(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new OriginViolationError(`Unsupported URL scheme: ${parsed.protocol}`);
  }
  return parsed.origin;
}

export function parseSetCookieMetadata(rawHeaders: string[]): {
  metadata: CookieMetadata[];
  valuesForJar: Record<string, string>;
} {
  const metadata: CookieMetadata[] = [];
  const valuesForJar: Record<string, string> = {};

  for (const raw of rawHeaders) {
    if (!raw || !raw.includes('=')) continue;
    const parts = raw.split(';').map((s) => s.trim());
    const eqIndex = parts[0].indexOf('=');
    if (eqIndex <= 0) continue;
    const name = parts[0].slice(0, eqIndex).trim();
    const val = parts[0].slice(eqIndex + 1).trim();
    if (!name) continue;

    let httpOnly = false;
    let secure = false;
    let sameSite: string | null = null;

    for (const attr of parts.slice(1)) {
      const lower = attr.toLowerCase();
      if (lower === 'httponly') {
        httpOnly = true;
      } else if (lower === 'secure') {
        secure = true;
      } else if (lower.startsWith('samesite=')) {
        sameSite = attr.slice(attr.indexOf('=') + 1).trim();
      }
    }

    metadata.push({name, httpOnly, secure, sameSite});
    // Kept strictly inside this isolated in-memory session client; never exposed or logged.
    valuesForJar[name] = val;
  }

  return {metadata, valuesForJar};
}

export class SafeHttpClient {
  private readonly authorizedOrigin: string;
  private readonly timeoutMs: number;
  private readonly maxRedirects: number;
  private readonly cookieJar = new Map<string, string>();
  private readonly cookieMeta = new Map<string, CookieMetadata>();

  constructor(authorizedOrigin: string, timeoutSeconds = 5, maxRedirects = 5) {
    this.authorizedOrigin = extractOrigin(authorizedOrigin);
    this.timeoutMs = Math.round(Math.max(500, Math.min(timeoutSeconds * 1000, 30000)));
    this.maxRedirects = Math.max(0, Math.min(maxRedirects, 10));
  }

  resolveAndValidate(pathOrUrl: string, baseUrl?: string): string {
    let resolved: URL;
    try {
      resolved = new URL(pathOrUrl, baseUrl || this.authorizedOrigin);
    } catch {
      throw new OriginViolationError(`Invalid destination URL: ${pathOrUrl}`);
    }
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
      throw new OriginViolationError(`Blocked unsupported redirect/request scheme: ${resolved.protocol}`);
    }
    if (resolved.origin !== this.authorizedOrigin) {
      throw new OriginViolationError(
        `Blocked outbound request outside authorized origin (${this.authorizedOrigin}): ${resolved.origin}`,
      );
    }
    return resolved.toString();
  }

  getCookieMetadata(name: string): CookieMetadata | null {
    return this.cookieMeta.get(name) ?? null;
  }

  private buildCookieHeader(): string | undefined {
    if (this.cookieJar.size === 0) return undefined;
    return Array.from(this.cookieJar.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  private sendOnce(
    method: string,
    targetUrl: string,
    body?: string,
    extraHeaders?: Record<string, string>,
  ): Promise<{statusCode: number; headers: Record<string, string>; setCookies: string[]; text: string}> {
    return new Promise((resolve, reject) => {
      const parsed = new URL(targetUrl);
      const transport = parsed.protocol === 'https:' ? https : http;
      const headers: Record<string, string> = {...extraHeaders};
      const cookieHeader = this.buildCookieHeader();
      if (cookieHeader) {
        headers.Cookie = cookieHeader;
      }
      if (body !== undefined) {
        headers['Content-Length'] = String(Buffer.byteLength(body));
      }

      const req = transport.request(
        parsed,
        {
          method,
          headers,
          timeout: this.timeoutMs,
        },
        (res) => {
          const chunks: Buffer[] = [];
          let totalBytes = 0;
          const MAX_BYTES = 2 * 1024 * 1024;
          res.on('data', (chunk: Buffer) => {
            totalBytes += chunk.length;
            if (totalBytes <= MAX_BYTES) {
              chunks.push(chunk);
            }
          });
          res.on('end', () => {
            const rawSetCookie = res.headers['set-cookie'];
            const setCookies = Array.isArray(rawSetCookie)
              ? rawSetCookie
              : rawSetCookie
                ? [rawSetCookie]
                : [];
            const flatHeaders: Record<string, string> = {};
            for (const [k, v] of Object.entries(res.headers)) {
              if (k.toLowerCase() === 'set-cookie') continue;
              if (Array.isArray(v)) {
                flatHeaders[k.toLowerCase()] = v.join(', ');
              } else if (v !== undefined) {
                flatHeaders[k.toLowerCase()] = String(v);
              }
            }
            resolve({
              statusCode: res.statusCode ?? 0,
              headers: flatHeaders,
              setCookies,
              text: Buffer.concat(chunks).toString('utf-8'),
            });
          });
        },
      );

      req.on('timeout', () => {
        req.destroy(new RequestExecutionError(`Request timed out after ${this.timeoutMs}ms for ${targetUrl}`));
      });

      req.on('error', (err) => {
        if (err instanceof RequestExecutionError || err instanceof OriginViolationError) {
          reject(err);
        } else {
          reject(new RequestExecutionError(`Connection failed for ${targetUrl}: ${err.name || 'Error'}`));
        }
      });

      if (body !== undefined) {
        req.write(body);
      }
      req.end();
    });
  }

  async request(
    method: string,
    pathOrUrl: string,
    options?: {formData?: Record<string, string>; followRedirects?: boolean},
  ): Promise<SafeHttpResponse> {
    const followRedirects = options?.followRedirects ?? true;
    let currentUrl = this.resolveAndValidate(pathOrUrl);
    let currentMethod = method.toUpperCase();
    let body: string | undefined;
    let headers: Record<string, string> = {};

    if (options?.formData) {
      const params = new URLSearchParams(options.formData);
      body = params.toString();
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
    }

    const redirectHistory: string[] = [];
    const collectedSetCookies: string[] = [];

    for (let hop = 0; hop <= this.maxRedirects; hop += 1) {
      const resp = await this.sendOnce(currentMethod, currentUrl, body, headers);
      const {metadata, valuesForJar} = parseSetCookieMetadata(resp.setCookies);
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
        if ([301, 302, 303].includes(resp.statusCode) && currentMethod !== 'GET' && currentMethod !== 'HEAD') {
          currentMethod = 'GET';
          body = undefined;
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
        redirectHistory,
      };
    }

    throw new RequestExecutionError(`Exceeded maximum redirect hops (${this.maxRedirects}) on authorized origin.`);
  }

  get(pathOrUrl: string, followRedirects = true): Promise<SafeHttpResponse> {
    return this.request('GET', pathOrUrl, {followRedirects});
  }

  postForm(pathOrUrl: string, formData: Record<string, string>, followRedirects = false): Promise<SafeHttpResponse> {
    return this.request('POST', pathOrUrl, {formData, followRedirects});
  }
}
