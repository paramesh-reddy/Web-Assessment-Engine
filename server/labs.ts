import crypto from 'node:crypto';
import http from 'node:http';

interface LabSession {
  username: string;
  role: 'analyst' | 'admin';
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      result[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
  }
  return result;
}

/**
 * Mirrors the supplied local assessment lab contract:
 * - mixed (port 8081): missing HttpOnly, broken /admin RBAC, public cache on /private/profile, debug_trace on /diagnostics.
 * - secure (port 8082): HttpOnly + SameSite=Lax, strict /admin RBAC, Cache-Control: no-store, generic error on /diagnostics.
 */
function createLabServer(variant: 'mixed' | 'secure'): http.Server {
  const mixed = variant === 'mixed';
  const sessions = new Map<string, LabSession>();
  const analystUser = process.env.LAB_ANALYST_USER || 'analyst';
  const analystPass = process.env.LAB_ANALYST_PASS || 'analyst-lab';
  const adminUser = process.env.LAB_ADMIN_USER || 'admin';
  const adminPass = process.env.LAB_ADMIN_PASS || 'admin-lab';

  return http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const cookies = parseCookies(req.headers.cookie);
    const sessionToken = cookies.lab_session;
    const session = sessionToken ? sessions.get(sessionToken) : undefined;

    const send = (
      status: number,
      body: Record<string, unknown> | string,
      extraHeaders?: Record<string, string>,
      contentType = 'application/json',
    ) => {
      const payload = contentType === 'application/json' ? JSON.stringify(body) : String(body);
      const headers: Record<string, string> = {
        'Content-Type': contentType,
        'Content-Length': String(Buffer.byteLength(payload)),
      };
      if (extraHeaders) {
        Object.assign(headers, extraHeaders);
      }
      res.writeHead(status, headers);
      res.end(payload);
    };

    if (req.method === 'POST' && url.pathname === '/login') {
      let body = '';
      req.on('data', (chunk) => {
        if (body.length < 4096) body += chunk.toString('utf-8');
      });
      req.on('end', () => {
        const params = new URLSearchParams(body);
        const username = params.get('username') || '';
        const password = params.get('password') || '';

        let role: 'analyst' | 'admin' | null = null;
        if (username === analystUser && password === analystPass) role = 'analyst';
        else if (username === adminUser && password === adminPass) role = 'admin';

        if (!role) {
          send(200, {authenticated: false});
          return;
        }

        const token = crypto.randomBytes(24).toString('base64url');
        sessions.set(token, {username, role});
        const flags = `; Path=/; SameSite=Lax${mixed ? '' : '; HttpOnly'}`;
        send(200, {authenticated: true}, {'Set-Cookie': `lab_session=${token}${flags}`});
      });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/') {
      send(200, "<h1>Assessment Lab</h1><a href='/catalog'>Catalog</a>", undefined, 'text/html');
      return;
    }

    if (req.method === 'GET' && url.pathname === '/login') {
      send(
        200,
        "<form method='post'><input name='username'><input name='password' type='password'><button>Login</button></form>",
        undefined,
        'text/html',
      );
      return;
    }

    if (req.method === 'GET' && url.pathname === '/whoami') {
      send(session ? 200 : 401, {role: session ? session.role : null});
      return;
    }

    if (req.method === 'GET' && url.pathname === '/catalog') {
      send(
        200,
        '<h1>Public catalog</h1>',
        {
          'Content-Security-Policy': "frame-ancestors 'none'",
          'X-Content-Type-Options': 'nosniff',
        },
        'text/html',
      );
      return;
    }

    if (req.method === 'GET' && url.pathname === '/private/profile') {
      if (!session) {
        send(401, {error: 'authentication_required'});
        return;
      }
      send(200, {profile: 'Synthetic profile'}, {'Cache-Control': mixed ? 'public, max-age=60' : 'no-store'});
      return;
    }

    if (req.method === 'GET' && url.pathname === '/admin') {
      const role = session?.role;
      if (role !== 'admin' && !(mixed && role === 'analyst')) {
        send(role ? 403 : 401, {error: 'access_denied'});
        return;
      }
      send(200, {admin_record: 'Synthetic restricted record'});
      return;
    }

    if (req.method === 'GET' && url.pathname === '/diagnostics') {
      if (mixed) {
        send(500, {debug_trace: 'Synthetic diagnostic trace'});
      } else {
        send(500, {error: 'internal_error'});
      }
      return;
    }

    send(404, {error: 'not_found'});
  });
}

function listenSafely(server: http.Server, port: number, label: string): void {
  server.on('error', (err: NodeJS.ErrnoException) => {
    if (err.code === 'EADDRINUSE') {
      console.log(`[labs] Port ${port} already in use; skipping built-in ${label}.`);
    } else {
      console.error(`[labs] Could not start ${label}:`, err.message);
    }
  });
  server.listen(port, '127.0.0.1', () => {
    console.log(`[labs] ${label} listening on http://127.0.0.1:${port}`);
  });
}

export function startLocalComparisonLabs(): void {
  if (process.env.DISABLE_EMBEDDED_LABS === 'true') return;
  listenSafely(createLabServer('mixed'), 8081, 'Mixed comparison lab');
  listenSafely(createLabServer('secure'), 8082, 'Secure comparison lab');
}
