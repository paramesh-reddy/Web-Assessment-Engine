"""Standalone local comparison lab servers matching the supplied lab.py contract.

Binds strictly to 127.0.0.1:
  - Mixed Lab: http://127.0.0.1:8081
  - Secure Lab: http://127.0.0.1:8082
"""

from __future__ import annotations

import json
import os
import secrets
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional
from urllib.parse import parse_qs, urlsplit

ANALYST_USER = os.getenv("LAB_ANALYST_USER", "analyst")
ANALYST_PASS = os.getenv("LAB_ANALYST_PASS", "analyst-lab")
ADMIN_USER = os.getenv("LAB_ADMIN_USER", "admin")
ADMIN_PASS = os.getenv("LAB_ADMIN_PASS", "admin-lab")


def make_handler(mixed: bool):
    sessions: Dict[str, str] = {}

    class LabHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _reply(self, code: int, body, headers=(), kind: str = "application/json") -> None:
            data = (json.dumps(body) if kind == "application/json" else body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", kind)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _role(self) -> Optional[str]:
            cookie = SimpleCookie()
            try:
                cookie.load(self.headers.get("Cookie", ""))
                return sessions.get(cookie["lab_session"].value) if "lab_session" in cookie else None
            except Exception:
                return None

        def do_POST(self) -> None:  # noqa: N802
            if urlsplit(self.path).path != "/login":
                return self._reply(404, {"error": "not_found"})
            size = min(int(self.headers.get("Content-Length", "0")), 4096)
            form = parse_qs(self.rfile.read(size).decode(errors="replace"))
            user = form.get("username", [""])[0]
            password = form.get("password", [""])[0]
            if (user, password) not in [(ANALYST_USER, ANALYST_PASS), (ADMIN_USER, ADMIN_PASS)]:
                return self._reply(200, {"authenticated": False})
            token = secrets.token_urlsafe(24)
            sessions[token] = "analyst" if user == ANALYST_USER else "admin"
            flags = "; Path=/; SameSite=Lax" + ("" if mixed else "; HttpOnly")
            return self._reply(200, {"authenticated": True}, [("Set-Cookie", "lab_session=" + token + flags)])

        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            role = self._role()
            if path == "/":
                return self._reply(200, "<h1>Assessment Lab</h1><a href='/catalog'>Catalog</a>", kind="text/html")
            if path == "/login":
                return self._reply(
                    200,
                    "<form method='post'><input name='username'><input name='password' type='password'><button>Login</button></form>",
                    kind="text/html",
                )
            if path == "/whoami":
                return self._reply(200 if role else 401, {"role": role})
            if path == "/catalog":
                headers = [("Content-Security-Policy", "frame-ancestors 'none'"), ("X-Content-Type-Options", "nosniff")]
                return self._reply(200, "<h1>Public catalog</h1>", headers, "text/html")
            if path == "/private/profile":
                if not role:
                    return self._reply(401, {"error": "authentication_required"})
                headers = [("Cache-Control", "public, max-age=60" if mixed else "no-store")]
                return self._reply(200, {"profile": "Synthetic profile"}, headers)
            if path == "/admin":
                if role != "admin" and not (mixed and role == "analyst"):
                    return self._reply(403 if role else 401, {"error": "access_denied"})
                return self._reply(200, {"admin_record": "Synthetic restricted record"})
            if path == "/diagnostics":
                if mixed:
                    return self._reply(500, {"debug_trace": "Synthetic diagnostic trace"})
                return self._reply(500, {"error": "internal_error"})
            return self._reply(404, {"error": "not_found"})

    return LabHandler


def start_labs() -> None:
    mixed_server = ThreadingHTTPServer(("127.0.0.1", 8081), make_handler(True))
    secure_server = ThreadingHTTPServer(("127.0.0.1", 8082), make_handler(False))
    print("Mixed comparison lab listening on http://127.0.0.1:8081")
    print("Secure comparison lab listening on http://127.0.0.1:8082")
    t1 = threading.Thread(target=mixed_server.serve_forever, daemon=True)
    t2 = threading.Thread(target=secure_server.serve_forever, daemon=True)
    t1.start()
    t2.start()
    try:
        t1.join()
        t2.join()
    except KeyboardInterrupt:
        mixed_server.shutdown()
        secure_server.shutdown()


if __name__ == "__main__":
    start_labs()
