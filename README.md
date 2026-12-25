# SecOps Web Application Security Assessment Engine

A defensive web application security assessment engine and cybersecurity operations dashboard built to evaluate authorized local lab environments across eight standard HTTP, session cookie, authentication, role enforcement, caching, and diagnostic exposure controls.

## Project Overview

This repository includes:

1. **Interactive Web Application (`server.ts`, `server/`, `src/`)** — Full-stack TypeScript/Express + React/Vite/Tailwind/Recharts dashboard running on port `3000`, backed by SQLite (`node:sqlite`), with loopback-only insecure (`http://127.0.0.1:8081`) and secure (`http://127.0.0.1:8082`) comparison labs started automatically when those ports are free.
2. **Python FastAPI Backend (`backend/`)** — Complete Python 3.10+ FastAPI, Uvicorn, Pydantic, Requests, SQLite, HTML/CSV reporting, and Pytest implementation matching the exact same eight checks, API contract, and security safeguards.

> **Scope notice:** Only authorized loopback origins (`127.0.0.1`, `localhost`, `::1`) or origins explicitly listed in `ALLOWED_TARGET_ORIGINS` may be assessed. Public websites and third-party systems are blocked.

## Architecture

- **Safe HTTP Client (`http_client.py` / `server/httpClient.ts`)**: Enforces exact authorized target origin (`scheme://host[:port]`) before every request and validates every redirect `Location` manually with auto-redirects disabled. Enforces strict timeouts and parses `Set-Cookie` security attributes without storing or exposing token values.
- **Session Isolation (`authentication.py` / `server/authentication.ts`)**: Uses separate cookie jars for `public`, `analyst`, and `admin` contexts. Performs single-attempt form login (no brute-forcing) and confirms authenticated state via the configured verification endpoint (default `/whoami`).
- **Independent Check Modules (`WEB-001` through `WEB-008`)**:
  - `WEB-001`: Framing protection (`Content-Security-Policy: frame-ancestors`, `X-Frame-Options`).
  - `WEB-002`: MIME sniffing protection (`X-Content-Type-Options: nosniff`).
  - `WEB-003`: Session cookie `HttpOnly` attribute.
  - `WEB-004`: Session cookie `SameSite` attribute (`Lax` or `Strict`).
  - `WEB-005`: Authentication enforcement on `/private/profile`.
  - `WEB-006`: Role enforcement comparing verified `admin` and `analyst` sessions on `/admin`.
  - `WEB-007`: Sensitive response caching (`Cache-Control: no-store`) for authenticated `/private/profile`.
  - `WEB-008`: Diagnostic disclosure checking for synthetic `debug_trace` field (HTTP 500 alone never fails).
- **Assessment Engine (`engine.py` / `server/engine.ts`)**: Executes `public` (4 checks) or `full` (8 checks) scans while preserving completed findings when another check errors (`completed`, `partial`, or `failed` final scan status).
- **Unified Reporting (`reports/`)**: JSON, HTML, and CSV exports render from the exact same finding records. HTML reports strictly escape untrusted target data and send `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`. CSV exports neutralize spreadsheet formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
- **Storage (`storage.py` / `server/storage.ts`)**: Parameterized SQLite persistence storing scan metadata, sanitized configuration flags (no credentials), summary counts, and findings.

## Technology Stack

- **Python Backend**: Python 3.10+, FastAPI, Uvicorn, Pydantic, Requests, SQLite3, Pytest.
- **Live Web Runtime**: Node.js 22+, Express, `node:sqlite`, React 19, Vite, Tailwind CSS v4, Recharts, Lucide React.

## Setup & Installation

### Option A: Live Full-Stack Web App (Node.js)

```bash
npm install
npm run dev
```

This starts the dashboard at `http://localhost:3000` and boots the local loopback comparison labs at `http://127.0.0.1:8081` (insecure) and `http://127.0.0.1:8082` (secure) when those ports are available.

### Option B: Python FastAPI Backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 lab_servers.py                         # optional: starts labs on :8081 and :8082
uvicorn app:app --host 127.0.0.1 --port 5000   # starts FastAPI + Swagger docs at /docs
```

## Running Automated Tests

```bash
cd backend
pytest -v
```

Unit tests cover all 16 required cases: successful/failed login, WEB-001 through WEB-008 secure and insecure behaviors, timeouts/connection errors, blocked cross-origin redirects, preservation of completed results after a later failure, missing-resource coverage gaps, HTML escaping, and CSV formula sanitization.

## API Documentation

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Service health check |
| `POST` | `/api/scans` | Execute a new `public` or `full` scan |
| `GET` | `/api/scans` | List all recorded scans |
| `GET` | `/api/scans/:scan_id` | Retrieve scan status, summary, and findings |
| `GET` | `/api/scans/:scan_id/report/html` | Download escaped HTML report |
| `GET` | `/api/scans/:scan_id/report/csv` | Download formula-safe CSV report |

### Example API Requests

Start a Public Scan against the insecure lab:

```bash
curl -X POST http://127.0.0.1:5000/api/scans \
  -H "Content-Type: application/json" \
  -d '{
    "target_origin": "http://127.0.0.1:8081",
    "scan_mode": "public"
  }'
```

Start a Full Scan (credentials supplied only at runtime):

```bash
curl -X POST http://127.0.0.1:5000/api/scans \
  -H "Content-Type: application/json" \
  -d '{
    "target_origin": "http://127.0.0.1:8082",
    "scan_mode": "full",
    "username": "analyst",
    "password": "analyst-lab",
    "admin_username": "admin",
    "admin_password": "admin-lab"
  }'
```

Retrieve results and download reports:

```bash
curl http://127.0.0.1:5000/api/scans/<scan_id>
curl -O -J http://127.0.0.1:5000/api/scans/<scan_id>/report/html
curl -O -J http://127.0.0.1:5000/api/scans/<scan_id>/report/csv
```

## Engineering Decision Tested

- **Expectation**: Assessing `/diagnostics` when an application returns HTTP `500` with a generic error message (`{"error": "An internal error occurred."}`) should **not** trigger a diagnostic disclosure failure, because availability/error status codes alone do not prove sensitive trace exposure.
- **Observation**: The secure comparison lab intentionally returns HTTP `500` with no `debug_trace` field, whereas the insecure lab returns HTTP `500` including `debug_trace`. Naive status-code checks would produce a false positive on the hardened lab.
- **Decision**: `WEB-008` parses JSON recursively (and checks raw text fallback) strictly for the synthetic `debug_trace` key/indicator and marks generic `500` responses as `pass`, while missing routes (`404`/`410`) produce `inconclusive` coverage gaps.

## Limitations, Concurrency & Extensibility

- **Synchronous Scan Execution**: `POST /api/scans` executes sequentially per request. While each check completes rapidly against local labs, running many concurrent assessments against slower targets could tie up request workers. Moving scan execution to a bounded background worker pool (e.g., `ThreadPoolExecutor` or Celery/Redis queue) with `queued`/`running`/`completed` state polling and optimistic SQLite WAL mode would support concurrent scans safely.
- **Adding a New Check**: Create `backend/scanner/checks/web_009.py` (and `server/checks/web009.ts`) exporting `CHECK_ID`, `TITLE`, and `run(...) -> Finding`, then register it in `AssessmentEngine.run_scan(...)`. Because summary scoring, JSON API serialization, HTML/CSV reports, and frontend tables consume `Finding` objects dynamically, no UI schema changes are required.
- **Assessment Scope**: Automated checks inspect synthetic headers, cookie metadata, caching, and role responses on authorized local targets; they do not replace manual security review, anti-CSRF token testing, or dynamic penetration testing.

## OWASP References

- [OWASP Top 10: A01 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP Top 10: A05 Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)
- [OWASP Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP CSV Injection](https://owasp.org/www-community/attacks/CSV_Injection)
