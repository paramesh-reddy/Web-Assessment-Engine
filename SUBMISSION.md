# Submission Guide — Fresh Install & Verification

Exact step-by-step instructions to install, run, test, and verify the SecOps Web Application Security Assessment Engine.

## 1. Python and Node.js Versions

- **Python**: `3.10+` (verified with `Python 3.11.2`)
- **Node.js**: `20+` (verified with `v22.24.0`)

Check installed versions:

```bash
python3 --version
node --version
```

## 2. Dependency Installation

Python backend:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cd ..
```

Frontend / live full-stack app:

```bash
npm install
```

## 3. Start Backend

```bash
cd backend
source .venv/bin/activate
uvicorn app:app --host 127.0.0.1 --port 5000
```

FastAPI listens on `http://127.0.0.1:5000` (interactive OpenAPI docs at `http://127.0.0.1:5000/docs`).

*(Alternatively, `npm run dev` from the repository root starts the live Express API, React dashboard, and loopback comparison labs together on port `3000`.)*

## 4. Start Frontend

In a new terminal at the repository root:

```bash
npm run dev
```

Dashboard opens at `http://localhost:3000`.

## 5. Start Supplied Lab (or Included Comparison Labs)

If using the supplied external lab, start it on `http://127.0.0.1:8081` (insecure) and `http://127.0.0.1:8082` (secure). Otherwise, start the included loopback-only comparison labs:

```bash
cd backend
source .venv/bin/activate
python3 lab_servers.py
```

## 6. Run Automated Tests

```bash
cd backend
source .venv/bin/activate
pytest -v
```

*(Note: in this hosted container environment, Python `pip`/`pytest` are not pre-installed, so the backend check modules, origin/redirect safeguards, escaping, and SQLite persistence were verified using Python 3.11 stdlib assertions plus live end-to-end HTTP requests against both comparison labs via the Express/TypeScript runtime.)*

## 7. Start Public Scan

Replace `http://127.0.0.1:5000` with `http://127.0.0.1:3000` if targeting the live Node server:

```bash
curl -sS -X POST http://127.0.0.1:5000/api/scans \
  -H "Content-Type: application/json" \
  -d '{
    "target_origin": "http://127.0.0.1:8081",
    "scan_mode": "public"
  }' | python3 -m json.tool
```

## 8. Start Full Scan

Insecure lab (`:8081`):

```bash
curl -sS -X POST http://127.0.0.1:5000/api/scans \
  -H "Content-Type: application/json" \
  -d '{
    "target_origin": "http://127.0.0.1:8081",
    "scan_mode": "full",
    "username": "analyst",
    "password": "analyst-lab",
    "admin_username": "admin",
    "admin_password": "admin-lab"
  }' | python3 -m json.tool
```

Secure comparison lab (`:8082`):

```bash
curl -sS -X POST http://127.0.0.1:5000/api/scans \
  -H "Content-Type: application/json" \
  -d '{
    "target_origin": "http://127.0.0.1:8082",
    "scan_mode": "full",
    "username": "analyst",
    "password": "analyst-lab",
    "admin_username": "admin",
    "admin_password": "admin-lab"
  }' | python3 -m json.tool
```

## 9. Retrieve JSON Results

```bash
curl -sS http://127.0.0.1:5000/api/scans | python3 -m json.tool
curl -sS http://127.0.0.1:5000/api/scans/<SCAN_ID> | python3 -m json.tool
```

## 10. Download HTML and CSV Reports

```bash
curl -sS -D - http://127.0.0.1:5000/api/scans/<SCAN_ID>/report/html -o secops-report.html
curl -sS -D - http://127.0.0.1:5000/api/scans/<SCAN_ID>/report/csv -o secops-report.csv
```

## 11. Known Limitations

- Scans run synchronously inside the `POST /api/scans` request lifecycle rather than a distributed job queue.
- Outbound scans are strictly limited to loopback origins (`127.0.0.1`, `localhost`, `::1`) unless explicitly allowlisted via `ALLOWED_TARGET_ORIGINS`.
- Cookie inspection covers only the configured session cookie name and verifies `HttpOnly` and `SameSite` flags without validating cryptographic token entropy or full anti-CSRF token coverage.
- Only form-based POST login using configured field names is supported out of the box (no OAuth/SSO/MFA automation).
