"""FastAPI JSON API for the SecOps Web Application Security Assessment Engine."""

from __future__ import annotations

import re
from typing import Any, Dict, Literal, Optional

from fastapi import FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from config import (
    DEFAULT_CORS_ORIGINS,
    DEFAULT_DB_PATH,
    DEFAULT_MAX_REDIRECTS,
    DEFAULT_PATHS,
    DEFAULT_TIMEOUT_SECONDS,
    normalize_origin,
    validate_resource_path,
)
from reports.csv_report import render_csv_report
from reports.html_report import render_html_report
from scanner.engine import AssessmentEngine
from scanner.models import CredentialConfig, ScanConfig
from storage import ScanStorage

SCAN_ID_RE = re.compile(r"^[a-zA-Z0-9-]{6,64}$")


class ScanRequest(BaseModel):
    target_origin: str
    scan_mode: Literal["public", "full"] = "full"
    paths: Optional[Dict[str, str]] = None
    login_url: Optional[str] = None
    verify_endpoint: Optional[str] = None
    username_field: str = Field(default="username", min_length=1)
    password_field: str = Field(default="password", min_length=1)
    session_cookie_name: str = Field(default="lab_session", min_length=1)
    username: str = ""
    password: str = ""
    analyst_username: str = ""
    analyst_password: str = ""
    admin_username: str = ""
    admin_password: str = ""
    timeout_seconds: float = Field(default=DEFAULT_TIMEOUT_SECONDS, ge=0.5, le=30.0)


def _validate_scan_id(scan_id: str) -> None:
    if not SCAN_ID_RE.match(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan_id format.")


def _parse_scan_config(payload: ScanRequest) -> ScanConfig:
    target_origin = normalize_origin(payload.target_origin)

    raw_paths = payload.paths or {}
    paths: Dict[str, str] = {}
    for key, default_path in DEFAULT_PATHS.items():
        candidate = raw_paths.get(key, default_path)
        paths[key] = validate_resource_path(str(candidate), label=f"paths.{key}")

    login_url = validate_resource_path(str(payload.login_url or paths["login"]), label="login_url")
    verify_endpoint = validate_resource_path(
        str(payload.verify_endpoint or paths["whoami"]), label="verify_endpoint"
    )

    username_field = payload.username_field.strip()
    password_field = payload.password_field.strip()
    session_cookie_name = payload.session_cookie_name.strip()
    if not username_field or not password_field or not session_cookie_name:
        raise ValueError("Form field names and session cookie name must be non-empty.")

    # Credentials are supplied strictly via runtime configuration, never hardcoded.
    analyst_username = payload.username or payload.analyst_username or ""
    analyst_password = payload.password or payload.analyst_password or ""
    admin_username = payload.admin_username or ""
    admin_password = payload.admin_password or ""

    return ScanConfig(
        target_origin=target_origin,
        scan_mode=payload.scan_mode,
        paths=paths,
        login_url=login_url,
        username_field=username_field,
        password_field=password_field,
        session_cookie_name=session_cookie_name,
        verify_endpoint=verify_endpoint,
        analyst=CredentialConfig(username=analyst_username, password=analyst_password),
        admin=CredentialConfig(username=admin_username, password=admin_password),
        timeout_seconds=payload.timeout_seconds,
        max_redirects=DEFAULT_MAX_REDIRECTS,
    )


def create_app(db_path: str = DEFAULT_DB_PATH, engine: AssessmentEngine | None = None) -> FastAPI:
    api = FastAPI(
        title="SecOps Web Application Security Assessment Engine",
        description="Defensive web application security assessment API for authorized local targets.",
        version="1.0.0",
    )

    api.add_middleware(
        CORSMiddleware,
        allow_origins=DEFAULT_CORS_ORIGINS,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )

    storage = ScanStorage(db_path)
    scanner_engine = engine or AssessmentEngine()

    @api.get("/api/health")
    def health() -> Dict[str, str]:
        return {"status": "ok", "service": "secops-assessment-engine"}

    @api.get("/api/scans")
    def list_scans() -> Dict[str, Any]:
        return {"scans": storage.list_all()}

    @api.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str) -> Dict[str, Any]:
        _validate_scan_id(scan_id)
        record = storage.get(scan_id)
        if not record:
            raise HTTPException(status_code=404, detail="Scan not found.")
        return record

    @api.post("/api/scans", status_code=201)
    def start_scan(payload: ScanRequest) -> Dict[str, Any]:
        try:
            config = _parse_scan_config(payload)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        record = scanner_engine.run_scan(config)
        storage.save(record)
        return record.to_dict()

    @api.get("/api/scans/{scan_id}/report/html", response_class=HTMLResponse)
    def download_html_report(scan_id: str) -> Response:
        _validate_scan_id(scan_id)
        record = storage.get(scan_id)
        if not record:
            raise HTTPException(status_code=404, detail="Scan not found.")
        html_body = render_html_report(record)
        return HTMLResponse(
            content=html_body,
            headers={
                "Content-Disposition": f'attachment; filename="secops-report-{scan_id}.html"',
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            },
        )

    @api.get("/api/scans/{scan_id}/report/csv", response_class=PlainTextResponse)
    def download_csv_report(scan_id: str) -> Response:
        _validate_scan_id(scan_id)
        record = storage.get(scan_id)
        if not record:
            raise HTTPException(status_code=404, detail="Scan not found.")
        csv_body = render_csv_report(record)
        return PlainTextResponse(
            content=csv_body,
            media_type="text/csv",
            headers={
                "Content-Disposition": f'attachment; filename="secops-report-{scan_id}.csv"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    return api


app = create_app()

if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host="127.0.0.1", port=5000, reload=False)
