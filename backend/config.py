"""Configuration defaults and validation helpers for the SecOps assessment engine.

No credentials are hardcoded anywhere in the scanner or configuration.
"""

from __future__ import annotations

import ipaddress
import os
from typing import Dict, List, Set
from urllib.parse import urlparse

DEFAULT_PATHS: Dict[str, str] = {
    "catalog": "/catalog",
    "login": "/login",
    "whoami": "/whoami",
    "private_profile": "/private/profile",
    "admin": "/admin",
    "diagnostics": "/diagnostics",
}

DEFAULT_ALLOWED_HOSTS: Set[str] = {"127.0.0.1", "localhost", "::1"}

DEFAULT_TIMEOUT_SECONDS: float = float(os.getenv("SCAN_TIMEOUT_SECONDS", "5"))
DEFAULT_MAX_REDIRECTS: int = int(os.getenv("SCAN_MAX_REDIRECTS", "5"))
DEFAULT_DB_PATH: str = os.getenv("SCAN_DB_PATH", os.path.join("data", "secops.db"))
DEFAULT_CORS_ORIGINS: List[str] = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173"
    ).split(",")
    if origin.strip()
]

# Environment-provided explicit allowlist of authorized origins (optional).
ENV_ALLOWED_ORIGINS: Set[str] = {
    origin.strip().rstrip("/")
    for origin in os.getenv("ALLOWED_TARGET_ORIGINS", "").split(",")
    if origin.strip()
}

PROTECTED_PROFILE_INDICATORS: Set[str] = {
    "email",
    "username",
    "user",
    "profile",
    "role",
    "account_id",
    "full_name",
    "display_name",
    "department",
    "private_profile",
}

ADMIN_RECORD_INDICATORS: Set[str] = {
    "admin_record",
    "admin_only",
    "audit_log",
    "role_config",
    "users",
    "admin_panel",
    "system_settings",
    "privileged_records",
    "secret_note",
    "administrator",
}


def normalize_origin(raw_url: str) -> str:
    """Validate and normalize a target origin to scheme://host[:port]."""
    if not raw_url or not isinstance(raw_url, str):
        raise ValueError("Target origin must be a non-empty URL string.")

    cleaned = raw_url.strip()
    parsed = urlparse(cleaned)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Target origin must use http:// or https://.")
    if not parsed.hostname:
        raise ValueError("Target origin must include a valid hostname.")
    if parsed.username or parsed.password:
        raise ValueError("Target origin must not embed credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("Target origin must not contain query parameters or fragments.")
    if parsed.path not in ("", "/"):
        raise ValueError("Target origin must specify only scheme, host, and optional port.")

    hostname = parsed.hostname.lower()
    is_allowed_explicitly = False
    port_part = f":{parsed.port}" if parsed.port else ""
    display_host = f"[{hostname}]" if ":" in hostname else hostname
    normalized = f"{parsed.scheme}://{display_host}{port_part}"

    if ENV_ALLOWED_ORIGINS and normalized in ENV_ALLOWED_ORIGINS:
        is_allowed_explicitly = True

    if not is_allowed_explicitly:
        if hostname not in DEFAULT_ALLOWED_HOSTS:
            # Block public websites, third-party systems, and metadata services.
            try:
                ip = ipaddress.ip_address(hostname)
                if not ip.is_loopback:
                    raise ValueError(
                        "Only authorized loopback lab origins (127.0.0.1, localhost, ::1) "
                        "or explicitly configured ALLOWED_TARGET_ORIGINS may be assessed."
                    )
            except ValueError as exc:
                if "Only authorized loopback" in str(exc):
                    raise
                raise ValueError(
                    "Only authorized loopback lab origins (127.0.0.1, localhost, ::1) "
                    "or explicitly configured ALLOWED_TARGET_ORIGINS may be assessed."
                ) from exc

    return normalized


def validate_resource_path(path: str, label: str = "resource path") -> str:
    """Ensure a configured path is relative to the target origin."""
    if not path or not isinstance(path, str):
        raise ValueError(f"{label} must be a non-empty string.")
    cleaned = path.strip()
    if not cleaned.startswith("/") or cleaned.startswith("//"):
        raise ValueError(f"{label} must start with a single '/'.")
    if "://" in cleaned or "\\" in cleaned:
        raise ValueError(f"{label} must be a relative path on the target origin.")
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"{label} contains invalid control characters.")
    return cleaned


def is_public_resource(path: str, public_paths: Set[str]) -> bool:
    """Return True if a normalized path matches a known public resource."""
    normalized = path.split("?", 1)[0].rstrip("/") or "/"
    return normalized in {(p.split("?", 1)[0].rstrip("/") or "/") for p in public_paths}
