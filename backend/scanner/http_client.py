"""Safe HTTP client with strict origin enforcement, manual redirect checks, and timeouts.

Never logs passwords, cookies, or session tokens.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse

try:
    import requests
except ImportError:  # pragma: no cover - allows pure-stdlib unit testing if requests is absent
    requests = None  # type: ignore


class OriginViolationError(RuntimeError):
    """Raised when a request or redirect attempts to leave the authorized origin."""


class RequestExecutionError(RuntimeError):
    """Raised on timeout, connection failure, or unexpected HTTP transport error."""


@dataclass
class CookieMetadata:
    name: str
    http_only: bool
    secure: bool
    same_site: Optional[str]


@dataclass
class SafeHttpResponse:
    status_code: int
    headers: Dict[str, str]
    text: str
    url: str
    redirect_history: List[str]
    cookies_metadata: List[CookieMetadata]

    def get_header(self, name: str) -> Optional[str]:
        target = name.lower()
        for k, v in self.headers.items():
            if k.lower() == target:
                return v
        return None


def extract_origin(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise OriginViolationError(f"Invalid or unsupported URL scheme: {parsed.scheme!r}")
    host = f"[{parsed.hostname.lower()}]" if ":" in parsed.hostname else parsed.hostname.lower()
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{host}{port}"


def parse_set_cookie_metadata(raw_headers: List[str]) -> List[CookieMetadata]:
    """Parse cookie security attributes WITHOUT returning or storing cookie values."""
    parsed_list: List[CookieMetadata] = []
    for raw in raw_headers:
        if not raw or "=" not in raw:
            continue
        parts = [segment.strip() for segment in raw.split(";")]
        name_part = parts[0]
        cookie_name = name_part.split("=", 1)[0].strip()
        if not cookie_name:
            continue
        http_only = False
        secure = False
        same_site: Optional[str] = None
        for attr in parts[1:]:
            lower = attr.lower()
            if lower == "httponly":
                http_only = True
            elif lower == "secure":
                secure = True
            elif lower.startswith("samesite="):
                same_site = attr.split("=", 1)[1].strip()
        parsed_list.append(
            CookieMetadata(
                name=cookie_name,
                http_only=http_only,
                secure=secure,
                same_site=same_site,
            )
        )
    return parsed_list


class SafeHttpClient:
    """HTTP session wrapper bound to a single authorized target origin."""

    def __init__(
        self,
        authorized_origin: str,
        timeout_seconds: float = 5.0,
        max_redirects: int = 5,
        session: Optional[object] = None,
    ) -> None:
        self.authorized_origin = extract_origin(authorized_origin)
        self.timeout_seconds = max(0.5, min(float(timeout_seconds), 30.0))
        self.max_redirects = max(0, min(int(max_redirects), 10))
        if session is not None:
            self._session = session
        elif requests is not None:
            self._session = requests.Session()
        else:
            raise RuntimeError("The 'requests' library is required for live HTTP scans.")
        self.cookie_metadata_by_name: Dict[str, CookieMetadata] = {}

    def resolve_and_validate(self, path_or_url: str, base_url: Optional[str] = None) -> str:
        base = base_url or self.authorized_origin
        resolved = urljoin(base, path_or_url)
        resolved_origin = extract_origin(resolved)
        if resolved_origin != self.authorized_origin:
            raise OriginViolationError(
                f"Blocked outbound request outside authorized origin ({self.authorized_origin}): {resolved_origin}"
            )
        return resolved

    def _collect_set_cookie_headers(self, response: object) -> List[str]:
        raw = getattr(response, "raw", None)
        headers_obj = getattr(raw, "headers", None)
        if headers_obj is not None:
            if hasattr(headers_obj, "getlist"):
                return list(headers_obj.getlist("Set-Cookie"))
            if hasattr(headers_obj, "get_all"):
                return list(headers_obj.get_all("Set-Cookie") or [])
        resp_headers = getattr(response, "headers", {}) or {}
        for k, v in resp_headers.items():
            if k.lower() == "set-cookie":
                return [v] if isinstance(v, str) else list(v)
        return []

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        data: Optional[Dict[str, str]] = None,
        json_body: Optional[Dict[str, object]] = None,
        headers: Optional[Dict[str, str]] = None,
        follow_redirects: bool = True,
    ) -> SafeHttpResponse:
        current_url = self.resolve_and_validate(path_or_url)
        current_method = method.upper()
        current_data = data
        current_json = json_body
        redirect_history: List[str] = []
        observed_cookies: List[CookieMetadata] = []

        for _ in range(self.max_redirects + 1):
            try:
                raw_resp = self._session.request(
                    method=current_method,
                    url=current_url,
                    data=current_data,
                    json=current_json,
                    headers=headers,
                    timeout=self.timeout_seconds,
                    allow_redirects=False,
                )
            except OriginViolationError:
                raise
            except Exception as exc:
                raise RequestExecutionError(f"HTTP request failed for {current_url}: {type(exc).__name__}") from exc

            set_cookies = self._collect_set_cookie_headers(raw_resp)
            meta = parse_set_cookie_metadata(set_cookies)
            for cm in meta:
                self.cookie_metadata_by_name[cm.name] = cm
            observed_cookies.extend(meta)

            resp_headers = {str(k): str(v) for k, v in (getattr(raw_resp, "headers", {}) or {}).items()}
            status_code = int(getattr(raw_resp, "status_code", 0))
            location = None
            for k, v in resp_headers.items():
                if k.lower() == "location":
                    location = v
                    break

            if follow_redirects and status_code in (301, 302, 303, 307, 308) and location:
                next_url = self.resolve_and_validate(location, base_url=current_url)
                redirect_history.append(next_url)
                current_url = next_url
                if status_code in (301, 302, 303) and current_method not in ("GET", "HEAD"):
                    current_method = "GET"
                    current_data = None
                    current_json = None
                continue

            text = getattr(raw_resp, "text", "") or ""
            return SafeHttpResponse(
                status_code=status_code,
                headers=resp_headers,
                text=text,
                url=current_url,
                redirect_history=redirect_history,
                cookies_metadata=observed_cookies,
            )

        raise RequestExecutionError(f"Exceeded maximum redirect hops ({self.max_redirects}) on authorized origin.")

    def get(self, path_or_url: str, *, follow_redirects: bool = True) -> SafeHttpResponse:
        return self.request("GET", path_or_url, follow_redirects=follow_redirects)

    def post(
        self,
        path_or_url: str,
        *,
        data: Optional[Dict[str, str]] = None,
        json_body: Optional[Dict[str, object]] = None,
        follow_redirects: bool = False,
    ) -> SafeHttpResponse:
        return self.request("POST", path_or_url, data=data, json_body=json_body, follow_redirects=follow_redirects)

    def has_cookie_jar_entry(self, cookie_name: str) -> bool:
        jar = getattr(self._session, "cookies", None)
        if jar is None:
            return cookie_name in self.cookie_metadata_by_name
        try:
            for c in jar:
                if getattr(c, "name", None) == cookie_name:
                    return True
        except TypeError:
            if isinstance(jar, dict):
                return cookie_name in jar
        return cookie_name in self.cookie_metadata_by_name

    def get_cookie_metadata(self, cookie_name: str) -> Optional[CookieMetadata]:
        if cookie_name in self.cookie_metadata_by_name:
            return self.cookie_metadata_by_name[cookie_name]
        jar = getattr(self._session, "cookies", None)
        if jar is None:
            return None
        try:
            for c in jar:
                if getattr(c, "name", None) == cookie_name:
                    rest = {str(k).lower(): v for k, v in (getattr(c, "_rest", {}) or {}).items()}
                    http_only = "httponly" in rest
                    same_site = rest.get("samesite")
                    return CookieMetadata(
                        name=cookie_name,
                        http_only=http_only,
                        secure=bool(getattr(c, "secure", False)),
                        same_site=str(same_site) if same_site else None,
                    )
        except TypeError:
            return None
        return None
