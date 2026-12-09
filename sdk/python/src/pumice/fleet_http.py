"""Internal HTTP/JSON transport and error parsing for `FleetClient`."""

from __future__ import annotations

import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any

from pumice.errors import (
    InvalidArgumentError,
    PreconditionError,
    PumiceError,
    PumiceTimeoutError,
    SandboxNotFoundError,
    UnauthorizedError,
    UnavailableError,
)

DEFAULT_HUB_URL = "http://127.0.0.1:8444"
DEFAULT_HUB_TIMEOUT_SECS = 60.0


def normalize_base_url(raw_url: str) -> str:
    """Validate and normalize an http(s) base URL without trailing slash."""
    trimmed = raw_url.strip()
    if not trimmed:
        raise InvalidArgumentError("base_url must not be empty")
    parsed = urllib.parse.urlparse(trimmed)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise InvalidArgumentError(f"base_url must be an http(s) URL, got {trimmed!r}")
    if parsed.query or parsed.fragment:
        raise InvalidArgumentError(f"base_url must not include query/fragment: {trimmed!r}")
    return trimmed.rstrip("/")


def require_non_empty(value: str, field: str) -> str:
    """Validate a required identifier or path parameter is non-empty."""
    if not isinstance(value, str) or not value.strip():
        raise InvalidArgumentError(f"{field} must not be empty")
    return value.strip()


def resolve_proxy_url(hub_base_url: str, raw_proxy_url: Any) -> str | None:
    """Resolve a hub-relative or absolute lease proxy base URL."""
    if not isinstance(raw_proxy_url, str) or not raw_proxy_url.strip():
        return None
    trimmed = raw_proxy_url.strip()
    if trimmed.startswith(("http://", "https://")):
        return trimmed.rstrip("/")
    clean = trimmed if trimmed.startswith("/") else f"/{trimmed}"
    return f"{hub_base_url}{clean}".rstrip("/")


def parse_http_error(err: urllib.error.HTTPError) -> PumiceError:
    """Translate an `HTTPError` JSON envelope into a typed `PumiceError`."""
    status = err.code
    raw_body = ""
    try:
        raw_body = err.read().decode("utf-8", errors="replace")
    except Exception:
        raw_body = ""

    code = f"HTTP_{status}"
    message = raw_body.strip() or f"HTTP {status}: {err.reason}"
    if raw_body.strip():
        try:
            parsed = json.loads(raw_body)
            if isinstance(parsed, Mapping) and isinstance(parsed.get("error"), Mapping):
                err_obj = parsed["error"]
                if isinstance(err_obj.get("code"), str) and err_obj["code"]:
                    code = err_obj["code"]
                if isinstance(err_obj.get("message"), str) and err_obj["message"]:
                    message = err_obj["message"]
        except ValueError:
            pass

    if status in (400, 422):
        return InvalidArgumentError(f"{code}: {message}", cause=err)
    if status in (401, 403):
        return UnauthorizedError(f"{code}: {message}", cause=err)
    if status == 404:
        return SandboxNotFoundError(f"{code}: {message}", cause=err)
    if status in (409, 412):
        return PreconditionError(f"{code}: {message}", cause=err)
    if status in (408, 504):
        return PumiceTimeoutError(f"{code}: {message}", cause=err)
    if status in (502, 503):
        return UnavailableError(f"{code}: {message}", cause=err)
    return PumiceError(f"{code}: {message}", cause=err)


class JsonHttpTransport:
    """Thin stdlib HTTP/JSON and raw-bytes transport with bearer auth."""

    def __init__(
        self,
        base_url: str,
        *,
        auth_token: str | None = None,
        timeout: float = DEFAULT_HUB_TIMEOUT_SECS,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.base_url = normalize_base_url(base_url)
        cleaned = auth_token.strip() if isinstance(auth_token, str) else None
        self.auth_token = cleaned if cleaned else None
        if timeout <= 0:
            raise InvalidArgumentError(f"timeout must be > 0, got {timeout}")
        self.timeout = float(timeout)
        self.ssl_context = ssl_context

    def request_bytes(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, str] | None = None,
        json_body: Any | None = None,
        raw_body: bytes | None = None,
        content_type: str | None = None,
        accept: str = "application/json",
        timeout: float | None = None,
    ) -> bytes:
        clean_path = path if path.startswith("/") else f"/{path}"
        url = f"{self.base_url}{clean_path}"
        if query:
            url = f"{url}?{urllib.parse.urlencode(query)}"

        headers: dict[str, str] = {"Accept": accept}
        if self.auth_token is not None:
            headers["Authorization"] = f"Bearer {self.auth_token}"

        data: bytes | None = raw_body
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif content_type is not None:
            headers["Content-Type"] = content_type

        req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        effective_timeout = self.timeout if timeout is None else float(timeout)
        try:
            with urllib.request.urlopen(
                req, timeout=effective_timeout, context=self.ssl_context
            ) as resp:
                raw: bytes = resp.read()
                return raw
        except urllib.error.HTTPError as exc:
            raise parse_http_error(exc) from exc
        except TimeoutError as exc:
            raise PumiceTimeoutError(f"{method} {clean_path} timed out", cause=exc) from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError | socket.timeout):
                raise PumiceTimeoutError(f"{method} {clean_path} timed out", cause=exc) from exc
            raise UnavailableError(
                f"{method} {clean_path} failed: {exc.reason}", cause=exc
            ) from exc

    def request_json(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, str] | None = None,
        json_body: Any | None = None,
        raw_body: bytes | None = None,
        content_type: str | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        payload = self.request_bytes(
            method,
            path,
            query=query,
            json_body=json_body,
            raw_body=raw_body,
            content_type=content_type,
            timeout=timeout,
        )
        if not payload:
            return {}
        parsed = json.loads(payload.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise PumiceError(f"Expected JSON object from {method} {path}, got {type(parsed)}")
        return parsed
