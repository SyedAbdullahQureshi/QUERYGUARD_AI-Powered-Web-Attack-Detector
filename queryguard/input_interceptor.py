from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlparse

from flask import Flask, Request, g, request


def _safe_decode_body(raw_body: bytes) -> str:
    if not raw_body:
        return ""

    try:
        decoded = raw_body.decode("utf-8")
    except UnicodeDecodeError:
        # Preserve binary payload safely in transport-friendly representation.
        return raw_body.hex()

    non_printable = sum(1 for ch in decoded if ord(ch) < 32 and ch not in "\r\n\t")
    if decoded and non_printable / max(1, len(decoded)) > 0.3:
        return raw_body.hex()

    return decoded


def _normalize_params(req: Request) -> Dict[str, Any]:
    params: Dict[str, Any] = {}
    for key in req.args.keys():
        values = req.args.getlist(key)
        params[key] = values[0] if len(values) == 1 else values
    return params


def _normalize_body(req: Request) -> Dict[str, Any] | str:
    if req.is_json:
        payload = req.get_json(silent=True)
        if payload is None:
            return ""
        return payload

    if req.form:
        body: Dict[str, Any] = {}
        for key in req.form.keys():
            values = req.form.getlist(key)
            body[key] = values[0] if len(values) == 1 else values
        return body

    raw_body = req.get_data(cache=True, as_text=False)
    return _safe_decode_body(raw_body)


def extract_request_payload(req: Request) -> Dict[str, Any]:
    """Extract and normalize Flask request data into a stable dictionary."""
    try:
        parsed = urlparse(req.url)
        normalized_url = parsed.geturl() if parsed.scheme and parsed.netloc else req.base_url
    except Exception:
        normalized_url = req.base_url or ""

    headers = {k.lower(): v for k, v in req.headers.items()}
    cookies = {k: v for k, v in req.cookies.items()}

    timestamp = datetime.now(timezone.utc).isoformat()
    payload = {
        "method": req.method,
        "url": normalized_url,
        "params": _normalize_params(req),
        "body": _normalize_body(req),
        "headers": headers,
        "cookies": cookies,
        "ip": req.headers.get("X-Forwarded-For", req.remote_addr or "0.0.0.0").split(",")[0].strip(),
        "timestamp": timestamp,
    }
    return payload


def install_interceptor(
    app: Flask,
    on_payload: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> None:
    """Install middleware that intercepts all requests and stores request_payload in flask.g."""

    @app.before_request
    def _queryguard_interceptor() -> None:
        request_payload = extract_request_payload(request)
        g.request_payload = request_payload
        if on_payload is not None:
            on_payload(request_payload)
