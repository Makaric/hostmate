from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class RemoteBrowserAccessError(Exception):
    pass


TOKEN_MARKERS = ("request_token", "approval_token")
LOCAL_HTTP_HOSTS = {"127.0.0.1", "::1", "localhost"}
CSRF_HEADER_NAME = "X-HostMate-CSRF-Token"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def normalize_base_url(value: str, *, allow_http_localhost: bool = False) -> str:
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise RemoteBrowserAccessError("--base-url must be an absolute http(s) URL")
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "http" and not (allow_http_localhost and host in LOCAL_HTTP_HOSTS):
        raise RemoteBrowserAccessError("remote browser validation requires HTTPS unless --allow-http-localhost is used")
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))


def join_url(base_url: str, path: str) -> str:
    return urllib.parse.urljoin(f"{base_url.rstrip('/')}/", path.lstrip("/"))


def origin_for(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url)
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))


def header_value(headers: dict[str, str], name: str) -> str | None:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def normalized_redirect_target(base_url: str, location: str | None) -> str | None:
    if not location:
        return None
    return urllib.parse.urljoin(f"{base_url.rstrip('/')}/", location)


def redirect_is_same_origin_login(base_url: str, location: str | None) -> bool:
    target = normalized_redirect_target(base_url, location)
    if target is None:
        return False
    base = urllib.parse.urlparse(base_url)
    parsed = urllib.parse.urlparse(target)
    return (parsed.scheme, parsed.netloc, parsed.path) == (base.scheme, base.netloc, "/login")


def hsts_required_for(base_url: str) -> bool:
    return urllib.parse.urlparse(base_url).scheme == "https"


def valid_hsts_header(value: str | None) -> bool:
    return value is not None and "max-age=" in value.lower()


def hidden_value(html: str, name: str) -> str | None:
    pattern = rf'<input\b[^>]*\bname=["\']{re.escape(name)}["\'][^>]*\bvalue=["\']([^"\']+)["\']'
    match = re.search(pattern, html, flags=re.IGNORECASE)
    return match.group(1) if match else None


def leaked_token_markers(text: str) -> list[str]:
    return [marker for marker in TOKEN_MARKERS if marker in text]


def request_status(
    url: str,
    *,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    opener: urllib.request.OpenerDirector | None = None,
    timeout: float = 10,
) -> tuple[int, str, dict[str, str]]:
    request = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    active_opener = opener or urllib.request.build_opener()
    try:
        with active_opener.open(request, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", "replace"), dict(response.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace"), dict(exc.headers.items())


def post_json_status(
    url: str,
    *,
    payload: dict[str, object],
    headers: dict[str, str],
    opener: urllib.request.OpenerDirector,
) -> tuple[int, str, dict[str, str]]:
    request_headers = {"Content-Type": "application/json"}
    request_headers.update(headers)
    return request_status(
        url,
        method="POST",
        data=json.dumps(payload).encode("utf-8"),
        headers=request_headers,
        opener=opener,
    )


def blocked_url_result(url: str) -> dict[str, object]:
    try:
        status, body, _ = request_status(url, timeout=5)
    except (TimeoutError, urllib.error.URLError, OSError) as exc:
        return {
            "url": url,
            "blocked": True,
            "reachable": False,
            "error": f"{type(exc).__name__}: {exc}",
        }
    return {
        "url": url,
        "blocked": False,
        "reachable": True,
        "status": status,
        "body_prefix": body[:120],
    }


def parse_tcp_endpoint(value: str) -> tuple[str, int]:
    text = value.strip()
    if not text:
        raise RemoteBrowserAccessError("TCP endpoint was empty")
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise RemoteBrowserAccessError(f"invalid TCP endpoint: {value}")
        host = text[1:end]
        separator, port_text = text[end + 1 : end + 2], text[end + 2 :]
        if separator != ":":
            raise RemoteBrowserAccessError(f"invalid TCP endpoint: {value}")
    else:
        host, separator, port_text = text.rpartition(":")
        if separator != ":":
            raise RemoteBrowserAccessError(f"invalid TCP endpoint: {value}")
    if not host or not port_text.isdecimal():
        raise RemoteBrowserAccessError(f"invalid TCP endpoint: {value}")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise RemoteBrowserAccessError(f"TCP endpoint port out of range: {value}")
    return host, port


def recovery_tcp_result(endpoint: str) -> dict[str, object]:
    try:
        host, port = parse_tcp_endpoint(endpoint)
        with socket.create_connection((host, port), timeout=5):
            pass
    except (OSError, TimeoutError, RemoteBrowserAccessError) as exc:
        return {
            "endpoint": endpoint,
            "reachable": False,
            "error": f"{type(exc).__name__}: {exc}",
        }
    return {
        "endpoint": endpoint,
        "host": host,
        "port": port,
        "reachable": True,
    }


def validate_payload(payload: dict[str, Any]) -> None:
    if payload.get("schema") != "hostmate.remote_browser_access_validation.v1":
        raise RemoteBrowserAccessError("validation payload schema mismatch")
    expected_statuses = {
        "health_status": 200,
        "unauth_root_status": 303,
        "unauth_diagnostics_status": 401,
        "login_page_status": 200,
        "login_status": 200,
        "actions_status": 200,
        "csrf_missing_status": 403,
        "csrf_success_status": 200,
    }
    failed = [key for key, value in expected_statuses.items() if payload.get(key) != value]
    if failed:
        raise RemoteBrowserAccessError(f"unexpected remote browser statuses: {', '.join(sorted(failed))}")
    if payload.get("health_ok") is not True:
        raise RemoteBrowserAccessError("remote browser health endpoint did not return ok=true")
    if hsts_required_for(str(payload.get("base_url", ""))) and not valid_hsts_header(
        str(payload.get("hsts_header") or "")
    ):
        raise RemoteBrowserAccessError("HTTPS remote browser path did not return Strict-Transport-Security")
    if not redirect_is_same_origin_login(
        str(payload.get("base_url", "")),
        str(payload.get("unauth_root_location") or ""),
    ):
        raise RemoteBrowserAccessError("unauthenticated root redirect did not stay on same-origin /login")
    if payload.get("unauth_root_token_markers"):
        raise RemoteBrowserAccessError("unauthenticated root response exposed token markers")
    if payload.get("login_page_token_markers"):
        raise RemoteBrowserAccessError("login page exposed token markers")
    if payload.get("actions_has_request_token") is not True:
        raise RemoteBrowserAccessError("authenticated actions page did not include request_token")
    if payload.get("actions_has_csrf_token") is not True:
        raise RemoteBrowserAccessError("authenticated actions page did not include csrf_token")
    unblocked = [item for item in payload.get("blocked_urls", []) if isinstance(item, dict) and item.get("blocked") is not True]
    if unblocked:
        urls = ", ".join(str(item.get("url")) for item in unblocked)
        raise RemoteBrowserAccessError(f"expected blocked URL(s) were reachable: {urls}")
    unreachable_recovery = [
        item for item in payload.get("recovery_tcp", []) if isinstance(item, dict) and item.get("reachable") is not True
    ]
    if unreachable_recovery:
        endpoints = ", ".join(str(item.get("endpoint")) for item in unreachable_recovery)
        raise RemoteBrowserAccessError(f"expected recovery TCP endpoint(s) were unreachable: {endpoints}")


def validate_remote_browser_access(
    *,
    base_url: str,
    password: str,
    blocked_urls: list[str] | None = None,
    recovery_tcp: list[str] | None = None,
) -> dict[str, Any]:
    no_redirect = urllib.request.build_opener(NoRedirect)
    cookie_jar = http.cookiejar.CookieJar()
    cookie_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookie_jar))
    origin = origin_for(base_url)

    health_status, health_body, health_headers = request_status(join_url(base_url, "/api/health"))
    try:
        health_ok = json.loads(health_body).get("ok") is True
    except ValueError:
        health_ok = False

    unauth_root_status, unauth_root_body, unauth_root_headers = request_status(join_url(base_url, "/"), opener=no_redirect)
    unauth_diagnostics_status, _, _ = request_status(join_url(base_url, "/api/diagnostics/posture"))
    login_page_status, login_page_body, _ = request_status(join_url(base_url, "/login"))

    login_status, _, _ = request_status(
        join_url(base_url, "/login"),
        method="POST",
        data=urllib.parse.urlencode({"password": password}).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        opener=cookie_opener,
    )
    actions_status, actions_body, _ = request_status(join_url(base_url, "/actions"), opener=cookie_opener)
    request_token = hidden_value(actions_body, "request_token")
    csrf_token = hidden_value(actions_body, "csrf_token")
    csrf_missing_status, _, _ = post_json_status(
        join_url(base_url, "/api/settings/llm"),
        payload={"llm_enabled": True},
        headers={
            "Origin": origin,
            "X-HostMate-Request-Token": request_token or "",
        },
        opener=cookie_opener,
    )
    csrf_success_status, _, _ = post_json_status(
        join_url(base_url, "/api/settings/llm"),
        payload={"llm_enabled": True},
        headers={
            "Origin": origin,
            "X-HostMate-Request-Token": request_token or "",
            CSRF_HEADER_NAME: csrf_token or "",
        },
        opener=cookie_opener,
    )

    payload: dict[str, Any] = {
        "schema": "hostmate.remote_browser_access_validation.v1",
        "base_url": base_url,
        "health_status": health_status,
        "health_ok": health_ok,
        "hsts_header": header_value(health_headers, "Strict-Transport-Security"),
        "unauth_root_status": unauth_root_status,
        "unauth_root_location": header_value(unauth_root_headers, "Location"),
        "unauth_root_token_markers": leaked_token_markers(unauth_root_body),
        "unauth_diagnostics_status": unauth_diagnostics_status,
        "login_page_status": login_page_status,
        "login_page_token_markers": leaked_token_markers(login_page_body),
        "login_status": login_status,
        "actions_status": actions_status,
        "actions_has_request_token": request_token is not None,
        "actions_has_csrf_token": csrf_token is not None,
        "csrf_missing_status": csrf_missing_status,
        "csrf_success_status": csrf_success_status,
        "blocked_urls": [blocked_url_result(url) for url in blocked_urls or []],
        "recovery_tcp": [recovery_tcp_result(endpoint) for endpoint in recovery_tcp or []],
    }
    validate_payload(payload)
    return payload


def load_password(*, password_env: str | None, password_stdin: bool) -> str:
    if password_env:
        password = os.environ.get(password_env, "")
        if not password:
            raise RemoteBrowserAccessError(f"{password_env} was empty or unset")
        return password
    if password_stdin:
        lines = sys.stdin.read().splitlines()
        password = lines[0] if lines else ""
        if not password:
            raise RemoteBrowserAccessError("password stdin was empty")
        return password
    raise RemoteBrowserAccessError("provide --password-env or --password-stdin")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="validate_remote_browser_access")
    parser.add_argument("--base-url", required=True, help="Browser-facing HostMate URL, usually https://hostmate.example.com")
    parser.add_argument("--password-env", help="Environment variable containing the HostMate admin password")
    parser.add_argument("--password-stdin", action="store_true", help="Read the HostMate admin password from stdin")
    parser.add_argument(
        "--blocked-url",
        action="append",
        default=[],
        help="URL expected to be blocked, for example http://PUBLIC_IP:8765/api/health",
    )
    parser.add_argument(
        "--recovery-tcp",
        action="append",
        default=[],
        metavar="HOST:PORT",
        help="Recovery or management TCP endpoint expected to be reachable, for example PUBLIC_IP:22",
    )
    parser.add_argument(
        "--allow-http-localhost",
        action="store_true",
        help="Allow http://127.0.0.1 or http://localhost for local development validation only",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        base_url = normalize_base_url(args.base_url, allow_http_localhost=args.allow_http_localhost)
        password = load_password(password_env=args.password_env, password_stdin=args.password_stdin)
        payload = validate_remote_browser_access(
            base_url=base_url,
            password=password,
            blocked_urls=list(args.blocked_url),
            recovery_tcp=list(args.recovery_tcp),
        )
    except (RemoteBrowserAccessError, TimeoutError, urllib.error.URLError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
        return 2
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
