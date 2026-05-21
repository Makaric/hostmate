from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "validate_remote_browser_access.py"
SPEC = importlib.util.spec_from_file_location("validate_remote_browser_access", SCRIPT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load {SCRIPT_PATH}")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def remote_browser_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "schema": "hostmate.remote_browser_access_validation.v1",
        "base_url": "https://hostmate.example.test",
        "health_status": 200,
        "health_ok": True,
        "hsts_header": "max-age=31536000",
        "unauth_root_status": 303,
        "unauth_root_location": "/login?next=%2F",
        "unauth_root_token_markers": [],
        "unauth_diagnostics_status": 401,
        "login_page_status": 200,
        "login_page_token_markers": [],
        "login_status": 200,
        "actions_status": 200,
        "actions_has_request_token": True,
        "actions_has_csrf_token": True,
        "csrf_missing_status": 403,
        "csrf_success_status": 200,
        "blocked_urls": [],
        "recovery_tcp": [],
    }
    payload.update(overrides)
    return payload


def test_normalize_base_url_requires_https_by_default() -> None:
    assert MODULE.normalize_base_url("https://hostmate.example.test/path?q=1") == "https://hostmate.example.test"

    try:
        MODULE.normalize_base_url("http://hostmate.example.test")
    except MODULE.RemoteBrowserAccessError as exc:
        assert "requires HTTPS" in str(exc)
    else:
        raise AssertionError("expected RemoteBrowserAccessError")


def test_normalize_base_url_can_allow_http_localhost() -> None:
    assert (
        MODULE.normalize_base_url("http://127.0.0.1:8765/actions", allow_http_localhost=True)
        == "http://127.0.0.1:8765"
    )


def test_hidden_value_extracts_named_hidden_input() -> None:
    html = '<input type="hidden" name="csrf_token" value="csrf-123">'

    assert MODULE.hidden_value(html, "csrf_token") == "csrf-123"
    assert MODULE.hidden_value(html, "request_token") is None


def test_redirect_is_same_origin_login_accepts_relative_and_absolute_login() -> None:
    assert MODULE.redirect_is_same_origin_login("https://hostmate.example.test", "/login?next=%2F") is True
    assert (
        MODULE.redirect_is_same_origin_login(
            "https://hostmate.example.test",
            "https://hostmate.example.test/login?next=%2F",
        )
        is True
    )


def test_redirect_is_same_origin_login_rejects_internal_or_downgraded_redirects() -> None:
    assert (
        MODULE.redirect_is_same_origin_login(
            "https://hostmate.example.test",
            "http://127.0.0.1:8765/login?next=%2F",
        )
        is False
    )
    assert (
        MODULE.redirect_is_same_origin_login(
            "https://hostmate.example.test",
            "http://hostmate.example.test/login?next=%2F",
        )
        is False
    )
    assert MODULE.redirect_is_same_origin_login("https://hostmate.example.test", "/actions") is False


def test_valid_hsts_header_requires_max_age() -> None:
    assert MODULE.valid_hsts_header("max-age=31536000") is True
    assert MODULE.valid_hsts_header("max-age=31536000; includeSubDomains") is True
    assert MODULE.valid_hsts_header(None) is False
    assert MODULE.valid_hsts_header("preload") is False


def test_leaked_token_markers_reports_bearer_tokens() -> None:
    assert MODULE.leaked_token_markers("request_token=abc csrf_token=def approval_token=ghi") == [
        "request_token",
        "approval_token",
    ]


def test_validate_payload_accepts_expected_shape() -> None:
    MODULE.validate_payload(remote_browser_payload())


def test_validate_payload_rejects_public_token_leaks() -> None:
    try:
        MODULE.validate_payload(remote_browser_payload(unauth_root_token_markers=["request_token"]))
    except MODULE.RemoteBrowserAccessError as exc:
        assert "unauthenticated root response" in str(exc)
    else:
        raise AssertionError("expected RemoteBrowserAccessError")


def test_validate_payload_rejects_internal_redirects() -> None:
    try:
        MODULE.validate_payload(
            remote_browser_payload(unauth_root_location="http://127.0.0.1:8765/login?next=%2F")
        )
    except MODULE.RemoteBrowserAccessError as exc:
        assert "same-origin /login" in str(exc)
    else:
        raise AssertionError("expected RemoteBrowserAccessError")


def test_validate_payload_requires_hsts_for_https_remote_path() -> None:
    try:
        MODULE.validate_payload(remote_browser_payload(hsts_header=None))
    except MODULE.RemoteBrowserAccessError as exc:
        assert "Strict-Transport-Security" in str(exc)
    else:
        raise AssertionError("expected RemoteBrowserAccessError")


def test_validate_payload_skips_hsts_for_local_http_development() -> None:
    MODULE.validate_payload(remote_browser_payload(base_url="http://127.0.0.1:8765", hsts_header=None))


def test_validate_payload_rejects_unblocked_urls() -> None:
    try:
        MODULE.validate_payload(
            remote_browser_payload(
                blocked_urls=[
                    {
                        "url": "http://203.0.113.10:8765/api/health",
                        "blocked": False,
                        "reachable": True,
                        "status": 403,
                    }
                ]
            )
        )
    except MODULE.RemoteBrowserAccessError as exc:
        assert "expected blocked URL" in str(exc)
    else:
        raise AssertionError("expected RemoteBrowserAccessError")


def test_blocked_url_result_treats_any_http_response_as_reachable(monkeypatch) -> None:
    monkeypatch.setattr(MODULE, "request_status", lambda *args, **kwargs: (403, "Forbidden", {}))

    result = MODULE.blocked_url_result("http://203.0.113.10:8765/api/health")

    assert result == {
        "url": "http://203.0.113.10:8765/api/health",
        "blocked": False,
        "reachable": True,
        "status": 403,
        "body_prefix": "Forbidden",
    }


def test_blocked_url_result_treats_network_errors_as_blocked(monkeypatch) -> None:
    def fail_request(*args, **kwargs):
        raise OSError("network unreachable")

    monkeypatch.setattr(MODULE, "request_status", fail_request)

    result = MODULE.blocked_url_result("http://203.0.113.10:8765/api/health")

    assert result["url"] == "http://203.0.113.10:8765/api/health"
    assert result["blocked"] is True
    assert result["reachable"] is False
    assert "network unreachable" in result["error"]


def test_parse_tcp_endpoint_supports_host_port_and_ipv6_literal() -> None:
    assert MODULE.parse_tcp_endpoint("203.0.113.10:22") == ("203.0.113.10", 22)
    assert MODULE.parse_tcp_endpoint("[2001:db8::1]:22") == ("2001:db8::1", 22)


def test_parse_tcp_endpoint_rejects_invalid_values() -> None:
    for value in ["", "203.0.113.10", "203.0.113.10:ssh", "203.0.113.10:70000", "[2001:db8::1]22"]:
        try:
            MODULE.parse_tcp_endpoint(value)
        except MODULE.RemoteBrowserAccessError:
            pass
        else:
            raise AssertionError(f"expected RemoteBrowserAccessError for {value!r}")


def test_recovery_tcp_result_reports_reachable_endpoint(monkeypatch) -> None:
    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

    monkeypatch.setattr(MODULE.socket, "create_connection", lambda address, timeout=5: FakeSocket())

    assert MODULE.recovery_tcp_result("203.0.113.10:22") == {
        "endpoint": "203.0.113.10:22",
        "host": "203.0.113.10",
        "port": 22,
        "reachable": True,
    }


def test_validate_payload_rejects_unreachable_recovery_endpoint() -> None:
    try:
        MODULE.validate_payload(remote_browser_payload(recovery_tcp=[{"endpoint": "203.0.113.10:22", "reachable": False}]))
    except MODULE.RemoteBrowserAccessError as exc:
        assert "recovery TCP endpoint" in str(exc)
    else:
        raise AssertionError("expected RemoteBrowserAccessError")


def test_load_password_supports_env_and_stdin(monkeypatch) -> None:
    monkeypatch.setenv("HOSTMATE_PASSWORD", "from-env")
    assert MODULE.load_password(password_env="HOSTMATE_PASSWORD", password_stdin=False) == "from-env"

    monkeypatch.setattr(MODULE.sys, "stdin", io.StringIO("from-stdin\n"))
    assert MODULE.load_password(password_env=None, password_stdin=True) == "from-stdin"


def test_load_password_rejects_empty_stdin(monkeypatch) -> None:
    monkeypatch.setattr(MODULE.sys, "stdin", io.StringIO(""))

    try:
        MODULE.load_password(password_env=None, password_stdin=True)
    except MODULE.RemoteBrowserAccessError as exc:
        assert "password stdin was empty" in str(exc)
    else:
        raise AssertionError("expected RemoteBrowserAccessError")


def test_parser_exposes_remote_browser_validation_options() -> None:
    parser = MODULE.build_parser()
    args = parser.parse_args(
        [
            "--base-url",
            "https://hostmate.example.test",
            "--password-env",
            "HOSTMATE_PASSWORD",
            "--blocked-url",
            "http://203.0.113.10:8765/api/health",
            "--recovery-tcp",
            "203.0.113.10:22",
        ]
    )

    assert args.base_url == "https://hostmate.example.test"
    assert args.password_env == "HOSTMATE_PASSWORD"
    assert args.blocked_url == ["http://203.0.113.10:8765/api/health"]
    assert args.recovery_tcp == ["203.0.113.10:22"]


def test_main_reports_network_errors_as_json_without_traceback(monkeypatch, capsys) -> None:
    monkeypatch.setenv("HOSTMATE_PASSWORD", "secret")

    def fail_validation(**kwargs):
        raise OSError("network unreachable")

    monkeypatch.setattr(MODULE, "validate_remote_browser_access", fail_validation)

    rc = MODULE.main(
        [
            "--base-url",
            "https://hostmate.example.test",
            "--password-env",
            "HOSTMATE_PASSWORD",
        ]
    )

    assert rc == 2
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload == {"ok": False, "error": "network unreachable"}
    assert captured.err == ""
