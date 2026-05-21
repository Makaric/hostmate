from __future__ import annotations

import pytest

from hostmate.route_security import (
    REMOTE_AUTH_EXEMPT_CLASSES,
    RouteSecurityClass,
    classify_route,
    remote_auth_required_for,
)


def test_exact_route_match_returns_class() -> None:
    assert classify_route("GET", "/") is RouteSecurityClass.AUTHENTICATED_ADMIN
    assert classify_route("GET", "/diagnostics") is RouteSecurityClass.AUTHENTICATED_ADMIN
    assert classify_route("POST", "/login") is RouteSecurityClass.AUTH_ENTRYPOINT


def test_method_is_significant() -> None:
    assert classify_route("GET", "/login") is RouteSecurityClass.AUTH_ENTRYPOINT
    assert classify_route("POST", "/login") is RouteSecurityClass.AUTH_ENTRYPOINT
    assert classify_route("DELETE", "/login") is None
    assert classify_route("PUT", "/api/health") is None


def test_method_is_normalized_to_uppercase() -> None:
    assert classify_route("get", "/api/health") is RouteSecurityClass.PUBLIC_HEALTH
    assert classify_route("Post", "/login") is RouteSecurityClass.AUTH_ENTRYPOINT


def test_wildcard_action_id_substitutes_segment() -> None:
    assert (
        classify_route("POST", "/actions/install-security-updates/request")
        is RouteSecurityClass.MUTATION
    )
    assert (
        classify_route("POST", "/actions/refresh_package_metadata/execute")
        is RouteSecurityClass.MUTATION
    )


def test_wildcard_does_not_match_across_slashes() -> None:
    assert (
        classify_route("POST", "/actions/foo/bar/request") is None
    ), "wildcard {action_id} must not span multiple path segments"


def test_wildcard_does_not_match_missing_trailing_segment() -> None:
    assert classify_route("POST", "/actions/foo") is None
    assert classify_route("POST", "/actions/foo/") is None


def test_trailing_slash_is_normalized_to_canonical_route() -> None:
    # _path_matches uses strip("/") so /login and /login/ are equivalent.
    # FastAPI does its own routing on the literal path; the matcher is
    # deliberately forgiving so transient typos can't accidentally exempt
    # mutation routes by failing to match.
    assert classify_route("GET", "/login/") is RouteSecurityClass.AUTH_ENTRYPOINT
    assert classify_route("GET", "/diagnostics/") is RouteSecurityClass.AUTHENTICATED_ADMIN


def test_unknown_route_returns_none() -> None:
    assert classify_route("GET", "/does-not-exist") is None
    assert classify_route("POST", "/api/unknown") is None


def test_empty_path_normalizes_to_root() -> None:
    # strip("/") of "" yields ""; root route splits to [""] too — they collide.
    # This is acceptable because FastAPI will 404 a literal empty path; the
    # match here only affects the auth classification, never the routed handler.
    assert classify_route("GET", "") is RouteSecurityClass.AUTHENTICATED_ADMIN


def test_static_mount_matches_subpaths() -> None:
    assert classify_route("GET", "/static") is RouteSecurityClass.STATIC_ASSET
    assert classify_route("GET", "/static/style.css") is RouteSecurityClass.STATIC_ASSET
    assert classify_route("GET", "/static/icons/foo.svg") is RouteSecurityClass.STATIC_ASSET


def test_static_mount_does_not_match_prefix_collisions() -> None:
    assert classify_route("GET", "/staticx") is None
    assert classify_route("GET", "/static-extra") is None


def test_static_mount_method_independent() -> None:
    assert classify_route("HEAD", "/static/style.css") is RouteSecurityClass.STATIC_ASSET
    assert classify_route("POST", "/static/style.css") is RouteSecurityClass.STATIC_ASSET


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "/api/health"),
        ("GET", "/login"),
        ("POST", "/login"),
        ("GET", "/static/style.css"),
        ("POST", "/api/inbound/telegram-webhook"),
        ("POST", "/api/inbound/operator-webhook"),
    ],
)
def test_remote_auth_exempt_classes_do_not_require_auth(method: str, path: str) -> None:
    classification = classify_route(method, path)
    assert classification in REMOTE_AUTH_EXEMPT_CLASSES
    assert remote_auth_required_for(method, path) is False


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "/"),
        ("GET", "/diagnostics"),
        ("POST", "/logout"),
        ("POST", "/actions/foo/request"),
        ("POST", "/actions/foo/execute"),
        ("POST", "/api/auth/password"),
        ("POST", "/api/actions/execute"),
        ("GET", "/api/diagnostics/posture"),
        ("GET", "/api/audit"),
    ],
)
def test_admin_and_mutation_routes_require_remote_auth(method: str, path: str) -> None:
    assert remote_auth_required_for(method, path) is True


def test_unknown_route_does_not_require_remote_auth() -> None:
    assert remote_auth_required_for("GET", "/does-not-exist") is False
    assert remote_auth_required_for("POST", "/api/foo/bar") is False


def test_local_read_only_class_requires_remote_auth() -> None:
    classification = classify_route("GET", "/api/diagnostics/operator-inbox")
    assert classification is RouteSecurityClass.LOCAL_READ_ONLY
    assert classification not in REMOTE_AUTH_EXEMPT_CLASSES
    assert remote_auth_required_for("GET", "/api/diagnostics/operator-inbox") is True


def test_inbound_webhook_class_is_exempt_from_remote_auth() -> None:
    classification = classify_route("POST", "/api/inbound/telegram-webhook")
    assert classification is RouteSecurityClass.INBOUND_WEBHOOK
    assert classification in REMOTE_AUTH_EXEMPT_CLASSES


def test_empty_wildcard_segment_still_matches_route() -> None:
    assert (
        classify_route("POST", "/actions//request") is RouteSecurityClass.MUTATION
    ), "wildcard accepts empty segment; downstream handler must validate action_id"


def test_path_traversal_input_classification() -> None:
    # /../login has 2 segments ('..', 'login') vs /login's 1 → no match.
    # //login normalizes to login (strip strips leading slashes) → matches.
    # /login/.. has 2 segments → no match.
    # In each exempt case FastAPI receives the literal path and will 404 it,
    # so the classification is informational rather than security-load-bearing.
    assert classify_route("GET", "/../login") is None
    assert classify_route("GET", "//login") is RouteSecurityClass.AUTH_ENTRYPOINT
    assert classify_route("GET", "/login/..") is None
