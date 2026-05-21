from __future__ import annotations

from enum import Enum


class RouteSecurityClass(str, Enum):
    PUBLIC_HEALTH = "public-health"
    AUTH_ENTRYPOINT = "auth-entrypoint"
    STATIC_ASSET = "static-asset"
    LOCAL_READ_ONLY = "local-read-only"
    INBOUND_WEBHOOK = "inbound-webhook"
    AUTHENTICATED_ADMIN = "authenticated-admin"
    MUTATION = "mutation"


ROUTE_SECURITY: dict[tuple[str, str], RouteSecurityClass] = {
    ("GET", "/"): RouteSecurityClass.AUTHENTICATED_ADMIN,
    ("GET", "/diagnostics"): RouteSecurityClass.AUTHENTICATED_ADMIN,
    ("GET", "/actions"): RouteSecurityClass.AUTHENTICATED_ADMIN,
    ("GET", "/maintenance"): RouteSecurityClass.AUTHENTICATED_ADMIN,
    ("GET", "/login"): RouteSecurityClass.AUTH_ENTRYPOINT,
    ("POST", "/login"): RouteSecurityClass.AUTH_ENTRYPOINT,
    ("POST", "/logout"): RouteSecurityClass.MUTATION,
    ("POST", "/onboarding"): RouteSecurityClass.MUTATION,
    ("POST", "/settings/notifications"): RouteSecurityClass.MUTATION,
    ("POST", "/notifications/test"): RouteSecurityClass.MUTATION,
    ("POST", "/actions/{action_id}/request"): RouteSecurityClass.MUTATION,
    ("POST", "/actions/{action_id}/execute"): RouteSecurityClass.MUTATION,
    ("POST", "/inbound/review"): RouteSecurityClass.MUTATION,
    ("POST", "/inbound/intents/spec"): RouteSecurityClass.MUTATION,
    ("POST", "/inbound/intents/spec/review"): RouteSecurityClass.MUTATION,
    ("GET", "/api/health"): RouteSecurityClass.PUBLIC_HEALTH,
    ("GET", "/api/facts"): RouteSecurityClass.AUTHENTICATED_ADMIN,
    ("GET", "/api/diagnostics/posture"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/adjacent-guidance"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/adjacent-proposals"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/operator-inbox"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/package-awareness"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/host-health"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/update-review"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/hostmate-update"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/maintenance-decision"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/maintenance-readiness"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/scoped-metadata-refresh"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/audit-health"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/audit-trail"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/inbound-quarantine"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/inbound-intents"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/inbound-intent-specs"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/notification-status"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/diagnostics/data-flow"): RouteSecurityClass.LOCAL_READ_ONLY,
    ("GET", "/api/audit"): RouteSecurityClass.AUTHENTICATED_ADMIN,
    ("GET", "/api/actions/propose"): RouteSecurityClass.AUTHENTICATED_ADMIN,
    ("GET", "/api/actions/preview"): RouteSecurityClass.AUTHENTICATED_ADMIN,
    ("POST", "/api/actions/request"): RouteSecurityClass.MUTATION,
    ("POST", "/api/actions/execute"): RouteSecurityClass.MUTATION,
    ("POST", "/api/auth/password"): RouteSecurityClass.MUTATION,
    ("GET", "/api/maintenance/report"): RouteSecurityClass.AUTHENTICATED_ADMIN,
    ("POST", "/api/settings/maintenance"): RouteSecurityClass.MUTATION,
    ("POST", "/api/settings/llm"): RouteSecurityClass.MUTATION,
    ("POST", "/api/settings/notifications"): RouteSecurityClass.MUTATION,
    ("POST", "/api/notifications/test"): RouteSecurityClass.MUTATION,
    ("POST", "/api/inbound/review"): RouteSecurityClass.MUTATION,
    ("POST", "/api/inbound/intents/spec"): RouteSecurityClass.MUTATION,
    ("POST", "/api/inbound/intents/spec/review"): RouteSecurityClass.MUTATION,
    ("POST", "/api/inbound/telegram-webhook"): RouteSecurityClass.INBOUND_WEBHOOK,
    ("POST", "/api/inbound/operator-webhook"): RouteSecurityClass.INBOUND_WEBHOOK,
}

MOUNT_SECURITY: dict[str, RouteSecurityClass] = {
    "/static": RouteSecurityClass.STATIC_ASSET,
}

REMOTE_AUTH_EXEMPT_CLASSES = {
    RouteSecurityClass.PUBLIC_HEALTH,
    RouteSecurityClass.AUTH_ENTRYPOINT,
    RouteSecurityClass.STATIC_ASSET,
    RouteSecurityClass.INBOUND_WEBHOOK,
}


def _path_matches(route_path: str, request_path: str) -> bool:
    if route_path == request_path:
        return True
    route_parts = route_path.strip("/").split("/") if route_path != "/" else [""]
    request_parts = request_path.strip("/").split("/") if request_path != "/" else [""]
    if len(route_parts) != len(request_parts):
        return False
    return all(
        route_part == request_part or (route_part.startswith("{") and route_part.endswith("}"))
        for route_part, request_part in zip(route_parts, request_parts, strict=True)
    )


def classify_route(method: str, path: str) -> RouteSecurityClass | None:
    normalized_method = method.upper()
    for mount_path, security_class in MOUNT_SECURITY.items():
        if path == mount_path or path.startswith(f"{mount_path}/"):
            return security_class
    exact = ROUTE_SECURITY.get((normalized_method, path))
    if exact is not None:
        return exact
    for (route_method, route_path), security_class in ROUTE_SECURITY.items():
        if route_method == normalized_method and _path_matches(route_path, path):
            return security_class
    return None


def remote_auth_required_for(method: str, path: str) -> bool:
    security_class = classify_route(method, path)
    return security_class is not None and security_class not in REMOTE_AUTH_EXEMPT_CLASSES
