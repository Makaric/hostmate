from __future__ import annotations

import hashlib
import hmac
import json
import sys
import time
from typing import Any
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from pydantic import field_validator
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .auth import LOCAL_SESSION_COOKIE_NAME, SESSION_COOKIE_NAME, session_cookie_name_for_scheme
from .actions import ActionPolicyError
from .approval import ApprovalTokenError
from .config import source_checkout_root
from .models import (
    AuditEntry,
    ControlLevel,
    FactSnapshot,
    HostMateSettings,
    MaintenanceInterval,
    MaintenanceProfile,
    OperationMode,
    normalize_journald_size,
    normalize_https_webhook_url,
    normalize_notification_event_types,
    normalize_secret_setting,
    normalize_single_line_setting,
)
from .notifications import NotificationError, NotificationService, validate_notification_transport
from .route_security import remote_auth_required_for
from .service import HostMateServices, build_services


TRUE_BOOL_STRINGS = {"1", "true", "yes", "on"}
FALSE_BOOL_STRINGS = {"0", "false", "no", "off"}


def _coerce_bool(value: Any, field_name: str = "value") -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in TRUE_BOOL_STRINGS:
            return True
        if normalized in FALSE_BOOL_STRINGS:
            return False
    raise HTTPException(status_code=422, detail=f"{field_name} must be a boolean")


def _client_host(request: Request) -> str:
    if request.client is None:
        return "unknown"
    return request.client.host or "unknown"


def _origin_from_parts(scheme: str, hostname: str, port: int | None) -> str:
    normalized_scheme = scheme.lower()
    normalized_host = hostname.lower()
    default_port = (normalized_scheme == "http" and port == 80) or (normalized_scheme == "https" and port == 443)
    if port is None or default_port:
        return f"{normalized_scheme}://{normalized_host}"
    return f"{normalized_scheme}://{normalized_host}:{port}"


def _request_origin(request: Request) -> str | None:
    hostname = request.url.hostname
    if hostname is None:
        return None
    return _origin_from_parts(request.url.scheme, hostname, request.url.port)


def _normalize_origin_header(value: str | None) -> str | None:
    value = (value or "").strip()
    if not value:
        return None
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"} or parsed.hostname is None:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        return None
    return _origin_from_parts(parsed.scheme, parsed.hostname, port)


def _asset_dir(name: str) -> Path:
    package_dir = Path(__file__).resolve().parent
    source_root = source_checkout_root()
    prefix_share = Path(sys.prefix) / "share" / "hostmate" / name
    candidates = [
        (source_root / name) if source_root is not None else None,
        prefix_share,
        package_dir / name,
        Path("/usr/share/hostmate") / name,
    ]
    for candidate in candidates:
        if candidate is not None and candidate.is_dir():
            return candidate
    if source_root is not None:
        return source_root / name
    return Path("/usr/share/hostmate") / name


def _asset_fingerprint(path: Path) -> str:
    try:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return "missing"
    return digest[:16]


SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "Permissions-Policy": "camera=(), display-capture=(), geolocation=(), microphone=(), payment=(), usb=()",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}
CSRF_FORM_FIELD = "csrf_token"
CSRF_HEADER_NAME = "X-HostMate-CSRF-Token"
SAFE_FETCH_SITE_VALUES = {"same-origin", "none"}
BLOCKED_FETCH_SITE_VALUES = {"cross-site", "same-site"}

VALIDATION_ERROR_REDACTED_KEYS = {"ctx", "input"}
MAX_INBOUND_WEBHOOK_BYTES = 64 * 1024
INBOUND_REPLAY_WINDOW_SECONDS = 300


def _redact_validation_error(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _redact_validation_error(child)
            for key, child in value.items()
            if key not in VALIDATION_ERROR_REDACTED_KEYS
        }
    if isinstance(value, list):
        return [_redact_validation_error(item) for item in value]
    return value


def _redacted_validation_errors(exc: RequestValidationError | ValidationError) -> list[dict[str, Any]]:
    return [_redact_validation_error(error) for error in exc.errors()]


class ActionRequestPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: str = Field(default="", max_length=128)
    observed_state_token: str = Field(default="", max_length=512)
    request_token: str = Field(default="", max_length=512)


class ActionExecutePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: str = Field(default="", max_length=128)
    confirmed: bool = False
    observed_state_token: str = Field(default="", max_length=512)
    approval_token: str = Field(default="", max_length=512)
    request_token: str = Field(default="", max_length=512)


class InboundReviewPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entry_id: int = Field(ge=1)
    decision: str = Field(default="", max_length=32)
    request_token: str = Field(default="", max_length=512)

    @field_validator("decision")
    @classmethod
    def _validate_decision(cls, value: str) -> str:
        decision = value.strip()
        if decision not in {"ignore", "archive", "promote_intent"}:
            raise ValueError("decision must be ignore, archive, or promote_intent")
        return decision


class InboundIntentSpecPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate_entry_id: int = Field(ge=1)
    title: str = Field(default="", min_length=1, max_length=128)
    goal: str = Field(default="", min_length=1, max_length=512)
    constraints: str = Field(default="", max_length=512)
    request_token: str = Field(default="", max_length=512)

    @field_validator("title", "goal", "constraints")
    @classmethod
    def _validate_single_line(cls, value: str, info) -> str:
        return normalize_single_line_setting(value, info.field_name)


class InboundIntentSpecReviewPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_entry_id: int = Field(ge=1)
    decision: str = Field(default="", max_length=32)
    notes: str = Field(default="", max_length=512)
    request_token: str = Field(default="", max_length=512)

    @field_validator("decision")
    @classmethod
    def _validate_decision(cls, value: str) -> str:
        decision = value.strip()
        if decision not in {"accepted_documentation", "needs_changes"}:
            raise ValueError("decision must be accepted_documentation or needs_changes")
        return decision

    @field_validator("notes")
    @classmethod
    def _validate_notes(cls, value: str) -> str:
        return normalize_single_line_setting(value, "notes") if value.strip() else ""


class MaintenanceSettingsPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    control_level: ControlLevel | None = None
    maintenance_profile: MaintenanceProfile | None = None
    maintenance_interval: MaintenanceInterval | None = None
    journald_max_use: str | None = Field(default=None, max_length=64)
    journald_keep_free: str | None = Field(default=None, max_length=64)
    request_token: str = Field(default="", max_length=512)

    @field_validator("journald_max_use", "journald_keep_free")
    @classmethod
    def _validate_journald_size(cls, value: str | None) -> str | None:
        return normalize_journald_size(value) if value is not None else None


class LlmSettingsPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    llm_enabled: bool | str | None = None
    openai_model: str | None = Field(default=None, max_length=128)
    openai_api_key: str | None = Field(default=None, max_length=4096)
    request_token: str = Field(default="", max_length=512)

    @field_validator("openai_model")
    @classmethod
    def _validate_openai_model(cls, value: str | None) -> str | None:
        return normalize_single_line_setting(value, "openai_model") if value is not None else None

    @field_validator("openai_api_key")
    @classmethod
    def _validate_openai_api_key(cls, value: str | None) -> str | None:
        return normalize_secret_setting(value, "openai_api_key") if value not in (None, "") else value


class NotificationSettingsPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email_enabled: bool | str | None = None
    email_smtp_host: str | None = Field(default=None, max_length=255)
    email_smtp_port: int | None = Field(default=None, ge=1, le=65535)
    email_smtp_starttls: bool | str | None = None
    email_smtp_ssl: bool | str | None = None
    email_username: str | None = Field(default=None, max_length=320)
    email_password: str | None = Field(default=None, max_length=4096)
    email_from: str | None = Field(default=None, max_length=320)
    email_to: str | None = Field(default=None, max_length=320)
    telegram_enabled: bool | str | None = None
    telegram_bot_token: str | None = Field(default=None, max_length=4096)
    telegram_chat_id: str | None = Field(default=None, max_length=128)
    webhook_enabled: bool | str | None = None
    webhook_url: str | None = Field(default=None, max_length=2048)
    webhook_secret: str | None = Field(default=None, max_length=4096)
    inbound_telegram_webhook_enabled: bool | str | None = None
    inbound_telegram_webhook_secret: str | None = Field(default=None, max_length=4096)
    inbound_operator_webhook_enabled: bool | str | None = None
    inbound_operator_webhook_secret: str | None = Field(default=None, max_length=4096)
    email_event_types: list[str] | str | None = None
    telegram_event_types: list[str] | str | None = None
    webhook_event_types: list[str] | str | None = None
    event_action_executed: bool | str | None = None
    event_action_blocked: bool | str | None = None
    event_maintenance_completed: bool | str | None = None
    event_maintenance_blocked: bool | str | None = None
    duplicate_cooldown_seconds: int | None = Field(default=None, ge=0, le=86400)
    request_token: str = Field(default="", max_length=512)

    @field_validator(
        "email_smtp_host",
        "email_username",
        "email_from",
        "email_to",
        "telegram_chat_id",
    )
    @classmethod
    def _validate_single_line_optional(cls, value: str | None, info) -> str | None:
        if value is None:
            return None
        if value == "":
            return value
        return normalize_single_line_setting(value, info.field_name)

    @field_validator("email_password")
    @classmethod
    def _validate_email_password(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if any(ord(character) < 32 or ord(character) == 127 for character in value):
            raise ValueError("email_password cannot contain control characters")
        return value

    @field_validator("telegram_bot_token")
    @classmethod
    def _validate_telegram_bot_token(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if value == "":
            return value
        return normalize_single_line_setting(value, "telegram_bot_token")

    @field_validator("webhook_url")
    @classmethod
    def _validate_webhook_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if value == "":
            return value
        return normalize_https_webhook_url(value, "webhook_url")

    @field_validator(
        "webhook_secret",
        "inbound_telegram_webhook_secret",
        "inbound_operator_webhook_secret",
    )
    @classmethod
    def _validate_webhook_secret(cls, value: str | None, info) -> str | None:
        if value is None:
            return None
        if any(ord(character) < 32 or ord(character) == 127 for character in value):
            raise ValueError(f"{info.field_name} cannot contain control characters")
        return value

    @field_validator("email_event_types", "telegram_event_types", "webhook_event_types", mode="before")
    @classmethod
    def _validate_channel_event_types(cls, value: object, info) -> list[str] | None:
        if value is None:
            return None
        return normalize_notification_event_types(value, info.field_name)


class NotificationTestPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str | None = Field(default=None, max_length=500)
    request_token: str = Field(default="", max_length=512)

    @field_validator("message")
    @classmethod
    def _validate_message(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return normalize_single_line_setting(value, "message")


class AdminPasswordPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(default="", max_length=4096)
    request_token: str = Field(default="", max_length=512)


def create_app(
    services: HostMateServices | None = None,
    *,
    enforce_auth: bool = False,
    trusted_hosts: list[str] | tuple[str, ...] | None = None,
) -> FastAPI:
    if not enforce_auth:
        sys.stderr.write(
            "[hostmate] WARNING: enforce_auth is disabled (INSECURE LOCAL MODE). "
            "Acceptable only for loopback-only private beta use. "
            "Remote deployments must run with --auth-required or HOSTMATE_WEB_AUTH_REQUIRED=1.\n"
        )
        sys.stderr.flush()
    app = FastAPI(
        title="HostMate",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    if trusted_hosts:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(trusted_hosts), www_redirect=False)
    svc = services or build_services()
    inbound_replay_cache: dict[str, float] = {}
    templates = Jinja2Templates(directory=str(_asset_dir("templates")))
    static_dir = _asset_dir("static")
    asset_versions = {
        "style_css": _asset_fingerprint(static_dir / "style.css"),
        "dashboard_js": _asset_fingerprint(static_dir / "dashboard.js"),
    }
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"detail": _redacted_validation_errors(exc)},
        )

    @app.exception_handler(ValidationError)
    async def model_validation_exception_handler(
        request: Request,
        exc: ValidationError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"detail": _redacted_validation_errors(exc)},
        )

    def auth_failure_response(request: Request):
        if request.url.path.startswith("/api/"):
            return JSONResponse(status_code=401, content={"detail": "Authentication required."})
        return redirect_with_notice("/login", status="error", message="Authentication required.")

    @app.middleware("http")
    async def add_no_store_header(request: Request, call_next):
        response = None
        if enforce_auth and remote_auth_required_for(request.method, request.url.path):
            session_token = request.cookies.get(SESSION_COOKIE_NAME) or request.cookies.get(LOCAL_SESSION_COOKIE_NAME)
            auth_session = svc.validate_auth_session(session_token)
            if auth_session is None:
                response = auth_failure_response(request)
            else:
                request.state.auth_session = auth_session
        if response is None:
            response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        if not request.url.path.startswith("/static"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def public_context(request: Request) -> dict[str, object]:
        settings = svc.settings
        ui_notice = None
        notice_message = request.query_params.get("message", "").strip()
        if notice_message:
            ui_notice = {
                "status": request.query_params.get("status", "info").strip() or "info",
                "message": notice_message,
            }
        return {
            "request": request,
            "settings": settings,
            "ui_notice": ui_notice,
            "asset_versions": asset_versions,
            "insecure_local_mode": not enforce_auth,
        }

    def base_context(request: Request, *, issue_csrf: bool = False) -> dict[str, object]:
        context = public_context(request)
        context["request_token"] = svc.request_token
        context["csrf_token"] = ""
        auth_session = getattr(request.state, "auth_session", None)
        if enforce_auth and issue_csrf and auth_session is not None:
            context["csrf_token"] = svc.issue_csrf_token(session_id=auth_session.session_id).token
        return context

    def facts_context(request: Request, *, issue_csrf: bool = False) -> tuple[dict[str, object], FactSnapshot]:
        context = base_context(request, issue_csrf=issue_csrf)
        facts = svc.collect_facts()
        context["facts"] = facts
        return context, facts

    def dashboard_context(request: Request) -> dict[str, object]:
        context, facts = facts_context(request)
        context.update(
            {
                "package_awareness": svc.package_awareness_report(facts),
                "update_review": svc.package_update_review_report(facts),
                "maintenance_decision": svc.package_maintenance_decision_report(facts),
                "maintenance_readiness": svc.maintenance_readiness_report(facts),
                "host_health": svc.host_health_report(facts),
                "surface_posture": svc.surface_posture_report(facts),
                "operator_inbox": svc.operator_inbox_report(facts),
                "scoped_refresh": svc.scoped_metadata_refresh_report(facts),
                "audit_entries": svc.audit_store.list_recent(50),
            }
        )
        return context

    def diagnostics_context(request: Request) -> dict[str, object]:
        context, facts = facts_context(request, issue_csrf=True)
        context.update(
            {
                "package_awareness": svc.package_awareness_report(facts),
                "update_review": svc.package_update_review_report(facts),
                "maintenance_decision": svc.package_maintenance_decision_report(facts),
                "maintenance_readiness": svc.maintenance_readiness_report(facts),
                "host_health": svc.host_health_report(facts),
                "surface_posture": svc.surface_posture_report(facts),
                "adjacent_guidance": svc.adjacent_guidance_report(facts),
                "adjacent_proposals": svc.adjacent_proposal_report(facts),
                "audit_health": svc.audit_health_report(),
                "audit_trail": svc.audit_trail_report(),
                "data_flow": svc.data_flow_report(),
                "inbound_quarantine": svc.inbound_quarantine_report(),
                "inbound_intents": svc.inbound_intent_candidates_report(),
                "inbound_intent_specs": svc.inbound_intent_spec_drafts_report(),
            }
        )
        return context

    def actions_context(request: Request) -> dict[str, object]:
        context, facts = facts_context(request, issue_csrf=True)
        context["action_previews"] = svc.preview_catalog_with_approval(facts)
        return context

    def maintenance_context(request: Request) -> dict[str, object]:
        context, facts = facts_context(request, issue_csrf=True)
        context.update(
            {
                "maintenance_readiness": svc.maintenance_readiness_report(facts),
                "data_flow": svc.data_flow_report(),
                "notification_status": svc.notification_status_report(),
                "maintenance_report": svc.maintenance_report(),
                "audit_entries": svc.audit_store.list_recent(50),
            }
        )
        return context

    def redirect_with_notice(path: str, *, status: str, message: str) -> RedirectResponse:
        query = urlencode({"status": status, "message": message})
        return RedirectResponse(f"{path}?{query}", status_code=303)

    def require_request_token(form_token: str | None = None, header_token: str | None = None) -> None:
        try:
            svc.validate_request_token(form_token or header_token)
        except ValueError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    def require_browser_origin(request: Request) -> None:
        if not enforce_auth:
            return
        expected_origin = _request_origin(request)
        if expected_origin is None:
            raise HTTPException(status_code=403, detail="Browser origin validation failed.")

        origin_header = request.headers.get("origin")
        normalized_origin = _normalize_origin_header(origin_header)
        origin_ok = False
        if origin_header is not None and normalized_origin is not None:
            if normalized_origin != expected_origin:
                raise HTTPException(status_code=403, detail="Browser origin validation failed.")
            origin_ok = True
        # If Origin is present but opaque (e.g. literal "null" after a
        # redirect, sandboxed iframe, or strict referrer policy), do not
        # reject outright — fall through to Sec-Fetch-Site, which is the
        # more reliable signal for same-origin form posts. Mismatching
        # *parseable* origins are still rejected above.

        fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
        fetch_site_ok = False
        if fetch_site:
            if fetch_site in BLOCKED_FETCH_SITE_VALUES:
                raise HTTPException(status_code=403, detail="Browser origin validation failed.")
            if fetch_site not in SAFE_FETCH_SITE_VALUES:
                raise HTTPException(status_code=403, detail="Browser origin validation failed.")
            fetch_site_ok = True

        if not origin_ok and not fetch_site_ok:
            raise HTTPException(status_code=403, detail="Browser origin validation failed.")

    def require_csrf_token(
        request: Request,
        *,
        form_token: str | None = None,
        header_token: str | None = None,
    ) -> None:
        if not enforce_auth:
            return
        auth_session = getattr(request.state, "auth_session", None)
        if auth_session is None:
            raise HTTPException(status_code=401, detail="Authentication required.")
        require_browser_origin(request)
        if not svc.validate_csrf_token(session_id=auth_session.session_id, token=form_token or header_token):
            raise HTTPException(status_code=403, detail="CSRF validation failed.")

    def _configured_secret(value: Any) -> str:
        if value is None:
            return ""
        getter = getattr(value, "get_secret_value", None)
        return str(getter() if getter is not None else value)

    def _inbound_replay_seen(key: str, now: float | None = None) -> bool:
        current_time = now or time.time()
        expired = [
            cache_key
            for cache_key, expires_at in inbound_replay_cache.items()
            if expires_at <= current_time
        ]
        for cache_key in expired:
            inbound_replay_cache.pop(cache_key, None)
        if key in inbound_replay_cache:
            return True
        inbound_replay_cache[key] = current_time + INBOUND_REPLAY_WINDOW_SECONDS
        return False

    async def _read_inbound_json(request: Request) -> tuple[bytes, dict[str, Any]]:
        content_length = request.headers.get("content-length")
        if content_length and content_length.isdecimal() and int(content_length) > MAX_INBOUND_WEBHOOK_BYTES:
            raise HTTPException(status_code=413, detail="Inbound webhook payload is too large.")
        body = await request.body()
        if len(body) > MAX_INBOUND_WEBHOOK_BYTES:
            raise HTTPException(status_code=413, detail="Inbound webhook payload is too large.")
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Inbound webhook payload must be a UTF-8 JSON object.") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Inbound webhook payload must be a JSON object.")
        return body, payload

    def _audit_inbound_rejection(kind: str, request: Request, reason: str) -> None:
        svc.audit_store.append(
            AuditEntry(
                event_type=f"inbound.{kind}.rejected",
                actor="inbound-webhook",
                action_id=f"{kind}_webhook_ingress",
                summary=f"Rejected inbound {kind} webhook payload",
                payload={
                    "status": "rejected",
                    "reason": reason,
                    "client_host": _client_host(request),
                },
            )
        )

    def _audit_inbound_quarantine(kind: str, request: Request, body: bytes, payload: dict[str, Any], replay_id: str) -> AuditEntry:
        return svc.audit_store.append(
            AuditEntry(
                event_type=f"inbound.{kind}.quarantined",
                actor="inbound-webhook",
                action_id=f"{kind}_webhook_ingress",
                summary=f"Quarantined inbound {kind} webhook payload",
                payload={
                    "status": "quarantined",
                    "client_host": _client_host(request),
                    "payload_sha256": hashlib.sha256(body).hexdigest(),
                    "payload_bytes": len(body),
                    "top_level_keys": sorted(str(key) for key in payload.keys())[:20],
                    "replay_id": replay_id,
                    "operator_action": "Review this audit entry locally; inbound webhooks do not execute actions.",
                },
            )
        )

    def _verify_operator_webhook_signature(
        *,
        secret: str,
        body: bytes,
        timestamp: str | None,
        nonce: str | None,
        signature: str | None,
    ) -> str:
        timestamp_text = (timestamp or "").strip()
        nonce_text = (nonce or "").strip()
        signature_text = (signature or "").strip()
        if signature_text.startswith("sha256="):
            signature_text = signature_text.removeprefix("sha256=")
        if not timestamp_text or not nonce_text or not signature_text:
            raise HTTPException(status_code=403, detail="Inbound webhook signature headers are required.")
        if not timestamp_text.isdecimal():
            raise HTTPException(status_code=403, detail="Inbound webhook timestamp is invalid.")
        timestamp_value = int(timestamp_text)
        if abs(int(time.time()) - timestamp_value) > INBOUND_REPLAY_WINDOW_SECONDS:
            raise HTTPException(status_code=403, detail="Inbound webhook timestamp is outside the replay window.")
        signed = timestamp_text.encode("utf-8") + b"\n" + nonce_text.encode("utf-8") + b"\n" + body
        expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature_text, expected):
            raise HTTPException(status_code=403, detail="Inbound webhook signature mismatch.")
        return nonce_text

    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request) -> HTMLResponse:
        if not svc.settings.onboarding_complete:
            return templates.TemplateResponse(request, "onboarding.html", base_context(request, issue_csrf=True))
        return templates.TemplateResponse(request, "dashboard.html", dashboard_context(request))

    @app.get("/diagnostics", response_class=HTMLResponse)
    def diagnostics(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "diagnostics.html", diagnostics_context(request))

    @app.get("/actions", response_class=HTMLResponse)
    def actions(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "actions.html", actions_context(request))

    @app.get("/maintenance", response_class=HTMLResponse)
    def maintenance(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "maintenance.html", maintenance_context(request))

    @app.get("/login", response_class=HTMLResponse)
    def login(request: Request) -> HTMLResponse:
        context = public_context(request)
        context["password_configured"] = svc.admin_password_configured()
        return templates.TemplateResponse(request, "login.html", context)

    @app.post("/login")
    def submit_login(
        request: Request,
        password: str = Form(""),
    ) -> RedirectResponse:
        if not svc.admin_password_configured():
            return redirect_with_notice("/login", status="error", message="Admin password is not configured.")
        source = _client_host(request)
        if svc.login_limited(source=source):
            svc.record_throttled_login(source=source, actor="ui")
            return redirect_with_notice("/login", status="error", message="Invalid credentials.")
        if not svc.verify_admin_password(password):
            svc.record_failed_login(source=source, actor="ui")
            return redirect_with_notice("/login", status="error", message="Invalid credentials.")
        svc.clear_login_failures(source=source)
        created = svc.issue_auth_session(actor="ui")
        response = RedirectResponse("/", status_code=303)
        secure_cookie = request.url.scheme == "https"
        response.set_cookie(
            session_cookie_name_for_scheme(request.url.scheme),
            created.token,
            httponly=True,
            secure=secure_cookie,
            samesite="strict",
            path="/",
        )
        return response

    @app.post("/logout")
    def submit_logout(
        request: Request,
        csrf_token: str = Form(""),
        x_hostmate_csrf_token: str | None = Header(default=None, alias=CSRF_HEADER_NAME),
    ) -> RedirectResponse:
        require_csrf_token(request, form_token=csrf_token, header_token=x_hostmate_csrf_token)
        token = request.cookies.get(SESSION_COOKIE_NAME) or request.cookies.get(LOCAL_SESSION_COOKIE_NAME)
        svc.revoke_auth_session(token, actor="ui")
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(SESSION_COOKIE_NAME, path="/")
        response.delete_cookie(LOCAL_SESSION_COOKIE_NAME, path="/")
        return response

    @app.post("/onboarding")
    def save_onboarding(
        request: Request,
        csrf_token: str = Form(""),
        request_token: str = Form(""),
        bind_host: str = Form("127.0.0.1"),
        bind_port: int = Form(8765, ge=1, le=65535),
        operation_mode: OperationMode = Form(OperationMode.PROPOSE.value),
        control_level: ControlLevel = Form(ControlLevel.BALANCED.value),
        maintenance_profile: MaintenanceProfile = Form(MaintenanceProfile.PACKAGE_METADATA_REFRESH.value),
        maintenance_interval: MaintenanceInterval = Form(MaintenanceInterval.HOURS_72.value),
        journald_max_use: str = Form("500M"),
        journald_keep_free: str = Form("200M"),
        llm_enabled: bool = Form(False),
        openai_model: str = Form("gpt-5.4-mini"),
        openai_api_key: str = Form(""),
    ) -> RedirectResponse:
        require_csrf_token(request, form_token=csrf_token)
        require_request_token(form_token=request_token)
        updates: dict[str, Any] = {
            "bind_host": bind_host,
            "bind_port": bind_port,
            "operation_mode": operation_mode,
            "control_level": control_level,
            "maintenance_profile": maintenance_profile,
            "maintenance_interval": maintenance_interval,
            "journald_max_use": journald_max_use,
            "journald_keep_free": journald_keep_free,
            "llm_enabled": llm_enabled,
            "openai_model": openai_model,
            "onboarding_complete": True,
        }
        if openai_api_key:
            updates["openai_api_key"] = openai_api_key
        settings = svc.settings.with_updates(**updates)
        svc.settings_store.save(settings)
        svc.audit_store.append(
            AuditEntry(
                event_type="settings.saved",
                actor="ui",
                summary="Onboarding completed",
                payload=settings.redacted(),
            )
        )
        return RedirectResponse("/", status_code=303)

    @app.post("/settings/notifications")
    def save_notification_settings_ui(
        request: Request,
        csrf_token: str = Form(""),
        request_token: str = Form(""),
        email_enabled: bool = Form(False),
        email_smtp_host: str = Form(""),
        email_smtp_port: int = Form(587, ge=1, le=65535),
        email_smtp_starttls: bool = Form(False),
        email_smtp_ssl: bool = Form(False),
        email_username: str = Form(""),
        email_password: str = Form(""),
        email_from: str = Form(""),
        email_to: str = Form(""),
        telegram_enabled: bool = Form(False),
        telegram_bot_token: str = Form(""),
        telegram_chat_id: str = Form(""),
        webhook_enabled: bool = Form(False),
        webhook_url: str = Form(""),
        webhook_secret: str = Form(""),
        email_event_types: str = Form(""),
        telegram_event_types: str = Form(""),
        webhook_event_types: str = Form(""),
        event_action_executed: bool = Form(False),
        event_action_blocked: bool = Form(False),
        event_maintenance_completed: bool = Form(False),
        event_maintenance_blocked: bool = Form(False),
        duplicate_cooldown_seconds: int = Form(300, ge=0, le=86400),
    ) -> RedirectResponse:
        require_csrf_token(request, form_token=csrf_token)
        require_request_token(form_token=request_token)
        updates: dict[str, Any] = {
            "notification_email_enabled": email_enabled,
            "notification_email_smtp_host": email_smtp_host,
            "notification_email_smtp_port": email_smtp_port,
            "notification_email_smtp_starttls": email_smtp_starttls,
            "notification_email_smtp_ssl": email_smtp_ssl,
            "notification_email_username": email_username,
            "notification_email_from": email_from,
            "notification_email_to": email_to,
            "notification_telegram_enabled": telegram_enabled,
            "notification_telegram_chat_id": telegram_chat_id,
            "notification_webhook_enabled": webhook_enabled,
            "notification_email_event_types": email_event_types,
            "notification_telegram_event_types": telegram_event_types,
            "notification_webhook_event_types": webhook_event_types,
            "notification_event_action_executed": event_action_executed,
            "notification_event_action_blocked": event_action_blocked,
            "notification_event_maintenance_completed": event_maintenance_completed,
            "notification_event_maintenance_blocked": event_maintenance_blocked,
            "notification_duplicate_cooldown_seconds": duplicate_cooldown_seconds,
        }
        if email_password.strip():
            updates["notification_email_password"] = email_password
        if telegram_bot_token.strip():
            updates["notification_telegram_bot_token"] = telegram_bot_token
        if webhook_url.strip():
            updates["notification_webhook_url"] = webhook_url
        if webhook_secret.strip():
            updates["notification_webhook_secret"] = webhook_secret
        try:
            settings = svc.settings.with_updates(**updates)
        except ValueError as exc:
            return redirect_with_notice("/maintenance", status="error", message=str(exc))
        try:
            validate_notification_transport(settings)
        except NotificationError as exc:
            return redirect_with_notice("/maintenance", status="error", message=str(exc))
        svc.settings_store.save(settings)
        svc.audit_store.append(
            AuditEntry(
                event_type="settings.notifications",
                actor="ui",
                summary="Updated notification settings",
                payload=settings.redacted(),
            )
        )
        return redirect_with_notice("/maintenance", status="success", message="Notification settings updated.")

    @app.post("/notifications/test")
    def send_notification_test_ui(
        request: Request,
        csrf_token: str = Form(""),
        request_token: str = Form(""),
        message: str = Form(""),
    ) -> RedirectResponse:
        require_csrf_token(request, form_token=csrf_token)
        require_request_token(form_token=request_token)
        results = svc.notification_service().send_test(actor="ui", message=message.strip() or None)
        failed = [result for result in results if result.status not in {"sent", "disabled"}]
        if failed:
            detail = "; ".join(f"{result.channel}: {result.status}" for result in failed)
            return redirect_with_notice("/maintenance", status="error", message=f"Notification test failed: {detail}.")
        if results and results[0].status == "disabled":
            return redirect_with_notice("/maintenance", status="error", message="Notification test recorded, but no channel is enabled.")
        return redirect_with_notice("/maintenance", status="success", message="Notification test sent.")

    @app.post("/actions/{action_id}/request")
    def request_action(
        request: Request,
        action_id: str,
        csrf_token: str = Form(""),
        observed_state_token: str = Form(""),
        request_token: str = Form(""),
    ) -> RedirectResponse:
        require_csrf_token(request, form_token=csrf_token)
        require_request_token(form_token=request_token)
        facts = svc.collect_facts()
        try:
            svc.action_service().request(action_id, facts=facts, observed_state_token=observed_state_token)
        except ActionPolicyError as exc:
            svc.record_action_rejection(
                action_id=action_id,
                actor="ui",
                reason=str(exc),
                stage="request",
                route=f"/actions/{action_id}/request",
                observed_state_token=observed_state_token,
            )
            return redirect_with_notice("/actions", status="error", message=str(exc))
        return redirect_with_notice("/maintenance", status="success", message=f"Recorded request for {action_id}.")

    @app.post("/actions/{action_id}/execute")
    def execute_action(
        request: Request,
        action_id: str,
        csrf_token: str = Form(""),
        confirmed: bool = Form(False),
        observed_state_token: str = Form(""),
        approval_token: str = Form(""),
        request_token: str = Form(""),
    ) -> RedirectResponse:
        require_csrf_token(request, form_token=csrf_token)
        require_request_token(form_token=request_token)
        try:
            svc.consume_approval_token(
                token=approval_token,
                action_id=action_id,
                observed_state_token=observed_state_token,
            )
        except ApprovalTokenError as exc:
            svc.record_action_rejection(
                action_id=action_id,
                actor="ui",
                reason=str(exc),
                stage="approval",
                route=f"/actions/{action_id}/execute",
                observed_state_token=observed_state_token,
            )
            return redirect_with_notice("/actions", status="error", message=str(exc))
        facts = svc.collect_facts()
        try:
            svc.action_service().execute(
                action_id,
                facts=facts,
                confirmed=confirmed,
                observed_state_token=observed_state_token,
            )
            svc.acknowledge_current_facts()
        except ActionPolicyError as exc:
            svc.notify_operator(
                subject="HostMate action blocked",
                text=f"Action '{action_id}' was blocked: {exc}",
                actor="ui",
                source_event_type="action.blocked",
                source_action_id=action_id,
            )
            return redirect_with_notice("/actions", status="error", message=str(exc))
        svc.notify_operator(
            subject="HostMate action executed",
            text=f"Action '{action_id}' executed successfully.",
            actor="ui",
            source_event_type="action.execute",
            source_action_id=action_id,
        )
        return redirect_with_notice("/maintenance", status="success", message=f"Executed {action_id}.")

    @app.post("/inbound/review")
    def review_inbound_payload_ui(
        request: Request,
        csrf_token: str = Form(""),
        request_token: str = Form(""),
        entry_id: int = Form(..., ge=1),
        decision: str = Form(""),
    ) -> RedirectResponse:
        require_csrf_token(request, form_token=csrf_token)
        require_request_token(form_token=request_token)
        try:
            svc.review_inbound_quarantine_entry(entry_id, decision, actor="ui")
        except (LookupError, ValueError) as exc:
            return redirect_with_notice("/diagnostics", status="error", message=str(exc))
        return redirect_with_notice(
            "/diagnostics",
            status="success",
            message="Inbound payload review recorded; no HostMate command was executed.",
        )

    @app.post("/inbound/intents/spec")
    def draft_inbound_intent_spec_ui(
        request: Request,
        csrf_token: str = Form(""),
        request_token: str = Form(""),
        candidate_entry_id: int = Form(..., ge=1),
        title: str = Form(""),
        goal: str = Form(""),
        constraints: str = Form(""),
    ) -> RedirectResponse:
        require_csrf_token(request, form_token=csrf_token)
        require_request_token(form_token=request_token)
        try:
            svc.draft_inbound_intent_spec(
                candidate_entry_id,
                title=title,
                goal=goal,
                constraints=constraints,
                actor="ui",
            )
        except (LookupError, ValueError) as exc:
            return redirect_with_notice("/diagnostics", status="error", message=str(exc))
        return redirect_with_notice(
            "/diagnostics",
            status="success",
            message="Inbound safe-intent draft recorded as local documentation only.",
        )

    @app.post("/inbound/intents/spec/review")
    def review_inbound_intent_spec_ui(
        request: Request,
        csrf_token: str = Form(""),
        request_token: str = Form(""),
        draft_entry_id: int = Form(..., ge=1),
        decision: str = Form(""),
        notes: str = Form(""),
    ) -> RedirectResponse:
        require_csrf_token(request, form_token=csrf_token)
        require_request_token(form_token=request_token)
        try:
            svc.review_inbound_intent_spec_draft(
                draft_entry_id,
                decision=decision,
                notes=notes,
                actor="ui",
            )
        except (LookupError, ValueError) as exc:
            return redirect_with_notice("/diagnostics", status="error", message=str(exc))
        return redirect_with_notice(
            "/diagnostics",
            status="success",
            message="Inbound safe-intent spec review recorded without execution mapping.",
        )

    @app.get("/api/health")
    def api_health() -> dict[str, object]:
        return {
            "ok": True,
            "settings_loaded": True,
            "onboarding_complete": svc.settings.onboarding_complete,
            "enforce_auth": enforce_auth,
        }

    @app.get("/api/facts")
    def api_facts(x_hostmate_request_token: str | None = Header(default=None)) -> dict[str, object]:
        require_request_token(header_token=x_hostmate_request_token)
        return svc.collect_facts().model_dump(mode="json")

    @app.get("/api/diagnostics/posture")
    def api_diagnostics_posture() -> dict[str, object]:
        facts = svc.collect_facts()
        return svc.surface_posture_report(facts).model_dump(mode="json")

    @app.get("/api/diagnostics/adjacent-guidance")
    def api_diagnostics_adjacent_guidance() -> dict[str, object]:
        facts = svc.collect_facts()
        return svc.adjacent_guidance_report(facts).model_dump(mode="json")

    @app.get("/api/diagnostics/adjacent-proposals")
    def api_diagnostics_adjacent_proposals() -> dict[str, object]:
        facts = svc.collect_facts()
        return svc.adjacent_proposal_report(facts).model_dump(mode="json")

    @app.get("/api/diagnostics/operator-inbox")
    def api_diagnostics_operator_inbox() -> dict[str, object]:
        facts = svc.collect_facts()
        return svc.operator_inbox_report(facts).model_dump(mode="json")

    @app.get("/api/diagnostics/package-awareness")
    def api_diagnostics_package_awareness() -> dict[str, object]:
        facts = svc.collect_facts()
        return svc.package_awareness_report(facts).model_dump(mode="json")

    @app.get("/api/diagnostics/host-health")
    def api_diagnostics_host_health() -> dict[str, object]:
        facts = svc.collect_facts()
        return svc.host_health_report(facts).model_dump(mode="json")

    @app.get("/api/diagnostics/update-review")
    def api_diagnostics_update_review() -> dict[str, object]:
        facts = svc.collect_facts()
        return svc.package_update_review_report(facts).model_dump(mode="json")

    @app.get("/api/diagnostics/hostmate-update")
    def api_diagnostics_hostmate_update() -> dict[str, object]:
        return svc.hostmate_update_status().model_dump(mode="json")

    @app.get("/api/diagnostics/maintenance-decision")
    def api_diagnostics_maintenance_decision() -> dict[str, object]:
        facts = svc.collect_facts()
        return svc.package_maintenance_decision_report(facts).model_dump(mode="json")

    @app.get("/api/diagnostics/maintenance-readiness")
    def api_diagnostics_maintenance_readiness() -> dict[str, object]:
        facts = svc.collect_facts()
        return svc.maintenance_readiness_report(facts).model_dump(mode="json")

    @app.get("/api/diagnostics/scoped-metadata-refresh")
    def api_diagnostics_scoped_metadata_refresh() -> dict[str, object]:
        facts = svc.collect_facts()
        return svc.scoped_metadata_refresh_report(facts).model_dump(mode="json")

    @app.get("/api/diagnostics/audit-health")
    def api_diagnostics_audit_health() -> dict[str, object]:
        return svc.audit_health_report().model_dump(mode="json")

    @app.get("/api/diagnostics/audit-trail")
    def api_diagnostics_audit_trail() -> dict[str, object]:
        return svc.audit_trail_report().model_dump(mode="json")

    @app.get("/api/diagnostics/inbound-quarantine")
    def api_diagnostics_inbound_quarantine() -> dict[str, object]:
        return svc.inbound_quarantine_report().model_dump(mode="json")

    @app.get("/api/diagnostics/inbound-intents")
    def api_diagnostics_inbound_intents() -> dict[str, object]:
        return svc.inbound_intent_candidates_report().model_dump(mode="json")

    @app.get("/api/diagnostics/inbound-intent-specs")
    def api_diagnostics_inbound_intent_specs() -> dict[str, object]:
        return svc.inbound_intent_spec_drafts_report().model_dump(mode="json")

    @app.get("/api/diagnostics/notification-status")
    def api_diagnostics_notification_status() -> dict[str, object]:
        return svc.notification_status_report()

    @app.get("/api/diagnostics/data-flow")
    def api_diagnostics_data_flow() -> dict[str, object]:
        return svc.data_flow_report().model_dump(mode="json")

    @app.get("/api/audit")
    def api_audit(x_hostmate_request_token: str | None = Header(default=None)) -> list[dict[str, object]]:
        require_request_token(header_token=x_hostmate_request_token)
        return [entry.model_dump(mode="json") for entry in svc.audit_store.list_recent(100)]

    @app.post("/api/inbound/review")
    def api_inbound_review(
        request: Request,
        payload: InboundReviewPayload,
        x_hostmate_request_token: str | None = Header(default=None),
        x_hostmate_csrf_token: str | None = Header(default=None, alias=CSRF_HEADER_NAME),
    ) -> dict[str, object]:
        require_csrf_token(request, header_token=x_hostmate_csrf_token)
        require_request_token(
            form_token=payload.request_token.strip(),
            header_token=x_hostmate_request_token,
        )
        try:
            entry = svc.review_inbound_quarantine_entry(payload.entry_id, payload.decision, actor="api")
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        item = svc._inbound_quarantine_item(entry)
        if item is None:
            raise HTTPException(status_code=500, detail="Reviewed entry could not be summarized.")
        return {
            "ok": True,
            "status": "reviewed",
            "entry": item.model_dump(mode="json"),
            "operator_action": "No HostMate command was executed by this review decision.",
        }

    @app.post("/api/inbound/intents/spec")
    def api_inbound_intent_spec(
        request: Request,
        payload: InboundIntentSpecPayload,
        x_hostmate_request_token: str | None = Header(default=None),
        x_hostmate_csrf_token: str | None = Header(default=None, alias=CSRF_HEADER_NAME),
    ) -> dict[str, object]:
        require_csrf_token(request, header_token=x_hostmate_csrf_token)
        require_request_token(
            form_token=payload.request_token.strip(),
            header_token=x_hostmate_request_token,
        )
        try:
            entry = svc.draft_inbound_intent_spec(
                payload.candidate_entry_id,
                title=payload.title,
                goal=payload.goal,
                constraints=payload.constraints,
                actor="api",
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        item = svc._inbound_intent_spec_draft_item(entry)
        if item is None:
            raise HTTPException(status_code=500, detail="Spec draft could not be summarized.")
        return {
            "ok": True,
            "status": "spec_draft",
            "entry": item.model_dump(mode="json"),
            "operator_action": "No HostMate command was executed or mapped by this spec draft.",
        }

    @app.post("/api/inbound/intents/spec/review")
    def api_inbound_intent_spec_review(
        request: Request,
        payload: InboundIntentSpecReviewPayload,
        x_hostmate_request_token: str | None = Header(default=None),
        x_hostmate_csrf_token: str | None = Header(default=None, alias=CSRF_HEADER_NAME),
    ) -> dict[str, object]:
        require_csrf_token(request, header_token=x_hostmate_csrf_token)
        require_request_token(
            form_token=payload.request_token.strip(),
            header_token=x_hostmate_request_token,
        )
        try:
            entry = svc.review_inbound_intent_spec_draft(
                payload.draft_entry_id,
                decision=payload.decision,
                notes=payload.notes,
                actor="api",
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        item = svc._inbound_intent_spec_draft_item(entry)
        if item is None:
            raise HTTPException(status_code=500, detail="Spec review could not be summarized.")
        return {
            "ok": True,
            "status": item.status,
            "entry": item.model_dump(mode="json"),
            "operator_action": "No HostMate command was executed or mapped by this spec review.",
        }

    @app.get("/api/actions/propose")
    def api_actions_propose(x_hostmate_request_token: str | None = Header(default=None)) -> list[dict[str, object]]:
        require_request_token(header_token=x_hostmate_request_token)
        facts = svc.collect_facts()
        proposals = svc.proposal_provider().propose(svc.settings, facts) or svc.action_service().heuristic_proposals(facts)
        return [proposal.model_dump(mode="json") for proposal in proposals]

    @app.get("/api/actions/preview")
    def api_actions_preview(action_id: str, x_hostmate_request_token: str | None = Header(default=None)) -> dict[str, object]:
        require_request_token(header_token=x_hostmate_request_token)
        facts = svc.collect_facts()
        try:
            preview = svc.preview_with_approval(action_id, facts)
            payload = preview.model_dump(mode="json")
            payload["approval_token"] = preview.approval_token
            return payload
        except ActionPolicyError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/actions/request")
    def api_actions_request(
        request: Request,
        payload: ActionRequestPayload,
        x_hostmate_request_token: str | None = Header(default=None),
        x_hostmate_csrf_token: str | None = Header(default=None, alias=CSRF_HEADER_NAME),
    ) -> dict[str, object]:
        action_id = payload.action_id.strip()
        if not action_id:
            raise HTTPException(status_code=400, detail="action_id is required")
        require_csrf_token(request, header_token=x_hostmate_csrf_token)
        require_request_token(
            form_token=payload.request_token.strip(),
            header_token=x_hostmate_request_token,
        )
        observed_state_token = payload.observed_state_token.strip()
        facts = svc.collect_facts()
        try:
            preview = svc.action_service().request(
                action_id,
                facts,
                actor="api",
                observed_state_token=observed_state_token,
            )
            preview = svc.attach_approval_token(preview)
            response = preview.model_dump(mode="json")
            response["approval_token"] = preview.approval_token
            return response
        except ActionPolicyError as exc:
            svc.record_action_rejection(
                action_id=action_id,
                actor="api",
                reason=str(exc),
                stage="request",
                route="/api/actions/request",
                observed_state_token=observed_state_token,
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/actions/execute")
    def api_actions_execute(
        request: Request,
        payload: ActionExecutePayload,
        x_hostmate_request_token: str | None = Header(default=None),
        x_hostmate_csrf_token: str | None = Header(default=None, alias=CSRF_HEADER_NAME),
    ) -> dict[str, object]:
        action_id = payload.action_id.strip()
        if not action_id:
            raise HTTPException(status_code=400, detail="action_id is required")
        require_csrf_token(request, header_token=x_hostmate_csrf_token)
        require_request_token(
            form_token=payload.request_token.strip(),
            header_token=x_hostmate_request_token,
        )
        confirmed = _coerce_bool(payload.confirmed, "confirmed")
        observed_state_token = payload.observed_state_token.strip()
        try:
            svc.consume_approval_token(
                token=payload.approval_token.strip(),
                action_id=action_id,
                observed_state_token=observed_state_token,
            )
        except ApprovalTokenError as exc:
            svc.record_action_rejection(
                action_id=action_id,
                actor="api",
                reason=str(exc),
                stage="approval",
                route="/api/actions/execute",
                observed_state_token=observed_state_token,
            )
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        facts = svc.collect_facts()
        try:
            result = svc.action_service().execute(
                action_id,
                facts=facts,
                actor="api",
                confirmed=confirmed,
                observed_state_token=observed_state_token,
            )
            svc.acknowledge_current_facts()
            svc.notify_operator(
                subject="HostMate action executed",
                text=f"Action '{action_id}' executed successfully through the API.",
                actor="api",
                source_event_type="action.execute",
                source_action_id=action_id,
            )
            return result
        except ActionPolicyError as exc:
            svc.notify_operator(
                subject="HostMate action blocked",
                text=f"Action '{action_id}' was blocked through the API: {exc}",
                actor="api",
                source_event_type="action.blocked",
                source_action_id=action_id,
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/auth/password")
    def api_auth_password(
        request: Request,
        payload: AdminPasswordPayload,
        x_hostmate_request_token: str | None = Header(default=None),
        x_hostmate_csrf_token: str | None = Header(default=None, alias=CSRF_HEADER_NAME),
    ) -> dict[str, object]:
        require_csrf_token(request, header_token=x_hostmate_csrf_token)
        require_request_token(
            form_token=payload.request_token.strip(),
            header_token=x_hostmate_request_token,
        )
        try:
            credential = svc.set_admin_password(payload.password, actor="api")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "ok": True,
            "password_configured": True,
            "subject": credential.subject,
            "hash_scheme": "argon2id",
        }

    @app.get("/api/maintenance/report")
    def api_maintenance_report(x_hostmate_request_token: str | None = Header(default=None)) -> dict[str, object]:
        require_request_token(header_token=x_hostmate_request_token)
        return svc.maintenance_report().model_dump(mode="json")

    @app.post("/api/settings/maintenance")
    def api_settings_maintenance(
        request: Request,
        payload: MaintenanceSettingsPayload,
        x_hostmate_request_token: str | None = Header(default=None),
        x_hostmate_csrf_token: str | None = Header(default=None, alias=CSRF_HEADER_NAME),
    ) -> dict[str, object]:
        require_csrf_token(request, header_token=x_hostmate_csrf_token)
        require_request_token(
            form_token=payload.request_token.strip(),
            header_token=x_hostmate_request_token,
        )
        settings = svc.settings
        updates: dict[str, Any] = {}
        if payload.control_level is not None:
            updates["control_level"] = payload.control_level
        if payload.maintenance_profile is not None:
            updates["maintenance_profile"] = payload.maintenance_profile
        if payload.maintenance_interval is not None:
            updates["maintenance_interval"] = payload.maintenance_interval
        if payload.journald_max_use is not None:
            updates["journald_max_use"] = payload.journald_max_use
        if payload.journald_keep_free is not None:
            updates["journald_keep_free"] = payload.journald_keep_free
        settings = settings.with_updates(**updates)
        svc.settings_store.save(settings)
        svc.audit_store.append(
            AuditEntry(
                event_type="settings.maintenance",
                actor="api",
                summary="Updated maintenance settings",
                payload=settings.redacted(),
            )
        )
        return settings.redacted()

    @app.post("/api/settings/llm")
    def api_settings_llm(
        request: Request,
        payload: LlmSettingsPayload,
        x_hostmate_request_token: str | None = Header(default=None),
        x_hostmate_csrf_token: str | None = Header(default=None, alias=CSRF_HEADER_NAME),
    ) -> dict[str, object]:
        require_csrf_token(request, header_token=x_hostmate_csrf_token)
        require_request_token(
            form_token=payload.request_token.strip(),
            header_token=x_hostmate_request_token,
        )
        settings = svc.settings
        updates: dict[str, Any] = {}
        if payload.llm_enabled is not None:
            updates["llm_enabled"] = _coerce_bool(payload.llm_enabled, "llm_enabled")
        if payload.openai_model is not None:
            updates["openai_model"] = payload.openai_model
        if payload.openai_api_key is not None:
            updates["openai_api_key"] = payload.openai_api_key or None
        settings = settings.with_updates(**updates)
        svc.settings_store.save(settings)
        svc.audit_store.append(
            AuditEntry(
                event_type="settings.llm",
                actor="api",
                summary="Updated LLM settings",
                payload=settings.redacted(),
            )
        )
        return settings.redacted()

    @app.post("/api/settings/notifications")
    def api_settings_notifications(
        request: Request,
        payload: NotificationSettingsPayload,
        x_hostmate_request_token: str | None = Header(default=None),
        x_hostmate_csrf_token: str | None = Header(default=None, alias=CSRF_HEADER_NAME),
    ) -> dict[str, object]:
        require_csrf_token(request, header_token=x_hostmate_csrf_token)
        require_request_token(
            form_token=payload.request_token.strip(),
            header_token=x_hostmate_request_token,
        )
        settings = svc.settings
        updates: dict[str, Any] = {}
        mapping = {
            "email_enabled": "notification_email_enabled",
            "email_smtp_host": "notification_email_smtp_host",
            "email_smtp_port": "notification_email_smtp_port",
            "email_smtp_starttls": "notification_email_smtp_starttls",
            "email_smtp_ssl": "notification_email_smtp_ssl",
            "email_username": "notification_email_username",
            "email_password": "notification_email_password",
            "email_from": "notification_email_from",
            "email_to": "notification_email_to",
            "telegram_enabled": "notification_telegram_enabled",
            "telegram_bot_token": "notification_telegram_bot_token",
            "telegram_chat_id": "notification_telegram_chat_id",
            "webhook_enabled": "notification_webhook_enabled",
            "webhook_url": "notification_webhook_url",
            "webhook_secret": "notification_webhook_secret",
            "inbound_telegram_webhook_enabled": "inbound_telegram_webhook_enabled",
            "inbound_telegram_webhook_secret": "inbound_telegram_webhook_secret",
            "inbound_operator_webhook_enabled": "inbound_operator_webhook_enabled",
            "inbound_operator_webhook_secret": "inbound_operator_webhook_secret",
            "email_event_types": "notification_email_event_types",
            "telegram_event_types": "notification_telegram_event_types",
            "webhook_event_types": "notification_webhook_event_types",
            "event_action_executed": "notification_event_action_executed",
            "event_action_blocked": "notification_event_action_blocked",
            "event_maintenance_completed": "notification_event_maintenance_completed",
            "event_maintenance_blocked": "notification_event_maintenance_blocked",
            "duplicate_cooldown_seconds": "notification_duplicate_cooldown_seconds",
        }
        for payload_field, settings_field in mapping.items():
            value = getattr(payload, payload_field)
            if value is None:
                continue
            if payload_field in {
                "email_enabled",
                "email_smtp_starttls",
                "email_smtp_ssl",
                "telegram_enabled",
                "webhook_enabled",
                "inbound_telegram_webhook_enabled",
                "inbound_operator_webhook_enabled",
                "event_action_executed",
                "event_action_blocked",
                "event_maintenance_completed",
                "event_maintenance_blocked",
            }:
                value = _coerce_bool(value, payload_field)
            if payload_field in {"email_password", "telegram_bot_token", "webhook_secret"}:
                value = value or None
            if payload_field in {"inbound_telegram_webhook_secret", "inbound_operator_webhook_secret"}:
                value = value or None
            updates[settings_field] = value
        settings = settings.with_updates(**updates)
        try:
            validate_notification_transport(settings)
        except NotificationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        svc.settings_store.save(settings)
        svc.audit_store.append(
            AuditEntry(
                event_type="settings.notifications",
                actor="api",
                summary="Updated notification settings",
                payload=settings.redacted(),
            )
        )
        return settings.redacted()

    @app.post("/api/notifications/test")
    def api_notifications_test(
        request: Request,
        payload: NotificationTestPayload,
        x_hostmate_request_token: str | None = Header(default=None),
        x_hostmate_csrf_token: str | None = Header(default=None, alias=CSRF_HEADER_NAME),
    ) -> dict[str, object]:
        require_csrf_token(request, header_token=x_hostmate_csrf_token)
        require_request_token(
            form_token=payload.request_token.strip(),
            header_token=x_hostmate_request_token,
        )
        results = NotificationService(svc.settings, svc.audit_store).send_test(actor="api", message=payload.message)
        return {
            "enabled_channels": NotificationService(svc.settings, svc.audit_store).enabled_channels(),
            "results": [result.redacted() for result in results],
        }

    @app.post("/api/inbound/telegram-webhook")
    async def api_inbound_telegram_webhook(
        request: Request,
        x_telegram_secret: str | None = Header(default=None, alias="X-Telegram-Bot-Api-Secret-Token"),
    ) -> dict[str, object]:
        settings = svc.settings
        if not settings.inbound_telegram_webhook_enabled:
            raise HTTPException(status_code=404, detail="Inbound Telegram webhook is disabled.")
        expected_secret = _configured_secret(settings.inbound_telegram_webhook_secret)
        if not expected_secret:
            _audit_inbound_rejection("telegram", request, "secret_unconfigured")
            raise HTTPException(status_code=403, detail="Inbound Telegram webhook secret is not configured.")
        if not hmac.compare_digest((x_telegram_secret or "").strip(), expected_secret):
            _audit_inbound_rejection("telegram", request, "secret_mismatch")
            raise HTTPException(status_code=403, detail="Inbound Telegram webhook secret mismatch.")
        body, payload = await _read_inbound_json(request)
        update_id = payload.get("update_id")
        if not isinstance(update_id, int | str) or str(update_id).strip() == "":
            _audit_inbound_rejection("telegram", request, "missing_update_id")
            raise HTTPException(status_code=400, detail="Inbound Telegram webhook payload must include update_id.")
        replay_id = f"telegram:{update_id}"
        if _inbound_replay_seen(replay_id):
            _audit_inbound_rejection("telegram", request, "replay")
            raise HTTPException(status_code=409, detail="Inbound Telegram webhook update_id was already seen.")
        entry = _audit_inbound_quarantine("telegram", request, body, payload, replay_id)
        return {
            "ok": True,
            "status": "quarantined",
            "intake_id": entry.id,
            "operator_action": "Review the audit entry locally; no HostMate action was executed.",
        }

    @app.post("/api/inbound/operator-webhook")
    async def api_inbound_operator_webhook(
        request: Request,
        x_hostmate_inbound_timestamp: str | None = Header(default=None, alias="X-HostMate-Inbound-Timestamp"),
        x_hostmate_inbound_nonce: str | None = Header(default=None, alias="X-HostMate-Inbound-Nonce"),
        x_hostmate_inbound_signature: str | None = Header(default=None, alias="X-HostMate-Inbound-Signature"),
    ) -> dict[str, object]:
        settings = svc.settings
        if not settings.inbound_operator_webhook_enabled:
            raise HTTPException(status_code=404, detail="Inbound operator webhook is disabled.")
        expected_secret = _configured_secret(settings.inbound_operator_webhook_secret)
        if not expected_secret:
            _audit_inbound_rejection("operator", request, "secret_unconfigured")
            raise HTTPException(status_code=403, detail="Inbound operator webhook secret is not configured.")
        body, payload = await _read_inbound_json(request)
        try:
            nonce = _verify_operator_webhook_signature(
                secret=expected_secret,
                body=body,
                timestamp=x_hostmate_inbound_timestamp,
                nonce=x_hostmate_inbound_nonce,
                signature=x_hostmate_inbound_signature,
            )
        except HTTPException as exc:
            _audit_inbound_rejection("operator", request, "signature_rejected")
            raise exc
        replay_id = f"operator:{nonce}"
        if _inbound_replay_seen(replay_id):
            _audit_inbound_rejection("operator", request, "replay")
            raise HTTPException(status_code=409, detail="Inbound operator webhook nonce was already seen.")
        entry = _audit_inbound_quarantine("operator", request, body, payload, replay_id)
        return {
            "ok": True,
            "status": "quarantined",
            "intake_id": entry.id,
            "operator_action": "Review the audit entry locally; no HostMate action was executed.",
        }

    return app


app = create_app()
