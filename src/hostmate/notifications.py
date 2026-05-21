from __future__ import annotations

import json
import smtplib
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
import hashlib
from typing import Any
from urllib import request
from urllib.parse import urlparse

from .audit import AuditStore
from .models import AuditEntry, HostMateSettings, public_webhook_ip_address


TELEGRAM_API_BASE = "https://api.telegram.org"
DEFAULT_TIMEOUT_SECONDS = 10
MAX_NOTIFICATION_TEXT_LENGTH = 4000
EVENT_POLICY_FIELDS = {
    "action.execute": "notification_event_action_executed",
    "action.blocked": "notification_event_action_blocked",
    "maintenance.run": "notification_event_maintenance_completed",
    "maintenance.blocked": "notification_event_maintenance_blocked",
}
CHANNEL_EVENT_TYPE_FIELDS = {
    "email": "notification_email_event_types",
    "telegram": "notification_telegram_event_types",
    "webhook": "notification_webhook_event_types",
}


class NotificationError(RuntimeError):
    pass


class _NoWebhookRedirectHandler(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise NotificationError("webhook redirects are disabled")


@dataclass(frozen=True)
class WebhookDestination:
    host: str
    port: int
    path: str
    addresses: tuple[str, ...]


def smtp_transport_encrypted(settings: HostMateSettings) -> bool:
    return bool(settings.notification_email_smtp_ssl or settings.notification_email_smtp_starttls)


def validate_notification_transport(settings: HostMateSettings) -> None:
    if settings.notification_email_enabled and not smtp_transport_encrypted(settings):
        raise NotificationError("email notifications require STARTTLS or SMTP SSL; plaintext SMTP is disabled")
    if settings.notification_webhook_enabled and not settings.notification_webhook_url:
        raise NotificationError("webhook notifications require an HTTPS webhook URL")


def validate_webhook_runtime_destination(
    webhook_url: str,
    *,
    resolver: Any = socket.getaddrinfo,
) -> WebhookDestination:
    parsed = urlparse(webhook_url)
    host = parsed.hostname
    if not host:
        raise NotificationError("webhook URL is missing a hostname")
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    try:
        records = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise NotificationError("webhook hostname could not be resolved") from exc
    addresses = {record[4][0] for record in records if len(record) >= 5 and record[4]}
    if not addresses:
        raise NotificationError("webhook hostname did not resolve to an address")
    blocked = sorted(address for address in addresses if not public_webhook_ip_address(address))
    if blocked:
        raise NotificationError("webhook hostname resolved to a non-public address")
    return WebhookDestination(host=host, port=port, path=path, addresses=tuple(sorted(addresses)))


def _webhook_host_header(destination: WebhookDestination) -> str:
    if destination.port == 443:
        return destination.host
    return f"{destination.host}:{destination.port}"


def _send_webhook_https_direct(
    *,
    destination: WebhookDestination,
    body: bytes,
    headers: dict[str, str],
    timeout: int,
    connector: Any = socket.create_connection,
    ssl_context_factory: Any = ssl.create_default_context,
) -> None:
    request_headers = {
        "Host": _webhook_host_header(destination),
        "Connection": "close",
        "Content-Length": str(len(body)),
        **headers,
    }
    header_text = "".join(f"{name}: {value}\r\n" for name, value in request_headers.items())
    request_bytes = (
        f"POST {destination.path} HTTP/1.1\r\n{header_text}\r\n".encode("utf-8")
        + body
    )
    last_error: BaseException | None = None
    for address in destination.addresses:
        try:
            raw_socket = connector((address, destination.port), timeout=timeout)
            context = ssl_context_factory()
            with context.wrap_socket(raw_socket, server_hostname=destination.host) as tls_socket:
                tls_socket.sendall(request_bytes)
                response = tls_socket.makefile("rb")
                status_line = response.readline(65536).decode("iso-8859-1", errors="replace").strip()
        except (OSError, ssl.SSLError) as exc:
            last_error = exc
            continue
        parts = status_line.split(maxsplit=2)
        if len(parts) < 2 or not parts[1].isdigit():
            raise NotificationError("webhook returned an invalid HTTP response")
        status = int(parts[1])
        if status < 200 or status >= 300:
            raise NotificationError("webhook returned a non-2xx response")
        return
    if last_error is not None:
        raise NotificationError(_safe_error(last_error)) from last_error
    raise NotificationError("webhook hostname did not resolve to an address")


@dataclass(frozen=True)
class NotificationResult:
    channel: str
    ok: bool
    status: str
    detail: str = ""

    def redacted(self) -> dict[str, object]:
        return {
            "channel": self.channel,
            "ok": self.ok,
            "status": self.status,
            "detail": self.detail,
        }


def _bounded_text(value: str, *, max_length: int = MAX_NOTIFICATION_TEXT_LENGTH) -> str:
    text = value.strip()
    if any(ord(character) < 32 and character not in "\n\t" for character in text):
        raise NotificationError("notification text contains unsupported control characters")
    if len(text) > max_length:
        return text[: max_length - 20].rstrip() + "\n[truncated]"
    return text


def _safe_error(exc: BaseException) -> str:
    return type(exc).__name__


def _parse_audit_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def send_telegram_message(settings: HostMateSettings, text: str, *, timeout: int = DEFAULT_TIMEOUT_SECONDS) -> None:
    if not settings.notification_telegram_bot_token:
        raise NotificationError("telegram bot token is not configured")
    if not settings.notification_telegram_chat_id:
        raise NotificationError("telegram chat id is not configured")
    token = settings.notification_telegram_bot_token.get_secret_value()
    payload = {
        "chat_id": settings.notification_telegram_chat_id,
        "text": _bounded_text(text),
        "disable_web_page_preview": True,
    }
    encoded = json.dumps(payload).encode("utf-8")
    req = request.Request(
        f"{TELEGRAM_API_BASE}/bot{token}/sendMessage",
        data=encoded,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with request.urlopen(req, timeout=timeout) as response:
            response_payload = json.loads(response.read().decode("utf-8"))
    except Exception as exc:  # pragma: no cover - exercised through fake senders in unit tests.
        raise NotificationError(_safe_error(exc)) from exc
    if not response_payload.get("ok"):
        raise NotificationError("telegram api returned a non-ok response")


def send_webhook_message(
    settings: HostMateSettings,
    subject: str,
    text: str,
    *,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    resolver: Any = socket.getaddrinfo,
    connector: Any = socket.create_connection,
    ssl_context_factory: Any = ssl.create_default_context,
) -> None:
    validate_notification_transport(settings)
    if not settings.notification_webhook_url:
        raise NotificationError("webhook URL is not configured")
    destination = validate_webhook_runtime_destination(settings.notification_webhook_url, resolver=resolver)
    payload = {
        "source": "hostmate",
        "subject": _bounded_text(subject, max_length=180),
        "text": _bounded_text(text),
        "sent_at": datetime.now(timezone.utc).isoformat(),
    }
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "HostMate/0.1 notification-webhook",
    }
    if settings.notification_webhook_secret:
        headers["Authorization"] = f"Bearer {settings.notification_webhook_secret.get_secret_value()}"
    body = json.dumps(payload).encode("utf-8")
    try:
        _send_webhook_https_direct(
            destination=destination,
            body=body,
            headers=headers,
            timeout=timeout,
            connector=connector,
            ssl_context_factory=ssl_context_factory,
        )
    except NotificationError:
        raise
    except Exception as exc:  # pragma: no cover - exercised through fake senders in unit tests.
        raise NotificationError(_safe_error(exc)) from exc


def send_email_message(settings: HostMateSettings, subject: str, text: str, *, timeout: int = DEFAULT_TIMEOUT_SECONDS) -> None:
    validate_notification_transport(settings)
    if not settings.notification_email_smtp_host:
        raise NotificationError("smtp host is not configured")
    if not settings.notification_email_from or not settings.notification_email_to:
        raise NotificationError("email sender and recipient are required")
    message = EmailMessage()
    message["From"] = settings.notification_email_from
    message["To"] = settings.notification_email_to
    message["Subject"] = _bounded_text(subject, max_length=180)
    message.set_content(_bounded_text(text))
    try:
        if settings.notification_email_smtp_ssl:
            context = ssl.create_default_context()
            with smtplib.SMTP_SSL(
                settings.notification_email_smtp_host,
                settings.notification_email_smtp_port,
                timeout=timeout,
                context=context,
            ) as smtp:
                _login_and_send(smtp, settings, message)
        else:
            with smtplib.SMTP(
                settings.notification_email_smtp_host,
                settings.notification_email_smtp_port,
                timeout=timeout,
            ) as smtp:
                if settings.notification_email_smtp_starttls:
                    smtp.starttls(context=ssl.create_default_context())
                _login_and_send(smtp, settings, message)
    except Exception as exc:  # pragma: no cover - exercised through fake senders in unit tests.
        raise NotificationError(_safe_error(exc)) from exc


def _login_and_send(smtp: Any, settings: HostMateSettings, message: EmailMessage) -> None:
    if settings.notification_email_username and settings.notification_email_password:
        smtp.login(
            settings.notification_email_username,
            settings.notification_email_password.get_secret_value(),
        )
    smtp.send_message(message)


class NotificationService:
    def __init__(self, settings: HostMateSettings, audit_store: AuditStore) -> None:
        self.settings = settings
        self.audit_store = audit_store

    def enabled_channels(self) -> list[str]:
        channels: list[str] = []
        if self.settings.notification_email_enabled:
            channels.append("email")
        if self.settings.notification_telegram_enabled:
            channels.append("telegram")
        if self.settings.notification_webhook_enabled:
            channels.append("webhook")
        return channels

    def configured_channel_event_types(self, channel: str) -> list[str]:
        field_name = CHANNEL_EVENT_TYPE_FIELDS[channel]
        configured = getattr(self.settings, field_name)
        return list(configured)

    def channel_enabled_for_event(self, channel: str, source_event_type: str | None) -> bool:
        if not source_event_type:
            return True
        configured = self.configured_channel_event_types(channel)
        return not configured or source_event_type in configured

    def enabled_channels_for_event(self, source_event_type: str | None) -> list[str]:
        return [
            channel
            for channel in self.enabled_channels()
            if self.channel_enabled_for_event(channel, source_event_type)
        ]

    def event_enabled(self, source_event_type: str | None) -> bool:
        if not source_event_type:
            return True
        field_name = EVENT_POLICY_FIELDS.get(source_event_type)
        if field_name is None:
            return True
        return bool(getattr(self.settings, field_name))

    def _dedupe_key(self, *, source_event_type: str | None, source_action_id: str | None, subject: str, text: str) -> str:
        payload = {
            "source_event_type": source_event_type or "",
            "source_action_id": source_action_id or "",
            "subject": subject,
            "text": text,
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def _recent_duplicate(self, dedupe_key: str, *, now: datetime | None = None) -> AuditEntry | None:
        cooldown = self.settings.notification_duplicate_cooldown_seconds
        if cooldown <= 0:
            return None
        current = now or datetime.now(timezone.utc)
        for entry in self.audit_store.list_recent(100):
            if entry.event_type != "notification.sent":
                continue
            if entry.payload.get("dedupe_key") != dedupe_key:
                continue
            created_at = _parse_audit_timestamp(entry.created_at)
            if created_at is None:
                continue
            if (current - created_at).total_seconds() <= cooldown:
                return entry
        return None

    def _suppressed_result(
        self,
        *,
        actor: str,
        status: str,
        detail: str,
        source_event_type: str | None,
        source_action_id: str | None,
        dedupe_key: str | None = None,
        last_notification: AuditEntry | None = None,
    ) -> list[NotificationResult]:
        result = NotificationResult(channel="policy", ok=False, status=status, detail=detail)
        payload: dict[str, object] = {
            "channels": [result.redacted()],
        }
        if source_event_type:
            payload["source_event_type"] = source_event_type
        if source_action_id:
            payload["source_action_id"] = source_action_id
        if dedupe_key:
            payload["dedupe_key"] = dedupe_key
            payload["cooldown_seconds"] = self.settings.notification_duplicate_cooldown_seconds
        if last_notification is not None:
            payload["last_notification_id"] = last_notification.id
            created_at = last_notification.created_at
            payload["last_notification_at"] = created_at.isoformat() if isinstance(created_at, datetime) else str(created_at)
        self.audit_store.append(
            AuditEntry(
                event_type="notification.suppressed",
                actor=actor,
                summary="Notification delivery suppressed by policy",
                payload=payload,
            )
        )
        return [result]

    def send(
        self,
        *,
        subject: str,
        text: str,
        actor: str = "system",
        event_type: str = "notification.sent",
        source_event_type: str | None = None,
        source_action_id: str | None = None,
    ) -> list[NotificationResult]:
        if not self.event_enabled(source_event_type):
            return self._suppressed_result(
                actor=actor,
                status="policy-disabled",
                detail="notification event type is disabled",
                source_event_type=source_event_type,
                source_action_id=source_action_id,
            )
        dedupe_key = self._dedupe_key(
            source_event_type=source_event_type,
            source_action_id=source_action_id,
            subject=subject,
            text=text,
        ) if source_event_type else None
        target_channels = self.enabled_channels_for_event(source_event_type)
        if source_event_type and self.enabled_channels() and not target_channels:
            return self._suppressed_result(
                actor=actor,
                status="channel-policy-disabled",
                detail="notification event type is disabled for all enabled channels",
                source_event_type=source_event_type,
                source_action_id=source_action_id,
                dedupe_key=dedupe_key,
            )
        if dedupe_key:
            duplicate = self._recent_duplicate(dedupe_key)
            if duplicate is not None:
                return self._suppressed_result(
                    actor=actor,
                    status="cooldown",
                    detail="duplicate notification suppressed during cooldown",
                    source_event_type=source_event_type,
                    source_action_id=source_action_id,
                    dedupe_key=dedupe_key,
                    last_notification=duplicate,
                )
        results: list[NotificationResult] = []
        if "email" in target_channels:
            results.append(self._send_email(subject, text))
        if "telegram" in target_channels:
            results.append(self._send_telegram(text))
        if "webhook" in target_channels:
            results.append(self._send_webhook(subject, text))
        if not results:
            results.append(NotificationResult(channel="none", ok=False, status="disabled", detail="no notification channel is enabled"))
        payload: dict[str, object] = {"channels": [result.redacted() for result in results]}
        if source_event_type:
            payload["source_event_type"] = source_event_type
        if source_action_id:
            payload["source_action_id"] = source_action_id
        if dedupe_key:
            payload["dedupe_key"] = dedupe_key
            payload["cooldown_seconds"] = self.settings.notification_duplicate_cooldown_seconds
        self.audit_store.append(
            AuditEntry(
                event_type=event_type,
                actor=actor,
                summary="Notification delivery attempted",
                payload=payload,
            )
        )
        return results

    def send_test(self, *, actor: str = "api", message: str | None = None) -> list[NotificationResult]:
        body = message or "HostMate test notification. If you received this, the outbound notification channel is configured."
        return self.send(subject="HostMate test notification", text=body, actor=actor, event_type="notification.test")

    def _send_email(self, subject: str, text: str) -> NotificationResult:
        try:
            send_email_message(self.settings, subject, text)
        except NotificationError as exc:
            return NotificationResult(channel="email", ok=False, status="failed", detail=str(exc))
        return NotificationResult(channel="email", ok=True, status="sent")

    def _send_telegram(self, text: str) -> NotificationResult:
        try:
            send_telegram_message(self.settings, text)
        except NotificationError as exc:
            return NotificationResult(channel="telegram", ok=False, status="failed", detail=str(exc))
        return NotificationResult(channel="telegram", ok=True, status="sent")

    def _send_webhook(self, subject: str, text: str) -> NotificationResult:
        try:
            send_webhook_message(self.settings, subject, text)
        except NotificationError as exc:
            return NotificationResult(channel="webhook", ok=False, status="failed", detail=str(exc))
        return NotificationResult(channel="webhook", ok=True, status="sent")
