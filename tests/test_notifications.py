from __future__ import annotations

import io
import json
import socket

from hostmate import notifications as notification_module
from hostmate.audit import AuditStore
from hostmate.models import HostMateSettings
from hostmate.notifications import (
    NotificationError,
    NotificationService,
    _NoWebhookRedirectHandler,
    _bounded_text,
    send_email_message,
    send_webhook_message,
)
from hostmate.service import HostMateServices


class StaticCollector:
    def collect(self):  # pragma: no cover - not used by these tests.
        raise AssertionError("collector should not be called")


def test_notification_service_sends_enabled_channels_and_redacts_audit(tmp_path, monkeypatch) -> None:
    settings = HostMateSettings(
        notification_email_enabled=True,
        notification_email_smtp_host="smtp.example.test",
        notification_email_username="ops@example.test",
        notification_email_password="smtp-secret",
        notification_email_from="hostmate@example.test",
        notification_email_to="ops@example.test",
        notification_telegram_enabled=True,
        notification_telegram_bot_token="123456:test-token",
        notification_telegram_chat_id="123456",
    )
    audit = AuditStore(tmp_path / "audit.sqlite3")
    calls: list[tuple[str, str]] = []

    def fake_email(settings: HostMateSettings, subject: str, text: str, *, timeout: int = 10) -> None:
        calls.append(("email", subject))
        assert settings.notification_email_password is not None
        assert settings.notification_email_password.get_secret_value() == "smtp-secret"

    def fake_telegram(settings: HostMateSettings, text: str, *, timeout: int = 10) -> None:
        calls.append(("telegram", text))
        assert settings.notification_telegram_bot_token is not None
        assert settings.notification_telegram_bot_token.get_secret_value() == "123456:test-token"

    monkeypatch.setattr(notification_module, "send_email_message", fake_email)
    monkeypatch.setattr(notification_module, "send_telegram_message", fake_telegram)

    results = NotificationService(settings, audit).send(
        subject="HostMate event",
        text="Maintenance finished",
        actor="test",
        source_event_type="maintenance.run",
        source_action_id="run_security_maintenance",
    )

    latest = audit.latest("notification.sent")
    serialized = json.dumps(latest.model_dump(mode="json")) if latest else ""
    assert [result.channel for result in results] == ["email", "telegram"]
    assert all(result.ok for result in results)
    assert calls == [("email", "HostMate event"), ("telegram", "Maintenance finished")]
    assert latest is not None
    assert latest.payload["source_event_type"] == "maintenance.run"
    assert latest.payload["source_action_id"] == "run_security_maintenance"
    assert "smtp-secret" not in serialized
    assert "123456:test-token" not in serialized


def test_notification_service_records_safe_failure_without_secret_leak(tmp_path, monkeypatch) -> None:
    settings = HostMateSettings(
        notification_telegram_enabled=True,
        notification_telegram_bot_token="123456:test-token",
        notification_telegram_chat_id="123456",
    )
    audit = AuditStore(tmp_path / "audit.sqlite3")

    def fake_telegram(settings: HostMateSettings, text: str, *, timeout: int = 10) -> None:
        raise NotificationError("telegram api returned a non-ok response")

    monkeypatch.setattr(notification_module, "send_telegram_message", fake_telegram)

    results = NotificationService(settings, audit).send_test(actor="api")

    latest = audit.latest("notification.test")
    serialized = json.dumps(latest.model_dump(mode="json")) if latest else ""
    assert len(results) == 1
    assert results[0].channel == "telegram"
    assert results[0].ok is False
    assert results[0].status == "failed"
    assert "123456:test-token" not in serialized


def test_notification_service_records_disabled_test_without_network(tmp_path) -> None:
    audit = AuditStore(tmp_path / "audit.sqlite3")

    results = NotificationService(HostMateSettings(), audit).send_test(actor="api")

    latest = audit.latest("notification.test")
    assert results[0].channel == "none"
    assert results[0].status == "disabled"
    assert latest is not None
    assert latest.payload["channels"][0]["channel"] == "none"


def test_notification_service_sends_https_webhook_and_redacts_secret(tmp_path, monkeypatch) -> None:
    settings = HostMateSettings(
        notification_webhook_enabled=True,
        notification_webhook_url="https://hooks.example.test/hostmate",
        notification_webhook_secret="webhook-secret",
    )
    audit = AuditStore(tmp_path / "audit.sqlite3")
    calls: list[tuple[str, str]] = []

    def fake_webhook(settings: HostMateSettings, subject: str, text: str, *, timeout: int = 10) -> None:
        calls.append((subject, text))
        assert settings.notification_webhook_secret is not None
        assert settings.notification_webhook_secret.get_secret_value() == "webhook-secret"

    monkeypatch.setattr(notification_module, "send_webhook_message", fake_webhook)

    results = NotificationService(settings, audit).send_test(actor="api", message="Webhook smoke")

    latest = audit.latest("notification.test")
    serialized = json.dumps(latest.model_dump(mode="json")) if latest else ""
    assert [result.channel for result in results] == ["webhook"]
    assert results[0].status == "sent"
    assert calls == [("HostMate test notification", "Webhook smoke")]
    assert "webhook-secret" not in serialized


def test_webhook_delivery_requires_https_url_before_network() -> None:
    for url in ("", "http://hooks.example.test/hostmate", "https://127.0.0.1/hostmate"):
        try:
            send_webhook_message(
                HostMateSettings(notification_webhook_enabled=True, notification_webhook_url=url),
                "Subject",
                "Body",
            )
        except (NotificationError, ValueError) as exc:
            assert "webhook" in str(exc).lower() or "https" in str(exc).lower()
        else:
            raise AssertionError("Expected unsafe webhook config to be rejected")


def test_webhook_delivery_disables_redirects() -> None:
    handler = _NoWebhookRedirectHandler()

    try:
        handler.redirect_request(None, None, 302, "Found", {}, "https://hooks.example.test/elsewhere")
    except NotificationError as exc:
        assert "redirects are disabled" in str(exc)
    else:
        raise AssertionError("Expected webhook redirects to fail closed")


def test_webhook_delivery_connects_to_validated_public_address_with_original_sni() -> None:
    class FakeTlsSocket:
        def __init__(self) -> None:
            self.sent = b""

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def sendall(self, data: bytes) -> None:
            self.sent += data

        def makefile(self, mode: str):
            assert mode == "rb"
            return io.BytesIO(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")

    class FakeSslContext:
        def __init__(self, tls_socket: FakeTlsSocket) -> None:
            self.tls_socket = tls_socket
            self.server_names: list[str] = []

        def wrap_socket(self, raw_socket, *, server_hostname: str):
            del raw_socket
            self.server_names.append(server_hostname)
            return self.tls_socket

    connector_calls: list[tuple[tuple[str, int], int]] = []
    tls_socket = FakeTlsSocket()
    context = FakeSslContext(tls_socket)

    send_webhook_message(
        HostMateSettings(
            notification_webhook_enabled=True,
            notification_webhook_url="https://hooks.example.test/hostmate?source=hostmate",
            notification_webhook_secret="webhook-secret",
        ),
        "Subject",
        "Body",
        timeout=3,
        resolver=lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
        connector=lambda address, timeout=10: connector_calls.append((address, timeout)) or object(),
        ssl_context_factory=lambda: context,
    )

    assert connector_calls == [(("93.184.216.34", 443), 3)]
    assert context.server_names == ["hooks.example.test"]
    assert b"POST /hostmate?source=hostmate HTTP/1.1\r\n" in tls_socket.sent
    assert b"Host: hooks.example.test\r\n" in tls_socket.sent
    assert b"Authorization: Bearer webhook-secret\r\n" in tls_socket.sent
    assert b'"subject": "Subject"' in tls_socket.sent


def test_webhook_delivery_rejects_non_2xx_direct_response() -> None:
    class FakeTlsSocket:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def sendall(self, data: bytes) -> None:
            del data

        def makefile(self, mode: str):
            assert mode == "rb"
            return io.BytesIO(b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example/\r\n\r\n")

    class FakeSslContext:
        def wrap_socket(self, raw_socket, *, server_hostname: str):
            del raw_socket, server_hostname
            return FakeTlsSocket()

    try:
        send_webhook_message(
            HostMateSettings(
                notification_webhook_enabled=True,
                notification_webhook_url="https://hooks.example.test/hostmate",
            ),
            "Subject",
            "Body",
            resolver=lambda host, port, type=0: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
            ],
            connector=lambda address, timeout=10: object(),
            ssl_context_factory=FakeSslContext,
        )
    except NotificationError as exc:
        assert "non-2xx" in str(exc)
    else:
        raise AssertionError("Expected non-2xx webhook response to fail closed")


def test_webhook_delivery_rejects_hostname_resolving_to_non_public_address_before_network() -> None:
    calls: list[str] = []

    try:
        send_webhook_message(
            HostMateSettings(
                notification_webhook_enabled=True,
                notification_webhook_url="https://hooks.example.test/hostmate",
            ),
            "Subject",
            "Body",
            resolver=lambda host, port, type=0: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))
            ],
            connector=lambda address, timeout=10: calls.append("network") or object(),
        )
    except NotificationError as exc:
        assert "non-public address" in str(exc)
    else:
        raise AssertionError("Expected non-public DNS target to be rejected")

    assert calls == []


def test_webhook_delivery_rejects_unresolvable_hostname_before_network() -> None:
    calls: list[str] = []

    def fake_resolver(host, port, type=0):
        del host, port, type
        raise socket.gaierror("no such host")

    try:
        send_webhook_message(
            HostMateSettings(
                notification_webhook_enabled=True,
                notification_webhook_url="https://hooks.example.test/hostmate",
            ),
            "Subject",
            "Body",
            resolver=fake_resolver,
            connector=lambda address, timeout=10: calls.append("network") or object(),
        )
    except NotificationError as exc:
        assert "could not be resolved" in str(exc)
    else:
        raise AssertionError("Expected unresolved webhook hostname to be rejected")

    assert calls == []


def test_email_delivery_rejects_plaintext_smtp_before_network() -> None:
    settings = HostMateSettings(
        notification_email_enabled=True,
        notification_email_smtp_host="smtp.example.test",
        notification_email_smtp_starttls=False,
        notification_email_smtp_ssl=False,
        notification_email_from="hostmate@example.test",
        notification_email_to="ops@example.test",
    )

    try:
        send_email_message(settings, "Subject", "Body")
    except NotificationError as exc:
        assert "plaintext SMTP is disabled" in str(exc)
    else:
        raise AssertionError("Expected plaintext SMTP to be rejected")


def test_notification_service_suppresses_policy_disabled_event(tmp_path, monkeypatch) -> None:
    settings = HostMateSettings(
        notification_telegram_enabled=True,
        notification_telegram_bot_token="123456:test-token",
        notification_telegram_chat_id="123456",
        notification_event_action_blocked=False,
    )
    audit = AuditStore(tmp_path / "audit.sqlite3")
    calls: list[str] = []

    def fake_telegram(settings: HostMateSettings, text: str, *, timeout: int = 10) -> None:
        calls.append(text)

    monkeypatch.setattr(notification_module, "send_telegram_message", fake_telegram)

    results = NotificationService(settings, audit).send(
        subject="Blocked",
        text="Action was blocked.",
        actor="api",
        source_event_type="action.blocked",
        source_action_id="rotate_journal",
    )

    latest = audit.latest("notification.suppressed")
    assert calls == []
    assert results[0].status == "policy-disabled"
    assert latest is not None
    assert latest.payload["source_event_type"] == "action.blocked"


def test_notification_service_suppresses_duplicate_during_cooldown(tmp_path, monkeypatch) -> None:
    settings = HostMateSettings(
        notification_telegram_enabled=True,
        notification_telegram_bot_token="123456:test-token",
        notification_telegram_chat_id="123456",
        notification_duplicate_cooldown_seconds=300,
    )
    audit = AuditStore(tmp_path / "audit.sqlite3")
    calls: list[str] = []

    def fake_telegram(settings: HostMateSettings, text: str, *, timeout: int = 10) -> None:
        calls.append(text)

    monkeypatch.setattr(notification_module, "send_telegram_message", fake_telegram)
    service = NotificationService(settings, audit)

    first = service.send(
        subject="Blocked",
        text="Action was blocked.",
        actor="api",
        source_event_type="action.blocked",
        source_action_id="rotate_journal",
    )
    second = service.send(
        subject="Blocked",
        text="Action was blocked.",
        actor="api",
        source_event_type="action.blocked",
        source_action_id="rotate_journal",
    )

    latest = audit.latest("notification.suppressed")
    assert [result.status for result in first] == ["sent"]
    assert [result.status for result in second] == ["cooldown"]
    assert calls == ["Action was blocked."]
    assert latest is not None
    assert latest.payload["dedupe_key"]
    assert latest.payload["cooldown_seconds"] == 300


def test_notification_service_routes_events_per_channel(tmp_path, monkeypatch) -> None:
    settings = HostMateSettings(
        notification_email_enabled=True,
        notification_email_smtp_host="smtp.example.test",
        notification_email_smtp_starttls=True,
        notification_email_from="hostmate@example.test",
        notification_email_to="ops@example.test",
        notification_email_event_types=["maintenance.run"],
        notification_telegram_enabled=True,
        notification_telegram_bot_token="123456:test-token",
        notification_telegram_chat_id="123456",
        notification_telegram_event_types=["action.blocked"],
        notification_webhook_enabled=True,
        notification_webhook_url="https://hooks.example.test/hostmate",
        notification_webhook_event_types=["maintenance.blocked"],
    )
    audit = AuditStore(tmp_path / "audit.sqlite3")
    calls: list[str] = []

    monkeypatch.setattr(notification_module, "send_email_message", lambda settings, subject, text, timeout=10: calls.append("email"))
    monkeypatch.setattr(notification_module, "send_telegram_message", lambda settings, text, timeout=10: calls.append("telegram"))
    monkeypatch.setattr(notification_module, "send_webhook_message", lambda settings, subject, text, timeout=10: calls.append("webhook"))

    results = NotificationService(settings, audit).send(
        subject="Blocked",
        text="Action was blocked.",
        actor="api",
        source_event_type="action.blocked",
        source_action_id="rotate_journal",
    )

    latest = audit.latest("notification.sent")
    assert calls == ["telegram"]
    assert [result.channel for result in results] == ["telegram"]
    assert latest is not None
    assert latest.payload["channels"][0]["channel"] == "telegram"


def test_notification_service_suppresses_when_channel_routes_exclude_event(tmp_path, monkeypatch) -> None:
    settings = HostMateSettings(
        notification_telegram_enabled=True,
        notification_telegram_bot_token="123456:test-token",
        notification_telegram_chat_id="123456",
        notification_telegram_event_types=["maintenance.run"],
    )
    audit = AuditStore(tmp_path / "audit.sqlite3")
    calls: list[str] = []

    monkeypatch.setattr(notification_module, "send_telegram_message", lambda settings, text, timeout=10: calls.append(text))

    results = NotificationService(settings, audit).send(
        subject="Blocked",
        text="Action was blocked.",
        actor="api",
        source_event_type="action.blocked",
        source_action_id="rotate_journal",
    )

    latest = audit.latest("notification.suppressed")
    assert calls == []
    assert results[0].status == "channel-policy-disabled"
    assert latest is not None
    assert latest.payload["source_event_type"] == "action.blocked"


def test_notify_operator_skips_disabled_channels_without_audit(tmp_path) -> None:
    from hostmate.config import SettingsStore

    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings())
    audit = AuditStore(tmp_path / "audit.sqlite3")
    services = HostMateServices(
        settings_store=settings_store,
        audit_store=audit,
        fact_collector=StaticCollector(),
    )

    results = services.notify_operator(
        subject="HostMate event",
        text="Nothing should be sent.",
        actor="test",
        source_event_type="action.execute",
        source_action_id="rotate_journal",
    )

    assert results == []
    assert audit.latest() is None


def test_bounded_text_rejects_control_characters_and_truncates() -> None:
    try:
        _bounded_text("hello\x00world")
    except NotificationError as exc:
        assert "control characters" in str(exc)
    else:
        raise AssertionError("Expected NotificationError")

    text = _bounded_text("x" * 64, max_length=40)
    assert len(text) <= 40
    assert text.endswith("[truncated]")
