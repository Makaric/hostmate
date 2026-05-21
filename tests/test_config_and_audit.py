import hashlib
import json
from pathlib import Path

from hostmate.audit import AuditStore
from hostmate import config as config_module
from hostmate.config import SettingsStore
from hostmate.facts import FactMonitor, FactStateStore
from hostmate.models import (
    AuditEntry,
    ControlLevel,
    DistroInfo,
    FactObservation,
    FactSnapshot,
    HostMateSettings,
    MaintenanceProfile,
    OperationMode,
    SystemStateMarkers,
)


def test_settings_roundtrip(tmp_path: Path) -> None:
    store = SettingsStore(tmp_path / "config.yaml")
    settings = HostMateSettings(
        bind_host="127.0.0.1",
        bind_port=9000,
        operation_mode=OperationMode.EXECUTE,
        control_level=ControlLevel.HARDCORE,
        maintenance_profile=MaintenanceProfile.FULL_MAINTENANCE,
        hostmate_update_channel="beta",
        hostmate_update_manifest_url="https://raw.githubusercontent.com/Makaric/hostmate/main/releases/hostmate-update.json",
        inbound_telegram_webhook_enabled=True,
        inbound_telegram_webhook_secret="telegram-inbound-secret",
        inbound_operator_webhook_enabled=True,
        inbound_operator_webhook_secret="operator-inbound-secret",
        llm_enabled=True,
        notification_email_enabled=True,
        notification_email_smtp_host="smtp.example.test",
        notification_email_username="ops@example.test",
        notification_email_password="smtp-secret",
        notification_email_from="hostmate@example.test",
        notification_email_to="ops@example.test",
        notification_telegram_enabled=True,
        notification_telegram_bot_token="123456:test-token",
        notification_telegram_chat_id="123456",
        notification_webhook_enabled=True,
        notification_webhook_url="https://hooks.example.test/hostmate",
        notification_webhook_secret="webhook-secret",
        notification_email_event_types=["maintenance.run"],
        notification_telegram_event_types=["action.blocked"],
        notification_webhook_event_types=["maintenance.blocked"],
        onboarding_complete=True,
    )
    store.save(settings)
    loaded = store.load()
    assert loaded.bind_port == 9000
    assert loaded.operation_mode == OperationMode.EXECUTE
    assert loaded.control_level == ControlLevel.HARDCORE
    assert loaded.maintenance_profile == MaintenanceProfile.FULL_MAINTENANCE
    assert loaded.hostmate_update_channel == "beta"
    assert loaded.hostmate_update_manifest_url == "https://raw.githubusercontent.com/Makaric/hostmate/main/releases/hostmate-update.json"
    assert loaded.inbound_telegram_webhook_enabled is True
    assert loaded.inbound_telegram_webhook_secret is not None
    assert loaded.inbound_telegram_webhook_secret.get_secret_value() == "telegram-inbound-secret"
    assert loaded.inbound_operator_webhook_enabled is True
    assert loaded.inbound_operator_webhook_secret is not None
    assert loaded.inbound_operator_webhook_secret.get_secret_value() == "operator-inbound-secret"
    assert loaded.notification_email_enabled is True
    assert loaded.notification_email_password is not None
    assert loaded.notification_email_password.get_secret_value() == "smtp-secret"
    assert loaded.notification_telegram_bot_token is not None
    assert loaded.notification_telegram_bot_token.get_secret_value() == "123456:test-token"
    assert loaded.notification_webhook_secret is not None
    assert loaded.notification_webhook_secret.get_secret_value() == "webhook-secret"
    assert loaded.notification_email_event_types == ["maintenance.run"]
    assert loaded.notification_telegram_event_types == ["action.blocked"]
    assert loaded.notification_webhook_event_types == ["maintenance.blocked"]


def test_settings_default_scheduled_profile_is_metadata_refresh() -> None:
    settings = HostMateSettings()

    assert settings.control_level == ControlLevel.BALANCED
    assert settings.maintenance_profile == MaintenanceProfile.PACKAGE_METADATA_REFRESH


def test_settings_store_save_uses_private_posix_permissions(tmp_path: Path, monkeypatch) -> None:
    calls: list[tuple[str, int]] = []
    store = SettingsStore(tmp_path / "config.yaml")

    monkeypatch.setattr(config_module, "posix_private_file_permissions_supported", lambda: True)
    monkeypatch.setattr(config_module.os, "fchmod", lambda fd, mode: calls.append(("fchmod", mode)), raising=False)
    monkeypatch.setattr(config_module.os, "chmod", lambda path, mode: calls.append(("chmod", mode)))

    store.save(HostMateSettings(notification_telegram_bot_token="123456:test-token"))

    assert store.path.exists()
    assert ("fchmod", config_module.PRIVATE_CONFIG_FILE_MODE) in calls
    assert ("chmod", config_module.PRIVATE_CONFIG_FILE_MODE) in calls


def test_settings_redacts_notification_secrets() -> None:
    settings = HostMateSettings(
        notification_email_password="smtp-secret",
        notification_telegram_bot_token="123456:test-token",
        notification_webhook_url="https://hooks.example.test/secret-path",
        notification_webhook_secret="webhook-secret",
    )

    redacted = settings.redacted()

    assert redacted["notification_email_password"] == "configured"
    assert redacted["notification_telegram_bot_token"] == "configured"
    assert redacted["notification_webhook_url"] == "configured"
    assert redacted["notification_webhook_secret"] == "configured"
    assert "smtp-secret" not in json.dumps(redacted)
    assert "123456:test-token" not in json.dumps(redacted)
    assert "secret-path" not in json.dumps(redacted)
    assert "webhook-secret" not in json.dumps(redacted)


def test_settings_reject_journald_size_config_injection() -> None:
    try:
        HostMateSettings(journald_max_use="500M\nSystemMaxFileSize=10G")
    except ValueError as exc:
        assert "journald size" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_settings_reject_single_line_config_injection() -> None:
    try:
        HostMateSettings(openai_model="gpt-5.4-mini\nopenai_api_key: leaked")
    except ValueError as exc:
        assert "openai_model" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_settings_reject_secret_control_characters() -> None:
    try:
        HostMateSettings(openai_api_key="sk-test\nnotification_telegram_bot_token: leaked")
    except ValueError as exc:
        assert "openai_api_key" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_settings_reject_notification_control_characters() -> None:
    for field_name in (
        "notification_email_smtp_host",
        "notification_email_username",
        "notification_email_from",
        "notification_email_to",
        "notification_telegram_chat_id",
        "notification_webhook_url",
        "notification_email_password",
        "notification_telegram_bot_token",
        "notification_webhook_secret",
    ):
        try:
            HostMateSettings(**{field_name: "safe\ninjected: true"})
        except ValueError as exc:
            assert field_name in str(exc)
        else:
            raise AssertionError(f"Expected ValueError for {field_name}")


def test_settings_rejects_unsafe_webhook_urls() -> None:
    for url in (
        "http://hooks.example.test/hostmate",
        "https://localhost/hostmate",
        "https://127.0.0.1/hostmate",
        "https://10.0.0.5/hostmate",
        "https://100.64.0.1/hostmate",
        "https://[::1]/hostmate",
        "https://hooks.example.test/hostmate#token",
        "https://user:pass@hooks.example.test/hostmate",
    ):
        try:
            HostMateSettings(notification_webhook_url=url)
        except ValueError as exc:
            assert "notification_webhook_url" in str(exc)
        else:
            raise AssertionError(f"Expected ValueError for {url}")


def test_settings_reject_invalid_smtp_port() -> None:
    try:
        HostMateSettings(notification_email_smtp_port=70000)
    except ValueError as exc:
        assert "notification_email_smtp_port" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_settings_reject_invalid_bind_port() -> None:
    try:
        HostMateSettings(bind_port=0)
    except ValueError as exc:
        assert "bind_port" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_settings_reject_non_loopback_bind_host() -> None:
    for bind_host in ("0.0.0.0", "10.0.0.5", "hostmate.example.test"):
        try:
            HostMateSettings(bind_host=bind_host)
        except ValueError as exc:
            assert "bind_host" in str(exc)
        else:
            raise AssertionError(f"Expected ValueError for {bind_host}")


def test_settings_accept_loopback_bind_hosts() -> None:
    assert HostMateSettings(bind_host="127.0.0.1").bind_host == "127.0.0.1"
    assert HostMateSettings(bind_host="localhost").bind_host == "localhost"
    assert HostMateSettings(bind_host="::1").bind_host == "::1"
    assert HostMateSettings(bind_host="127.0.1.1").bind_host == "127.0.1.1"


def test_settings_reject_invalid_notification_cooldown() -> None:
    try:
        HostMateSettings(notification_duplicate_cooldown_seconds=90000)
    except ValueError as exc:
        assert "notification_duplicate_cooldown_seconds" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_settings_reject_invalid_hostmate_update_channel() -> None:
    try:
        HostMateSettings(hostmate_update_channel="nightly")
    except ValueError as exc:
        assert "hostmate_update_channel" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_settings_reject_untrusted_hostmate_update_manifest_url() -> None:
    try:
        HostMateSettings(hostmate_update_manifest_url="https://example.com/hostmate-update.json")
    except ValueError as exc:
        assert "hostmate_update_manifest_url" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_settings_reject_wrong_hostmate_update_github_repository() -> None:
    try:
        url = "https://raw.githubusercontent.com/other/hostmate/main/releases/hostmate-update.json"
        HostMateSettings(
            hostmate_update_manifest_url=url,
        )
    except ValueError as exc:
        assert "Makaric/hostmate" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_settings_reject_invalid_channel_event_type() -> None:
    try:
        HostMateSettings(notification_telegram_event_types=["action.unknown"])
    except ValueError as exc:
        assert "notification_telegram_event_types" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_audit_store_persists_entries(tmp_path: Path) -> None:
    audit = AuditStore(tmp_path / "audit.sqlite3")
    audit.append(AuditEntry(event_type="action.execute", actor="test", summary="ran"))
    entries = audit.list_recent()
    assert len(entries) == 1
    assert entries[0].event_type == "action.execute"


def test_audit_store_releases_sqlite_file_handles(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.sqlite3"
    audit = AuditStore(db_path)
    audit.append(AuditEntry(event_type="action.execute", actor="test", summary="ran"))
    audit.stats()

    db_path.unlink()

    assert not db_path.exists()


def test_audit_store_updates_payload_by_entry_id(tmp_path: Path) -> None:
    audit = AuditStore(tmp_path / "audit.sqlite3")
    entry = audit.append(
        AuditEntry(event_type="action.rejected", actor="api", action_id="rotate_journal", summary="rejected")
    )
    updated = audit.update_payload(entry, {"repeat_count": 2, "error": "Approval token rejected."})
    latest = audit.latest()
    assert updated.id == entry.id
    assert latest is not None
    assert latest.id == entry.id
    assert latest.payload["repeat_count"] == 2
    assert latest.payload["error"] == "Approval token rejected."


def test_audit_store_stats_reports_storage_and_event_counts(tmp_path: Path) -> None:
    audit = AuditStore(tmp_path / "audit.sqlite3")
    audit.append(AuditEntry(event_type="action.execute", actor="api", action_id="rotate_journal", summary="ran"))
    audit.append(
        AuditEntry(
            event_type="action.rejected",
            actor="api",
            action_id="rotate_journal",
            summary="rejected",
            payload={"repeat_count": 3},
        )
    )
    stats = audit.stats()
    assert stats["entry_count"] == 2
    assert stats["db_size_bytes"] > 0
    assert stats["total_storage_bytes"] >= stats["db_size_bytes"]
    assert stats["oldest_entry_at"]
    assert stats["newest_entry_at"]
    assert {"event_type": "action.execute", "count": 1} in stats["event_type_counts"]
    assert {"event_type": "action.rejected", "count": 1} in stats["event_type_counts"]
    assert stats["rejected_attempt_rows"] == 1
    assert stats["rejected_attempt_total"] == 3


def test_audit_store_exports_jsonl_with_manifest(tmp_path: Path) -> None:
    audit = AuditStore(tmp_path / "audit.sqlite3")
    audit.append(AuditEntry(event_type="settings.saved", actor="ui", summary="configured"))
    audit.append(
        AuditEntry(
            event_type="action.execute",
            actor="api",
            action_id="refresh_package_metadata",
            summary="refreshed",
            payload={"command_results": [{"command": ["apt-get", "update"], "ok": True}]},
        )
    )

    manifest = audit.export_jsonl(tmp_path / "exports")
    jsonl_path = Path(str(manifest["jsonl_path"]))
    manifest_path = Path(str(manifest["manifest_path"]))
    lines = jsonl_path.read_text(encoding="utf-8").splitlines()

    assert manifest["format"] == "hostmate-audit-jsonl-v1"
    assert manifest["entry_count"] == 2
    assert manifest_path.exists()
    assert len(lines) == 2
    exported = [json.loads(line) for line in lines]
    assert [entry["event_type"] for entry in exported] == ["settings.saved", "action.execute"]
    assert exported[1]["payload"]["command_results"][0]["command"] == ["apt-get", "update"]
    assert manifest["sha256"] == hashlib.sha256(jsonl_path.read_bytes()).hexdigest()
    assert json.loads(manifest_path.read_text(encoding="utf-8")) == manifest


def test_audit_store_export_limit_keeps_recent_entries_in_chronological_order(tmp_path: Path) -> None:
    audit = AuditStore(tmp_path / "audit.sqlite3")
    for index in range(3):
        audit.append(AuditEntry(event_type=f"event.{index}", actor="test", summary=f"event {index}"))

    manifest = audit.export_jsonl(tmp_path / "exports", limit=2)
    lines = Path(str(manifest["jsonl_path"])).read_text(encoding="utf-8").splitlines()
    exported = [json.loads(line) for line in lines]

    assert manifest["entry_count"] == 2
    assert manifest["limit"] == 2
    assert [entry["event_type"] for entry in exported] == ["event.1", "event.2"]


def test_posix_defaults_fallback_to_runtime_for_non_root(monkeypatch: object) -> None:
    runtime_root = Path("/tmp/hostmate-runtime")
    monkeypatch.setattr(config_module, "default_runtime_root", lambda: runtime_root)
    monkeypatch.setattr(config_module, "prefer_posix_system_paths", lambda: False)

    assert config_module.default_config_path() == runtime_root / "config.yaml"
    assert config_module.default_data_dir() == runtime_root / "data"
    assert config_module.default_log_dir() == runtime_root / "logs"


def test_installed_package_fallback_uses_user_runtime_root(monkeypatch: object) -> None:
    monkeypatch.setattr(config_module, "source_checkout_root", lambda: None)
    monkeypatch.setattr(config_module.Path, "home", staticmethod(lambda: Path("/home/tester")))

    assert config_module.default_runtime_root() == Path("/home/tester/.local/share/hostmate")


class SequenceCollector:
    def __init__(self, snapshots: list[FactSnapshot]) -> None:
        self.snapshots = snapshots

    def collect(self) -> FactSnapshot:
        return self.snapshots.pop(0)


def _snapshot(token: str, pending_updates: int) -> FactSnapshot:
    return FactSnapshot(
        host="test-host",
        distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
        supported_for_execute=True,
        package_state={"pending_updates": pending_updates, "reboot_required": False, "package_manager": "apt-get"},
        state_markers=SystemStateMarkers(
            distro_id="ubuntu",
            distro_version_id="24.04",
            supported_for_execute=True,
            pending_updates=pending_updates,
            reboot_required=False,
            logrotate_present=True,
            package_db_mtime=100 + pending_updates,
        ),
        observation=FactObservation(state_token=token),
    )


def test_fact_monitor_keeps_drift_until_explicit_acknowledgement(tmp_path: Path) -> None:
    monitor = FactMonitor(
        collector=SequenceCollector(
            [
                _snapshot("tok-1", 3),
                _snapshot("tok-2", 1),
                _snapshot("tok-2", 1),
                _snapshot("tok-2", 1),
            ]
        ),
        state_store=FactStateStore(tmp_path / "facts-state.json"),
    )

    first = monitor.collect()
    second = monitor.collect()
    third = monitor.collect()
    acknowledged = monitor.acknowledge_current()

    assert first.observation.changed_since_last_observation is False
    assert second.observation.changed_since_last_observation is True
    assert "Pending update count changed since HostMate last observed it." in second.observation.change_reasons
    assert third.observation.changed_since_last_observation is True
    assert third.observation.previous_state_token == "tok-1"
    assert acknowledged.observation.changed_since_last_observation is False
