from __future__ import annotations

import io
import json
import os
from pathlib import Path
from types import SimpleNamespace

from hostmate import doctor as doctor_module
from hostmate.config import SettingsStore
from hostmate.doctor import run_doctor_checks
from hostmate.models import HostMateSettings


class FakeResponse:
    def __init__(self, payload: dict[str, object]) -> None:
        self.payload = payload

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self) -> bytes:
        return json.dumps(self.payload).encode("utf-8")


def prepare_runtime(tmp_path: Path, monkeypatch) -> SettingsStore:
    config_path = tmp_path / "etc" / "hostmate" / "config.yaml"
    data_dir = tmp_path / "var" / "lib" / "hostmate"
    log_dir = tmp_path / "var" / "log" / "hostmate"
    data_dir.mkdir(parents=True)
    log_dir.mkdir(parents=True)
    store = SettingsStore(config_path)
    store.save(HostMateSettings(onboarding_complete=True))
    audit_path = data_dir / "audit.sqlite3"
    audit_path.write_bytes(b"sqlite")
    if os.name == "posix":
        config_path.parent.chmod(0o770)
        data_dir.chmod(0o750)
        log_dir.chmod(0o750)
        audit_path.chmod(0o660)
    monkeypatch.setattr(doctor_module, "default_config_path", lambda: config_path)
    monkeypatch.setattr(doctor_module, "default_data_dir", lambda: data_dir)
    monkeypatch.setattr(doctor_module, "default_log_dir", lambda: log_dir)
    monkeypatch.setattr(doctor_module.shutil, "which", lambda binary: f"/usr/bin/{binary}")
    return store


def fake_runner_for_states(
    *,
    exec_active: bool = True,
    web_active: bool = True,
    timer_enabled: bool = False,
    listener_output: str = "LISTEN 0 128 127.0.0.1:8765 0.0.0.0:*",
):
    def runner(command, timeout):
        if command[:3] == ["dpkg-query", "-W", "-f=${db:Status-Abbrev} ${Version}"]:
            return SimpleNamespace(stdout="ii  0.1.0-79", stderr="", returncode=0)
        if command == ["ss", "-H", "-ltn"]:
            return SimpleNamespace(stdout=listener_output, stderr="", returncode=0)
        if command[:2] == ["systemctl", "is-enabled"]:
            unit = command[2]
            enabled = {
                "hostmate-exec.socket": "enabled",
                "hostmate-web.service": "disabled",
                "hostmate-maintenance.timer": "enabled" if timer_enabled else "disabled",
            }[unit]
            return SimpleNamespace(stdout=enabled, stderr="", returncode=0 if enabled == "enabled" else 1)
        if command[:2] == ["systemctl", "is-active"]:
            unit = command[2]
            active = {
                "hostmate-exec.socket": "active" if exec_active else "inactive",
                "hostmate-web.service": "active" if web_active else "inactive",
                "hostmate-maintenance.timer": "active" if timer_enabled else "inactive",
            }[unit]
            return SimpleNamespace(stdout=active, stderr="", returncode=0 if active == "active" else 3)
        raise AssertionError(f"unexpected command: {command}")

    return runner


def test_doctor_passes_expected_installed_posture(tmp_path: Path, monkeypatch) -> None:
    store = prepare_runtime(tmp_path, monkeypatch)

    result = run_doctor_checks(
        settings_store=store,
        command_runner=fake_runner_for_states(),
        opener=lambda *args, **kwargs: FakeResponse(
            {"ok": True, "settings_loaded": True, "enforce_auth": True}
        ),
    )

    assert result["status"] == "pass"
    checks = {check["check_id"]: check for check in result["checks"]}
    assert checks["package.installed"]["status"] == "pass"
    assert checks["systemd.exec-socket"]["status"] == "pass"
    assert checks["settings.bind-host"]["status"] == "pass"
    assert checks["web.listener-exposure"]["status"] == "pass"
    assert checks["web.health"]["status"] == "pass"
    assert checks["web.auth-posture"]["status"] == "pass"
    assert checks["web.auth-posture"]["enforce_auth"] is True


def test_doctor_reviews_when_auth_disabled_on_loopback(tmp_path: Path, monkeypatch) -> None:
    store = prepare_runtime(tmp_path, monkeypatch)

    result = run_doctor_checks(
        settings_store=store,
        command_runner=fake_runner_for_states(),
        opener=lambda *args, **kwargs: FakeResponse(
            {"ok": True, "settings_loaded": True, "enforce_auth": False}
        ),
    )

    assert result["status"] == "review"
    checks = {check["check_id"]: check for check in result["checks"]}
    assert checks["web.auth-posture"]["status"] == "review"
    assert checks["web.auth-posture"]["enforce_auth"] is False
    assert checks["web.auth-posture"]["bind_loopback_only"] is True
    assert "INSECURE LOCAL MODE" in checks["web.auth-posture"]["summary"]


def test_doctor_fails_when_auth_disabled_and_listener_exposed(tmp_path: Path, monkeypatch) -> None:
    store = prepare_runtime(tmp_path, monkeypatch)

    result = run_doctor_checks(
        settings_store=store,
        command_runner=fake_runner_for_states(
            listener_output="LISTEN 0 128 0.0.0.0:8765 0.0.0.0:*"
        ),
        opener=lambda *args, **kwargs: FakeResponse(
            {"ok": True, "settings_loaded": True, "enforce_auth": False}
        ),
    )

    assert result["status"] == "fail"
    checks = {check["check_id"]: check for check in result["checks"]}
    assert checks["web.auth-posture"]["status"] == "fail"
    assert checks["web.auth-posture"]["enforce_auth"] is False
    assert checks["web.auth-posture"]["exposed_listeners"] == [
        {"local_address": "0.0.0.0:8765", "host": "0.0.0.0", "port": 8765, "loopback": False}
    ]


def test_doctor_auth_posture_skips_when_web_inactive(tmp_path: Path, monkeypatch) -> None:
    store = prepare_runtime(tmp_path, monkeypatch)

    result = run_doctor_checks(
        settings_store=store,
        command_runner=fake_runner_for_states(web_active=False),
        opener=lambda *args, **kwargs: io.BytesIO(b"should-not-be-called"),
    )

    checks = {check["check_id"]: check for check in result["checks"]}
    assert checks["web.auth-posture"]["status"] == "skip"


def test_doctor_auth_posture_reviews_when_health_missing_field(tmp_path: Path, monkeypatch) -> None:
    store = prepare_runtime(tmp_path, monkeypatch)

    result = run_doctor_checks(
        settings_store=store,
        command_runner=fake_runner_for_states(),
        opener=lambda *args, **kwargs: FakeResponse({"ok": True, "settings_loaded": True}),
    )

    checks = {check["check_id"]: check for check in result["checks"]}
    assert checks["web.auth-posture"]["status"] == "review"
    assert "enforce_auth" in checks["web.auth-posture"]["summary"]


def test_doctor_fails_when_exec_socket_is_not_active(tmp_path: Path, monkeypatch) -> None:
    store = prepare_runtime(tmp_path, monkeypatch)

    result = run_doctor_checks(
        settings_store=store,
        command_runner=fake_runner_for_states(exec_active=False),
        opener=lambda *args, **kwargs: FakeResponse({"ok": True}),
    )

    assert result["status"] == "fail"
    checks = {check["check_id"]: check for check in result["checks"]}
    assert checks["systemd.exec-socket"]["status"] == "fail"


def test_doctor_reviews_enabled_maintenance_timer(tmp_path: Path, monkeypatch) -> None:
    store = prepare_runtime(tmp_path, monkeypatch)

    result = run_doctor_checks(
        settings_store=store,
        command_runner=fake_runner_for_states(timer_enabled=True),
        opener=lambda *args, **kwargs: FakeResponse({"ok": True}),
    )

    assert result["status"] == "review"
    checks = {check["check_id"]: check for check in result["checks"]}
    assert checks["systemd.maintenance-timer"]["status"] == "review"


def test_doctor_skips_health_when_web_service_is_inactive(tmp_path: Path, monkeypatch) -> None:
    store = prepare_runtime(tmp_path, monkeypatch)

    result = run_doctor_checks(
        settings_store=store,
        command_runner=fake_runner_for_states(web_active=False),
        opener=lambda *args, **kwargs: io.BytesIO(b"should-not-be-called"),
    )

    assert result["status"] == "pass"
    checks = {check["check_id"]: check for check in result["checks"]}
    assert checks["web.health"]["status"] == "skip"


def test_doctor_fails_when_hostmate_port_listens_on_public_address(tmp_path: Path, monkeypatch) -> None:
    store = prepare_runtime(tmp_path, monkeypatch)

    result = run_doctor_checks(
        settings_store=store,
        command_runner=fake_runner_for_states(listener_output="LISTEN 0 128 0.0.0.0:8765 0.0.0.0:*"),
        opener=lambda *args, **kwargs: FakeResponse({"ok": True}),
    )

    assert result["status"] == "fail"
    checks = {check["check_id"]: check for check in result["checks"]}
    assert checks["web.listener-exposure"]["status"] == "fail"
    assert checks["web.listener-exposure"]["exposed_listeners"] == [
        {"local_address": "0.0.0.0:8765", "host": "0.0.0.0", "port": 8765, "loopback": False}
    ]


def test_doctor_fails_when_hostmate_port_listens_on_ipv6_wildcard(tmp_path: Path, monkeypatch) -> None:
    store = prepare_runtime(tmp_path, monkeypatch)

    result = run_doctor_checks(
        settings_store=store,
        command_runner=fake_runner_for_states(listener_output="LISTEN 0 128 [::]:8765 [::]:*"),
        opener=lambda *args, **kwargs: FakeResponse({"ok": True}),
    )

    assert result["status"] == "fail"
    checks = {check["check_id"]: check for check in result["checks"]}
    assert checks["web.listener-exposure"]["status"] == "fail"
    assert checks["web.listener-exposure"]["exposed_listeners"] == [
        {"local_address": "[::]:8765", "host": "::", "port": 8765, "loopback": False}
    ]


def test_doctor_accepts_hostmate_ipv6_loopback_listener(tmp_path: Path, monkeypatch) -> None:
    store = prepare_runtime(tmp_path, monkeypatch)

    result = run_doctor_checks(
        settings_store=store,
        command_runner=fake_runner_for_states(listener_output="LISTEN 0 128 [::1]:8765 [::]:*"),
        opener=lambda *args, **kwargs: FakeResponse({"ok": True, "enforce_auth": True}),
    )

    assert result["status"] == "pass"
    checks = {check["check_id"]: check for check in result["checks"]}
    assert checks["web.listener-exposure"]["status"] == "pass"
    assert checks["web.listener-exposure"]["listeners"] == [
        {"local_address": "[::1]:8765", "host": "::1", "port": 8765, "loopback": True}
    ]


def test_doctor_accepts_absent_web_listener_when_service_is_inactive(tmp_path: Path, monkeypatch) -> None:
    store = prepare_runtime(tmp_path, monkeypatch)

    result = run_doctor_checks(
        settings_store=store,
        command_runner=fake_runner_for_states(web_active=False, listener_output="LISTEN 0 128 127.0.0.53%lo:53 0.0.0.0:*"),
        opener=lambda *args, **kwargs: io.BytesIO(b"should-not-be-called"),
    )

    assert result["status"] == "pass"
    checks = {check["check_id"]: check for check in result["checks"]}
    assert checks["web.listener-exposure"]["status"] == "pass"
    assert checks["web.listener-exposure"]["listeners"] == []
