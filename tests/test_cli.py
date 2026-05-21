from __future__ import annotations

from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from hostmate.actions import ActionPolicyError
from hostmate.audit import AuditStore
from hostmate import support_bundle as support_bundle_module
from hostmate.cli import (
    BLOCKED_EXIT_CODE,
    main,
    run_audit_export,
    run_auth,
    run_doctor,
    run_maintenance,
    run_support_bundle,
    run_update_check,
    run_update_install,
    run_update_prepare,
    run_update_plan_install,
    run_update_verify_install,
    run_web,
)
from hostmate.models import AuditEntry, CommandResult, DistroInfo, FactObservation, FactSnapshot, HostMateSettings
from hostmate.support_bundle import create_support_bundle

UPDATE_SHA256 = "a" * 64


def fresh_update_manifest_window() -> dict[str, str]:
    now = datetime.now(timezone.utc)
    return {
        "published_at": (now - timedelta(hours=1)).isoformat(),
        "expires_at": (now + timedelta(days=7)).isoformat(),
    }


class RecordingActionService:
    def __init__(self, *, response=None, error: Exception | None = None) -> None:
        self.response = response or {"cleanup_summary": "ok", "checkpoint": {"directory": "/tmp/checkpoint"}}
        self.error = error
        self.calls: list[dict[str, object]] = []

    def execute(
        self,
        action_id: str,
        *,
        facts: FactSnapshot,
        actor: str = "ui",
        confirmed: bool = False,
        observed_state_token: str | None = None,
    ) -> dict[str, object]:
        self.calls.append(
            {
                "action_id": action_id,
                "host": facts.host,
                "actor": actor,
                "confirmed": confirmed,
                "observed_state_token": observed_state_token,
            }
        )
        if self.error is not None:
            raise self.error
        return dict(self.response)


def supported_facts() -> FactSnapshot:
    return FactSnapshot(
        host="test-host",
        distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
        supported_for_execute=True,
        observation=FactObservation(state_token="tok-1"),
    )


def make_services(
    tmp_path,
    action_service: RecordingActionService,
    maintenance_profile: str = "package-metadata-refresh",
    control_level: str = "balanced",
):
    settings = SimpleNamespace(
        maintenance_profile=SimpleNamespace(value=maintenance_profile),
        control_level=SimpleNamespace(value=control_level),
    )
    audit_store = AuditStore(tmp_path / "audit.sqlite3")

    class Services:
        def __init__(self) -> None:
            self.settings = settings
            self.audit_store = audit_store
            self.acknowledged = False

        def collect_facts(self) -> FactSnapshot:
            return supported_facts()

        def action_service(self) -> RecordingActionService:
            return action_service

        def acknowledge_current_facts(self) -> FactSnapshot:
            self.acknowledged = True
            return supported_facts()

    return Services(), audit_store


def test_run_web_can_enable_auth_gate_and_loopback_proxy_headers(monkeypatch) -> None:
    created_apps: list[dict[str, object]] = []
    uvicorn_calls: list[dict[str, object]] = []
    services = SimpleNamespace(settings=HostMateSettings(bind_port=9876))

    def fake_create_app(received_services, *, enforce_auth: bool = False, trusted_hosts=None):
        created_apps.append({"services": received_services, "enforce_auth": enforce_auth, "trusted_hosts": trusted_hosts})
        return "app"

    def fake_uvicorn_run(app, **kwargs) -> None:
        uvicorn_calls.append({"app": app, **kwargs})

    monkeypatch.setattr("hostmate.cli.build_services", lambda: services)
    monkeypatch.setattr("hostmate.app.create_app", fake_create_app)
    monkeypatch.setattr("hostmate.cli.uvicorn.run", fake_uvicorn_run)

    exit_code = run_web(["--auth-required", "--forwarded-allow-ips", "127.0.0.1"])

    assert exit_code == 0
    assert created_apps == [{"services": services, "enforce_auth": True, "trusted_hosts": ["127.0.0.1", "localhost"]}]
    assert uvicorn_calls == [
        {
            "app": "app",
            "host": "127.0.0.1",
            "port": 9876,
            "proxy_headers": True,
            "forwarded_allow_ips": "127.0.0.1",
            "reload": False,
        }
    ]


def test_run_web_accepts_auth_required_environment(monkeypatch) -> None:
    created_apps: list[dict[str, object]] = []
    services = SimpleNamespace(settings=HostMateSettings())

    def fake_create_app(received_services, *, enforce_auth: bool = False, trusted_hosts=None):
        created_apps.append({"services": received_services, "enforce_auth": enforce_auth, "trusted_hosts": trusted_hosts})
        return "app"

    monkeypatch.setenv("HOSTMATE_WEB_AUTH_REQUIRED", "yes")
    monkeypatch.setenv("HOSTMATE_FORWARDED_ALLOW_IPS", "127.0.0.1,::1")
    monkeypatch.setenv("HOSTMATE_TRUSTED_HOSTS", "hostmate.example.test,127.0.0.1")
    monkeypatch.setattr("hostmate.cli.build_services", lambda: services)
    monkeypatch.setattr("hostmate.app.create_app", fake_create_app)
    monkeypatch.setattr("hostmate.cli.uvicorn.run", lambda app, **kwargs: None)

    assert run_web([]) == 0
    assert created_apps == [
        {"services": services, "enforce_auth": True, "trusted_hosts": ["hostmate.example.test", "127.0.0.1"]}
    ]


def test_run_web_rejects_invalid_auth_required_environment(monkeypatch) -> None:
    monkeypatch.setenv("HOSTMATE_WEB_AUTH_REQUIRED", "maybe")

    with pytest.raises(SystemExit) as exc:
        run_web([])

    assert exc.value.code == 2


def test_main_forwards_web_auth_options(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run_web(argv):
        calls.append(argv)
        return 0

    monkeypatch.setattr("hostmate.cli.run_web", fake_run_web)

    assert main(["web", "--auth-required", "--forwarded-allow-ips", "127.0.0.1", "--trusted-host", "hostmate.example.test"]) == 0
    assert calls == [["--auth-required", "--forwarded-allow-ips", "127.0.0.1", "--trusted-host", "hostmate.example.test"]]


def test_run_update_check_reports_unconfigured_source(capsys) -> None:
    exit_code = run_update_check(["--current-version", "0.1.0-90"])

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["status"] == "source_unconfigured"
    assert payload["operator_action"] == "configure_update_source"
    assert payload["current_version"] == "0.1.0-90"


def test_run_update_check_reports_manifest_update(tmp_path: Path, capsys) -> None:
    manifest = tmp_path / "hostmate-update.json"
    manifest.write_text(
        json.dumps(
            {
                "channel": "stable",
                "latest_version": "0.1.0-91",
                "release_notes_url": "https://github.com/Makaric/hostmate/releases/tag/0.1.0-91",
                "download_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb",
                "artifact_sha256": UPDATE_SHA256,
                "signature_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb.sig",
            }
        ),
        encoding="utf-8",
    )

    exit_code = run_update_check(["--current-version", "0.1.0-90", "--manifest", str(manifest)])

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["status"] == "update_available"
    assert payload["latest_version"] == "0.1.0-91"
    assert payload["source_kind"] == "local-file"
    assert payload["source_trusted"] is False


def test_run_update_check_reports_official_url_update(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        "hostmate.cli.load_update_manifest_url",
        lambda url: {
            "channel": "stable",
            "latest_version": "0.1.0-91",
            "download_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb",
            "artifact_sha256": UPDATE_SHA256,
            "signature_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb.sig",
            **fresh_update_manifest_window(),
        },
    )

    exit_code = run_update_check(
        [
            "--current-version",
            "0.1.0-90",
            "--manifest-url",
            "https://api.github.com/repos/Makaric/hostmate/releases/latest",
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["status"] == "update_available"
    assert payload["source_kind"] == "official-url"
    assert payload["source_trusted"] is True
    assert payload["verification_ready"] is True


def test_main_forwards_update_check_options(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run_update_check(argv):
        calls.append(argv)
        return 0

    monkeypatch.setattr("hostmate.cli.run_update_check", fake_run_update_check)

    assert main(["update-check", "--channel", "beta", "--current-version", "0.1.0-90", "--manifest", "manifest.json"]) == 0
    assert calls == [["--channel", "beta", "--current-version", "0.1.0-90", "--manifest", "manifest.json"]]


def test_main_forwards_update_check_url(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run_update_check(argv):
        calls.append(argv)
        return 0

    monkeypatch.setattr("hostmate.cli.run_update_check", fake_run_update_check)

    assert main(["update-check", "--manifest-url", "https://raw.githubusercontent.com/Makaric/hostmate/main/update.json"]) == 0
    assert calls == [["--channel", "stable", "--manifest-url", "https://raw.githubusercontent.com/Makaric/hostmate/main/update.json"]]


def test_run_update_prepare_reports_success(monkeypatch, tmp_path: Path, capsys) -> None:
    monkeypatch.setattr(
        "hostmate.cli.load_update_manifest_url",
        lambda url: {"channel": "stable", "latest_version": "0.1.0-91"},
    )
    monkeypatch.setattr(
        "hostmate.cli.prepare_hostmate_update",
        lambda **kwargs: {"ok": True, "status": "update_available", "install_ready": False},
    )
    keyring = tmp_path / "trusted.gpg"
    keyring.write_bytes(b"keyring")

    exit_code = run_update_prepare(
        [
            "--manifest-url",
            "https://api.github.com/repos/Makaric/hostmate/releases/latest",
            "--trusted-keyring",
            str(keyring),
            "--output-dir",
            str(tmp_path / "prepared"),
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["ok"] is True
    assert payload["install_ready"] is False


def test_main_forwards_update_prepare_options(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run_update_prepare(argv):
        calls.append(argv)
        return 0

    monkeypatch.setattr("hostmate.cli.run_update_prepare", fake_run_update_prepare)

    assert (
        main(
            [
                "update-prepare",
                "--manifest-url",
                "https://api.github.com/repos/Makaric/hostmate/releases/latest",
                "--trusted-keyring",
                "trusted.gpg",
                "--output-dir",
                "prepared",
                "--current-version",
                "0.1.0-90",
            ]
        )
        == 0
    )
    assert calls == [
        [
            "--manifest-url",
            "https://api.github.com/repos/Makaric/hostmate/releases/latest",
            "--trusted-keyring",
            "trusted.gpg",
            "--output-dir",
            "prepared",
            "--channel",
            "stable",
            "--current-version",
            "0.1.0-90",
        ]
    ]


def test_run_update_plan_install_creates_checkpoint_and_redacted_audit(
    monkeypatch,
    tmp_path: Path,
    capsys,
) -> None:
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    checkpoint = SimpleNamespace(
        model_dump=lambda mode="json": {
            "checkpoint_id": "cp-1",
            "directory": str(tmp_path / "checkpoint"),
            "manifest_path": str(tmp_path / "checkpoint" / "manifest.json"),
            "observed_state_token": "tok-1",
        }
    )

    class Services:
        def __init__(self) -> None:
            self.settings = HostMateSettings()
            self.audit_store = audit_store

        def collect_facts(self):
            return supported_facts()

    class FakeCheckpointManager:
        def create_pre_action_checkpoint(self, **kwargs):
            return checkpoint

    monkeypatch.setattr("hostmate.cli.build_services", lambda: Services())
    monkeypatch.setattr("hostmate.cli.CheckpointManager", lambda: FakeCheckpointManager())
    monkeypatch.setattr(
        "hostmate.cli.create_hostmate_update_install_plan",
        lambda **kwargs: {
            "ok": True,
            "status": "install_confirmation_required",
            "confirmation_token": "secret-token",
            "confirmation_token_sha256": "a" * 64,
            "install_ready": False,
        },
    )

    exit_code = run_update_plan_install(
        [
            "--prepare-report",
            str(tmp_path / "prepare.json"),
            "--output-dir",
            str(tmp_path / "plan"),
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    latest = audit_store.latest("update.install_plan.created")
    assert exit_code == 0
    assert payload["confirmation_token"] == "secret-token"
    assert latest is not None
    assert "confirmation_token" not in latest.payload


def test_main_forwards_update_plan_install_options(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run_update_plan_install(argv):
        calls.append(argv)
        return 0

    monkeypatch.setattr("hostmate.cli.run_update_plan_install", fake_run_update_plan_install)

    assert (
        main(
            [
                "update-plan-install",
                "--prepare-report",
                "prepare.json",
                "--output-dir",
                "plan",
                "--token-ttl-seconds",
                "600",
            ]
        )
        == 0
    )
    assert calls == [
        [
            "--prepare-report",
            "prepare.json",
            "--output-dir",
            "plan",
            "--token-ttl-seconds",
            "600",
        ]
    ]


def test_run_update_install_validates_and_audits_without_token_leak(
    monkeypatch,
    tmp_path: Path,
    capsys,
) -> None:
    audit_store = AuditStore(tmp_path / "audit.sqlite3")

    class Services:
        def __init__(self) -> None:
            self.audit_store = audit_store

    monkeypatch.setattr("hostmate.cli.build_services", lambda: Services())
    monkeypatch.setattr(
        "hostmate.cli.execute_hostmate_update_install_plan",
        lambda **kwargs: {
            "ok": True,
            "status": "install_validated",
            "install_executed": False,
            "artifact_path": "/prepared/hostmate.deb",
        },
    )

    exit_code = run_update_install(
        [
            "--plan",
            str(tmp_path / "plan.json"),
            "--confirmation-token",
            "secret-token",
            "--confirmation-phrase",
            "INSTALL HOSTMATE UPDATE 0.1.0-91",
            "--observed-state-token",
            "tok-1",
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    latest = audit_store.latest("update.install.validated")
    assert exit_code == 0
    assert payload["status"] == "install_validated"
    assert latest is not None
    assert "secret-token" not in json.dumps(latest.payload)


def test_main_forwards_update_install_options(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run_update_install(argv):
        calls.append(argv)
        return 0

    monkeypatch.setattr("hostmate.cli.run_update_install", fake_run_update_install)

    assert (
        main(
            [
                "update-install",
                "--plan",
                "plan.json",
                "--confirmation-token",
                "tok",
                "--confirmation-phrase",
                "INSTALL HOSTMATE UPDATE 0.1.0-91",
                "--observed-state-token",
                "state",
                "--execute",
            ]
        )
        == 0
    )
    assert calls == [
        [
            "--plan",
            "plan.json",
            "--confirmation-token",
            "tok",
            "--confirmation-phrase",
            "INSTALL HOSTMATE UPDATE 0.1.0-91",
            "--observed-state-token",
            "state",
            "--execute",
        ]
    ]


def test_run_update_verify_install_uses_plan_and_returns_nonzero_for_review(monkeypatch, tmp_path: Path, capsys) -> None:
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    plan = tmp_path / "plan.json"
    plan.write_text(
        json.dumps(
            {
                "target_version": "0.1.0-91",
                "rollback_checkpoint": {"checkpoint_id": "cp-1"},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "hostmate.cli.verify_hostmate_update_install",
        lambda **kwargs: {
            "ok": False,
            "status": "verification_review",
            "expected_version": kwargs["expected_version"],
            "rollback_checkpoint": kwargs["rollback_checkpoint"],
        },
    )
    monkeypatch.setattr("hostmate.cli.build_services", lambda: SimpleNamespace(audit_store=audit_store))

    exit_code = run_update_verify_install(["--plan", str(plan)])

    payload = json.loads(capsys.readouterr().out)
    latest = audit_store.latest("update.install.verification_review")
    assert exit_code == 1
    assert payload["status"] == "verification_review"
    assert payload["expected_version"] == "0.1.0-91"
    assert payload["rollback_checkpoint"]["checkpoint_id"] == "cp-1"
    assert latest is not None
    assert latest.payload["status"] == "verification_review"


def test_run_update_verify_install_accepts_expected_version(monkeypatch, tmp_path: Path, capsys) -> None:
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    monkeypatch.setattr(
        "hostmate.cli.verify_hostmate_update_install",
        lambda **kwargs: {
            "ok": True,
            "status": "verified",
            "expected_version": kwargs["expected_version"],
            "rollback_checkpoint": kwargs["rollback_checkpoint"],
        },
    )
    monkeypatch.setattr("hostmate.cli.build_services", lambda: SimpleNamespace(audit_store=audit_store))

    exit_code = run_update_verify_install(["--expected-version", "0.1.0-91"])

    payload = json.loads(capsys.readouterr().out)
    latest = audit_store.latest("update.install.verified")
    assert exit_code == 0
    assert payload["status"] == "verified"
    assert payload["expected_version"] == "0.1.0-91"
    assert payload["rollback_checkpoint"] is None
    assert latest is not None
    assert latest.payload["status"] == "verified"


def test_main_forwards_update_verify_install_options(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run_update_verify_install(argv):
        calls.append(argv)
        return 0

    monkeypatch.setattr("hostmate.cli.run_update_verify_install", fake_run_update_verify_install)

    assert main(["update-verify-install", "--plan", "plan.json"]) == 0
    assert calls == [["--plan", "plan.json"]]


def test_run_auth_set_password_reads_environment_without_echoing_secret(monkeypatch, capsys) -> None:
    captured_passwords: list[tuple[str, str]] = []

    class Services:
        def set_admin_password(self, password: str, *, actor: str = "auth", now=None):
            captured_passwords.append((password, actor))
            return SimpleNamespace(
                subject="operator",
                updated_at=datetime(2026, 4, 29, 6, 0, tzinfo=timezone.utc),
            )

    monkeypatch.setenv("HOSTMATE_ADMIN_PASSWORD", "correct horse battery staple")
    monkeypatch.setattr("hostmate.cli.build_services", lambda: Services())

    exit_code = run_auth(["set-password", "--password-env", "HOSTMATE_ADMIN_PASSWORD"])

    output = capsys.readouterr().out
    payload = json.loads(output)
    assert exit_code == 0
    assert captured_passwords == [("correct horse battery staple", "cli")]
    assert payload == {
        "ok": True,
        "password_configured": True,
        "subject": "operator",
        "updated_at": "2026-04-29T06:00:00+00:00",
    }
    assert "correct horse battery staple" not in output


def test_run_auth_set_password_reads_stdin(monkeypatch, capsys) -> None:
    captured_passwords: list[str] = []

    class Services:
        def set_admin_password(self, password: str, *, actor: str = "auth", now=None):
            captured_passwords.append(password)
            return SimpleNamespace(
                subject="operator",
                updated_at=datetime(2026, 4, 29, 6, 5, tzinfo=timezone.utc),
            )

    monkeypatch.setattr("hostmate.cli.build_services", lambda: Services())
    monkeypatch.setattr("hostmate.cli.sys.stdin", io.StringIO("stdin passphrase validation\n"))

    assert run_auth(["set-password", "--password-stdin"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert captured_passwords == ["stdin passphrase validation"]
    assert payload["password_configured"] is True


def test_run_auth_set_password_rejects_missing_password_env(monkeypatch) -> None:
    monkeypatch.delenv("HOSTMATE_ADMIN_PASSWORD", raising=False)

    with pytest.raises(SystemExit) as exc:
        run_auth(["set-password", "--password-env", "HOSTMATE_ADMIN_PASSWORD"])

    assert exc.value.code == 2


def test_run_auth_set_password_rejects_root_owned_packaged_state(monkeypatch) -> None:
    monkeypatch.setenv("HOSTMATE_ADMIN_PASSWORD", "correct horse battery staple")
    monkeypatch.setenv("HOSTMATE_DATA_DIR", "/var/lib/hostmate")
    monkeypatch.setattr("hostmate.cli.os.geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(
        "hostmate.cli.build_services",
        lambda: (_ for _ in ()).throw(AssertionError("build_services should not be called")),
    )

    with pytest.raises(SystemExit) as exc:
        run_auth(["set-password", "--password-env", "HOSTMATE_ADMIN_PASSWORD"])

    assert exc.value.code == 2


def test_run_auth_set_password_allows_explicit_root_owned_override(monkeypatch, capsys) -> None:
    captured_passwords: list[str] = []

    class Services:
        def set_admin_password(self, password: str, *, actor: str = "auth", now=None):
            captured_passwords.append(password)
            return SimpleNamespace(
                subject="operator",
                updated_at=datetime(2026, 4, 29, 6, 10, tzinfo=timezone.utc),
            )

    monkeypatch.setenv("HOSTMATE_ADMIN_PASSWORD", "correct horse battery staple")
    monkeypatch.setenv("HOSTMATE_DATA_DIR", "/var/lib/hostmate")
    monkeypatch.setattr("hostmate.cli.os.geteuid", lambda: 0, raising=False)
    monkeypatch.setattr("hostmate.cli.build_services", lambda: Services())

    exit_code = run_auth(
        [
            "set-password",
            "--password-env",
            "HOSTMATE_ADMIN_PASSWORD",
            "--allow-root-owned-state",
        ]
    )

    assert exit_code == 0
    assert captured_passwords == ["correct horse battery staple"]
    assert json.loads(capsys.readouterr().out)["password_configured"] is True


def test_main_forwards_auth_set_password_options(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run_auth(argv):
        calls.append(argv)
        return 0

    monkeypatch.setattr("hostmate.cli.run_auth", fake_run_auth)

    assert main(["auth", "set-password", "--password-env", "HOSTMATE_ADMIN_PASSWORD", "--allow-root-owned-state"]) == 0
    assert calls == [["set-password", "--password-env", "HOSTMATE_ADMIN_PASSWORD", "--allow-root-owned-state"]]


def test_run_maintenance_defaults_to_metadata_refresh_and_records_checkpoint(tmp_path, monkeypatch, capsys) -> None:
    action_service = RecordingActionService()
    services, audit_store = make_services(tmp_path, action_service, maintenance_profile="package-metadata-refresh")
    monkeypatch.setattr("hostmate.cli.build_services", lambda: services)

    exit_code = run_maintenance([])

    captured = capsys.readouterr()
    latest = audit_store.latest("maintenance.run")
    assert exit_code == 0
    assert action_service.calls == [
        {
            "action_id": "refresh_package_metadata",
            "host": "test-host",
            "actor": "timer",
            "confirmed": True,
            "observed_state_token": "tok-1",
        }
    ]
    assert services.acknowledged is True
    assert '"checkpoint"' in captured.out
    assert latest is not None
    assert latest.action_id == "refresh_package_metadata"
    assert latest.payload["maintenance_profile"] == "package-metadata-refresh"
    assert latest.payload["checkpoint"]["directory"] == "/tmp/checkpoint"


def test_run_maintenance_can_explicitly_run_security_profile(tmp_path, monkeypatch, capsys) -> None:
    action_service = RecordingActionService()
    services, audit_store = make_services(tmp_path, action_service, maintenance_profile="package-metadata-refresh")
    monkeypatch.setattr("hostmate.cli.build_services", lambda: services)

    exit_code = run_maintenance(["--profile", "security-first"])

    capsys.readouterr()
    latest = audit_store.latest("maintenance.run")
    assert exit_code == 0
    assert action_service.calls[0]["action_id"] == "run_security_maintenance"
    assert latest is not None
    assert latest.action_id == "run_security_maintenance"
    assert latest.payload["maintenance_profile"] == "security-first"


def test_run_maintenance_records_blocked_timer_run(tmp_path, monkeypatch, capsys) -> None:
    action_service = RecordingActionService(error=ActionPolicyError("Current mode is not EXECUTE."))
    services, audit_store = make_services(
        tmp_path,
        action_service,
        maintenance_profile="full-maintenance",
        control_level="hardcore",
    )
    monkeypatch.setattr("hostmate.cli.build_services", lambda: services)

    exit_code = run_maintenance([])

    captured = capsys.readouterr()
    latest = audit_store.latest("maintenance.blocked")
    assert exit_code == BLOCKED_EXIT_CODE
    assert services.acknowledged is False
    assert "Current mode is not EXECUTE." in captured.out
    assert latest is not None
    assert latest.action_id == "run_full_maintenance"
    assert latest.payload["maintenance_profile"] == "full-maintenance"
    assert latest.payload["observed_state_token"] == "tok-1"


def test_run_maintenance_blocks_disallowed_scheduled_profile_by_control_level(tmp_path, monkeypatch, capsys) -> None:
    action_service = RecordingActionService()
    services, audit_store = make_services(
        tmp_path,
        action_service,
        maintenance_profile="full-maintenance",
        control_level="relaxed",
    )
    monkeypatch.setattr("hostmate.cli.build_services", lambda: services)

    exit_code = run_maintenance([])

    captured = capsys.readouterr()
    latest = audit_store.latest("maintenance.blocked")
    assert exit_code == BLOCKED_EXIT_CODE
    assert action_service.calls == []
    assert "control level" in captured.out
    assert latest is not None
    assert latest.action_id == "run_full_maintenance"
    assert latest.payload["control_level"] == "relaxed"


def test_run_audit_export_writes_manifest_and_prints_result(tmp_path, monkeypatch, capsys) -> None:
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    audit_store.append(AuditEntry(event_type="action.execute", actor="api", summary="ran"))

    class Services:
        def __init__(self) -> None:
            self.audit_store = audit_store

    monkeypatch.setattr("hostmate.cli.build_services", lambda: Services())

    exit_code = run_audit_export(["--output-dir", str(tmp_path / "exports")])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert '"format": "hostmate-audit-jsonl-v1"' in captured.out
    assert '"entry_count": 1' in captured.out
    assert list((tmp_path / "exports").glob("*.jsonl"))
    assert list((tmp_path / "exports").glob("*.manifest.json"))


def test_create_support_bundle_writes_redacted_bundle_and_archive(tmp_path, monkeypatch) -> None:
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    audit_store.append(
        AuditEntry(
            event_type="settings.notifications",
            actor="api",
            summary="notification settings rejected",
            payload={
                "request_token": "request-secret",
                "webhook_url": "https://hooks.example.invalid/path?password=bad",
                "nested": {"api_key": "sk-test-secret"},
            },
        )
    )

    class FakeRunner:
        def run(self, command: list[str], timeout: int = 300) -> CommandResult:
            return CommandResult(
                ok=True,
                command=command,
                returncode=0,
                stdout="request_token=cmd-secret password=cmd-password Authorization: Bearer bearer-secret",
                stderr="secret=stderr-secret",
                duration_ms=1,
            )

    class Services:
        def __init__(self) -> None:
            self.settings = HostMateSettings(
                openai_api_key="sk-config-secret",
                notification_webhook_url="https://hooks.example.invalid/hostmate?token=url-secret",
                notification_webhook_secret="webhook-config-secret",
            )
            self.audit_store = audit_store

        def collect_facts(self) -> FactSnapshot:
            return supported_facts()

    monkeypatch.setattr(support_bundle_module.shutil, "which", lambda binary: f"/usr/bin/{binary}")
    monkeypatch.setattr(
        support_bundle_module,
        "run_doctor_checks",
        lambda: {
            "schema": "hostmate.doctor.v1",
            "status": "pass",
            "headline": "ok",
            "failed_count": 0,
            "review_count": 0,
            "checks": [
                {
                    "check_id": "package.installed",
                    "status": "pass",
                    "summary": "token=doctor-secret",
                }
            ],
        },
    )

    result = create_support_bundle(
        services=Services(),
        output_root=tmp_path / "support",
        audit_limit=10,
        journal_lines=5,
        archive=True,
        runner=FakeRunner(),  # type: ignore[arg-type]
    )

    bundle_dir = Path(str(result["bundle_dir"]))
    manifest = json.loads((bundle_dir / "manifest.json").read_text(encoding="utf-8"))
    all_text = "\n".join(path.read_text(encoding="utf-8", errors="replace") for path in bundle_dir.rglob("*") if path.is_file())

    assert manifest["format"] == "hostmate-support-bundle-v1"
    assert manifest["audit"]["entry_count"] == 1
    assert manifest["doctor"]["format"] == "hostmate-doctor-redacted-json-v1"
    assert manifest["doctor"]["status"] == "pass"
    assert result["archive"]["sha256"]
    assert "settings.redacted.json" in manifest["files"]
    assert "diagnostics/doctor.redacted.json" in manifest["files"]
    assert "request-secret" not in all_text
    assert "sk-test-secret" not in all_text
    assert "sk-config-secret" not in all_text
    assert "webhook-config-secret" not in all_text
    assert "hooks.example.invalid" not in all_text
    assert "url-secret" not in all_text
    assert "cmd-secret" not in all_text
    assert "cmd-password" not in all_text
    assert "bearer-secret" not in all_text
    assert "stderr-secret" not in all_text
    assert "doctor-secret" not in all_text


def test_run_support_bundle_forwards_cli_options(tmp_path, monkeypatch, capsys) -> None:
    calls: list[dict[str, object]] = []

    class Services:
        pass

    def fake_create_support_bundle(**kwargs):
        calls.append(kwargs)
        return {"format": "hostmate-support-bundle-v1", "bundle_dir": str(tmp_path)}

    monkeypatch.setattr("hostmate.cli.build_services", lambda: Services())
    monkeypatch.setattr("hostmate.cli.create_support_bundle", fake_create_support_bundle)

    exit_code = run_support_bundle(
        [
            "--output-dir",
            str(tmp_path / "support"),
            "--audit-limit",
            "12",
            "--journal-lines",
            "7",
            "--no-archive",
        ]
    )

    captured = capsys.readouterr()
    assert exit_code == 0
    assert '"format": "hostmate-support-bundle-v1"' in captured.out
    assert calls[0]["output_root"] == tmp_path / "support"
    assert calls[0]["audit_limit"] == 12
    assert calls[0]["journal_lines"] == 7
    assert calls[0]["archive"] is False


def test_run_doctor_prints_json_and_returns_nonzero_on_fail(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        "hostmate.cli.run_doctor_checks",
        lambda: {"schema": "hostmate.doctor.v1", "status": "fail", "checks": []},
    )

    exit_code = run_doctor([])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert '"schema": "hostmate.doctor.v1"' in captured.out
