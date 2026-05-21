from __future__ import annotations

import json
from pathlib import Path

from hostmate.actions import ActionService
from hostmate.audit import AuditStore
from hostmate.checkpoints import CheckpointManager
from hostmate.maintenance import MaintenancePlanner
from hostmate.models import (
    AuditEntry,
    CommandResult,
    DistroInfo,
    FactObservation,
    FactSnapshot,
    HostMateSettings,
    OperationMode,
)
from hostmate.shell import ShellRunner


class StubRunner(ShellRunner):
    def run(self, command: list[str], timeout: int = 300):  # type: ignore[override]
        stdout = ""
        if command[:2] == ["dpkg-query", "-W"]:
            stdout = "openssl\t1.0\n"
        elif command[:2] == ["apt-mark", "showmanual"]:
            stdout = "curl\nvim\n"
        elif command[:3] == ["systemctl", "list-units", "--type=service"]:
            stdout = "ssh.service loaded active running OpenBSD Secure Shell server\n"
        elif command[:3] == ["systemctl", "list-unit-files", "--state=enabled"]:
            stdout = "ssh.service enabled\n"
        return CommandResult(ok=True, command=command, returncode=0, stdout=stdout, stderr="", duration_ms=1)


class StubExecutor:
    provides_privileged_execution = True

    def execute(self, action_id: str, actor: str = "ui"):
        planner = MaintenancePlanner(runner=StubRunner(), require_root=False)
        return planner.security_first()


def supported_facts() -> FactSnapshot:
    return FactSnapshot(
        host="test-host",
        distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
        supported_for_execute=True,
        observation=FactObservation(state_token="tok-1"),
    )


def test_checkpoint_manager_creates_bundle(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        "hostmate.checkpoints.shutil.which",
        lambda name: f"/usr/bin/{name}" if name in {"dpkg-query", "apt-mark", "systemctl"} else None,
    )
    audit = AuditStore(tmp_path / "audit.sqlite3")
    audit.append(AuditEntry(event_type="facts.drift_detected", actor="system", summary="drift", payload={"state": "old"}))
    manager = CheckpointManager(root_dir=tmp_path / "checkpoints", runner=StubRunner())

    record = manager.create_pre_action_checkpoint(
        action_id="run_security_maintenance",
        actor="ui",
        facts=supported_facts(),
        settings=HostMateSettings(),
        audit=audit,
    )

    bundle_dir = Path(record.directory)
    manifest = json.loads(Path(record.manifest_path).read_text(encoding="utf-8"))
    facts_payload = json.loads((bundle_dir / "facts" / "snapshot.json").read_text(encoding="utf-8"))
    settings_payload = json.loads((bundle_dir / "settings.redacted.json").read_text(encoding="utf-8"))
    recent_audit = json.loads((bundle_dir / "audit" / "recent.json").read_text(encoding="utf-8"))
    dpkg_capture = json.loads((bundle_dir / "packages" / "dpkg-query.json").read_text(encoding="utf-8"))

    assert bundle_dir.exists()
    assert manifest["action_id"] == "run_security_maintenance"
    assert facts_payload["host"] == "test-host"
    assert settings_payload["openai_api_key"] == ""
    assert recent_audit[0]["event_type"] == "facts.drift_detected"
    assert "openssl" in dpkg_capture["stdout"]


def test_broad_maintenance_execute_creates_checkpoint_and_audits_it(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        "hostmate.checkpoints.shutil.which",
        lambda name: f"/usr/bin/{name}" if name in {"dpkg-query", "apt-mark", "systemctl"} else None,
    )
    audit = AuditStore(tmp_path / "audit.sqlite3")
    checkpoint_manager = CheckpointManager(root_dir=tmp_path / "checkpoints", runner=StubRunner())
    service = ActionService(
        planner=MaintenancePlanner(runner=StubRunner(), require_root=False),
        audit=audit,
        mode=OperationMode.EXECUTE,
        executor=StubExecutor(),
        checkpoint_manager=checkpoint_manager,
        settings=HostMateSettings(),
    )

    result = service.execute(
        "run_security_maintenance",
        supported_facts(),
        actor="api",
        confirmed=True,
        observed_state_token="tok-1",
    )

    entries = audit.list_recent(5)
    event_types = [entry.event_type for entry in entries]
    assert "checkpoint.created" in event_types
    assert "action.execute" in event_types
    assert result["checkpoint"] is not None
    assert Path(result["checkpoint"]["directory"]).exists()


def test_rotate_journal_execute_does_not_create_checkpoint(tmp_path: Path) -> None:
    audit = AuditStore(tmp_path / "audit.sqlite3")
    checkpoint_manager = CheckpointManager(root_dir=tmp_path / "checkpoints", runner=StubRunner())
    service = ActionService(
        planner=MaintenancePlanner(runner=StubRunner(), require_root=False),
        audit=audit,
        mode=OperationMode.EXECUTE,
        executor=StubExecutor(),
        checkpoint_manager=checkpoint_manager,
        settings=HostMateSettings(),
    )

    result = service.execute(
        "rotate_journal",
        supported_facts(),
        actor="api",
        confirmed=True,
        observed_state_token="tok-1",
    )

    event_types = [entry.event_type for entry in audit.list_recent(5)]
    assert "checkpoint.created" not in event_types
    assert result["checkpoint"] is None
