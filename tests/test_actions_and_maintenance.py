from datetime import timedelta

from hostmate import maintenance as maintenance_module
from hostmate.actions import ActionPolicyError, ActionService
from hostmate.audit import AuditStore
from hostmate.checkpoints import CheckpointManager
from hostmate.maintenance import MaintenancePlanner
from hostmate.models import (
    ControlLevel,
    DistroInfo,
    FactObservation,
    FactSnapshot,
    HostSurfaceDetection,
    HostMateSettings,
    MaintenanceProfile,
    OperationMode,
    PackageState,
    PendingPackageUpdate,
    utc_now,
)
from hostmate.shell import ShellRunner


class FakeRunner(ShellRunner):
    def __init__(self, *, pgrep_stdout: str = "", pgrep_ok: bool = True) -> None:
        self.commands: list[list[str]] = []
        self.pgrep_stdout = pgrep_stdout
        self.pgrep_ok = pgrep_ok

    def run(self, command: list[str], timeout: int = 300):  # type: ignore[override]
        self.commands.append(command)
        from hostmate.models import CommandResult

        stdout = ""
        ok = True
        returncode = 0
        if command[:2] == ["pgrep", "-fa"]:
            stdout = self.pgrep_stdout
            ok = self.pgrep_ok
            returncode = 0 if self.pgrep_ok else 1
        return CommandResult(ok=ok, command=command, returncode=returncode, stdout=stdout, stderr="", duration_ms=1)


class FakePrivilegedExecutor:
    provides_privileged_execution = True

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def execute(self, action_id: str, actor: str = "ui"):
        self.calls.append((action_id, actor))
        runner = FakeRunner()
        planner = MaintenancePlanner(runner=runner, require_root=False)
        return planner.journal_cleanup()


def supported_facts() -> FactSnapshot:
    return FactSnapshot(
        host="test-host",
        distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
        supported_for_execute=True,
        observation=FactObservation(state_token="tok-1"),
    )


def unsupported_facts() -> FactSnapshot:
    return FactSnapshot(
        host="test-host",
        distro=DistroInfo(id="fedora", version_id="42", pretty_name="Fedora", supported=False, family="unknown"),
        supported_for_execute=False,
        observation=FactObservation(state_token="tok-unsupported"),
    )


def facts_with_surfaces(*surfaces: HostSurfaceDetection) -> FactSnapshot:
    return supported_facts().model_copy(update={"detected_surfaces": list(surfaces)})


def facts_with_updates(*updates: PendingPackageUpdate, pending_updates: int | None = None) -> FactSnapshot:
    return supported_facts().model_copy(
        update={
            "package_state": PackageState(
                pending_updates=pending_updates if pending_updates is not None else len(updates),
                package_manager="apt-get",
                upgradable_packages=list(updates),
            )
        }
    )


def pending_update(package: str, *, source_channel: str = "noble-updates") -> PendingPackageUpdate:
    return PendingPackageUpdate(
        package=package,
        current_version="1.0",
        candidate_version="1.1",
        architecture="amd64",
        source_channel=source_channel,
        summary=f"{package} 1.0 -> 1.1",
    )


def test_execution_blocked_on_unsupported_distro(tmp_path) -> None:
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    try:
        service.execute("run_security_maintenance", unsupported_facts())
    except ActionPolicyError:
        pass
    else:
        raise AssertionError("Expected ActionPolicyError")


def test_full_maintenance_uses_exact_chain() -> None:
    runner = FakeRunner()
    planner = MaintenancePlanner(runner=runner, require_root=False)
    preview = planner.full_maintenance_commands()
    assert "apt-get update && apt-get upgrade -y && apt-get autoremove -y && apt-get autoclean -y" in preview[0].command[2]
    report = planner.full_maintenance()
    assert report.profile == MaintenanceProfile.FULL_MAINTENANCE
    chain = next(command for command in runner.commands if command[:2] == ["/bin/sh", "-lc"])
    assert chain[:2] == ["/bin/sh", "-lc"]
    assert "apt-get update && apt-get upgrade -y && apt-get autoremove -y && apt-get autoclean -y" in chain[2]


def test_package_metadata_refresh_only_runs_apt_update() -> None:
    runner = FakeRunner()
    planner = MaintenancePlanner(runner=runner, require_root=False)
    preview = planner.package_metadata_refresh_commands()
    assert [planned.command for planned in preview] == [["apt-get", "update"]]
    report = planner.package_metadata_refresh()
    assert report.profile == MaintenanceProfile.PACKAGE_METADATA_REFRESH
    assert runner.commands[-1] == ["apt-get", "update"]
    assert report.package_summary == "Package metadata refreshed without package installation."


def test_execute_security_maintenance_records_audit(tmp_path) -> None:
    runner = FakeRunner()
    service = ActionService(
        planner=MaintenancePlanner(runner=runner, require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
        checkpoint_manager=CheckpointManager(root_dir=tmp_path / "checkpoints", runner=FakeRunner()),
        settings=HostMateSettings(),
    )
    service.execute("run_security_maintenance", supported_facts(), confirmed=True)
    entries = service.audit.list_recent(5)
    assert entries[0].action_id == "run_security_maintenance"
    assert any(entry.event_type == "checkpoint.created" for entry in entries)


def test_preview_returns_commands_without_execution(tmp_path) -> None:
    runner = FakeRunner()
    service = ActionService(
        planner=MaintenancePlanner(runner=runner, require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.PROPOSE,
    )
    preview = service.preview("run_security_maintenance", supported_facts())
    assert preview.action_id == "run_security_maintenance"
    assert preview.planned_commands
    assert all(command[0] == "pgrep" for command in runner.commands)
    assert "Current mode is not EXECUTE." in preview.execution_blocked_reasons


def test_request_records_audit_without_execution(tmp_path) -> None:
    runner = FakeRunner()
    service = ActionService(
        planner=MaintenancePlanner(runner=runner, require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.PROPOSE,
    )
    preview = service.request("rotate_journal", supported_facts(), observed_state_token="tok-1")
    latest = service.audit.latest()
    assert preview.action_id == "rotate_journal"
    assert latest is not None
    assert latest.event_type == "action.requested"
    assert latest.payload["submitted_state_token"] == "tok-1"
    assert all(command[0] == "pgrep" for command in runner.commands)


def test_dangerous_action_requires_confirmation(tmp_path) -> None:
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    try:
        service.execute("run_full_maintenance", supported_facts(), confirmed=False)
    except ActionPolicyError as exc:
        assert "require explicit confirmation" in str(exc)
    else:
        raise AssertionError("Expected ActionPolicyError")


def test_preflight_ignores_unattended_upgrade_shutdown_wrapper(monkeypatch) -> None:
    monkeypatch.setattr(maintenance_module.shutil, "which", lambda name: "/usr/bin/pgrep")
    runner = FakeRunner(
        pgrep_stdout=(
            "861 /usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal\n"
        )
    )
    planner = MaintenancePlanner(runner=runner, require_root=False)
    preflight = planner.preflight()
    assert preflight.ok
    assert preflight.reasons == []


def test_preflight_blocks_true_apt_process(monkeypatch) -> None:
    monkeypatch.setattr(maintenance_module.shutil, "which", lambda name: "/usr/bin/pgrep")
    runner = FakeRunner(pgrep_stdout="123 /usr/bin/apt-get update\n")
    planner = MaintenancePlanner(runner=runner, require_root=False)
    preflight = planner.preflight()
    assert not preflight.ok
    assert "Another apt/dpkg maintenance process is already running." in preflight.reasons


def test_preflight_blocks_non_root_when_required(monkeypatch) -> None:
    monkeypatch.setattr(maintenance_module.os, "name", "posix", raising=False)
    monkeypatch.setattr(maintenance_module.os, "geteuid", lambda: 1000, raising=False)
    planner = MaintenancePlanner(runner=FakeRunner())
    preflight = planner.preflight()
    assert not preflight.ok
    assert "not running as root" in preflight.reasons[0]


def test_preview_drops_root_block_when_privileged_executor_present(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(maintenance_module.os, "name", "posix", raising=False)
    monkeypatch.setattr(maintenance_module.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(maintenance_module.shutil, "which", lambda name: None)
    planner = MaintenancePlanner(runner=FakeRunner())
    service = ActionService(
        planner=planner,
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
        executor=FakePrivilegedExecutor(),
    )
    preview = service.preview("run_full_maintenance", supported_facts())
    assert preview.can_execute is True
    assert all("not running as root" not in reason for reason in preview.execution_blocked_reasons)


def test_execute_uses_privileged_executor_when_present(tmp_path) -> None:
    executor = FakePrivilegedExecutor()
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner()),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
        executor=executor,
    )
    result = service.execute("rotate_journal", supported_facts(), actor="api", confirmed=True, observed_state_token="tok-1")
    assert executor.calls == [("rotate_journal", "api")]
    assert result["cleanup_summary"] == "Journal rotation and vacuum completed."
    assert service.audit.list_recent()[0].action_id == "rotate_journal"


def test_preview_warns_on_recent_drift(tmp_path) -> None:
    facts = supported_facts().model_copy(
        update={
            "observation": FactObservation(
                state_token="tok-2",
                previous_state_token="tok-1",
                changed_since_last_observation=True,
                change_reasons=["Pending update count changed since HostMate last observed it."],
            )
        }
    )
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview("run_security_maintenance", facts)
    assert preview.stale_state_warning is not None
    assert "HostMate detected actionable system drift" in preview.stale_state_warning
    assert preview.state_change_reasons == ["Pending update count changed since HostMate last observed it."]


def test_execute_rejects_stale_facts(tmp_path) -> None:
    stale = supported_facts().model_copy(
        update={
            "collected_at": utc_now() - timedelta(minutes=10),
            "observation": FactObservation(state_token="tok-1", max_safe_age_seconds=300),
        }
    )
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    try:
        service.execute("rotate_journal", stale, confirmed=True, observed_state_token="tok-1")
    except ActionPolicyError as exc:
        assert "safe execution window" in str(exc)
    else:
        raise AssertionError("Expected ActionPolicyError")


def test_execute_rejects_drifted_approval_token(tmp_path) -> None:
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    try:
        service.execute("rotate_journal", supported_facts(), confirmed=True, observed_state_token="stale-token")
    except ActionPolicyError as exc:
        assert "changed after this action was reviewed" in str(exc)
    else:
        raise AssertionError("Expected ActionPolicyError")


def test_preview_warns_when_adjacent_stack_surfaces_exist(tmp_path) -> None:
    docker = HostSurfaceDetection(surface_id="docker", title="Docker Engine", category="containers", present=True, active=True)
    nginx = HostSurfaceDetection(surface_id="nginx", title="nginx", category="edge", present=True, active=True)
    caddy = HostSurfaceDetection(surface_id="caddy", title="Caddy", category="edge", present=True, active=False)
    apache = HostSurfaceDetection(surface_id="apache", title="Apache HTTP Server", category="edge", present=True, active=False)
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview("run_security_maintenance", facts_with_surfaces(docker, nginx, caddy, apache))
    assert preview.can_execute is True
    assert any("Adjacent host surfaces detected" in note for note in preview.notes)
    assert any("Docker Engine" in note for note in preview.notes)
    assert any("nginx" in note for note in preview.notes)
    assert any("Caddy" in note for note in preview.notes)
    assert any("Apache HTTP Server" in note for note in preview.notes)


def test_preview_warns_when_external_control_planes_exist(tmp_path) -> None:
    external = HostSurfaceDetection(
        surface_id="external_control_planes",
        title="External control/admin tools",
        category="control-plane",
        present=True,
        active=True,
    )
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview("run_security_maintenance", facts_with_surfaces(external))
    assert preview.can_execute is True
    assert any("Adjacent host surfaces detected" in note for note in preview.notes)
    assert any("External control/admin tools" in note for note in preview.notes)


def test_preview_blocks_broad_package_maintenance_when_vpn_is_active(tmp_path) -> None:
    vpn = HostSurfaceDetection(surface_id="vpn", title="VPN services", category="network", present=True, active=True)
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview("run_full_maintenance", facts_with_surfaces(vpn))
    assert preview.can_execute is False
    assert any("VPN-related services are present" in reason for reason in preview.execution_blocked_reasons)


def test_hardcore_control_level_does_not_bypass_vpn_blocker(tmp_path) -> None:
    vpn = HostSurfaceDetection(surface_id="vpn", title="VPN services", category="network", present=True, active=True)
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
        settings=HostMateSettings(control_level=ControlLevel.HARDCORE),
    )
    preview = service.preview("run_full_maintenance", facts_with_surfaces(vpn))

    assert preview.can_execute is False
    assert any("VPN-related services are present" in reason for reason in preview.execution_blocked_reasons)


def test_execute_blocks_broad_package_maintenance_when_vpn_is_active(tmp_path) -> None:
    vpn = HostSurfaceDetection(surface_id="vpn", title="VPN services", category="network", present=True, active=True)
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    try:
        service.execute("run_security_maintenance", facts_with_surfaces(vpn), confirmed=True, observed_state_token="tok-1")
    except ActionPolicyError as exc:
        assert "VPN-related services are present" in str(exc)
    else:
        raise AssertionError("Expected ActionPolicyError")
    latest = service.audit.latest()
    assert latest is not None
    assert latest.event_type == "action.blocked"
    assert latest.action_id == "run_security_maintenance"
    assert latest.payload["error"] == (
        "Active VPN-related services are present. Broad package maintenance is blocked until HostMate has an explicitly scoped VPN-aware maintenance path."
    )
    assert latest.payload["submitted_state_token"] == "tok-1"


def test_preview_blocks_broad_package_maintenance_for_access_critical_update(tmp_path) -> None:
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview("run_security_maintenance", facts_with_updates(pending_update("openssh-server")))
    assert preview.can_execute is False
    assert any("manual-review items" in reason for reason in preview.execution_blocked_reasons)
    assert any("openssh-server" in note for note in preview.notes)


def test_preview_blocks_broad_package_maintenance_for_adjacent_update(tmp_path) -> None:
    vpn = HostSurfaceDetection(surface_id="vpn", title="VPN services", category="network", present=True, active=False)
    facts = facts_with_surfaces(vpn).model_copy(
        update={
            "package_state": PackageState(
                pending_updates=1,
                package_manager="apt-get",
                upgradable_packages=[pending_update("openvpn")],
            )
        }
    )
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview("run_full_maintenance", facts)
    assert preview.can_execute is False
    assert any("manual-review items" in reason for reason in preview.execution_blocked_reasons)
    assert any("surfaces: vpn" in note for note in preview.notes)


def test_preview_blocks_broad_package_maintenance_for_external_control_plane_update(tmp_path) -> None:
    external = HostSurfaceDetection(
        surface_id="external_control_planes",
        title="External control/admin tools",
        category="control-plane",
        present=True,
        active=False,
    )
    facts = facts_with_surfaces(external).model_copy(
        update={
            "package_state": PackageState(
                pending_updates=1,
                package_manager="apt-get",
                upgradable_packages=[pending_update("cockpit")],
            )
        }
    )
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview("run_full_maintenance", facts)
    assert preview.can_execute is False
    assert any("manual-review items" in reason for reason in preview.execution_blocked_reasons)
    assert any("surfaces: external_control_planes" in note for note in preview.notes)


def test_preview_blocks_broad_package_maintenance_for_reverse_proxy_update(tmp_path) -> None:
    caddy = HostSurfaceDetection(surface_id="caddy", title="Caddy", category="edge", present=True, active=True)
    apache = HostSurfaceDetection(surface_id="apache", title="Apache HTTP Server", category="edge", present=True, active=True)
    facts = facts_with_surfaces(caddy, apache).model_copy(
        update={
            "package_state": PackageState(
                pending_updates=2,
                package_manager="apt-get",
                upgradable_packages=[pending_update("caddy"), pending_update("apache2-bin")],
            )
        }
    )
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview("run_full_maintenance", facts)
    assert preview.can_execute is False
    assert any("manual-review items" in reason for reason in preview.execution_blocked_reasons)
    assert any("surfaces: caddy" in note for note in preview.notes)
    assert any("surfaces: apache" in note for note in preview.notes)


def test_preview_blocks_broad_package_maintenance_when_package_detail_is_incomplete(tmp_path) -> None:
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview("run_security_maintenance", facts_with_updates(pending_update("curl"), pending_updates=2))
    assert preview.can_execute is False
    assert any("detail is incomplete" in reason for reason in preview.execution_blocked_reasons)


def test_preview_blocks_broad_package_maintenance_for_non_stable_source_channel(tmp_path) -> None:
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview(
        "run_security_maintenance",
        facts_with_updates(pending_update("curl", source_channel="noble-proposed")),
    )

    assert preview.can_execute is False
    assert any("manual-review items" in reason for reason in preview.execution_blocked_reasons)
    assert any("source: noble-proposed" in note for note in preview.notes)


def test_preview_allows_broad_package_maintenance_for_ordinary_detailed_updates(tmp_path) -> None:
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview("run_security_maintenance", facts_with_updates(pending_update("ubuntu-pro-client")))
    assert preview.can_execute is True
    assert not any("manual-review items" in reason for reason in preview.execution_blocked_reasons)


def test_rotate_journal_is_not_blocked_by_vpn_surface(tmp_path) -> None:
    vpn = HostSurfaceDetection(surface_id="vpn", title="VPN services", category="network", present=True, active=True)
    service = ActionService(
        planner=MaintenancePlanner(runner=FakeRunner(), require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview("rotate_journal", facts_with_surfaces(vpn))
    assert preview.can_execute is True


def test_package_metadata_refresh_is_not_blocked_by_vpn_surface(tmp_path) -> None:
    vpn = HostSurfaceDetection(surface_id="vpn", title="VPN services", category="network", present=True, active=True)
    runner = FakeRunner()
    service = ActionService(
        planner=MaintenancePlanner(runner=runner, require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview("refresh_package_metadata", facts_with_surfaces(vpn))
    assert preview.can_execute is True
    assert [planned.command for planned in preview.planned_commands] == [["apt-get", "update"]]
    assert any("Scoped maintenance path" in note for note in preview.notes)


def test_package_metadata_refresh_is_not_blocked_by_manual_review_updates(tmp_path) -> None:
    runner = FakeRunner()
    service = ActionService(
        planner=MaintenancePlanner(runner=runner, require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    preview = service.preview("refresh_package_metadata", facts_with_updates(pending_update("openssh-server")))
    assert preview.can_execute is True
    assert [planned.command for planned in preview.planned_commands] == [["apt-get", "update"]]


def test_execute_package_metadata_refresh_records_audit(tmp_path) -> None:
    runner = FakeRunner()
    service = ActionService(
        planner=MaintenancePlanner(runner=runner, require_root=False),
        audit=AuditStore(tmp_path / "audit.sqlite3"),
        mode=OperationMode.EXECUTE,
    )
    result = service.execute("refresh_package_metadata", supported_facts(), confirmed=True, observed_state_token="tok-1")
    assert result["profile"] == "package-metadata-refresh"
    assert ["apt-get", "update"] in runner.commands
    assert service.audit.list_recent()[0].action_id == "refresh_package_metadata"
    assert service.audit.list_recent()[0].event_type == "action.execute"
