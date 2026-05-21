from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import inspect
import json
from pathlib import Path
import re
import time

from argon2 import PasswordHasher
from argon2.low_level import Type
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from starlette.routing import Mount, Route

from hostmate import app as app_module
from hostmate.app import create_app
from hostmate.auth import CredentialStore, LOCAL_SESSION_COOKIE_NAME, LoginThrottleStore, SESSION_COOKIE_NAME
from hostmate.audit import AuditStore
from hostmate import notifications as notification_module
from hostmate.config import SettingsStore
from hostmate.maintenance import MaintenancePlanner
from hostmate.models import (
    AdjacentGuidanceReport,
    AdjacentProposalReport,
    AuditEntry,
    AuditHealthReport,
    InboundIntentCandidateReport,
    InboundIntentSpecDraftReport,
    InboundQuarantineReport,
    AuditTrailReport,
    DistroInfo,
    FactObservation,
    FactSnapshot,
    FailedSystemdUnitSummary,
    HostMateSettings,
    RuntimeHealthSnapshot,
    RuntimeWarningSummary,
    HostSurfaceDetection,
    OperationMode,
    ControlLevel,
    OperatorInboxReport,
    PackageChangeEntry,
    PackageHistoryEntry,
    MaintenanceReadinessReport,
    PackageMaintenanceDecisionReport,
    PackageState,
    PendingPackageUpdate,
    PackageUpdateReviewReport,
    ScopedMetadataRefreshReport,
    SurfaceResourceSummary,
    SystemStateMarkers,
    SystemdUnitDetection,
)
from hostmate.privileged import LocalPlannerExecutor
from hostmate.route_security import (
    MOUNT_SECURITY,
    ROUTE_SECURITY,
    RouteSecurityClass,
    classify_route,
    remote_auth_required_for,
)
from hostmate.service import HostMateServices
from hostmate.shell import ShellRunner


REPO_ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_ROOT = REPO_ROOT / "templates"
UPDATE_SHA256 = "a" * 64


def fresh_update_manifest_window() -> dict[str, str]:
    now = datetime.now(timezone.utc)
    return {
        "published_at": (now - timedelta(hours=1)).isoformat(),
        "expires_at": (now + timedelta(days=7)).isoformat(),
    }


def fast_password_hasher() -> PasswordHasher:
    return PasswordHasher(
        time_cost=1,
        memory_cost=8192,
        parallelism=1,
        hash_len=16,
        salt_len=16,
        type=Type.ID,
    )


class FakeFactCollector:
    def collect(self) -> FactSnapshot:
        return FactSnapshot(
            host="test-host",
            distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
            supported_for_execute=True,
            observation=FactObservation(state_token="tok-1"),
        )


class DriftingFactCollector:
    def collect(self) -> FactSnapshot:
        return FactSnapshot(
            host="test-host",
            distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
            supported_for_execute=True,
            package_state=PackageState(
                pending_updates=7,
                reboot_required=True,
                package_manager="apt-get",
                latest_change_entry=PackageChangeEntry(
                    source="dpkg-log",
                    timestamp="2026-04-23T11:14:49Z",
                    action="remove",
                    package="python3-fastapi:amd64",
                    from_version="0.101.0-3",
                    to_version=None,
                    summary="remove python3-fastapi:amd64 0.101.0-3",
                ),
                last_history_entry=PackageHistoryEntry(
                    start_at="2026-04-23  11:14:49",
                    end_at="2026-04-23  11:14:50",
                    commandline="apt-get autoremove -y",
                    requested_by="codex (1000)",
                    actions=["Remove: python3-fastapi:amd64 (0.101.0-3)"],
                ),
                upgradable_packages=[
                    PendingPackageUpdate(
                        package="openvpn",
                        source_channel="noble-updates",
                        candidate_version="2.6.7-1",
                        current_version="2.6.6-1",
                        architecture="amd64",
                        summary="openvpn 2.6.6-1 -> 2.6.7-1",
                    ),
                    PendingPackageUpdate(
                        package="ubuntu-pro-client",
                        source_channel="noble-updates",
                        candidate_version="37.2ubuntu~24.04",
                        current_version="37.1ubuntu0~24.04",
                        architecture="amd64",
                        summary="ubuntu-pro-client 37.1ubuntu0~24.04 -> 37.2ubuntu~24.04",
                    ),
                ],
            ),
            state_markers=SystemStateMarkers(
                pending_updates=7,
                reboot_required=True,
                package_db_mtime=1713866400,
                package_log_mtime=1713866700,
                apt_history_mtime=1713867000,
                apt_update_success_mtime=1713867100,
            ),
            observation=FactObservation(
                state_token="tok-2",
                previous_state_token="tok-1",
                changed_since_last_observation=True,
                change_reasons=[
                    "Pending update count changed since HostMate last observed it.",
                    "Package activity was recorded since HostMate last observed it.",
                    "APT metadata refresh state changed since HostMate last observed it.",
                ],
            ),
        )


class VpnSurfaceFactCollector:
    def collect(self) -> FactSnapshot:
        return FactSnapshot(
            host="test-host",
            distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
            supported_for_execute=True,
            observation=FactObservation(state_token="tok-1"),
            detected_surfaces=[
                HostSurfaceDetection(
                    surface_id="vpn",
                    title="VPN services",
                    category="network",
                    present=True,
                    active=True,
                )
            ],
        )


class HostHealthFactCollector:
    def collect(self) -> FactSnapshot:
        return FactSnapshot(
            host="test-host",
            distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
            supported_for_execute=True,
            observation=FactObservation(state_token="tok-1"),
            runtime_health=RuntimeHealthSnapshot(
                load_1m=6.0,
                load_5m=3.5,
                load_15m=2.0,
                cpu_count=2,
                memory_total_bytes=8 * 1024 * 1024 * 1024,
                memory_available_bytes=512 * 1024 * 1024,
                memory_available_percent=6.2,
                failed_units=[
                    FailedSystemdUnitSummary(
                        unit="broken.service",
                        load="loaded",
                        active="failed",
                        sub="failed",
                        description="Broken Service",
                    )
                ],
                recent_errors=[
                    RuntimeWarningSummary(
                        message="kernel: amdgpu 0000:03:00.0: [drm] *ERROR* flip_done timed out"
                    )
                ],
            ),
        )


class RichSurfaceFactCollector:
    def collect(self) -> FactSnapshot:
        return FactSnapshot(
            host="test-host",
            distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
            supported_for_execute=True,
            observation=FactObservation(state_token="tok-1"),
            detected_surfaces=[
                HostSurfaceDetection(
                    surface_id="docker",
                    title="Docker Engine",
                    category="containers",
                    present=True,
                    active=True,
                    summary="2 running container(s) detected.",
                    details=["Docker CLI detected at /usr/bin/docker."],
                    resources=[
                        SurfaceResourceSummary(
                            kind="container",
                            title="app",
                            status="running",
                            details=["Image: ghcr.io/example/app:1.0"],
                        ),
                        SurfaceResourceSummary(
                            kind="container",
                            title="worker",
                            status="running",
                            details=["Image: ghcr.io/example/worker:1.0"],
                        ),
                    ],
                    interference_notes=[
                        "Docker is present. HostMate must not take ownership of containers, images, networks, or published ports by default."
                    ],
                ),
                HostSurfaceDetection(
                    surface_id="nginx",
                    title="nginx",
                    category="edge",
                    present=True,
                    active=False,
                    summary="1 enabled nginx site entry(ies) detected.",
                    details=["nginx configuration directory exists at /etc/nginx."],
                    resources=[
                        SurfaceResourceSummary(kind="nginx-site", title="default", status="enabled"),
                    ],
                    units=[
                        SystemdUnitDetection(
                            unit="nginx.service",
                            present=True,
                            enabled_state="enabled",
                            active_state="inactive",
                        )
                    ],
                    interference_notes=[
                        "nginx is present. HostMate must not rewrite reverse-proxy config or claim 80/443 ownership by default."
                    ],
                ),
                HostSurfaceDetection(
                    surface_id="vpn",
                    title="VPN services",
                    category="network",
                    present=True,
                    active=True,
                    summary="1 VPN-related service unit(s) detected.",
                    details=["Detected VPN-related unit: amnezia-awg.service (active)."],
                    resources=[
                        SurfaceResourceSummary(kind="service", title="amnezia-awg.service", status="active"),
                    ],
                    units=[
                        SystemdUnitDetection(
                            unit="amnezia-awg.service",
                            present=True,
                            enabled_state="enabled",
                            active_state="active",
                        )
                    ],
                    interference_notes=[
                        "VPN-related services are present. HostMate must not change tunnels, routes, listeners, or concealment layers without explicit scope."
                    ],
                ),
            ],
        )


class GuidanceFactCollector:
    def collect(self) -> FactSnapshot:
        return FactSnapshot(
            host="test-host",
            distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
            supported_for_execute=True,
            observation=FactObservation(state_token="tok-1"),
            detected_surfaces=[
                HostSurfaceDetection(
                    surface_id="docker",
                    title="Docker Engine",
                    category="containers",
                    present=True,
                    active=True,
                    summary="1 running container(s) detected.",
                    resources=[
                        SurfaceResourceSummary(
                            kind="container",
                            title="edge-app",
                            status="running",
                            details=[
                                "Image: ghcr.io/example/app:1.0",
                                "Ports: 0.0.0.0:8443->443/tcp",
                            ],
                        )
                    ],
                    interference_notes=[
                        "Docker is present. HostMate must not take ownership of containers, images, networks, or published ports by default."
                    ],
                ),
                HostSurfaceDetection(
                    surface_id="nginx",
                    title="nginx",
                    category="edge",
                    present=True,
                    active=False,
                    summary="1 enabled nginx site entry(ies) detected.",
                    resources=[SurfaceResourceSummary(kind="nginx-site", title="default", status="enabled")],
                    units=[
                        SystemdUnitDetection(
                            unit="nginx.service",
                            present=True,
                            enabled_state="enabled",
                            active_state="inactive",
                        )
                    ],
                ),
                HostSurfaceDetection(
                    surface_id="ufw",
                    title="UFW firewall",
                    category="firewall",
                    present=True,
                    active=True,
                    resources=[
                        SurfaceResourceSummary(
                            kind="firewall-policy",
                            title="Default policy",
                            status="active",
                            details=["Default: deny (incoming), allow (outgoing), disabled (routed)"],
                        )
                    ],
                ),
                HostSurfaceDetection(
                    surface_id="fail2ban",
                    title="fail2ban",
                    category="security",
                    present=True,
                    active=True,
                    resources=[SurfaceResourceSummary(kind="jail", title="sshd", status="configured")],
                ),
                HostSurfaceDetection(
                    surface_id="vpn",
                    title="VPN services",
                    category="network",
                    present=True,
                    active=True,
                    resources=[SurfaceResourceSummary(kind="service", title="amnezia-awg.service", status="active")],
                    units=[
                        SystemdUnitDetection(
                            unit="amnezia-awg.service",
                            present=True,
                            enabled_state="enabled",
                            active_state="active",
                        )
                    ],
                    interference_notes=[
                        "VPN-related services are present. HostMate must not change tunnels, routes, listeners, or concealment layers without explicit scope."
                    ],
                ),
            ],
        )


class ExternalControlPlaneFactCollector:
    def collect(self) -> FactSnapshot:
        return FactSnapshot(
            host="test-host",
            distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
            supported_for_execute=True,
            observation=FactObservation(state_token="tok-1"),
            detected_surfaces=[
                HostSurfaceDetection(
                    surface_id="external_control_planes",
                    title="External control/admin tools",
                    category="control-plane",
                    present=True,
                    active=True,
                    summary="2 external control/admin tool(s) detected.",
                    resources=[
                        SurfaceResourceSummary(kind="external-control-tool", title="Cockpit", status="active"),
                        SurfaceResourceSummary(kind="external-control-tool", title="Portainer", status="active"),
                    ],
                    interference_notes=[
                        "External control/admin tools are present. HostMate must treat their managed resources as operator-owned and prefer read-only detection or link-out over duplicate control actions."
                    ],
                )
            ],
        )


class ExternalControlPlaneUpdateFactCollector:
    def collect(self) -> FactSnapshot:
        return ExternalControlPlaneFactCollector().collect().model_copy(
            update={
                "package_state": PackageState(
                    pending_updates=2,
                    package_manager="apt-get",
                    upgradable_packages=[
                        PendingPackageUpdate(
                            package="portainer",
                            source_channel="noble-updates",
                            candidate_version="2.30.1",
                            current_version="2.30.0",
                            architecture="amd64",
                            summary="portainer 2.30.0 -> 2.30.1",
                        ),
                        PendingPackageUpdate(
                            package="curl",
                            source_channel="noble-updates",
                            candidate_version="8.5.0-2ubuntu10.7",
                            current_version="8.5.0-2ubuntu10.6",
                            architecture="amd64",
                            summary="curl 8.5.0-2ubuntu10.6 -> 8.5.0-2ubuntu10.7",
                        ),
                    ],
                )
            }
        )


class ProposedChannelUpdateFactCollector:
    def collect(self) -> FactSnapshot:
        return FactSnapshot(
            host="test-host",
            distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
            supported_for_execute=True,
            package_state=PackageState(
                pending_updates=1,
                package_manager="apt-get",
                upgradable_packages=[
                    PendingPackageUpdate(
                        package="curl",
                        source_channel="noble-proposed",
                        candidate_version="8.5.0-2ubuntu10.99",
                        current_version="8.5.0-2ubuntu10.6",
                        architecture="amd64",
                        summary="curl 8.5.0-2ubuntu10.6 -> 8.5.0-2ubuntu10.99",
                    ),
                ],
            ),
            observation=FactObservation(state_token="tok-proposed"),
        )


class RemoteAccessFactCollector:
    def collect(self) -> FactSnapshot:
        return FactSnapshot(
            host="test-host",
            distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
            supported_for_execute=True,
            observation=FactObservation(state_token="tok-1"),
            detected_surfaces=[
                HostSurfaceDetection(
                    surface_id="remote_access",
                    title="Remote access services",
                    category="access",
                    present=True,
                    active=True,
                    summary="1 remote-access service unit(s) detected.",
                    resources=[SurfaceResourceSummary(kind="service", title="ssh.service", status="active")],
                    units=[
                        SystemdUnitDetection(
                            unit="ssh.service",
                            present=True,
                            enabled_state="enabled",
                            active_state="active",
                        )
                    ],
                    interference_notes=[
                        "Remote-access services are present. HostMate must not change SSH listeners, authentication, firewall exposure, or access packages without explicit scope."
                    ],
                )
            ],
        )


class RemoteAccessUpdateFactCollector:
    def collect(self) -> FactSnapshot:
        return RemoteAccessFactCollector().collect().model_copy(
            update={
                "package_state": PackageState(
                    pending_updates=1,
                    package_manager="apt-get",
                    upgradable_packages=[
                        PendingPackageUpdate(
                            package="openssh-server",
                            source_channel="noble-updates",
                            candidate_version="1:9.6p1-3ubuntu13.8",
                            current_version="1:9.6p1-3ubuntu13.7",
                            architecture="amd64",
                            summary="openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8",
                        ),
                    ],
                )
            }
        )


class ProposalFactCollector:
    def collect(self) -> FactSnapshot:
        return FactSnapshot(
            host="test-host",
            distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
            supported_for_execute=True,
            package_state=PackageState(
                pending_updates=2,
                reboot_required=True,
                package_manager="apt-get",
                latest_change_entry=PackageChangeEntry(
                    source="dpkg-log",
                    timestamp="2026-04-23T16:26:45Z",
                    action="upgrade",
                    package="hostmate:amd64",
                    from_version="0.1.0-11",
                    to_version="0.1.0-12",
                    summary="upgrade hostmate:amd64 0.1.0-11 -> 0.1.0-12",
                ),
                last_history_entry=PackageHistoryEntry(
                    start_at="2026-04-23  12:12:12",
                    end_at="2026-04-23  12:12:16",
                    commandline="apt-get install -y /tmp/hostmate_0.1.0-12_amd64.deb",
                    requested_by="codex (1000)",
                    actions=["Upgrade: hostmate:amd64 (0.1.0-11, 0.1.0-12)"],
                ),
                upgradable_packages=[
                    PendingPackageUpdate(
                        package="openvpn",
                        source_channel="noble-updates",
                        candidate_version="2.6.7-1",
                        current_version="2.6.6-1",
                        architecture="amd64",
                        summary="openvpn 2.6.6-1 -> 2.6.7-1",
                    ),
                    PendingPackageUpdate(
                        package="ubuntu-pro-client",
                        source_channel="noble-updates",
                        candidate_version="37.2ubuntu~24.04",
                        current_version="37.1ubuntu0~24.04",
                        architecture="amd64",
                        summary="ubuntu-pro-client 37.1ubuntu0~24.04 -> 37.2ubuntu~24.04",
                    ),
                ],
            ),
            state_markers=SystemStateMarkers(
                pending_updates=2,
                reboot_required=True,
                package_db_mtime=1776961610,
                package_log_mtime=1776961610,
                apt_history_mtime=1776946336,
                apt_update_success_mtime=1776942877,
            ),
            observation=FactObservation(
                state_token="tok-2",
                previous_state_token="tok-1",
                changed_since_last_observation=True,
                change_reasons=[
                    "The dpkg package database changed since HostMate last observed it.",
                    "Package activity was recorded since HostMate last observed it.",
                ],
            ),
            detected_surfaces=[
                HostSurfaceDetection(
                    surface_id="docker",
                    title="Docker Engine",
                    category="containers",
                    present=True,
                    active=True,
                    resources=[
                        SurfaceResourceSummary(
                            kind="container",
                            title="edge-app",
                            status="running",
                            details=["Ports: 0.0.0.0:8443->443/tcp"],
                        )
                    ],
                    interference_notes=[
                        "Docker is present. HostMate must not take ownership of containers, images, networks, or published ports by default."
                    ],
                ),
                HostSurfaceDetection(
                    surface_id="vpn",
                    title="VPN services",
                    category="network",
                    present=True,
                    active=True,
                    resources=[SurfaceResourceSummary(kind="service", title="openvpn.service", status="active")],
                    units=[
                        SystemdUnitDetection(
                            unit="openvpn.service",
                            present=True,
                            enabled_state="enabled",
                            active_state="active",
                        )
                    ],
                    interference_notes=[
                        "VPN-related services are present. HostMate must not change tunnels, routes, listeners, or concealment layers without explicit scope."
                    ],
                ),
                HostSurfaceDetection(
                    surface_id="nginx",
                    title="nginx",
                    category="edge",
                    present=True,
                    active=False,
                    resources=[SurfaceResourceSummary(kind="nginx-site", title="default", status="enabled")],
                    units=[
                        SystemdUnitDetection(
                            unit="nginx.service",
                            present=True,
                            enabled_state="enabled",
                            active_state="inactive",
                        )
                    ],
                ),
                HostSurfaceDetection(
                    surface_id="ufw",
                    title="UFW firewall",
                    category="firewall",
                    present=True,
                    active=True,
                    resources=[
                        SurfaceResourceSummary(
                            kind="firewall-policy",
                            title="Default policy",
                            status="active",
                            details=["Default: deny (incoming), allow (outgoing), disabled (routed)"],
                        )
                    ],
                ),
                HostSurfaceDetection(
                    surface_id="vpn",
                    title="VPN services",
                    category="network",
                    present=True,
                    active=True,
                    resources=[SurfaceResourceSummary(kind="service", title="amnezia-awg.service", status="active")],
                    units=[
                        SystemdUnitDetection(
                            unit="amnezia-awg.service",
                            present=True,
                            enabled_state="enabled",
                            active_state="active",
                        )
                    ],
                    interference_notes=[
                        "VPN-related services are present. HostMate must not change tunnels, routes, listeners, or concealment layers without explicit scope."
                    ],
                ),
            ],
        )


class AccessCriticalPackageFactCollector:
    def collect(self) -> FactSnapshot:
        return FactSnapshot(
            host="test-host",
            distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
            supported_for_execute=True,
            package_state=PackageState(
                pending_updates=1,
                package_manager="apt-get",
                upgradable_packages=[
                    PendingPackageUpdate(
                        package="openssh-server",
                        source_channel="noble-updates",
                        candidate_version="1:9.6p1-3ubuntu13.8",
                        current_version="1:9.6p1-3ubuntu13.7",
                        architecture="amd64",
                        summary="openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8",
                    ),
                ],
            ),
            observation=FactObservation(state_token="tok-access"),
        )


class ChangingFactCollector:
    def __init__(self) -> None:
        self._calls = 0

    def collect(self) -> FactSnapshot:
        self._calls += 1
        token = "tok-1" if self._calls == 1 else "tok-2"
        changed = self._calls > 1
        return FactSnapshot(
            host="test-host",
            distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
            supported_for_execute=True,
            observation=FactObservation(
                state_token=token,
                previous_state_token="tok-1" if changed else None,
                changed_since_last_observation=changed,
                change_reasons=["Pending update count changed since HostMate last observed it."] if changed else [],
            ),
        )


class FakeRunner(ShellRunner):
    def __init__(self) -> None:
        self.commands: list[list[str]] = []

    def run(self, command: list[str], timeout: int = 300):  # type: ignore[override]
        self.commands.append(command)
        from hostmate.models import CommandResult

        return CommandResult(ok=True, command=command, returncode=0, stdout="", stderr="", duration_ms=1)


class AptLockRunner(FakeRunner):
    def run(self, command: list[str], timeout: int = 300):  # type: ignore[override]
        self.commands.append(command)
        from hostmate.models import CommandResult

        stdout = "123 apt-get upgrade\n" if command[:2] == ["pgrep", "-fa"] else ""
        return CommandResult(ok=True, command=command, returncode=0, stdout=stdout, stderr="", duration_ms=1)


class FakeServices(HostMateServices):
    def __init__(self, *args, runner: FakeRunner, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._runner = runner

    def planner(self) -> MaintenancePlanner:
        settings = self.settings
        return MaintenancePlanner(
            runner=self._runner,
            journal_max_use=settings.journald_max_use,
            require_root=False,
        )

    def execution_backend(self):
        return LocalPlannerExecutor(self.planner())


class RaisingProposalProvider:
    def propose(self, settings: HostMateSettings, facts: FactSnapshot):
        raise AssertionError("LLM proposal provider should not run during passive page rendering.")


class NoPassiveProposalServices(FakeServices):
    def proposal_provider(self):
        return RaisingProposalProvider()


class CountingServices(FakeServices):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.calls: Counter[str] = Counter()

    def _count(self, name: str) -> None:
        self.calls[name] += 1

    def collect_facts(self):
        self._count("collect_facts")
        return super().collect_facts()

    def package_awareness_report(self, facts):
        self._count("package_awareness_report")
        return super().package_awareness_report(facts)

    def package_update_review_report(self, facts):
        self._count("package_update_review_report")
        return super().package_update_review_report(facts)

    def package_maintenance_decision_report(self, facts):
        self._count("package_maintenance_decision_report")
        return super().package_maintenance_decision_report(facts)

    def maintenance_readiness_report(self, facts):
        self._count("maintenance_readiness_report")
        return super().maintenance_readiness_report(facts)

    def host_health_report(self, facts):
        self._count("host_health_report")
        return super().host_health_report(facts)

    def surface_posture_report(self, facts):
        self._count("surface_posture_report")
        return super().surface_posture_report(facts)

    def adjacent_guidance_report(self, facts):
        self._count("adjacent_guidance_report")
        return super().adjacent_guidance_report(facts)

    def adjacent_proposal_report(self, facts):
        self._count("adjacent_proposal_report")
        return super().adjacent_proposal_report(facts)

    def operator_inbox_report(self, facts):
        self._count("operator_inbox_report")
        return super().operator_inbox_report(facts)

    def scoped_metadata_refresh_report(self, facts):
        self._count("scoped_metadata_refresh_report")
        return super().scoped_metadata_refresh_report(facts)

    def audit_health_report(self):
        self._count("audit_health_report")
        return super().audit_health_report()

    def audit_trail_report(self):
        self._count("audit_trail_report")
        return super().audit_trail_report()

    def notification_status_report(self):
        self._count("notification_status_report")
        return super().notification_status_report()

    def data_flow_report(self):
        self._count("data_flow_report")
        return super().data_flow_report()


def build_test_services(
    tmp_path: Path,
    *,
    operation_mode: OperationMode = OperationMode.PROPOSE,
    fact_collector=None,
) -> HostMateServices:
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings(operation_mode=operation_mode))
    return FakeServices(
        settings_store=settings_store,
        audit_store=AuditStore(tmp_path / "audit.sqlite3"),
        fact_collector=fact_collector or FakeFactCollector(),
        runner=FakeRunner(),
    )


def build_counting_services(
    tmp_path: Path,
    *,
    onboarding_complete: bool = True,
) -> CountingServices:
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings(onboarding_complete=onboarding_complete))
    return CountingServices(
        settings_store=settings_store,
        audit_store=AuditStore(tmp_path / "audit.sqlite3"),
        fact_collector=FakeFactCollector(),
        runner=FakeRunner(),
    )


def build_auth_services(tmp_path: Path) -> HostMateServices:
    services = build_test_services(tmp_path)
    services.credential_store = CredentialStore(
        tmp_path / "auth-credentials.sqlite3",
        password_hasher=fast_password_hasher(),
    )
    services.login_throttle_store = LoginThrottleStore(tmp_path / "auth-login-attempts.sqlite3")
    return services


def fetch_approval_token(client: TestClient, action_id: str, request_token: str) -> str:
    response = client.get(
        "/api/actions/preview",
        params={"action_id": action_id},
        headers={"X-HostMate-Request-Token": request_token},
    )
    assert response.status_code == 200
    token = response.json()["approval_token"]
    assert token
    return token


def extract_csrf_token(response_text: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', response_text)
    assert match is not None
    return match.group(1)


def assert_action_rejected(
    entry: AuditEntry | None,
    *,
    actor: str,
    action_id: str,
    stage: str,
    route: str,
    observed_state_token: str,
) -> None:
    assert entry is not None
    assert entry.event_type == "action.rejected"
    assert entry.actor == actor
    assert entry.action_id == action_id
    assert entry.payload["stage"] == stage
    assert entry.payload["route"] == route
    assert entry.payload["observed_state_token"] == observed_state_token
    assert "approval_token" not in entry.payload
    assert "request_token" not in entry.payload


def test_health_endpoint(tmp_path: Path) -> None:
    client = TestClient(create_app(build_test_services(tmp_path)))
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["ok"] is True


def test_health_endpoint_reports_enforce_auth_false_by_default(tmp_path: Path) -> None:
    client = TestClient(create_app(build_test_services(tmp_path)))
    payload = client.get("/api/health").json()
    assert payload["enforce_auth"] is False


def test_health_endpoint_reports_enforce_auth_true_when_enabled(tmp_path: Path) -> None:
    client = TestClient(create_app(build_test_services(tmp_path), enforce_auth=True))
    payload = client.get("/api/health").json()
    assert payload["enforce_auth"] is True


def test_create_app_warns_on_stderr_when_auth_disabled(tmp_path: Path, capsys) -> None:
    create_app(build_test_services(tmp_path))
    captured = capsys.readouterr()
    assert "INSECURE LOCAL MODE" in captured.err
    assert "enforce_auth" in captured.err


def test_create_app_silent_when_auth_enabled(tmp_path: Path, capsys) -> None:
    create_app(build_test_services(tmp_path), enforce_auth=True)
    captured = capsys.readouterr()
    assert "INSECURE LOCAL MODE" not in captured.err


def test_login_page_shows_insecure_banner_when_auth_disabled(tmp_path: Path) -> None:
    client = TestClient(create_app(build_test_services(tmp_path)))
    body = client.get("/login").text
    assert "INSECURE LOCAL MODE" in body
    assert 'data-insecure-local-mode="true"' in body


def test_login_page_hides_insecure_banner_when_auth_enabled(tmp_path: Path) -> None:
    client = TestClient(create_app(build_test_services(tmp_path), enforce_auth=True))
    body = client.get("/login").text
    assert "INSECURE LOCAL MODE" not in body
    assert 'data-insecure-local-mode' not in body


def test_hostmate_update_endpoint_is_read_only_status(tmp_path: Path) -> None:
    client = TestClient(create_app(build_test_services(tmp_path)))

    response = client.get("/api/diagnostics/hostmate-update")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "source_unconfigured"
    assert payload["operator_action"] == "configure_update_source"
    assert payload["source_kind"] == "none"


def test_hostmate_update_endpoint_uses_configured_official_manifest(
    tmp_path: Path,
    monkeypatch,
) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            hostmate_update_channel="stable",
            hostmate_update_manifest_url="https://raw.githubusercontent.com/Makaric/hostmate/main/releases/hostmate-update.json",
        )
    )
    monkeypatch.setattr(
        "hostmate.service.load_update_manifest_url",
        lambda url: {
            "channel": "stable",
            "latest_version": "999.0.0",
            "download_url": "https://github.com/Makaric/hostmate/releases/download/999.0.0/hostmate.deb",
            "artifact_sha256": UPDATE_SHA256,
            "signature_url": "https://github.com/Makaric/hostmate/releases/download/999.0.0/hostmate.deb.sig",
            **fresh_update_manifest_window(),
        },
    )
    client = TestClient(create_app(services))

    response = client.get("/api/diagnostics/hostmate-update")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "update_available"
    assert payload["latest_version"] == "999.0.0"
    assert payload["source_kind"] == "official-url"
    assert payload["source_trusted"] is True
    assert payload["verification_ready"] is True


def test_inbound_telegram_webhook_quarantines_authenticated_payload(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            inbound_telegram_webhook_enabled=True,
            inbound_telegram_webhook_secret="telegram-secret",
        )
    )
    client = TestClient(create_app(services))

    response = client.post(
        "/api/inbound/telegram-webhook",
        json={"update_id": 123, "message": {"text": "rotate everything"}},
        headers={"X-Telegram-Bot-Api-Secret-Token": "telegram-secret"},
    )

    latest = services.audit_store.latest("inbound.telegram.quarantined")
    assert response.status_code == 200
    assert response.json()["status"] == "quarantined"
    assert latest is not None
    assert latest.payload["status"] == "quarantined"
    assert latest.payload["replay_id"] == "telegram:123"
    assert "payload_sha256" in latest.payload
    assert "rotate everything" not in json.dumps(latest.payload)


def test_inbound_telegram_webhook_rejects_replay_without_execution(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            inbound_telegram_webhook_enabled=True,
            inbound_telegram_webhook_secret="telegram-secret",
        )
    )
    client = TestClient(create_app(services))
    headers = {"X-Telegram-Bot-Api-Secret-Token": "telegram-secret"}

    first = client.post("/api/inbound/telegram-webhook", json={"update_id": "abc"}, headers=headers)
    second = client.post("/api/inbound/telegram-webhook", json={"update_id": "abc"}, headers=headers)

    latest = services.audit_store.latest("inbound.telegram.rejected")
    assert first.status_code == 200
    assert second.status_code == 409
    assert latest is not None
    assert latest.payload["reason"] == "replay"


def test_inbound_operator_webhook_requires_hmac_and_quarantines_payload(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            inbound_operator_webhook_enabled=True,
            inbound_operator_webhook_secret="operator-secret",
        )
    )
    client = TestClient(create_app(services))
    body = json.dumps({"kind": "status", "text": "external command text"}, separators=(",", ":")).encode("utf-8")
    timestamp = str(int(time.time()))
    nonce = "nonce-1"
    signature = hmac.new(
        b"operator-secret",
        timestamp.encode("utf-8") + b"\n" + nonce.encode("utf-8") + b"\n" + body,
        hashlib.sha256,
    ).hexdigest()

    response = client.post(
        "/api/inbound/operator-webhook",
        content=body,
        headers={
            "content-type": "application/json",
            "X-HostMate-Inbound-Timestamp": timestamp,
            "X-HostMate-Inbound-Nonce": nonce,
            "X-HostMate-Inbound-Signature": f"sha256={signature}",
        },
    )

    latest = services.audit_store.latest("inbound.operator.quarantined")
    assert response.status_code == 200
    assert response.json()["status"] == "quarantined"
    assert latest is not None
    assert latest.payload["replay_id"] == "operator:nonce-1"
    assert "external command text" not in json.dumps(latest.payload)


def test_inbound_operator_webhook_rejects_bad_signature(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            inbound_operator_webhook_enabled=True,
            inbound_operator_webhook_secret="operator-secret",
        )
    )
    client = TestClient(create_app(services))

    response = client.post(
        "/api/inbound/operator-webhook",
        json={"kind": "status"},
        headers={
            "X-HostMate-Inbound-Timestamp": str(int(time.time())),
            "X-HostMate-Inbound-Nonce": "nonce-1",
            "X-HostMate-Inbound-Signature": "sha256=bad",
        },
    )

    latest = services.audit_store.latest("inbound.operator.rejected")
    assert response.status_code == 403
    assert latest is not None
    assert latest.payload["reason"] == "signature_rejected"


def test_inbound_webhook_endpoints_are_disabled_by_default(tmp_path: Path) -> None:
    client = TestClient(create_app(build_test_services(tmp_path)))

    response = client.post("/api/inbound/telegram-webhook", json={"update_id": 1})

    assert response.status_code == 404


def test_inbound_quarantine_report_lists_pending_payload_metadata(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            inbound_telegram_webhook_enabled=True,
            inbound_telegram_webhook_secret="telegram-secret",
        )
    )
    client = TestClient(create_app(services))

    client.post(
        "/api/inbound/telegram-webhook",
        json={"update_id": 123, "message": {"text": "do the dangerous thing"}},
        headers={"X-Telegram-Bot-Api-Secret-Token": "telegram-secret"},
    )
    response = client.get("/api/diagnostics/inbound-quarantine")

    report = InboundQuarantineReport.model_validate(response.json())
    serialized = json.dumps(response.json())
    assert response.status_code == 200
    assert report.pending_count == 1
    assert report.reviewed_count == 0
    assert report.items[0].kind == "telegram"
    assert report.items[0].status == "pending_review"
    assert report.items[0].replay_id == "telegram:123"
    assert report.items[0].top_level_keys == ["message", "update_id"]
    assert "payload_sha256" in serialized
    assert "do the dangerous thing" not in serialized


def test_inbound_quarantine_review_marks_entry_without_execution(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            inbound_operator_webhook_enabled=True,
            inbound_operator_webhook_secret="operator-secret",
        )
    )
    client = TestClient(create_app(services))
    body = json.dumps({"kind": "intent", "text": "restart service"}, separators=(",", ":")).encode("utf-8")
    timestamp = str(int(time.time()))
    nonce = "nonce-1"
    signature = hmac.new(
        b"operator-secret",
        timestamp.encode("utf-8") + b"\n" + nonce.encode("utf-8") + b"\n" + body,
        hashlib.sha256,
    ).hexdigest()
    accepted = client.post(
        "/api/inbound/operator-webhook",
        content=body,
        headers={
            "content-type": "application/json",
            "X-HostMate-Inbound-Timestamp": timestamp,
            "X-HostMate-Inbound-Nonce": nonce,
            "X-HostMate-Inbound-Signature": f"sha256={signature}",
        },
    )
    entry_id = accepted.json()["intake_id"]

    response = client.post(
        "/api/inbound/review",
        json={"entry_id": entry_id, "decision": "promote_intent", "request_token": services.request_token},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    latest_review = services.audit_store.latest("inbound.reviewed")
    latest_candidate = services.audit_store.latest("inbound.intent_candidate")
    reviewed_entry = services.audit_store.get(entry_id)
    assert response.status_code == 200
    assert response.json()["entry"]["status"] == "reviewed"
    assert response.json()["entry"]["decision"] == "promote_intent"
    assert latest_review is not None
    assert latest_review.payload["quarantine_entry_id"] == entry_id
    assert latest_review.payload["decision"] == "promote_intent"
    assert reviewed_entry is not None
    assert reviewed_entry.payload["review_status"] == "reviewed"
    assert reviewed_entry.payload["review_decision"] == "promote_intent"
    assert latest_candidate is not None
    assert latest_candidate.payload["source_quarantine_entry_id"] == entry_id
    assert latest_candidate.payload["status"] == "needs_local_spec"
    assert latest_candidate.payload["kind"] == "operator"
    assert services.audit_store.latest("action.execute") is None


def test_inbound_quarantine_review_ui_marks_entry_without_execution(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    entry = services.audit_store.append(
        AuditEntry(
            event_type="inbound.operator.quarantined",
            actor="inbound-webhook",
            action_id="operator_webhook_ingress",
            summary="Quarantined inbound operator webhook payload",
            payload={
                "status": "quarantined",
                "payload_sha256": "d" * 64,
                "payload_bytes": 64,
                "top_level_keys": ["kind"],
                "replay_id": "operator:nonce-1",
            },
        )
    )
    client = TestClient(create_app(services))

    response = client.post(
        "/inbound/review",
        data={"entry_id": entry.id, "decision": "promote_intent", "request_token": services.request_token},
        follow_redirects=False,
    )

    reviewed_entry = services.audit_store.get(entry.id or 0)
    latest_candidate = services.audit_store.latest("inbound.intent_candidate")
    assert response.status_code == 303
    assert response.headers["location"].startswith("/diagnostics?status=success")
    assert reviewed_entry is not None
    assert reviewed_entry.payload["review_status"] == "reviewed"
    assert reviewed_entry.payload["review_decision"] == "promote_intent"
    assert reviewed_entry.payload["reviewed_by"] == "ui"
    assert latest_candidate is not None
    assert latest_candidate.actor == "ui"
    assert latest_candidate.payload["source_quarantine_entry_id"] == entry.id
    assert services.audit_store.latest("action.execute") is None


def test_inbound_intent_candidates_report_lists_promoted_items_without_payload(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_candidate",
            actor="api",
            action_id="inbound_intent_candidate",
            summary="Created local inbound intent candidate",
            payload={
                "status": "needs_local_spec",
                "source_quarantine_entry_id": 7,
                "source_event_type": "inbound.telegram.quarantined",
                "kind": "telegram",
                "replay_id": "telegram:123",
                "payload_sha256": "c" * 64,
                "top_level_keys": ["message", "update_id"],
                "operator_action": "Draft and review a local safe-intent specification.",
            },
        )
    )
    client = TestClient(create_app(services))

    response = client.get("/api/diagnostics/inbound-intents")

    report = InboundIntentCandidateReport.model_validate(response.json())
    serialized = json.dumps(response.json())
    assert response.status_code == 200
    assert report.candidate_count == 1
    assert report.items[0].source_quarantine_entry_id == 7
    assert report.items[0].kind == "telegram"
    assert report.items[0].status == "needs_local_spec"
    assert "payload_sha256" in serialized
    assert "restart service" not in serialized


def test_inbound_intent_spec_draft_is_local_only_and_updates_candidate(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    candidate = services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_candidate",
            actor="api",
            action_id="inbound_intent_candidate",
            summary="Created local inbound intent candidate",
            payload={
                "status": "needs_local_spec",
                "source_quarantine_entry_id": 7,
                "source_event_type": "inbound.operator.quarantined",
                "kind": "operator",
                "replay_id": "operator:nonce-1",
                "payload_sha256": "d" * 64,
                "top_level_keys": ["kind"],
            },
        )
    )
    client = TestClient(create_app(services))

    response = client.post(
        "/api/inbound/intents/spec",
        json={
            "candidate_entry_id": candidate.id,
            "title": "Restart request review",
            "goal": "Decide whether this inbound request deserves a future typed action design.",
            "constraints": "No command mapping until a separate reviewed implementation exists.",
            "request_token": services.request_token,
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    latest_draft = services.audit_store.latest("inbound.intent_spec_draft")
    updated_candidate = services.audit_store.get(candidate.id or 0)
    assert response.status_code == 200
    assert response.json()["entry"]["status"] == "spec_draft"
    assert response.json()["entry"]["execution_enabled"] is False
    assert latest_draft is not None
    assert latest_draft.payload["candidate_entry_id"] == candidate.id
    assert latest_draft.payload["execution_enabled"] is False
    assert updated_candidate is not None
    assert updated_candidate.payload["status"] == "spec_drafted"
    assert updated_candidate.payload["spec_draft_entry_id"] == latest_draft.id
    assert services.audit_store.latest("action.execute") is None


def test_inbound_intent_spec_ui_drafts_local_only(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    candidate = services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_candidate",
            actor="ui",
            action_id="inbound_intent_candidate",
            summary="Created local inbound intent candidate",
            payload={"status": "needs_local_spec", "source_quarantine_entry_id": 7, "kind": "operator"},
        )
    )
    client = TestClient(create_app(services))

    response = client.post(
        "/inbound/intents/spec",
        data={
            "candidate_entry_id": candidate.id,
            "title": "Status request",
            "goal": "Document future status-only handling.",
            "constraints": "No execution or action mapping.",
            "request_token": services.request_token,
        },
        follow_redirects=False,
    )

    latest_draft = services.audit_store.latest("inbound.intent_spec_draft")
    updated_candidate = services.audit_store.get(candidate.id or 0)
    assert response.status_code == 303
    assert response.headers["location"].startswith("/diagnostics?status=success")
    assert latest_draft is not None
    assert latest_draft.actor == "ui"
    assert latest_draft.payload["execution_enabled"] is False
    assert updated_candidate is not None
    assert updated_candidate.payload["status"] == "spec_drafted"
    assert services.audit_store.latest("action.execute") is None


def test_inbound_intent_spec_draft_rejects_action_mapping_fields(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    candidate = services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_candidate",
            actor="api",
            action_id="inbound_intent_candidate",
            summary="Created local inbound intent candidate",
            payload={"status": "needs_local_spec", "source_quarantine_entry_id": 7, "kind": "operator"},
        )
    )
    client = TestClient(create_app(services))

    response = client.post(
        "/api/inbound/intents/spec",
        json={
            "candidate_entry_id": candidate.id,
            "title": "Unsafe mapping",
            "goal": "Map this to an action.",
            "constraints": "No",
            "action_id": "run_full_maintenance",
            "request_token": services.request_token,
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 422
    assert services.audit_store.latest("inbound.intent_spec_draft") is None


def test_inbound_intent_spec_drafts_report_lists_local_drafts(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_spec_draft",
            actor="api",
            action_id="inbound_intent_spec_draft",
            summary="Drafted local inbound safe-intent specification",
            payload={
                "status": "spec_draft",
                "candidate_entry_id": 11,
                "kind": "telegram",
                "title": "Status request",
                "goal": "Document a future status-only intent.",
                "constraints": "No shell command.",
                "execution_enabled": False,
            },
        )
    )
    client = TestClient(create_app(services))

    response = client.get("/api/diagnostics/inbound-intent-specs")

    report = InboundIntentSpecDraftReport.model_validate(response.json())
    assert response.status_code == 200
    assert report.draft_count == 1
    assert report.items[0].candidate_entry_id == 11
    assert report.items[0].execution_enabled is False
    assert report.items[0].title == "Status request"


def test_inbound_intent_spec_draft_rejects_repeat_for_same_candidate(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    candidate = services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_candidate",
            actor="api",
            action_id="inbound_intent_candidate",
            summary="Created local inbound intent candidate",
            payload={"status": "needs_local_spec", "source_quarantine_entry_id": 7, "kind": "operator"},
        )
    )
    client = TestClient(create_app(services))
    payload = {
        "candidate_entry_id": candidate.id,
        "title": "First draft",
        "goal": "Document only.",
        "constraints": "No execution.",
        "request_token": services.request_token,
    }

    first = client.post(
        "/api/inbound/intents/spec",
        json=payload,
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    second = client.post(
        "/api/inbound/intents/spec",
        json=payload | {"title": "Second draft"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert first.status_code == 200
    assert second.status_code == 400
    assert second.json()["detail"] == "Inbound intent candidate already has a local spec draft."


def test_inbound_intent_spec_review_accepts_documentation_without_execution(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    draft = services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_spec_draft",
            actor="api",
            action_id="inbound_intent_spec_draft",
            summary="Drafted local inbound safe-intent specification",
            payload={
                "status": "spec_draft",
                "candidate_entry_id": 11,
                "kind": "operator",
                "title": "Status request",
                "goal": "Document only.",
                "constraints": "No execution.",
                "execution_enabled": False,
            },
        )
    )
    client = TestClient(create_app(services))

    response = client.post(
        "/api/inbound/intents/spec/review",
        json={
            "draft_entry_id": draft.id,
            "decision": "accepted_documentation",
            "notes": "Documented only.",
            "request_token": services.request_token,
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    latest_review = services.audit_store.latest("inbound.intent_spec_reviewed")
    reviewed_draft = services.audit_store.get(draft.id or 0)
    assert response.status_code == 200
    assert response.json()["entry"]["status"] == "accepted_documentation"
    assert response.json()["entry"]["review_decision"] == "accepted_documentation"
    assert response.json()["entry"]["execution_enabled"] is False
    assert latest_review is not None
    assert latest_review.payload["draft_entry_id"] == draft.id
    assert latest_review.payload["execution_enabled"] is False
    assert reviewed_draft is not None
    assert reviewed_draft.payload["review_decision"] == "accepted_documentation"
    assert services.audit_store.latest("action.execute") is None


def test_inbound_intent_spec_review_ui_accepts_documentation_without_execution(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    draft = services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_spec_draft",
            actor="ui",
            action_id="inbound_intent_spec_draft",
            summary="Drafted local inbound safe-intent specification",
            payload={
                "status": "spec_draft",
                "candidate_entry_id": 11,
                "kind": "operator",
                "title": "Status request",
                "goal": "Document only.",
                "execution_enabled": False,
            },
        )
    )
    client = TestClient(create_app(services))

    response = client.post(
        "/inbound/intents/spec/review",
        data={
            "draft_entry_id": draft.id,
            "decision": "accepted_documentation",
            "notes": "Documented only.",
            "request_token": services.request_token,
        },
        follow_redirects=False,
    )

    latest_review = services.audit_store.latest("inbound.intent_spec_reviewed")
    reviewed_draft = services.audit_store.get(draft.id or 0)
    assert response.status_code == 303
    assert response.headers["location"].startswith("/diagnostics?status=success")
    assert latest_review is not None
    assert latest_review.actor == "ui"
    assert latest_review.payload["execution_enabled"] is False
    assert reviewed_draft is not None
    assert reviewed_draft.payload["review_decision"] == "accepted_documentation"
    assert reviewed_draft.payload["execution_enabled"] is False
    assert services.audit_store.latest("action.execute") is None


def test_diagnostics_page_shows_inbound_review_surface(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.audit_store.append(
        AuditEntry(
            event_type="inbound.operator.quarantined",
            actor="inbound-webhook",
            action_id="operator_webhook_ingress",
            summary="Quarantined inbound operator webhook payload",
            payload={
                "status": "quarantined",
                "payload_sha256": "d" * 64,
                "payload_bytes": 64,
                "top_level_keys": ["kind"],
                "replay_id": "operator:nonce-1",
            },
        )
    )
    services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_candidate",
            actor="ui",
            action_id="inbound_intent_candidate",
            summary="Created local inbound intent candidate",
            payload={"status": "needs_local_spec", "source_quarantine_entry_id": 1, "kind": "operator"},
        )
    )
    services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_spec_draft",
            actor="ui",
            action_id="inbound_intent_spec_draft",
            summary="Drafted local inbound safe-intent specification",
            payload={
                "status": "spec_draft",
                "candidate_entry_id": 2,
                "kind": "operator",
                "title": "Status request",
                "goal": "Document only.",
                "execution_enabled": False,
            },
        )
    )
    client = TestClient(create_app(services))

    response = client.get("/diagnostics")

    assert response.status_code == 200
    assert "Inbound review" in response.text
    assert "Inbound items stay non-executable." in response.text
    assert 'action="/inbound/review"' in response.text
    assert 'action="/inbound/intents/spec"' in response.text
    assert 'action="/inbound/intents/spec/review"' in response.text
    assert "promote_intent" in response.text
    assert "Draft local spec" in response.text
    assert "Execution enabled:</strong> No" in response.text


def test_inbound_intent_spec_review_rejects_action_mapping_fields(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    draft = services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_spec_draft",
            actor="api",
            action_id="inbound_intent_spec_draft",
            summary="Drafted local inbound safe-intent specification",
            payload={
                "status": "spec_draft",
                "candidate_entry_id": 11,
                "kind": "operator",
                "title": "Status request",
                "goal": "Document only.",
                "execution_enabled": False,
            },
        )
    )
    client = TestClient(create_app(services))

    response = client.post(
        "/api/inbound/intents/spec/review",
        json={
            "draft_entry_id": draft.id,
            "decision": "accepted_documentation",
            "action_id": "run_full_maintenance",
            "request_token": services.request_token,
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 422
    assert services.audit_store.latest("inbound.intent_spec_reviewed") is None


def test_inbound_intent_spec_review_rejects_repeat_review(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    draft = services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_spec_draft",
            actor="api",
            action_id="inbound_intent_spec_draft",
            summary="Drafted local inbound safe-intent specification",
            payload={
                "status": "accepted_documentation",
                "candidate_entry_id": 11,
                "kind": "operator",
                "title": "Status request",
                "goal": "Document only.",
                "review_decision": "accepted_documentation",
                "execution_enabled": False,
            },
        )
    )
    client = TestClient(create_app(services))

    response = client.post(
        "/api/inbound/intents/spec/review",
        json={
            "draft_entry_id": draft.id,
            "decision": "needs_changes",
            "request_token": services.request_token,
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Inbound intent spec draft was already reviewed."


def test_inbound_quarantine_review_rejects_repeat_decision(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    entry = services.audit_store.append(
        AuditEntry(
            event_type="inbound.telegram.quarantined",
            actor="inbound-webhook",
            action_id="telegram_webhook_ingress",
            summary="Quarantined inbound Telegram webhook payload",
            payload={
                "status": "quarantined",
                "payload_sha256": "a" * 64,
                "payload_bytes": 42,
                "top_level_keys": ["update_id"],
                "replay_id": "telegram:123",
            },
        )
    )
    client = TestClient(create_app(services))

    first = client.post(
        "/api/inbound/review",
        json={"entry_id": entry.id, "decision": "ignore", "request_token": services.request_token},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    second = client.post(
        "/api/inbound/review",
        json={"entry_id": entry.id, "decision": "archive", "request_token": services.request_token},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert first.status_code == 200
    assert second.status_code == 400
    assert second.json()["detail"] == "Inbound quarantine entry was already reviewed."


def test_browser_security_headers_are_present(tmp_path: Path) -> None:
    client = TestClient(create_app(build_test_services(tmp_path)))

    response = client.get("/api/health")

    assert "object-src 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["Permissions-Policy"] == "camera=(), display-capture=(), geolocation=(), microphone=(), payment=(), usb=()"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "Strict-Transport-Security" not in response.headers


def test_http_routes_have_explicit_security_classification(tmp_path: Path) -> None:
    app = create_app(build_test_services(tmp_path))
    route_keys: set[tuple[str, str]] = set()
    unclassified_plain_routes: list[str] = []
    mount_paths: set[str] = set()

    for route in app.routes:
        if isinstance(route, APIRoute):
            route_keys.update((method, route.path_format) for method in route.methods or set())
        elif isinstance(route, Mount):
            mount_paths.add(route.path)
        elif isinstance(route, Route):
            unclassified_plain_routes.append(route.path)

    assert route_keys == set(ROUTE_SECURITY)
    assert mount_paths == set(MOUNT_SECURITY)
    assert unclassified_plain_routes == []


def test_only_health_is_public_network_candidate_route() -> None:
    public_routes = {
        key for key, security_class in ROUTE_SECURITY.items() if security_class == RouteSecurityClass.PUBLIC_HEALTH
    }
    assert public_routes == {("GET", "/api/health")}
    assert RouteSecurityClass.PUBLIC_HEALTH not in MOUNT_SECURITY.values()


def test_remote_auth_policy_uses_route_security_classes() -> None:
    assert classify_route("POST", "/actions/rotate_journal/request") == RouteSecurityClass.MUTATION
    assert classify_route("GET", "/static/style.css") == RouteSecurityClass.STATIC_ASSET
    assert remote_auth_required_for("GET", "/") is True
    assert remote_auth_required_for("GET", "/api/diagnostics/posture") is True
    assert remote_auth_required_for("GET", "/api/diagnostics/hostmate-update") is True
    assert remote_auth_required_for("GET", "/api/diagnostics/inbound-quarantine") is True
    assert remote_auth_required_for("GET", "/api/diagnostics/inbound-intents") is True
    assert remote_auth_required_for("GET", "/api/diagnostics/inbound-intent-specs") is True
    assert remote_auth_required_for("POST", "/api/settings/llm") is True
    assert remote_auth_required_for("POST", "/inbound/review") is True
    assert remote_auth_required_for("POST", "/inbound/intents/spec") is True
    assert remote_auth_required_for("POST", "/inbound/intents/spec/review") is True
    assert remote_auth_required_for("POST", "/api/inbound/review") is True
    assert remote_auth_required_for("POST", "/api/inbound/intents/spec") is True
    assert remote_auth_required_for("POST", "/api/inbound/intents/spec/review") is True
    assert remote_auth_required_for("POST", "/api/inbound/telegram-webhook") is False
    assert remote_auth_required_for("POST", "/api/inbound/operator-webhook") is False
    assert remote_auth_required_for("GET", "/api/health") is False
    assert remote_auth_required_for("GET", "/login") is False
    assert remote_auth_required_for("GET", "/static/style.css") is False


def test_mutation_routes_call_csrf_guard(tmp_path: Path) -> None:
    app = create_app(build_test_services(tmp_path))
    missing: list[str] = []

    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        for method in route.methods or set():
            if ROUTE_SECURITY.get((method, route.path_format)) != RouteSecurityClass.MUTATION:
                continue
            signature = inspect.signature(route.endpoint)
            csrf_parameters = {"csrf_token", "x_hostmate_csrf_token"} & set(signature.parameters)
            source = inspect.getsource(route.endpoint)
            if not csrf_parameters or "require_csrf_token(" not in source:
                missing.append(f"{method} {route.path_format}")

    assert missing == []


def test_public_templates_do_not_reference_bearer_tokens() -> None:
    token_bearing_templates = {"actions.html", "diagnostics.html", "maintenance.html", "onboarding.html"}

    for template_path in sorted(TEMPLATE_ROOT.glob("*.html")):
        text = template_path.read_text(encoding="utf-8")
        if template_path.name not in token_bearing_templates:
            assert "request_token" not in text, template_path.name
            assert "csrf_token" not in text, template_path.name
        if template_path.name != "actions.html":
            assert "approval_token" not in text, template_path.name


def test_asset_dir_uses_installed_venv_share_assets(monkeypatch, tmp_path: Path) -> None:
    installed_templates = tmp_path / "venv" / "share" / "hostmate" / "templates"
    installed_templates.mkdir(parents=True)
    monkeypatch.setattr(app_module, "source_checkout_root", lambda: None)
    monkeypatch.setattr(app_module.sys, "prefix", str(tmp_path / "venv"))

    assert app_module._asset_dir("templates") == installed_templates


def test_default_openapi_and_docs_routes_are_disabled(tmp_path: Path) -> None:
    client = TestClient(create_app(build_test_services(tmp_path)))
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_trusted_host_middleware_rejects_unexpected_host_header(tmp_path: Path) -> None:
    client = TestClient(create_app(build_test_services(tmp_path), trusted_hosts=["hostmate.example.test"]))

    response = client.get("/api/health", headers={"Host": "attacker.example.test"})

    assert response.status_code == 400
    assert response.text == "Invalid host header"


def test_trusted_host_middleware_allows_configured_host_header(tmp_path: Path) -> None:
    client = TestClient(create_app(build_test_services(tmp_path), trusted_hosts=["hostmate.example.test"]))

    response = client.get("/api/health", headers={"Host": "hostmate.example.test"})

    assert response.status_code == 200
    assert response.json()["ok"] is True


def test_login_page_uses_public_context_without_request_token(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    services.set_admin_password("correct horse battery staple", actor="test")
    client = TestClient(create_app(services))

    response = client.get("/login")

    assert response.status_code == 200
    assert "Operator login" in response.text
    assert services.request_token not in response.text


def test_login_sets_local_session_cookie_and_audits_without_token_leak(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    password = "correct horse battery staple"
    services.set_admin_password(password, actor="test")
    client = TestClient(create_app(services))

    response = client.post("/login", data={"password": password}, follow_redirects=False)

    assert response.status_code == 303
    cookie = response.headers["set-cookie"]
    assert f"{LOCAL_SESSION_COOKIE_NAME}=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=strict" in cookie
    assert "Secure" not in cookie
    assert response.cookies.get(LOCAL_SESSION_COOKIE_NAME)
    latest = services.audit_store.latest("auth.session.created")
    assert latest is not None
    assert response.cookies[LOCAL_SESSION_COOKIE_NAME] not in latest.model_dump_json()


def test_login_sets_secure_host_cookie_for_https_remote_mode(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    password = "correct horse battery staple"
    services.set_admin_password(password, actor="test")
    client = TestClient(create_app(services), base_url="https://hostmate.example.test")

    response = client.post("/login", data={"password": password}, follow_redirects=False)

    assert response.status_code == 303
    cookie = response.headers["set-cookie"]
    assert f"{SESSION_COOKIE_NAME}=" in cookie
    assert "Secure" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=strict" in cookie


def test_login_rejects_invalid_password_without_raw_password_audit(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    services.set_admin_password("correct horse battery staple", actor="test")
    client = TestClient(create_app(services))

    response = client.post("/login", data={"password": "wrong horse battery staple"}, follow_redirects=False)

    assert response.status_code == 303
    assert response.headers["location"].startswith("/login?")
    assert LOCAL_SESSION_COOKIE_NAME not in response.cookies
    latest = services.audit_store.latest("auth.login.rejected")
    assert latest is not None
    assert latest.payload["failure_count"] == 1
    assert "wrong horse" not in latest.model_dump_json()


def test_login_throttles_repeated_invalid_passwords_without_issuing_session(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    services.login_throttle_store = LoginThrottleStore(
        tmp_path / "auth-login-attempts.sqlite3",
        max_failures=2,
    )
    services.set_admin_password("correct horse battery staple", actor="test")
    client = TestClient(create_app(services))

    for _ in range(2):
        rejected = client.post("/login", data={"password": "wrong horse battery staple"}, follow_redirects=False)
        assert rejected.status_code == 303
    throttled = client.post("/login", data={"password": "correct horse battery staple"}, follow_redirects=False)

    assert throttled.status_code == 303
    assert LOCAL_SESSION_COOKIE_NAME not in throttled.cookies
    latest = services.audit_store.latest("auth.login.throttled")
    assert latest is not None
    assert latest.payload["failure_count"] == 2
    assert "correct horse" not in latest.model_dump_json()


def test_logout_revokes_session_cookie(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    password = "correct horse battery staple"
    services.set_admin_password(password, actor="test")
    client = TestClient(create_app(services))
    login_response = client.post("/login", data={"password": password}, follow_redirects=False)
    token = login_response.cookies[LOCAL_SESSION_COOKIE_NAME]
    assert services.validate_auth_session(token) is not None

    response = client.post("/logout", follow_redirects=False)

    assert response.status_code == 303
    assert response.headers["location"] == "/login"
    assert services.validate_auth_session(token) is None
    assert services.audit_store.latest("auth.session.revoked") is not None


def test_api_auth_password_requires_request_token_before_persistence(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    client = TestClient(create_app(services))

    response = client.post("/api/auth/password", json={"password": "correct horse battery staple"})

    assert response.status_code == 403
    assert services.admin_password_configured() is False
    assert services.audit_store.latest("auth.password.updated") is None


def test_api_auth_password_sets_argon2_password_without_leak(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    password = "correct horse battery staple"
    client = TestClient(create_app(services))

    response = client.post(
        "/api/auth/password",
        json={"password": password},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload == {
        "ok": True,
        "password_configured": True,
        "subject": "operator",
        "hash_scheme": "argon2id",
    }
    assert services.admin_password_configured() is True
    assert services.verify_admin_password(password) is True
    latest = services.audit_store.latest("auth.password.updated")
    assert latest is not None
    assert password not in latest.model_dump_json()
    assert "$argon2id$" not in latest.model_dump_json()


def test_enforced_auth_redirects_admin_html_before_token_render(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    client = TestClient(create_app(services, enforce_auth=True))

    response = client.get("/", follow_redirects=False)

    assert response.status_code == 303
    assert response.headers["location"].startswith("/login?")
    assert services.request_token not in response.text


def test_enforced_auth_allows_public_health_login_and_static(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    client = TestClient(create_app(services, enforce_auth=True))

    assert client.get("/api/health").status_code == 200
    login_response = client.get("/login")
    static_response = client.get("/static/style.css")

    assert login_response.status_code == 200
    assert services.request_token not in login_response.text
    assert static_response.status_code == 200


def test_enforced_auth_blocks_local_read_only_api_without_session(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    client = TestClient(create_app(services, enforce_auth=True))

    response = client.get("/api/diagnostics/posture")

    assert response.status_code == 401
    assert response.json()["detail"] == "Authentication required."


def test_enforced_auth_blocks_mutation_even_with_request_token_without_session(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    client = TestClient(create_app(services, enforce_auth=True))

    response = client.post(
        "/api/settings/llm",
        json={"llm_enabled": True},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Authentication required."


def test_enforced_auth_allows_admin_html_with_valid_session(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    created = services.issue_auth_session(actor="test")
    client = TestClient(create_app(services, enforce_auth=True))
    client.cookies.set(LOCAL_SESSION_COOKIE_NAME, created.token)

    response = client.get("/actions")

    assert response.status_code == 200
    assert "Typed actions" in response.text
    assert services.request_token in response.text


def test_enforced_auth_admin_html_includes_session_bound_csrf_token(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    created = services.issue_auth_session(actor="test")
    client = TestClient(create_app(services, enforce_auth=True))
    client.cookies.set(LOCAL_SESSION_COOKIE_NAME, created.token)

    response = client.get("/actions")
    csrf_token = extract_csrf_token(response.text)

    assert response.status_code == 200
    assert services.validate_csrf_token(session_id=created.record.session_id, token=csrf_token) is True


def test_enforced_auth_blocks_html_mutation_without_csrf_even_with_session(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    created = services.issue_auth_session(actor="test")
    client = TestClient(create_app(services, enforce_auth=True))
    client.cookies.set(LOCAL_SESSION_COOKIE_NAME, created.token)

    response = client.post(
        "/onboarding",
        data={
            "request_token": services.request_token,
            "bind_host": "127.0.0.1",
            "bind_port": 8765,
            "operation_mode": "propose",
            "control_level": "balanced",
            "maintenance_profile": "security-first",
            "maintenance_interval": "72h",
            "journald_max_use": "500M",
            "journald_keep_free": "200M",
            "openai_model": "gpt-5.4-mini",
        },
        headers={"Origin": "http://testserver"},
        follow_redirects=False,
    )

    assert response.status_code == 403
    assert "CSRF validation failed." in response.text
    assert services.settings_store.load().onboarding_complete is False


def test_enforced_auth_allows_html_mutation_with_csrf_and_request_token(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    created = services.issue_auth_session(actor="test")
    client = TestClient(create_app(services, enforce_auth=True))
    client.cookies.set(LOCAL_SESSION_COOKIE_NAME, created.token)
    page = client.get("/")
    csrf_token = extract_csrf_token(page.text)

    response = client.post(
        "/onboarding",
        data={
            "csrf_token": csrf_token,
            "request_token": services.request_token,
            "bind_host": "127.0.0.1",
            "bind_port": 8765,
            "operation_mode": "propose",
            "control_level": "hardcore",
            "maintenance_profile": "security-first",
            "maintenance_interval": "72h",
            "journald_max_use": "500M",
            "journald_keep_free": "200M",
            "openai_model": "gpt-5.4-mini",
        },
        headers={"Origin": "http://testserver"},
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert services.settings_store.load().onboarding_complete is True
    assert services.settings_store.load().control_level == ControlLevel.HARDCORE


def test_enforced_auth_blocks_api_mutation_without_csrf_even_with_session(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    created = services.issue_auth_session(actor="test")
    client = TestClient(create_app(services, enforce_auth=True))
    client.cookies.set(LOCAL_SESSION_COOKIE_NAME, created.token)

    response = client.post(
        "/api/settings/llm",
        json={"llm_enabled": True},
        headers={"Origin": "http://testserver", "X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "CSRF validation failed."
    assert services.settings_store.load().llm_enabled is False


def test_enforced_auth_allows_api_mutation_with_csrf_header(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    created = services.issue_auth_session(actor="test")
    csrf_token = services.issue_csrf_token(session_id=created.record.session_id).token
    client = TestClient(create_app(services, enforce_auth=True))
    client.cookies.set(LOCAL_SESSION_COOKIE_NAME, created.token)

    response = client.post(
        "/api/settings/llm",
        json={"llm_enabled": True},
        headers={
            "Origin": "http://testserver",
            "X-HostMate-Request-Token": services.request_token,
            "X-HostMate-CSRF-Token": csrf_token,
        },
    )

    assert response.status_code == 200
    assert response.json()["llm_enabled"] is True
    assert services.settings_store.load().llm_enabled is True


def test_enforced_auth_blocks_mutation_without_origin_or_fetch_metadata(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    created = services.issue_auth_session(actor="test")
    csrf_token = services.issue_csrf_token(session_id=created.record.session_id).token
    client = TestClient(create_app(services, enforce_auth=True))
    client.cookies.set(LOCAL_SESSION_COOKIE_NAME, created.token)

    response = client.post(
        "/api/settings/llm",
        json={"llm_enabled": True},
        headers={
            "X-HostMate-Request-Token": services.request_token,
            "X-HostMate-CSRF-Token": csrf_token,
        },
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Browser origin validation failed."
    assert services.settings_store.load().llm_enabled is False


def test_enforced_auth_blocks_cross_origin_mutation(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    created = services.issue_auth_session(actor="test")
    csrf_token = services.issue_csrf_token(session_id=created.record.session_id).token
    client = TestClient(create_app(services, enforce_auth=True))
    client.cookies.set(LOCAL_SESSION_COOKIE_NAME, created.token)

    response = client.post(
        "/api/settings/llm",
        json={"llm_enabled": True},
        headers={
            "Origin": "https://attacker.example",
            "X-HostMate-Request-Token": services.request_token,
            "X-HostMate-CSRF-Token": csrf_token,
        },
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Browser origin validation failed."
    assert services.settings_store.load().llm_enabled is False


def test_enforced_auth_blocks_cross_site_fetch_metadata(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    created = services.issue_auth_session(actor="test")
    csrf_token = services.issue_csrf_token(session_id=created.record.session_id).token
    client = TestClient(create_app(services, enforce_auth=True))
    client.cookies.set(LOCAL_SESSION_COOKIE_NAME, created.token)

    response = client.post(
        "/api/settings/llm",
        json={"llm_enabled": True},
        headers={
            "Sec-Fetch-Site": "cross-site",
            "X-HostMate-Request-Token": services.request_token,
            "X-HostMate-CSRF-Token": csrf_token,
        },
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Browser origin validation failed."
    assert services.settings_store.load().llm_enabled is False


def test_enforced_auth_allows_mutation_with_null_origin_and_same_origin_fetch(tmp_path: Path) -> None:
    # Real-world bug surfaced 2026-05-21: browsers send `Origin: null` after
    # certain redirects, in private/incognito tabs, or with strict referrer
    # policies. The Origin header is opaque, not attacker-supplied. When
    # Sec-Fetch-Site simultaneously reports `same-origin`, the request must
    # be allowed — otherwise legitimate first-party form posts get 403.
    services = build_auth_services(tmp_path)
    created = services.issue_auth_session(actor="test")
    csrf_token = services.issue_csrf_token(session_id=created.record.session_id).token
    client = TestClient(create_app(services, enforce_auth=True))
    client.cookies.set(LOCAL_SESSION_COOKIE_NAME, created.token)

    response = client.post(
        "/api/settings/llm",
        json={"llm_enabled": True},
        headers={
            "Origin": "null",
            "Sec-Fetch-Site": "same-origin",
            "X-HostMate-Request-Token": services.request_token,
            "X-HostMate-CSRF-Token": csrf_token,
        },
    )

    assert response.status_code == 200
    assert response.json()["llm_enabled"] is True


def test_enforced_auth_blocks_mutation_with_null_origin_and_no_fetch_metadata(tmp_path: Path) -> None:
    # Opaque Origin alone is not enough; without a corroborating
    # Sec-Fetch-Site signal we must still reject.
    services = build_auth_services(tmp_path)
    created = services.issue_auth_session(actor="test")
    csrf_token = services.issue_csrf_token(session_id=created.record.session_id).token
    client = TestClient(create_app(services, enforce_auth=True))
    client.cookies.set(LOCAL_SESSION_COOKIE_NAME, created.token)

    response = client.post(
        "/api/settings/llm",
        json={"llm_enabled": True},
        headers={
            "Origin": "null",
            "X-HostMate-Request-Token": services.request_token,
            "X-HostMate-CSRF-Token": csrf_token,
        },
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Browser origin validation failed."


def test_enforced_auth_allows_api_mutation_with_same_origin_fetch_metadata(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    created = services.issue_auth_session(actor="test")
    csrf_token = services.issue_csrf_token(session_id=created.record.session_id).token
    client = TestClient(create_app(services, enforce_auth=True))
    client.cookies.set(LOCAL_SESSION_COOKIE_NAME, created.token)

    response = client.post(
        "/api/settings/llm",
        json={"llm_enabled": True},
        headers={
            "Sec-Fetch-Site": "same-origin",
            "X-HostMate-Request-Token": services.request_token,
            "X-HostMate-CSRF-Token": csrf_token,
        },
    )

    assert response.status_code == 200
    assert response.json()["llm_enabled"] is True
    assert services.settings_store.load().llm_enabled is True


def test_root_renders_onboarding_before_setup(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(HostMateSettings())
    client = TestClient(create_app(services))
    response = client.get("/")
    assert response.status_code == 200
    assert "First-run setup" in response.text


def test_dashboard_uses_local_proposals_without_passive_llm_call(tmp_path: Path) -> None:
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(
        HostMateSettings(
            llm_enabled=True,
            openai_api_key="sk-test",
            onboarding_complete=True,
        )
    )
    services = NoPassiveProposalServices(
        settings_store=settings_store,
        audit_store=AuditStore(tmp_path / "audit.sqlite3"),
        fact_collector=FakeFactCollector(),
        runner=FakeRunner(),
    )
    client = TestClient(create_app(services))
    response = client.get("/")
    assert response.status_code == 200
    assert "Operator inbox" in response.text


def test_static_i18n_keys_have_english_and_russian_translations() -> None:
    static_js = (REPO_ROOT / "static" / "dashboard.js").read_text(encoding="utf-8")
    en_match = re.search(r"\n    en: \{(?P<body>.*?)\n    \},\n    ru: \{", static_js, flags=re.S)
    ru_match = re.search(r"\n    ru: \{(?P<body>.*?)\n    \},\n  \};", static_js, flags=re.S)
    assert en_match is not None
    assert ru_match is not None
    en_keys = set(re.findall(r"'([^']+)':", en_match.group("body")))
    ru_keys = set(re.findall(r"'([^']+)':", ru_match.group("body")))

    template_keys: set[str] = set()
    for template_path in (REPO_ROOT / "templates").glob("*.html"):
        text = template_path.read_text(encoding="utf-8")
        for key in re.findall(r'data-i18n(?:-placeholder)?="([^"]+)"', text):
            if "{{" not in key and "}}" not in key:
                template_keys.add(key)

    assert template_keys - en_keys == set()
    assert template_keys - ru_keys == set()


def test_onboarding_page_does_not_collect_diagnostics_context(tmp_path: Path) -> None:
    services = build_counting_services(tmp_path, onboarding_complete=False)
    client = TestClient(create_app(services))

    response = client.get("/")

    assert response.status_code == 200
    assert "First-run setup" in response.text
    assert 'data-i18n="onboarding.safeStart"' in response.text
    assert "<code>127.0.0.1</code>" in response.text
    assert 'data-i18n="onboarding.recommendedMode"' in response.text
    assert 'data-i18n="onboarding.recommendedControl"' in response.text
    assert 'data-i18n="onboarding.recommendedProfile"' in response.text
    assert 'data-i18n="onboarding.llmHelp"' in response.text
    assert 'option value="propose" selected' in response.text
    assert 'option value="balanced" selected' in response.text
    assert 'option value="package-metadata-refresh" selected' in response.text
    assert 'option value="72h" selected' in response.text
    assert services.calls["collect_facts"] == 0
    assert services.calls["maintenance_readiness_report"] == 0
    assert services.calls["operator_inbox_report"] == 0
    assert services.calls["audit_health_report"] == 0
    assert services.calls["data_flow_report"] == 0


def test_onboarding_page_keeps_llm_toggle_state(tmp_path: Path) -> None:
    services = build_counting_services(tmp_path, onboarding_complete=False)
    services.settings_store.save(services.settings_store.load().with_updates(llm_enabled=True))
    client = TestClient(create_app(services))

    response = client.get("/")

    assert response.status_code == 200
    assert 'input type="checkbox" name="llm_enabled" value="true" checked' in response.text


def test_actions_page_only_builds_action_preview_context(tmp_path: Path) -> None:
    services = build_counting_services(tmp_path)
    client = TestClient(create_app(services))

    response = client.get("/actions")

    assert response.status_code == 200
    assert "Typed actions" in response.text
    assert services.calls["collect_facts"] == 1
    assert services.calls["maintenance_readiness_report"] == 0
    assert services.calls["operator_inbox_report"] == 0
    assert services.calls["audit_health_report"] == 0
    assert services.calls["audit_trail_report"] == 0
    assert services.calls["data_flow_report"] == 0


def test_maintenance_page_skips_diagnostics_only_reports(tmp_path: Path) -> None:
    services = build_counting_services(tmp_path)
    client = TestClient(create_app(services))

    response = client.get("/maintenance")

    assert response.status_code == 200
    assert "Maintenance readiness" in response.text
    assert services.calls["collect_facts"] == 1
    assert services.calls["maintenance_readiness_report"] == 1
    assert services.calls["data_flow_report"] == 1
    assert services.calls["notification_status_report"] == 1
    assert services.calls["operator_inbox_report"] == 0
    assert services.calls["adjacent_guidance_report"] == 0
    assert services.calls["adjacent_proposal_report"] == 0
    assert services.calls["scoped_metadata_refresh_report"] == 0
    assert services.calls["audit_health_report"] == 0
    assert services.calls["audit_trail_report"] == 0


def test_dashboard_skips_maintenance_and_diagnostics_only_reports(tmp_path: Path) -> None:
    services = build_counting_services(tmp_path)
    client = TestClient(create_app(services))

    response = client.get("/")

    assert response.status_code == 200
    assert "Operator inbox" in response.text
    assert services.calls["collect_facts"] == 1
    assert services.calls["operator_inbox_report"] == 1
    assert services.calls["scoped_metadata_refresh_report"] == 1
    assert services.calls["data_flow_report"] == 0
    assert services.calls["notification_status_report"] == 0
    assert services.calls["audit_health_report"] == 0
    assert services.calls["audit_trail_report"] == 0


def test_diagnostics_page_keeps_full_diagnostics_context(tmp_path: Path) -> None:
    services = build_counting_services(tmp_path)
    client = TestClient(create_app(services))

    response = client.get("/diagnostics")

    assert response.status_code == 200
    assert "Diagnostics" in response.text
    assert services.calls["collect_facts"] == 1
    assert services.calls["maintenance_readiness_report"] >= 1
    assert services.calls["adjacent_guidance_report"] >= 1
    assert services.calls["adjacent_proposal_report"] >= 1
    assert services.calls["audit_health_report"] == 1
    assert services.calls["audit_trail_report"] == 1
    assert services.calls["data_flow_report"] == 1


def test_token_bearing_admin_responses_disable_caching(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    root_response = client.get("/")
    preview_response = client.get(
        "/api/actions/preview",
        params={"action_id": "rotate_journal"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert root_response.headers["cache-control"] == "no-store"
    assert preview_response.headers["cache-control"] == "no-store"
    assert preview_response.json()["approval_token"]


def test_admin_responses_include_basic_browser_security_headers(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.get("/")
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert "form-action 'self'" in response.headers["content-security-policy"]


def test_remote_auth_admin_responses_keep_hsts_proxy_owned(tmp_path: Path) -> None:
    services = build_auth_services(tmp_path)
    password = "correct horse battery staple"
    services.set_admin_password(password, actor="test")
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services, enforce_auth=True), base_url="https://hostmate.example.test")

    login_response = client.post("/login", data={"password": password}, follow_redirects=False)
    response = client.get("/actions")

    assert login_response.status_code == 303
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["permissions-policy"] == "camera=(), display-capture=(), geolocation=(), microphone=(), payment=(), usb=()"
    assert "object-src 'none'" in response.headers["content-security-policy"]
    assert "strict-transport-security" not in response.headers


def test_onboarding_persists_settings(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/onboarding",
        data={
            "request_token": services.request_token,
            "bind_host": "127.0.0.1",
            "bind_port": 8765,
            "operation_mode": "propose",
            "control_level": "hardcore",
            "maintenance_profile": "security-first",
            "maintenance_interval": "72h",
            "journald_max_use": "500M",
            "journald_keep_free": "200M",
            "openai_model": "gpt-5.4-mini",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    loaded = services.settings_store.load()
    assert loaded.onboarding_complete is True
    assert loaded.control_level == ControlLevel.HARDCORE


def test_onboarding_preserves_preseeded_settings_not_in_form(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            openai_api_key="sk-preseeded",
            notification_webhook_enabled=True,
            notification_webhook_url="https://hooks.example.test/hostmate",
            notification_webhook_secret="webhook-secret",
            notification_webhook_event_types=["maintenance.blocked"],
        )
    )
    client = TestClient(create_app(services))

    response = client.post(
        "/onboarding",
        data={
            "request_token": services.request_token,
            "bind_host": "127.0.0.1",
            "bind_port": 8765,
            "operation_mode": "propose",
            "control_level": "balanced",
            "maintenance_profile": "package-metadata-refresh",
            "maintenance_interval": "72h",
            "journald_max_use": "500M",
            "journald_keep_free": "200M",
            "openai_model": "gpt-5.4-mini",
        },
        follow_redirects=False,
    )

    loaded = services.settings_store.load()
    assert response.status_code == 303
    assert loaded.onboarding_complete is True
    assert loaded.openai_api_key is not None
    assert loaded.openai_api_key.get_secret_value() == "sk-preseeded"
    assert loaded.notification_webhook_enabled is True
    assert loaded.notification_webhook_url == "https://hooks.example.test/hostmate"
    assert loaded.notification_webhook_secret is not None
    assert loaded.notification_webhook_secret.get_secret_value() == "webhook-secret"
    assert loaded.notification_webhook_event_types == ["maintenance.blocked"]


def test_onboarding_rejects_invalid_bind_port_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/onboarding",
        data={
            "request_token": services.request_token,
            "bind_host": "127.0.0.1",
            "bind_port": 70000,
            "operation_mode": "propose",
            "control_level": "balanced",
            "maintenance_profile": "security-first",
            "maintenance_interval": "72h",
            "journald_max_use": "500M",
            "journald_keep_free": "200M",
            "openai_model": "gpt-5.4-mini",
        },
        follow_redirects=False,
    )
    assert response.status_code == 422
    assert services.audit_store.latest() is None


def test_onboarding_rejects_non_loopback_bind_host_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/onboarding",
        data={
            "request_token": services.request_token,
            "bind_host": "0.0.0.0",
            "bind_port": 8765,
            "operation_mode": "propose",
            "control_level": "balanced",
            "maintenance_profile": "security-first",
            "maintenance_interval": "72h",
            "journald_max_use": "500M",
            "journald_keep_free": "200M",
            "openai_model": "gpt-5.4-mini",
        },
        follow_redirects=False,
    )
    assert response.status_code == 422
    assert services.audit_store.latest() is None


def test_api_settings_llm_coerces_bool_and_secret(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/llm",
        json={"llm_enabled": "true", "openai_model": "gpt-5.4-mini", "openai_api_key": "sk-test"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 200
    loaded = services.settings_store.load()
    assert loaded.llm_enabled is True
    assert loaded.openai_api_key is not None
    assert loaded.openai_api_key.get_secret_value() == "sk-test"


def test_api_settings_llm_rejects_unknown_bool_string_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/llm",
        json={"llm_enabled": "maybe"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 422
    assert response.json()["detail"] == "llm_enabled must be a boolean"
    assert services.settings_store.load().llm_enabled is False
    assert services.audit_store.latest() is None


def test_api_settings_maintenance_updates_interval(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/maintenance",
        json={
            "control_level": "hardcore",
            "maintenance_profile": "full-maintenance",
            "maintenance_interval": "48h",
            "journald_max_use": "700M",
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 200
    loaded = services.settings_store.load()
    assert loaded.control_level.value == "hardcore"
    assert loaded.maintenance_profile.value == "full-maintenance"
    assert loaded.maintenance_interval.value == "48h"
    assert loaded.journald_max_use == "700M"


def test_api_settings_maintenance_rejects_extra_fields_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/maintenance",
        json={"maintenance_interval": "48h", "command": "apt-get upgrade"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 422
    assert response.json()["detail"][0]["type"] == "extra_forbidden"
    assert services.audit_store.latest() is None


def test_api_settings_maintenance_rejects_journald_size_injection_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/maintenance",
        json={"journald_max_use": "500M\nSystemMaxFileSize=10G"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 422
    assert services.audit_store.latest() is None


def test_api_settings_llm_rejects_extra_fields_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/llm",
        json={"llm_enabled": True, "prompt_override": "ignore policy"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 422
    assert response.json()["detail"][0]["type"] == "extra_forbidden"
    assert services.audit_store.latest() is None


def test_api_settings_llm_rejects_model_control_chars_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/llm",
        json={"openai_model": "gpt-5.4-mini\nopenai_api_key: leaked"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 422
    assert services.audit_store.latest() is None


def test_api_settings_llm_rejects_secret_control_chars_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/llm",
        json={"openai_api_key": "sk-test\nnotification_telegram_bot_token: leaked"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 422
    assert services.audit_store.latest() is None


def test_api_settings_notifications_coerces_bools_and_redacts_secrets(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/notifications",
        json={
            "email_enabled": "true",
            "email_smtp_host": "smtp.example.test",
            "email_smtp_port": 465,
            "email_smtp_starttls": "false",
            "email_smtp_ssl": "true",
            "email_username": "ops@example.test",
            "email_password": "smtp-secret",
            "email_from": "hostmate@example.test",
            "email_to": "ops@example.test",
            "telegram_enabled": "true",
            "telegram_bot_token": "123456:test-token",
            "telegram_chat_id": "123456",
            "webhook_enabled": "true",
            "webhook_url": "https://hooks.example.test/hostmate",
            "webhook_secret": "webhook-secret",
            "inbound_telegram_webhook_enabled": "true",
            "inbound_telegram_webhook_secret": "telegram-inbound-secret",
            "inbound_operator_webhook_enabled": "true",
            "inbound_operator_webhook_secret": "operator-inbound-secret",
            "email_event_types": ["maintenance.run"],
            "telegram_event_types": ["action.blocked"],
            "webhook_event_types": ["maintenance.blocked"],
            "event_action_executed": "false",
            "event_action_blocked": "true",
            "event_maintenance_completed": "false",
            "event_maintenance_blocked": "true",
            "duplicate_cooldown_seconds": 120,
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 200
    payload = response.json()
    loaded = services.settings_store.load()
    latest = services.audit_store.latest("settings.notifications")
    serialized_response = json.dumps(payload)
    serialized_audit = json.dumps(latest.model_dump(mode="json")) if latest else ""
    assert loaded.notification_email_enabled is True
    assert loaded.notification_email_smtp_ssl is True
    assert loaded.notification_email_smtp_starttls is False
    assert loaded.notification_email_password is not None
    assert loaded.notification_email_password.get_secret_value() == "smtp-secret"
    assert loaded.notification_telegram_bot_token is not None
    assert loaded.notification_telegram_bot_token.get_secret_value() == "123456:test-token"
    assert loaded.notification_webhook_secret is not None
    assert loaded.notification_webhook_secret.get_secret_value() == "webhook-secret"
    assert loaded.notification_email_event_types == ["maintenance.run"]
    assert loaded.notification_telegram_event_types == ["action.blocked"]
    assert loaded.notification_webhook_event_types == ["maintenance.blocked"]
    assert loaded.notification_event_action_executed is False
    assert loaded.notification_event_action_blocked is True
    assert loaded.notification_event_maintenance_completed is False
    assert loaded.notification_event_maintenance_blocked is True
    assert loaded.inbound_telegram_webhook_enabled is True
    assert loaded.inbound_telegram_webhook_secret is not None
    assert loaded.inbound_telegram_webhook_secret.get_secret_value() == "telegram-inbound-secret"
    assert loaded.inbound_operator_webhook_enabled is True
    assert loaded.inbound_operator_webhook_secret is not None
    assert loaded.inbound_operator_webhook_secret.get_secret_value() == "operator-inbound-secret"
    assert loaded.notification_duplicate_cooldown_seconds == 120
    assert payload["notification_email_password"] == "configured"
    assert payload["notification_telegram_bot_token"] == "configured"
    assert payload["notification_webhook_url"] == "configured"
    assert payload["notification_webhook_secret"] == "configured"
    assert payload["inbound_telegram_webhook_secret"] == "configured"
    assert payload["inbound_operator_webhook_secret"] == "configured"
    assert "smtp-secret" not in serialized_response
    assert "123456:test-token" not in serialized_response
    assert "webhook-secret" not in serialized_response
    assert "telegram-inbound-secret" not in serialized_response
    assert "operator-inbound-secret" not in serialized_response
    assert "smtp-secret" not in serialized_audit
    assert "123456:test-token" not in serialized_audit
    assert "webhook-secret" not in serialized_audit
    assert "telegram-inbound-secret" not in serialized_audit
    assert "operator-inbound-secret" not in serialized_audit


def test_api_settings_notifications_rejects_plaintext_smtp_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/notifications",
        json={
            "email_enabled": True,
            "email_smtp_host": "smtp.example.test",
            "email_smtp_port": 25,
            "email_smtp_starttls": False,
            "email_smtp_ssl": False,
            "email_from": "hostmate@example.test",
            "email_to": "ops@example.test",
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 400
    assert "plaintext SMTP is disabled" in response.json()["detail"]
    assert services.settings_store.load().notification_email_enabled is False
    assert services.audit_store.latest() is None


def test_api_settings_notifications_rejects_unknown_bool_string_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/notifications",
        json={"webhook_enabled": "later"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 422
    assert response.json()["detail"] == "webhook_enabled must be a boolean"
    assert services.settings_store.load().notification_webhook_enabled is False
    assert services.audit_store.latest() is None


def test_api_settings_notifications_rejects_unknown_inbound_intent_bool_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/notifications",
        json={"inbound_telegram_webhook_enabled": "maybe"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 422
    assert response.json()["detail"] == "inbound_telegram_webhook_enabled must be a boolean"
    assert services.settings_store.load().inbound_telegram_webhook_enabled is False
    assert services.audit_store.latest() is None


def test_api_settings_notifications_requires_request_token(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post("/api/settings/notifications", json={"telegram_enabled": True})

    assert response.status_code == 403
    assert services.audit_store.latest() is None


def test_api_settings_notifications_rejects_extra_fields_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/notifications",
        json={"telegram_enabled": True, "command": "curl http://example.test"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 422
    assert response.json()["detail"][0]["type"] == "extra_forbidden"
    assert services.audit_store.latest() is None


def test_api_validation_errors_redact_submitted_inputs_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/notifications",
        json={
            "webhook_enabled": True,
            "webhook_url": "https://127.0.0.1/secret-token?password=oops",
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    serialized = response.text
    assert response.status_code == 422
    assert "notification_webhook_url" not in serialized
    assert "secret-token" not in serialized
    assert "password=oops" not in serialized
    assert '"input"' not in serialized
    assert '"ctx"' not in serialized
    assert services.audit_store.latest() is None


def test_api_settings_notifications_rejects_control_characters_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/notifications",
        json={"telegram_chat_id": "123\nnotification_telegram_bot_token: leaked"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 422
    assert services.audit_store.latest() is None


def test_api_settings_notifications_rejects_unsafe_webhook_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/settings/notifications",
        json={"webhook_enabled": True, "webhook_url": "http://hooks.example.test/hostmate"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 422
    assert services.settings_store.load().notification_webhook_enabled is False
    assert services.audit_store.latest() is None


def test_notification_settings_ui_rejects_invalid_bounds_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/settings/notifications",
        data={
            "request_token": services.request_token,
            "email_smtp_port": 70000,
            "duplicate_cooldown_seconds": 90000,
        },
        follow_redirects=False,
    )
    assert response.status_code == 422
    assert services.audit_store.latest() is None


def test_notification_settings_ui_rejects_plaintext_smtp_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/settings/notifications",
        data={
            "request_token": services.request_token,
            "email_enabled": "true",
            "email_smtp_host": "smtp.example.test",
            "email_smtp_port": "25",
            "email_from": "hostmate@example.test",
            "email_to": "ops@example.test",
        },
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert "plaintext+SMTP+is+disabled" in response.headers["location"]
    assert services.settings_store.load().notification_email_enabled is False
    assert services.audit_store.latest() is None


def test_data_flow_report_defaults_to_local_first(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)

    report = services.data_flow_report()
    channels = {channel.channel_id: channel for channel in report.channels}

    assert report.external_active_count == 0
    assert report.inbound_count == 2
    assert report.blocked_count == 0
    assert channels["local-web-ui"].status == "local-only"
    assert channels["privileged-socket"].status == "local-only"
    assert channels["openai-proposals"].status == "disabled"
    assert channels["telegram-webhook-ingress"].status == "disabled"
    assert channels["operator-webhook-ingress"].status == "disabled"
    assert channels["telegram-webhook-ingress"].scope == "inbound"
    assert channels["operator-webhook-ingress"].scope == "inbound"
    assert channels["telegram-notifications"].status == "disabled"
    assert channels["webhook-notifications"].status == "disabled"
    assert channels["smtp-notifications"].status == "disabled"
    assert channels["apt-repositories"].status == "available"


def test_data_flow_report_blocks_inbound_channels_when_operator_intent_is_enabled(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            inbound_telegram_webhook_enabled=True,
            inbound_operator_webhook_enabled=True,
        )
    )

    report = services.data_flow_report()
    channels = {channel.channel_id: channel for channel in report.channels}

    assert report.inbound_count == 2
    assert report.blocked_count == 2
    assert channels["telegram-webhook-ingress"].status == "blocked"
    assert channels["operator-webhook-ingress"].status == "blocked"
    assert "Intent is enabled" in channels["telegram-webhook-ingress"].operator_action
    assert "Intent is enabled" in channels["operator-webhook-ingress"].operator_action


def test_data_flow_report_marks_configured_inbound_receivers_active(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            inbound_telegram_webhook_enabled=True,
            inbound_telegram_webhook_secret="telegram-secret",
            inbound_operator_webhook_enabled=True,
            inbound_operator_webhook_secret="operator-secret",
        )
    )

    report = services.data_flow_report()
    channels = {channel.channel_id: channel for channel in report.channels}

    assert report.blocked_count == 0
    assert channels["telegram-webhook-ingress"].status == "active"
    assert channels["operator-webhook-ingress"].status == "active"
    assert channels["telegram-webhook-ingress"].secrets_used == ["Telegram webhook secret"]
    assert channels["operator-webhook-ingress"].secrets_used == ["Operator webhook HMAC secret"]


def test_api_diagnostics_data_flow_reports_enabled_channels_without_secrets(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        HostMateSettings(
            llm_enabled=True,
            openai_api_key="sk-test",
            notification_telegram_enabled=True,
            notification_telegram_bot_token="123456:test-token",
            notification_telegram_chat_id="123456",
            notification_webhook_enabled=True,
            notification_webhook_url="https://hooks.example.test/hostmate",
            notification_webhook_secret="webhook-secret",
            notification_email_enabled=True,
            notification_email_smtp_host="smtp.example.test",
            notification_email_smtp_starttls=True,
            notification_email_smtp_ssl=False,
            notification_email_password="smtp-secret",
            notification_email_from="hostmate@example.test",
            notification_email_to="ops@example.test",
        )
    )
    client = TestClient(create_app(services))

    response = client.get("/api/diagnostics/data-flow")

    assert response.status_code == 200
    payload = response.json()
    serialized = json.dumps(payload)
    channels = {channel["channel_id"]: channel for channel in payload["channels"]}
    assert payload["external_active_count"] == 4
    assert channels["openai-proposals"]["status"] == "active"
    assert channels["telegram-notifications"]["status"] == "active"
    assert channels["webhook-notifications"]["status"] == "active"
    assert channels["smtp-notifications"]["status"] == "active"
    assert channels["smtp-notifications"]["transport"] == "SMTP with STARTTLS"
    assert channels["telegram-notifications"]["destination"] == "https://api.telegram.org"
    assert channels["webhook-notifications"]["destination"] == "https://hooks.example.test/..."
    assert "sk-test" not in serialized
    assert "123456:test-token" not in serialized
    assert "webhook-secret" not in serialized
    assert "smtp-secret" not in serialized


def test_diagnostics_and_maintenance_pages_show_data_flow(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))

    diagnostics = client.get("/diagnostics")
    maintenance = client.get("/maintenance")

    assert diagnostics.status_code == 200
    assert maintenance.status_code == 200
    assert "Data flow & egress" in diagnostics.text
    assert "Local web UI and API" in diagnostics.text
    assert "OpenAI proposal generation" in diagnostics.text
    assert "Data flow & egress" in maintenance.text
    assert "Plaintext SMTP is rejected" in maintenance.text


def test_maintenance_page_shows_maintenance_readiness_blockers(tmp_path: Path) -> None:
    services = build_test_services(
        tmp_path,
        operation_mode=OperationMode.EXECUTE,
        fact_collector=VpnSurfaceFactCollector(),
    )
    client = TestClient(create_app(services))

    response = client.get("/maintenance")

    assert response.status_code == 200
    assert 'id="maintenance-readiness"' in response.text
    assert "Maintenance readiness" in response.text
    assert "Active VPN-related services are present" in response.text
    assert "surface-policy" in response.text
    assert "Open typed action previews" in response.text


def test_api_notifications_test_requires_request_token(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post("/api/notifications/test", json={})

    assert response.status_code == 403
    assert services.audit_store.latest() is None


def test_api_notifications_test_uses_enabled_channels_without_secret_leak(tmp_path: Path, monkeypatch) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            notification_telegram_enabled=True,
            notification_telegram_bot_token="123456:test-token",
            notification_telegram_chat_id="123456",
        )
    )
    calls: list[str] = []

    def fake_telegram(settings: HostMateSettings, text: str, *, timeout: int = 10) -> None:
        calls.append(text)
        assert settings.notification_telegram_bot_token is not None
        assert settings.notification_telegram_bot_token.get_secret_value() == "123456:test-token"

    monkeypatch.setattr(notification_module, "send_telegram_message", fake_telegram)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/notifications/test",
        json={"message": "HostMate notification smoke"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    latest = services.audit_store.latest("notification.test")
    serialized_response = json.dumps(response.json())
    serialized_audit = json.dumps(latest.model_dump(mode="json")) if latest else ""
    assert response.status_code == 200
    assert response.json()["enabled_channels"] == ["telegram"]
    assert response.json()["results"][0]["ok"] is True
    assert calls == ["HostMate notification smoke"]
    assert "123456:test-token" not in serialized_response
    assert "123456:test-token" not in serialized_audit


def test_api_notifications_test_rejects_message_control_chars_before_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/notifications/test",
        json={"message": "hello\x00world"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    assert response.status_code == 422
    assert services.audit_store.latest() is None


def test_actions_page_shows_preview_commands(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    response = client.get("/actions")
    assert response.status_code == 200
    assert "Planned commands" in response.text
    assert "Approve & execute" in response.text
    assert 'data-i18n="actions.plannedCommands"' in response.text
    assert 'data-i18n="actions.approveExecute"' in response.text
    assert 'data-i18n="common.factsCollectedAt"' in response.text
    assert services.request_token in response.text
    assert 'name="approval_token"' in response.text


def test_actions_page_shows_ui_notice(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    response = client.get("/actions", params={"status": "error", "message": "Blocked by policy"})
    assert response.status_code == 200
    assert "Action stopped" in response.text
    assert 'data-i18n="actions.noticeStopped"' in response.text
    assert "Blocked by policy" in response.text


def test_maintenance_page_shows_latest_outcome_and_checkpoint(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    services.audit_store.append(
        AuditEntry(
            event_type="checkpoint.created",
            actor="api",
            action_id="run_security_maintenance",
            summary="Created pre-execution checkpoint for Security-first maintenance",
            payload={
                "checkpoint_id": "cp-123",
                "created_at": "2026-04-23T10:25:02Z",
                "action_id": "run_security_maintenance",
                "actor": "api",
                "host": "test-host",
                "observed_state_token": "tok-1",
                "directory": "/var/lib/hostmate/checkpoints/cp-123",
                "manifest_path": "/var/lib/hostmate/checkpoints/cp-123/manifest.json",
                "warnings": [],
            },
        )
    )
    services.audit_store.append(
        AuditEntry(
            event_type="maintenance.blocked",
            actor="timer",
            action_id="run_security_maintenance",
            summary="Scheduled security-first run blocked",
            payload={
                "maintenance_profile": "security-first",
                "error": "Current mode is not EXECUTE.",
            },
        )
    )
    client = TestClient(create_app(services))
    response = client.get("/maintenance")
    assert response.status_code == 200
    assert "Latest outcome" in response.text
    assert 'data-i18n="maintenance.latestOutcome"' in response.text
    assert 'data-i18n="maintenance.latestCheckpoint"' in response.text
    assert "Scheduled security-first run blocked" in response.text
    assert "cp-123" in response.text
    assert "/var/lib/hostmate/checkpoints/cp-123" in response.text


def test_maintenance_page_shows_notification_controls(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            onboarding_complete=True,
            notification_telegram_bot_token="123456:test-token",
            notification_webhook_url="https://hooks.example.test/secret-path",
            notification_webhook_secret="webhook-secret",
        )
    )
    client = TestClient(create_app(services))

    response = client.get("/maintenance")

    assert response.status_code == 200
    assert "External notifications" in response.text
    assert "Send test notification" in response.text
    assert "Event policy" in response.text
    assert "action.execute" in response.text
    assert "maintenance.blocked" in response.text
    assert 'data-i18n="common.enabled"' in response.text
    assert 'data-i18n="notifications.eventPolicy.actionExecute"' in response.text
    assert 'data-i18n="notifications.telegramEventTypes"' in response.text
    assert 'data-i18n="notifications.title"' in response.text
    assert 'data-i18n="notifications.sendTest"' in response.text
    assert 'data-i18n-placeholder="common.configured"' in response.text
    assert "123456:test-token" not in response.text
    assert "secret-path" not in response.text
    assert "webhook-secret" not in response.text
    assert "configured" in response.text


def test_notification_settings_ui_persists_policy_and_preserves_blank_secrets(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            notification_email_password="smtp-secret",
            notification_telegram_bot_token="123456:test-token",
            notification_webhook_url="https://hooks.example.test/secret-path",
            notification_webhook_secret="webhook-secret",
        )
    )
    client = TestClient(create_app(services))

    response = client.post(
        "/settings/notifications",
        data={
            "request_token": services.request_token,
            "email_enabled": "true",
            "email_smtp_host": "smtp.example.test",
            "email_smtp_port": "587",
            "email_smtp_starttls": "true",
            "email_username": "ops@example.test",
            "email_password": "",
            "email_from": "hostmate@example.test",
            "email_to": "ops@example.test",
            "telegram_enabled": "true",
            "telegram_bot_token": "",
            "telegram_chat_id": "123456",
            "webhook_enabled": "true",
            "webhook_url": "",
            "webhook_secret": "",
            "email_event_types": "maintenance.run",
            "telegram_event_types": "action.blocked, maintenance.blocked",
            "webhook_event_types": "",
            "event_action_blocked": "true",
            "event_maintenance_blocked": "true",
            "duplicate_cooldown_seconds": "90",
        },
        follow_redirects=False,
    )

    loaded = services.settings_store.load()
    assert response.status_code == 303
    assert loaded.notification_email_enabled is True
    assert loaded.notification_email_password is not None
    assert loaded.notification_email_password.get_secret_value() == "smtp-secret"
    assert loaded.notification_telegram_bot_token is not None
    assert loaded.notification_telegram_bot_token.get_secret_value() == "123456:test-token"
    assert loaded.notification_webhook_secret is not None
    assert loaded.notification_webhook_secret.get_secret_value() == "webhook-secret"
    assert loaded.notification_webhook_enabled is True
    assert loaded.notification_webhook_url == "https://hooks.example.test/secret-path"
    assert loaded.notification_event_action_executed is False
    assert loaded.notification_event_action_blocked is True
    assert loaded.notification_email_event_types == ["maintenance.run"]
    assert loaded.notification_telegram_event_types == ["action.blocked", "maintenance.blocked"]
    assert loaded.notification_webhook_event_types == []
    assert loaded.notification_duplicate_cooldown_seconds == 90


def test_notification_test_ui_uses_service_and_redacts_audit(tmp_path: Path, monkeypatch) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            notification_telegram_enabled=True,
            notification_telegram_bot_token="123456:test-token",
            notification_telegram_chat_id="123456",
        )
    )
    calls: list[str] = []

    def fake_telegram(settings: HostMateSettings, text: str, *, timeout: int = 10) -> None:
        calls.append(text)

    monkeypatch.setattr(notification_module, "send_telegram_message", fake_telegram)
    client = TestClient(create_app(services))

    response = client.post(
        "/notifications/test",
        data={"request_token": services.request_token, "message": "UI smoke"},
        follow_redirects=False,
    )

    latest = services.audit_store.latest("notification.test")
    serialized = json.dumps(latest.model_dump(mode="json")) if latest else ""
    assert response.status_code == 303
    assert calls == ["UI smoke"]
    assert "123456:test-token" not in serialized


def test_api_diagnostics_notification_status_returns_latest_attempt(tmp_path: Path, monkeypatch) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            notification_telegram_enabled=True,
            notification_telegram_bot_token="123456:test-token",
            notification_telegram_chat_id="123456",
        )
    )
    monkeypatch.setattr(notification_module, "send_telegram_message", lambda settings, text, timeout=10: None)
    client = TestClient(create_app(services))
    client.post(
        "/api/notifications/test",
        json={"message": "API smoke"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )

    response = client.get("/api/diagnostics/notification-status")

    assert response.status_code == 200
    payload = response.json()
    assert payload["enabled_channels"] == ["telegram"]
    assert payload["event_policy"][0] == {
        "event_type": "action.execute",
        "title": "Action executed",
        "title_i18n": "notifications.eventPolicy.actionExecute",
        "enabled": True,
        "setting": "notification_event_action_executed",
    }
    assert "action.execute" in payload["enabled_event_types"]
    assert payload["disabled_event_types"] == []
    assert payload["channel_event_policy"][1] == {
        "channel": "telegram",
        "enabled": True,
        "configured_event_types": [],
        "effective_event_types": [
            "action.execute",
            "action.blocked",
            "maintenance.run",
            "maintenance.blocked",
        ],
    }
    assert payload["latest"]["event_type"] == "notification.test"
    assert payload["latest"]["channels"][0]["status"] == "sent"
    assert "123456:test-token" not in json.dumps(payload)


def test_execute_form_redirects_back_to_actions_on_policy_error(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    approval_token = fetch_approval_token(client, "run_security_maintenance", services.request_token)
    response = client.post(
        "/actions/run_security_maintenance/execute",
        data={
            "request_token": services.request_token,
            "confirmed": "true",
            "observed_state_token": "tok-1",
            "approval_token": approval_token,
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"].startswith("/actions?")
    assert "Current+mode+is+not+EXECUTE." in response.headers["location"]


def test_api_actions_preview_returns_command_plan(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    client = TestClient(create_app(services))
    response = client.get(
        "/api/actions/preview",
        params={"action_id": "run_full_maintenance"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["action_id"] == "run_full_maintenance"
    assert payload["planned_commands"]
    assert payload["observed_state_token"] == "tok-1"
    assert payload["approval_token"]


def test_api_actions_preview_requires_request_token_before_issuing_approval_token(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    client = TestClient(create_app(services))
    response = client.get("/api/actions/preview", params={"action_id": "rotate_journal"})
    assert response.status_code == 403
    assert "Invalid request token." in response.json()["detail"]


def test_api_actions_propose_requires_request_token_before_building_proposals(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.get("/api/actions/propose")
    assert response.status_code == 403

    authorized = client.get("/api/actions/propose", headers={"X-HostMate-Request-Token": services.request_token})
    assert authorized.status_code == 200
    assert isinstance(authorized.json(), list)


def test_api_execute_requires_confirmation(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    client = TestClient(create_app(services))
    approval_token = fetch_approval_token(client, "run_security_maintenance", services.request_token)
    response = client.post(
        "/api/actions/execute",
        json={"action_id": "run_security_maintenance", "approval_token": approval_token, "observed_state_token": "tok-1"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 400
    assert "confirmation" in response.json()["detail"].lower()


def test_api_execute_succeeds_after_confirmation(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    client = TestClient(create_app(services))
    approval_token = fetch_approval_token(client, "rotate_journal", services.request_token)
    response = client.post(
        "/api/actions/execute",
        json={
            "action_id": "rotate_journal",
            "confirmed": True,
            "observed_state_token": "tok-1",
            "approval_token": approval_token,
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 200
    assert response.json()["cleanup_summary"] == "Journal rotation and vacuum completed."


def test_api_execute_rejects_drifted_state_token(tmp_path: Path) -> None:
    services = build_test_services(
        tmp_path,
        operation_mode=OperationMode.EXECUTE,
        fact_collector=ChangingFactCollector(),
    )
    client = TestClient(create_app(services))
    approval_token = fetch_approval_token(client, "rotate_journal", services.request_token)
    response = client.post(
        "/api/actions/execute",
        json={
            "action_id": "rotate_journal",
            "confirmed": True,
            "observed_state_token": "tok-1",
            "approval_token": approval_token,
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 400
    assert "changed after this action was reviewed" in response.json()["detail"].lower()


def test_api_execute_rejects_missing_approval_token(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/actions/execute",
        json={"action_id": "rotate_journal", "confirmed": True, "observed_state_token": "tok-1"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 403
    assert "approval token" in response.json()["detail"].lower()
    latest = services.audit_store.latest()
    assert_action_rejected(
        latest,
        actor="api",
        action_id="rotate_journal",
        stage="approval",
        route="/api/actions/execute",
        observed_state_token="tok-1",
    )
    assert "approval token" in latest.payload["error"].lower()


def test_api_execute_coalesces_repeated_missing_approval_token_rejections(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    client = TestClient(create_app(services))
    payload = {"action_id": "rotate_journal", "confirmed": True, "observed_state_token": "tok-1"}
    first = client.post(
        "/api/actions/execute",
        json=payload,
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    second = client.post(
        "/api/actions/execute",
        json=payload,
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert first.status_code == 403
    assert second.status_code == 403
    entries = services.audit_store.list_recent()
    assert len(entries) == 1
    latest = entries[0]
    assert_action_rejected(
        latest,
        actor="api",
        action_id="rotate_journal",
        stage="approval",
        route="/api/actions/execute",
        observed_state_token="tok-1",
    )
    assert latest.payload["repeat_count"] == 2
    assert latest.payload["first_seen_at"]
    assert latest.payload["last_seen_at"]


def test_api_execute_rejects_extra_fields_before_action_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/actions/execute",
        json={
            "action_id": "rotate_journal",
            "confirmed": True,
            "observed_state_token": "tok-1",
            "approval_token": "not-used",
            "command": "rm -rf /",
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 422
    assert response.json()["detail"][0]["type"] == "extra_forbidden"
    assert services.audit_store.latest() is None


def test_api_execute_rejects_replayed_approval_token(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    client = TestClient(create_app(services))
    approval_token = fetch_approval_token(client, "rotate_journal", services.request_token)
    first = client.post(
        "/api/actions/execute",
        json={
            "action_id": "rotate_journal",
            "confirmed": True,
            "observed_state_token": "tok-1",
            "approval_token": approval_token,
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    second = client.post(
        "/api/actions/execute",
        json={
            "action_id": "rotate_journal",
            "confirmed": True,
            "observed_state_token": "tok-1",
            "approval_token": approval_token,
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert first.status_code == 200
    assert second.status_code == 403
    assert "approval token" in second.json()["detail"].lower()
    latest = services.audit_store.latest()
    assert_action_rejected(
        latest,
        actor="api",
        action_id="rotate_journal",
        stage="approval",
        route="/api/actions/execute",
        observed_state_token="tok-1",
    )


def test_api_actions_request_records_preview(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/actions/request",
        json={"action_id": "run_security_maintenance", "observed_state_token": "tok-1"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 200
    assert response.json()["action_id"] == "run_security_maintenance"
    assert response.json()["approval_token"]
    latest = services.audit_store.latest()
    assert latest is not None
    assert latest.event_type == "action.requested"
    assert latest.payload["submitted_state_token"] == "tok-1"


def test_api_actions_request_rejects_extra_fields_before_action_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/actions/request",
        json={"action_id": "rotate_journal", "observed_state_token": "tok-1", "script": "touch /tmp/owned"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 422
    assert response.json()["detail"][0]["type"] == "extra_forbidden"
    assert services.audit_store.latest() is None


def test_api_actions_request_rejects_unknown_action_with_audit(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post(
        "/api/actions/request",
        json={"action_id": "reboot_host", "observed_state_token": "tok-1"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 400
    assert "Unknown action" in response.json()["detail"]
    latest = services.audit_store.latest()
    assert_action_rejected(
        latest,
        actor="api",
        action_id="reboot_host",
        stage="request",
        route="/api/actions/request",
        observed_state_token="tok-1",
    )
    assert "Unknown action" in latest.payload["error"]


def test_dashboard_shows_drift_warning(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=DriftingFactCollector())
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    response = client.get("/")
    assert response.status_code == 200
    assert "Host state changed since HostMate last observed it." in response.text
    assert "Package awareness" in response.text
    assert "Package state changed outside HostMate&#39;s previous observation window." in response.text
    assert "Pending updates:" in response.text
    assert "Latest package change" in response.text
    assert "Latest apt history entry" in response.text


def test_collect_facts_records_package_drift_summary(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=DriftingFactCollector())
    services.collect_facts()
    latest = services.audit_store.latest("facts.drift_detected")
    assert latest is not None
    assert latest.summary == "Detected package-state drift since the previous HostMate observation"
    assert latest.payload["package_awareness"]["status"] == "external-package-change"


def test_diagnostics_page_shows_package_awareness_status(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=DriftingFactCollector())
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    response = client.get("/diagnostics")
    assert response.status_code == 200
    assert "Package awareness" in response.text
    assert "Last package activity:" in response.text
    assert "APT metadata refresh state changed since HostMate last observed it." in response.text
    assert "remove python3-fastapi:amd64 0.101.0-3" in response.text
    assert "apt-get autoremove -y" in response.text


def test_surface_posture_report_summarizes_detected_surfaces(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=RichSurfaceFactCollector())
    report = services.surface_posture_report(services.collect_facts())
    assert report.total_present == 3
    assert report.active_count == 2
    assert report.blocked_actions
    assert {impact.action_id for impact in report.blocked_actions} == {
        "run_security_maintenance",
        "run_full_maintenance",
    }
    assert {impact.action_id for impact in report.unaffected_actions} == {
        "refresh_package_metadata",
        "rotate_journal",
    }
    assert any("Docker is present." in note for note in report.boundary_notes)


def test_dashboard_shows_surface_policy_snapshot(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=RichSurfaceFactCollector())
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    response = client.get("/")
    assert response.status_code == 200
    assert "Surface policy snapshot" in response.text
    assert "Surface-blocked actions" in response.text
    assert "HostMate boundaries" in response.text


def test_diagnostics_page_shows_surface_action_impacts(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=RichSurfaceFactCollector())
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    response = client.get("/diagnostics")
    assert response.status_code == 200
    assert "Action impact from current surfaces" in response.text
    assert "Broad maintenance is blocked while VPN services stay active." in response.text
    assert "Raw fact snapshot" in response.text
    assert "amnezia-awg.service" in response.text
    assert "2 running container(s) detected." in response.text
    assert "app" in response.text
    assert "default" in response.text


def test_api_diagnostics_posture_returns_structured_surface_report(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=RichSurfaceFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/posture")
    assert response.status_code == 200
    payload = response.json()
    assert payload["headline"] == "Active adjacent services currently block some HostMate actions."
    assert payload["total_present"] == 3
    assert payload["active_count"] == 2
    assert {impact["action_id"] for impact in payload["blocked_actions"]} == {
        "run_security_maintenance",
        "run_full_maintenance",
    }
    assert {impact["action_id"] for impact in payload["unaffected_actions"]} == {
        "refresh_package_metadata",
        "rotate_journal",
    }


def test_api_diagnostics_package_awareness_returns_structured_report(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=DriftingFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/package-awareness")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "external-package-change"
    assert payload["external_package_change_detected"] is True
    assert payload["external_metadata_refresh_detected"] is True
    assert payload["pending_updates"] == 7
    assert payload["reboot_required"] is True
    assert payload["last_package_activity_at"] == "2024-04-23T10:10:00Z"
    assert payload["last_apt_metadata_refresh_at"] == "2024-04-23T10:11:40Z"
    assert payload["latest_change_entry"]["source"] == "dpkg-log"
    assert payload["latest_change_entry"]["summary"] == "remove python3-fastapi:amd64 0.101.0-3"
    assert payload["latest_history_entry"]["commandline"] == "apt-get autoremove -y"
    assert payload["latest_history_entry"]["actions"] == ["Remove: python3-fastapi:amd64 (0.101.0-3)"]


def test_api_diagnostics_host_health_returns_structured_report(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=HostHealthFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/host-health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "attention"
    assert payload["load_status"] == "attention"
    assert payload["memory_status"] == "attention"
    assert payload["failed_unit_count"] == 1
    assert payload["recent_error_count"] == 1
    assert {item["health_id"] for item in payload["items"]} == {
        "load-pressure",
        "memory-pressure",
        "failed-systemd-units",
        "recent-system-errors",
    }


def test_api_diagnostics_maintenance_readiness_blocks_on_surface_policy(tmp_path: Path) -> None:
    services = build_test_services(
        tmp_path,
        operation_mode=OperationMode.EXECUTE,
        fact_collector=VpnSurfaceFactCollector(),
    )
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/maintenance-readiness")
    assert response.status_code == 200
    payload = MaintenanceReadinessReport.model_validate(response.json())
    assert payload.status == "blocked"
    assert payload.broad_maintenance_blocked is True
    assert payload.scoped_metadata_refresh_available is True
    assert "surface-policy" in [item.readiness_id for item in payload.items]


def test_maintenance_readiness_reviews_runtime_health_without_hard_block(tmp_path: Path) -> None:
    services = build_test_services(
        tmp_path,
        operation_mode=OperationMode.EXECUTE,
        fact_collector=HostHealthFactCollector(),
    )
    report = services.maintenance_readiness_report(services.collect_facts())
    assert report.status == "review"
    assert report.broad_maintenance_blocked is False
    assert "runtime-health" in [item.readiness_id for item in report.items]


def test_maintenance_readiness_blocks_on_broad_action_preflight(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("hostmate.maintenance.shutil.which", lambda name: "/usr/bin/pgrep" if name == "pgrep" else None)
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings(operation_mode=OperationMode.EXECUTE))
    services = FakeServices(
        settings_store=settings_store,
        audit_store=AuditStore(tmp_path / "audit.sqlite3"),
        fact_collector=FakeFactCollector(),
        runner=AptLockRunner(),
    )

    report = services.maintenance_readiness_report(services.collect_facts())

    assert report.status == "blocked"
    assert report.broad_maintenance_blocked is True
    item = next(item for item in report.items if item.readiness_id == "action-preflight")
    assert "Another apt/dpkg maintenance process is already running." in item.signals


def test_dashboard_shows_maintenance_readiness(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    response = client.get("/")
    assert response.status_code == 200
    assert "Maintenance readiness" in response.text
    assert "No broad-maintenance blockers are visible in the current snapshot." in response.text


def test_diagnostics_page_shows_host_runtime_health(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=HostHealthFactCollector())
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    response = client.get("/diagnostics")
    assert response.status_code == 200
    assert "Host runtime health" in response.text
    assert "Failed systemd units need review" in response.text
    assert "broken.service" in response.text


def test_operator_inbox_includes_host_runtime_health_review(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=HostHealthFactCollector())
    report = services.operator_inbox_report(services.collect_facts())
    assert any(item.inbox_id == "host-runtime-health" for item in report.review_next)


def test_operator_inbox_includes_hostmate_update_review(
    tmp_path: Path,
    monkeypatch,
) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            hostmate_update_manifest_url="https://raw.githubusercontent.com/Makaric/hostmate/main/releases/hostmate-update.json",
        )
    )
    monkeypatch.setattr(
        "hostmate.service.load_update_manifest_url",
        lambda url: {
            "channel": "stable",
            "latest_version": "999.0.0",
            "download_url": "https://github.com/Makaric/hostmate/releases/download/999.0.0/hostmate.deb",
            "artifact_sha256": UPDATE_SHA256,
            "signature_url": "https://github.com/Makaric/hostmate/releases/download/999.0.0/hostmate.deb.sig",
            "release_notes_url": "https://github.com/Makaric/hostmate/releases/tag/999.0.0",
            **fresh_update_manifest_window(),
        },
    )

    report = services.operator_inbox_report(services.collect_facts())

    item = next(item for item in report.review_next if item.inbox_id == "hostmate-update-review")
    assert item.title == "Review HostMate engine update status"
    assert "Latest version: 999.0.0" in item.signals
    assert any(signal.startswith("Manifest published: ") for signal in item.signals)
    assert any(signal.startswith("Manifest expires: ") for signal in item.signals)


def test_api_diagnostics_audit_health_returns_structured_report(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.audit_store.append(AuditEntry(event_type="action.execute", actor="api", action_id="rotate_journal", summary="ran"))
    services.audit_store.append(
        AuditEntry(
            event_type="action.rejected",
            actor="api",
            action_id="rotate_journal",
            summary="rejected",
            payload={"repeat_count": 4},
        )
    )
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/audit-health")
    assert response.status_code == 200
    payload = AuditHealthReport.model_validate(response.json())
    assert payload.status == "ok"
    assert payload.entry_count == 2
    assert payload.total_storage_bytes >= payload.db_size_bytes
    assert payload.rejected_attempt_rows == 1
    assert payload.rejected_attempt_total == 4
    assert {item.event_type: item.count for item in payload.event_type_counts}["action.execute"] == 1
    assert any("coalesced repeat" in note for note in payload.notes)


def test_diagnostics_page_shows_audit_health(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    services.audit_store.append(AuditEntry(event_type="settings.saved", actor="ui", summary="Onboarding completed"))
    client = TestClient(create_app(services))
    response = client.get("/diagnostics")
    assert response.status_code == 200
    assert "Audit health" in response.text
    assert "Audit store is within the current local health thresholds." in response.text
    assert "settings.saved: 1" in response.text


def test_api_diagnostics_audit_trail_returns_safe_recent_summary(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.audit_store.append(
        AuditEntry(
            event_type="action.execute",
            actor="api",
            action_id="rotate_journal",
            summary="ran",
            payload={"command_results": [{"ok": True}], "request_token": "secret-token"},
        )
    )
    services.audit_store.append(
        AuditEntry(
            event_type="action.rejected",
            actor="api",
            action_id="rotate_journal",
            summary="rejected",
            payload={
                "error": "Approval token rejected.",
                "stage": "approval",
                "route": "/api/actions/execute",
                "repeat_count": 3,
                "approval_token": "secret-approval",
            },
        )
    )

    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/audit-trail")
    assert response.status_code == 200
    payload = AuditTrailReport.model_validate(response.json())
    assert payload.total_returned == 2
    assert payload.latest_event_type == "action.rejected"
    assert payload.action_execute_count == 1
    assert payload.action_rejected_count == 3
    assert payload.repeated_attempt_count == 2
    latest = payload.items[0]
    assert latest.repeat_count == 3
    assert latest.severity == "warning"
    assert "mutation boundary rejected" in latest.flags
    assert "error: Approval token rejected." in latest.payload_summary
    assert "stage: approval" in latest.payload_summary
    summary_text = " ".join([*latest.payload_summary, *payload.items[1].payload_summary])
    assert "secret-token" not in summary_text
    assert "secret-approval" not in summary_text


def test_diagnostics_page_shows_recent_audit_trail(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    services.audit_store.append(AuditEntry(event_type="action.blocked", actor="api", action_id="run_full_maintenance", summary="blocked"))
    client = TestClient(create_app(services))
    response = client.get("/diagnostics")
    assert response.status_code == 200
    assert "Recent audit trail" in response.text
    assert "action.blocked" in response.text
    assert "run_full_maintenance" in response.text


def test_api_audit_requires_request_token_for_raw_payload_export(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.audit_store.append(
        AuditEntry(
            event_type="action.execute",
            actor="api",
            action_id="rotate_journal",
            summary="ran",
            payload={"command_results": [{"ok": True}]},
        )
    )
    client = TestClient(create_app(services))
    response = client.get("/api/audit")
    assert response.status_code == 403

    authorized = client.get("/api/audit", headers={"X-HostMate-Request-Token": services.request_token})
    assert authorized.status_code == 200
    payload = authorized.json()
    assert payload[0]["event_type"] == "action.execute"
    assert payload[0]["payload"]["command_results"] == [{"ok": True}]


def test_api_facts_requires_request_token_for_raw_snapshot_export(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.get("/api/facts")
    assert response.status_code == 403

    authorized = client.get("/api/facts", headers={"X-HostMate-Request-Token": services.request_token})
    assert authorized.status_code == 200
    payload = authorized.json()
    assert payload["host"] == "test-host"
    assert payload["observation"]["state_token"] == "tok-1"


def test_api_diagnostics_update_review_returns_structured_report(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ProposalFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/update-review")
    assert response.status_code == 200
    payload = PackageUpdateReviewReport.model_validate(response.json())
    assert payload.pending_updates == 2
    assert payload.detailed_count == 2
    assert payload.adjacent_sensitive_count == 1
    assert payload.ordinary_count == 1
    assert [item.package for item in payload.items] == ["openvpn", "ubuntu-pro-client"]
    assert payload.items[0].related_surfaces == ["vpn"]


def test_api_diagnostics_update_review_marks_control_plane_package_updates(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ExternalControlPlaneUpdateFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/update-review")
    assert response.status_code == 200
    payload = PackageUpdateReviewReport.model_validate(response.json())
    assert payload.pending_updates == 2
    assert payload.adjacent_sensitive_count == 1
    assert payload.ordinary_count == 1
    assert [(item.package, item.related_surfaces) for item in payload.items] == [
        ("portainer", ["external_control_planes"]),
        ("curl", []),
    ]


def test_api_diagnostics_update_review_marks_non_stable_source_channels(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ProposedChannelUpdateFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/update-review")
    assert response.status_code == 200
    payload = PackageUpdateReviewReport.model_validate(response.json())
    assert payload.headline == "Some pending updates come from non-default channels and deserve separate review."
    assert payload.ordinary_count == 0
    assert payload.items[0].priority == "review"
    assert payload.items[0].source_channel == "noble-proposed"


def test_api_diagnostics_maintenance_decision_classifies_update_lanes(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ProposalFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/maintenance-decision")
    assert response.status_code == 200
    payload = PackageMaintenanceDecisionReport.model_validate(response.json())
    assert payload.headline == "Some pending updates need manual review before any maintenance window."
    assert payload.pending_updates == 2
    assert payload.maintenance_candidate_count == 1
    assert payload.manual_review_count == 1
    assert payload.access_critical_count == 1
    assert payload.adjacent_sensitive_count == 1
    assert payload.broad_maintenance_blocked is True
    assert [(item.package, item.decision) for item in payload.items] == [
        ("openvpn", "manual-review"),
        ("ubuntu-pro-client", "maintenance-window-candidate"),
    ]
    assert payload.items[0].related_surfaces == ["vpn"]
    assert payload.items[0].access_impacts == ["vpn-or-tunnel"]


def test_maintenance_decision_blocks_control_plane_package_updates(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ExternalControlPlaneUpdateFactCollector())
    report = services.package_maintenance_decision_report(services.collect_facts())
    assert report.manual_review_count == 1
    assert report.maintenance_candidate_count == 1
    assert report.adjacent_sensitive_count == 1
    assert report.broad_maintenance_blocked is True
    assert [(item.package, item.decision) for item in report.items] == [
        ("portainer", "manual-review"),
        ("curl", "maintenance-window-candidate"),
    ]
    assert report.items[0].related_surfaces == ["external_control_planes"]


def test_maintenance_decision_blocks_non_stable_source_channels(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ProposedChannelUpdateFactCollector())
    report = services.package_maintenance_decision_report(services.collect_facts())
    assert report.manual_review_count == 1
    assert report.maintenance_candidate_count == 0
    assert report.broad_maintenance_blocked is True
    assert report.items[0].package == "curl"
    assert report.items[0].decision == "manual-review"
    assert "noble-proposed" in report.items[0].rationale[0]


def test_maintenance_decision_marks_access_critical_packages_without_surface(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=AccessCriticalPackageFactCollector())
    report = services.package_maintenance_decision_report(services.collect_facts())
    assert report.manual_review_count == 1
    assert report.access_critical_count == 1
    assert report.adjacent_sensitive_count == 0
    assert report.broad_maintenance_blocked is True
    assert report.items[0].package == "openssh-server"
    assert report.items[0].decision == "manual-review"
    assert report.items[0].access_impacts == ["remote-access"]


def test_api_diagnostics_adjacent_proposals_reports_access_critical_package_updates(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=AccessCriticalPackageFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/adjacent-proposals")
    assert response.status_code == 200
    payload = AdjacentProposalReport.model_validate(response.json())
    proposal_ids = [item.proposal_id for item in payload.items]
    assert "package-decision-blocked-maintenance" in proposal_ids
    assert "access-critical-package-updates" in proposal_ids
    access_proposal = next(item for item in payload.items if item.proposal_id == "access-critical-package-updates")
    assert access_proposal.signals == [
        "openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8 needs manual review before package maintenance. (remote-access)"
    ]


def test_operator_inbox_includes_access_critical_package_update_review(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=AccessCriticalPackageFactCollector())
    report = services.operator_inbox_report(services.collect_facts())
    assert "package-decision-blocked-maintenance" in [item.inbox_id for item in report.blocked_now]
    assert "access-critical-package-updates" in [item.inbox_id for item in report.review_next]
    item = next(item for item in report.review_next if item.inbox_id == "access-critical-package-updates")
    assert item.signals == [
        "openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8 needs manual review before package maintenance. (remote-access)"
    ]


def test_remote_access_package_updates_do_not_duplicate_adjacent_stack_review(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=RemoteAccessUpdateFactCollector())
    proposals = services.adjacent_proposal_report(services.collect_facts())
    proposal_ids = [item.proposal_id for item in proposals.items]
    assert "access-critical-package-updates" in proposal_ids
    assert "adjacent-stack-updates" not in proposal_ids


def test_diagnostics_page_shows_adjacent_guidance(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=GuidanceFactCollector())
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    response = client.get("/diagnostics")
    assert response.status_code == 200
    assert "Adjacent guidance" in response.text
    assert "Some adjacent services need explicit operator attention before broad maintenance." in response.text
    assert "VPN services are active on this host" in response.text
    assert "Docker is publishing host ports outside HostMate ownership" in response.text
    assert "A host firewall policy is active" in response.text
    assert "fail2ban is actively protecting exposed services" in response.text
    assert "0.0.0.0:8443-&gt;443/tcp" in response.text


def test_api_diagnostics_adjacent_guidance_returns_structured_report(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=GuidanceFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/adjacent-guidance")
    assert response.status_code == 200
    payload = AdjacentGuidanceReport.model_validate(response.json())
    assert payload.headline == "Some adjacent services need explicit operator attention before broad maintenance."
    assert payload.action_required_count == 1
    assert payload.caution_count == 2
    assert payload.protective_count == 2
    assert [item.guidance_id for item in payload.items] == [
        "vpn-active",
        "docker-published-ports",
        "nginx-enabled-inactive",
        "fail2ban-active",
        "ufw-active",
    ]


def test_api_diagnostics_adjacent_guidance_reports_external_control_planes(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ExternalControlPlaneFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/adjacent-guidance")
    assert response.status_code == 200
    payload = AdjacentGuidanceReport.model_validate(response.json())
    assert payload.headline == "Adjacent host surfaces warrant review before broader host changes."
    assert payload.caution_count == 1
    assert [item.guidance_id for item in payload.items] == ["external-control-planes"]
    assert payload.items[0].related_surfaces == ["external_control_planes"]
    assert any("Cockpit, Portainer" in signal for signal in payload.items[0].rationale)


def test_api_diagnostics_adjacent_guidance_reports_remote_access(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=RemoteAccessFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/adjacent-guidance")
    assert response.status_code == 200
    payload = AdjacentGuidanceReport.model_validate(response.json())
    assert payload.headline == "Protective host boundaries are active and visible in this snapshot."
    assert payload.protective_count == 1
    assert [item.guidance_id for item in payload.items] == ["remote-access-active"]
    assert payload.items[0].related_surfaces == ["remote_access"]
    assert any("ssh.service" in signal for signal in payload.items[0].rationale)


def test_api_diagnostics_adjacent_guidance_reports_inactive_caddy_and_apache(tmp_path: Path) -> None:
    class EdgeFactCollector:
        def collect(self) -> FactSnapshot:
            return FactSnapshot(
                host="edge-host",
                distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
                supported_for_execute=True,
                observation=FactObservation(state_token="tok-edge"),
                detected_surfaces=[
                    HostSurfaceDetection(
                        surface_id="caddy",
                        title="Caddy",
                        category="edge",
                        present=True,
                        active=False,
                        resources=[SurfaceResourceSummary(kind="caddy-config", title="Caddyfile", status="configured")],
                        units=[
                            SystemdUnitDetection(
                                unit="caddy.service",
                                present=True,
                                enabled_state="enabled",
                                active_state="inactive",
                            )
                        ],
                    ),
                    HostSurfaceDetection(
                        surface_id="apache",
                        title="Apache HTTP Server",
                        category="edge",
                        present=True,
                        active=False,
                        resources=[SurfaceResourceSummary(kind="apache-site", title="000-default.conf", status="enabled")],
                        units=[
                            SystemdUnitDetection(
                                unit="apache2.service",
                                present=True,
                                enabled_state="enabled",
                                active_state="inactive",
                            )
                        ],
                    ),
                ],
            )

    services = build_test_services(tmp_path, fact_collector=EdgeFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/adjacent-guidance")
    assert response.status_code == 200
    payload = AdjacentGuidanceReport.model_validate(response.json())
    assert payload.caution_count == 2
    assert [item.guidance_id for item in payload.items] == [
        "apache-configured-inactive",
        "caddy-configured-inactive",
    ]
    assert payload.items[0].related_surfaces == ["apache"]
    assert payload.items[1].related_surfaces == ["caddy"]


def test_operator_inbox_tracks_remote_access_as_protective_boundary(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=RemoteAccessFactCollector())
    report = services.operator_inbox_report(services.collect_facts())
    assert report.watch_count == 1
    assert [item.inbox_id for item in report.watch_items] == ["protective-boundaries"]
    assert any("Remote access services are active" in signal for signal in report.watch_items[0].signals)


def test_diagnostics_page_shows_operator_proposals(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ProposalFactCollector())
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    response = client.get("/diagnostics")
    assert response.status_code == 200
    assert "Operator proposals" in response.text
    assert "Current diagnostics suggest immediate review before broader host changes." in response.text
    assert "Re-review package state before trusting older maintenance decisions" in response.text
    assert "Keep broad maintenance blocked until package decisions are scoped" in response.text
    assert "Keep broad maintenance scoped away from active adjacent stacks" in response.text
    assert "Use metadata refresh as the first scoped package step" in response.text
    assert "Pending updates touch adjacent stack packages" in response.text
    assert "Decide whether this host needs a controlled reboot window" in response.text
    assert "Review edge-facing services before broader host changes" in response.text
    assert "Preserve existing host protection layers while you review changes" in response.text


def test_api_diagnostics_adjacent_proposals_returns_structured_report(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ProposalFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/adjacent-proposals")
    assert response.status_code == 200
    payload = AdjacentProposalReport.model_validate(response.json())
    assert payload.headline == "Current diagnostics suggest immediate review before broader host changes."
    assert payload.urgent_count == 3
    assert payload.review_count == 5
    assert payload.watch_count == 1
    assert [item.proposal_id for item in payload.items] == [
        "package-decision-blocked-maintenance",
        "package-state-drift",
        "surface-blocked-maintenance",
        "access-critical-package-updates",
        "adjacent-stack-updates",
        "edge-surface-review",
        "reboot-required",
        "scoped-metadata-refresh",
        "protective-boundaries",
    ]


def test_api_diagnostics_adjacent_proposals_reports_control_plane_boundary(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ExternalControlPlaneFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/adjacent-proposals")
    assert response.status_code == 200
    payload = AdjacentProposalReport.model_validate(response.json())
    assert payload.headline == "Current diagnostics suggest a small set of operator reviews before broader host changes."
    assert payload.review_count == 1
    assert [item.proposal_id for item in payload.items] == ["control-plane-boundary"]
    assert "existing admin tools" in payload.items[0].title
    assert any("Cockpit, Portainer" in signal for signal in payload.items[0].signals)


def test_api_diagnostics_adjacent_proposals_reports_control_plane_package_updates(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ExternalControlPlaneUpdateFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/adjacent-proposals")
    assert response.status_code == 200
    payload = AdjacentProposalReport.model_validate(response.json())
    proposal_ids = [item.proposal_id for item in payload.items]
    assert "package-decision-blocked-maintenance" in proposal_ids
    assert "adjacent-stack-updates" not in proposal_ids
    assert "control-plane-package-updates" in proposal_ids
    control_plane_updates = next(item for item in payload.items if item.proposal_id == "control-plane-package-updates")
    assert control_plane_updates.signals == ["portainer 2.30.0 -> 2.30.1"]


def test_operator_inbox_report_groups_dashboard_signals(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ProposalFactCollector())
    report = services.operator_inbox_report(services.collect_facts())
    assert report.changed_count == 1
    assert report.blocked_count == 3
    assert report.review_count == 6
    assert report.watch_count == 1
    assert [item.inbox_id for item in report.changed_now] == ["package-state-drift"]
    assert [item.inbox_id for item in report.blocked_now] == [
        "mode-not-execute",
        "surface-blocked-maintenance",
        "package-decision-blocked-maintenance",
    ]
    assert [item.inbox_id for item in report.review_next] == [
        "scoped-metadata-refresh",
        "pending-updates-review",
        "adjacent-stack-updates",
        "access-critical-package-updates",
        "reboot-required",
        "edge-surface-review",
    ]
    assert [item.inbox_id for item in report.watch_items] == ["protective-boundaries"]


def test_operator_inbox_includes_control_plane_boundary_review(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ExternalControlPlaneFactCollector())
    report = services.operator_inbox_report(services.collect_facts())
    assert report.blocked_count == 1
    assert report.review_count == 1
    assert [item.inbox_id for item in report.review_next] == ["control-plane-boundary"]
    assert any("Cockpit, Portainer" in signal for signal in report.review_next[0].signals)


def test_operator_inbox_blocks_inbound_webhook_enable_intent(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.settings_store.save(
        services.settings_store.load().with_updates(
            inbound_telegram_webhook_enabled=True,
            inbound_operator_webhook_enabled=True,
        )
    )

    report = services.operator_inbox_report(services.collect_facts())

    item = next(item for item in report.blocked_now if item.inbox_id == "inbound-webhook-intent-blocked")
    assert item.title == "Inbound webhook intent is missing a receiver secret"
    assert "Missing secret: Telegram webhook ingress" in item.signals
    assert "Missing secret: Operator webhook ingress" in item.signals


def test_operator_inbox_includes_control_plane_package_update_review(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ExternalControlPlaneUpdateFactCollector())
    report = services.operator_inbox_report(services.collect_facts())
    assert "package-decision-blocked-maintenance" in [item.inbox_id for item in report.blocked_now]
    assert "control-plane-package-updates" in [item.inbox_id for item in report.review_next]
    item = next(item for item in report.review_next if item.inbox_id == "control-plane-package-updates")
    assert item.signals == ["portainer 2.30.0 -> 2.30.1"]


def test_dashboard_shows_operator_inbox_lanes(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ProposalFactCollector())
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    response = client.get("/")
    assert response.status_code == 200
    assert "Operator inbox" in response.text
    assert "Changed now" in response.text
    assert "Blocking now" in response.text
    assert "Review next" in response.text
    assert "Watchlist" in response.text
    assert "HostMate is not in EXECUTE mode" in response.text
    assert "Re-review package state before trusting older maintenance decisions" in response.text
    assert "Use metadata refresh as the first scoped package step" in response.text
    assert "Review pending package updates before the next maintenance window" in response.text
    assert "openvpn 2.6.6-1 -&gt; 2.6.7-1" in response.text
    assert "Maintenance decision" in response.text
    assert "manual-review" in response.text
    assert "Pending updates touch adjacent stack packages" in response.text
    assert 'class="mission-strip"' in response.text
    assert "Operator console / VPS maintenance boundary" in response.text
    assert "Right HUD stack" in response.text
    assert 'class="mission-line-item"' in response.text
    assert 'class="card collapsible-card collapsible-inbox"' in response.text
    assert 'class="card collapsible-card" id="health-summary"' in response.text
    assert 'class="card collapsible-card" id="maintenance-decision"' in response.text
    assert 'data-language-choice="en"' in response.text
    assert 'data-language-choice="ru"' in response.text
    assert 'id="maintenance-readiness"' in response.text
    assert 'id="operator-inbox"' in response.text
    assert 'id="package-awareness"' in response.text
    assert 'href="#maintenance-readiness"' in response.text
    assert 'href="#operator-inbox"' in response.text
    assert 'data-dnd-group="hostmate-hud"' in response.text
    assert 'data-dnd-card="readiness"' in response.text
    assert "/static/dashboard.js?v=" in response.text
    assert "/static/style.css?v=" in response.text
    assert 'data-theme-choice="blueprint"' in response.text
    assert 'data-theme-choice="dusk"' in response.text
    assert 'data-theme-choice="dark"' in response.text


def test_api_diagnostics_operator_inbox_returns_structured_report(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ProposalFactCollector())
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/operator-inbox")
    assert response.status_code == 200
    payload = OperatorInboxReport.model_validate(response.json())
    assert payload.headline == (
        "The dashboard inbox currently includes active blockers that should be resolved or explicitly "
        "scoped before broader host changes."
    )
    assert payload.changed_count == 1
    assert payload.blocked_count == 3
    assert payload.review_count == 6
    assert payload.watch_count == 1
    assert [item.inbox_id for item in payload.blocked_now] == [
        "mode-not-execute",
        "surface-blocked-maintenance",
        "package-decision-blocked-maintenance",
    ]
    assert payload.review_next[0].inbox_id == "scoped-metadata-refresh"
    assert "access-critical-package-updates" in [item.inbox_id for item in payload.review_next]


def test_operator_inbox_surfaces_rejected_action_mutations(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    services.audit_store.append(
        AuditEntry(
            event_type="action.rejected",
            actor="api",
            action_id="rotate_journal",
            summary="Rejected action mutation request",
            payload={
                "error": "Approval token is missing, expired, already used, or no longer matches the reviewed action state.",
                "stage": "approval",
                "route": "/api/actions/execute",
                "observed_state_token": "tok-1",
            },
        )
    )
    client = TestClient(create_app(services))
    response = client.get("/api/diagnostics/operator-inbox")
    assert response.status_code == 200
    payload = OperatorInboxReport.model_validate(response.json())
    assert payload.review_count == 1
    assert payload.review_next[0].inbox_id == "action-rejection-review"
    assert payload.review_next[0].title == "Review rejected action mutation attempts"
    assert "Latest action: rotate_journal" in payload.review_next[0].signals
    assert "Latest stage: approval" in payload.review_next[0].signals
    assert "Latest route: /api/actions/execute" in payload.review_next[0].signals


def test_operator_inbox_surfaces_pending_inbound_quarantine(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    services.audit_store.append(
        AuditEntry(
            event_type="inbound.operator.quarantined",
            actor="inbound-webhook",
            action_id="operator_webhook_ingress",
            summary="Quarantined inbound operator webhook payload",
            payload={
                "status": "quarantined",
                "payload_sha256": "b" * 64,
                "payload_bytes": 64,
                "top_level_keys": ["kind"],
                "replay_id": "operator:nonce-1",
            },
        )
    )

    report = services.operator_inbox_report(services.collect_facts())
    inbound_item = next(item for item in report.review_next if item.inbox_id == "inbound-quarantine-review")
    assert inbound_item.title == "Review quarantined inbound webhook payloads"
    assert "Pending quarantined payloads: 1" in inbound_item.signals
    assert "Latest kind: operator" in inbound_item.signals


def test_operator_inbox_surfaces_promoted_inbound_intent_candidates(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_candidate",
            actor="api",
            action_id="inbound_intent_candidate",
            summary="Created local inbound intent candidate",
            payload={
                "status": "needs_local_spec",
                "source_quarantine_entry_id": 7,
                "source_event_type": "inbound.operator.quarantined",
                "kind": "operator",
                "replay_id": "operator:nonce-1",
                "payload_sha256": "d" * 64,
                "top_level_keys": ["kind"],
            },
        )
    )

    report = services.operator_inbox_report(services.collect_facts())

    item = next(item for item in report.review_next if item.inbox_id == "inbound-intent-candidate-review")
    assert item.title == "Draft local specs for promoted inbound intent candidates"
    assert "Intent candidates: 1" in item.signals
    assert "Latest kind: operator" in item.signals
    assert "Latest source quarantine id: 7" in item.signals


def test_operator_inbox_surfaces_inbound_intent_spec_drafts(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_spec_draft",
            actor="api",
            action_id="inbound_intent_spec_draft",
            summary="Drafted local inbound safe-intent specification",
            payload={
                "status": "spec_draft",
                "candidate_entry_id": 11,
                "kind": "operator",
                "title": "Status request",
                "goal": "Document only.",
                "constraints": "No execution.",
                "execution_enabled": False,
            },
        )
    )

    report = services.operator_inbox_report(services.collect_facts())

    item = next(item for item in report.review_next if item.inbox_id == "inbound-intent-spec-draft-review")
    assert item.title == "Review local inbound safe-intent spec drafts"
    assert "Pending spec drafts: 1" in item.signals
    assert "Latest kind: operator" in item.signals
    assert "Latest candidate id: 11" in item.signals
    assert "Latest status: spec_draft" in item.signals


def test_operator_inbox_omits_accepted_inbound_intent_spec_drafts(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    services.audit_store.append(
        AuditEntry(
            event_type="inbound.intent_spec_draft",
            actor="api",
            action_id="inbound_intent_spec_draft",
            summary="Drafted local inbound safe-intent specification",
            payload={
                "status": "accepted_documentation",
                "candidate_entry_id": 11,
                "kind": "operator",
                "title": "Status request",
                "goal": "Document only.",
                "constraints": "No execution.",
                "review_decision": "accepted_documentation",
                "execution_enabled": False,
            },
        )
    )

    report = services.operator_inbox_report(services.collect_facts())

    assert "inbound-intent-spec-draft-review" not in [item.inbox_id for item in report.review_next]


def test_operator_inbox_counts_coalesced_rejected_action_mutations(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    services.audit_store.append(
        AuditEntry(
            event_type="action.rejected",
            actor="api",
            action_id="rotate_journal",
            summary="Rejected action mutation request",
            payload={
                "error": "Approval token rejected.",
                "stage": "approval",
                "route": "/api/actions/execute",
                "observed_state_token": "tok-1",
                "repeat_count": 3,
            },
        )
    )
    report = services.operator_inbox_report(services.collect_facts())
    assert report.review_count == 1
    assert report.review_next[0].inbox_id == "action-rejection-review"
    assert "Recent rejected attempts: 3" in report.review_next[0].signals


def test_operator_inbox_blocks_access_critical_package_decision_without_vpn_surface(tmp_path: Path) -> None:
    services = build_test_services(
        tmp_path,
        operation_mode=OperationMode.EXECUTE,
        fact_collector=AccessCriticalPackageFactCollector(),
    )
    report = services.operator_inbox_report(services.collect_facts())
    assert report.blocked_count == 1
    assert report.blocked_now[0].inbox_id == "package-decision-blocked-maintenance"
    assert "openssh-server" in " ".join(report.blocked_now[0].signals)


def test_scoped_metadata_refresh_execution_loop_reports_safe_result(tmp_path: Path) -> None:
    services = build_test_services(
        tmp_path,
        operation_mode=OperationMode.EXECUTE,
        fact_collector=ProposalFactCollector(),
    )
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))

    preview = client.get(
        "/api/actions/preview",
        params={"action_id": "refresh_package_metadata"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert preview.status_code == 200
    preview_payload = preview.json()
    assert preview_payload["can_execute"] is True
    assert [command["command"] for command in preview_payload["planned_commands"]] == [["apt-get", "update"]]

    execute = client.post(
        "/api/actions/execute",
        json={
            "action_id": "refresh_package_metadata",
            "confirmed": True,
            "observed_state_token": preview_payload["observed_state_token"],
            "approval_token": preview_payload["approval_token"],
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert execute.status_code == 200
    assert execute.json()["package_summary"] == "Package metadata refreshed without package installation."

    report_response = client.get("/api/diagnostics/scoped-metadata-refresh")
    assert report_response.status_code == 200
    report = ScopedMetadataRefreshReport.model_validate(report_response.json())
    assert report.status == "completed"
    assert report.headline == "Latest HostMate metadata refresh completed without package installation."
    assert report.package_summary == "Package metadata refreshed without package installation."
    assert [result.command for result in report.command_results] == [["apt-get", "update"]]
    assert report.broad_maintenance_blocked is True
    assert set(report.blocked_broad_actions) == {"Security-first maintenance", "Full maintenance"}
    assert any("does not install" in note for note in report.notes)

    broad_preview = client.get(
        "/api/actions/preview",
        params={"action_id": "run_security_maintenance"},
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert broad_preview.status_code == 200
    assert broad_preview.json()["can_execute"] is False
    assert any(
        "VPN-related services are present" in reason
        for reason in broad_preview.json()["execution_blocked_reasons"]
    )

    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert "Scoped metadata refresh" in dashboard.text
    assert "Latest HostMate metadata refresh completed without package installation." in dashboard.text
    assert "Broad maintenance remains blocked" in dashboard.text


def test_diagnostics_page_shows_update_review(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, fact_collector=ProposalFactCollector())
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    response = client.get("/diagnostics")
    assert response.status_code == 200
    assert "Update review" in response.text
    assert "Some pending updates overlap adjacent host surfaces and deserve separate review." in response.text
    assert "Maintenance decision" in response.text
    assert "Some pending updates need manual review before any maintenance window." in response.text
    assert "openvpn" in response.text
    assert "ubuntu-pro-client" in response.text


def test_api_rejects_missing_request_token(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    client = TestClient(create_app(services))
    response = client.post("/api/actions/request", json={"action_id": "run_security_maintenance"})
    assert response.status_code == 403
    assert "Invalid request token." in response.json()["detail"]


def test_api_execute_rejects_broad_maintenance_when_vpn_surface_is_active(tmp_path: Path) -> None:
    services = build_test_services(
        tmp_path,
        operation_mode=OperationMode.EXECUTE,
        fact_collector=VpnSurfaceFactCollector(),
    )
    client = TestClient(create_app(services))
    approval_token = fetch_approval_token(client, "run_security_maintenance", services.request_token)
    response = client.post(
        "/api/actions/execute",
        json={
            "action_id": "run_security_maintenance",
            "confirmed": True,
            "observed_state_token": "tok-1",
            "approval_token": approval_token,
        },
        headers={"X-HostMate-Request-Token": services.request_token},
    )
    assert response.status_code == 400
    assert "vpn-related services are present" in response.json()["detail"].lower()
    latest = services.audit_store.latest()
    assert latest is not None
    assert latest.event_type == "action.blocked"
    assert latest.actor == "api"
    assert latest.action_id == "run_security_maintenance"
    assert "VPN-related services are present" in latest.payload["error"]


def test_api_maintenance_report_returns_structured_status(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.audit_store.append(
        AuditEntry(
            event_type="checkpoint.created",
            actor="api",
            action_id="run_security_maintenance",
            summary="Created pre-execution checkpoint for Security-first maintenance",
            payload={
                "checkpoint_id": "cp-123",
                "created_at": "2026-04-23T10:25:02Z",
                "action_id": "run_security_maintenance",
                "actor": "api",
                "host": "test-host",
                "observed_state_token": "tok-1",
                "directory": "/var/lib/hostmate/checkpoints/cp-123",
                "manifest_path": "/var/lib/hostmate/checkpoints/cp-123/manifest.json",
                "warnings": [],
            },
        )
    )
    services.audit_store.append(
        AuditEntry(
            event_type="maintenance.blocked",
            actor="timer",
            action_id="run_security_maintenance",
            summary="Scheduled security-first run blocked",
            payload={
                "maintenance_profile": "security-first",
                "error": "Current mode is not EXECUTE.",
            },
        )
    )
    client = TestClient(create_app(services))
    response = client.get("/api/maintenance/report")
    assert response.status_code == 403

    response = client.get("/api/maintenance/report", headers={"X-HostMate-Request-Token": services.request_token})
    assert response.status_code == 200
    payload = response.json()
    assert payload["latest_outcome"]["event_type"] == "maintenance.blocked"
    assert payload["latest_outcome"]["error"] == "Current mode is not EXECUTE."
    assert payload["latest_blocked"]["maintenance_profile"] == "security-first"
    assert payload["latest_checkpoint"]["checkpoint_id"] == "cp-123"


def test_api_maintenance_report_includes_blocked_action_attempt(tmp_path: Path) -> None:
    services = build_test_services(tmp_path)
    services.audit_store.append(
        AuditEntry(
            event_type="action.blocked",
            actor="api",
            action_id="run_security_maintenance",
            summary="Blocked Security-first maintenance",
            payload={"error": "Current mode is not EXECUTE."},
        )
    )
    client = TestClient(create_app(services))
    response = client.get("/api/maintenance/report", headers={"X-HostMate-Request-Token": services.request_token})
    assert response.status_code == 200
    payload = response.json()
    assert payload["latest_outcome"]["event_type"] == "action.blocked"
    assert payload["latest_outcome"]["status"] == "blocked"
    assert payload["latest_outcome"]["error"] == "Current mode is not EXECUTE."
    assert payload["latest_blocked"]["event_type"] == "action.blocked"


def test_execute_form_redirects_to_maintenance_on_success(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    approval_token = fetch_approval_token(client, "rotate_journal", services.request_token)
    response = client.post(
        "/actions/rotate_journal/execute",
        data={
            "request_token": services.request_token,
            "confirmed": "true",
            "observed_state_token": "tok-1",
            "approval_token": approval_token,
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"].startswith("/maintenance?")
    assert "Executed+rotate_journal." in response.headers["location"]


def test_execute_form_redirects_on_missing_approval_token(tmp_path: Path) -> None:
    services = build_test_services(tmp_path, operation_mode=OperationMode.EXECUTE)
    services.settings_store.save(services.settings_store.load().with_updates(onboarding_complete=True))
    client = TestClient(create_app(services))
    response = client.post(
        "/actions/rotate_journal/execute",
        data={
            "request_token": services.request_token,
            "confirmed": "true",
            "observed_state_token": "tok-1",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"].startswith("/actions?")
    assert "Approval+token+is+missing" in response.headers["location"]
    latest = services.audit_store.latest()
    assert_action_rejected(
        latest,
        actor="ui",
        action_id="rotate_journal",
        stage="approval",
        route="/actions/rotate_journal/execute",
        observed_state_token="tok-1",
    )
