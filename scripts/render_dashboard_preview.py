from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if SRC.is_dir():
    sys.path.insert(0, str(SRC))

from fastapi.testclient import TestClient

from hostmate.app import create_app
from hostmate.audit import AuditStore
from hostmate.config import SettingsStore
from hostmate.maintenance import MaintenancePlanner
from hostmate.models import (
    AuditEntry,
    DistroInfo,
    FactObservation,
    FactSnapshot,
    HostMateSettings,
    HostSurfaceDetection,
    OperationMode,
    PackageChangeEntry,
    PackageHistoryEntry,
    PackageState,
    PendingPackageUpdate,
    SurfaceResourceSummary,
    SystemStateMarkers,
    SystemdUnitDetection,
)
from hostmate.privileged import LocalPlannerExecutor
from hostmate.service import HostMateServices
from hostmate.shell import ShellRunner


class PreviewFactCollector:
    def collect(self) -> FactSnapshot:
        return FactSnapshot(
            host="lab-vpn-gateway",
            distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu 24.04 LTS", supported=True, family="debian"),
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
                    from_version="0.1.0-54",
                    to_version="0.1.0-55",
                    summary="upgrade hostmate:amd64 0.1.0-54 -> 0.1.0-55",
                ),
                last_history_entry=PackageHistoryEntry(
                    start_at="2026-04-23  12:12:12",
                    end_at="2026-04-23  12:12:16",
                    commandline="apt-get install -y /tmp/hostmate_0.1.0-55_amd64.deb",
                    requested_by="codex (1000)",
                    actions=["Upgrade: hostmate:amd64 (0.1.0-54, 0.1.0-55)"],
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
                state_token="preview-tok-2",
                previous_state_token="preview-tok-1",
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
                    summary="1 running container(s) detected.",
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
                    summary="1 VPN-related service unit(s) detected.",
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
                    interference_notes=[
                        "nginx is present. HostMate must not rewrite reverse-proxy config or claim 80/443 ownership by default."
                    ],
                ),
                HostSurfaceDetection(
                    surface_id="ufw",
                    title="UFW firewall",
                    category="firewall",
                    present=True,
                    active=True,
                    summary="UFW policy is active.",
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
                    summary="1 fail2ban jail is configured.",
                    resources=[SurfaceResourceSummary(kind="jail", title="sshd", status="configured")],
                ),
            ],
        )


class PreviewRunner(ShellRunner):
    def run(self, command: list[str], timeout: int = 300):  # type: ignore[override]
        from hostmate.models import CommandResult

        return CommandResult(ok=True, command=command, returncode=0, stdout="", stderr="", duration_ms=1)


class PreviewServices(HostMateServices):
    def planner(self) -> MaintenancePlanner:
        return MaintenancePlanner(runner=PreviewRunner(), journal_max_use=self.settings.journald_max_use, require_root=False)

    def execution_backend(self):
        return LocalPlannerExecutor(self.planner())


def _build_preview_services(runtime_dir: Path) -> HostMateServices:
    settings_store = SettingsStore(runtime_dir / "config.yaml")
    settings_store.save(
        HostMateSettings(
            operation_mode=OperationMode.PROPOSE,
            onboarding_complete=True,
            journald_max_use="700M",
            journald_keep_free="300M",
        )
    )
    audit_store = AuditStore(runtime_dir / "audit.sqlite3")
    audit_store.append(
        AuditEntry(
            event_type="facts.drift_detected",
            actor="preview",
            summary="Preview fixture includes package state drift",
            payload={"state_token": "preview-tok-2"},
        )
    )
    return PreviewServices(
        settings_store=settings_store,
        audit_store=audit_store,
        fact_collector=PreviewFactCollector(),
    )


def inline_dashboard_assets(html: str, root: Path = ROOT) -> str:
    css = (root / "static" / "style.css").read_text(encoding="utf-8")
    js = (root / "static" / "dashboard.js").read_text(encoding="utf-8")
    html = re.sub(
        r'<link rel="stylesheet" href="/static/style\.css(?:\?v=[^"]+)?">',
        f"<style>\n{css}\n</style>",
        html,
    )
    html = re.sub(
        r'<script src="/static/dashboard\.js(?:\?v=[^"]+)?" defer></script>',
        f"<script>\n{js}\n</script>",
        html,
    )
    if "/static/style.css" in html or "/static/dashboard.js" in html:
        raise RuntimeError("Dashboard preview still contains external static asset references.")
    return "<!-- Self-contained HostMate dashboard reference for design review. -->\n" + html


def render_dashboard_preview(output_dir: Path, *, write_reference: bool = True) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    runtime_parent = output_dir / ".preview-runtime"
    runtime_parent.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="hostmate-dashboard-preview-", dir=runtime_parent) as raw_tmp:
            services = _build_preview_services(Path(raw_tmp))
            with TestClient(create_app(services)) as client:
                response = client.get("/")
            if response.status_code != 200:
                raise RuntimeError(f"Dashboard render failed with status {response.status_code}.")
            html = inline_dashboard_assets(response.text)
    finally:
        try:
            runtime_parent.rmdir()
        except OSError:
            pass

    written = [output_dir / "dashboard-preview.html"]
    written[0].write_text(html, encoding="utf-8", newline="\n")
    if write_reference:
        reference = output_dir / "dashboard-reference.html"
        reference.write_text(html, encoding="utf-8", newline="\n")
        written.append(reference)
    return written


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Render self-contained HostMate dashboard design preview HTML.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "dist" / "dashboard-preview",
        help="Directory for dashboard-preview.html and dashboard-reference.html.",
    )
    parser.add_argument("--no-reference", action="store_true", help="Only write dashboard-preview.html.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    written = render_dashboard_preview(args.output_dir, write_reference=not args.no_reference)
    for path in written:
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
