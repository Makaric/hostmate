from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
from pathlib import Path
from typing import Any

from .config import default_data_dir
from .distro import detect_distro
from .models import (
    DiskSnapshot,
    FactObservation,
    FactSnapshot,
    FactStateRecord,
    FailedSystemdUnitSummary,
    HostSurfaceDetection,
    LogFinding,
    PackageChangeEntry,
    PackageHistoryEntry,
    PendingPackageUpdate,
    PackageState,
    RuntimeHealthSnapshot,
    RuntimeWarningSummary,
    SurfaceResourceSummary,
    SystemdUnitDetection,
    SystemStateMarkers,
)
from .runtime_permissions import harden_private_runtime_file
from .shell import ShellRunner


PRIVATE_FACT_STATE_FILE_MODE = 0o660


EXTERNAL_CONTROL_PLANE_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "title": "Cockpit",
        "units": ("cockpit.socket", "cockpit.service"),
        "binaries": ("cockpit-bridge",),
        "paths": ("/etc/cockpit",),
        "container_keywords": ("cockpit",),
    },
    {
        "title": "Webmin",
        "units": ("webmin.service",),
        "binaries": ("webmin",),
        "paths": ("/etc/webmin",),
        "container_keywords": ("webmin",),
    },
    {
        "title": "Portainer",
        "units": ("portainer.service",),
        "binaries": (),
        "paths": ("/opt/portainer", "/var/lib/portainer"),
        "container_keywords": ("portainer",),
    },
    {
        "title": "Coolify",
        "units": ("coolify.service",),
        "binaries": (),
        "paths": ("/data/coolify", "/opt/coolify"),
        "container_keywords": ("coolify",),
    },
    {
        "title": "CapRover",
        "units": ("caprover.service",),
        "binaries": (),
        "paths": ("/captain", "/var/lib/captain"),
        "container_keywords": ("caprover", "captain"),
    },
    {
        "title": "HestiaCP",
        "units": ("hestia.service", "hestia-nginx.service"),
        "binaries": ("v-list-users",),
        "paths": ("/usr/local/hestia", "/etc/hestiacp"),
        "container_keywords": ("hestia", "hestiacp"),
    },
    {
        "title": "YunoHost",
        "units": ("yunohost-api.service",),
        "binaries": ("yunohost",),
        "paths": ("/etc/yunohost",),
        "container_keywords": ("yunohost",),
    },
    {
        "title": "Netdata",
        "units": ("netdata.service",),
        "binaries": ("netdata",),
        "paths": ("/etc/netdata",),
        "container_keywords": ("netdata",),
    },
    {
        "title": "AWX",
        "units": ("awx.service",),
        "binaries": (),
        "paths": ("/var/lib/awx",),
        "container_keywords": ("awx",),
    },
    {
        "title": "Semaphore UI",
        "units": ("semaphore.service", "semaphoreui.service"),
        "binaries": ("semaphore",),
        "paths": ("/etc/semaphore", "/opt/semaphore"),
        "container_keywords": ("semaphore",),
    },
    {
        "title": "Rundeck",
        "units": ("rundeckd.service", "rundeck.service"),
        "binaries": ("rundeck",),
        "paths": ("/etc/rundeck",),
        "container_keywords": ("rundeck",),
    },
)

VPN_CONTAINER_KEYWORDS = (
    "amnezia",
    "xray",
    "v2ray",
    "openvpn",
    "wireguard",
    "wg-easy",
    "cloak",
    "sing-box",
    "shadowsocks",
    "outline",
    "tailscale",
    "zerotier",
)

VPN_INTERFACE_PREFIXES = ("amn", "tun", "tap", "wg", "tailscale", "zt", "ppp", "ipsec")


class FactCollector:
    def __init__(self, runner: ShellRunner | None = None) -> None:
        self.runner = runner or ShellRunner()

    def collect(self) -> FactSnapshot:
        distro = detect_distro()
        host = platform.node() or "unknown-host"
        root_disk = self._disk_snapshot(Path("/"))
        var_log_disk = self._disk_snapshot(Path("/var/log")) if Path("/var/log").exists() else None
        package_state = self._package_state(distro.id)
        journal_usage = self._journal_usage()
        oversized_logs = self._oversized_logs(Path("/var/log"), 100 * 1024 * 1024)
        logrotate_present = shutil.which("logrotate") is not None
        logrotate_status = "/var/lib/logrotate/status" if Path("/var/lib/logrotate/status").exists() else None
        runtime_health = self._runtime_health()
        state_markers = SystemStateMarkers(
            distro_id=distro.id,
            distro_version_id=distro.version_id,
            supported_for_execute=distro.supported,
            pending_updates=package_state.pending_updates,
            reboot_required=package_state.reboot_required,
            logrotate_present=logrotate_present,
            boot_id=self._safe_text(Path("/proc/sys/kernel/random/boot_id")),
            package_db_mtime=self._safe_mtime(Path("/var/lib/dpkg/status")),
            package_log_mtime=self._safe_mtime(Path("/var/log/dpkg.log")),
            apt_history_mtime=self._safe_mtime(Path("/var/log/apt/history.log")),
            apt_update_success_mtime=self._safe_mtime(Path("/var/lib/apt/periodic/update-success-stamp")),
            failed_systemd_units=sorted(unit.unit for unit in runtime_health.failed_units),
        )
        notes: list[str] = []
        if not distro.supported:
            notes.append("Execution remains observe-only on this platform.")
        snapshot = FactSnapshot(
            host=host,
            distro=distro,
            supported_for_execute=distro.supported,
            disk_root=root_disk,
            disk_var_log=var_log_disk,
            journal_usage_bytes=journal_usage,
            package_state=package_state,
            oversized_logs=oversized_logs,
            logrotate_present=logrotate_present,
            logrotate_status_path=logrotate_status,
            detected_surfaces=self._detect_host_surfaces(),
            runtime_health=runtime_health,
            state_markers=state_markers,
            notes=notes,
        )
        token = self._state_token(snapshot)
        return snapshot.model_copy(update={"observation": FactObservation(state_token=token)})

    def _disk_snapshot(self, path: Path) -> DiskSnapshot | None:
        try:
            usage = shutil.disk_usage(path)
        except OSError:
            return None
        return DiskSnapshot(
            path=str(path),
            total_bytes=usage.total,
            used_bytes=usage.used,
            free_bytes=usage.free,
            percent_used=round((usage.used / usage.total) * 100, 2) if usage.total else 0,
        )

    def _journal_usage(self) -> int | None:
        if shutil.which("journalctl") is None:
            return None
        result = self.runner.run(["journalctl", "--disk-usage"], timeout=30)
        if not result.ok:
            return None
        match = re.search(r"([0-9.]+)([KMGTP])", result.stdout)
        if not match:
            return None
        value = float(match.group(1))
        unit = match.group(2)
        multiplier = {"K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4, "P": 1024**5}[unit]
        return int(value * multiplier)

    def _package_state(self, distro_id: str) -> PackageState:
        if distro_id not in {"debian", "ubuntu"} or shutil.which("apt-get") is None:
            return PackageState(package_manager="unknown")
        result = self.runner.run(["apt-get", "-s", "upgrade"], timeout=120)
        pending = len([line for line in result.stdout.splitlines() if line.startswith("Inst ")])
        upgradable_packages = self._upgradable_packages() if shutil.which("apt") is not None else []
        if pending == 0 and upgradable_packages:
            pending = len(upgradable_packages)
        reboot_required = Path("/run/reboot-required").exists()
        return PackageState(
            pending_updates=pending,
            reboot_required=reboot_required,
            package_manager="apt-get",
            last_history_entry=self._latest_apt_history_entry(Path("/var/log/apt/history.log")),
            latest_change_entry=self._latest_dpkg_change_entry(Path("/var/log/dpkg.log")),
            upgradable_packages=upgradable_packages,
        )

    def _upgradable_packages(self) -> list[PendingPackageUpdate]:
        result = self.runner.run(["apt", "list", "--upgradable"], timeout=120)
        if not result.ok:
            return []
        updates: list[PendingPackageUpdate] = []
        pattern = re.compile(
            r"^(?P<package>[^/\s]+)/(?P<channel>\S+)\s+(?P<candidate>\S+)\s+(?P<arch>\S+)(?:\s+\[(?P<extra>.+)\])?$"
        )
        for raw_line in result.stdout.splitlines():
            line = raw_line.strip()
            if not line or "/" not in line:
                continue
            match = pattern.match(line)
            if match is None:
                continue
            extra = (match.group("extra") or "").strip()
            current_version = None
            if extra and ":" in extra:
                _, _, tail = extra.rpartition(":")
                current_version = tail.strip().rstrip("]")
            package = match.group("package")
            candidate_version = match.group("candidate")
            summary = f"{package} {candidate_version}"
            if current_version:
                summary = f"{package} {current_version} -> {candidate_version}"
            updates.append(
                PendingPackageUpdate(
                    package=package,
                    source_channel=match.group("channel"),
                    candidate_version=candidate_version,
                    current_version=current_version,
                    architecture=match.group("arch"),
                    summary=summary,
                )
            )
        return updates

    def _oversized_logs(self, base: Path, threshold_bytes: int) -> list[LogFinding]:
        findings: list[LogFinding] = []
        if not base.exists():
            return findings
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size >= threshold_bytes:
                findings.append(
                    LogFinding(
                        path=str(path),
                        size_bytes=size,
                        message="Log exceeds configured oversized threshold.",
                    )
                )
        findings.sort(key=lambda item: item.size_bytes, reverse=True)
        return findings[:25]

    def _runtime_health(self) -> RuntimeHealthSnapshot:
        load_1m, load_5m, load_15m = self._load_average()
        memory_total, memory_available, memory_available_percent = self._memory_snapshot()
        notes: list[str] = []
        failed_units = self._failed_systemd_units(notes)
        recent_errors = self._recent_system_errors(notes)
        return RuntimeHealthSnapshot(
            load_1m=load_1m,
            load_5m=load_5m,
            load_15m=load_15m,
            cpu_count=os.cpu_count(),
            memory_total_bytes=memory_total,
            memory_available_bytes=memory_available,
            memory_available_percent=memory_available_percent,
            failed_units=failed_units,
            recent_errors=recent_errors,
            notes=notes,
        )

    def _load_average(self) -> tuple[float | None, float | None, float | None]:
        text = self._safe_text(Path("/proc/loadavg"))
        if not text:
            return None, None, None
        parts = text.split()
        if len(parts) < 3:
            return None, None, None
        try:
            return float(parts[0]), float(parts[1]), float(parts[2])
        except ValueError:
            return None, None, None

    def _memory_snapshot(self) -> tuple[int | None, int | None, float | None]:
        text = self._safe_text(Path("/proc/meminfo"))
        if not text:
            return None, None, None
        values: dict[str, int] = {}
        for line in text.splitlines():
            key, _, value = line.partition(":")
            if not value:
                continue
            parts = value.strip().split()
            if not parts:
                continue
            try:
                values[key] = int(parts[0]) * 1024
            except ValueError:
                continue
        total = values.get("MemTotal")
        available = values.get("MemAvailable")
        percent = round((available / total) * 100, 1) if total and available is not None else None
        return total, available, percent

    def _failed_systemd_units(self, notes: list[str]) -> list[FailedSystemdUnitSummary]:
        if shutil.which("systemctl") is None or not Path("/run/systemd/system").exists():
            return []
        result = self.runner.run(
            ["systemctl", "list-units", "--failed", "--no-legend", "--plain"],
            timeout=20,
        )
        if not result.ok and not result.stdout.strip():
            notes.append("Failed systemd unit scan was unavailable to the current HostMate runtime.")
            return []
        units: list[FailedSystemdUnitSummary] = []
        for raw_line in result.stdout.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("0 loaded units listed"):
                continue
            parts = line.split(None, 4)
            if len(parts) < 4:
                continue
            units.append(
                FailedSystemdUnitSummary(
                    unit=parts[0],
                    load=parts[1],
                    active=parts[2],
                    sub=parts[3],
                    description=parts[4] if len(parts) > 4 else "",
                )
            )
        return units[:20]

    def _recent_system_errors(self, notes: list[str]) -> list[RuntimeWarningSummary]:
        if shutil.which("journalctl") is None or not Path("/run/systemd/system").exists():
            return []
        result = self.runner.run(
            ["journalctl", "-b", "-p", "err..alert", "--since", "30 minutes ago", "--no-pager", "-n", "20"],
            timeout=20,
        )
        if not result.ok and not result.stdout.strip():
            notes.append("Recent system error scan was unavailable to the current HostMate runtime.")
            return []
        errors: list[RuntimeWarningSummary] = []
        for raw_line in result.stdout.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("-- "):
                continue
            errors.append(RuntimeWarningSummary(message=self._redact_runtime_message(line)[:500]))
        return errors[:20]

    @staticmethod
    def _redact_runtime_message(message: str) -> str:
        redacted = re.sub(
            r"(?i)\b(authorization)\s*[:=]\s*bearer\s+\S+",
            r"\1=[redacted]",
            message,
        )
        redacted = re.sub(
            r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|access[_-]?token|refresh[_-]?token)\s*[:=]\s*\S+",
            r"\1=[redacted]",
            redacted,
        )
        return redacted

    def _detect_host_surfaces(self) -> list[HostSurfaceDetection]:
        surfaces = [
            self._detect_docker_surface(),
            self._detect_compose_surface(),
            self._detect_nginx_surface(),
            self._detect_caddy_surface(),
            self._detect_apache_surface(),
            self._detect_ufw_surface(),
            self._detect_fail2ban_surface(),
            self._detect_remote_access_surface(),
            self._detect_vpn_surface(),
            self._detect_external_control_plane_surface(),
        ]
        return [surface for surface in surfaces if surface.present]

    @staticmethod
    def _state_token(snapshot: FactSnapshot) -> str:
        payload = snapshot.state_markers.model_dump(mode="json")
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        return digest[:20]

    @staticmethod
    def _safe_mtime(path: Path) -> int | None:
        try:
            return int(path.stat().st_mtime) if path.exists() else None
        except OSError:
            return None

    @staticmethod
    def _safe_text(path: Path) -> str | None:
        try:
            return path.read_text(encoding="utf-8").strip() if path.exists() else None
        except OSError:
            return None

    @staticmethod
    def _path_exists(path: Path) -> bool:
        try:
            return path.exists()
        except OSError:
            return False

    @staticmethod
    def _safe_child_names(path: Path) -> list[str]:
        try:
            return sorted(entry.name for entry in path.iterdir())
        except OSError:
            return []

    def _latest_apt_history_entry(self, path: Path) -> PackageHistoryEntry | None:
        try:
            if not path.exists():
                return None
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        blocks = [block.strip() for block in content.split("\n\n") if block.strip()]
        if not blocks:
            return None
        fields: dict[str, str] = {}
        actions: list[str] = []
        for line in blocks[-1].splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip()
            value = value.strip()
            if key in {"Upgrade", "Install", "Reinstall", "Remove", "Downgrade", "Purge"}:
                actions.append(f"{key}: {value}")
                continue
            fields[key] = value
        if not fields and not actions:
            return None
        return PackageHistoryEntry(
            start_at=fields.get("Start-Date"),
            end_at=fields.get("End-Date"),
            commandline=fields.get("Commandline"),
            requested_by=fields.get("Requested-By"),
            actions=actions,
        )

    def _latest_dpkg_change_entry(self, path: Path) -> PackageChangeEntry | None:
        try:
            if not path.exists():
                return None
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return None
        preferred_actions = {"install", "upgrade", "remove", "purge", "downgrade"}
        fallback_actions = {"configure", "trigproc"}
        fallback_entry: PackageChangeEntry | None = None
        for line in reversed(lines):
            entry = self._parse_dpkg_change_line(line)
            if entry is None:
                continue
            if entry.action in preferred_actions:
                return entry
            if fallback_entry is None and entry.action in fallback_actions:
                fallback_entry = entry
        return fallback_entry

    @staticmethod
    def _parse_dpkg_change_line(line: str) -> PackageChangeEntry | None:
        parts = line.split()
        if len(parts) < 5:
            return None
        timestamp = f"{parts[0]}T{parts[1]}Z"
        action = parts[2]
        if action == "status":
            return None
        package_name = parts[3]
        values = parts[4:]
        from_version = values[0] if values else None
        to_version = values[1] if len(values) > 1 else None
        summary = f"{action} {package_name}"
        if from_version and to_version:
            summary = f"{action} {package_name} {from_version} -> {to_version}"
        elif from_version:
            summary = f"{action} {package_name} {from_version}"
        return PackageChangeEntry(
            source="dpkg-log",
            timestamp=timestamp,
            action=action,
            package=package_name,
            from_version=from_version,
            to_version=to_version,
            summary=summary,
        )

    def _systemd_probe(self, unit: str) -> SystemdUnitDetection:
        if shutil.which("systemctl") is None or not Path("/run/systemd/system").exists():
            return SystemdUnitDetection(unit=unit)
        result = self.runner.run(
            ["systemctl", "show", unit, "--property=LoadState", "--property=UnitFileState", "--property=ActiveState"],
            timeout=20,
        )
        properties: dict[str, str] = {}
        for line in result.stdout.splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            properties[key.strip()] = value.strip()
        load_state = properties.get("LoadState", "unknown")
        enabled_state = properties.get("UnitFileState", "unknown")
        active_state = properties.get("ActiveState", "unknown")
        present = load_state not in {"", "not-found", "unknown", "error"}
        return SystemdUnitDetection(
            unit=unit,
            present=present,
            enabled_state=enabled_state or "unknown",
            active_state=active_state or "unknown",
        )

    def _systemd_pattern_units(self, pattern: str) -> list[SystemdUnitDetection]:
        if shutil.which("systemctl") is None or not Path("/run/systemd/system").exists():
            return []
        result = self.runner.run(
            ["systemctl", "list-unit-files", "--type=service", "--plain", "--no-legend", pattern],
            timeout=20,
        )
        units: list[SystemdUnitDetection] = []
        for line in result.stdout.splitlines():
            parts = line.split()
            if not parts:
                continue
            unit = parts[0].strip()
            if not unit.endswith(".service"):
                continue
            units.append(self._systemd_probe(unit))
        deduped: dict[str, SystemdUnitDetection] = {unit.unit: unit for unit in units}
        return list(deduped.values())

    @staticmethod
    def _json_records(output: str) -> list[dict[str, Any]]:
        text = output.strip()
        if not text:
            return []
        records: list[dict[str, Any]] = []
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            return [parsed]
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                parsed_line = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed_line, dict):
                records.append(parsed_line)
        return records

    @staticmethod
    def _limit_resources(resources: list[SurfaceResourceSummary], limit: int = 6) -> list[SurfaceResourceSummary]:
        return resources[:limit]

    def _detect_docker_surface(self) -> HostSurfaceDetection:
        service = self._systemd_probe("docker.service")
        socket_unit = self._systemd_probe("docker.socket")
        socket_paths = [
            path for path in (Path("/var/run/docker.sock"), Path("/run/user/0/docker.sock")) if self._path_exists(path)
        ]
        docker_cli = shutil.which("docker")
        details: list[str] = []
        resources: list[SurfaceResourceSummary] = []
        if docker_cli:
            details.append(f"Docker CLI detected at {docker_cli}.")
            containers = self.runner.run(["docker", "ps", "--format", "json"], timeout=20)
            if containers.ok:
                records = self._json_records(containers.stdout)
                for record in records:
                    title = str(record.get("Names") or record.get("ID") or "container")
                    resource_details = []
                    if record.get("Image"):
                        resource_details.append(f"Image: {record['Image']}")
                    if record.get("Ports"):
                        resource_details.append(f"Ports: {record['Ports']}")
                    if record.get("RunningFor"):
                        resource_details.append(f"Running: {record['RunningFor']}")
                    resources.append(
                        SurfaceResourceSummary(
                            kind="container",
                            title=title,
                            status=str(record.get("State") or record.get("Status") or "running"),
                            details=resource_details,
                        )
                    )
                if records:
                    details.append(f"{len(records)} running container(s) detected.")
            else:
                details.append("Docker container listing was unavailable to the current HostMate runtime.")
        if socket_paths:
            details.extend([f"Docker socket present at {path}." for path in socket_paths])
        present = bool(docker_cli or socket_paths or service.present or socket_unit.present)
        active = service.active_state == "active" or socket_unit.active_state == "active"
        summary = None
        if resources:
            summary = f"{len(resources)} running container(s) detected."
        elif present:
            summary = "Docker is present, but no running container summary was available in this snapshot."
        return HostSurfaceDetection(
            surface_id="docker",
            title="Docker Engine",
            category="containers",
            present=present,
            active=active,
            summary=summary,
            details=details,
            resources=self._limit_resources(resources),
            units=[service, socket_unit],
            interference_notes=(
                ["Docker is present. HostMate must not take ownership of containers, images, networks, or published ports by default."]
                if present
                else []
            ),
        )

    def _detect_compose_surface(self) -> HostSurfaceDetection:
        details: list[str] = []
        resources: list[SurfaceResourceSummary] = []
        present = False
        active = False
        docker_cli = shutil.which("docker")
        if docker_cli:
            version = self.runner.run(["docker", "compose", "version"], timeout=20)
            if version.ok:
                present = True
                version_line = version.stdout.strip().splitlines()[0] if version.stdout.strip() else "Docker Compose plugin detected."
                details.append(version_line)
                projects = self.runner.run(["docker", "compose", "ls", "--format", "json"], timeout=20)
                if projects.ok:
                    records = self._json_records(projects.stdout)
                    if records:
                        active = True
                        details.append(f"{len(records)} running Docker Compose project(s) detected.")
                        for record in records:
                            resource_details = []
                            if record.get("ConfigFiles"):
                                resource_details.append(f"Config files: {record['ConfigFiles']}")
                            if record.get("Status"):
                                resource_details.append(f"Status: {record['Status']}")
                            resources.append(
                                SurfaceResourceSummary(
                                    kind="compose-project",
                                    title=str(record.get("Name") or "compose-project"),
                                    status=str(record.get("Status") or "running"),
                                    details=resource_details,
                                )
                            )
                else:
                    details.append("Docker Compose project listing was unavailable to the current HostMate runtime.")
        standalone = shutil.which("docker-compose")
        if standalone:
            present = True
            details.append(f"Legacy docker-compose binary detected at {standalone}.")
        summary = None
        if resources:
            summary = f"{len(resources)} active Docker Compose project(s) detected."
        elif present:
            summary = "Compose is present, but no active project summary was available in this snapshot."
        return HostSurfaceDetection(
            surface_id="compose",
            title="Docker Compose",
            category="containers",
            present=present,
            active=active,
            summary=summary,
            details=details,
            resources=self._limit_resources(resources),
            interference_notes=(
                ["Compose is present. HostMate must not rewrite compose stacks or project state unless explicitly scoped."]
                if present
                else []
            ),
        )

    def _detect_nginx_surface(self) -> HostSurfaceDetection:
        unit = self._systemd_probe("nginx.service")
        conf_dir = Path("/etc/nginx")
        details: list[str] = []
        resources: list[SurfaceResourceSummary] = []
        if self._path_exists(conf_dir):
            details.append("nginx configuration directory exists at /etc/nginx.")
            enabled_dir = conf_dir / "sites-enabled"
            if self._path_exists(enabled_dir):
                site_entries = self._safe_child_names(enabled_dir)
                if site_entries:
                    details.append(f"{len(site_entries)} enabled nginx site entry(ies) detected.")
                    resources = [
                        SurfaceResourceSummary(kind="nginx-site", title=name, status="enabled")
                        for name in site_entries
                    ]
        present = unit.present or self._path_exists(conf_dir)
        active = unit.active_state == "active"
        summary = None
        if resources:
            summary = f"{len(resources)} enabled nginx site entry(ies) detected."
        elif present:
            summary = "nginx is present, but no enabled site summary was available in this snapshot."
        return HostSurfaceDetection(
            surface_id="nginx",
            title="nginx",
            category="edge",
            present=present,
            active=active,
            summary=summary,
            details=details,
            resources=self._limit_resources(resources),
            units=[unit],
            interference_notes=(
                ["nginx is present. HostMate must not rewrite reverse-proxy config or claim 80/443 ownership by default."]
                if present
                else []
            ),
        )

    def _detect_caddy_surface(self) -> HostSurfaceDetection:
        unit = self._systemd_probe("caddy.service")
        binary = shutil.which("caddy")
        conf_dir = Path("/etc/caddy")
        caddyfile = conf_dir / "Caddyfile"
        details: list[str] = []
        resources: list[SurfaceResourceSummary] = []
        if binary:
            details.append(f"Caddy binary detected at {binary}.")
        if self._path_exists(caddyfile):
            details.append("Caddyfile exists at /etc/caddy/Caddyfile.")
            resources.append(
                SurfaceResourceSummary(
                    kind="caddy-config",
                    title="Caddyfile",
                    status="configured",
                    details=["Path: /etc/caddy/Caddyfile"],
                )
            )
        elif self._path_exists(conf_dir):
            details.append("Caddy configuration directory exists at /etc/caddy.")
        present = bool(unit.present or binary or self._path_exists(conf_dir) or self._path_exists(caddyfile))
        active = unit.active_state == "active"
        summary = None
        if resources:
            summary = "Caddy configuration is present."
        elif present:
            summary = "Caddy is present, but no Caddyfile summary was available in this snapshot."
        return HostSurfaceDetection(
            surface_id="caddy",
            title="Caddy",
            category="edge",
            present=present,
            active=active,
            summary=summary,
            details=details,
            resources=self._limit_resources(resources),
            units=[unit],
            interference_notes=(
                ["Caddy is present. HostMate must not rewrite reverse-proxy config or claim 80/443 ownership by default."]
                if present
                else []
            ),
        )

    def _detect_apache_surface(self) -> HostSurfaceDetection:
        units = [self._systemd_probe("apache2.service"), self._systemd_probe("httpd.service")]
        present_units = [unit for unit in units if unit.present]
        conf_dirs = [Path("/etc/apache2"), Path("/etc/httpd")]
        details: list[str] = []
        resources: list[SurfaceResourceSummary] = []
        for conf_dir in conf_dirs:
            if self._path_exists(conf_dir):
                details.append(f"Apache configuration directory exists at {conf_dir}.")
        enabled_dir = Path("/etc/apache2/sites-enabled")
        if self._path_exists(enabled_dir):
            site_entries = self._safe_child_names(enabled_dir)
            if site_entries:
                details.append(f"{len(site_entries)} enabled Apache site entry(ies) detected.")
                resources = [
                    SurfaceResourceSummary(kind="apache-site", title=name, status="enabled")
                    for name in site_entries
                ]
        present = bool(
            present_units
            or any(self._path_exists(path) for path in conf_dirs)
            or shutil.which("apache2")
            or shutil.which("httpd")
        )
        active = any(unit.active_state == "active" for unit in present_units)
        summary = None
        if resources:
            summary = f"{len(resources)} enabled Apache site entry(ies) detected."
        elif present:
            summary = "Apache is present, but no enabled site summary was available in this snapshot."
        return HostSurfaceDetection(
            surface_id="apache",
            title="Apache HTTP Server",
            category="edge",
            present=present,
            active=active,
            summary=summary,
            details=details,
            resources=self._limit_resources(resources),
            units=present_units,
            interference_notes=(
                ["Apache is present. HostMate must not rewrite reverse-proxy config or claim 80/443 ownership by default."]
                if present
                else []
            ),
        )

    def _detect_ufw_surface(self) -> HostSurfaceDetection:
        ufw_binary = shutil.which("ufw")
        details: list[str] = []
        resources: list[SurfaceResourceSummary] = []
        present = bool(ufw_binary or Path("/etc/ufw").exists())
        active = False
        if ufw_binary:
            details.append(f"ufw detected at {ufw_binary}.")
            status = self.runner.run(["ufw", "status"], timeout=20)
            if status.stdout:
                lines = [line.strip() for line in status.stdout.strip().splitlines() if line.strip()]
                first_line = lines[0]
                details.append(first_line)
                active = "Status: active" in status.stdout
                default_line = next((line for line in lines if line.startswith("Default:")), None)
                if default_line is not None:
                    resources.append(
                        SurfaceResourceSummary(
                            kind="firewall-policy",
                            title="Default policy",
                            status="active" if active else "inactive",
                            details=[default_line],
                        )
                    )
        summary = None
        if resources:
            summary = "UFW default policy details are available in this snapshot."
        elif present:
            summary = "UFW is present."
        return HostSurfaceDetection(
            surface_id="ufw",
            title="UFW firewall",
            category="firewall",
            present=present,
            active=active,
            summary=summary,
            details=details,
            resources=resources,
            interference_notes=(
                ["UFW is present. HostMate must not change firewall policy or exposed ports without explicit scope."]
                if present
                else []
            ),
        )

    def _detect_fail2ban_surface(self) -> HostSurfaceDetection:
        unit = self._systemd_probe("fail2ban.service")
        binary = shutil.which("fail2ban-client")
        details: list[str] = []
        resources: list[SurfaceResourceSummary] = []
        present = bool(binary or unit.present)
        active = unit.active_state == "active"
        if binary:
            details.append(f"fail2ban-client detected at {binary}.")
            status = self.runner.run(["fail2ban-client", "status"], timeout=20)
            if status.ok and status.stdout.strip():
                lines = [line.strip() for line in status.stdout.strip().splitlines() if line.strip()]
                details.append(lines[0])
                jail_line = next((line for line in lines if "Jail list:" in line), None)
                if jail_line is not None:
                    _, _, value = jail_line.partition("Jail list:")
                    normalized = value.replace("\\t", " ")
                    jails = [item.strip(" \t`") for item in normalized.split(",") if item.strip(" \t`")]
                    if jails:
                        details.append(f"{len(jails)} fail2ban jail(s) detected.")
                        resources = [
                            SurfaceResourceSummary(kind="jail", title=jail, status="configured")
                            for jail in jails
                        ]
        summary = None
        if resources:
            summary = f"{len(resources)} fail2ban jail(s) detected."
        elif present:
            summary = "fail2ban is present."
        return HostSurfaceDetection(
            surface_id="fail2ban",
            title="fail2ban",
            category="security",
            present=present,
            active=active,
            summary=summary,
            details=details,
            resources=self._limit_resources(resources),
            units=[unit],
            interference_notes=(
                ["fail2ban is present. HostMate must not mutate jail policy or ban logic without explicit scope."]
                if present
                else []
            ),
        )

    def _detect_vpn_surface(self) -> HostSurfaceDetection:
        units: list[SystemdUnitDetection] = []
        for pattern in (
            "tailscaled.service",
            "wg-quick@*.service",
            "openvpn*.service",
            "xray*.service",
            "amnezia*.service",
            "strongswan*.service",
            "ipsec.service",
            "ocserv.service",
            "sing-box*.service",
        ):
            if "*" in pattern:
                units.extend(self._systemd_pattern_units(pattern))
            else:
                units.append(self._systemd_probe(pattern))
        deduped_units = [unit for unit in {item.unit: item for item in units}.values() if unit.present]
        resources = [
            SurfaceResourceSummary(kind="service", title=unit.unit, status=unit.active_state)
            for unit in deduped_units
        ]
        details = [f"Detected VPN-related unit: {unit.unit} ({unit.active_state})." for unit in deduped_units]

        container_resources, container_details = self._vpn_container_resources()
        interface_resources, interface_details = self._vpn_interface_resources()
        resources.extend(container_resources)
        resources.extend(interface_resources)
        details.extend(container_details)
        details.extend(interface_details)

        present = bool(deduped_units or container_resources or interface_resources)
        active = any(unit.active_state == "active" for unit in deduped_units) or bool(container_resources or interface_resources)
        summary = None
        if resources:
            summary = f"{len(resources)} VPN-related resource(s) detected."
        return HostSurfaceDetection(
            surface_id="vpn",
            title="VPN services",
            category="network",
            present=present,
            active=active,
            summary=summary,
            details=details,
            resources=self._limit_resources(resources),
            units=deduped_units,
            interference_notes=(
                ["VPN-related services are present. HostMate must not change tunnels, routes, listeners, or concealment layers without explicit scope."]
                if present
                else []
            ),
        )

    def _vpn_container_resources(self) -> tuple[list[SurfaceResourceSummary], list[str]]:
        resources: list[SurfaceResourceSummary] = []
        details: list[str] = []
        for record in self._docker_container_records():
            name = str(record.get("Names") or record.get("Name") or record.get("ID") or "container")
            image = str(record.get("Image") or "")
            haystack = f"{name} {image}".lower()
            if not any(keyword in haystack for keyword in VPN_CONTAINER_KEYWORDS):
                continue
            status = str(record.get("State") or record.get("Status") or "running")
            resource_details = []
            if image:
                resource_details.append(f"Image: {image}")
            if record.get("Ports"):
                resource_details.append(f"Ports: {record['Ports']}")
            resources.append(
                SurfaceResourceSummary(
                    kind="container",
                    title=name,
                    status=status,
                    details=resource_details,
                )
            )
            details.append(f"Detected VPN-related container: {name} ({status}).")
        return self._limit_resources(resources), details[:6]

    def _vpn_interface_resources(self) -> tuple[list[SurfaceResourceSummary], list[str]]:
        resources: list[SurfaceResourceSummary] = []
        details: list[str] = []
        if shutil.which("ip") is not None:
            result = self.runner.run(["ip", "-br", "addr"], timeout=20)
            if result.ok:
                for line in result.stdout.splitlines():
                    parts = line.split()
                    if len(parts) < 2:
                        continue
                    name = parts[0]
                    normalized_name = name.lower()
                    if not any(normalized_name.startswith(prefix) for prefix in VPN_INTERFACE_PREFIXES):
                        continue
                    status = parts[1]
                    addresses = parts[2:]
                    resources.append(
                        SurfaceResourceSummary(
                            kind="interface",
                            title=name,
                            status=status,
                            details=[f"Addresses: {' '.join(addresses)}"] if addresses else [],
                        )
                    )
                    details.append(f"Detected VPN-like network interface: {name} ({status}).")
        if resources:
            return self._limit_resources(resources), details[:6]

        # `ip` uses AF_NETLINK, which the hardened web service intentionally does not allow.
        # /sys/class/net keeps tunnel-interface detection available without widening the sandbox.
        for name in self._safe_child_names(Path("/sys/class/net")):
            normalized_name = name.lower()
            if not any(normalized_name.startswith(prefix) for prefix in VPN_INTERFACE_PREFIXES):
                continue
            status = self._safe_text(Path("/sys/class/net") / name / "operstate") or "unknown"
            resources.append(
                SurfaceResourceSummary(
                    kind="interface",
                    title=name,
                    status=status.upper(),
                )
            )
            details.append(f"Detected VPN-like network interface: {name} ({status}).")
        return self._limit_resources(resources), details[:6]

    def _detect_remote_access_surface(self) -> HostSurfaceDetection:
        units = [self._systemd_probe("ssh.service"), self._systemd_probe("sshd.service")]
        deduped_units = [unit for unit in {item.unit: item for item in units}.values() if unit.present]
        binary = shutil.which("sshd")
        config_path = Path("/etc/ssh/sshd_config")
        config_dir = Path("/etc/ssh")
        details: list[str] = []
        if binary:
            details.append(f"sshd binary detected at {binary}.")
        if self._path_exists(config_path):
            details.append("OpenSSH server config exists at /etc/ssh/sshd_config.")
        elif self._path_exists(config_dir):
            details.append("OpenSSH configuration directory exists at /etc/ssh.")
        for unit in deduped_units:
            details.append(f"Detected remote-access unit: {unit.unit} ({unit.active_state}).")

        resources = [
            SurfaceResourceSummary(kind="service", title=unit.unit, status=unit.active_state)
            for unit in deduped_units
        ]
        present = bool(binary or deduped_units or self._path_exists(config_path) or self._path_exists(config_dir))
        active = any(unit.active_state == "active" for unit in deduped_units)
        summary = None
        if resources:
            summary = f"{len(resources)} remote-access service unit(s) detected."
        elif present:
            summary = "Remote-access configuration is present."
        return HostSurfaceDetection(
            surface_id="remote_access",
            title="Remote access services",
            category="access",
            present=present,
            active=active,
            summary=summary,
            details=details,
            resources=self._limit_resources(resources),
            units=deduped_units,
            interference_notes=(
                [
                    "Remote-access services are present. HostMate must not change SSH listeners, authentication, firewall exposure, or access packages without explicit scope."
                ]
                if present
                else []
            ),
        )

    def _detect_external_control_plane_surface(self) -> HostSurfaceDetection:
        docker_records = self._docker_container_records()
        resources: list[SurfaceResourceSummary] = []
        units: list[SystemdUnitDetection] = []

        for definition in EXTERNAL_CONTROL_PLANE_DEFINITIONS:
            title = str(definition["title"])
            tool_units = [self._systemd_probe(unit) for unit in definition["units"]]
            present_units = [unit for unit in tool_units if unit.present]
            active_units = [unit for unit in present_units if unit.active_state == "active"]
            units.extend(present_units)

            details: list[str] = []
            for unit in present_units:
                details.append(f"Unit: {unit.unit} ({unit.active_state}).")

            for binary in definition["binaries"]:
                binary_path = shutil.which(str(binary))
                if binary_path:
                    details.append(f"Binary: {binary_path}.")

            for raw_path in definition["paths"]:
                path = Path(str(raw_path))
                if self._path_exists(path):
                    details.append(f"Path: {path}.")

            matched_containers = self._matching_control_plane_containers(
                docker_records,
                tuple(str(keyword) for keyword in definition["container_keywords"]),
            )
            details.extend(matched_containers)

            if not details:
                continue

            active = bool(active_units or matched_containers)
            resources.append(
                SurfaceResourceSummary(
                    kind="external-control-tool",
                    title=title,
                    status="active" if active else "present",
                    details=details[:6],
                )
            )

        summary = None
        if resources:
            summary = f"{len(resources)} external control/admin tool(s) detected."

        return HostSurfaceDetection(
            surface_id="external_control_planes",
            title="External control/admin tools",
            category="control-plane",
            present=bool(resources),
            active=any(resource.status == "active" for resource in resources),
            summary=summary,
            details=[summary] if summary else [],
            resources=self._limit_resources(resources, limit=10),
            units=units,
            interference_notes=(
                [
                    "External control/admin tools are present. HostMate must treat their managed resources as operator-owned and prefer read-only detection or link-out over duplicate control actions."
                ]
                if resources
                else []
            ),
        )

    def _docker_container_records(self) -> list[dict[str, Any]]:
        if shutil.which("docker") is None:
            return []
        containers = self.runner.run(["docker", "ps", "--format", "json"], timeout=20)
        if not containers.ok:
            return []
        return self._json_records(containers.stdout)

    @staticmethod
    def _matching_control_plane_containers(records: list[dict[str, Any]], keywords: tuple[str, ...]) -> list[str]:
        matches: list[str] = []
        normalized_keywords = tuple(keyword.lower() for keyword in keywords)
        for record in records:
            name = str(record.get("Names") or record.get("Name") or record.get("ID") or "container")
            image = str(record.get("Image") or "")
            status = str(record.get("State") or record.get("Status") or "running")
            haystack = f"{name} {image}".lower()
            if not any(keyword in haystack for keyword in normalized_keywords):
                continue
            label = name
            if image:
                label = f"{name} ({image})"
            matches.append(f"Container: {label} [{status}].")
        return matches[:4]


class FactStateStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or (default_data_dir() / "facts-state.json")

    def load(self) -> FactStateRecord | None:
        try:
            if not self.path.exists():
                return None
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            return FactStateRecord.model_validate(payload)
        except (OSError, json.JSONDecodeError, ValueError):
            return None

    def save(self, snapshot: FactSnapshot) -> None:
        record = FactStateRecord(
            collected_at=snapshot.collected_at,
            state_token=snapshot.observation.state_token,
            state_markers=snapshot.state_markers,
        )
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(
                json.dumps(record.model_dump(mode="json"), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            harden_private_runtime_file(self.path, PRIVATE_FACT_STATE_FILE_MODE)
        except OSError:
            return


class FactMonitor:
    def __init__(self, collector: FactCollector | None = None, state_store: FactStateStore | None = None) -> None:
        self.collector = collector or FactCollector()
        self.state_store = state_store or FactStateStore()

    def collect(self) -> FactSnapshot:
        snapshot = self.collector.collect()
        previous = self.state_store.load()
        if previous is None:
            self.state_store.save(snapshot)
            return snapshot
        change_reasons = self._change_reasons(previous, snapshot)
        observed = snapshot.model_copy(
            update={
                "observation": snapshot.observation.model_copy(
                    update={
                        "previous_state_token": previous.state_token if previous is not None else None,
                        "previous_collected_at": previous.collected_at if previous is not None else None,
                        "changed_since_last_observation": bool(change_reasons),
                        "change_reasons": change_reasons,
                    }
                )
            }
        )
        return observed

    def acknowledge_current(self) -> FactSnapshot:
        snapshot = self.collector.collect()
        self.state_store.save(snapshot)
        return snapshot

    @staticmethod
    def _change_reasons(previous: FactStateRecord | None, current: FactSnapshot) -> list[str]:
        if previous is None:
            return []
        reasons: list[str] = []
        previous_markers = previous.state_markers
        current_markers = current.state_markers
        if (
            previous_markers.distro_id != current_markers.distro_id
            or previous_markers.distro_version_id != current_markers.distro_version_id
            or previous_markers.supported_for_execute != current_markers.supported_for_execute
        ):
            reasons.append("The detected distro or execution support state changed since HostMate last observed it.")
        if previous_markers.boot_id != current_markers.boot_id:
            reasons.append("The host boot cycle changed since HostMate last observed it.")
        if previous_markers.package_db_mtime != current_markers.package_db_mtime:
            reasons.append("The dpkg package database changed since HostMate last observed it.")
        if (
            previous_markers.package_log_mtime != current_markers.package_log_mtime
            or previous_markers.apt_history_mtime != current_markers.apt_history_mtime
        ):
            reasons.append("Package activity was recorded since HostMate last observed it.")
        if previous_markers.apt_update_success_mtime != current_markers.apt_update_success_mtime:
            reasons.append("APT metadata refresh state changed since HostMate last observed it.")
        if previous_markers.pending_updates != current_markers.pending_updates:
            reasons.append("Pending update count changed since HostMate last observed it.")
        if previous_markers.reboot_required != current_markers.reboot_required:
            reasons.append("Reboot-required state changed since HostMate last observed it.")
        if previous_markers.logrotate_present != current_markers.logrotate_present:
            reasons.append("The presence of logrotate changed since HostMate last observed it.")
        if previous_markers.failed_systemd_units != current_markers.failed_systemd_units:
            reasons.append("Failed systemd unit state changed since HostMate last observed it.")
        if previous.state_token != current.observation.state_token and not reasons:
            reasons.append("HostMate detected actionable system drift since the previous observation.")
        return reasons
