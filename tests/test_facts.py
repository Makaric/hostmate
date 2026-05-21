from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from hostmate.facts import FactCollector, FactMonitor
from hostmate.models import (
    CommandResult,
    DistroInfo,
    FactObservation,
    FactSnapshot,
    FactStateRecord,
    SystemdUnitDetection,
    SystemStateMarkers,
)
from hostmate.shell import ShellRunner


class SurfaceRunner(ShellRunner):
    def run(self, command: list[str], timeout: int = 300):  # type: ignore[override]
        stdout = ""
        if command[:3] == ["docker", "compose", "version"]:
            stdout = "Docker Compose version v2.38.0\n"
        elif command[:3] == ["docker", "compose", "ls"]:
            stdout = '[{"Name":"stack","Status":"running(2)","ConfigFiles":"compose.yaml"}]\n'
        elif command[:3] == ["docker", "ps", "--format"]:
            stdout = (
                '{"ID":"abc123","Names":"app","Image":"ghcr.io/example/app:1.0","Ports":"80/tcp","Status":"Up 5 minutes","State":"running","RunningFor":"5 minutes"}\n'
                '{"ID":"def456","Names":"worker","Image":"ghcr.io/example/worker:1.0","Ports":"","Status":"Up 5 minutes","State":"running","RunningFor":"5 minutes"}\n'
            )
        elif command[:2] == ["ufw", "status"]:
            stdout = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
        elif command[:2] == ["fail2ban-client", "status"]:
            stdout = "Status\n|- Number of jail:\\t1\n`- Jail list:\\tsshd\n"
        elif command[:3] == ["apt-get", "-s", "upgrade"]:
            stdout = "Inst openssl [1.0] (1.1 Debian:12/stable)\n"
        elif command[:3] == ["apt", "list", "--upgradable"]:
            stdout = (
                "Listing...\n"
                "openssl/stable 1.1 amd64 [upgradable from: 1.0]\n"
                "ufw/stable 0.36 amd64 [upgradable from: 0.35]\n"
            )
        return CommandResult(ok=True, command=command, returncode=0, stdout=stdout, stderr="", duration_ms=1)


class ControlPlaneRunner(ShellRunner):
    def run(self, command: list[str], timeout: int = 300):  # type: ignore[override]
        stdout = ""
        if command[:3] == ["docker", "ps", "--format"]:
            stdout = (
                '{"ID":"p1","Names":"portainer","Image":"portainer/portainer-ce:latest","Status":"Up 2 hours","State":"running"}\n'
                '{"ID":"c1","Names":"coolify","Image":"ghcr.io/coollabsio/coolify:latest","Status":"Up 2 hours","State":"running"}\n'
            )
        return CommandResult(ok=True, command=command, returncode=0, stdout=stdout, stderr="", duration_ms=1)


class VpnContainerRunner(ShellRunner):
    def run(self, command: list[str], timeout: int = 300):  # type: ignore[override]
        stdout = ""
        if command[:3] == ["docker", "ps", "--format"]:
            stdout = (
                '{"ID":"vpn1","Names":"amnezia-xray","Image":"amnezia-xray","Ports":"0.0.0.0:443->443/tcp","Status":"Up 55 minutes","State":"running"}\n'
            )
        elif command[:3] == ["ip", "-br", "addr"]:
            stdout = (
                "lo UNKNOWN 127.0.0.1/8 ::1/128\n"
                "ens3 UP 203.0.113.45/32 fe80::5054:ff:fe75:4a61/64\n"
                "docker0 UP 172.17.0.1/16\n"
                "amn0 UP 172.29.172.1/24 fe80::5c77:a7ff:fe0b:80c8/64\n"
            )
        return CommandResult(ok=True, command=command, returncode=0, stdout=stdout, stderr="", duration_ms=1)


class VpnSandboxRunner(ShellRunner):
    def run(self, command: list[str], timeout: int = 300):  # type: ignore[override]
        if command[:3] == ["ip", "-br", "addr"]:
            return CommandResult(ok=False, command=command, returncode=1, stdout="", stderr="socket: address family not supported", duration_ms=1)
        return CommandResult(ok=True, command=command, returncode=0, stdout="", stderr="", duration_ms=1)


class HealthRunner(ShellRunner):
    def run(self, command: list[str], timeout: int = 300):  # type: ignore[override]
        stdout = ""
        if command[:3] == ["systemctl", "list-units", "--failed"]:
            stdout = "broken.service loaded failed failed Broken Service\n"
        elif command[:4] == ["journalctl", "-b", "-p", "err..alert"]:
            stdout = (
                "Apr 24 20:00:00 host kernel: amdgpu 0000:03:00.0: [drm] *ERROR* flip_done timed out\n"
                "Apr 24 20:01:00 host app: failed login password=plain-secret token=raw-token\n"
            )
        return CommandResult(ok=True, command=command, returncode=0, stdout=stdout, stderr="", duration_ms=1)


def test_collect_detects_non_interference_surfaces(monkeypatch) -> None:
    collector = FactCollector(runner=SurfaceRunner())
    monkeypatch.setattr(
        "hostmate.facts.detect_distro",
        lambda: DistroInfo(id="debian", version_id="12", pretty_name="Debian 12", supported=True, family="debian"),
    )
    monkeypatch.setattr(
        "hostmate.facts.shutil.which",
        lambda name: {
            "apt-get": "/usr/bin/apt-get",
            "apt": "/usr/bin/apt",
            "docker": "/usr/bin/docker",
            "caddy": "/usr/bin/caddy",
            "ufw": "/usr/sbin/ufw",
            "fail2ban-client": "/usr/bin/fail2ban-client",
            "logrotate": "/usr/sbin/logrotate",
        }.get(name),
    )
    monkeypatch.setattr(
        collector,
        "_systemd_probe",
        lambda unit: {
            "docker.service": SystemdUnitDetection(unit=unit, present=True, enabled_state="enabled", active_state="active"),
            "docker.socket": SystemdUnitDetection(unit=unit, present=True, enabled_state="enabled", active_state="active"),
            "nginx.service": SystemdUnitDetection(unit=unit, present=True, enabled_state="enabled", active_state="active"),
            "caddy.service": SystemdUnitDetection(unit=unit, present=True, enabled_state="enabled", active_state="inactive"),
            "apache2.service": SystemdUnitDetection(unit=unit, present=True, enabled_state="enabled", active_state="active"),
            "fail2ban.service": SystemdUnitDetection(unit=unit, present=True, enabled_state="enabled", active_state="active"),
            "tailscaled.service": SystemdUnitDetection(unit=unit, present=True, enabled_state="enabled", active_state="active"),
        }.get(unit, SystemdUnitDetection(unit=unit)),
    )
    monkeypatch.setattr(
        collector,
        "_systemd_pattern_units",
        lambda pattern: [SystemdUnitDetection(unit="wg-quick@awg.service", present=True, enabled_state="enabled", active_state="active")]
        if pattern == "wg-quick@*.service"
        else [],
    )
    monkeypatch.setattr(
        "hostmate.facts.Path.exists",
        lambda self: str(self)
        in {
            "/etc/nginx",
            "/etc/caddy",
            "/etc/caddy/Caddyfile",
            "/etc/apache2",
            "/etc/ufw",
            "/var/run/docker.sock",
        },
    )
    monkeypatch.setattr(
        collector,
        "_path_exists",
        lambda path: str(path).replace("\\", "/")
        in {
            "/etc/nginx",
            "/etc/caddy",
            "/etc/caddy/Caddyfile",
            "/etc/apache2",
            "/etc/ufw",
            "/var/run/docker.sock",
        },
    )
    monkeypatch.setattr("hostmate.facts.platform.node", lambda: "surface-host")

    facts = collector.collect()

    surfaces = {surface.surface_id: surface for surface in facts.detected_surfaces}
    assert {"docker", "compose", "nginx", "caddy", "apache", "ufw", "fail2ban", "vpn"} <= set(surfaces)
    assert surfaces["docker"].active is True
    assert surfaces["docker"].summary == "2 running container(s) detected."
    assert [resource.title for resource in surfaces["docker"].resources] == ["app", "worker"]
    assert surfaces["compose"].active is True
    assert surfaces["compose"].summary == "1 active Docker Compose project(s) detected."
    assert [resource.title for resource in surfaces["compose"].resources] == ["stack"]
    assert surfaces["nginx"].present is True
    assert surfaces["caddy"].present is True
    assert surfaces["caddy"].active is False
    assert surfaces["caddy"].resources[0].title == "Caddyfile"
    assert surfaces["apache"].active is True
    assert surfaces["ufw"].active is True
    assert surfaces["ufw"].resources[0].title == "Default policy"
    assert surfaces["fail2ban"].active is True
    assert surfaces["fail2ban"].resources[0].title == "sshd"
    assert surfaces["vpn"].present is True
    assert surfaces["vpn"].resources[0].title == "tailscaled.service"
    assert any("must not change tunnels" in note for note in surfaces["vpn"].interference_notes)
    assert [item.package for item in facts.package_state.upgradable_packages] == ["openssl", "ufw"]
    assert facts.package_state.upgradable_packages[1].summary == "ufw 0.35 -> 0.36"


def test_external_control_plane_surface_detects_known_admin_tools(monkeypatch) -> None:
    collector = FactCollector(runner=ControlPlaneRunner())
    monkeypatch.setattr(
        "hostmate.facts.shutil.which",
        lambda name: {
            "docker": "/usr/bin/docker",
            "cockpit-bridge": "/usr/bin/cockpit-bridge",
            "yunohost": "/usr/bin/yunohost",
        }.get(name),
    )
    monkeypatch.setattr(
        collector,
        "_systemd_probe",
        lambda unit: {
            "cockpit.socket": SystemdUnitDetection(
                unit=unit,
                present=True,
                enabled_state="enabled",
                active_state="active",
            ),
            "webmin.service": SystemdUnitDetection(
                unit=unit,
                present=True,
                enabled_state="enabled",
                active_state="active",
            ),
            "netdata.service": SystemdUnitDetection(
                unit=unit,
                present=True,
                enabled_state="enabled",
                active_state="inactive",
            ),
        }.get(unit, SystemdUnitDetection(unit=unit)),
    )
    monkeypatch.setattr("hostmate.facts.Path.exists", lambda self: str(self) in {"/etc/webmin", "/etc/netdata"})

    surface = collector._detect_external_control_plane_surface()

    resources = {resource.title: resource for resource in surface.resources}
    assert surface.present is True
    assert surface.active is True
    assert surface.surface_id == "external_control_planes"
    assert {"Cockpit", "Webmin", "Portainer", "Coolify", "YunoHost", "Netdata"} <= set(resources)
    assert resources["Cockpit"].status == "active"
    assert resources["Netdata"].status == "present"
    assert any("portainer/portainer-ce" in detail for detail in resources["Portainer"].details)
    assert any("operator-owned" in note for note in surface.interference_notes)


def test_remote_access_surface_detects_ssh_units(monkeypatch) -> None:
    collector = FactCollector(runner=SurfaceRunner())
    monkeypatch.setattr("hostmate.facts.shutil.which", lambda name: "/usr/sbin/sshd" if name == "sshd" else None)
    monkeypatch.setattr(
        collector,
        "_systemd_probe",
        lambda unit: {
            "ssh.service": SystemdUnitDetection(
                unit=unit,
                present=True,
                enabled_state="enabled",
                active_state="active",
            ),
        }.get(unit, SystemdUnitDetection(unit=unit)),
    )
    monkeypatch.setattr("hostmate.facts.Path.exists", lambda self: str(self) == "/etc/ssh/sshd_config")

    surface = collector._detect_remote_access_surface()

    assert surface.present is True
    assert surface.active is True
    assert surface.surface_id == "remote_access"
    assert surface.resources[0].title == "ssh.service"
    assert any("access packages" in note for note in surface.interference_notes)


def test_vpn_surface_detects_amnezia_container_and_tunnel_interface(monkeypatch) -> None:
    collector = FactCollector(runner=VpnContainerRunner())
    monkeypatch.setattr(
        "hostmate.facts.shutil.which",
        lambda name: {
            "docker": "/usr/bin/docker",
            "ip": "/usr/sbin/ip",
        }.get(name),
    )

    surface = collector._detect_vpn_surface()

    resources = {(resource.kind, resource.title): resource for resource in surface.resources}
    assert surface.present is True
    assert surface.active is True
    assert surface.summary == "2 VPN-related resource(s) detected."
    assert ("container", "amnezia-xray") in resources
    assert ("interface", "amn0") in resources
    assert any("0.0.0.0:443->443/tcp" in detail for detail in resources[("container", "amnezia-xray")].details)
    assert any("172.29.172.1/24" in detail for detail in resources[("interface", "amn0")].details)
    assert any("must not change tunnels" in note for note in surface.interference_notes)


def test_vpn_interface_detection_falls_back_to_sysfs_when_netlink_is_blocked(monkeypatch) -> None:
    collector = FactCollector(runner=VpnSandboxRunner())
    monkeypatch.setattr("hostmate.facts.shutil.which", lambda name: "/usr/sbin/ip" if name == "ip" else None)
    monkeypatch.setattr(
        collector,
        "_safe_child_names",
        lambda path: ["lo", "ens3", "docker0", "amn0"] if str(path).replace("\\", "/") == "/sys/class/net" else [],
    )
    monkeypatch.setattr(
        collector,
        "_safe_text",
        lambda path: "up" if str(path).replace("\\", "/") == "/sys/class/net/amn0/operstate" else None,
    )

    surface = collector._detect_vpn_surface()

    assert surface.present is True
    assert surface.active is True
    assert surface.resources[0].kind == "interface"
    assert surface.resources[0].title == "amn0"
    assert surface.resources[0].status == "UP"


def test_collect_omits_surfaces_when_nothing_detected(monkeypatch) -> None:
    collector = FactCollector(runner=SurfaceRunner())
    monkeypatch.setattr(
        "hostmate.facts.detect_distro",
        lambda: DistroInfo(id="debian", version_id="12", pretty_name="Debian 12", supported=True, family="debian"),
    )
    monkeypatch.setattr("hostmate.facts.shutil.which", lambda name: "/usr/bin/apt-get" if name == "apt-get" else None)
    monkeypatch.setattr(collector, "_systemd_probe", lambda unit: SystemdUnitDetection(unit=unit))
    monkeypatch.setattr(collector, "_systemd_pattern_units", lambda pattern: [])
    monkeypatch.setattr(collector, "_safe_child_names", lambda path: [])
    monkeypatch.setattr("hostmate.facts.Path.exists", lambda self: False)
    monkeypatch.setattr("hostmate.facts.platform.node", lambda: "clean-host")

    facts = collector.collect()

    assert facts.detected_surfaces == []


def test_runtime_health_collects_failed_units_and_recent_errors(monkeypatch) -> None:
    collector = FactCollector(runner=HealthRunner())
    monkeypatch.setattr(
        "hostmate.facts.shutil.which",
        lambda name: f"/usr/bin/{name}" if name in {"systemctl", "journalctl"} else None,
    )
    monkeypatch.setattr("hostmate.facts.Path.exists", lambda self: self.as_posix() == "/run/systemd/system")
    monkeypatch.setattr(collector, "_load_average", lambda: (4.0, 2.0, 1.0))
    monkeypatch.setattr(collector, "_memory_snapshot", lambda: (8 * 1024, 1024, 12.5))

    health = collector._runtime_health()

    assert health.load_1m == 4.0
    assert health.memory_available_percent == 12.5
    assert health.failed_units[0].unit == "broken.service"
    assert health.failed_units[0].description == "Broken Service"
    assert "flip_done timed out" in health.recent_errors[0].message
    assert "plain-secret" not in health.recent_errors[1].message
    assert "raw-token" not in health.recent_errors[1].message
    assert "password=[redacted]" in health.recent_errors[1].message
    assert "token=[redacted]" in health.recent_errors[1].message


def test_failed_unit_state_changes_are_observation_drift() -> None:
    previous = FactStateRecord(
        collected_at=datetime.now(timezone.utc),
        state_token="old-token",
        state_markers=SystemStateMarkers(failed_systemd_units=[]),
    )
    current = FactSnapshot(
        host="test-host",
        distro=DistroInfo(id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"),
        supported_for_execute=True,
        state_markers=SystemStateMarkers(failed_systemd_units=["broken.service"]),
        observation=FactObservation(state_token="new-token"),
    )

    reasons = FactMonitor._change_reasons(previous, current)

    assert "Failed systemd unit state changed since HostMate last observed it." in reasons


def test_docker_surface_ignores_permission_denied_socket_probe(monkeypatch) -> None:
    collector = FactCollector(runner=SurfaceRunner())
    monkeypatch.setattr("hostmate.facts.shutil.which", lambda name: "/usr/bin/apt-get" if name == "apt-get" else None)
    monkeypatch.setattr(collector, "_systemd_probe", lambda unit: SystemdUnitDetection(unit=unit))

    def fake_exists(self: Path) -> bool:
        if str(self) == "/run/user/0/docker.sock":
            raise PermissionError("denied")
        return False

    monkeypatch.setattr("hostmate.facts.Path.exists", fake_exists)

    surface = collector._detect_docker_surface()

    assert surface.present is False


def test_json_records_parses_array_and_json_lines() -> None:
    collector = FactCollector(runner=SurfaceRunner())

    from_array = collector._json_records('[{"Name":"one"},{"Name":"two"}]')
    from_lines = collector._json_records('{"Name":"one"}\n{"Name":"two"}\n')

    assert [item["Name"] for item in from_array] == ["one", "two"]
    assert [item["Name"] for item in from_lines] == ["one", "two"]


def test_latest_apt_history_entry_parses_last_transaction(tmp_path: Path) -> None:
    collector = FactCollector(runner=SurfaceRunner())
    history = tmp_path / "history.log"
    history.write_text(
        "Start-Date: 2026-04-23  11:14:46\n"
        "Commandline: /usr/bin/unattended-upgrade\n"
        "Upgrade: jq:amd64 (1.0, 1.1)\n"
        "End-Date: 2026-04-23  11:14:47\n\n"
        "Start-Date: 2026-04-23  11:14:49\n"
        "Commandline: apt-get autoremove -y\n"
        "Requested-By: codex (1000)\n"
        "Remove: python3-fastapi:amd64 (0.101.0-3)\n"
        "End-Date: 2026-04-23  11:14:50\n",
        encoding="utf-8",
    )

    entry = collector._latest_apt_history_entry(history)

    assert entry is not None
    assert entry.start_at == "2026-04-23  11:14:49"
    assert entry.end_at == "2026-04-23  11:14:50"
    assert entry.commandline == "apt-get autoremove -y"
    assert entry.requested_by == "codex (1000)"
    assert entry.actions == ["Remove: python3-fastapi:amd64 (0.101.0-3)"]


def test_latest_dpkg_change_entry_prefers_package_mutation_lines(tmp_path: Path) -> None:
    collector = FactCollector(runner=SurfaceRunner())
    dpkg_log = tmp_path / "dpkg.log"
    dpkg_log.write_text(
        "2026-04-23 14:06:25 status unpacked hostmate:amd64 0.1.0-8\n"
        "2026-04-23 14:06:25 upgrade hostmate:amd64 0.1.0-8 0.1.0-9\n"
        "2026-04-23 14:06:26 configure hostmate:amd64 0.1.0-9 0.1.0-9\n"
        "2026-04-23 14:06:29 status installed hostmate:amd64 0.1.0-9\n",
        encoding="utf-8",
    )

    entry = collector._latest_dpkg_change_entry(dpkg_log)

    assert entry is not None
    assert entry.source == "dpkg-log"
    assert entry.timestamp == "2026-04-23T14:06:25Z"
    assert entry.action == "upgrade"
    assert entry.package == "hostmate:amd64"
    assert entry.from_version == "0.1.0-8"
    assert entry.to_version == "0.1.0-9"
    assert entry.summary == "upgrade hostmate:amd64 0.1.0-8 -> 0.1.0-9"


def test_upgradable_packages_parser_handles_localized_suffixes() -> None:
    collector = FactCollector(runner=SurfaceRunner())
    collector.runner.run = lambda command, timeout=300: CommandResult(  # type: ignore[method-assign]
        ok=True,
        command=command,
        returncode=0,
        stdout=(
            "Вывод списка…\n"
            "ubuntu-pro-client/noble-updates 37.2ubuntu~24.04 amd64 [может быть обновлён с: 37.1ubuntu0~24.04]\n"
            "ubuntu-pro-client-l10n/noble-updates 37.2ubuntu~24.04 amd64 [может быть обновлён с: 37.1ubuntu0~24.04]\n"
        ),
        stderr="",
        duration_ms=1,
    )

    updates = collector._upgradable_packages()

    assert [item.package for item in updates] == ["ubuntu-pro-client", "ubuntu-pro-client-l10n"]
    assert updates[0].current_version == "37.1ubuntu0~24.04"
    assert updates[0].candidate_version == "37.2ubuntu~24.04"
