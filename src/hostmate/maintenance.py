from __future__ import annotations

import os
import shlex
import shutil
from pathlib import Path

from .models import MaintenancePreflight, MaintenanceProfile, MaintenanceReport, PlannedCommand
from .shell import ShellRunner


class MaintenancePlanner:
    def __init__(
        self,
        runner: ShellRunner | None = None,
        *,
        journal_max_use: str = "500M",
        require_root: bool = True,
    ) -> None:
        self.runner = runner or ShellRunner(env={"DEBIAN_FRONTEND": "noninteractive"})
        self.journal_max_use = journal_max_use
        self.require_root = require_root

    def _current_user_lacks_required_privileges(self) -> bool:
        if not self.require_root or os.name != "posix":
            return False
        geteuid = getattr(os, "geteuid", None)
        if geteuid is None:
            return False
        return geteuid() != 0

    def _blocking_apt_processes(self, output: str) -> list[str]:
        blocking_names = {"apt", "apt-get", "dpkg", "unattended-upgrade"}
        blocking: list[str] = []
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            _, _, command_line = line.partition(" ")
            if not command_line:
                command_line = line
            try:
                argv = shlex.split(command_line)
            except ValueError:
                argv = command_line.split()
            if not argv:
                continue
            first_token = Path(argv[0]).name
            if first_token in blocking_names:
                blocking.append(line)
        return blocking

    def preflight(self) -> MaintenancePreflight:
        reasons: list[str] = []
        root_usage = shutil.disk_usage("/")
        if root_usage.free < 512 * 1024 * 1024:
            reasons.append("Less than 512MB free on root filesystem.")
        if self._current_user_lacks_required_privileges():
            reasons.append("Current process is not running as root; maintenance actions require elevated privileges.")
        if shutil.which("pgrep"):
            lock_check = self.runner.run(["pgrep", "-fa", "apt|dpkg|unattended-upgrade"], timeout=10)
            blocking = self._blocking_apt_processes(lock_check.stdout) if lock_check.ok else []
            if blocking:
                reasons.append("Another apt/dpkg maintenance process is already running.")
        return MaintenancePreflight(ok=not reasons, reasons=reasons)

    def security_first_commands(self) -> list[PlannedCommand]:
        return [
            PlannedCommand(command=["apt-get", "update"], timeout=600, summary="Refresh APT package metadata."),
            PlannedCommand(command=["unattended-upgrade"], timeout=1800, summary="Install available security updates."),
            PlannedCommand(command=["apt-get", "autoremove", "-y"], timeout=900, summary="Remove unused packages."),
            PlannedCommand(command=["apt-get", "autoclean", "-y"], timeout=900, summary="Clean cached package files."),
            PlannedCommand(command=["journalctl", "--rotate"], timeout=60, summary="Rotate active journal files."),
            PlannedCommand(
                command=["journalctl", f"--vacuum-size={self.journal_max_use}"],
                timeout=120,
                summary="Trim archived journals to the configured size limit.",
            ),
        ]

    def package_metadata_refresh_commands(self) -> list[PlannedCommand]:
        return [
            PlannedCommand(
                command=["apt-get", "update"],
                timeout=600,
                summary="Refresh APT package metadata without installing, removing, or upgrading packages.",
            ),
        ]

    def full_maintenance_commands(self) -> list[PlannedCommand]:
        return [
            PlannedCommand(
                command=[
                    "/bin/sh",
                    "-lc",
                    "export DEBIAN_FRONTEND=noninteractive && "
                    "apt-get update && apt-get upgrade -y && apt-get autoremove -y && apt-get autoclean -y",
                ],
                timeout=2400,
                summary="Run the full noninteractive apt maintenance chain.",
            ),
            PlannedCommand(command=["journalctl", "--rotate"], timeout=60, summary="Rotate active journal files."),
            PlannedCommand(
                command=["journalctl", f"--vacuum-size={self.journal_max_use}"],
                timeout=120,
                summary="Trim archived journals to the configured size limit.",
            ),
        ]

    def journal_cleanup_commands(self) -> list[PlannedCommand]:
        return [
            PlannedCommand(command=["journalctl", "--rotate"], timeout=60, summary="Rotate active journal files."),
            PlannedCommand(
                command=["journalctl", f"--vacuum-size={self.journal_max_use}"],
                timeout=120,
                summary="Trim archived journals to the configured size limit.",
            ),
        ]

    def _run_commands(self, commands: list[PlannedCommand]) -> list:
        return [self.runner.run(command.command, timeout=command.timeout) for command in commands]

    def security_first(self) -> MaintenanceReport:
        report = MaintenanceReport(
            profile=MaintenanceProfile.SECURITY_FIRST,
            preflight=self.preflight(),
        )
        if not report.preflight.ok:
            report.notes.append("Security-first maintenance blocked by preflight.")
            return report
        report.command_results.extend(self._run_commands(self.security_first_commands()))
        report.reboot_required = Path("/run/reboot-required").exists()
        report.package_summary = "Security-first maintenance completed."
        report.cleanup_summary = "APT cache cleanup and journal vacuum completed."
        report.completed_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
        return report

    def full_maintenance(self) -> MaintenanceReport:
        report = MaintenanceReport(
            profile=MaintenanceProfile.FULL_MAINTENANCE,
            preflight=self.preflight(),
        )
        if not report.preflight.ok:
            report.notes.append("Full maintenance blocked by preflight.")
            return report
        report.command_results.extend(self._run_commands(self.full_maintenance_commands()))
        report.reboot_required = Path("/run/reboot-required").exists()
        report.package_summary = "Full maintenance completed."
        report.cleanup_summary = "APT autoremove/autoclean and journal cleanup completed."
        report.completed_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
        return report

    def package_metadata_refresh(self) -> MaintenanceReport:
        report = MaintenanceReport(
            profile=MaintenanceProfile.PACKAGE_METADATA_REFRESH,
            preflight=self.preflight(),
        )
        if not report.preflight.ok:
            report.notes.append("Package metadata refresh blocked by preflight.")
            return report
        report.command_results.extend(self._run_commands(self.package_metadata_refresh_commands()))
        report.reboot_required = Path("/run/reboot-required").exists()
        report.package_summary = "Package metadata refreshed without package installation."
        report.cleanup_summary = "No package cleanup requested."
        report.completed_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
        return report

    def journal_cleanup(self) -> MaintenanceReport:
        report = MaintenanceReport(
            profile=MaintenanceProfile.SECURITY_FIRST,
            preflight=self.preflight(),
        )
        if not report.preflight.ok:
            report.notes.append("Journal cleanup blocked by preflight.")
            return report
        report.command_results.extend(self._run_commands(self.journal_cleanup_commands()))
        report.package_summary = "No package operations requested."
        report.cleanup_summary = "Journal rotation and vacuum completed."
        report.completed_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
        return report
