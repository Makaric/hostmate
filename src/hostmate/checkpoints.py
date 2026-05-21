from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from .audit import AuditStore
from .config import default_data_dir
from .models import CheckpointRecord, FactSnapshot, HostMateSettings, utc_now
from .shell import ShellRunner


class CheckpointError(RuntimeError):
    pass


class CheckpointManager:
    def __init__(self, root_dir: Path | None = None, runner: ShellRunner | None = None) -> None:
        self.root_dir = root_dir or (default_data_dir() / "checkpoints")
        self.runner = runner or ShellRunner()

    def create_pre_action_checkpoint(
        self,
        *,
        action_id: str,
        actor: str,
        facts: FactSnapshot,
        settings: HostMateSettings,
        audit: AuditStore,
    ) -> CheckpointRecord:
        created_at = utc_now()
        checkpoint_id = self._checkpoint_id(created_at, action_id)
        directory = self.root_dir / checkpoint_id
        manifest_path = directory / "manifest.json"

        try:
            (directory / "facts").mkdir(parents=True, exist_ok=False)
            (directory / "audit").mkdir(parents=True, exist_ok=False)
            (directory / "packages").mkdir(parents=True, exist_ok=False)
            (directory / "systemd").mkdir(parents=True, exist_ok=False)
            (directory / "system").mkdir(parents=True, exist_ok=False)
        except OSError as exc:
            raise CheckpointError(f"Failed to create checkpoint directory for {action_id}.") from exc

        warnings: list[str] = []

        self._write_json(directory / "facts" / "snapshot.json", facts.model_dump(mode="json"))
        self._write_json(directory / "audit" / "recent.json", [entry.model_dump(mode="json") for entry in audit.list_recent(25)])
        self._write_json(directory / "settings.redacted.json", settings.redacted())
        self._write_text(directory / "system" / "hostname.txt", f"{facts.host}\n")

        self._copy_if_exists(Path("/etc/os-release"), directory / "system" / "os-release")

        warnings.extend(
            self._capture_command(
                directory / "packages" / "dpkg-query.json",
                ["dpkg-query", "-W", "-f=${Package}\t${Version}\n"],
                timeout=120,
            )
        )
        warnings.extend(
            self._capture_command(
                directory / "packages" / "apt-mark-manual.json",
                ["apt-mark", "showmanual"],
                timeout=60,
            )
        )
        warnings.extend(
            self._capture_command(
                directory / "systemd" / "running-services.json",
                ["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"],
                timeout=60,
            )
        )
        warnings.extend(
            self._capture_command(
                directory / "systemd" / "enabled-unit-files.json",
                ["systemctl", "list-unit-files", "--state=enabled", "--no-pager", "--no-legend"],
                timeout=60,
            )
        )

        manifest = {
            "checkpoint_id": checkpoint_id,
            "created_at": created_at.isoformat(),
            "action_id": action_id,
            "actor": actor,
            "host": facts.host,
            "observed_state_token": facts.observation.state_token,
            "distro": facts.distro.model_dump(mode="json"),
            "package_state": facts.package_state.model_dump(mode="json"),
            "detected_surfaces": [surface.model_dump(mode="json") for surface in facts.detected_surfaces],
            "warnings": warnings,
        }
        self._write_json(manifest_path, manifest)

        return CheckpointRecord(
            checkpoint_id=checkpoint_id,
            created_at=created_at,
            action_id=action_id,
            actor=actor,
            host=facts.host,
            observed_state_token=facts.observation.state_token,
            directory=str(directory),
            manifest_path=str(manifest_path),
            warnings=warnings,
        )

    @staticmethod
    def _checkpoint_id(created_at, action_id: str) -> str:
        safe_action = re.sub(r"[^a-zA-Z0-9._-]+", "-", action_id).strip("-") or "action"
        return f"{created_at.strftime('%Y%m%dT%H%M%SZ')}-{safe_action}"

    @staticmethod
    def _write_text(path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    @staticmethod
    def _write_json(path: Path, payload: object) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    @staticmethod
    def _copy_if_exists(source: Path, destination: Path) -> None:
        if source.exists():
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(source.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")

    def _capture_command(self, output_path: Path, command: list[str], timeout: int) -> list[str]:
        if not command:
            return []
        binary = command[0]
        if Path(binary).is_absolute():
            available = Path(binary).exists()
        else:
            available = shutil.which(binary) is not None
        if not available:
            self._write_json(
                output_path,
                {"command": command, "available": False, "stdout": "", "stderr": "", "returncode": None},
            )
            return [f"{binary} was not available while creating checkpoint {output_path.parent.parent.name}."]

        result = self.runner.run(command, timeout=timeout)
        self._write_json(
            output_path,
            {
                "command": result.command,
                "returncode": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "duration_ms": result.duration_ms,
            },
        )
        if result.ok:
            return []
        return [f"{binary} returned {result.returncode} while creating checkpoint {output_path.parent.parent.name}."]
