from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .config import SettingsStore
from .maintenance import MaintenancePlanner
from .models import MaintenanceReport

ROOT_REQUIRED_REASON = "Current process is not running as root; maintenance actions require elevated privileges."
DEFAULT_SOCKET_PATH = Path(os.environ.get("HOSTMATE_PRIVILEGED_SOCKET_PATH", "/run/hostmate-exec.sock"))
DEFAULT_RUNTIME_DIR = Path(os.environ.get("HOSTMATE_PRIVILEGED_RUNTIME_DIR", "/run/hostmate"))
REQUEST_ID_RE = re.compile(r"^[0-9a-f]{32}$")
ACTOR_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
MAX_REQUEST_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
ALLOWED_ACTIONS = {
    "refresh_package_metadata",
    "run_security_maintenance",
    "run_full_maintenance",
    "rotate_journal",
}


class PrivilegedExecutionError(RuntimeError):
    pass


class ExecutionBackend(Protocol):
    provides_privileged_execution: bool

    def execute(self, action_id: str, actor: str = "ui") -> MaintenanceReport:
        ...


def default_privileged_socket_path() -> Path:
    return DEFAULT_SOCKET_PATH


def runtime_dir() -> Path:
    return DEFAULT_RUNTIME_DIR


def request_file_path(request_id: str) -> Path:
    return runtime_dir() / "requests" / f"{request_id}.json"


def result_file_path(request_id: str) -> Path:
    return runtime_dir() / "results" / f"{request_id}.json"


def execute_planner_action(planner: MaintenancePlanner, action_id: str) -> MaintenanceReport:
    if action_id == "refresh_package_metadata":
        return planner.package_metadata_refresh()
    if action_id == "run_security_maintenance":
        return planner.security_first()
    if action_id == "run_full_maintenance":
        return planner.full_maintenance()
    if action_id == "rotate_journal":
        return planner.journal_cleanup()
    raise PrivilegedExecutionError(f"Unsupported privileged action '{action_id}'.")


def validate_action_id(action_id: str) -> str:
    if action_id not in ALLOWED_ACTIONS:
        raise PrivilegedExecutionError(f"Unsupported privileged action '{action_id}'.")
    return action_id


def validate_actor(actor: str) -> str:
    candidate = actor.strip() or "ui"
    if not ACTOR_RE.fullmatch(candidate):
        raise PrivilegedExecutionError("Invalid privileged execution actor.")
    return candidate


@dataclass
class LocalPlannerExecutor:
    planner: MaintenancePlanner
    provides_privileged_execution: bool = False

    def execute(self, action_id: str, actor: str = "ui") -> MaintenanceReport:
        del actor
        return execute_planner_action(self.planner, action_id)


@dataclass
class SystemdBrokerExecutionClient:
    socket_path: Path = DEFAULT_SOCKET_PATH
    provides_privileged_execution: bool = True

    def execute(self, action_id: str, actor: str = "ui") -> MaintenanceReport:
        payload = {"action_id": validate_action_id(action_id), "actor": validate_actor(actor)}
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.connect(str(self.socket_path))
                client.sendall(json.dumps(payload).encode("utf-8"))
                client.shutdown(socket.SHUT_WR)
                response_bytes = b""
                while True:
                    chunk = client.recv(65536)
                    if not chunk:
                        break
                    response_bytes += chunk
                    if len(response_bytes) > MAX_RESPONSE_BYTES:
                        raise PrivilegedExecutionError("Privileged execution broker response exceeded the maximum size.")
        except FileNotFoundError as exc:
            raise PrivilegedExecutionError(
                f"Privileged execution socket is unavailable at {self.socket_path}."
            ) from exc
        except OSError as exc:
            raise PrivilegedExecutionError(f"Privileged execution request failed: {exc}") from exc
        if not response_bytes:
            raise PrivilegedExecutionError("Privileged execution broker returned an empty response.")
        try:
            response = json.loads(response_bytes.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise PrivilegedExecutionError("Privileged execution broker returned invalid JSON.") from exc
        if not response.get("ok"):
            raise PrivilegedExecutionError(str(response.get("error", "Privileged execution failed.")))
        try:
            return MaintenanceReport.model_validate(response["report"])
        except Exception as exc:  # pragma: no cover - defensive parse guard
            raise PrivilegedExecutionError("Privileged execution broker returned an invalid report payload.") from exc


def privileged_socket_available(path: Path | None = None) -> bool:
    candidate = path or default_privileged_socket_path()
    if os.name != "posix" or not candidate.exists():
        return False
    try:
        mode = candidate.stat().st_mode
    except OSError:
        return False
    if not stat.S_ISSOCK(mode):
        return False
    return os.access(candidate, os.W_OK)


def sanitized_request_id(value: str) -> str:
    if not REQUEST_ID_RE.fullmatch(value):
        raise PrivilegedExecutionError("Invalid privileged request id.")
    return value


def _ensure_runtime_subdirs() -> None:
    for directory in (runtime_dir(), runtime_dir() / "requests", runtime_dir() / "results"):
        directory.mkdir(parents=True, exist_ok=True)
        desired_mode = 0o770 if directory == runtime_dir() else 0o700
        os.chmod(directory, desired_mode)
        chown = getattr(shutil, "chown", None)
        if callable(chown):
            try:
                chown(directory, user="root", group="hostmate")
            except (LookupError, PermissionError, OSError):
                pass


def _write_json(path: Path, payload: dict[str, object]) -> None:
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.chmod(tmp_path, 0o600)
    tmp_path.replace(path)
    os.chmod(path, 0o600)


def _read_request_from_stdin() -> dict[str, object]:
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES:
        raise PrivilegedExecutionError("Privileged execution request exceeds the maximum size.")
    if not raw:
        raise PrivilegedExecutionError("Privileged execution request is empty.")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise PrivilegedExecutionError("Privileged execution request is not valid JSON.") from exc
    if not isinstance(payload, dict):
        raise PrivilegedExecutionError("Privileged execution request must be a JSON object.")
    return payload


def run_exec_broker(argv: list[str] | None = None) -> int:
    del argv
    try:
        if os.name != "posix" or getattr(os, "geteuid", lambda: 1)() != 0:
            raise PrivilegedExecutionError("Privileged execution broker must run as root on POSIX.")
        payload = _read_request_from_stdin()
        action_id = validate_action_id(str(payload.get("action_id", "")).strip())
        actor = validate_actor(str(payload.get("actor", "ui")))
        request_id = secrets.token_hex(16)
        _ensure_runtime_subdirs()
        request_path = request_file_path(request_id)
        result_path = result_file_path(request_id)
        _write_json(
            request_path,
            {
                "request_id": request_id,
                "action_id": action_id,
                "actor": actor,
            },
        )
        unit_name = f"hostmate-request@{request_id}.service"
        started = subprocess.run(
            ["systemctl", "start", unit_name],
            capture_output=True,
            text=True,
            check=False,
            timeout=3600,
        )
        response_payload: dict[str, object]
        if result_path.exists():
            response_payload = json.loads(result_path.read_text(encoding="utf-8"))
        elif started.returncode != 0:
            raise PrivilegedExecutionError(
                started.stderr.strip() or started.stdout.strip() or f"Failed to start {unit_name}."
            )
        else:
            raise PrivilegedExecutionError(f"Privileged execution produced no result file for {request_id}.")
        if response_payload.get("ok") and started.returncode == 0:
            request_path.unlink(missing_ok=True)
            result_path.unlink(missing_ok=True)
        sys.stdout.write(json.dumps(response_payload, ensure_ascii=False))
        sys.stdout.flush()
        return 0 if response_payload.get("ok") else 1
    except PrivilegedExecutionError as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        sys.stdout.flush()
        return 1


def run_apply_request(argv: list[str] | None = None) -> int:
    request_id = sanitized_request_id((argv or [None])[0] or "")
    _ensure_runtime_subdirs()
    request_path = request_file_path(request_id)
    result_path = result_file_path(request_id)
    if not request_path.exists():
        _write_json(result_path, {"ok": False, "error": f"Request file missing for {request_id}."})
        return 1
    try:
        request_stat = request_path.stat()
        if not stat.S_ISREG(request_stat.st_mode):
            raise PrivilegedExecutionError("Privileged execution request is not a regular file.")
        if request_stat.st_uid != 0:
            raise PrivilegedExecutionError("Privileged execution request file is not owned by root.")
        if request_stat.st_mode & 0o077:
            raise PrivilegedExecutionError("Privileged execution request file permissions are too broad.")
        request_payload = json.loads(request_path.read_text(encoding="utf-8"))
        action_id = validate_action_id(str(request_payload.get("action_id", "")).strip())
        validate_actor(str(request_payload.get("actor", "ui")))
        settings = SettingsStore().load()
        planner = MaintenancePlanner(journal_max_use=settings.journald_max_use, require_root=True)
        report = execute_planner_action(planner, action_id)
        _write_json(result_path, {"ok": True, "report": report.model_dump(mode="json")})
        return 0 if report.preflight.ok else 1
    except Exception as exc:
        _write_json(result_path, {"ok": False, "error": str(exc)})
        return 1
