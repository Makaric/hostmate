from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import shlex
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Any


SKIP_DIR_NAMES = {".venv", ".pytest_cache", "__pycache__", ".runtime", "build", "dist"}
SKIP_DIR_PREFIXES = ("pytest-cache-files-",)
SKIP_SUFFIXES = {".pyc", ".pyo"}
LIFECYCLE_UNITS = (
    "hostmate-web.service",
    "hostmate-exec.socket",
    "hostmate-maintenance.timer",
)
SENSITIVE_REPORT_KEYS = {
    "approval_token",
    "api_key",
    "openai_api_key",
    "email_password",
    "notification_email_password",
    "notification_telegram_bot_token",
    "notification_webhook_url",
    "notification_webhook_secret",
    "observed_state_token",
    "password",
    "request_token",
    "telegram_bot_token",
    "webhook_url",
    "webhook_secret",
    "x_hostmate_request_token",
}
SUDO_STDIN_PATTERN = re.compile(r"(printf\s+'%s\\n'\s+)(.*?)(\s+\|\s+sudo\s+-S)")
JSON_TOKEN_FIELD_PATTERN = re.compile(
    r'("(?i:approval_token|request_token|observed_state_token|x_hostmate_request_token)"\s*:\s*")[^"]*(")'
)
HTML_REQUEST_TOKEN_PATTERN = re.compile(
    r'(<input\b[^>]*\bname=["\']request_token["\'][^>]*\bvalue=["\'])[^"\']*(["\'])',
    flags=re.IGNORECASE,
)
TOKEN_ASSIGNMENT_PATTERN = re.compile(
    r"\b(?i:(approval_token|request_token|observed_state_token|x-hostmate-request-token))=([^&\s]+)"
)
TOKEN_HEADER_PATTERN = re.compile(r"\b(?i:(X-HostMate-Request-Token\s*[:=]\s*))([^,\s]+)")
EXPECTED_DATA_FLOW_CHANNEL_IDS = {
    "local-web-ui",
    "privileged-socket",
    "openai-proposals",
    "telegram-webhook-ingress",
    "operator-webhook-ingress",
    "telegram-notifications",
    "webhook-notifications",
    "smtp-notifications",
    "apt-repositories",
}
DATA_FLOW_STATUS_VALUES = {"active", "available", "blocked", "disabled", "local-only", "review"}
DATA_FLOW_FORBIDDEN_SECRET_MARKERS = {
    "smtp-secret-validation",
    "telegram-secret-validation",
    "webhook-secret-validation",
    "123456:telegram-secret-validation",
    "sk-test",
}
EXPECTED_NOTIFICATION_EVENT_POLICY = {
    "action.execute": ("notification_event_action_executed", "notifications.eventPolicy.actionExecute"),
    "action.blocked": ("notification_event_action_blocked", "notifications.eventPolicy.actionBlocked"),
    "maintenance.run": ("notification_event_maintenance_completed", "notifications.eventPolicy.maintenanceRun"),
    "maintenance.blocked": ("notification_event_maintenance_blocked", "notifications.eventPolicy.maintenanceBlocked"),
}
EXPECTED_NOTIFICATION_CHANNEL_POLICY = {
    "email": ["maintenance.run"],
    "telegram": ["action.blocked"],
    "webhook": ["maintenance.blocked"],
}


def sensitive_report_key(key: Any) -> bool:
    normalized = str(key).lower().replace("-", "_")
    return normalized in SENSITIVE_REPORT_KEYS


def redact_sensitive_text(value: str) -> str:
    value = SUDO_STDIN_PATTERN.sub(r"\1[redacted]\3", value)
    value = JSON_TOKEN_FIELD_PATTERN.sub(r"\1[redacted]\2", value)
    value = HTML_REQUEST_TOKEN_PATTERN.sub(r"\1[redacted]\2", value)
    value = TOKEN_ASSIGNMENT_PATTERN.sub(lambda match: f"{match.group(1)}=[redacted]", value)
    return TOKEN_HEADER_PATTERN.sub(lambda match: f"{match.group(1)}[redacted]", value)


def redact_sensitive_values(value: Any) -> Any:
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if isinstance(value, list):
        return [redact_sensitive_values(item) for item in value]
    if isinstance(value, dict):
        return {
            key: "[redacted]" if sensitive_report_key(key) else redact_sensitive_values(item)
            for key, item in value.items()
        }
    return value


def candidate_version_from_changelog(changelog_path: Path) -> str:
    text = changelog_path.read_text(encoding="utf-8")
    match = re.search(r"^hostmate \(([^)]+)\)", text, flags=re.MULTILINE)
    if match is None:
        raise ValueError(f"Could not find a package version in {changelog_path}")
    return match.group(1)


def candidate_package_name(version: str, arch: str = "amd64") -> str:
    return f"hostmate_{version}_{arch}.deb"


def ssh_target(host: str, username: str) -> str:
    return f"{username}@{host}"


def parse_guest(value: str) -> tuple[str, str]:
    if "=" not in value:
        raise argparse.ArgumentTypeError("guest entries must look like name=host")
    name, host = value.split("=", 1)
    name = name.strip()
    host = host.strip()
    if not name or not host:
        raise argparse.ArgumentTypeError("guest name and host must both be non-empty")
    return name, host


def should_skip_path(repo_root: Path, path: Path) -> bool:
    relative = path.relative_to(repo_root)
    parts = relative.parts
    if any(part in SKIP_DIR_NAMES for part in parts):
        return True
    if any(part.startswith(prefix) for part in parts for prefix in SKIP_DIR_PREFIXES):
        return True
    if any(part.startswith(".") for part in parts):
        return True
    if path.suffix in SKIP_SUFFIXES:
        return True
    return path.is_symlink()


def build_source_archive(repo_root: Path, archive_path: Path) -> Path:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "w:gz") as tar:
        for path in sorted(repo_root.rglob("*")):
            if should_skip_path(repo_root, path):
                continue
            tar.add(path, arcname=path.relative_to(repo_root).as_posix())
    return archive_path


def load_password(
    *,
    explicit: str | None,
    env_name: str | None,
    prompt_label: str,
    required: bool,
) -> str | None:
    if explicit:
        return explicit
    if env_name:
        from_env = os.environ.get(env_name)
        if from_env:
            return from_env
    if not required:
        return None
    return getpass.getpass(f"{prompt_label}: ")


def run(client: Any, command: str, *, check: bool = True, timeout: int = 1800) -> dict[str, Any]:
    stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
    rc = stdout.channel.recv_exit_status()
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    result = redact_sensitive_values({"command": command, "returncode": rc, "stdout": out, "stderr": err})
    if check and rc != 0:
        raise RuntimeError(json.dumps(result, ensure_ascii=False, indent=2))
    return result


def run_subprocess(command: list[str], *, check: bool = True, timeout: int = 1800) -> dict[str, Any]:
    completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    result = redact_sensitive_values({
        "command": " ".join(command),
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    })
    if check and completed.returncode != 0:
        raise RuntimeError(json.dumps(result, ensure_ascii=False, indent=2))
    return result


def validate_adjacent_guidance_payload(payload: dict[str, Any]) -> None:
    if not isinstance(payload.get("headline"), str):
        raise RuntimeError("adjacent-guidance payload did not include a string headline")
    if not isinstance(payload.get("items"), list):
        raise RuntimeError("adjacent-guidance payload did not include an items list")
    for field in ("action_required_count", "caution_count", "protective_count"):
        if not isinstance(payload.get(field), int):
            raise RuntimeError(f"adjacent-guidance payload did not include integer {field}")


def validate_adjacent_proposals_payload(payload: dict[str, Any]) -> None:
    if not isinstance(payload.get("headline"), str):
        raise RuntimeError("adjacent-proposals payload did not include a string headline")
    if not isinstance(payload.get("items"), list):
        raise RuntimeError("adjacent-proposals payload did not include an items list")
    for field in ("urgent_count", "review_count", "watch_count"):
        if not isinstance(payload.get(field), int):
            raise RuntimeError(f"adjacent-proposals payload did not include integer {field}")
    proposal_ids = [item.get("proposal_id") for item in payload["items"] if isinstance(item, dict)]
    if "surface-blocked-maintenance" in proposal_ids and "scoped-metadata-refresh" not in proposal_ids:
        raise RuntimeError("adjacent-proposals payload blocked broad maintenance without a scoped metadata refresh proposal")


def validate_operator_inbox_payload(payload: dict[str, Any]) -> None:
    if not isinstance(payload.get("headline"), str):
        raise RuntimeError("operator-inbox payload did not include a string headline")
    for field in ("changed_count", "blocked_count", "review_count", "watch_count"):
        if not isinstance(payload.get(field), int):
            raise RuntimeError(f"operator-inbox payload did not include integer {field}")
    for field in ("changed_now", "blocked_now", "review_next", "watch_items"):
        if not isinstance(payload.get(field), list):
            raise RuntimeError(f"operator-inbox payload did not include a {field} list")
    blocked_ids = [
        item.get("inbox_id")
        for item in payload["blocked_now"]
        if isinstance(item, dict)
    ]
    review_ids = [
        item.get("inbox_id")
        for item in payload["review_next"]
        if isinstance(item, dict)
    ]
    if "surface-blocked-maintenance" in blocked_ids and "scoped-metadata-refresh" not in review_ids:
        raise RuntimeError("operator-inbox payload blocked broad maintenance without a scoped metadata refresh review item")


def validate_host_health_payload(payload: dict[str, Any]) -> None:
    if payload.get("status") not in {"ok", "watch", "attention"}:
        raise RuntimeError("host-health payload did not include a recognized status")
    if not isinstance(payload.get("headline"), str):
        raise RuntimeError("host-health payload did not include a string headline")
    for field in ("load_status", "memory_status"):
        if payload.get(field) not in {"unknown", "ok", "watch", "attention"}:
            raise RuntimeError(f"host-health payload did not include a recognized {field}")
    for field in ("failed_unit_count", "recent_error_count"):
        if not isinstance(payload.get(field), int):
            raise RuntimeError(f"host-health payload did not include integer {field}")
    if not isinstance(payload.get("items"), list):
        raise RuntimeError("host-health payload did not include an items list")
    for item in payload["items"]:
        if not isinstance(item, dict):
            raise RuntimeError("host-health item was not an object")
        if item.get("severity") not in {"watch", "attention"}:
            raise RuntimeError("host-health item did not include a recognized severity")
        if not isinstance(item.get("health_id"), str) or not item.get("health_id"):
            raise RuntimeError("host-health item did not include health_id")
        if not isinstance(item.get("signals"), list):
            raise RuntimeError("host-health item did not include signals")


def validate_maintenance_readiness_payload(payload: dict[str, Any]) -> None:
    if payload.get("status") not in {"ready", "review", "blocked"}:
        raise RuntimeError("maintenance-readiness payload did not include a recognized status")
    if not isinstance(payload.get("headline"), str):
        raise RuntimeError("maintenance-readiness payload did not include a string headline")
    if not isinstance(payload.get("execution_mode"), str):
        raise RuntimeError("maintenance-readiness payload did not include execution_mode")
    for field in (
        "supported_for_execute",
        "fact_stale",
        "broad_maintenance_blocked",
        "scoped_metadata_refresh_available",
    ):
        if not isinstance(payload.get(field), bool):
            raise RuntimeError(f"maintenance-readiness payload did not include boolean {field}")
    for field in ("fact_age_seconds", "blocker_count", "review_count", "watch_count"):
        if not isinstance(payload.get(field), int):
            raise RuntimeError(f"maintenance-readiness payload did not include integer {field}")
    items = payload.get("items")
    if not isinstance(items, list):
        raise RuntimeError("maintenance-readiness payload did not include an items list")
    for item in items:
        if not isinstance(item, dict):
            raise RuntimeError("maintenance-readiness item was not an object")
        if item.get("severity") not in {"blocked", "review", "watch"}:
            raise RuntimeError("maintenance-readiness item did not include a recognized severity")
        if not isinstance(item.get("readiness_id"), str) or not item.get("readiness_id"):
            raise RuntimeError("maintenance-readiness item did not include readiness_id")
        if not isinstance(item.get("signals"), list):
            raise RuntimeError("maintenance-readiness item did not include signals")


def validate_control_plane_boundary_payload(payload: dict[str, Any]) -> None:
    guidance_items = [
        item for item in payload.get("adjacent_guidance", {}).get("items", []) if isinstance(item, dict)
    ]
    proposal_items = [
        item for item in payload.get("adjacent_proposals", {}).get("items", []) if isinstance(item, dict)
    ]
    review_items = [
        item for item in payload.get("operator_inbox", {}).get("review_next", []) if isinstance(item, dict)
    ]
    guidance_ids = [item.get("guidance_id") for item in guidance_items]
    proposal_ids = [item.get("proposal_id") for item in proposal_items]
    review_ids = [item.get("inbox_id") for item in review_items]
    if "external-control-planes" not in guidance_ids:
        raise RuntimeError("synthetic control-plane validation did not expose external-control-planes guidance")
    if "control-plane-boundary" not in proposal_ids:
        raise RuntimeError("synthetic control-plane validation did not expose control-plane-boundary proposal")
    if "control-plane-boundary" not in review_ids:
        raise RuntimeError("synthetic control-plane validation did not expose control-plane-boundary inbox review")
    if "control-plane-package-updates" not in proposal_ids:
        raise RuntimeError("synthetic control-plane validation did not expose control-plane-package-updates proposal")
    if "control-plane-package-updates" not in review_ids:
        raise RuntimeError("synthetic control-plane validation did not expose control-plane-package-updates inbox review")
    signals = [
        str(signal)
        for item in [*proposal_items, *review_items]
        for signal in item.get("signals", [])
        if isinstance(signal, str)
    ]
    if not any("Detected tools: Cockpit, Portainer" in signal for signal in signals):
        raise RuntimeError("synthetic control-plane validation did not preserve concrete external tool names")
    if not any("portainer 2.30.0 -> 2.30.1" in signal for signal in signals):
        raise RuntimeError("synthetic control-plane validation did not preserve external tool package update details")


def validate_access_critical_package_payload(payload: dict[str, Any]) -> None:
    proposal_items = [
        item for item in payload.get("adjacent_proposals", {}).get("items", []) if isinstance(item, dict)
    ]
    review_items = [
        item for item in payload.get("operator_inbox", {}).get("review_next", []) if isinstance(item, dict)
    ]
    proposal_ids = [item.get("proposal_id") for item in proposal_items]
    review_ids = [item.get("inbox_id") for item in review_items]
    if "access-critical-package-updates" not in proposal_ids:
        raise RuntimeError("synthetic access-critical validation did not expose access-critical-package-updates proposal")
    if "access-critical-package-updates" not in review_ids:
        raise RuntimeError("synthetic access-critical validation did not expose access-critical-package-updates inbox review")
    decision_payload = payload.get("maintenance_decision", {})
    if decision_payload.get("manual_review_count") != 1 or decision_payload.get("access_critical_count") != 1:
        raise RuntimeError("synthetic access-critical validation did not preserve maintenance-decision counts")
    signals = [
        str(signal)
        for item in [*proposal_items, *review_items]
        for signal in item.get("signals", [])
        if isinstance(signal, str)
    ]
    if not any("openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8" in signal for signal in signals):
        raise RuntimeError("synthetic access-critical validation did not preserve package update details")
    if not any("remote-access" in signal for signal in signals):
        raise RuntimeError("synthetic access-critical validation did not preserve access impact details")


def validate_edge_surface_payload(payload: dict[str, Any]) -> None:
    guidance_items = [
        item for item in payload.get("adjacent_guidance", {}).get("items", []) if isinstance(item, dict)
    ]
    proposal_items = [
        item for item in payload.get("adjacent_proposals", {}).get("items", []) if isinstance(item, dict)
    ]
    review_items = [
        item for item in payload.get("operator_inbox", {}).get("review_next", []) if isinstance(item, dict)
    ]
    blocked_items = [
        item for item in payload.get("operator_inbox", {}).get("blocked_now", []) if isinstance(item, dict)
    ]
    guidance_ids = [item.get("guidance_id") for item in guidance_items]
    proposal_ids = [item.get("proposal_id") for item in proposal_items]
    review_ids = [item.get("inbox_id") for item in review_items]
    blocked_ids = [item.get("inbox_id") for item in blocked_items]
    if "apache-configured-inactive" not in guidance_ids or "caddy-configured-inactive" not in guidance_ids:
        raise RuntimeError("synthetic edge validation did not expose inactive Apache and Caddy guidance")
    if "edge-surface-review" not in proposal_ids or "edge-surface-review" not in review_ids:
        raise RuntimeError("synthetic edge validation did not expose edge-surface-review proposal and inbox review")
    if "adjacent-stack-updates" not in proposal_ids or "adjacent-stack-updates" not in review_ids:
        raise RuntimeError("synthetic edge validation did not expose adjacent-stack update review")
    if "package-decision-blocked-maintenance" not in proposal_ids or "package-decision-blocked-maintenance" not in blocked_ids:
        raise RuntimeError("synthetic edge validation did not block broad maintenance for edge package decisions")
    decision_payload = payload.get("maintenance_decision", {})
    if decision_payload.get("manual_review_count") != 2 or decision_payload.get("adjacent_sensitive_count") != 2:
        raise RuntimeError("synthetic edge validation did not preserve edge maintenance-decision counts")
    signals = [
        str(signal)
        for item in [*guidance_items, *proposal_items, *review_items, *blocked_items]
        for signal in [*item.get("rationale", []), *item.get("signals", [])]
        if isinstance(signal, str)
    ]
    if not any("Caddyfile" in signal for signal in signals):
        raise RuntimeError("synthetic edge validation did not preserve Caddy config detail")
    if not any("caddy 2.8.4 -> 2.8.5" in signal for signal in signals):
        raise RuntimeError("synthetic edge validation did not preserve Caddy package update detail")
    if not any("apache2-bin 2.4.58 -> 2.4.59" in signal for signal in signals):
        raise RuntimeError("synthetic edge validation did not preserve Apache package update detail")


def validate_remote_access_payload(payload: dict[str, Any]) -> None:
    guidance_items = [
        item for item in payload.get("adjacent_guidance", {}).get("items", []) if isinstance(item, dict)
    ]
    proposal_items = [
        item for item in payload.get("adjacent_proposals", {}).get("items", []) if isinstance(item, dict)
    ]
    review_items = [
        item for item in payload.get("operator_inbox", {}).get("review_next", []) if isinstance(item, dict)
    ]
    watch_items = [
        item for item in payload.get("operator_inbox", {}).get("watch_items", []) if isinstance(item, dict)
    ]
    guidance_ids = [item.get("guidance_id") for item in guidance_items]
    proposal_ids = [item.get("proposal_id") for item in proposal_items]
    review_ids = [item.get("inbox_id") for item in review_items]
    watch_ids = [item.get("inbox_id") for item in watch_items]
    if "remote-access-active" not in guidance_ids:
        raise RuntimeError("synthetic remote-access validation did not expose remote-access-active guidance")
    if "access-critical-package-updates" not in proposal_ids:
        raise RuntimeError("synthetic remote-access validation did not keep SSH package updates in access-critical proposals")
    if "access-critical-package-updates" not in review_ids:
        raise RuntimeError("synthetic remote-access validation did not keep SSH package updates in access-critical inbox review")
    if "adjacent-stack-updates" in proposal_ids or "adjacent-stack-updates" in review_ids:
        raise RuntimeError("synthetic remote-access validation duplicated SSH package updates into adjacent-stack review")
    if "protective-boundaries" not in watch_ids:
        raise RuntimeError("synthetic remote-access validation did not expose protective-boundaries watch item")
    decision_payload = payload.get("maintenance_decision", {})
    if decision_payload.get("manual_review_count") != 1 or decision_payload.get("access_critical_count") != 1:
        raise RuntimeError("synthetic remote-access validation did not preserve SSH maintenance-decision counts")
    signals = [
        str(signal)
        for item in [*guidance_items, *proposal_items, *review_items, *watch_items]
        for signal in [*item.get("rationale", []), *item.get("signals", [])]
        if isinstance(signal, str)
    ]
    if not any("ssh.service" in signal for signal in signals):
        raise RuntimeError("synthetic remote-access validation did not preserve active SSH service detail")
    if not any("openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8" in signal for signal in signals):
        raise RuntimeError("synthetic remote-access validation did not preserve SSH package update detail")


def validate_update_review_payload(payload: dict[str, Any]) -> None:
    if not isinstance(payload.get("headline"), str):
        raise RuntimeError("update-review payload did not include a string headline")
    for field in ("pending_updates", "detailed_count", "adjacent_sensitive_count", "ordinary_count"):
        if not isinstance(payload.get(field), int):
            raise RuntimeError(f"update-review payload did not include integer {field}")
    if not isinstance(payload.get("detail_gap"), bool):
        raise RuntimeError("update-review payload did not include a detail_gap boolean")
    if not isinstance(payload.get("items"), list):
        raise RuntimeError("update-review payload did not include an items list")


def validate_maintenance_decision_payload(payload: dict[str, Any]) -> None:
    if not isinstance(payload.get("headline"), str):
        raise RuntimeError("maintenance-decision payload did not include a string headline")
    for field in (
        "pending_updates",
        "maintenance_candidate_count",
        "manual_review_count",
        "access_critical_count",
        "adjacent_sensitive_count",
    ):
        if not isinstance(payload.get(field), int):
            raise RuntimeError(f"maintenance-decision payload did not include integer {field}")
    for field in ("detail_gap", "broad_maintenance_blocked"):
        if not isinstance(payload.get(field), bool):
            raise RuntimeError(f"maintenance-decision payload did not include boolean {field}")
    if not isinstance(payload.get("notes"), list):
        raise RuntimeError("maintenance-decision payload did not include notes")
    items = payload.get("items")
    if not isinstance(items, list):
        raise RuntimeError("maintenance-decision payload did not include an items list")
    if (payload.get("manual_review_count", 0) > 0 or payload.get("detail_gap") is True) and not payload.get(
        "broad_maintenance_blocked"
    ):
        raise RuntimeError("maintenance-decision payload had package blockers without broad maintenance blocking")
    valid_decisions = {"maintenance-window-candidate", "manual-review"}
    for item in items:
        if not isinstance(item, dict):
            raise RuntimeError("maintenance-decision item was not an object")
        if item.get("decision") not in valid_decisions:
            raise RuntimeError("maintenance-decision item included an unknown decision")
        if not isinstance(item.get("rationale"), list):
            raise RuntimeError("maintenance-decision item did not include rationale")


def validate_scoped_action_preview_payload(payload: dict[str, Any]) -> None:
    if payload.get("action_id") != "refresh_package_metadata":
        raise RuntimeError("scoped action preview did not return refresh_package_metadata")
    commands = payload.get("planned_commands")
    if not isinstance(commands, list) or not commands:
        raise RuntimeError("scoped action preview did not include planned commands")
    first_command = commands[0].get("command") if isinstance(commands[0], dict) else None
    if first_command != ["apt-get", "update"]:
        raise RuntimeError("scoped action preview did not plan apt-get update only")
    blockers = payload.get("execution_blocked_reasons")
    if not isinstance(blockers, list):
        raise RuntimeError("scoped action preview did not include execution blockers list")


def validate_scoped_metadata_refresh_report_payload(payload: dict[str, Any]) -> None:
    if payload.get("status") not in {"not-run", "completed", "blocked", "attention"}:
        raise RuntimeError("scoped metadata refresh report did not include a recognized status")
    if not isinstance(payload.get("headline"), str):
        raise RuntimeError("scoped metadata refresh report did not include a string headline")
    if not isinstance(payload.get("command_results"), list):
        raise RuntimeError("scoped metadata refresh report did not include command_results")
    if not isinstance(payload.get("broad_maintenance_blocked"), bool):
        raise RuntimeError("scoped metadata refresh report did not include a broad_maintenance_blocked boolean")
    if not isinstance(payload.get("blocked_broad_actions"), list):
        raise RuntimeError("scoped metadata refresh report did not include blocked_broad_actions")
    if not isinstance(payload.get("notes"), list):
        raise RuntimeError("scoped metadata refresh report did not include notes")
    for command_result in payload["command_results"]:
        if not isinstance(command_result, dict):
            raise RuntimeError("scoped metadata refresh command result was not an object")
        if command_result.get("command") != ["apt-get", "update"]:
            raise RuntimeError("scoped metadata refresh report included a non-scoped command")


def validate_maintenance_status_report_payload(payload: dict[str, Any]) -> None:
    for field in ("latest_outcome", "latest_blocked", "latest_checkpoint"):
        if field not in payload:
            raise RuntimeError(f"maintenance report did not include {field}")
        if payload[field] is not None and not isinstance(payload[field], dict):
            raise RuntimeError(f"maintenance report field {field} was not an object or null")


def validate_audit_export_payload(payload: dict[str, Any]) -> None:
    if payload.get("format") != "hostmate-audit-jsonl-v1":
        raise RuntimeError("audit export did not report the expected format")
    if not isinstance(payload.get("entry_count"), int):
        raise RuntimeError("audit export did not report an integer entry_count")
    if payload.get("entry_count", 0) > 1:
        raise RuntimeError("audit export validation limit was not respected")
    if not isinstance(payload.get("sha256"), str) or len(str(payload.get("sha256"))) != 64:
        raise RuntimeError("audit export did not report a usable sha256")
    for field in ("jsonl_path", "manifest_path"):
        if not isinstance(payload.get(field), str) or not payload.get(field):
            raise RuntimeError(f"audit export did not include {field}")


def validate_support_bundle_payload(payload: dict[str, Any]) -> None:
    if payload.get("format") != "hostmate-support-bundle-v1":
        raise RuntimeError("support bundle did not report the expected format")
    for field in ("bundle_dir", "manifest_path"):
        if not isinstance(payload.get(field), str) or not payload.get(field):
            raise RuntimeError(f"support bundle did not include {field}")
    audit = payload.get("audit")
    if not isinstance(audit, dict):
        raise RuntimeError("support bundle did not include audit metadata")
    if audit.get("format") != "hostmate-audit-redacted-jsonl-v1":
        raise RuntimeError("support bundle audit metadata had the wrong format")
    if not isinstance(audit.get("sha256"), str) or len(str(audit.get("sha256"))) != 64:
        raise RuntimeError("support bundle audit metadata did not include a usable sha256")
    doctor = payload.get("doctor")
    if not isinstance(doctor, dict):
        raise RuntimeError("support bundle did not include doctor metadata")
    if doctor.get("format") != "hostmate-doctor-redacted-json-v1":
        raise RuntimeError("support bundle doctor metadata had the wrong format")
    if not isinstance(doctor.get("sha256"), str) or len(str(doctor.get("sha256"))) != 64:
        raise RuntimeError("support bundle doctor metadata did not include a usable sha256")
    archive = payload.get("archive")
    if not isinstance(archive, dict):
        raise RuntimeError("support bundle did not include archive metadata")
    if not isinstance(archive.get("sha256"), str) or len(str(archive.get("sha256"))) != 64:
        raise RuntimeError("support bundle archive metadata did not include a usable sha256")


def validate_doctor_payload(payload: dict[str, Any]) -> None:
    if payload.get("schema") != "hostmate.doctor.v1":
        raise RuntimeError("hostmate-doctor did not report hostmate.doctor.v1")
    if payload.get("failed_count") != 0:
        raise RuntimeError("hostmate-doctor reported failed checks")
    checks = payload.get("checks")
    if not isinstance(checks, list) or not checks:
        raise RuntimeError("hostmate-doctor did not return checks")
    by_id = {check.get("check_id"): check for check in checks if isinstance(check, dict)}
    required_pass_checks = {
        "package.installed",
        "settings.bind-host",
        "systemd.exec-socket",
        "systemd.web-service",
        "path.config",
        "path.etc-dir",
        "path.data-dir",
        "path.log-dir",
        "path.audit-db",
        "web.listener-exposure",
        "web.health",
    }
    # web.auth-posture is intentionally allowed to be "review" for the
    # default packaged setup (loopback bind + enforce_auth=False — the
    # INSECURE LOCAL MODE the doctor surfaces by design). Remote-mode
    # validation flows that enable enforce_auth=True elsewhere can still
    # verify web.auth-posture=pass through their own checks.
    allowed_review_checks = {"web.auth-posture"}
    missing = sorted(check_id for check_id in required_pass_checks if check_id not in by_id)
    if missing:
        raise RuntimeError(f"hostmate-doctor missing checks: {', '.join(missing)}")
    failed = [check_id for check_id in required_pass_checks if by_id[check_id].get("status") != "pass"]
    if failed:
        raise RuntimeError(f"hostmate-doctor checks did not pass: {', '.join(sorted(failed))}")
    overall = payload.get("status")
    if overall not in {"pass", "review"}:
        raise RuntimeError(f"hostmate-doctor reported overall status {overall!r}")
    if overall == "review":
        unexpected_reviews = sorted(
            check.get("check_id", "<unknown>")
            for check in checks
            if isinstance(check, dict)
            and check.get("status") == "review"
            and check.get("check_id") not in allowed_review_checks
        )
        if unexpected_reviews:
            raise RuntimeError(
                f"hostmate-doctor returned unexpected reviews: {', '.join(unexpected_reviews)}"
            )


def validate_remote_auth_runtime_payload(payload: dict[str, Any]) -> None:
    if payload.get("schema") != "hostmate.remote_auth_runtime.v1":
        raise RuntimeError("remote auth runtime smoke did not report hostmate.remote_auth_runtime.v1")
    expected = {
        "invalid_host_status": 400,
        "unauth_root_status": 303,
        "unauth_diagnostics_status": 401,
        "login_status": 200,
        "actions_status": 200,
        "csrf_missing_status": 403,
        "csrf_success_status": 200,
    }
    failed = [key for key, value in expected.items() if payload.get(key) != value]
    if failed:
        raise RuntimeError(f"remote auth runtime smoke returned unexpected statuses: {', '.join(sorted(failed))}")
    if payload.get("unauth_root_leaked_request_token") is not False:
        raise RuntimeError("remote auth runtime smoke found request_token in unauthenticated root response")
    if payload.get("actions_has_request_token") is not True:
        raise RuntimeError("remote auth runtime smoke did not find request_token after login")
    if payload.get("actions_has_csrf_token") is not True:
        raise RuntimeError("remote auth runtime smoke did not find csrf_token after login")


def validate_audit_health_payload(payload: dict[str, Any]) -> None:
    if payload.get("status") not in {"ok", "attention"}:
        raise RuntimeError("audit-health payload did not include a recognized status")
    if not isinstance(payload.get("headline"), str):
        raise RuntimeError("audit-health payload did not include a string headline")
    for field in (
        "db_size_bytes",
        "wal_size_bytes",
        "shm_size_bytes",
        "total_storage_bytes",
        "entry_count",
        "rejected_attempt_rows",
        "rejected_attempt_total",
    ):
        if not isinstance(payload.get(field), int):
            raise RuntimeError(f"audit-health payload did not include integer {field}")
    if not isinstance(payload.get("db_path"), str):
        raise RuntimeError("audit-health payload did not include db_path")
    if not isinstance(payload.get("event_type_counts"), list):
        raise RuntimeError("audit-health payload did not include event_type_counts")
    if not isinstance(payload.get("notes"), list):
        raise RuntimeError("audit-health payload did not include notes")


def validate_audit_trail_payload(payload: dict[str, Any]) -> None:
    if not isinstance(payload.get("headline"), str):
        raise RuntimeError("audit-trail payload did not include a string headline")
    for field in (
        "total_returned",
        "action_execute_count",
        "action_blocked_count",
        "action_rejected_count",
        "repeated_attempt_count",
    ):
        if not isinstance(payload.get(field), int):
            raise RuntimeError(f"audit-trail payload did not include integer {field}")
    if not isinstance(payload.get("items"), list):
        raise RuntimeError("audit-trail payload did not include items")
    for item in payload["items"]:
        if not isinstance(item, dict):
            raise RuntimeError("audit-trail item was not an object")
        if not isinstance(item.get("event_type"), str):
            raise RuntimeError("audit-trail item did not include event_type")
        if item.get("severity") not in {"info", "success", "warning"}:
            raise RuntimeError("audit-trail item did not include a recognized severity")
        if not isinstance(item.get("payload_summary"), list):
            raise RuntimeError("audit-trail item did not include payload_summary")


def validate_data_flow_payload(payload: dict[str, Any]) -> None:
    if not isinstance(payload.get("headline"), str):
        raise RuntimeError("data-flow payload did not include a string headline")
    for field in (
        "channel_count",
        "external_active_count",
        "external_available_count",
        "blocked_count",
        "local_only_count",
        "inbound_count",
    ):
        if not isinstance(payload.get(field), int):
            raise RuntimeError(f"data-flow payload did not include integer {field}")
    channels = payload.get("channels")
    if not isinstance(channels, list):
        raise RuntimeError("data-flow payload did not include a channels list")
    if payload["channel_count"] != len(channels):
        raise RuntimeError("data-flow channel_count did not match the channel list length")

    seen_ids: set[str] = set()
    required_string_fields = (
        "channel_id",
        "title",
        "scope",
        "status",
        "destination",
        "transport",
        "encryption",
        "trigger",
        "operator_action",
    )
    for channel in channels:
        if not isinstance(channel, dict):
            raise RuntimeError("data-flow channel was not an object")
        for field in required_string_fields:
            if not isinstance(channel.get(field), str) or not channel.get(field):
                raise RuntimeError(f"data-flow channel did not include string {field}")
        if channel["status"] not in DATA_FLOW_STATUS_VALUES:
            raise RuntimeError("data-flow channel included an unknown status")
        for field in ("data_sent", "secrets_used", "risks"):
            if not isinstance(channel.get(field), list):
                raise RuntimeError(f"data-flow channel did not include list {field}")
        seen_ids.add(channel["channel_id"])

    missing_ids = EXPECTED_DATA_FLOW_CHANNEL_IDS - seen_ids
    if missing_ids:
        raise RuntimeError(f"data-flow payload missed expected channel ids: {', '.join(sorted(missing_ids))}")
    serialized = json.dumps(payload, ensure_ascii=False)
    for marker in DATA_FLOW_FORBIDDEN_SECRET_MARKERS:
        if marker in serialized:
            raise RuntimeError("data-flow payload leaked a configured secret")


def validate_package_awareness_payload(payload: dict[str, Any], *, context_label: str) -> dict[str, Any]:
    latest_change = payload.get("latest_change_entry")
    latest_history = payload.get("latest_history_entry")
    if not isinstance(latest_change, dict) or latest_change.get("source") != "dpkg-log" or not latest_change.get("summary"):
        raise RuntimeError(f"{context_label} package-awareness payload did not include a usable latest_change_entry from dpkg.log")
    if latest_history is None:
        return {"latest_history_status": "not-observed"}
    if not isinstance(latest_history, dict) or not latest_history.get("commandline"):
        raise RuntimeError(f"{context_label} package-awareness payload included an unusable latest_history_entry from apt history")
    return {"latest_history_status": "observed"}


def validate_notification_status_payload(payload: dict[str, Any], *, context_label: str) -> None:
    if payload.get("duplicate_cooldown_seconds") != 300:
        raise RuntimeError(f"{context_label} notification status did not expose duplicate cooldown")
    latest_notification = payload.get("latest")
    if not isinstance(latest_notification, dict) or latest_notification.get("event_type") != "notification.test":
        raise RuntimeError(f"{context_label} notification status did not expose the latest test attempt")

    event_policy = payload.get("event_policy")
    if not isinstance(event_policy, list):
        raise RuntimeError(f"{context_label} notification status did not expose event policy")
    policy_by_type: dict[str, dict[str, Any]] = {}
    for item in event_policy:
        if not isinstance(item, dict):
            raise RuntimeError(f"{context_label} notification event policy item was not an object")
        event_type = item.get("event_type")
        if not isinstance(event_type, str) or not event_type:
            raise RuntimeError(f"{context_label} notification event policy item missed event_type")
        if not isinstance(item.get("title"), str) or not item.get("title"):
            raise RuntimeError(f"{context_label} notification event policy item missed title")
        if not isinstance(item.get("enabled"), bool):
            raise RuntimeError(f"{context_label} notification event policy item missed enabled boolean")
        expected_policy = EXPECTED_NOTIFICATION_EVENT_POLICY.get(event_type)
        if expected_policy is None:
            raise RuntimeError(f"{context_label} notification event policy exposed unexpected event type {event_type}")
        expected_setting, expected_title_i18n = expected_policy
        if item.get("setting") != expected_setting:
            raise RuntimeError(f"{context_label} notification event policy mapped {event_type} to the wrong setting")
        if item.get("title_i18n") != expected_title_i18n:
            raise RuntimeError(f"{context_label} notification event policy mapped {event_type} to the wrong title_i18n")
        policy_by_type[event_type] = item

    missing_event_types = sorted(set(EXPECTED_NOTIFICATION_EVENT_POLICY) - set(policy_by_type))
    if missing_event_types:
        raise RuntimeError(
            f"{context_label} notification event policy missed event types: {', '.join(missing_event_types)}"
        )
    enabled_event_types = payload.get("enabled_event_types")
    disabled_event_types = payload.get("disabled_event_types")
    if not isinstance(enabled_event_types, list) or not all(isinstance(item, str) for item in enabled_event_types):
        raise RuntimeError(f"{context_label} notification status did not expose enabled_event_types")
    if not isinstance(disabled_event_types, list) or not all(isinstance(item, str) for item in disabled_event_types):
        raise RuntimeError(f"{context_label} notification status did not expose disabled_event_types")
    exposed_event_types = set(enabled_event_types) | set(disabled_event_types)
    if exposed_event_types != set(EXPECTED_NOTIFICATION_EVENT_POLICY):
        raise RuntimeError(f"{context_label} notification enabled/disabled event lists did not cover policy")

    channel_event_policy = payload.get("channel_event_policy")
    if not isinstance(channel_event_policy, list):
        raise RuntimeError(f"{context_label} notification status did not expose channel_event_policy")
    channel_policy_by_name: dict[str, dict[str, Any]] = {}
    for item in channel_event_policy:
        if not isinstance(item, dict):
            raise RuntimeError(f"{context_label} notification channel policy item was not an object")
        channel = item.get("channel")
        if not isinstance(channel, str) or channel not in EXPECTED_NOTIFICATION_CHANNEL_POLICY:
            raise RuntimeError(f"{context_label} notification channel policy exposed unexpected channel {channel}")
        if not isinstance(item.get("enabled"), bool):
            raise RuntimeError(f"{context_label} notification channel policy missed enabled boolean")
        configured = item.get("configured_event_types")
        effective = item.get("effective_event_types")
        if not isinstance(configured, list) or not all(isinstance(event_type, str) for event_type in configured):
            raise RuntimeError(f"{context_label} notification channel policy missed configured_event_types")
        if not isinstance(effective, list) or not all(isinstance(event_type, str) for event_type in effective):
            raise RuntimeError(f"{context_label} notification channel policy missed effective_event_types")
        if set(effective) - set(enabled_event_types):
            raise RuntimeError(f"{context_label} notification channel policy exposed disabled effective event types")
        channel_policy_by_name[channel] = item

    missing_channels = sorted(set(EXPECTED_NOTIFICATION_CHANNEL_POLICY) - set(channel_policy_by_name))
    if missing_channels:
        raise RuntimeError(
            f"{context_label} notification channel policy missed channels: {', '.join(missing_channels)}"
        )
    for channel, expected_configured in EXPECTED_NOTIFICATION_CHANNEL_POLICY.items():
        item = channel_policy_by_name[channel]
        if item.get("configured_event_types") != expected_configured:
            raise RuntimeError(f"{context_label} notification channel policy did not persist {channel} event routing")
        if item.get("effective_event_types") != expected_configured:
            raise RuntimeError(f"{context_label} notification channel policy did not apply {channel} event routing")

    serialized = json.dumps(payload, ensure_ascii=False)
    for marker in DATA_FLOW_FORBIDDEN_SECRET_MARKERS:
        if marker in serialized:
            raise RuntimeError(f"{context_label} notification status leaked a configured secret")


def package_version_probe_command() -> str:
    return "dpkg-query -W -f='${db:Status-Abbrev} ${Version}\\n' hostmate 2>/dev/null"


def parse_installed_package_probe(result: dict[str, Any]) -> dict[str, Any]:
    probe = str(result.get("stdout", "")).strip()
    if result.get("returncode") == 0 and probe:
        parts = probe.split()
        if len(parts) >= 2 and re.fullmatch(r"[a-zA-Z?]{2,3}", parts[0]):
            status_abbrev = parts[0]
            version = parts[-1]
            if status_abbrev.startswith("ii"):
                return {"status": "installed", "version": version, "status_abbrev": status_abbrev}
            return {"status": "missing", "version": version, "status_abbrev": status_abbrev}
        return {"status": "installed", "version": probe}
    return {
        "status": "missing",
        "version": None,
        "stderr": str(result.get("stderr", "")).strip(),
    }


def service_active_probe_command(unit_name: str) -> str:
    return f"systemctl is-active {shlex.quote(unit_name)}"


def parse_service_active_probe(result: dict[str, Any]) -> dict[str, Any]:
    state = str(result.get("stdout", "")).strip() or str(result.get("stderr", "")).strip()
    return {
        "active": result.get("returncode") == 0 and state == "active",
        "state": state or "unknown",
    }


def lifecycle_unit_state_probe_command() -> str:
    units = " ".join(shlex.quote(unit) for unit in LIFECYCLE_UNITS)
    return (
        "for unit in "
        f"{units}"
        "; do "
        "enabled=$(systemctl is-enabled \"$unit\" 2>/dev/null || true); "
        "active=$(systemctl is-active \"$unit\" 2>/dev/null || true); "
        "printf '%s\\t%s\\t%s\\n' \"$unit\" \"${enabled:-unknown}\" \"${active:-unknown}\"; "
        "done"
    )


def parse_lifecycle_unit_states(result: dict[str, Any]) -> dict[str, dict[str, str]]:
    states: dict[str, dict[str, str]] = {}
    stdout = str(result.get("stdout", ""))
    for line in stdout.splitlines():
        unit, separator, rest = line.partition("\t")
        if not separator:
            continue
        enabled, separator, active = rest.partition("\t")
        if not separator:
            continue
        states[unit] = {"enabled": enabled, "active": active}
    return states


def validate_reboot_lifecycle_state(states: dict[str, dict[str, str]]) -> None:
    exec_socket = states.get("hostmate-exec.socket", {})
    if exec_socket.get("enabled") != "enabled" or exec_socket.get("active") != "active":
        raise RuntimeError("hostmate-exec.socket did not survive reboot as enabled/active.")
    web = states.get("hostmate-web.service", {})
    if web.get("active") == "active":
        raise RuntimeError("hostmate-web.service unexpectedly became active after reboot.")
    timer = states.get("hostmate-maintenance.timer", {})
    if timer.get("active") == "active":
        raise RuntimeError("hostmate-maintenance.timer unexpectedly became active after reboot.")


def validate_post_remove_state(
    *,
    package_probe: dict[str, Any],
    unit_states: dict[str, dict[str, str]],
    runtime_probe: dict[str, Any],
) -> None:
    package = parse_installed_package_probe(package_probe)
    if package["status"] != "missing":
        raise RuntimeError("hostmate package is still installed after dpkg removal.")
    active_units = [unit for unit, state in unit_states.items() if state.get("active") == "active"]
    if active_units:
        raise RuntimeError(f"HostMate units are still active after removal: {', '.join(active_units)}")
    if int(runtime_probe.get("returncode", 1)) != 0:
        raise RuntimeError("generated HostMate runtime paths remained after package removal.")


def real_host_backup_command(*, backup_root: str, owner: str) -> str:
    quoted_root = shlex.quote(backup_root)
    quoted_owner = shlex.quote(owner)
    return f"""set -eu
ts=$(date -u +%Y%m%dT%H%M%SZ)
base={quoted_root}/${{ts}}-hostmate-real-host-upgrade
mkdir -p "$base"
dpkg-query -W -f='${{Package}} ${{Version}}\\n' hostmate >"$base/package-version.txt" 2>"$base/package-version.stderr" || true
readlink -f /opt/hostmate/venv >"$base/venv-target.txt" 2>"$base/venv-target.stderr" || true
for unit in hostmate-web.service hostmate-maintenance.timer hostmate-maintenance.service hostmate-exec.socket hostmate-exec@.service hostmate-request@.service; do
  systemctl cat "$unit" >"$base/${{unit}}.cat.txt" 2>"$base/${{unit}}.cat.stderr" || true
  systemctl status "$unit" --no-pager >"$base/${{unit}}.status.txt" 2>"$base/${{unit}}.status.stderr" || true
done
tar -C / -czf "$base/hostmate-runtime.tar.gz" --ignore-failed-read etc/hostmate var/lib/hostmate var/log/hostmate opt/hostmate >"$base/tar.stdout" 2>"$base/tar.stderr" || true
chown -R {quoted_owner}:{quoted_owner} "$base" 2>/dev/null || true
printf '%s\\n' "$base"
"""


def create_real_host_backup(client: Any, *, sudo_password: str | None, backup_root: str, owner: str) -> dict[str, Any]:
    sudo_prefix = "sudo"
    if sudo_password:
        sudo_prefix = f"printf '%s\\n' {shlex.quote(sudo_password)} | sudo -S"
    command = f"{sudo_prefix} sh -lc {shlex.quote(real_host_backup_command(backup_root=backup_root, owner=owner))}"
    result = run(client, command)
    return {
        "path": result["stdout"].strip(),
        "command": result["command"],
        "returncode": result["returncode"],
        "stderr": result["stderr"],
    }


def packaged_http_validation_command(*, allow_onboarding: bool = True) -> str:
    allow_onboarding_literal = "True" if allow_onboarding else "False"
    return """python3 - <<'PY'
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

ALLOW_ONBOARDING = __ALLOW_ONBOARDING__


def fetch(url: str, headers: dict[str, str] | None = None) -> tuple[str, str, dict[str, str]]:
    request = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(request) as response:
        return response.geturl(), response.read().decode(), dict(response.headers.items())


def post_json(url: str, payload: dict[str, object], headers: dict[str, str] | None = None) -> tuple[str, str, dict[str, str]]:
    request_headers = {'Content-Type': 'application/json'}
    request_headers.update(headers or {})
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers=request_headers,
        method='POST',
    )
    with urllib.request.urlopen(request) as response:
        return response.geturl(), response.read().decode(), dict(response.headers.items())


def post_json_error(url: str, payload: dict[str, object], headers: dict[str, str] | None = None) -> dict[str, object]:
    request_headers = {'Content-Type': 'application/json'}
    request_headers.update(headers or {})
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers=request_headers,
        method='POST',
    )
    try:
        with urllib.request.urlopen(request) as response:
            return {'status': response.status, 'body': response.read().decode()}
    except urllib.error.HTTPError as exc:
        return {'status': exc.code, 'body': exc.read().decode()}


def header_value(headers: dict[str, str], name: str) -> str:
    expected = name.lower()
    for key, value in headers.items():
        if key.lower() == expected:
            return value
    return ''


def wait_for_health(attempts: int = 20, delay_seconds: float = 1.0) -> dict[str, object]:
    last_error = ''
    for attempt in range(1, attempts + 1):
        try:
            _, health_body, _ = fetch('http://127.0.0.1:8765/api/health')
            return json.loads(health_body)
        except (TimeoutError, ValueError, urllib.error.URLError) as exc:
            last_error = f'{type(exc).__name__}: {exc}'
            if attempt == attempts:
                break
            time.sleep(delay_seconds)
    raise RuntimeError(f'HostMate health endpoint did not become ready after {attempts} attempts: {last_error}')


result: dict[str, object] = {}
result['health'] = wait_for_health()

_, root_html, root_headers = fetch('http://127.0.0.1:8765/')
result['root_cache_control'] = header_value(root_headers, 'Cache-Control')
result['root_security_headers'] = {
    'content_security_policy': header_value(root_headers, 'Content-Security-Policy'),
    'referrer_policy': header_value(root_headers, 'Referrer-Policy'),
    'x_content_type_options': header_value(root_headers, 'X-Content-Type-Options'),
    'x_frame_options': header_value(root_headers, 'X-Frame-Options'),
}
if 'First-run setup' in root_html:
    if not ALLOW_ONBOARDING:
        result['onboarding'] = {'status': 'required', 'reason': 'first-use required'}
    else:
        token_match = re.search(r'name="request_token"[^>]*value="([^"]+)"', root_html)
        if token_match is None:
            raise RuntimeError('request_token not found on onboarding page')
        invalid_bind_payload = urllib.parse.urlencode(
            {
                'request_token': token_match.group(1),
                'bind_host': '0.0.0.0',
                'bind_port': '8765',
                'operation_mode': 'propose',
                'maintenance_profile': 'security-first',
                'maintenance_interval': '72h',
                'journald_max_use': '500M',
                'journald_keep_free': '200M',
                'llm_enabled': '',
                'openai_model': 'gpt-5.4-mini',
                'openai_api_key': '',
            }
        ).encode()
        invalid_bind_request = urllib.request.Request(
            'http://127.0.0.1:8765/onboarding',
            data=invalid_bind_payload,
            method='POST',
        )
        try:
            with urllib.request.urlopen(invalid_bind_request) as response:
                result['onboarding_bind_host_rejection'] = {'status': response.status}
        except urllib.error.HTTPError as exc:
            result['onboarding_bind_host_rejection'] = {
                'status': exc.code,
                'body': exc.read().decode(),
            }
        payload = urllib.parse.urlencode(
            {
                'request_token': token_match.group(1),
                'bind_host': '127.0.0.1',
                'bind_port': '8765',
                'operation_mode': 'propose',
                'maintenance_profile': 'security-first',
                'maintenance_interval': '72h',
                'journald_max_use': '500M',
                'journald_keep_free': '200M',
                'llm_enabled': '',
                'openai_model': 'gpt-5.4-mini',
                'openai_api_key': '',
            }
        ).encode()
        request = urllib.request.Request('http://127.0.0.1:8765/onboarding', data=payload, method='POST')
        with urllib.request.urlopen(request) as response:
            result['onboarding'] = {'status': response.status, 'final_url': response.geturl()}
        _, root_html, root_headers = fetch('http://127.0.0.1:8765/')
        result['root_cache_control'] = header_value(root_headers, 'Cache-Control')
        result['root_security_headers'] = {
            'content_security_policy': header_value(root_headers, 'Content-Security-Policy'),
            'referrer_policy': header_value(root_headers, 'Referrer-Policy'),
            'x_content_type_options': header_value(root_headers, 'X-Content-Type-Options'),
            'x_frame_options': header_value(root_headers, 'X-Frame-Options'),
        }
else:
    result['onboarding'] = {'status': 'skipped', 'reason': 'already-complete'}

try:
    result['config_file_mode'] = oct(os.stat('/etc/hostmate/config.yaml').st_mode & 0o777)
except FileNotFoundError:
    result['config_file_mode'] = 'missing'
except PermissionError:
    result['config_file_mode'] = 'permission-denied'

result['root_has_operator_inbox'] = 'Operator inbox' in root_html
result['root_has_surface_snapshot'] = 'Surface policy snapshot' in root_html
_, actions_html, actions_headers = fetch('http://127.0.0.1:8765/actions')
result['actions_cache_control'] = header_value(actions_headers, 'Cache-Control')
token_match = re.search(r'name="request_token"[^>]*value="([^"]+)"', actions_html)
if token_match is None:
    raise RuntimeError('request_token not found on actions page')
api_headers = {'X-HostMate-Request-Token': token_match.group(1)}

notification_email_password = 'smtp-secret-validation'
notification_telegram_token = '123456:telegram-secret-validation'
notification_webhook_secret = 'webhook-secret-validation'
_, notification_settings_body, notification_settings_headers = post_json(
    'http://127.0.0.1:8765/api/settings/notifications',
    {
        'email_enabled': False,
        'email_smtp_host': 'smtp.example.invalid',
        'email_smtp_port': 587,
        'email_smtp_starttls': True,
        'email_smtp_ssl': False,
        'email_username': 'ops@example.invalid',
        'email_password': notification_email_password,
        'email_from': 'hostmate@example.invalid',
        'email_to': 'ops@example.invalid',
        'email_event_types': ['maintenance.run'],
        'telegram_enabled': False,
        'telegram_bot_token': notification_telegram_token,
        'telegram_chat_id': '123456',
        'telegram_event_types': ['action.blocked'],
        'webhook_enabled': False,
        'webhook_url': 'https://hooks.example.invalid/hostmate',
        'webhook_secret': notification_webhook_secret,
        'webhook_event_types': ['maintenance.blocked'],
    },
    headers=api_headers,
)
notification_settings_payload = json.loads(notification_settings_body)
notification_settings_serialized = json.dumps(notification_settings_payload)
if (
    notification_email_password in notification_settings_serialized
    or notification_telegram_token in notification_settings_serialized
    or notification_webhook_secret in notification_settings_serialized
):
    raise RuntimeError('notification settings response leaked a configured secret')
result['notification_settings'] = notification_settings_payload
result['notification_settings_cache_control'] = header_value(notification_settings_headers, 'Cache-Control')

_, notification_test_body, notification_test_headers = post_json(
    'http://127.0.0.1:8765/api/notifications/test',
    {'message': 'HostMate packaged notification smoke'},
    headers=api_headers,
)
result['notification_test'] = json.loads(notification_test_body)
result['notification_test_cache_control'] = header_value(notification_test_headers, 'Cache-Control')

_, raw_audit_body_after_notifications, raw_audit_headers = fetch(
    'http://127.0.0.1:8765/api/audit',
    headers=api_headers,
)
if (
    notification_email_password in raw_audit_body_after_notifications
    or notification_telegram_token in raw_audit_body_after_notifications
    or notification_webhook_secret in raw_audit_body_after_notifications
):
    raise RuntimeError('raw audit response leaked notification credentials')
result['notification_audit_redaction'] = {'status': 'ok'}
result['raw_audit_cache_control'] = header_value(raw_audit_headers, 'Cache-Control')

secret_invalid_webhook_url = 'https://127.0.0.1/secret-token?password=oops'
validation_error_response = post_json_error(
    'http://127.0.0.1:8765/api/settings/notifications',
    {'webhook_enabled': True, 'webhook_url': secret_invalid_webhook_url},
    headers=api_headers,
)
validation_error_body = str(validation_error_response.get('body', ''))
if validation_error_response.get('status') != 422:
    raise RuntimeError('invalid webhook URL did not return a validation error')
if (
    secret_invalid_webhook_url in validation_error_body
    or 'secret-token' in validation_error_body
    or 'password=oops' in validation_error_body
    or '"input"' in validation_error_body
    or '"ctx"' in validation_error_body
):
    raise RuntimeError('validation error response reflected a submitted sensitive value')
result['validation_error_redaction'] = {
    'status': 'ok',
    'http_status': validation_error_response.get('status'),
}

_, maintenance_report_body, maintenance_report_headers = fetch(
    'http://127.0.0.1:8765/api/maintenance/report',
    headers=api_headers,
)
result['maintenance_report'] = json.loads(maintenance_report_body)
result['maintenance_report_cache_control'] = header_value(maintenance_report_headers, 'Cache-Control')

for key, url in (
    ('adjacent_guidance', 'http://127.0.0.1:8765/api/diagnostics/adjacent-guidance'),
    ('adjacent_proposals', 'http://127.0.0.1:8765/api/diagnostics/adjacent-proposals'),
    ('operator_inbox', 'http://127.0.0.1:8765/api/diagnostics/operator-inbox'),
    ('host_health', 'http://127.0.0.1:8765/api/diagnostics/host-health'),
    ('update_review', 'http://127.0.0.1:8765/api/diagnostics/update-review'),
    ('maintenance_decision', 'http://127.0.0.1:8765/api/diagnostics/maintenance-decision'),
    ('maintenance_readiness', 'http://127.0.0.1:8765/api/diagnostics/maintenance-readiness'),
    ('package_awareness', 'http://127.0.0.1:8765/api/diagnostics/package-awareness'),
    ('scoped_metadata_refresh', 'http://127.0.0.1:8765/api/diagnostics/scoped-metadata-refresh'),
    ('audit_health', 'http://127.0.0.1:8765/api/diagnostics/audit-health'),
    ('audit_trail', 'http://127.0.0.1:8765/api/diagnostics/audit-trail'),
    ('inbound_quarantine', 'http://127.0.0.1:8765/api/diagnostics/inbound-quarantine'),
    ('inbound_intents', 'http://127.0.0.1:8765/api/diagnostics/inbound-intents'),
    ('inbound_intent_specs', 'http://127.0.0.1:8765/api/diagnostics/inbound-intent-specs'),
    ('notification_status', 'http://127.0.0.1:8765/api/diagnostics/notification-status'),
    ('data_flow', 'http://127.0.0.1:8765/api/diagnostics/data-flow'),
):
    _, body, headers = fetch(url)
    result[key] = json.loads(body)
    result[f'{key}_cache_control'] = header_value(headers, 'Cache-Control')

_, scoped_preview_body, scoped_preview_headers = fetch(
    'http://127.0.0.1:8765/api/actions/preview?action_id=refresh_package_metadata',
    headers=api_headers,
)
result['scoped_action_preview'] = json.loads(scoped_preview_body)
result['scoped_action_preview_cache_control'] = header_value(scoped_preview_headers, 'Cache-Control')

try:
    fetch('http://127.0.0.1:8765/api/actions/preview?action_id=refresh_package_metadata')
except urllib.error.HTTPError as exc:
    result['action_preview_without_token'] = {'status': exc.code}
else:
    result['action_preview_without_token'] = {'status': 200}

try:
    fetch('http://127.0.0.1:8765/api/actions/propose')
except urllib.error.HTTPError as exc:
    result['action_propose_without_token'] = {'status': exc.code}
else:
    result['action_propose_without_token'] = {'status': 200}

try:
    fetch('http://127.0.0.1:8765/api/maintenance/report')
except urllib.error.HTTPError as exc:
    result['maintenance_report_without_token'] = {'status': exc.code}
else:
    result['maintenance_report_without_token'] = {'status': 200}

try:
    fetch('http://127.0.0.1:8765/api/audit')
except urllib.error.HTTPError as exc:
    result['raw_audit_without_token'] = {'status': exc.code}
else:
    result['raw_audit_without_token'] = {'status': 200}

try:
    fetch('http://127.0.0.1:8765/api/facts')
except urllib.error.HTTPError as exc:
    result['raw_facts_without_token'] = {'status': exc.code}
else:
    result['raw_facts_without_token'] = {'status': 200}

print(json.dumps(result, ensure_ascii=False))
PY""".replace("__ALLOW_ONBOARDING__", allow_onboarding_literal)


def packaged_remote_auth_runtime_validation_command() -> str:
    return """/opt/hostmate/venv/bin/python - <<'PY'
import http.cookiejar
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from hostmate.config import SettingsStore
from hostmate.models import HostMateSettings

PORT = 18765
HOSTNAME = 'hostmate.example.invalid'
HOST_HEADER = f'{HOSTNAME}:{PORT}'
ORIGIN = f'http://{HOST_HEADER}'
BASE_URL = f'http://127.0.0.1:{PORT}'
PASSWORD = 'correct horse battery staple remote validation'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request_status(url: str, *, headers: dict[str, str] | None = None, opener=None) -> tuple[int, str, dict[str, str]]:
    request = urllib.request.Request(url, headers=headers or {})
    active_opener = opener or urllib.request.build_opener()
    try:
        with active_opener.open(request, timeout=5) as response:
            return response.status, response.read().decode('utf-8', 'replace'), dict(response.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode('utf-8', 'replace'), dict(exc.headers.items())


def post_status(
    url: str,
    *,
    payload: dict[str, object],
    headers: dict[str, str] | None = None,
    opener=None,
) -> tuple[int, str, dict[str, str]]:
    request_headers = {'Content-Type': 'application/json'}
    request_headers.update(headers or {})
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers=request_headers,
        method='POST',
    )
    active_opener = opener or urllib.request.build_opener()
    try:
        with active_opener.open(request, timeout=5) as response:
            return response.status, response.read().decode('utf-8', 'replace'), dict(response.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode('utf-8', 'replace'), dict(exc.headers.items())


def form_post_status(url: str, *, payload: dict[str, str], headers: dict[str, str], opener) -> tuple[int, str, dict[str, str]]:
    request = urllib.request.Request(
        url,
        data=urllib.parse.urlencode(payload).encode(),
        headers=headers,
        method='POST',
    )
    try:
        with opener.open(request, timeout=5) as response:
            return response.status, response.read().decode('utf-8', 'replace'), dict(response.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode('utf-8', 'replace'), dict(exc.headers.items())


def wait_for_health(proc: subprocess.Popen[str]) -> None:
    last_error = ''
    for _ in range(30):
        if proc.poll() is not None:
            stderr = proc.stderr.read() if proc.stderr is not None else ''
            raise RuntimeError(f'remote auth smoke web process exited early: rc={proc.returncode} stderr={stderr}')
        try:
            status, body, _ = request_status(f'{BASE_URL}/api/health', headers={'Host': HOST_HEADER})
            if status == 200 and json.loads(body).get('ok') is True:
                return
        except Exception as exc:
            last_error = f'{type(exc).__name__}: {exc}'
        time.sleep(0.25)
    raise RuntimeError(f'remote auth smoke web process did not become healthy: {last_error}')


with tempfile.TemporaryDirectory(prefix='hostmate-remote-auth-smoke-') as root:
    root_path = Path(root)
    config_path = root_path / 'config.yaml'
    data_dir = root_path / 'data'
    log_dir = root_path / 'logs'
    data_dir.mkdir()
    log_dir.mkdir()
    SettingsStore(config_path).save(HostMateSettings(bind_port=PORT, onboarding_complete=True))

    env = os.environ.copy()
    env.update(
        {
            'HOSTMATE_CONFIG_PATH': str(config_path),
            'HOSTMATE_DATA_DIR': str(data_dir),
            'HOSTMATE_LOG_DIR': str(log_dir),
        }
    )
    auth_result = subprocess.run(
        ['/usr/bin/hostmate-auth', 'set-password', '--password-stdin'],
        input=PASSWORD,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if auth_result.returncode != 0:
        raise RuntimeError(f'hostmate-auth set-password failed: {auth_result.stderr}')
    auth_payload = json.loads(auth_result.stdout)
    if auth_payload.get('password_configured') is not True:
        raise RuntimeError(f'hostmate-auth did not configure the admin password: {auth_payload}')

    proc = subprocess.Popen(
        [
            '/usr/bin/hostmate-web',
            '--auth-required',
            '--trusted-host',
            HOSTNAME,
            '--forwarded-allow-ips',
            '127.0.0.1',
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_for_health(proc)
        no_redirect = urllib.request.build_opener(NoRedirect)
        cookie_jar = http.cookiejar.CookieJar()
        cookie_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookie_jar))

        invalid_host_status, _, _ = request_status(f'{BASE_URL}/api/health', headers={'Host': 'attacker.example.invalid'})
        unauth_root_status, unauth_root_body, _ = request_status(
            f'{BASE_URL}/',
            headers={'Host': HOST_HEADER},
            opener=no_redirect,
        )
        unauth_diagnostics_status, _, _ = request_status(
            f'{BASE_URL}/api/diagnostics/posture',
            headers={'Host': HOST_HEADER},
        )
        login_status, _, _ = form_post_status(
            f'{BASE_URL}/login',
            payload={'password': PASSWORD},
            headers={'Host': HOST_HEADER},
            opener=cookie_opener,
        )
        actions_status, actions_body, _ = request_status(
            f'{BASE_URL}/actions',
            headers={'Host': HOST_HEADER},
            opener=cookie_opener,
        )
        request_token = re.search(r'name="request_token"[^>]*value="([^"]+)"', actions_body)
        csrf_token = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', actions_body)
        if request_token is None or csrf_token is None:
            raise RuntimeError('remote auth smoke did not find request_token and csrf_token after login')
        csrf_missing_status, _, _ = post_status(
            f'{BASE_URL}/api/settings/llm',
            payload={'llm_enabled': True},
            headers={
                'Host': HOST_HEADER,
                'Origin': ORIGIN,
                'X-HostMate-Request-Token': request_token.group(1),
            },
            opener=cookie_opener,
        )
        csrf_success_status, _, _ = post_status(
            f'{BASE_URL}/api/settings/llm',
            payload={'llm_enabled': True},
            headers={
                'Host': HOST_HEADER,
                'Origin': ORIGIN,
                'X-HostMate-Request-Token': request_token.group(1),
                'X-HostMate-CSRF-Token': csrf_token.group(1),
            },
            opener=cookie_opener,
        )
        print(
            json.dumps(
                {
                    'schema': 'hostmate.remote_auth_runtime.v1',
                    'invalid_host_status': invalid_host_status,
                    'unauth_root_status': unauth_root_status,
                    'unauth_root_leaked_request_token': 'request_token' in unauth_root_body,
                    'unauth_diagnostics_status': unauth_diagnostics_status,
                    'login_status': login_status,
                    'actions_status': actions_status,
                    'actions_has_request_token': request_token is not None,
                    'actions_has_csrf_token': csrf_token is not None,
                    'csrf_missing_status': csrf_missing_status,
                    'csrf_success_status': csrf_success_status,
                },
                ensure_ascii=False,
            )
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
PY"""


def packaged_audit_export_validation_command(sudo_prefix: str = "sudo") -> str:
    return f"""set -eu
tmp=$(mktemp -d)
cleanup() {{
  rm -rf "$tmp"
}}
trap cleanup EXIT
{sudo_prefix} /usr/bin/hostmate-audit-export --output-dir "$tmp" --limit 1 >"$tmp/manifest.stdout.json"
python3 - "$tmp/manifest.stdout.json" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

manifest = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
jsonl_path = Path(manifest['jsonl_path'])
manifest_path = Path(manifest['manifest_path'])
stored_manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
if manifest != stored_manifest:
    raise RuntimeError('manifest stdout and stored manifest differ')
if manifest.get('format') != 'hostmate-audit-jsonl-v1':
    raise RuntimeError('unexpected audit export format')
if manifest.get('entry_count', 0) > 1:
    raise RuntimeError('audit export limit was not respected')
sha256 = hashlib.sha256(jsonl_path.read_bytes()).hexdigest()
if sha256 != manifest.get('sha256'):
    raise RuntimeError('audit export sha256 mismatch')
print(json.dumps(manifest, ensure_ascii=False))
PY"""


def packaged_support_bundle_validation_command(sudo_prefix: str = "sudo") -> str:
    return f"""set -eu
tmp=$(mktemp -d)
cleanup() {{
  {sudo_prefix} rm -rf "$tmp"
}}
trap cleanup EXIT
{sudo_prefix} /opt/hostmate/venv/bin/python - <<'PY'
from hostmate.models import AuditEntry
from hostmate.service import build_services

services = build_services()
services.audit_store.append(
    AuditEntry(
        event_type='support.bundle.validation',
        actor='validator',
        summary='support bundle redaction validation',
        payload={{
            'request_token': 'support-secret-token',
            'webhook_url': 'https://hooks.example.invalid/path?password=support-secret-password',
            'nested': {{'api_key': 'sk-support-secret'}},
        }},
    )
)
PY
{sudo_prefix} /usr/bin/hostmate-support-bundle --output-dir "$tmp" --audit-limit 5 --journal-lines 5 >"$tmp/support.stdout.json"
python3 - "$tmp/support.stdout.json" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
if payload.get('format') != 'hostmate-support-bundle-v1':
    raise RuntimeError('unexpected support bundle format')
manifest_path = Path(payload['manifest_path'])
bundle_dir = Path(payload['bundle_dir'])
manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
if manifest.get('format') != 'hostmate-support-bundle-v1':
    raise RuntimeError('unexpected support bundle manifest format')
audit = payload.get('audit') or {{}}
if audit.get('format') != 'hostmate-audit-redacted-jsonl-v1':
    raise RuntimeError('unexpected support bundle audit format')
archive = payload.get('archive') or {{}}
archive_path = Path(archive.get('path', ''))
if not archive_path.exists():
    raise RuntimeError('support bundle archive missing')
if hashlib.sha256(archive_path.read_bytes()).hexdigest() != archive.get('sha256'):
    raise RuntimeError('support bundle archive sha256 mismatch')
doctor = payload.get('doctor') or {{}}
if doctor.get('format') != 'hostmate-doctor-redacted-json-v1':
    raise RuntimeError('unexpected support bundle doctor format')
doctor_path = Path(doctor.get('path', ''))
if not doctor_path.exists():
    raise RuntimeError('support bundle doctor snapshot missing')
if hashlib.sha256(doctor_path.read_bytes()).hexdigest() != doctor.get('sha256'):
    raise RuntimeError('support bundle doctor sha256 mismatch')
all_text = '\\n'.join(path.read_text(encoding='utf-8', errors='replace') for path in bundle_dir.rglob('*') if path.is_file())
for marker in ('support-secret-token', 'support-secret-password', 'sk-support-secret', '\"input\"', '\"ctx\"'):
    if marker in all_text:
        raise RuntimeError(f'support bundle leaked marker: {{marker}}')
print(json.dumps(payload, ensure_ascii=False))
PY"""


def packaged_doctor_validation_command(sudo_prefix: str = "sudo") -> str:
    return f"{sudo_prefix} /usr/bin/hostmate-doctor"


def packaged_notification_runtime_validation_command() -> str:
    return """/opt/hostmate/venv/bin/python - <<'PY'
import io
import json
import socket

from hostmate.models import HostMateSettings
from hostmate.notifications import NotificationError, _NoWebhookRedirectHandler, send_webhook_message, validate_webhook_runtime_destination

handler = _NoWebhookRedirectHandler()
try:
    handler.redirect_request(None, None, 302, 'Found', {}, 'https://hooks.example.invalid/elsewhere')
except NotificationError as exc:
    if 'redirects are disabled' not in str(exc):
        raise RuntimeError(f'unexpected redirect failure detail: {exc}')
else:
    raise RuntimeError('webhook redirect handler did not fail closed')

def private_resolver(host, port, type=socket.SOCK_STREAM):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('10.0.0.5', port))]

try:
    validate_webhook_runtime_destination('https://hooks.example.invalid/hostmate', resolver=private_resolver)
except NotificationError as exc:
    if 'non-public address' not in str(exc):
        raise RuntimeError(f'unexpected DNS guard failure detail: {exc}')
else:
    raise RuntimeError('webhook DNS guard did not reject non-public resolved address')

class FakeTlsSocket:
    def __init__(self):
        self.sent = b''
    def __enter__(self):
        return self
    def __exit__(self, exc_type, exc, tb):
        return False
    def sendall(self, data):
        self.sent += data
    def makefile(self, mode):
        return io.BytesIO(b'HTTP/1.1 204 No Content\\r\\nContent-Length: 0\\r\\n\\r\\n')

class FakeSslContext:
    def __init__(self):
        self.server_names = []
        self.socket = FakeTlsSocket()
    def wrap_socket(self, raw_socket, *, server_hostname):
        self.server_names.append(server_hostname)
        return self.socket

connect_calls = []
context = FakeSslContext()
send_webhook_message(
    HostMateSettings(notification_webhook_enabled=True, notification_webhook_url='https://hooks.example.invalid/hostmate'),
    'Subject',
    'Body',
    resolver=lambda host, port, type=socket.SOCK_STREAM: [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', port))],
    connector=lambda address, timeout=10: connect_calls.append((address, timeout)) or object(),
    ssl_context_factory=lambda: context,
)
if connect_calls != [(('93.184.216.34', 443), 10)]:
    raise RuntimeError(f'webhook did not connect to validated address: {connect_calls!r}')
if context.server_names != ['hooks.example.invalid']:
    raise RuntimeError(f'webhook did not preserve original SNI: {context.server_names!r}')
if b'Host: hooks.example.invalid\\r\\n' not in context.socket.sent:
    raise RuntimeError('webhook did not preserve original Host header')

print(json.dumps({'status': 'ok', 'webhook_redirects': 'disabled', 'webhook_dns_private_blocked': True, 'webhook_direct_validated_address': True}, sort_keys=True))
PY"""


def packaged_runtime_permissions_command(sudo_prefix: str = "sudo") -> str:
    return f"""{sudo_prefix} python3 - <<'PY'
import json
import os


def file_mode(path):
    try:
        return oct(os.stat(path).st_mode & 0o777)
    except FileNotFoundError:
        return 'missing'


print(json.dumps({{
    '/etc/hostmate': file_mode('/etc/hostmate'),
    '/var/lib/hostmate': file_mode('/var/lib/hostmate'),
    '/var/log/hostmate': file_mode('/var/log/hostmate'),
    '/etc/hostmate/config.yaml': file_mode('/etc/hostmate/config.yaml'),
    '/var/lib/hostmate/audit.sqlite3': file_mode('/var/lib/hostmate/audit.sqlite3'),
    '/var/lib/hostmate/audit.sqlite3-wal': file_mode('/var/lib/hostmate/audit.sqlite3-wal'),
    '/var/lib/hostmate/audit.sqlite3-shm': file_mode('/var/lib/hostmate/audit.sqlite3-shm'),
}}, sort_keys=True))
PY"""


def packaged_control_plane_validation_command() -> str:
    return """/opt/hostmate/venv/bin/python - <<'PY'
import json
import tempfile
from pathlib import Path

from hostmate.audit import AuditStore
from hostmate.config import SettingsStore
from hostmate.models import (
    DistroInfo,
    FactObservation,
    FactSnapshot,
    HostSurfaceDetection,
    PackageState,
    PendingPackageUpdate,
    SurfaceResourceSummary,
)
from hostmate.service import HostMateServices


class ControlPlaneFactCollector:
    def collect(self):
        return FactSnapshot(
            host='packaged-synthetic-host',
            distro=DistroInfo(id='ubuntu', version_id='24.04', pretty_name='Ubuntu 24.04', supported=True, family='debian'),
            supported_for_execute=True,
            observation=FactObservation(state_token='synthetic-control-plane'),
            package_state=PackageState(
                pending_updates=2,
                package_manager='apt-get',
                upgradable_packages=[
                    PendingPackageUpdate(
                        package='portainer',
                        source_channel='noble-updates',
                        candidate_version='2.30.1',
                        current_version='2.30.0',
                        architecture='amd64',
                        summary='portainer 2.30.0 -> 2.30.1',
                    ),
                    PendingPackageUpdate(
                        package='curl',
                        source_channel='noble-updates',
                        candidate_version='8.5.0-2ubuntu10.7',
                        current_version='8.5.0-2ubuntu10.6',
                        architecture='amd64',
                        summary='curl 8.5.0-2ubuntu10.6 -> 8.5.0-2ubuntu10.7',
                    ),
                ],
            ),
            detected_surfaces=[
                HostSurfaceDetection(
                    surface_id='external_control_planes',
                    title='External control/admin tools',
                    category='control-plane',
                    present=True,
                    active=True,
                    summary='2 external control/admin tool(s) detected.',
                    resources=[
                        SurfaceResourceSummary(kind='external-control-tool', title='Cockpit', status='active'),
                        SurfaceResourceSummary(kind='external-control-tool', title='Portainer', status='active'),
                    ],
                    interference_notes=[
                        'External control/admin tools are present. HostMate must treat their managed resources as operator-owned and prefer read-only detection or link-out over duplicate control actions.'
                    ],
                )
            ],
        )


with tempfile.TemporaryDirectory(prefix='hostmate-control-plane-validation-') as temp_dir:
    root = Path(temp_dir)
    services = HostMateServices(
        settings_store=SettingsStore(root / 'config.yaml'),
        audit_store=AuditStore(root / 'audit.sqlite3'),
        fact_collector=ControlPlaneFactCollector(),
    )
    facts = services.collect_facts()
    payload = {
        'adjacent_guidance': services.adjacent_guidance_report(facts).model_dump(mode='json'),
        'adjacent_proposals': services.adjacent_proposal_report(facts).model_dump(mode='json'),
        'operator_inbox': services.operator_inbox_report(facts).model_dump(mode='json'),
    }
    print(json.dumps(payload, ensure_ascii=False))
PY"""


def packaged_access_critical_validation_command() -> str:
    return """/opt/hostmate/venv/bin/python - <<'PY'
import json
import tempfile
from pathlib import Path

from hostmate.audit import AuditStore
from hostmate.config import SettingsStore
from hostmate.models import (
    DistroInfo,
    FactObservation,
    FactSnapshot,
    PackageState,
    PendingPackageUpdate,
)
from hostmate.service import HostMateServices


class AccessCriticalFactCollector:
    def collect(self):
        return FactSnapshot(
            host='packaged-synthetic-host',
            distro=DistroInfo(id='ubuntu', version_id='24.04', pretty_name='Ubuntu 24.04', supported=True, family='debian'),
            supported_for_execute=True,
            observation=FactObservation(state_token='synthetic-access-critical'),
            package_state=PackageState(
                pending_updates=1,
                package_manager='apt-get',
                upgradable_packages=[
                    PendingPackageUpdate(
                        package='openssh-server',
                        source_channel='noble-updates',
                        candidate_version='1:9.6p1-3ubuntu13.8',
                        current_version='1:9.6p1-3ubuntu13.7',
                        architecture='amd64',
                        summary='openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8',
                    ),
                ],
            ),
        )


with tempfile.TemporaryDirectory(prefix='hostmate-access-critical-validation-') as temp_dir:
    root = Path(temp_dir)
    services = HostMateServices(
        settings_store=SettingsStore(root / 'config.yaml'),
        audit_store=AuditStore(root / 'audit.sqlite3'),
        fact_collector=AccessCriticalFactCollector(),
    )
    facts = services.collect_facts()
    payload = {
        'adjacent_proposals': services.adjacent_proposal_report(facts).model_dump(mode='json'),
        'operator_inbox': services.operator_inbox_report(facts).model_dump(mode='json'),
        'maintenance_decision': services.package_maintenance_decision_report(facts).model_dump(mode='json'),
    }
    print(json.dumps(payload, ensure_ascii=False))
PY"""


def packaged_edge_surface_validation_command() -> str:
    return """/opt/hostmate/venv/bin/python - <<'PY'
import json
import tempfile
from pathlib import Path

from hostmate.audit import AuditStore
from hostmate.config import SettingsStore
from hostmate.models import (
    DistroInfo,
    FactObservation,
    FactSnapshot,
    HostSurfaceDetection,
    PackageState,
    PendingPackageUpdate,
    SurfaceResourceSummary,
    SystemdUnitDetection,
)
from hostmate.service import HostMateServices


class EdgeSurfaceFactCollector:
    def collect(self):
        return FactSnapshot(
            host='packaged-synthetic-host',
            distro=DistroInfo(id='ubuntu', version_id='24.04', pretty_name='Ubuntu 24.04', supported=True, family='debian'),
            supported_for_execute=True,
            observation=FactObservation(state_token='synthetic-edge-surfaces'),
            package_state=PackageState(
                pending_updates=2,
                package_manager='apt-get',
                upgradable_packages=[
                    PendingPackageUpdate(
                        package='caddy',
                        source_channel='noble-updates',
                        candidate_version='2.8.5',
                        current_version='2.8.4',
                        architecture='amd64',
                        summary='caddy 2.8.4 -> 2.8.5',
                    ),
                    PendingPackageUpdate(
                        package='apache2-bin',
                        source_channel='noble-updates',
                        candidate_version='2.4.59',
                        current_version='2.4.58',
                        architecture='amd64',
                        summary='apache2-bin 2.4.58 -> 2.4.59',
                    ),
                ],
            ),
            detected_surfaces=[
                HostSurfaceDetection(
                    surface_id='caddy',
                    title='Caddy',
                    category='edge',
                    present=True,
                    active=False,
                    summary='Caddy configuration is present.',
                    resources=[SurfaceResourceSummary(kind='caddy-config', title='Caddyfile', status='configured')],
                    units=[
                        SystemdUnitDetection(
                            unit='caddy.service',
                            present=True,
                            enabled_state='enabled',
                            active_state='inactive',
                        )
                    ],
                    interference_notes=[
                        'Caddy is present. HostMate must not rewrite reverse-proxy config or claim 80/443 ownership by default.'
                    ],
                ),
                HostSurfaceDetection(
                    surface_id='apache',
                    title='Apache HTTP Server',
                    category='edge',
                    present=True,
                    active=False,
                    summary='1 enabled Apache site entry(ies) detected.',
                    resources=[SurfaceResourceSummary(kind='apache-site', title='000-default.conf', status='enabled')],
                    units=[
                        SystemdUnitDetection(
                            unit='apache2.service',
                            present=True,
                            enabled_state='enabled',
                            active_state='inactive',
                        )
                    ],
                    interference_notes=[
                        'Apache is present. HostMate must not rewrite reverse-proxy config or claim 80/443 ownership by default.'
                    ],
                ),
            ],
        )


with tempfile.TemporaryDirectory(prefix='hostmate-edge-surface-validation-') as temp_dir:
    root = Path(temp_dir)
    services = HostMateServices(
        settings_store=SettingsStore(root / 'config.yaml'),
        audit_store=AuditStore(root / 'audit.sqlite3'),
        fact_collector=EdgeSurfaceFactCollector(),
    )
    facts = services.collect_facts()
    payload = {
        'adjacent_guidance': services.adjacent_guidance_report(facts).model_dump(mode='json'),
        'adjacent_proposals': services.adjacent_proposal_report(facts).model_dump(mode='json'),
        'operator_inbox': services.operator_inbox_report(facts).model_dump(mode='json'),
        'maintenance_decision': services.package_maintenance_decision_report(facts).model_dump(mode='json'),
    }
    print(json.dumps(payload, ensure_ascii=False))
PY"""


def packaged_remote_access_validation_command() -> str:
    return """/opt/hostmate/venv/bin/python - <<'PY'
import json
import tempfile
from pathlib import Path

from hostmate.audit import AuditStore
from hostmate.config import SettingsStore
from hostmate.models import (
    DistroInfo,
    FactObservation,
    FactSnapshot,
    HostSurfaceDetection,
    PackageState,
    PendingPackageUpdate,
    SurfaceResourceSummary,
    SystemdUnitDetection,
)
from hostmate.service import HostMateServices


class RemoteAccessFactCollector:
    def collect(self):
        return FactSnapshot(
            host='packaged-synthetic-host',
            distro=DistroInfo(id='ubuntu', version_id='24.04', pretty_name='Ubuntu 24.04', supported=True, family='debian'),
            supported_for_execute=True,
            observation=FactObservation(state_token='synthetic-remote-access'),
            package_state=PackageState(
                pending_updates=1,
                package_manager='apt-get',
                upgradable_packages=[
                    PendingPackageUpdate(
                        package='openssh-server',
                        source_channel='noble-updates',
                        candidate_version='1:9.6p1-3ubuntu13.8',
                        current_version='1:9.6p1-3ubuntu13.7',
                        architecture='amd64',
                        summary='openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8',
                    ),
                ],
            ),
            detected_surfaces=[
                HostSurfaceDetection(
                    surface_id='remote_access',
                    title='Remote access services',
                    category='access',
                    present=True,
                    active=True,
                    summary='1 remote-access service unit(s) detected.',
                    resources=[SurfaceResourceSummary(kind='service', title='ssh.service', status='active')],
                    units=[
                        SystemdUnitDetection(
                            unit='ssh.service',
                            present=True,
                            enabled_state='enabled',
                            active_state='active',
                        )
                    ],
                    interference_notes=[
                        'Remote-access services are present. HostMate must not change SSH listeners, authentication, firewall exposure, or access packages without explicit scope.'
                    ],
                )
            ],
        )


with tempfile.TemporaryDirectory(prefix='hostmate-remote-access-validation-') as temp_dir:
    root = Path(temp_dir)
    services = HostMateServices(
        settings_store=SettingsStore(root / 'config.yaml'),
        audit_store=AuditStore(root / 'audit.sqlite3'),
        fact_collector=RemoteAccessFactCollector(),
    )
    facts = services.collect_facts()
    payload = {
        'adjacent_guidance': services.adjacent_guidance_report(facts).model_dump(mode='json'),
        'adjacent_proposals': services.adjacent_proposal_report(facts).model_dump(mode='json'),
        'operator_inbox': services.operator_inbox_report(facts).model_dump(mode='json'),
        'maintenance_decision': services.package_maintenance_decision_report(facts).model_dump(mode='json'),
    }
    print(json.dumps(payload, ensure_ascii=False))
PY"""


def validate_packaged_web_payload(web_payload: dict[str, Any], *, context_label: str) -> dict[str, Any]:
    onboarding_payload = web_payload.get("onboarding", {})
    if not isinstance(onboarding_payload, dict):
        raise RuntimeError(f"{context_label} onboarding payload was not an object")
    if onboarding_payload.get("status") != "required" and web_payload.get("config_file_mode") not in {"0o600", "permission-denied"}:
        raise RuntimeError(f"{context_label} config file mode was neither private 0600 nor inaccessible to the validation user")
    bind_host_rejection = web_payload.get("onboarding_bind_host_rejection")
    if onboarding_payload.get("status") not in {"skipped", "required"}:
        if not isinstance(bind_host_rejection, dict) or bind_host_rejection.get("status") != 422:
            raise RuntimeError(f"{context_label} onboarding did not reject non-loopback bind_host")
    if not web_payload.get("root_has_operator_inbox"):
        raise RuntimeError(f"{context_label} dashboard did not expose Operator inbox")
    if not web_payload.get("root_has_surface_snapshot"):
        raise RuntimeError(f"{context_label} dashboard did not expose Surface policy snapshot")
    if "no-store" not in str(web_payload.get("root_cache_control", "")).lower():
        raise RuntimeError(f"{context_label} dashboard did not disable token-bearing response caching")
    security_headers = web_payload.get("root_security_headers", {})
    if not isinstance(security_headers, dict):
        raise RuntimeError(f"{context_label} dashboard did not expose browser security headers")
    if "frame-ancestors 'none'" not in str(security_headers.get("content_security_policy", "")):
        raise RuntimeError(f"{context_label} dashboard did not expose a restrictive frame-ancestors CSP")
    if security_headers.get("referrer_policy") != "no-referrer":
        raise RuntimeError(f"{context_label} dashboard did not expose Referrer-Policy: no-referrer")
    if security_headers.get("x_content_type_options") != "nosniff":
        raise RuntimeError(f"{context_label} dashboard did not expose X-Content-Type-Options: nosniff")
    if security_headers.get("x_frame_options") != "DENY":
        raise RuntimeError(f"{context_label} dashboard did not expose X-Frame-Options: DENY")
    guidance_payload = web_payload["adjacent_guidance"]
    validate_adjacent_guidance_payload(guidance_payload)
    proposal_payload = web_payload["adjacent_proposals"]
    validate_adjacent_proposals_payload(proposal_payload)
    operator_inbox_payload = web_payload["operator_inbox"]
    validate_operator_inbox_payload(operator_inbox_payload)
    host_health_payload = web_payload["host_health"]
    validate_host_health_payload(host_health_payload)
    update_review_payload = web_payload["update_review"]
    validate_update_review_payload(update_review_payload)
    maintenance_decision_payload = web_payload["maintenance_decision"]
    validate_maintenance_decision_payload(maintenance_decision_payload)
    maintenance_readiness_payload = web_payload["maintenance_readiness"]
    validate_maintenance_readiness_payload(maintenance_readiness_payload)
    if maintenance_decision_payload.get("manual_review_count", 0) > 0 or maintenance_decision_payload.get("detail_gap") is True:
        blocked_ids = [
            item.get("inbox_id")
            for item in operator_inbox_payload.get("blocked_now", [])
            if isinstance(item, dict)
        ]
        if "package-decision-blocked-maintenance" not in blocked_ids:
            raise RuntimeError("operator-inbox payload did not expose the package-decision broad maintenance blocker")
    scoped_action_preview_payload = web_payload["scoped_action_preview"]
    validate_scoped_action_preview_payload(scoped_action_preview_payload)
    if "no-store" not in str(web_payload.get("scoped_action_preview_cache_control", "")).lower():
        raise RuntimeError(f"{context_label} action preview did not disable approval-token response caching")
    action_preview_without_token = web_payload.get("action_preview_without_token", {})
    if not isinstance(action_preview_without_token, dict) or action_preview_without_token.get("status") != 403:
        raise RuntimeError(f"{context_label} action preview did not require the request-token boundary")
    action_propose_without_token = web_payload.get("action_propose_without_token", {})
    if not isinstance(action_propose_without_token, dict) or action_propose_without_token.get("status") != 403:
        raise RuntimeError(f"{context_label} action proposal API did not require the request-token boundary")
    maintenance_report_payload = web_payload["maintenance_report"]
    validate_maintenance_status_report_payload(maintenance_report_payload)
    if "no-store" not in str(web_payload.get("maintenance_report_cache_control", "")).lower():
        raise RuntimeError(f"{context_label} maintenance report did not disable response caching")
    maintenance_report_without_token = web_payload.get("maintenance_report_without_token", {})
    if not isinstance(maintenance_report_without_token, dict) or maintenance_report_without_token.get("status") != 403:
        raise RuntimeError(f"{context_label} maintenance report API did not require the request-token boundary")
    scoped_metadata_refresh_payload = web_payload["scoped_metadata_refresh"]
    validate_scoped_metadata_refresh_report_payload(scoped_metadata_refresh_payload)
    audit_health_payload = web_payload["audit_health"]
    validate_audit_health_payload(audit_health_payload)
    audit_trail_payload = web_payload["audit_trail"]
    validate_audit_trail_payload(audit_trail_payload)
    raw_audit_without_token = web_payload.get("raw_audit_without_token", {})
    if not isinstance(raw_audit_without_token, dict) or raw_audit_without_token.get("status") != 403:
        raise RuntimeError(f"{context_label} raw audit export was not protected by request-token boundary")
    raw_facts_without_token = web_payload.get("raw_facts_without_token", {})
    if not isinstance(raw_facts_without_token, dict) or raw_facts_without_token.get("status") != 403:
        raise RuntimeError(f"{context_label} raw facts export was not protected by request-token boundary")
    notification_settings_payload = web_payload["notification_settings"]
    if notification_settings_payload.get("notification_email_password") != "configured":
        raise RuntimeError(f"{context_label} notification settings response did not redact SMTP password")
    if notification_settings_payload.get("notification_telegram_bot_token") != "configured":
        raise RuntimeError(f"{context_label} notification settings response did not redact Telegram token")
    if notification_settings_payload.get("notification_webhook_url") != "configured":
        raise RuntimeError(f"{context_label} notification settings response did not redact webhook URL")
    if notification_settings_payload.get("notification_webhook_secret") != "configured":
        raise RuntimeError(f"{context_label} notification settings response did not redact webhook secret")
    if "no-store" not in str(web_payload.get("notification_settings_cache_control", "")).lower():
        raise RuntimeError(f"{context_label} notification settings response did not disable caching")
    notification_test_payload = web_payload["notification_test"]
    if notification_test_payload.get("enabled_channels") != []:
        raise RuntimeError(f"{context_label} notification test unexpectedly enabled a delivery channel")
    notification_results = notification_test_payload.get("results")
    if not isinstance(notification_results, list) or not notification_results:
        raise RuntimeError(f"{context_label} notification test did not return results")
    first_notification_result = notification_results[0]
    if not isinstance(first_notification_result, dict):
        raise RuntimeError(f"{context_label} notification test result was not an object")
    if first_notification_result.get("channel") != "none" or first_notification_result.get("status") != "disabled":
        raise RuntimeError(f"{context_label} notification disabled test did not report disabled status")
    if web_payload.get("notification_audit_redaction", {}).get("status") != "ok":
        raise RuntimeError(f"{context_label} notification audit redaction check did not pass")
    notification_status_payload = web_payload["notification_status"]
    validate_notification_status_payload(notification_status_payload, context_label=context_label)
    data_flow_payload = web_payload["data_flow"]
    validate_data_flow_payload(data_flow_payload)
    package_awareness_payload = web_payload["package_awareness"]
    package_awareness_validation = validate_package_awareness_payload(
        package_awareness_payload,
        context_label=context_label,
    )
    return {
        "health_payload": web_payload["health"],
        "onboarding_payload": web_payload["onboarding"],
        "config_file_mode": web_payload.get("config_file_mode"),
        "root_cache_control": web_payload.get("root_cache_control"),
        "root_security_headers": security_headers,
        "adjacent_guidance_payload": guidance_payload,
        "adjacent_proposals_payload": proposal_payload,
        "operator_inbox_payload": operator_inbox_payload,
        "host_health_payload": host_health_payload,
        "update_review_payload": update_review_payload,
        "maintenance_decision_payload": maintenance_decision_payload,
        "maintenance_readiness_payload": maintenance_readiness_payload,
        "scoped_action_preview_payload": scoped_action_preview_payload,
        "scoped_action_preview_cache_control": web_payload.get("scoped_action_preview_cache_control"),
        "action_preview_without_token": action_preview_without_token,
        "action_propose_without_token": action_propose_without_token,
        "maintenance_report_payload": maintenance_report_payload,
        "maintenance_report_cache_control": web_payload.get("maintenance_report_cache_control"),
        "maintenance_report_without_token": maintenance_report_without_token,
        "scoped_metadata_refresh_payload": scoped_metadata_refresh_payload,
        "audit_health_payload": audit_health_payload,
        "audit_trail_payload": audit_trail_payload,
        "raw_audit_without_token": raw_audit_without_token,
        "raw_audit_cache_control": web_payload.get("raw_audit_cache_control"),
        "raw_facts_without_token": raw_facts_without_token,
        "notification_settings_payload": notification_settings_payload,
        "notification_settings_cache_control": web_payload.get("notification_settings_cache_control"),
        "notification_test_payload": notification_test_payload,
        "notification_test_cache_control": web_payload.get("notification_test_cache_control"),
        "notification_audit_redaction": web_payload.get("notification_audit_redaction"),
        "notification_status_payload": notification_status_payload,
        "data_flow_payload": data_flow_payload,
        "package_awareness_payload": package_awareness_payload,
        "package_awareness_validation": package_awareness_validation,
    }


def validate_runtime_permissions_payload(
    runtime_permissions: dict[str, Any],
    *,
    context_label: str,
    require_config: bool,
) -> None:
    if not isinstance(runtime_permissions, dict):
        raise RuntimeError(f"{context_label} runtime permissions payload was not an object")
    expected_modes = {
        "/etc/hostmate": "0o770",
        "/var/lib/hostmate": "0o750",
        "/var/log/hostmate": "0o750",
    }
    for path, expected_mode in expected_modes.items():
        if runtime_permissions.get(path) != expected_mode:
            raise RuntimeError(f"{context_label} {path} mode was not private {expected_mode}")
    if require_config and runtime_permissions.get("/etc/hostmate/config.yaml") != "0o600":
        raise RuntimeError(f"{context_label} config file mode was not private 0o600")
    audit_mode = runtime_permissions.get("/var/lib/hostmate/audit.sqlite3")
    if audit_mode not in {"0o660", "missing"}:
        raise RuntimeError(f"{context_label} audit database mode was not private 0o660")
    for sidecar in ("/var/lib/hostmate/audit.sqlite3-wal", "/var/lib/hostmate/audit.sqlite3-shm"):
        sidecar_mode = runtime_permissions.get(sidecar)
        if sidecar_mode not in {"0o660", "missing"}:
            raise RuntimeError(f"{context_label} audit sidecar {sidecar} mode was not private 0o660")


def connect_client(host: str, *, username: str, password: str | None, key_path: str | None = None, sock: Any = None) -> Any:
    import paramiko

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_kwargs: dict[str, Any] = {
        "hostname": host,
        "username": username,
        "timeout": 20,
        "sock": sock,
    }
    if password is not None:
        connect_kwargs["password"] = password
        connect_kwargs["look_for_keys"] = False
        connect_kwargs["allow_agent"] = False
    elif key_path is not None:
        connect_kwargs["key_filename"] = key_path
        connect_kwargs["look_for_keys"] = False
        connect_kwargs["allow_agent"] = False
    else:
        connect_kwargs["look_for_keys"] = True
        connect_kwargs["allow_agent"] = True
    client.connect(**connect_kwargs)
    return client


def ssh_cli_base(*, host: str, username: str, jump_host: str | None = None, jump_user: str | None = None) -> list[str]:
    command = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "ConnectTimeout=20",
    ]
    if jump_host is not None and jump_user is not None:
        command.extend(["-J", ssh_target(jump_host, jump_user)])
    command.append(ssh_target(host, username))
    return command


def scp_cli_base(*, jump_host: str | None = None, jump_user: str | None = None) -> list[str]:
    command = [
        "scp",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "ConnectTimeout=20",
    ]
    if jump_host is not None and jump_user is not None:
        command.extend(["-o", f"ProxyJump={ssh_target(jump_host, jump_user)}"])
    return command


def connect_guest(jump_client: Any, host: str, *, username: str, password: str | None, key_path: str | None = None) -> Any:
    transport = jump_client.get_transport()
    if transport is None:
        raise RuntimeError("jump transport unavailable")
    channel = transport.open_channel("direct-tcpip", (host, 22), ("127.0.0.1", 0))
    return connect_client(host, username=username, password=password, key_path=key_path, sock=channel)


def ensure_remote_dir(sftp: Any, remote_dir: PurePosixPath) -> None:
    current = PurePosixPath("/")
    for part in remote_dir.parts[1:]:
        current /= part
        try:
            sftp.stat(current.as_posix())
        except OSError:
            sftp.mkdir(current.as_posix())


def fetch_file(sftp: Any, remote_path: PurePosixPath, local_path: Path) -> None:
    local_path.parent.mkdir(parents=True, exist_ok=True)
    sftp.get(remote_path.as_posix(), str(local_path))


def ssh_cli_run(
    *,
    host: str,
    username: str,
    command: str,
    jump_host: str | None = None,
    jump_user: str | None = None,
    check: bool = True,
    timeout: int = 1800,
) -> dict[str, Any]:
    ssh_command = ssh_cli_base(host=host, username=username, jump_host=jump_host, jump_user=jump_user)
    ssh_command.append(command)
    return run_subprocess(ssh_command, check=check, timeout=timeout)


def ssh_cli_put(
    local_path: Path,
    *,
    host: str,
    username: str,
    remote_path: PurePosixPath,
    jump_host: str | None = None,
    jump_user: str | None = None,
    timeout: int = 1800,
) -> dict[str, Any]:
    command = scp_cli_base(jump_host=jump_host, jump_user=jump_user)
    command.extend([str(local_path), f"{ssh_target(host, username)}:{remote_path.as_posix()}"])
    return run_subprocess(command, timeout=timeout)


def ssh_cli_fetch(
    *,
    host: str,
    username: str,
    remote_path: PurePosixPath,
    local_path: Path,
    jump_host: str | None = None,
    jump_user: str | None = None,
    timeout: int = 1800,
) -> dict[str, Any]:
    local_path.parent.mkdir(parents=True, exist_ok=True)
    command = scp_cli_base(jump_host=jump_host, jump_user=jump_user)
    command.extend([f"{ssh_target(host, username)}:{remote_path.as_posix()}", str(local_path)])
    return run_subprocess(command, timeout=timeout)


def install_and_validate(
    client: Any,
    *,
    remote_package: PurePosixPath,
    sudo_password: str | None,
    reset_config: bool = True,
    allow_onboarding: bool = True,
    restore_web_state: bool = True,
) -> dict[str, Any]:
    sudo_prefix = "sudo"
    if sudo_password:
        sudo_prefix = f"printf '%s\\n' {shlex.quote(sudo_password)} | sudo -S"
    results: dict[str, Any] = {}
    results["dpkg_install"] = run(client, f"{sudo_prefix} dpkg -i {shlex.quote(remote_package.as_posix())}")
    results["apt_fix"] = run(client, f"{sudo_prefix} apt-get install -f -y")
    results["facts"] = run(client, "hostmate-facts")
    results["verify"] = run(
        client,
        f"{sudo_prefix} systemd-analyze verify "
        "/lib/systemd/system/hostmate-web.service "
        "/lib/systemd/system/hostmate-exec@.service "
        "/lib/systemd/system/hostmate-request@.service "
        "/lib/systemd/system/hostmate-maintenance.service",
    )
    return results | validate_installed_runtime(
        client,
        sudo_password=sudo_password,
        reset_config=reset_config,
        allow_onboarding=allow_onboarding,
        restore_web_state=restore_web_state,
    )


def validate_guest_reboot_and_uninstall(
    client: Any,
    *,
    reconnect,
    sudo_password: str | None,
    candidate_version: str,
) -> tuple[dict[str, Any], Any]:
    sudo_prefix = "sudo"
    if sudo_password:
        sudo_prefix = f"printf '%s\\n' {shlex.quote(sudo_password)} | sudo -S"
    results: dict[str, Any] = {}
    results["before_reboot_package"] = run(client, package_version_probe_command(), check=False)
    results["before_reboot_units"] = run(client, lifecycle_unit_state_probe_command(), check=False)
    reboot_command = f"{sudo_prefix} systemctl reboot"
    try:
        results["reboot"] = run(client, reboot_command, check=False, timeout=15)
    except Exception as exc:
        results["reboot"] = {
            "command": reboot_command,
            "returncode": None,
            "stdout": "",
            "stderr": f"{type(exc).__name__}: {exc}",
        }
    try:
        client.close()
    except Exception:
        pass

    reconnected = None
    last_error = ""
    for attempt in range(1, 61):
        time.sleep(5)
        try:
            candidate_client = reconnect()
            run(candidate_client, "true", timeout=20)
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            try:
                candidate_client.close()  # type: ignore[name-defined]
            except Exception:
                pass
            continue
        reconnected = candidate_client
        results["reconnect_attempts"] = attempt
        break
    if reconnected is None:
        raise RuntimeError(f"Guest did not return after reboot: {last_error}")

    results["after_reboot_package"] = run(reconnected, package_version_probe_command(), check=False)
    after_reboot_package = parse_installed_package_probe(results["after_reboot_package"])
    if after_reboot_package["version"] != candidate_version:
        raise RuntimeError(
            f"hostmate version after reboot was {after_reboot_package['version']!r}, expected {candidate_version!r}."
        )
    results["after_reboot_units"] = run(reconnected, lifecycle_unit_state_probe_command(), check=False)
    after_reboot_states = parse_lifecycle_unit_states(results["after_reboot_units"])
    results["after_reboot_unit_states"] = after_reboot_states
    validate_reboot_lifecycle_state(after_reboot_states)
    results["after_reboot_facts"] = run(reconnected, "hostmate-facts")

    results["uninstall_helper"] = run(reconnected, f"{sudo_prefix} hostmate-uninstall")
    results["dpkg_remove"] = run(reconnected, f"{sudo_prefix} dpkg -r hostmate")
    results["post_remove_package"] = run(reconnected, package_version_probe_command(), check=False)
    results["post_remove_units"] = run(reconnected, lifecycle_unit_state_probe_command(), check=False)
    post_remove_states = parse_lifecycle_unit_states(results["post_remove_units"])
    results["post_remove_unit_states"] = post_remove_states
    results["post_remove_runtime"] = run(
        reconnected,
        "test ! -e /opt/hostmate/venv && test ! -e /opt/hostmate/venvs && test ! -e /usr/bin/hostmate-facts",
        check=False,
    )
    validate_post_remove_state(
        package_probe=results["post_remove_package"],
        unit_states=post_remove_states,
        runtime_probe=results["post_remove_runtime"],
    )
    return results, reconnected


def validate_installed_runtime(
    client: Any,
    *,
    sudo_password: str | None,
    reset_config: bool,
    allow_onboarding: bool,
    restore_web_state: bool = True,
) -> dict[str, Any]:
    sudo_prefix = "sudo"
    if sudo_password:
        sudo_prefix = f"printf '%s\\n' {shlex.quote(sudo_password)} | sudo -S"
    results: dict[str, Any] = {}
    web_active_before = {"active": True, "state": "active"}
    if restore_web_state:
        results["web_active_before_probe"] = run(client, service_active_probe_command("hostmate-web.service"), check=False)
        web_active_before = parse_service_active_probe(results["web_active_before_probe"])
        results["web_active_before"] = web_active_before
    if reset_config:
        results["config_reset"] = run(client, f"{sudo_prefix} rm -f /etc/hostmate/config.yaml")
    else:
        results["config_reset"] = {
            "command": "<skipped>",
            "returncode": 0,
            "stdout": "",
            "stderr": "",
        }
    try:
        results["web_restart"] = run(client, f"{sudo_prefix} systemctl restart hostmate-web.service")
        results["web_checks"] = run(client, packaged_http_validation_command(allow_onboarding=allow_onboarding))
        web_payload = json.loads(str(results["web_checks"]["stdout"]))
        results |= validate_packaged_web_payload(web_payload, context_label="packaged runtime")
        results["runtime_permission_checks"] = run(client, packaged_runtime_permissions_command(sudo_prefix))
        runtime_permissions_payload = json.loads(str(results["runtime_permission_checks"]["stdout"]))
        validate_runtime_permissions_payload(
            runtime_permissions_payload,
            context_label="packaged runtime",
            require_config=web_payload.get("onboarding", {}).get("status") != "required",
        )
        results["runtime_permissions"] = runtime_permissions_payload
        results["notification_runtime_checks"] = run(client, packaged_notification_runtime_validation_command())
        notification_runtime_payload = json.loads(str(results["notification_runtime_checks"]["stdout"]))
        if notification_runtime_payload.get("webhook_redirects") != "disabled":
            raise RuntimeError("packaged runtime did not disable webhook redirects")
        if notification_runtime_payload.get("webhook_dns_private_blocked") is not True:
            raise RuntimeError("packaged runtime did not block webhook hostnames resolving to non-public addresses")
        if notification_runtime_payload.get("webhook_direct_validated_address") is not True:
            raise RuntimeError("packaged runtime did not connect webhooks through the validated destination address")
        results["notification_runtime_payload"] = notification_runtime_payload
        results["control_plane_boundary_checks"] = run(client, packaged_control_plane_validation_command())
        control_plane_payload = json.loads(str(results["control_plane_boundary_checks"]["stdout"]))
        validate_control_plane_boundary_payload(control_plane_payload)
        results["control_plane_boundary_payload"] = control_plane_payload
        results["access_critical_package_checks"] = run(client, packaged_access_critical_validation_command())
        access_critical_payload = json.loads(str(results["access_critical_package_checks"]["stdout"]))
        validate_access_critical_package_payload(access_critical_payload)
        results["access_critical_package_payload"] = access_critical_payload
        results["edge_surface_checks"] = run(client, packaged_edge_surface_validation_command())
        edge_surface_payload = json.loads(str(results["edge_surface_checks"]["stdout"]))
        validate_edge_surface_payload(edge_surface_payload)
        results["edge_surface_payload"] = edge_surface_payload
        results["remote_access_checks"] = run(client, packaged_remote_access_validation_command())
        remote_access_payload = json.loads(str(results["remote_access_checks"]["stdout"]))
        validate_remote_access_payload(remote_access_payload)
        results["remote_access_payload"] = remote_access_payload
        results["remote_auth_runtime_checks"] = run(client, packaged_remote_auth_runtime_validation_command())
        remote_auth_runtime_payload = json.loads(str(results["remote_auth_runtime_checks"]["stdout"]))
        validate_remote_auth_runtime_payload(remote_auth_runtime_payload)
        results["remote_auth_runtime_payload"] = remote_auth_runtime_payload
        results["audit_export_checks"] = run(client, packaged_audit_export_validation_command(sudo_prefix))
        audit_export_payload = json.loads(str(results["audit_export_checks"]["stdout"]))
        validate_audit_export_payload(audit_export_payload)
        results["audit_export_payload"] = audit_export_payload
        results["support_bundle_checks"] = run(client, packaged_support_bundle_validation_command(sudo_prefix))
        support_bundle_payload = json.loads(str(results["support_bundle_checks"]["stdout"]))
        validate_support_bundle_payload(support_bundle_payload)
        results["support_bundle_payload"] = support_bundle_payload
        results["doctor_checks"] = run(client, packaged_doctor_validation_command(sudo_prefix))
        doctor_payload = json.loads(str(results["doctor_checks"]["stdout"]))
        validate_doctor_payload(doctor_payload)
        results["doctor_payload"] = doctor_payload
    finally:
        if restore_web_state and not web_active_before["active"]:
            results["web_restore"] = run(client, f"{sudo_prefix} systemctl stop hostmate-web.service", check=False)
        elif restore_web_state:
            results["web_restore"] = {
                "command": "<skipped>",
                "returncode": 0,
                "stdout": "",
                "stderr": "",
            }
    return results


def install_and_validate_via_ssh_cli(
    *,
    host: str,
    username: str,
    jump_host: str | None,
    jump_user: str | None,
    remote_package: PurePosixPath,
    sudo_password: str | None,
    reset_config: bool = True,
    allow_onboarding: bool = True,
    restore_web_state: bool = True,
) -> dict[str, Any]:
    sudo_prefix = "sudo"
    if sudo_password:
        sudo_prefix = f"printf '%s\\n' {shlex.quote(sudo_password)} | sudo -S"
    results: dict[str, Any] = {}
    results["dpkg_install"] = ssh_cli_run(
        host=host,
        username=username,
        jump_host=jump_host,
        jump_user=jump_user,
        command=f"{sudo_prefix} dpkg -i {shlex.quote(remote_package.as_posix())}",
    )
    results["apt_fix"] = ssh_cli_run(
        host=host,
        username=username,
        jump_host=jump_host,
        jump_user=jump_user,
        command=f"{sudo_prefix} apt-get install -f -y",
    )
    results["facts"] = ssh_cli_run(
        host=host,
        username=username,
        jump_host=jump_host,
        jump_user=jump_user,
        command="hostmate-facts",
    )
    results["verify"] = ssh_cli_run(
        host=host,
        username=username,
        jump_host=jump_host,
        jump_user=jump_user,
        command=(
            f"{sudo_prefix} systemd-analyze verify "
            "/lib/systemd/system/hostmate-web.service "
            "/lib/systemd/system/hostmate-exec@.service "
            "/lib/systemd/system/hostmate-request@.service "
            "/lib/systemd/system/hostmate-maintenance.service"
        ),
    )
    return results | validate_installed_runtime_via_ssh_cli(
        host=host,
        username=username,
        jump_host=jump_host,
        jump_user=jump_user,
        sudo_password=sudo_password,
        reset_config=reset_config,
        allow_onboarding=allow_onboarding,
        restore_web_state=restore_web_state,
    )


def validate_installed_runtime_via_ssh_cli(
    *,
    host: str,
    username: str,
    jump_host: str | None,
    jump_user: str | None,
    sudo_password: str | None,
    reset_config: bool,
    allow_onboarding: bool,
    restore_web_state: bool = True,
) -> dict[str, Any]:
    sudo_prefix = "sudo"
    if sudo_password:
        sudo_prefix = f"printf '%s\\n' {shlex.quote(sudo_password)} | sudo -S"
    results: dict[str, Any] = {}
    web_active_before = {"active": True, "state": "active"}
    if restore_web_state:
        results["web_active_before_probe"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=service_active_probe_command("hostmate-web.service"),
            check=False,
        )
        web_active_before = parse_service_active_probe(results["web_active_before_probe"])
        results["web_active_before"] = web_active_before
    if reset_config:
        results["config_reset"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=f"{sudo_prefix} rm -f /etc/hostmate/config.yaml",
        )
    else:
        results["config_reset"] = {
            "command": "<skipped>",
            "returncode": 0,
            "stdout": "",
            "stderr": "",
        }
    try:
        results["web_restart"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=f"{sudo_prefix} systemctl restart hostmate-web.service",
        )
        results["web_checks"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=packaged_http_validation_command(allow_onboarding=allow_onboarding),
        )
        web_payload = json.loads(str(results["web_checks"]["stdout"]))
        results |= validate_packaged_web_payload(web_payload, context_label="packaged runtime")
        results["runtime_permission_checks"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=packaged_runtime_permissions_command(sudo_prefix),
        )
        runtime_permissions_payload = json.loads(str(results["runtime_permission_checks"]["stdout"]))
        validate_runtime_permissions_payload(
            runtime_permissions_payload,
            context_label="packaged runtime",
            require_config=web_payload.get("onboarding", {}).get("status") != "required",
        )
        results["runtime_permissions"] = runtime_permissions_payload
        results["notification_runtime_checks"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=packaged_notification_runtime_validation_command(),
        )
        notification_runtime_payload = json.loads(str(results["notification_runtime_checks"]["stdout"]))
        if notification_runtime_payload.get("webhook_redirects") != "disabled":
            raise RuntimeError("packaged runtime did not disable webhook redirects")
        if notification_runtime_payload.get("webhook_dns_private_blocked") is not True:
            raise RuntimeError("packaged runtime did not block webhook hostnames resolving to non-public addresses")
        if notification_runtime_payload.get("webhook_direct_validated_address") is not True:
            raise RuntimeError("packaged runtime did not connect webhooks through the validated destination address")
        results["notification_runtime_payload"] = notification_runtime_payload
        results["control_plane_boundary_checks"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=packaged_control_plane_validation_command(),
        )
        control_plane_payload = json.loads(str(results["control_plane_boundary_checks"]["stdout"]))
        validate_control_plane_boundary_payload(control_plane_payload)
        results["control_plane_boundary_payload"] = control_plane_payload
        results["access_critical_package_checks"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=packaged_access_critical_validation_command(),
        )
        access_critical_payload = json.loads(str(results["access_critical_package_checks"]["stdout"]))
        validate_access_critical_package_payload(access_critical_payload)
        results["access_critical_package_payload"] = access_critical_payload
        results["edge_surface_checks"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=packaged_edge_surface_validation_command(),
        )
        edge_surface_payload = json.loads(str(results["edge_surface_checks"]["stdout"]))
        validate_edge_surface_payload(edge_surface_payload)
        results["edge_surface_payload"] = edge_surface_payload
        results["remote_access_checks"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=packaged_remote_access_validation_command(),
        )
        remote_access_payload = json.loads(str(results["remote_access_checks"]["stdout"]))
        validate_remote_access_payload(remote_access_payload)
        results["remote_access_payload"] = remote_access_payload
        results["remote_auth_runtime_checks"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=packaged_remote_auth_runtime_validation_command(),
        )
        remote_auth_runtime_payload = json.loads(str(results["remote_auth_runtime_checks"]["stdout"]))
        validate_remote_auth_runtime_payload(remote_auth_runtime_payload)
        results["remote_auth_runtime_payload"] = remote_auth_runtime_payload
        results["audit_export_checks"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=packaged_audit_export_validation_command(sudo_prefix),
        )
        audit_export_payload = json.loads(str(results["audit_export_checks"]["stdout"]))
        validate_audit_export_payload(audit_export_payload)
        results["audit_export_payload"] = audit_export_payload
        results["support_bundle_checks"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=packaged_support_bundle_validation_command(sudo_prefix),
        )
        support_bundle_payload = json.loads(str(results["support_bundle_checks"]["stdout"]))
        validate_support_bundle_payload(support_bundle_payload)
        results["support_bundle_payload"] = support_bundle_payload
        results["doctor_checks"] = ssh_cli_run(
            host=host,
            username=username,
            jump_host=jump_host,
            jump_user=jump_user,
            command=packaged_doctor_validation_command(sudo_prefix),
        )
        doctor_payload = json.loads(str(results["doctor_checks"]["stdout"]))
        validate_doctor_payload(doctor_payload)
        results["doctor_payload"] = doctor_payload
    finally:
        if restore_web_state and not web_active_before["active"]:
            results["web_restore"] = ssh_cli_run(
                host=host,
                username=username,
                jump_host=jump_host,
                jump_user=jump_user,
                command=f"{sudo_prefix} systemctl stop hostmate-web.service",
                check=False,
            )
        elif restore_web_state:
            results["web_restore"] = {
                "command": "<skipped>",
                "returncode": 0,
                "stdout": "",
                "stderr": "",
            }
    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="validate_packaged_candidate")
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--transport", choices=("auto", "paramiko", "ssh-cli"), default="auto")
    parser.add_argument("--jump-host", required=True)
    parser.add_argument("--jump-user", required=True)
    parser.add_argument("--jump-password", default=None)
    parser.add_argument("--jump-password-env", default="HOSTMATE_JUMP_PASSWORD")
    parser.add_argument("--jump-key", default=None)
    parser.add_argument("--guest", action="append", required=True, type=parse_guest, help="name=host")
    parser.add_argument("--build-guest", default=None, help="Guest name to use for dpkg-buildpackage; defaults to the first --guest entry")
    parser.add_argument("--guest-user", default=None)
    parser.add_argument("--guest-password", default=None)
    parser.add_argument("--guest-password-env", default="HOSTMATE_GUEST_PASSWORD")
    parser.add_argument("--guest-key", default=None)
    parser.add_argument("--sudo-password", default=None)
    parser.add_argument("--sudo-password-env", default="HOSTMATE_GUEST_SUDO_PASSWORD")
    parser.add_argument("--real-host", default=None, type=parse_guest, help="optional name=host for conservative installed-runtime validation on a live host")
    parser.add_argument("--real-host-user", default=None)
    parser.add_argument("--real-host-password", default=None)
    parser.add_argument("--real-host-password-env", default="HOSTMATE_REAL_HOST_PASSWORD")
    parser.add_argument("--real-host-key", default=None)
    parser.add_argument("--real-host-upgrade", action="store_true", help="upgrade the real host to the current candidate before validation")
    parser.add_argument("--real-host-backup-root", default="/srv/lab/backups")
    parser.add_argument("--lifecycle-guest", default=None, help="guest name to use for destructive reboot and uninstall validation")
    parser.add_argument("--remote-workdir", default="/home/codex/validation/hostmate-release")
    parser.add_argument("--remote-package", default=None)
    parser.add_argument("--output-dir", default=None)
    parser.add_argument("--report", default=None)
    parser.add_argument("--local-package", default=None)
    parser.add_argument("--keep-remote", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo_root = Path(args.repo_root).resolve()
    candidate = candidate_version_from_changelog(repo_root / "debian" / "changelog")
    output_dir = Path(args.output_dir) if args.output_dir else repo_root / "dist" / "release-validation"
    output_dir.mkdir(parents=True, exist_ok=True)
    local_package = Path(args.local_package) if args.local_package else output_dir / candidate_package_name(candidate)
    local_report = Path(args.report) if args.report else output_dir / f"hostmate-{candidate}-validation.json"
    remote_workdir = PurePosixPath(args.remote_workdir)
    remote_archive = remote_workdir / "source.tar.gz"
    remote_package = PurePosixPath(args.remote_package) if args.remote_package else PurePosixPath("/tmp") / candidate_package_name(candidate)
    guests = dict(args.guest)
    build_guest = args.build_guest or next(iter(guests))
    if build_guest not in guests:
        raise SystemExit(f"Unknown build guest '{build_guest}'. Known guests: {', '.join(guests)}")
    if args.lifecycle_guest is not None and args.lifecycle_guest not in guests:
        raise SystemExit(f"Unknown lifecycle guest '{args.lifecycle_guest}'. Known guests: {', '.join(guests)}")

    jump_password = load_password(
        explicit=args.jump_password,
        env_name=args.jump_password_env,
        prompt_label=f"SSH password for jump host {args.jump_user}@{args.jump_host}",
        required=args.jump_key is None,
    )
    guest_user = args.guest_user or args.jump_user
    guest_password = load_password(
        explicit=args.guest_password,
        env_name=args.guest_password_env,
        prompt_label=f"SSH password for guest user {guest_user}",
        required=args.guest_key is None,
    )
    sudo_password = load_password(
        explicit=args.sudo_password,
        env_name=args.sudo_password_env,
        prompt_label=f"sudo password for guest user {guest_user}",
        required=True,
    )
    real_host_entry = args.real_host
    real_host_user = args.real_host_user or args.jump_user
    real_host_key = args.real_host_key or args.jump_key
    real_host_password = None
    if real_host_entry is not None:
        _, real_host_target = real_host_entry
        inherited_jump_password = jump_password if real_host_user == args.jump_user and real_host_key == args.jump_key else None
        real_host_password = load_password(
            explicit=args.real_host_password or inherited_jump_password,
            env_name=args.real_host_password_env,
            prompt_label=f"SSH password for real host {real_host_user}@{real_host_target}",
            required=real_host_key is None,
        )

    with tempfile.TemporaryDirectory(dir=output_dir, prefix="build-src-") as temp_dir:
        local_archive = Path(temp_dir) / f"hostmate-{candidate}.tar.gz"
        build_source_archive(repo_root, local_archive)
        report: dict[str, Any] = {
            "candidate": candidate,
            "local_package": str(local_package),
            "build_guest": build_guest,
            "guests": {},
        }
        if real_host_entry is not None:
            report["real_host"] = {
                "name": real_host_entry[0],
                "host": real_host_entry[1],
                "mode": "installed-runtime-only",
                "candidate_version": candidate,
                "upgrade_requested": args.real_host_upgrade,
            }
        transport = args.transport
        if transport == "auto":
            transport = "paramiko"
        if transport == "paramiko":
            try:
                jump = connect_client(args.jump_host, username=args.jump_user, password=jump_password, key_path=args.jump_key)
            except PermissionError:
                if args.transport != "auto":
                    raise
                transport = "ssh-cli"
            else:
                try:
                    guest_clients = {
                        name: connect_guest(
                            jump,
                            host,
                            username=guest_user,
                            password=guest_password,
                            key_path=args.guest_key,
                        )
                        for name, host in guests.items()
                    }
                    try:
                        builder = guest_clients[build_guest]
                        builder_sftp = builder.open_sftp()
                        try:
                            run(builder, f"rm -rf {shlex.quote(remote_workdir.as_posix())} && mkdir -p {shlex.quote(remote_workdir.as_posix())}")
                            builder_sftp.put(str(local_archive), remote_archive.as_posix())
                            report["builder_extract"] = run(
                                builder,
                                f"cd {shlex.quote(remote_workdir.as_posix())} && tar -xzf {shlex.quote(remote_archive.name)}",
                            )
                            report["builder_dpkg_buildpackage"] = run(
                                builder,
                                f"cd {shlex.quote(remote_workdir.as_posix())} && dpkg-buildpackage -us -uc -b",
                            )
                            fetch_file(builder_sftp, remote_workdir.parent / candidate_package_name(candidate), local_package)
                        finally:
                            builder_sftp.close()

                        for name, client in guest_clients.items():
                            sftp = client.open_sftp()
                            try:
                                ensure_remote_dir(sftp, remote_package.parent)
                                sftp.put(str(local_package), remote_package.as_posix())
                            finally:
                                sftp.close()
                            report["guests"][name] = install_and_validate(
                                client,
                                remote_package=remote_package,
                                sudo_password=sudo_password,
                            )
                        if args.lifecycle_guest is not None:
                            lifecycle_host = guests[args.lifecycle_guest]
                            lifecycle_result, lifecycle_client = validate_guest_reboot_and_uninstall(
                                guest_clients[args.lifecycle_guest],
                                reconnect=lambda: connect_guest(
                                    jump,
                                    lifecycle_host,
                                    username=guest_user,
                                    password=guest_password,
                                    key_path=args.guest_key,
                                ),
                                sudo_password=sudo_password,
                                candidate_version=candidate,
                            )
                            guest_clients[args.lifecycle_guest] = lifecycle_client
                            report["lifecycle"] = {
                                "guest": args.lifecycle_guest,
                                "host": lifecycle_host,
                                "checks": lifecycle_result,
                            }
                        if real_host_entry is not None:
                            real_host_name, real_host_target = real_host_entry
                            real_host_client = connect_client(
                                real_host_target,
                                username=real_host_user,
                                password=real_host_password,
                                key_path=real_host_key,
                            )
                            try:
                                installed_probe = run(real_host_client, package_version_probe_command(), check=False)
                                installed_package = parse_installed_package_probe(installed_probe)
                                report["real_host"]["installed_package"] = installed_package
                                should_upgrade_real_host = args.real_host_upgrade and installed_package["version"] != candidate
                                if args.real_host_upgrade and installed_package["status"] != "installed":
                                    should_upgrade_real_host = True
                                if should_upgrade_real_host:
                                    report["real_host"]["backup"] = create_real_host_backup(
                                        real_host_client,
                                        sudo_password=sudo_password,
                                        backup_root=args.real_host_backup_root,
                                        owner=real_host_user,
                                    )
                                    real_host_sftp = real_host_client.open_sftp()
                                    try:
                                        ensure_remote_dir(real_host_sftp, remote_package.parent)
                                        real_host_sftp.put(str(local_package), remote_package.as_posix())
                                    finally:
                                        real_host_sftp.close()
                                    report["real_host"] |= install_and_validate(
                                        real_host_client,
                                        remote_package=remote_package,
                                        sudo_password=sudo_password,
                                        reset_config=False,
                                        allow_onboarding=False,
                                        restore_web_state=True,
                                    )
                                    post_probe = run(real_host_client, package_version_probe_command(), check=False)
                                    report["real_host"]["installed_package_after"] = parse_installed_package_probe(post_probe)
                                elif installed_package["status"] != "installed":
                                    report["real_host"]["validation"] = {
                                        "status": "skipped",
                                        "reason": "hostmate-not-installed",
                                    }
                                elif installed_package["version"] != candidate:
                                    report["real_host"]["validation"] = {
                                        "status": "skipped",
                                        "reason": "installed-version-mismatch",
                                        "installed_version": installed_package["version"],
                                        "candidate_version": candidate,
                                    }
                                else:
                                    report["real_host"]["validation"] = validate_installed_runtime(
                                        real_host_client,
                                        sudo_password=sudo_password,
                                        reset_config=False,
                                        allow_onboarding=False,
                                        restore_web_state=True,
                                    )
                            finally:
                                real_host_client.close()

                        if not args.keep_remote:
                            run(builder, f"rm -rf {shlex.quote(remote_workdir.as_posix())}", check=False)
                    finally:
                        for client in guest_clients.values():
                            client.close()
                finally:
                    jump.close()

        if transport == "ssh-cli":
            if args.lifecycle_guest is not None:
                raise SystemExit("--lifecycle-guest is only supported with paramiko transport")
            build_host = guests[build_guest]
            ssh_cli_run(
                host=build_host,
                username=guest_user,
                jump_host=args.jump_host,
                jump_user=args.jump_user,
                command=f"rm -rf {shlex.quote(remote_workdir.as_posix())} && mkdir -p {shlex.quote(remote_workdir.as_posix())}",
            )
            ssh_cli_put(
                local_archive,
                host=build_host,
                username=guest_user,
                remote_path=remote_archive,
                jump_host=args.jump_host,
                jump_user=args.jump_user,
            )
            report["builder_extract"] = ssh_cli_run(
                host=build_host,
                username=guest_user,
                jump_host=args.jump_host,
                jump_user=args.jump_user,
                command=f"cd {shlex.quote(remote_workdir.as_posix())} && tar -xzf {shlex.quote(remote_archive.name)}",
            )
            report["builder_dpkg_buildpackage"] = ssh_cli_run(
                host=build_host,
                username=guest_user,
                jump_host=args.jump_host,
                jump_user=args.jump_user,
                command=f"cd {shlex.quote(remote_workdir.as_posix())} && dpkg-buildpackage -us -uc -b",
            )
            ssh_cli_fetch(
                host=build_host,
                username=guest_user,
                remote_path=remote_workdir.parent / candidate_package_name(candidate),
                local_path=local_package,
                jump_host=args.jump_host,
                jump_user=args.jump_user,
            )

            for name, host in guests.items():
                ssh_cli_run(
                    host=host,
                    username=guest_user,
                    jump_host=args.jump_host,
                    jump_user=args.jump_user,
                    command=f"mkdir -p {shlex.quote(remote_package.parent.as_posix())}",
                )
                ssh_cli_put(
                    local_package,
                    host=host,
                    username=guest_user,
                    remote_path=remote_package,
                    jump_host=args.jump_host,
                    jump_user=args.jump_user,
                )
                report["guests"][name] = install_and_validate_via_ssh_cli(
                    host=host,
                    username=guest_user,
                    jump_host=args.jump_host,
                    jump_user=args.jump_user,
                    remote_package=remote_package,
                    sudo_password=sudo_password,
                )
            if real_host_entry is not None:
                real_host_name, real_host_target = real_host_entry
                installed_probe = ssh_cli_run(
                    host=real_host_target,
                    username=real_host_user,
                    jump_host=None,
                    jump_user=None,
                    command=package_version_probe_command(),
                    check=False,
                )
                installed_package = parse_installed_package_probe(installed_probe)
                report["real_host"]["installed_package"] = installed_package
                should_upgrade_real_host = args.real_host_upgrade and installed_package["version"] != candidate
                if args.real_host_upgrade and installed_package["status"] != "installed":
                    should_upgrade_real_host = True
                if should_upgrade_real_host:
                    report["real_host"]["validation"] = {
                        "status": "skipped",
                        "reason": "real-host-upgrade-not-supported-via-ssh-cli",
                    }
                elif installed_package["status"] != "installed":
                    report["real_host"]["validation"] = {
                        "status": "skipped",
                        "reason": "hostmate-not-installed",
                    }
                elif installed_package["version"] != candidate:
                    report["real_host"]["validation"] = {
                        "status": "skipped",
                        "reason": "installed-version-mismatch",
                        "installed_version": installed_package["version"],
                        "candidate_version": candidate,
                    }
                else:
                    report["real_host"]["validation"] = validate_installed_runtime_via_ssh_cli(
                        host=real_host_target,
                        username=real_host_user,
                        jump_host=None,
                        jump_user=None,
                        sudo_password=sudo_password,
                        reset_config=False,
                        allow_onboarding=False,
                        restore_web_state=True,
                    )

            if not args.keep_remote:
                ssh_cli_run(
                    host=build_host,
                    username=guest_user,
                    jump_host=args.jump_host,
                    jump_user=args.jump_user,
                    command=f"rm -rf {shlex.quote(remote_workdir.as_posix())}",
                    check=False,
                )

    report = redact_sensitive_values(report)
    local_report.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(local_report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
