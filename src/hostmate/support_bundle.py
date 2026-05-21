from __future__ import annotations

import hashlib
import json
import re
import shutil
import tarfile
from pathlib import Path
from typing import Any

from .doctor import run_doctor_checks
from .models import AuditEntry, CommandResult, utc_now
from .shell import ShellRunner


SUPPORT_BUNDLE_FORMAT = "hostmate-support-bundle-v1"
SENSITIVE_KEY_PATTERN = re.compile(
    r"(api[_-]?key|authorization|cookie|credential|password|secret|token|webhook)",
    re.IGNORECASE,
)
SENSITIVE_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(api[_-]?key|authorization|cookie|password|secret|token|request_token|approval_token)"
    r"\b\s*[:=]\s*['\"]?[^'\"\s,}&]+"
)
SENSITIVE_QUERY_PATTERN = re.compile(
    r"(?i)([?&](?:api[_-]?key|password|secret|token|request_token|approval_token)=)[^&\s'\"<>]+"
)
BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")


SUPPORT_COMMANDS = (
    (
        "system/hostmate-package.txt",
        ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n", "hostmate"],
        30,
    ),
    (
        "system/hostmate-units.txt",
        [
            "systemctl",
            "status",
            "hostmate-web.service",
            "hostmate-exec.socket",
            "hostmate-maintenance.timer",
            "--no-pager",
        ],
        30,
    ),
    ("system/listeners.txt", ["ss", "-ltnp"], 30),
    (
        "system/docker-ps.txt",
        ["docker", "ps", "--format", "table {{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Status}}"],
        30,
    ),
)


def redact_text(value: str) -> str:
    text = BEARER_PATTERN.sub("Bearer [redacted]", value)
    text = SENSITIVE_ASSIGNMENT_PATTERN.sub(lambda match: f"{match.group(1)}=[redacted]", text)
    text = SENSITIVE_QUERY_PATTERN.sub(lambda match: f"{match.group(1)}[redacted]", text)
    return text


def redact_object(value: Any) -> Any:
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, child in value.items():
            if SENSITIVE_KEY_PATTERN.search(str(key)):
                redacted[key] = "[redacted]" if child not in (None, "") else child
            else:
                redacted[key] = redact_object(child)
        return redacted
    if isinstance(value, list):
        return [redact_object(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def unique_bundle_dir(output_root: Path, timestamp: str) -> Path:
    base = output_root / f"{timestamp}-hostmate-support-bundle"
    if not base.exists():
        return base
    suffix = 1
    while True:
        candidate = output_root / f"{timestamp}-hostmate-support-bundle-{suffix}"
        if not candidate.exists():
            return candidate
        suffix += 1


def write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(redact_text(text), encoding="utf-8")


def capture_command(
    bundle_dir: Path,
    relative_path: str,
    command: list[str],
    *,
    runner: ShellRunner,
    timeout: int,
) -> str | None:
    binary = command[0]
    output_path = bundle_dir / relative_path
    if shutil.which(binary) is None:
        write_text(output_path, f"Command unavailable: {binary}\n")
        return f"{binary} was not available"
    try:
        result = runner.run(command, timeout=timeout)
    except Exception as exc:
        write_text(output_path, f"Command failed before completion: {exc!r}\n")
        return f"{binary} failed before completion"
    write_text(
        output_path,
        "\n".join(
            (
                f"$ {' '.join(command)}",
                f"returncode={result.returncode}",
                "--- stdout ---",
                result.stdout,
                "--- stderr ---",
                result.stderr,
            )
        ),
    )
    return None


def write_redacted_audit_jsonl(
    *,
    bundle_dir: Path,
    entries: list[AuditEntry],
    audit_limit: int | None,
) -> dict[str, object]:
    audit_dir = bundle_dir / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = audit_dir / "recent.redacted.jsonl"
    with jsonl_path.open("w", encoding="utf-8", newline="\n") as handle:
        for entry in entries:
            payload = redact_object(entry.model_dump(mode="json"))
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
    return {
        "format": "hostmate-audit-redacted-jsonl-v1",
        "entry_count": len(entries),
        "limit": audit_limit,
        "path": str(jsonl_path),
        "sha256": sha256_file(jsonl_path),
    }


def write_doctor_snapshot(bundle_dir: Path) -> dict[str, object]:
    doctor_path = bundle_dir / "diagnostics" / "doctor.redacted.json"
    try:
        payload = run_doctor_checks()
    except Exception as exc:
        payload = {
            "schema": "hostmate.doctor.v1",
            "status": "review",
            "headline": "HostMate doctor snapshot could not be collected.",
            "failed_count": 0,
            "review_count": 1,
            "checks": [
                {
                    "check_id": "support-bundle.doctor",
                    "status": "review",
                    "summary": f"hostmate-doctor failed before completion: {exc!r}",
                }
            ],
        }
    write_json(doctor_path, redact_object(payload))
    return {
        "format": "hostmate-doctor-redacted-json-v1",
        "path": str(doctor_path),
        "status": payload.get("status"),
        "failed_count": payload.get("failed_count"),
        "review_count": payload.get("review_count"),
        "sha256": sha256_file(doctor_path),
    }


def build_archive(bundle_dir: Path) -> dict[str, object]:
    archive_path = bundle_dir.with_suffix(".tar.gz")
    with tarfile.open(archive_path, "w:gz") as archive:
        archive.add(bundle_dir, arcname=bundle_dir.name)
    return {
        "path": str(archive_path),
        "sha256": sha256_file(archive_path),
        "bytes": archive_path.stat().st_size,
    }


def create_support_bundle(
    *,
    services: Any,
    output_root: Path,
    audit_limit: int | None = 200,
    journal_lines: int = 200,
    archive: bool = True,
    runner: ShellRunner | None = None,
) -> dict[str, object]:
    if audit_limit is not None and audit_limit <= 0:
        raise ValueError("audit_limit must be positive")
    if journal_lines <= 0:
        raise ValueError("journal_lines must be positive")

    created_at = utc_now()
    timestamp = created_at.strftime("%Y%m%dT%H%M%SZ")
    output_root.mkdir(parents=True, exist_ok=True)
    bundle_dir = unique_bundle_dir(output_root, timestamp)
    bundle_dir.mkdir(parents=False, exist_ok=False)
    runner = runner or ShellRunner()
    warnings: list[str] = []

    facts = services.collect_facts()
    write_json(bundle_dir / "facts" / "snapshot.redacted.json", redact_object(facts.model_dump(mode="json")))
    write_json(bundle_dir / "settings.redacted.json", redact_object(services.settings.redacted()))

    entries = services.audit_store.list_for_export(limit=audit_limit)
    audit_manifest = write_redacted_audit_jsonl(bundle_dir=bundle_dir, entries=entries, audit_limit=audit_limit)
    doctor_manifest = write_doctor_snapshot(bundle_dir)

    for relative_path, command, timeout in SUPPORT_COMMANDS:
        warning = capture_command(bundle_dir, relative_path, command, runner=runner, timeout=timeout)
        if warning:
            warnings.append(warning)

    journal_commands = (
        ("logs/hostmate-web-journal.txt", ["journalctl", "-u", "hostmate-web.service", "-n", str(journal_lines), "--no-pager"]),
        ("logs/hostmate-exec-journal.txt", ["journalctl", "-u", "hostmate-exec@*", "-n", str(journal_lines), "--no-pager"]),
        (
            "logs/hostmate-maintenance-journal.txt",
            ["journalctl", "-u", "hostmate-maintenance.service", "-n", str(journal_lines), "--no-pager"],
        ),
    )
    for relative_path, command in journal_commands:
        warning = capture_command(bundle_dir, relative_path, command, runner=runner, timeout=30)
        if warning:
            warnings.append(warning)

    files = sorted(path.relative_to(bundle_dir).as_posix() for path in bundle_dir.rglob("*") if path.is_file())
    manifest = {
        "format": SUPPORT_BUNDLE_FORMAT,
        "created_at": created_at.isoformat(),
        "host": facts.host,
        "bundle_dir": str(bundle_dir),
        "audit": audit_manifest,
        "doctor": doctor_manifest,
        "files": files,
        "warnings": warnings,
        "redaction": {
            "settings": "settings.redacted.json uses HostMate's settings redaction model",
            "audit": "audit JSONL redacts secret-like keys and token/password URL query values",
            "command_output": "captured command and journal output redacts common token/password/secret patterns",
        },
    }
    write_json(bundle_dir / "manifest.json", manifest)

    result: dict[str, object] = {
        "format": SUPPORT_BUNDLE_FORMAT,
        "created_at": created_at.isoformat(),
        "bundle_dir": str(bundle_dir),
        "manifest_path": str(bundle_dir / "manifest.json"),
        "audit": audit_manifest,
        "doctor": doctor_manifest,
        "warnings": warnings,
    }
    if archive:
        result["archive"] = build_archive(bundle_dir)
    return result
