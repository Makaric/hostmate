from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hmac
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
from typing import Any
from urllib.request import urlopen

from .doctor import run_doctor_checks
from .update_check import DEFAULT_UPDATE_CHANNEL, current_hostmate_version, hostmate_update_status
from .update_sources import validate_update_manifest_url


MAX_UPDATE_ARTIFACT_BYTES = 512 * 1024 * 1024
MAX_UPDATE_SIGNATURE_BYTES = 1024 * 1024
PREPARABLE_UPDATE_STATUSES = {"update_available", "security_update_available"}
DEFAULT_INSTALL_PLAN_TOKEN_TTL_SECONDS = 900
INSTALL_PLAN_INTENT_FIELDS = (
    "created_at",
    "expires_at",
    "token_ttl_seconds",
    "confirmation_phrase",
    "prepare_report_path",
    "artifact_path",
    "artifact_sha256",
    "signature_path",
    "signature_sha256",
    "manifest_path",
    "manifest_sha256",
    "target_version",
    "rollback_checkpoint",
)


class UpdatePrepareError(ValueError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise UpdatePrepareError(f"cannot read {label}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise UpdatePrepareError(f"{label} is not valid JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise UpdatePrepareError(f"{label} must be a JSON object")
    return data


def _download_url(url: str, destination: Path, *, max_bytes: int) -> int:
    validated_url = validate_update_manifest_url(url, "update artifact URL")
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp_path = destination.with_suffix(f"{destination.suffix}.part")
    total = 0
    try:
        with urlopen(validated_url, timeout=60) as response, temp_path.open("wb") as handle:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise UpdatePrepareError("update artifact response is too large")
                handle.write(chunk)
    except OSError as exc:
        raise UpdatePrepareError(f"cannot download update artifact: {exc}") from exc
    temp_path.replace(destination)
    return total


def _run_gpgv(
    *,
    trusted_keyring: Path,
    signature_path: Path,
    artifact_path: Path,
    runner=subprocess.run,
) -> dict[str, Any]:
    if not trusted_keyring.is_file():
        raise UpdatePrepareError("trusted keyring is required before preparing HostMate updates")
    command = ["gpgv", "--keyring", str(trusted_keyring), str(signature_path), str(artifact_path)]
    try:
        result = runner(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    except FileNotFoundError as exc:
        raise UpdatePrepareError("gpgv is not available for signature verification") from exc
    except subprocess.TimeoutExpired as exc:
        raise UpdatePrepareError("gpgv signature verification timed out") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "signature verification failed").strip().splitlines()[0]
        raise UpdatePrepareError(f"gpgv signature verification failed: {detail}")
    return {
        "command": command,
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


def prepare_hostmate_update(
    *,
    manifest: dict[str, Any],
    output_dir: Path,
    trusted_keyring: Path,
    current_version: str | None = None,
    channel: str = DEFAULT_UPDATE_CHANNEL,
    runner=subprocess.run,
    now: datetime | None = None,
) -> dict[str, Any]:
    status = hostmate_update_status(
        current_version=current_version,
        channel=channel,
        manifest=manifest,
        source_kind="official-url",
        source_trusted=True,
        now=now,
    )
    if not status.ok:
        raise UpdatePrepareError(status.message)
    if status.status not in PREPARABLE_UPDATE_STATUSES:
        raise UpdatePrepareError(f"update status is not preparable: {status.status}")
    if not status.verification_ready or not status.download_url or not status.signature_url or not status.artifact_sha256:
        raise UpdatePrepareError("update manifest is missing required verification metadata")

    output_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = output_dir / "hostmate-update-artifact"
    signature_path = output_dir / "hostmate-update-artifact.sig"
    manifest_path = output_dir / "hostmate-update-manifest.json"
    report_path = output_dir / "hostmate-update-prepare-report.json"

    artifact_bytes = _download_url(status.download_url, artifact_path, max_bytes=MAX_UPDATE_ARTIFACT_BYTES)
    artifact_sha256 = sha256_file(artifact_path)
    if artifact_sha256 != status.artifact_sha256:
        raise UpdatePrepareError("downloaded update artifact SHA-256 does not match the manifest")

    signature_bytes = _download_url(status.signature_url, signature_path, max_bytes=MAX_UPDATE_SIGNATURE_BYTES)
    signature_sha256 = sha256_file(signature_path)
    gpgv = _run_gpgv(
        trusted_keyring=trusted_keyring,
        signature_path=signature_path,
        artifact_path=artifact_path,
        runner=runner,
    )

    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    manifest_sha256 = sha256_file(manifest_path)
    report = {
        "ok": True,
        "status": status.status,
        "channel": status.channel,
        "current_version": status.current_version,
        "latest_version": status.latest_version,
        "security_version": status.security_version,
        "manifest_published_at": status.manifest_published_at,
        "manifest_expires_at": status.manifest_expires_at,
        "artifact_path": str(artifact_path),
        "artifact_sha256": artifact_sha256,
        "artifact_bytes": artifact_bytes,
        "signature_path": str(signature_path),
        "signature_sha256": signature_sha256,
        "signature_bytes": signature_bytes,
        "trusted_keyring": str(trusted_keyring),
        "manifest_path": str(manifest_path),
        "manifest_sha256": manifest_sha256,
        "verification": {"sha256": "pass", "gpgv": "pass"},
        "gpgv": gpgv,
        "install_ready": False,
        "operator_action": "Review the prepared artifact and create a rollback checkpoint before installing.",
    }
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report["report_path"] = str(report_path)
    return report


def _require_existing_file(value: Any, field_name: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise UpdatePrepareError(f"prepare report is missing {field_name}")
    path = Path(value)
    if not path.is_file():
        raise UpdatePrepareError(f"prepared update file does not exist: {field_name}")
    return path


def _validate_prepare_report(report: dict[str, Any]) -> tuple[Path, Path, Path]:
    if report.get("ok") is not True:
        raise UpdatePrepareError("prepare report is not ok")
    if report.get("install_ready") is not False:
        raise UpdatePrepareError("prepare report must not already be install-ready")
    verification = report.get("verification")
    if not isinstance(verification, dict) or verification.get("sha256") != "pass" or verification.get("gpgv") != "pass":
        raise UpdatePrepareError("prepare report verification did not pass")
    artifact_path = _require_existing_file(report.get("artifact_path"), "artifact_path")
    signature_path = _require_existing_file(report.get("signature_path"), "signature_path")
    manifest_path = _require_existing_file(report.get("manifest_path"), "manifest_path")
    expected_sha = report.get("artifact_sha256")
    if not isinstance(expected_sha, str) or sha256_file(artifact_path) != expected_sha:
        raise UpdatePrepareError("prepared update artifact SHA-256 no longer matches the prepare report")
    expected_signature_sha = report.get("signature_sha256")
    if not isinstance(expected_signature_sha, str) or sha256_file(signature_path) != expected_signature_sha:
        raise UpdatePrepareError("prepared update signature SHA-256 no longer matches the prepare report")
    expected_manifest_sha = report.get("manifest_sha256")
    if not isinstance(expected_manifest_sha, str) or sha256_file(manifest_path) != expected_manifest_sha:
        raise UpdatePrepareError("prepared update manifest SHA-256 no longer matches the prepare report")
    return artifact_path, signature_path, manifest_path


def _checkpoint_payload(checkpoint: Any) -> dict[str, Any]:
    if hasattr(checkpoint, "model_dump"):
        payload = checkpoint.model_dump(mode="json")
    elif isinstance(checkpoint, dict):
        payload = dict(checkpoint)
    else:
        raise UpdatePrepareError("rollback checkpoint payload is required")
    for field_name in ("checkpoint_id", "directory", "manifest_path", "observed_state_token"):
        if not payload.get(field_name):
            raise UpdatePrepareError(f"rollback checkpoint is missing {field_name}")
    return payload


def _install_plan_intent_sha256(plan: dict[str, Any]) -> str:
    payload = {field_name: plan.get(field_name) for field_name in INSTALL_PLAN_INTENT_FIELDS}
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _confirmation_token_sha256(*, confirmation_token: str, plan_intent_sha256: str) -> str:
    return hmac.new(
        confirmation_token.strip().encode("utf-8"),
        plan_intent_sha256.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _post_install_verification_contract(*, target_version: str) -> dict[str, Any]:
    return {
        "required": True,
        "expected_version": target_version,
        "checks": [
            "Confirm the installed HostMate package version matches expected_version.",
            "Run hostmate-doctor and require an ok status before clearing the rollback checkpoint.",
            "Keep the rollback checkpoint until the upgraded service has been verified healthy.",
        ],
        "rollback_checkpoint_retention": "required_until_verified",
    }


def create_hostmate_update_install_plan(
    *,
    prepare_report_path: Path,
    output_dir: Path,
    rollback_checkpoint: Any,
    token_ttl_seconds: int = DEFAULT_INSTALL_PLAN_TOKEN_TTL_SECONDS,
    now: datetime | None = None,
) -> dict[str, Any]:
    if token_ttl_seconds < 60 or token_ttl_seconds > 3600:
        raise UpdatePrepareError("install confirmation token TTL must be between 60 and 3600 seconds")
    prepare_report = _load_json_object(prepare_report_path, "prepare report")
    artifact_path, signature_path, manifest_path = _validate_prepare_report(prepare_report)
    checkpoint = _checkpoint_payload(rollback_checkpoint)
    version = prepare_report.get("security_version") or prepare_report.get("latest_version")
    if not isinstance(version, str) or not version.strip():
        raise UpdatePrepareError("prepare report is missing target version")

    created_at = now or datetime.now(timezone.utc)
    expires_at = created_at + timedelta(seconds=token_ttl_seconds)
    confirmation_token = secrets.token_urlsafe(32)
    confirmation_phrase = f"INSTALL HOSTMATE UPDATE {version}"
    output_dir.mkdir(parents=True, exist_ok=True)
    plan_path = output_dir / "hostmate-update-install-plan.json"
    plan = {
        "ok": True,
        "status": "install_confirmation_required",
        "created_at": created_at.isoformat(),
        "expires_at": expires_at.isoformat(),
        "token_ttl_seconds": token_ttl_seconds,
        "confirmation_phrase": confirmation_phrase,
        "install_ready": False,
        "operator_action": "Type the confirmation phrase and provide the one-time token to a future install command.",
        "prepare_report_path": str(prepare_report_path),
        "artifact_path": str(artifact_path),
        "artifact_sha256": prepare_report["artifact_sha256"],
        "signature_path": str(signature_path),
        "signature_sha256": prepare_report["signature_sha256"],
        "manifest_path": str(manifest_path),
        "manifest_sha256": prepare_report["manifest_sha256"],
        "target_version": version,
        "rollback_checkpoint": checkpoint,
        "blocked_until": ["confirmation_token", "confirmation_phrase", "operator_install_command"],
    }
    plan_intent_sha256 = _install_plan_intent_sha256(plan)
    plan["plan_intent_sha256"] = plan_intent_sha256
    plan["confirmation_token_sha256"] = _confirmation_token_sha256(
        confirmation_token=confirmation_token,
        plan_intent_sha256=plan_intent_sha256,
    )
    plan_path.write_text(json.dumps(plan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    response = dict(plan)
    response["plan_path"] = str(plan_path)
    response["confirmation_token"] = confirmation_token
    return response


def redact_install_plan_response(payload: dict[str, Any]) -> dict[str, Any]:
    redacted = dict(payload)
    redacted.pop("confirmation_token", None)
    return redacted


def _parse_iso_datetime(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise UpdatePrepareError(f"install plan is missing {field_name}")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise UpdatePrepareError(f"install plan has invalid {field_name}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _validate_install_plan_confirmation(
    *,
    plan: dict[str, Any],
    confirmation_token: str,
    confirmation_phrase: str,
    observed_state_token: str,
    now: datetime | None = None,
) -> tuple[Path, str]:
    if plan.get("ok") is not True or plan.get("status") != "install_confirmation_required":
        raise UpdatePrepareError("install plan is not awaiting confirmation")
    expires_at = _parse_iso_datetime(plan.get("expires_at"), "expires_at")
    current_time = now or datetime.now(timezone.utc)
    if current_time > expires_at:
        raise UpdatePrepareError("install confirmation token has expired")
    plan_intent_sha256 = str(plan.get("plan_intent_sha256", "")).strip()
    if not plan_intent_sha256 or not hmac.compare_digest(_install_plan_intent_sha256(plan), plan_intent_sha256):
        raise UpdatePrepareError("install plan intent no longer matches its confirmation token binding")
    expected_phrase = str(plan.get("confirmation_phrase", ""))
    if confirmation_phrase.strip() != expected_phrase:
        raise UpdatePrepareError("install confirmation phrase does not match the plan")
    expected_token_hash = str(plan.get("confirmation_token_sha256", ""))
    supplied_token_hash = _confirmation_token_sha256(
        confirmation_token=confirmation_token,
        plan_intent_sha256=plan_intent_sha256,
    )
    if not expected_token_hash or not hmac.compare_digest(supplied_token_hash, expected_token_hash):
        raise UpdatePrepareError("install confirmation token does not match the plan")
    checkpoint = plan.get("rollback_checkpoint")
    if not isinstance(checkpoint, dict):
        raise UpdatePrepareError("install plan is missing rollback checkpoint")
    expected_state_token = str(checkpoint.get("observed_state_token", "")).strip()
    if not expected_state_token:
        raise UpdatePrepareError("rollback checkpoint is missing observed_state_token")
    if observed_state_token.strip() != expected_state_token:
        raise UpdatePrepareError("observed state token no longer matches the rollback checkpoint")
    artifact_path = _require_existing_file(plan.get("artifact_path"), "artifact_path")
    expected_sha = str(plan.get("artifact_sha256", "")).strip()
    if not expected_sha or sha256_file(artifact_path) != expected_sha:
        raise UpdatePrepareError("prepared update artifact SHA-256 no longer matches the install plan")
    signature_path = _require_existing_file(plan.get("signature_path"), "signature_path")
    expected_signature_sha = str(plan.get("signature_sha256", "")).strip()
    if not expected_signature_sha or sha256_file(signature_path) != expected_signature_sha:
        raise UpdatePrepareError("prepared update signature SHA-256 no longer matches the install plan")
    manifest_path = _require_existing_file(plan.get("manifest_path"), "manifest_path")
    expected_manifest_sha = str(plan.get("manifest_sha256", "")).strip()
    if not expected_manifest_sha or sha256_file(manifest_path) != expected_manifest_sha:
        raise UpdatePrepareError("prepared update manifest SHA-256 no longer matches the install plan")
    target_version = str(plan.get("target_version", "")).strip()
    if not target_version:
        raise UpdatePrepareError("install plan is missing target_version")
    return artifact_path, target_version


def execute_hostmate_update_install_plan(
    *,
    plan_path: Path,
    confirmation_token: str,
    confirmation_phrase: str,
    observed_state_token: str,
    execute: bool = False,
    runner=subprocess.run,
    now: datetime | None = None,
) -> dict[str, Any]:
    plan = _load_json_object(plan_path, "install plan")
    artifact_path, target_version = _validate_install_plan_confirmation(
        plan=plan,
        confirmation_token=confirmation_token,
        confirmation_phrase=confirmation_phrase,
        observed_state_token=observed_state_token,
        now=now,
    )
    command = ["dpkg", "-i", str(artifact_path)]
    response: dict[str, Any] = {
        "ok": True,
        "status": "install_validated" if not execute else "install_verification_required",
        "target_version": target_version,
        "plan_path": str(plan_path),
        "artifact_path": str(artifact_path),
        "artifact_sha256": plan["artifact_sha256"],
        "signature_path": plan.get("signature_path"),
        "signature_sha256": plan.get("signature_sha256"),
        "manifest_path": plan.get("manifest_path"),
        "manifest_sha256": plan.get("manifest_sha256"),
        "rollback_checkpoint": plan["rollback_checkpoint"],
        "command": command,
        "install_executed": False,
        "verification_required": bool(execute),
        "operator_action": "Run again with --execute only during a controlled maintenance window."
        if not execute
        else "Verify the installed HostMate version, run hostmate-doctor, and keep the rollback checkpoint until healthy.",
    }
    if not execute:
        return response
    try:
        result = runner(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=300)
    except FileNotFoundError as exc:
        raise UpdatePrepareError("dpkg is not available for HostMate update installation") from exc
    except subprocess.TimeoutExpired as exc:
        raise UpdatePrepareError("HostMate update installation timed out") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "dpkg failed").strip().splitlines()[0]
        raise UpdatePrepareError(f"HostMate update installation failed: {detail}")
    response["install_executed"] = True
    response["post_install_verification"] = _post_install_verification_contract(target_version=target_version)
    response["dpkg"] = {
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }
    return response


def redact_install_execution_response(payload: dict[str, Any]) -> dict[str, Any]:
    redacted = dict(payload)
    redacted.pop("confirmation_token", None)
    return redacted


def load_install_plan_verification_target(plan_path: Path) -> tuple[str, dict[str, Any]]:
    plan = _load_json_object(plan_path, "install plan")
    target_version = str(plan.get("target_version", "")).strip()
    if not target_version:
        raise UpdatePrepareError("install plan is missing target_version")
    checkpoint = plan.get("rollback_checkpoint")
    if not isinstance(checkpoint, dict):
        raise UpdatePrepareError("install plan is missing rollback checkpoint")
    return target_version, checkpoint


def verify_hostmate_update_install(
    *,
    expected_version: str,
    rollback_checkpoint: dict[str, Any] | None = None,
    installed_version: str | None = None,
    doctor_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    expected = expected_version.strip()
    if not expected:
        raise UpdatePrepareError("expected HostMate version is required")
    resolved_installed = installed_version or current_hostmate_version()
    resolved_doctor = doctor_report or run_doctor_checks()
    doctor_status = str(resolved_doctor.get("status", "unknown"))
    version_status = "pass" if resolved_installed == expected else "fail"
    doctor_check_status = "pass" if doctor_status == "pass" else "fail" if doctor_status == "fail" else "review"
    status = "verified"
    if version_status == "fail" or doctor_check_status == "fail":
        status = "verification_failed"
    elif doctor_check_status == "review":
        status = "verification_review"
    checkpoint_payload = dict(rollback_checkpoint or {})
    return {
        "ok": status == "verified",
        "status": status,
        "expected_version": expected,
        "installed_version": resolved_installed,
        "version_check": {
            "status": version_status,
            "expected": expected,
            "observed": resolved_installed,
        },
        "doctor_check": {
            "status": doctor_check_status,
            "doctor_status": doctor_status,
            "failed_count": resolved_doctor.get("failed_count", 0),
            "review_count": resolved_doctor.get("review_count", 0),
        },
        "rollback_checkpoint": checkpoint_payload,
        "rollback_checkpoint_retention": "eligible_for_release_after_operator_review"
        if status == "verified"
        else "required_until_verified",
        "operator_action": "Review the rollback checkpoint, then release it only if no post-upgrade issues remain."
        if status == "verified"
        else "Keep the rollback checkpoint and fix version or doctor findings before accepting the update.",
        "doctor": resolved_doctor,
    }
