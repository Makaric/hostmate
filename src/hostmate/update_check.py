from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import re
from importlib import metadata
from pathlib import Path
from typing import Any
from urllib.request import urlopen

from . import __version__
from .models import HostMateUpdateStatus
from .update_sources import (
    DEFAULT_UPDATE_CHANNEL,
    MAX_UPDATE_MANIFEST_BYTES,
    normalize_sha256,
    normalize_update_channel,
    validate_update_manifest_url,
)
UPDATE_STATUS_SOURCE_UNCONFIGURED = "source_unconfigured"
UPDATE_STATUS_CURRENT = "current"
UPDATE_STATUS_UPDATE_AVAILABLE = "update_available"
UPDATE_STATUS_SECURITY_UPDATE_AVAILABLE = "security_update_available"
UPDATE_STATUS_BLOCKED = "blocked"
UPDATE_STATUS_MANUAL_REQUIRED = "manual_required"
UPDATE_STATUS_SOURCE_INVALID = "source_invalid"

_VERSION_TOKEN_RE = re.compile(r"\d+|[A-Za-z]+")
OFFICIAL_UPDATE_SOURCE_KINDS = {"official-url"}
MAX_OFFICIAL_MANIFEST_VALIDITY = timedelta(days=14)
OFFICIAL_MANIFEST_CLOCK_SKEW = timedelta(minutes=10)


def current_hostmate_version() -> str:
    try:
        return metadata.version("hostmate")
    except metadata.PackageNotFoundError:
        return __version__


def load_update_manifest(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read update manifest: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"update manifest is not valid JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise ValueError("update manifest must be a JSON object")
    return data


def load_update_manifest_url(url: str) -> dict[str, Any]:
    validated_url = validate_update_manifest_url(url)
    try:
        with urlopen(validated_url, timeout=15) as response:
            raw_bytes = response.read(MAX_UPDATE_MANIFEST_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"cannot read update manifest URL: {exc}") from exc
    if len(raw_bytes) > MAX_UPDATE_MANIFEST_BYTES:
        raise ValueError("update manifest URL response is too large")
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ValueError("update manifest URL response is not UTF-8") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"update manifest URL response is not valid JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise ValueError("update manifest URL response must be a JSON object")
    return data


def _version_tokens(value: str) -> list[tuple[int, int | str]]:
    tokens: list[tuple[int, int | str]] = []
    for token in _VERSION_TOKEN_RE.findall(value):
        if token.isdecimal():
            tokens.append((0, int(token)))
        else:
            tokens.append((1, token.lower()))
    return tokens


def _version_newer(candidate: str | None, current: str) -> bool:
    if not candidate:
        return False
    return _version_tokens(candidate) > _version_tokens(current)


def _manifest_text(manifest: dict[str, Any], key: str) -> str | None:
    value = manifest.get(key)
    return value.strip() if isinstance(value, str) and value.strip() else None


def _manifest_url(manifest: dict[str, Any], key: str) -> str | None:
    value = _manifest_text(manifest, key)
    return validate_update_manifest_url(value, key) if value is not None else None


def _manifest_sha256(manifest: dict[str, Any], key: str) -> str | None:
    value = _manifest_text(manifest, key)
    return normalize_sha256(value, key) if value is not None else None


def _manifest_datetime(manifest: dict[str, Any], key: str) -> datetime | None:
    value = _manifest_text(manifest, key)
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{key} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{key} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _official_source_requires_freshness(*, source_kind: str, source_trusted: bool) -> bool:
    return source_trusted and source_kind in OFFICIAL_UPDATE_SOURCE_KINDS


def _manifest_freshness(
    manifest: dict[str, Any],
    *,
    source_kind: str,
    source_trusted: bool,
    now: datetime | None,
) -> tuple[str | None, str | None]:
    if not _official_source_requires_freshness(source_kind=source_kind, source_trusted=source_trusted):
        return None, None

    published_at = _manifest_datetime(manifest, "published_at")
    expires_at = _manifest_datetime(manifest, "expires_at")
    if published_at is None or expires_at is None:
        raise ValueError("Official update manifest must include published_at and expires_at.")
    if expires_at <= published_at:
        raise ValueError("Official update manifest expires_at must be later than published_at.")
    if expires_at - published_at > MAX_OFFICIAL_MANIFEST_VALIDITY:
        raise ValueError("Official update manifest validity window must not exceed 14 days.")

    current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if published_at - OFFICIAL_MANIFEST_CLOCK_SKEW > current_time:
        raise ValueError("Official update manifest published_at is in the future.")
    if expires_at + OFFICIAL_MANIFEST_CLOCK_SKEW < current_time:
        raise ValueError("Official update manifest has expired.")
    return published_at.isoformat(), expires_at.isoformat()


def _verification_ready(download_url: str | None, signature_url: str | None, artifact_sha256: str | None) -> bool:
    return bool(download_url and signature_url and artifact_sha256)


def _missing_verification_notes(
    *,
    download_url: str | None,
    signature_url: str | None,
    artifact_sha256: str | None,
) -> list[str]:
    missing: list[str] = []
    if not download_url:
        missing.append("download_url is required for verified update preparation.")
    if not artifact_sha256:
        missing.append("artifact_sha256 is required for verified update preparation.")
    if not signature_url:
        missing.append("signature_url is required for verified update preparation.")
    return missing


def _update_status_payload(
    *,
    status: str,
    channel: str,
    current_version: str,
    latest_version: str | None,
    security_version: str | None,
    release_notes_url: str | None,
    download_url: str | None,
    signature_url: str | None,
    artifact_sha256: str | None,
    source_kind: str,
    source_trusted: bool,
    operator_action: str,
    message: str,
    manifest_published_at: str | None = None,
    manifest_expires_at: str | None = None,
    ok: bool = True,
    notes: list[str] | None = None,
) -> HostMateUpdateStatus:
    verification_ready = _verification_ready(download_url, signature_url, artifact_sha256)
    return HostMateUpdateStatus(
        ok=ok,
        status=status,
        channel=channel,
        current_version=current_version,
        latest_version=latest_version,
        security_version=security_version,
        release_notes_url=release_notes_url,
        download_url=download_url,
        signature_url=signature_url,
        artifact_sha256=artifact_sha256,
        manifest_published_at=manifest_published_at,
        manifest_expires_at=manifest_expires_at,
        verification_ready=verification_ready,
        source_kind=source_kind,
        source_trusted=source_trusted,
        operator_action=operator_action,
        message=message,
        notes=notes or [],
    )


def hostmate_update_status(
    *,
    current_version: str | None = None,
    channel: str = DEFAULT_UPDATE_CHANNEL,
    manifest: dict[str, Any] | None = None,
    source_kind: str = "none",
    source_trusted: bool = False,
    now: datetime | None = None,
) -> HostMateUpdateStatus:
    resolved_current = current_version or current_hostmate_version()
    if manifest is None:
        return HostMateUpdateStatus(
            status=UPDATE_STATUS_SOURCE_UNCONFIGURED,
            channel=channel,
            current_version=resolved_current,
            source_kind=source_kind,
            source_trusted=source_trusted,
            operator_action="configure_update_source",
            message="No official HostMate update manifest source is configured.",
            notes=[
                "This check is read-only.",
                "HostMate will not download or install engine updates without operator approval.",
            ],
        )

    try:
        manifest_channel = normalize_update_channel(_manifest_text(manifest, "channel") or channel, "channel")
        latest_version = _manifest_text(manifest, "latest_version")
        security_version = _manifest_text(manifest, "security_version")
        blocked_reason = _manifest_text(manifest, "blocked_reason")
        release_notes_url = _manifest_url(manifest, "release_notes_url")
        download_url = _manifest_url(manifest, "download_url")
        signature_url = _manifest_url(manifest, "signature_url")
        artifact_sha256 = _manifest_sha256(manifest, "artifact_sha256")
        manifest_published_at, manifest_expires_at = _manifest_freshness(
            manifest,
            source_kind=source_kind,
            source_trusted=source_trusted,
            now=now,
        )
    except ValueError as exc:
        return HostMateUpdateStatus(
            ok=False,
            status=UPDATE_STATUS_SOURCE_INVALID,
            channel=channel,
            current_version=resolved_current,
            source_kind=source_kind,
            source_trusted=source_trusted,
            operator_action="fix_update_source",
            message=str(exc),
        )
    requires_manual_review = bool(manifest.get("requires_manual_review"))
    freshness = {
        "manifest_published_at": manifest_published_at,
        "manifest_expires_at": manifest_expires_at,
    }

    if not latest_version and not security_version and not blocked_reason:
        return HostMateUpdateStatus(
            ok=False,
            status=UPDATE_STATUS_SOURCE_INVALID,
            channel=manifest_channel,
            current_version=resolved_current,
            source_kind=source_kind,
            source_trusted=source_trusted,
            operator_action="fix_update_source",
            message="Update manifest is missing latest_version, security_version, or blocked_reason.",
            **freshness,
        )

    if blocked_reason:
        return _update_status_payload(
            status=UPDATE_STATUS_BLOCKED,
            channel=manifest_channel,
            current_version=resolved_current,
            latest_version=latest_version,
            security_version=security_version,
            release_notes_url=release_notes_url,
            download_url=download_url,
            signature_url=signature_url,
            artifact_sha256=artifact_sha256,
            **freshness,
            source_kind=source_kind,
            source_trusted=source_trusted,
            operator_action="manual_review",
            message=blocked_reason,
        )

    if _version_newer(security_version, resolved_current) and not _verification_ready(
        download_url,
        signature_url,
        artifact_sha256,
    ):
        return _update_status_payload(
            status=UPDATE_STATUS_MANUAL_REQUIRED,
            channel=manifest_channel,
            current_version=resolved_current,
            latest_version=latest_version,
            security_version=security_version,
            release_notes_url=release_notes_url,
            download_url=download_url,
            signature_url=signature_url,
            artifact_sha256=artifact_sha256,
            **freshness,
            source_kind=source_kind,
            source_trusted=source_trusted,
            operator_action="fix_update_source",
            message=f"HostMate security update {security_version} is reported, but verification metadata is incomplete.",
            notes=_missing_verification_notes(
                download_url=download_url,
                signature_url=signature_url,
                artifact_sha256=artifact_sha256,
            ),
        )

    if _version_newer(security_version, resolved_current):
        return _update_status_payload(
            status=UPDATE_STATUS_SECURITY_UPDATE_AVAILABLE,
            channel=manifest_channel,
            current_version=resolved_current,
            latest_version=latest_version,
            security_version=security_version,
            release_notes_url=release_notes_url,
            download_url=download_url,
            signature_url=signature_url,
            artifact_sha256=artifact_sha256,
            **freshness,
            source_kind=source_kind,
            source_trusted=source_trusted,
            operator_action="review_security_update",
            message=f"HostMate security update {security_version} is available.",
        )

    if requires_manual_review:
        return _update_status_payload(
            status=UPDATE_STATUS_MANUAL_REQUIRED,
            channel=manifest_channel,
            current_version=resolved_current,
            latest_version=latest_version,
            security_version=security_version,
            release_notes_url=release_notes_url,
            download_url=download_url,
            signature_url=signature_url,
            artifact_sha256=artifact_sha256,
            **freshness,
            source_kind=source_kind,
            source_trusted=source_trusted,
            operator_action="manual_review",
            message="The update manifest requires operator review before HostMate can proceed.",
        )

    if _version_newer(latest_version, resolved_current) and not _verification_ready(
        download_url,
        signature_url,
        artifact_sha256,
    ):
        return _update_status_payload(
            status=UPDATE_STATUS_MANUAL_REQUIRED,
            channel=manifest_channel,
            current_version=resolved_current,
            latest_version=latest_version,
            security_version=security_version,
            release_notes_url=release_notes_url,
            download_url=download_url,
            signature_url=signature_url,
            artifact_sha256=artifact_sha256,
            **freshness,
            source_kind=source_kind,
            source_trusted=source_trusted,
            operator_action="fix_update_source",
            message=f"HostMate update {latest_version} is reported, but verification metadata is incomplete.",
            notes=_missing_verification_notes(
                download_url=download_url,
                signature_url=signature_url,
                artifact_sha256=artifact_sha256,
            ),
        )

    if _version_newer(latest_version, resolved_current):
        return _update_status_payload(
            status=UPDATE_STATUS_UPDATE_AVAILABLE,
            channel=manifest_channel,
            current_version=resolved_current,
            latest_version=latest_version,
            security_version=security_version,
            release_notes_url=release_notes_url,
            download_url=download_url,
            signature_url=signature_url,
            artifact_sha256=artifact_sha256,
            **freshness,
            source_kind=source_kind,
            source_trusted=source_trusted,
            operator_action="review_update",
            message=f"HostMate update {latest_version} is available.",
        )

    return _update_status_payload(
        status=UPDATE_STATUS_CURRENT,
        channel=manifest_channel,
        current_version=resolved_current,
        latest_version=latest_version,
        security_version=security_version,
        release_notes_url=release_notes_url,
        download_url=download_url,
        signature_url=signature_url,
        artifact_sha256=artifact_sha256,
        **freshness,
        source_kind=source_kind,
        source_trusted=source_trusted,
        operator_action="none",
        message="HostMate is current for the configured update channel.",
    )
