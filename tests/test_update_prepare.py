from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from types import SimpleNamespace
from pathlib import Path

from hostmate import update_prepare as update_prepare_module
from hostmate.update_prepare import (
    UpdatePrepareError,
    create_hostmate_update_install_plan,
    execute_hostmate_update_install_plan,
    load_install_plan_verification_target,
    prepare_hostmate_update,
    redact_install_plan_response,
    sha256_file,
    verify_hostmate_update_install,
)


ARTIFACT_BYTES = b"hostmate deb bytes"
SIGNATURE_BYTES = b"detached signature"
ARTIFACT_SHA256 = hashlib.sha256(ARTIFACT_BYTES).hexdigest()
FRESH_NOW = datetime(2026, 5, 15, 12, 0, tzinfo=timezone.utc)


def update_manifest(**overrides):
    manifest = {
        "channel": "stable",
        "latest_version": "0.1.0-91",
        "download_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb",
        "artifact_sha256": ARTIFACT_SHA256,
        "signature_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb.sig",
        "published_at": "2026-05-15T00:00:00Z",
        "expires_at": "2026-05-22T00:00:00Z",
    }
    manifest.update(overrides)
    return manifest


class FakeResponse:
    def __init__(self, body: bytes) -> None:
        self.body = body
        self.offset = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def read(self, size: int) -> bytes:
        chunk = self.body[self.offset : self.offset + size]
        self.offset += len(chunk)
        return chunk


def fake_urlopen(url: str, timeout: int):
    if url.endswith(".sig"):
        return FakeResponse(SIGNATURE_BYTES)
    return FakeResponse(ARTIFACT_BYTES)


def fake_gpgv(command, stdout, stderr, text, timeout):
    return SimpleNamespace(returncode=0, stdout="signature ok\n", stderr="")


def test_prepare_hostmate_update_downloads_hashes_and_verifies_signature(
    tmp_path: Path,
    monkeypatch,
) -> None:
    keyring = tmp_path / "trusted.gpg"
    keyring.write_bytes(b"keyring")
    monkeypatch.setattr(update_prepare_module, "urlopen", fake_urlopen)

    report = prepare_hostmate_update(
        manifest=update_manifest(),
        output_dir=tmp_path / "prepared",
        trusted_keyring=keyring,
        current_version="0.1.0-90",
        runner=fake_gpgv,
        now=FRESH_NOW,
    )

    artifact_path = Path(report["artifact_path"])
    signature_path = Path(report["signature_path"])
    manifest_path = Path(report["manifest_path"])
    assert report["ok"] is True
    assert report["verification"] == {"sha256": "pass", "gpgv": "pass"}
    assert report["artifact_sha256"] == ARTIFACT_SHA256
    assert report["signature_sha256"] == sha256_file(signature_path)
    assert report["manifest_sha256"] == sha256_file(manifest_path)
    assert report["install_ready"] is False
    assert artifact_path.read_bytes() == ARTIFACT_BYTES
    assert signature_path.read_bytes() == SIGNATURE_BYTES
    assert Path(report["report_path"]).exists()


def test_prepare_hostmate_update_rejects_missing_keyring(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(update_prepare_module, "urlopen", fake_urlopen)

    try:
        prepare_hostmate_update(
            manifest=update_manifest(),
            output_dir=tmp_path / "prepared",
            trusted_keyring=tmp_path / "missing.gpg",
            current_version="0.1.0-90",
            runner=fake_gpgv,
            now=FRESH_NOW,
        )
    except UpdatePrepareError as exc:
        assert "trusted keyring is required" in str(exc)
    else:
        raise AssertionError("missing trusted keyring should be rejected")


def test_prepare_hostmate_update_rejects_sha256_mismatch(tmp_path: Path, monkeypatch) -> None:
    keyring = tmp_path / "trusted.gpg"
    keyring.write_bytes(b"keyring")
    monkeypatch.setattr(update_prepare_module, "urlopen", fake_urlopen)

    try:
        prepare_hostmate_update(
            manifest=update_manifest(artifact_sha256="b" * 64),
            output_dir=tmp_path / "prepared",
            trusted_keyring=keyring,
            current_version="0.1.0-90",
            runner=fake_gpgv,
            now=FRESH_NOW,
        )
    except UpdatePrepareError as exc:
        assert "SHA-256 does not match" in str(exc)
    else:
        raise AssertionError("SHA-256 mismatch should be rejected")


def test_prepare_hostmate_update_rejects_gpgv_failure(tmp_path: Path, monkeypatch) -> None:
    keyring = tmp_path / "trusted.gpg"
    keyring.write_bytes(b"keyring")
    monkeypatch.setattr(update_prepare_module, "urlopen", fake_urlopen)

    def fail_gpgv(command, stdout, stderr, text, timeout):
        return SimpleNamespace(returncode=1, stdout="", stderr="bad signature\n")

    try:
        prepare_hostmate_update(
            manifest=update_manifest(),
            output_dir=tmp_path / "prepared",
            trusted_keyring=keyring,
            current_version="0.1.0-90",
            runner=fail_gpgv,
            now=FRESH_NOW,
        )
    except UpdatePrepareError as exc:
        assert "bad signature" in str(exc)
    else:
        raise AssertionError("gpgv failure should be rejected")


def test_create_install_plan_requires_checkpoint_and_returns_token_once(tmp_path: Path, monkeypatch) -> None:
    keyring = tmp_path / "trusted.gpg"
    keyring.write_bytes(b"keyring")
    monkeypatch.setattr(update_prepare_module, "urlopen", fake_urlopen)
    prepare_report = prepare_hostmate_update(
        manifest=update_manifest(),
        output_dir=tmp_path / "prepared",
        trusted_keyring=keyring,
        current_version="0.1.0-90",
        runner=fake_gpgv,
        now=FRESH_NOW,
    )
    checkpoint = {
        "checkpoint_id": "cp-1",
        "directory": str(tmp_path / "checkpoint"),
        "manifest_path": str(tmp_path / "checkpoint" / "manifest.json"),
        "observed_state_token": "tok-1",
    }

    plan = create_hostmate_update_install_plan(
        prepare_report_path=Path(prepare_report["report_path"]),
        output_dir=tmp_path / "plan",
        rollback_checkpoint=checkpoint,
        token_ttl_seconds=600,
    )

    plan_path = Path(plan["plan_path"])
    saved_plan = plan_path.read_text(encoding="utf-8")
    assert plan["status"] == "install_confirmation_required"
    assert plan["install_ready"] is False
    assert plan["confirmation_token"]
    assert plan["confirmation_phrase"] == "INSTALL HOSTMATE UPDATE 0.1.0-91"
    assert plan["rollback_checkpoint"]["checkpoint_id"] == "cp-1"
    assert plan["manifest_path"] == prepare_report["manifest_path"]
    assert plan["manifest_sha256"] == prepare_report["manifest_sha256"]
    assert plan["signature_path"] == prepare_report["signature_path"]
    assert plan["signature_sha256"] == prepare_report["signature_sha256"]
    assert plan["plan_intent_sha256"]
    assert "confirmation_token_sha256" in saved_plan
    assert "plan_intent_sha256" in saved_plan
    assert plan["confirmation_token"] not in saved_plan


def test_create_install_plan_rejects_tampered_prepare_manifest(tmp_path: Path, monkeypatch) -> None:
    keyring = tmp_path / "trusted.gpg"
    keyring.write_bytes(b"keyring")
    monkeypatch.setattr(update_prepare_module, "urlopen", fake_urlopen)
    prepare_report = prepare_hostmate_update(
        manifest=update_manifest(),
        output_dir=tmp_path / "prepared",
        trusted_keyring=keyring,
        current_version="0.1.0-90",
        runner=fake_gpgv,
        now=FRESH_NOW,
    )
    Path(prepare_report["manifest_path"]).write_text('{"channel":"stable","latest_version":"9.9.9"}\n', encoding="utf-8")

    try:
        create_hostmate_update_install_plan(
            prepare_report_path=Path(prepare_report["report_path"]),
            output_dir=tmp_path / "plan",
            rollback_checkpoint={
                "checkpoint_id": "cp-1",
                "directory": str(tmp_path / "checkpoint"),
                "manifest_path": str(tmp_path / "checkpoint" / "manifest.json"),
                "observed_state_token": "tok-1",
            },
            token_ttl_seconds=600,
        )
    except UpdatePrepareError as exc:
        assert "manifest SHA-256" in str(exc)
    else:
        raise AssertionError("tampered prepared manifest should be rejected")


def test_install_plan_redaction_removes_confirmation_token(tmp_path: Path) -> None:
    payload = {"ok": True, "confirmation_token": "secret-token", "confirmation_token_sha256": "a" * 64}

    redacted = redact_install_plan_response(payload)

    assert "confirmation_token" not in redacted
    assert redacted["confirmation_token_sha256"] == "a" * 64


def test_create_install_plan_rejects_unverified_prepare_report(tmp_path: Path) -> None:
    prepare_report = tmp_path / "prepare.json"
    prepare_report.write_text('{"ok": true, "install_ready": false, "verification": {"sha256": "pass"}}\n', encoding="utf-8")

    try:
        create_hostmate_update_install_plan(
            prepare_report_path=prepare_report,
            output_dir=tmp_path / "plan",
            rollback_checkpoint={
                "checkpoint_id": "cp-1",
                "directory": "cp",
                "manifest_path": "cp/manifest.json",
                "observed_state_token": "tok-1",
            },
        )
    except UpdatePrepareError as exc:
        assert "verification did not pass" in str(exc)
    else:
        raise AssertionError("unverified prepare report should be rejected")


def create_install_plan_fixture(tmp_path: Path, monkeypatch):
    keyring = tmp_path / "trusted.gpg"
    keyring.write_bytes(b"keyring")
    monkeypatch.setattr(update_prepare_module, "urlopen", fake_urlopen)
    prepare_report = prepare_hostmate_update(
        manifest=update_manifest(),
        output_dir=tmp_path / "prepared",
        trusted_keyring=keyring,
        current_version="0.1.0-90",
        runner=fake_gpgv,
        now=FRESH_NOW,
    )
    return create_hostmate_update_install_plan(
        prepare_report_path=Path(prepare_report["report_path"]),
        output_dir=tmp_path / "plan",
        rollback_checkpoint={
            "checkpoint_id": "cp-1",
            "directory": str(tmp_path / "checkpoint"),
            "manifest_path": str(tmp_path / "checkpoint" / "manifest.json"),
            "observed_state_token": "tok-1",
        },
        token_ttl_seconds=600,
    )


def test_execute_install_plan_validates_without_running_dpkg(tmp_path: Path, monkeypatch) -> None:
    plan = create_install_plan_fixture(tmp_path, monkeypatch)

    result = execute_hostmate_update_install_plan(
        plan_path=Path(plan["plan_path"]),
        confirmation_token=plan["confirmation_token"],
        confirmation_phrase=plan["confirmation_phrase"],
        observed_state_token="tok-1",
    )

    assert result["status"] == "install_validated"
    assert result["install_executed"] is False
    assert result["verification_required"] is False
    assert result["command"][0] == "dpkg"


def test_execute_install_plan_rejects_stale_observed_state(tmp_path: Path, monkeypatch) -> None:
    plan = create_install_plan_fixture(tmp_path, monkeypatch)

    try:
        execute_hostmate_update_install_plan(
            plan_path=Path(plan["plan_path"]),
            confirmation_token=plan["confirmation_token"],
            confirmation_phrase=plan["confirmation_phrase"],
            observed_state_token="tok-2",
        )
    except UpdatePrepareError as exc:
        assert "observed state token" in str(exc)
    else:
        raise AssertionError("stale observed state should be rejected")


def test_execute_install_plan_rejects_tampered_plan_intent(tmp_path: Path, monkeypatch) -> None:
    plan = create_install_plan_fixture(tmp_path, monkeypatch)
    plan_path = Path(plan["plan_path"])
    saved_plan = json.loads(plan_path.read_text(encoding="utf-8"))
    saved_plan["artifact_sha256"] = "b" * 64
    plan_path.write_text(json.dumps(saved_plan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    try:
        execute_hostmate_update_install_plan(
            plan_path=plan_path,
            confirmation_token=plan["confirmation_token"],
            confirmation_phrase=plan["confirmation_phrase"],
            observed_state_token="tok-1",
        )
    except UpdatePrepareError as exc:
        assert "plan intent" in str(exc)
    else:
        raise AssertionError("tampered install plan intent should be rejected")


def test_execute_install_plan_rejects_tampered_prepared_signature(tmp_path: Path, monkeypatch) -> None:
    plan = create_install_plan_fixture(tmp_path, monkeypatch)
    Path(plan["signature_path"]).write_bytes(b"tampered signature")

    try:
        execute_hostmate_update_install_plan(
            plan_path=Path(plan["plan_path"]),
            confirmation_token=plan["confirmation_token"],
            confirmation_phrase=plan["confirmation_phrase"],
            observed_state_token="tok-1",
        )
    except UpdatePrepareError as exc:
        assert "signature SHA-256" in str(exc)
    else:
        raise AssertionError("tampered prepared signature should be rejected")


def test_execute_install_plan_runs_dpkg_only_when_execute_is_set(tmp_path: Path, monkeypatch) -> None:
    plan = create_install_plan_fixture(tmp_path, monkeypatch)
    calls: list[list[str]] = []

    def fake_runner(command, stdout, stderr, text, timeout):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout="installed\n", stderr="")

    result = execute_hostmate_update_install_plan(
        plan_path=Path(plan["plan_path"]),
        confirmation_token=plan["confirmation_token"],
        confirmation_phrase=plan["confirmation_phrase"],
        observed_state_token="tok-1",
        execute=True,
        runner=fake_runner,
    )

    assert result["status"] == "install_verification_required"
    assert result["install_executed"] is True
    assert result["verification_required"] is True
    assert result["post_install_verification"]["expected_version"] == "0.1.0-91"
    assert result["post_install_verification"]["rollback_checkpoint_retention"] == "required_until_verified"
    assert any("hostmate-doctor" in check for check in result["post_install_verification"]["checks"])
    assert calls == [result["command"]]


def test_load_install_plan_verification_target_reads_version_and_checkpoint(tmp_path: Path, monkeypatch) -> None:
    plan = create_install_plan_fixture(tmp_path, monkeypatch)

    target_version, checkpoint = load_install_plan_verification_target(Path(plan["plan_path"]))

    assert target_version == "0.1.0-91"
    assert checkpoint["checkpoint_id"] == "cp-1"


def test_verify_hostmate_update_install_accepts_matching_version_and_doctor_pass() -> None:
    report = verify_hostmate_update_install(
        expected_version="0.1.0-91",
        installed_version="0.1.0-91",
        doctor_report={"status": "pass", "failed_count": 0, "review_count": 0},
        rollback_checkpoint={"checkpoint_id": "cp-1"},
    )

    assert report["ok"] is True
    assert report["status"] == "verified"
    assert report["rollback_checkpoint_retention"] == "eligible_for_release_after_operator_review"


def test_verify_hostmate_update_install_rejects_version_mismatch() -> None:
    report = verify_hostmate_update_install(
        expected_version="0.1.0-91",
        installed_version="0.1.0-90",
        doctor_report={"status": "pass", "failed_count": 0, "review_count": 0},
    )

    assert report["ok"] is False
    assert report["status"] == "verification_failed"
    assert report["version_check"]["status"] == "fail"


def test_verify_hostmate_update_install_reviews_doctor_review_status() -> None:
    report = verify_hostmate_update_install(
        expected_version="0.1.0-91",
        installed_version="0.1.0-91",
        doctor_report={"status": "review", "failed_count": 0, "review_count": 1},
    )

    assert report["ok"] is False
    assert report["status"] == "verification_review"
    assert report["doctor_check"]["status"] == "review"
