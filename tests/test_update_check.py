import json
from datetime import datetime, timezone
from pathlib import Path

from hostmate import update_check as update_check_module
from hostmate.update_check import hostmate_update_status, load_update_manifest, load_update_manifest_url, validate_update_manifest_url

SHA256 = "a" * 64
FRESH_PUBLISHED_AT = "2026-05-15T00:00:00Z"
FRESH_EXPIRES_AT = "2026-05-22T00:00:00Z"
FRESH_NOW = datetime(2026, 5, 15, 12, 0, tzinfo=timezone.utc)


def fresh_official_fields() -> dict[str, str]:
    return {"published_at": FRESH_PUBLISHED_AT, "expires_at": FRESH_EXPIRES_AT}


def test_update_status_without_manifest_prompts_configuration() -> None:
    report = hostmate_update_status(current_version="0.1.0-90")

    assert report.ok is True
    assert report.status == "source_unconfigured"
    assert report.operator_action == "configure_update_source"


def test_update_status_prioritizes_security_update() -> None:
    report = hostmate_update_status(
        current_version="0.1.0-90",
        manifest={
            "channel": "stable",
            "latest_version": "0.1.0-91",
            "security_version": "0.1.0-92",
            "download_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-92/hostmate.deb",
            "artifact_sha256": SHA256,
            "signature_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-92/hostmate.deb.sig",
        },
        source_kind="github-release",
        source_trusted=True,
    )

    assert report.status == "security_update_available"
    assert report.operator_action == "review_security_update"
    assert report.security_version == "0.1.0-92"
    assert report.artifact_sha256 == SHA256
    assert report.verification_ready is True
    assert report.source_trusted is True


def test_update_status_requires_verification_metadata_for_reported_update() -> None:
    report = hostmate_update_status(
        current_version="0.1.0-90",
        manifest={
            "channel": "stable",
            "latest_version": "0.1.0-91",
            "download_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb",
        },
        source_kind="github-release",
        source_trusted=True,
    )

    assert report.status == "manual_required"
    assert report.operator_action == "fix_update_source"
    assert report.verification_ready is False
    assert "artifact_sha256 is required" in " ".join(report.notes)
    assert "signature_url is required" in " ".join(report.notes)


def test_update_status_rejects_untrusted_artifact_url() -> None:
    report = hostmate_update_status(
        current_version="0.1.0-90",
        manifest={
            "channel": "stable",
            "latest_version": "0.1.0-91",
            "download_url": "https://example.com/hostmate.deb",
            "artifact_sha256": SHA256,
            "signature_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb.sig",
        },
        source_kind="github-release",
        source_trusted=True,
    )

    assert report.ok is False
    assert report.status == "source_invalid"
    assert "download_url host must be one of" in report.message


def test_update_status_requires_fresh_official_manifest_metadata() -> None:
    report = hostmate_update_status(
        current_version="0.1.0-90",
        manifest={
            "channel": "stable",
            "latest_version": "0.1.0-91",
            "download_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb",
            "artifact_sha256": SHA256,
            "signature_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb.sig",
        },
        source_kind="official-url",
        source_trusted=True,
        now=FRESH_NOW,
    )

    assert report.ok is False
    assert report.status == "source_invalid"
    assert "published_at and expires_at" in report.message


def test_update_status_rejects_expired_official_manifest() -> None:
    report = hostmate_update_status(
        current_version="0.1.0-90",
        manifest={
            "channel": "stable",
            "latest_version": "0.1.0-91",
            "download_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb",
            "artifact_sha256": SHA256,
            "signature_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb.sig",
            "published_at": "2026-05-01T00:00:00Z",
            "expires_at": "2026-05-02T00:00:00Z",
        },
        source_kind="official-url",
        source_trusted=True,
        now=FRESH_NOW,
    )

    assert report.ok is False
    assert report.status == "source_invalid"
    assert "expired" in report.message


def test_update_status_reports_freshness_for_official_manifest() -> None:
    report = hostmate_update_status(
        current_version="0.1.0-90",
        manifest={
            "channel": "stable",
            "latest_version": "0.1.0-91",
            "download_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb",
            "artifact_sha256": SHA256,
            "signature_url": "https://github.com/Makaric/hostmate/releases/download/0.1.0-91/hostmate.deb.sig",
            **fresh_official_fields(),
        },
        source_kind="official-url",
        source_trusted=True,
        now=FRESH_NOW,
    )

    assert report.status == "update_available"
    assert report.manifest_published_at == "2026-05-15T00:00:00+00:00"
    assert report.manifest_expires_at == "2026-05-22T00:00:00+00:00"


def test_update_status_reports_current_version() -> None:
    report = hostmate_update_status(
        current_version="0.1.0-90",
        manifest={"channel": "stable", "latest_version": "0.1.0-90", "artifact_sha256": SHA256},
        source_kind="github-release",
        source_trusted=True,
    )

    assert report.status == "current"
    assert report.operator_action == "none"


def test_load_update_manifest_rejects_non_object(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(["0.1.0-91"]), encoding="utf-8")

    try:
        load_update_manifest(manifest)
    except ValueError as exc:
        assert "JSON object" in str(exc)
    else:
        raise AssertionError("non-object update manifest should be rejected")


def test_validate_update_manifest_url_accepts_official_https_host() -> None:
    url = "https://raw.githubusercontent.com/Makaric/hostmate/main/releases/hostmate-update.json"

    assert validate_update_manifest_url(url) == url


def test_validate_update_manifest_url_rejects_wrong_github_repository() -> None:
    try:
        validate_update_manifest_url("https://raw.githubusercontent.com/other/hostmate/main/releases/hostmate-update.json")
    except ValueError as exc:
        assert "Makaric/hostmate" in str(exc)
    else:
        raise AssertionError("wrong GitHub repository should be rejected")


def test_validate_update_manifest_url_rejects_untrusted_host() -> None:
    try:
        validate_update_manifest_url("https://example.com/hostmate-update.json")
    except ValueError as exc:
        assert "api.github.com" in str(exc)
    else:
        raise AssertionError("untrusted update manifest host should be rejected")


def test_load_update_manifest_url_reads_bounded_json(monkeypatch) -> None:
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        def read(self, size: int) -> bytes:
            assert size == update_check_module.MAX_UPDATE_MANIFEST_BYTES + 1
            return b'{"channel":"stable","latest_version":"0.1.0-91","artifact_sha256":"' + SHA256.encode("ascii") + b'"}'

    calls: list[tuple[str, int]] = []

    def fake_urlopen(url: str, timeout: int):
        calls.append((url, timeout))
        return Response()

    monkeypatch.setattr(update_check_module, "urlopen", fake_urlopen)

    manifest = load_update_manifest_url("https://api.github.com/repos/Makaric/hostmate/releases/latest")

    assert calls == [("https://api.github.com/repos/Makaric/hostmate/releases/latest", 15)]
    assert manifest["latest_version"] == "0.1.0-91"
