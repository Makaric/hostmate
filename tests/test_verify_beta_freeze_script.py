from __future__ import annotations

import hashlib
import importlib.util
import json
import zipfile
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "verify_beta_freeze.py"
SPEC = importlib.util.spec_from_file_location("verify_beta_freeze", SCRIPT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load {SCRIPT_PATH}")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def write_manifest(repo_root: Path, *, deb_sha: str, report_sha: str) -> Path:
    manifest_path = repo_root / "docs" / "beta-freeze-manifest.json"
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text(
        json.dumps(
            {
                "schema": "hostmate.private_beta.freeze.v1",
                "version": "0.1.0-73",
                "status": "private-beta candidate",
                "decision": "go for controlled private beta",
                "supported_targets": ["Debian 12", "Ubuntu 24.04"],
                "artifacts": {
                    "deb": {
                        "path": "dist/release-validation/hostmate_0.1.0-73_amd64.deb",
                        "sha256": deb_sha,
                    }
                },
                "validation_evidence": {
                    "packaged_candidate": {
                        "path": "dist/release-validation/hostmate-0.1.0-73-validation.json",
                        "sha256": report_sha,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    return manifest_path


def zip_info(name: str, mode: int) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
    info.external_attr = mode << 16
    return info


def write_beta_zip(
    path: Path,
    *,
    readme_target: str = "INCLUDED.md",
    checksum_override: str | None = None,
    extra_executable: bool = False,
) -> None:
    readme = f"# Bundle\n\nSee [included]({readme_target}).\n".encode()
    included = b"# Included\n"
    readme_sha = checksum_override or sha256_bytes(readme)
    checksums = f"{readme_sha}  README.md\n{sha256_bytes(included)}  INCLUDED.md\n".encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(zip_info("hostmate-0.1.0-73/README.md", 0o755 if extra_executable else 0o644), readme)
        archive.writestr(zip_info("hostmate-0.1.0-73/INCLUDED.md", 0o644), included)
        archive.writestr(zip_info("hostmate-0.1.0-73/SHA256SUMS", 0o644), checksums)


def manifest_with_beta_zip(repo_root: Path, zip_path: Path) -> dict[str, object]:
    return {
        "schema": "hostmate.private_beta.freeze.v1",
        "version": "0.1.0-73",
        "status": "private-beta candidate",
        "decision": "go for controlled private beta",
        "supported_targets": ["Debian 12", "Ubuntu 24.04"],
        "artifacts": {
            "beta_zip": {
                "path": zip_path.relative_to(repo_root).as_posix(),
                "sha256": MODULE.sha256_file(zip_path),
            }
        },
        "validation_evidence": {},
    }


def test_validate_manifest_accepts_matching_artifacts(tmp_path: Path) -> None:
    deb = tmp_path / "dist" / "release-validation" / "hostmate_0.1.0-73_amd64.deb"
    report = tmp_path / "dist" / "release-validation" / "hostmate-0.1.0-73-validation.json"
    deb.parent.mkdir(parents=True)
    deb_bytes = b"deb"
    report_bytes = b'{"ok": true}\n'
    deb.write_bytes(deb_bytes)
    report.write_bytes(report_bytes)
    manifest_path = write_manifest(tmp_path, deb_sha=sha256_bytes(deb_bytes), report_sha=sha256_bytes(report_bytes))

    manifest = MODULE.load_manifest(manifest_path)
    errors, warnings = MODULE.validate_manifest(manifest, repo_root=tmp_path)

    assert errors == []
    assert warnings == []


def test_validate_manifest_reports_hash_mismatch(tmp_path: Path) -> None:
    deb = tmp_path / "dist" / "release-validation" / "hostmate_0.1.0-73_amd64.deb"
    report = tmp_path / "dist" / "release-validation" / "hostmate-0.1.0-73-validation.json"
    deb.parent.mkdir(parents=True)
    deb.write_bytes(b"deb")
    report.write_bytes(b'{"ok": true}\n')
    manifest_path = write_manifest(
        tmp_path,
        deb_sha="0" * 64,
        report_sha=sha256_bytes(b'{"ok": true}\n'),
    )

    manifest = MODULE.load_manifest(manifest_path)
    errors, warnings = MODULE.validate_manifest(manifest, repo_root=tmp_path)

    assert warnings == []
    assert any("SHA-256 mismatch" in error for error in errors)


def test_validate_manifest_can_warn_on_missing_ignored_artifacts(tmp_path: Path) -> None:
    manifest_path = write_manifest(tmp_path, deb_sha="1" * 64, report_sha="2" * 64)

    manifest = MODULE.load_manifest(manifest_path)
    errors, warnings = MODULE.validate_manifest(manifest, repo_root=tmp_path, require_files=False)

    assert errors == []
    assert len(warnings) == 2
    assert all("missing file" in warning for warning in warnings)


def test_main_warns_for_missing_ignored_artifacts_when_allowed(tmp_path: Path, capsys) -> None:
    manifest_path = write_manifest(tmp_path, deb_sha="1" * 64, report_sha="2" * 64)

    rc = MODULE.main(["--repo-root", str(tmp_path), "--manifest", str(manifest_path), "--allow-missing"])

    assert rc == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("WARN artifacts.deb: missing file ")
    assert lines[1].startswith("WARN validation_evidence.packaged_candidate: missing file ")
    assert lines[2].startswith("OK beta freeze manifest verified: ")


def test_main_reports_missing_manifest_without_traceback(tmp_path: Path, capsys) -> None:
    manifest_path = tmp_path / "docs" / "beta-freeze-manifest.json"

    rc = MODULE.main(["--repo-root", str(tmp_path), "--manifest", str(manifest_path)])

    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "could not read freeze manifest" in captured.out
    assert captured.err == ""


def test_main_reports_invalid_manifest_json_without_traceback(tmp_path: Path, capsys) -> None:
    manifest_path = tmp_path / "docs" / "beta-freeze-manifest.json"
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text("{not json", encoding="utf-8")

    rc = MODULE.main(["--repo-root", str(tmp_path), "--manifest", str(manifest_path)])

    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "invalid JSON" in captured.out
    assert captured.err == ""


def test_validate_manifest_rejects_paths_outside_repo(tmp_path: Path) -> None:
    manifest_path = write_manifest(tmp_path, deb_sha="1" * 64, report_sha="2" * 64)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts"]["deb"]["path"] = "../escape.deb"

    errors, warnings = MODULE.validate_manifest(manifest, repo_root=tmp_path, require_files=False)

    assert warnings == ["validation_evidence.packaged_candidate: missing file dist/release-validation/hostmate-0.1.0-73-validation.json"]
    assert any("must not contain '..'" in error for error in errors)


def test_validate_manifest_rejects_absolute_paths(tmp_path: Path) -> None:
    manifest_path = write_manifest(tmp_path, deb_sha="1" * 64, report_sha="2" * 64)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts"]["deb"]["path"] = "/tmp/hostmate-escape.deb"

    errors, warnings = MODULE.validate_manifest(manifest, repo_root=tmp_path, require_files=False)

    assert warnings == ["validation_evidence.packaged_candidate: missing file dist/release-validation/hostmate-0.1.0-73-validation.json"]
    assert any("manifest path must be relative" in error for error in errors)


def test_validate_manifest_checks_beta_zip_internal_checksums(tmp_path: Path) -> None:
    zip_path = tmp_path / "dist" / "beta" / "hostmate-0.1.0-73-beta.zip"
    write_beta_zip(zip_path, checksum_override="0" * 64)

    errors, warnings = MODULE.validate_manifest(manifest_with_beta_zip(tmp_path, zip_path), repo_root=tmp_path)

    assert warnings == []
    assert any("bundled checksum mismatch" in error for error in errors)


def test_validate_manifest_checks_beta_zip_internal_markdown_links(tmp_path: Path) -> None:
    zip_path = tmp_path / "dist" / "beta" / "hostmate-0.1.0-73-beta.zip"
    write_beta_zip(zip_path, readme_target="MISSING.md")

    errors, warnings = MODULE.validate_manifest(manifest_with_beta_zip(tmp_path, zip_path), repo_root=tmp_path)

    assert warnings == []
    assert any("links to missing bundle file" in error for error in errors)


def test_validate_manifest_rejects_unexpected_beta_zip_executables(tmp_path: Path) -> None:
    zip_path = tmp_path / "dist" / "beta" / "hostmate-0.1.0-73-beta.zip"
    write_beta_zip(zip_path, extra_executable=True)

    errors, warnings = MODULE.validate_manifest(manifest_with_beta_zip(tmp_path, zip_path), repo_root=tmp_path)

    assert warnings == []
    assert any("expected executable bundle files" in error for error in errors)


def test_main_returns_success_for_repo_manifest_with_current_dist_artifacts() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    manifest_path = repo_root / "docs" / "beta-freeze-manifest.json"
    if not (repo_root / "dist").exists():
        return

    assert MODULE.main(["--repo-root", str(repo_root), "--manifest", str(manifest_path)]) == 0
