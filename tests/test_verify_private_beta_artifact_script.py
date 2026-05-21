from __future__ import annotations

import hashlib
import importlib.util
import zipfile
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "verify_private_beta_artifact.py"
SPEC = importlib.util.spec_from_file_location("verify_private_beta_artifact", SCRIPT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load {SCRIPT_PATH}")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


VERSION = "0.1.0-test"


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def zip_info(name: str, mode: int) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
    info.external_attr = mode << 16
    return info


def write_beta_zip(
    path: Path,
    *,
    checksum_override: str | None = None,
    extra_executable: bool = False,
    omit_required: str | None = None,
) -> str:
    prefix = f"hostmate-{VERSION}/"
    files = {
        "HOSTMATE-INSTALL.sh": b"#!/usr/bin/env bash\nprintf 'install\\n'\n",
        "HOSTMATE-PREFLIGHT.sh": b"#!/usr/bin/env bash\nprintf 'preflight\\n'\n",
        "INSTALL-QUICKSTART.md": b"# Install\n",
        "PRIVATE-BETA-HANDOFF.md": b"# Handoff\n",
        "PRIVATE-BETA.md": b"# Private beta\n",
        "BETA-CHECKLIST.md": b"# Checklist\n",
        "README.md": b"# HostMate\n",
        f"hostmate_{VERSION}_amd64.deb": b"deb",
        f"hostmate-{VERSION}-validation.json": b'{"status": "ok"}\n',
        f"dependency-audit-{VERSION}.summary.json": b'{"ok": true}\n',
    }
    if omit_required:
        files.pop(omit_required)
    checksums = []
    for name, content in files.items():
        digest = checksum_override if name == "README.md" and checksum_override else sha256_bytes(content)
        checksums.append(f"{digest}  {name}\n")

    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in sorted(files.items()):
            mode = 0o755 if name in {"HOSTMATE-INSTALL.sh", "HOSTMATE-PREFLIGHT.sh"} else 0o644
            if extra_executable and name == "README.md":
                mode = 0o755
            archive.writestr(zip_info(prefix + name, mode), content)
        archive.writestr(zip_info(prefix + "SHA256SUMS", 0o644), "".join(checksums).encode())
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_verify_artifact_accepts_valid_bundle(tmp_path: Path) -> None:
    beta_zip = tmp_path / "hostmate-beta.zip"
    expected_sha = write_beta_zip(beta_zip)

    report = MODULE.verify_artifact(beta_zip, expected_sha256=expected_sha, expected_version=VERSION)

    assert report["schema"] == "hostmate.private-beta-artifact-verification.v1"
    assert report["status"] == "ok"
    assert report["artifact_sha256"] == expected_sha
    assert report["checksum_entry_count"] == 10
    assert report["executable_members"] == ["HOSTMATE-INSTALL.sh", "HOSTMATE-PREFLIGHT.sh"]
    assert all(report["required_files"].values())
    assert report["errors"] == []


def test_verify_artifact_reports_outer_sha_mismatch(tmp_path: Path) -> None:
    beta_zip = tmp_path / "hostmate-beta.zip"
    write_beta_zip(beta_zip)

    report = MODULE.verify_artifact(beta_zip, expected_sha256="0" * 64, expected_version=VERSION)

    assert report["status"] == "invalid"
    assert any("artifact SHA-256 mismatch" in error for error in report["errors"])


def test_verify_artifact_reports_internal_checksum_mismatch(tmp_path: Path) -> None:
    beta_zip = tmp_path / "hostmate-beta.zip"
    expected_sha = write_beta_zip(beta_zip, checksum_override="0" * 64)

    report = MODULE.verify_artifact(beta_zip, expected_sha256=expected_sha, expected_version=VERSION)

    assert report["status"] == "invalid"
    assert any("bundled checksum mismatch for README.md" in error for error in report["errors"])


def test_verify_artifact_rejects_unexpected_executable(tmp_path: Path) -> None:
    beta_zip = tmp_path / "hostmate-beta.zip"
    expected_sha = write_beta_zip(beta_zip, extra_executable=True)

    report = MODULE.verify_artifact(beta_zip, expected_sha256=expected_sha, expected_version=VERSION)

    assert report["status"] == "invalid"
    assert any("expected executable bundle files" in error for error in report["errors"])


def test_main_returns_failure_when_invalid_and_required(tmp_path: Path, capsys) -> None:
    beta_zip = tmp_path / "hostmate-beta.zip"
    write_beta_zip(beta_zip, omit_required="PRIVATE-BETA.md")

    rc = MODULE.main(
        [
            "--artifact",
            str(beta_zip),
            "--expected-version",
            VERSION,
            "--expected-sha256",
            "0" * 64,
            "--fail-if-invalid",
        ]
    )

    assert rc == 1
    report_text = capsys.readouterr().out
    assert '"status": "invalid"' in report_text
    assert "missing required bundle file PRIVATE-BETA.md" in report_text
