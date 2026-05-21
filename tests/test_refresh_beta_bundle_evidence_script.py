from __future__ import annotations

import importlib.util
import json
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "refresh_beta_bundle_evidence.py"
SPEC = importlib.util.spec_from_file_location("refresh_beta_bundle_evidence", SCRIPT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load {SCRIPT_PATH}")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def write_minimal_repo(tmp_path: Path, *, version: str = "0.1.0-86") -> Path:
    repo = tmp_path / "repo"
    (repo / "debian").mkdir(parents=True)
    (repo / "docs").mkdir()
    (repo / "scripts").mkdir()
    (repo / "dist" / "release-validation").mkdir(parents=True)
    (repo / "dist" / "security").mkdir(parents=True)

    (repo / "debian" / "changelog").write_text(
        f"hostmate ({version}) unstable; urgency=medium\n\n"
        "  * test\n\n"
        " -- HostMate <ops@example.invalid>  Mon, 27 Apr 2026 00:00:00 +0000\n",
        encoding="utf-8",
    )
    (repo / "dist" / "release-validation" / f"hostmate_{version}_amd64.deb").write_bytes(b"deb")
    (repo / "dist" / "release-validation" / f"hostmate-{version}-validation.json").write_text(
        '{"status":"ok"}\n',
        encoding="utf-8",
    )
    (repo / "dist" / "security" / f"dependency-audit-{version}.summary.json").write_text(
        '{"known_vulnerabilities":0}\n',
        encoding="utf-8",
    )

    docs = {
        "beta-user-checklist.md": "# Checklist\n\nSee [trial](beta-trial-guide.md).\n",
        "beta-trial-guide.md": "# Trial\n\nSee [handoff](private-beta-handoff.md).\n",
        "private-beta-handoff.md": "# Handoff\n\nSee [install](install-quickstart.md).\n",
        "install-quickstart.md": "# Install\n\nSee [trial](beta-trial-guide.md).\n",
        "remote-mode-quickstart.md": "# Remote\n\nSee [install](install-quickstart.md).\n",
        "platform-security-snapshot.md": "# Platform\n\n",
        "failure-modes.md": "# Failure\n\n",
        "private-beta.md": "# Private\n\n",
        "operator-responsibility.md": "# Responsibility\n\n",
        "notifications.md": "# Notifications\n\n",
        "real-world-vps-trial.md": "# Trial\n\nSee [report](real-world-vps-trial-report.md).\n",
        "real-world-vps-trial-report.md": "# Report\n\n",
    }
    for name, text in docs.items():
        (repo / "docs" / name).write_text(text, encoding="utf-8")

    (repo / "scripts" / "private_beta_preflight.sh").write_text(
        "#!/usr/bin/env bash\nprintf 'preflight\\n'\n",
        encoding="utf-8",
    )
    (repo / "scripts" / "private_beta_install.sh").write_text(
        "#!/usr/bin/env bash\nprintf 'install\\n'\n",
        encoding="utf-8",
    )
    (repo / "docs" / "beta-freeze-manifest.json").write_text(
        json.dumps(
            {
                "schema": "hostmate.private_beta.freeze.v1",
                "version": version,
                "artifacts": {
                    "beta_zip": {
                        "path": f"dist/beta/hostmate-{version}-beta.zip",
                        "sha256": "0" * 64,
                    }
                },
                "validation_evidence": {
                    "current_beta_bundle_evidence": {
                        "path": f"dist/release-validation/current-beta-{version}-bundle-evidence.json",
                        "sha256": "0" * 64,
                    },
                    "current_beta_lab_installer_smoke": {
                        "path": f"dist/release-validation/current-beta-{version}-lab-installer-smoke.json",
                        "sha256": "0" * 64,
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    return repo


def test_refresh_bundle_evidence_writes_zip_and_deterministic_evidence(tmp_path: Path) -> None:
    repo = write_minimal_repo(tmp_path)

    summary = MODULE.refresh_bundle_evidence(repo)

    zip_path = repo / summary["zip_path"]
    evidence_path = repo / summary["evidence_path"]
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert zip_path.is_file()
    assert evidence["schema"] == "hostmate.beta_bundle.evidence.v1"
    assert evidence["status"] == "ok"
    assert evidence["zip_sha256"] == summary["zip_sha256"]
    assert evidence["checksum_entries"] == 18
    assert evidence["executable_members"] == [
        "hostmate-0.1.0-86/HOSTMATE-INSTALL.sh",
        "hostmate-0.1.0-86/HOSTMATE-PREFLIGHT.sh",
    ]
    assert evidence["validation_errors"] == []


def test_refresh_bundle_evidence_updates_manifest_and_synced_lab_smoke(tmp_path: Path) -> None:
    repo = write_minimal_repo(tmp_path)
    summary = MODULE.refresh_bundle_evidence(repo)
    lab_path = repo / "dist" / "release-validation" / "current-beta-0.1.0-86-lab-installer-smoke.json"
    lab_path.write_text(
        json.dumps(
            {
                "schema": "hostmate.lab_beta_installer_smoke.v1",
                "status": "ok",
                "beta_zip": {
                    "path": summary["zip_path"],
                    "sha256": summary["zip_sha256"],
                },
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    updated = MODULE.refresh_bundle_evidence(repo, update_manifest=True, sync_lab_smoke=True)

    manifest = json.loads((repo / "docs" / "beta-freeze-manifest.json").read_text(encoding="utf-8"))
    manifest_text = (repo / "docs" / "beta-freeze-manifest.json").read_text(encoding="utf-8")
    assert manifest_text.index('"schema"') < manifest_text.index('"artifacts"')
    assert manifest_text.index('"artifacts"') < manifest_text.index('"validation_evidence"')
    assert manifest["artifacts"]["beta_zip"]["sha256"] == updated["zip_sha256"]
    assert manifest["validation_evidence"]["current_beta_bundle_evidence"]["sha256"] == updated["evidence_sha256"]
    assert manifest["validation_evidence"]["current_beta_lab_installer_smoke"]["sha256"] == MODULE.sha256_file(lab_path)


def test_refresh_bundle_evidence_rejects_stale_lab_smoke(tmp_path: Path) -> None:
    repo = write_minimal_repo(tmp_path)
    lab_path = repo / "dist" / "release-validation" / "current-beta-0.1.0-86-lab-installer-smoke.json"
    lab_path.write_text(
        json.dumps(
            {
                "schema": "hostmate.lab_beta_installer_smoke.v1",
                "status": "ok",
                "beta_zip": {"sha256": "1" * 64},
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    try:
        MODULE.refresh_bundle_evidence(repo, update_manifest=True, sync_lab_smoke=True)
    except MODULE.RefreshBundleEvidenceError as exc:
        assert "lab installer smoke does not cover beta zip" in str(exc)
    else:
        raise AssertionError("stale lab smoke should be rejected")


def test_main_rejects_stale_lab_smoke(tmp_path: Path, capsys) -> None:
    repo = write_minimal_repo(tmp_path)
    lab_path = repo / "dist" / "release-validation" / "current-beta-0.1.0-86-lab-installer-smoke.json"
    lab_path.write_text(
        json.dumps(
            {
                "schema": "hostmate.lab_beta_installer_smoke.v1",
                "status": "ok",
                "beta_zip": {"sha256": "1" * 64},
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    rc = MODULE.main(["--repo-root", str(repo), "--update-manifest", "--sync-lab-smoke"])

    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "lab installer smoke does not cover beta zip" in captured.out


def test_main_reports_malformed_manifest(tmp_path: Path, capsys) -> None:
    repo = write_minimal_repo(tmp_path)
    (repo / "docs" / "beta-freeze-manifest.json").write_text("[]", encoding="utf-8")

    rc = MODULE.main(["--repo-root", str(repo), "--update-manifest"])

    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "top-level JSON value must be an object" in captured.out


def test_main_reports_changelog_errors_without_traceback(tmp_path: Path, capsys) -> None:
    repo = write_minimal_repo(tmp_path)
    (repo / "debian" / "changelog").write_text("", encoding="utf-8")

    rc = MODULE.main(["--repo-root", str(repo)])

    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "changelog is empty" in captured.out
    assert captured.err == ""
