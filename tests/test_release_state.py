from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "release_state.py"

spec = importlib.util.spec_from_file_location("release_state", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def write_minimal_repo(
    tmp_path: Path,
    *,
    source_version: str,
    frozen_version: str,
    write_artifact: bool = True,
    frozen_commit: str | None = None,
) -> Path:
    repo = tmp_path / "repo"
    (repo / "debian").mkdir(parents=True)
    (repo / "docs").mkdir()
    artifact = repo / "dist" / "beta" / f"hostmate-{frozen_version}-beta.zip"
    if write_artifact:
        artifact.parent.mkdir(parents=True)
        artifact.write_bytes(b"beta")
    (repo / "debian" / "changelog").write_text(
        f"hostmate ({source_version}) unstable; urgency=medium\n\n"
        "  * test\n\n"
        " -- HostMate <ops@example.invalid>  Mon, 27 Apr 2026 00:00:00 +0000\n",
        encoding="utf-8",
    )
    manifest = {
        "schema": "hostmate.private_beta.freeze.v1",
        "version": frozen_version,
        "artifacts": {
            "beta_zip": {
                "path": f"dist/beta/hostmate-{frozen_version}-beta.zip",
                "sha256": "f44e64e75f3948e9f73f8dfa94721c4ce8cbb4f265c4790c702b2d41cfbf2753",
            }
        },
    }
    if frozen_commit is not None:
        manifest["source_revision"] = {"git_commit": frozen_commit}
    (repo / "docs" / "beta-freeze-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return repo


def test_build_release_state_marks_frozen_current_when_versions_match(tmp_path: Path) -> None:
    repo = write_minimal_repo(tmp_path, source_version="0.1.0-79", frozen_version="0.1.0-79")

    state = module.build_release_state(repo)

    assert state["status"] == "frozen-current"
    assert state["source_matches_frozen"] is True
    assert state["packaged_validation_required"] is False
    assert state["artifact_health"]["status"] == "ok"
    assert state["promotion_blockers"] == []


def test_build_release_state_marks_post_freeze_pending_when_source_is_ahead(tmp_path: Path) -> None:
    repo = write_minimal_repo(tmp_path, source_version="0.1.0-80", frozen_version="0.1.0-79")

    state = module.build_release_state(repo)

    assert state["status"] == "post-freeze-pending-validation"
    assert state["source_candidate_version"] == "0.1.0-80"
    assert state["frozen_beta_version"] == "0.1.0-79"
    assert state["source_matches_frozen"] is False
    assert state["packaged_validation_required"] is True
    assert "run packaged validation" in state["promotion_blockers"][0]


def test_main_fail_if_pending_returns_json_and_exit_one(tmp_path: Path, capsys) -> None:
    repo = write_minimal_repo(tmp_path, source_version="0.1.0-80", frozen_version="0.1.0-79")

    rc = module.main(["--repo-root", str(repo), "--fail-if-pending"])

    assert rc == 1
    state = json.loads(capsys.readouterr().out)
    assert state["status"] == "post-freeze-pending-validation"
    assert state["packaged_validation_required"] is True
    assert "run packaged validation" in state["promotion_blockers"][0]


def test_build_release_state_reports_missing_frozen_artifacts(tmp_path: Path) -> None:
    repo = write_minimal_repo(tmp_path, source_version="0.1.0-79", frozen_version="0.1.0-79", write_artifact=False)

    state = module.build_release_state(repo)

    assert state["status"] == "frozen-artifacts-incomplete"
    assert state["packaged_validation_required"] is False
    assert state["artifact_health"]["missing_count"] == 1
    assert "frozen beta manifest" in state["promotion_blockers"][0]


def test_build_release_state_rejects_manifest_paths_outside_repo(tmp_path: Path) -> None:
    repo = write_minimal_repo(tmp_path, source_version="0.1.0-79", frozen_version="0.1.0-79")
    manifest_path = repo / "docs" / "beta-freeze-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts"]["beta_zip"]["path"] = "../escape.zip"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    state = module.build_release_state(repo)

    assert state["status"] == "frozen-artifacts-incomplete"
    assert state["artifact_health"]["invalid_path_count"] == 1
    assert state["artifact_health"]["invalid_paths"] == ["artifacts.beta_zip: ../escape.zip"]


def test_build_release_state_rejects_absolute_manifest_paths(tmp_path: Path) -> None:
    repo = write_minimal_repo(tmp_path, source_version="0.1.0-79", frozen_version="0.1.0-79")
    manifest_path = repo / "docs" / "beta-freeze-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts"]["beta_zip"]["path"] = "/tmp/hostmate-escape.zip"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    state = module.build_release_state(repo)

    assert state["status"] == "frozen-artifacts-incomplete"
    assert state["artifact_health"]["invalid_path_count"] == 1
    assert state["artifact_health"]["invalid_paths"] == ["artifacts.beta_zip: /tmp/hostmate-escape.zip"]


def test_build_release_state_rejects_malformed_source_revision(tmp_path: Path) -> None:
    repo = write_minimal_repo(tmp_path, source_version="0.1.0-79", frozen_version="0.1.0-79")
    manifest_path = repo / "docs" / "beta-freeze-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["source_revision"] = {"git_commit": ""}
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    try:
        module.build_release_state(repo)
    except module.ReleaseStateError as exc:
        assert "manifest.source_revision.git_commit must be a non-empty string" in str(exc)
    else:
        raise AssertionError("malformed source_revision should be rejected")


def test_git_helpers_treat_startup_errors_as_unavailable(
    tmp_path: Path,
    monkeypatch,
) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)

    def fail_run(*args, **kwargs):
        raise FileNotFoundError("git missing")

    monkeypatch.setattr(module.subprocess, "run", fail_run)

    assert module.current_git_commit(repo) is None
    assert module.git_changed_paths_since(repo, "frozen") is None


def test_main_reports_release_state_errors(tmp_path: Path, capsys) -> None:
    repo = write_minimal_repo(tmp_path, source_version="0.1.0-79", frozen_version="0.1.0-79")
    manifest_path = repo / "docs" / "beta-freeze-manifest.json"
    manifest_path.write_text("[]", encoding="utf-8")

    rc = module.main(["--repo-root", str(repo)])

    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "top-level JSON value must be an object" in captured.out


def test_main_reports_empty_changelog_as_release_state_error(tmp_path: Path, capsys) -> None:
    repo = write_minimal_repo(tmp_path, source_version="0.1.0-79", frozen_version="0.1.0-79")
    (repo / "debian" / "changelog").write_text("", encoding="utf-8")

    rc = module.main(["--repo-root", str(repo)])

    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "changelog is empty" in captured.out


def test_main_reports_missing_freeze_manifest_as_release_state_error(tmp_path: Path, capsys) -> None:
    repo = write_minimal_repo(tmp_path, source_version="0.1.0-79", frozen_version="0.1.0-79")
    (repo / "docs" / "beta-freeze-manifest.json").unlink()

    rc = module.main(["--repo-root", str(repo)])

    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "could not read freeze manifest" in captured.out


def test_build_release_state_marks_source_drift_when_version_matches_frozen(
    tmp_path: Path,
    monkeypatch,
) -> None:
    repo = write_minimal_repo(
        tmp_path,
        source_version="0.1.0-79",
        frozen_version="0.1.0-79",
        frozen_commit="frozen",
    )
    monkeypatch.setattr(module, "current_git_commit", lambda repo_root: "current")
    monkeypatch.setattr(module, "git_changed_paths_since", lambda repo_root, commit: ["src/hostmate/app.py"])

    state = module.build_release_state(repo)

    assert state["status"] == "post-freeze-source-drift"
    assert state["source_matches_frozen"] is True
    assert state["source_revision_matches_frozen"] is False
    assert state["package_source_matches_frozen"] is False
    assert state["packaged_validation_required"] is True
    assert "release metadata tooling" in state["promotion_blockers"][0]


def test_build_release_state_allows_release_metadata_only_commit_after_freeze(
    tmp_path: Path,
    monkeypatch,
) -> None:
    repo = write_minimal_repo(
        tmp_path,
        source_version="0.1.0-79",
        frozen_version="0.1.0-79",
        frozen_commit="frozen",
    )
    monkeypatch.setattr(module, "current_git_commit", lambda repo_root: "current")
    monkeypatch.setattr(
        module,
        "git_changed_paths_since",
        lambda repo_root, commit: [
            ".github/ISSUE_TEMPLATE/bug_report.md",
            ".github/ISSUE_TEMPLATE/config.yml",
            ".github/ISSUE_TEMPLATE/private_beta_feedback.md",
            "CODE_OF_CONDUCT.md",
            "CONTRIBUTING.md",
            "LICENSE",
            "README.md",
            "SECURITY.md",
            "docs/beta-freeze-manifest.json",
            "docs/public-readiness/gitleaks-history-2026-05-16.json",
            "docs/public-readiness/live-evidence-decision-2026-05-16.json",
            "docs/public-readiness/public-visibility-gate-2026-05-16.json",
            "docs/platform-security-snapshot.md",
            "scripts/build_public_export.py",
            "scripts/build_beta_bundle.py",
            "scripts/private_beta_readiness_report.py",
            "scripts/private_beta_release_channel_gate.py",
            "scripts/private_beta_install.sh",
            "scripts/private_beta_preflight.sh",
            "scripts/verify_private_beta_artifact.py",
            "scripts/prepare_public_export_repo.py",
            "scripts/public_publish_guard.py",
            "scripts/refresh_beta_bundle_evidence.py",
            "scripts/public_readiness_report.py",
            "scripts/public_visibility_gate.py",
            "scripts/refresh_public_visibility_evidence.py",
            "scripts/refresh_debian_lock.py",
            "scripts/release_state.py",
            "scripts/run_dependency_audit.py",
            "scripts/validate_remote_browser_access.py",
            "scripts/verify_beta_freeze.py",
            "tests/test_packaging_lock.py",
            "tests/test_private_beta_install_script.py",
            "tests/test_private_beta_preflight_script.py",
            "tests/test_private_beta_release_channel_gate_script.py",
            "tests/test_verify_private_beta_artifact_script.py",
            "tests/test_prepare_public_export_repo_script.py",
            "tests/test_public_publish_guard_script.py",
            "tests/test_public_export_script.py",
            "tests/test_public_readiness_report_script.py",
            "tests/test_public_visibility_gate_script.py",
            "tests/test_refresh_public_visibility_evidence_script.py",
            "tests/test_private_beta_readiness_report_script.py",
            "tests/test_refresh_beta_bundle_evidence_script.py",
            "tests/test_release_docs.py",
            "tests/test_remote_browser_access_validation_script.py",
            "tests/test_run_dependency_audit_script.py",
        ],
    )

    state = module.build_release_state(repo)

    assert state["status"] == "frozen-current"
    assert state["source_revision_matches_frozen"] is False
    assert state["source_revision_drift_allowed"] is True
    assert state["package_source_matches_frozen"] is True
    assert state["packaged_validation_required"] is False
    assert state["promotion_blockers"] == []


def test_release_metadata_policy_allows_release_tooling_tests() -> None:
    allowed_paths = [
        ".github/ISSUE_TEMPLATE/bug_report.md",
        ".github/ISSUE_TEMPLATE/config.yml",
        ".github/ISSUE_TEMPLATE/private_beta_feedback.md",
        "CODE_OF_CONDUCT.md",
        "CONTRIBUTING.md",
        "LICENSE",
        "SECURITY.md",
        "docs/public-readiness/gitleaks-history-2026-05-16.json",
        "docs/public-readiness/live-evidence-decision-2026-05-16.json",
        "docs/public-readiness/public-visibility-gate-2026-05-16.json",
        "scripts/build_public_export.py",
        "scripts/lab_beta_installer_smoke.py",
        "scripts/private_beta_release_channel_gate.py",
        "scripts/private_beta_release_gate.py",
        "scripts/verify_private_beta_artifact.py",
        "scripts/prepare_public_export_repo.py",
        "scripts/public_publish_guard.py",
        "scripts/public_readiness_report.py",
        "scripts/public_visibility_gate.py",
        "scripts/refresh_beta_bundle_evidence.py",
        "scripts/refresh_public_visibility_evidence.py",
        "scripts/refresh_debian_lock.py",
        "tests/test_lab_beta_installer_smoke_script.py",
        "tests/test_private_beta_release_channel_gate_script.py",
        "tests/test_private_beta_release_gate_script.py",
        "tests/test_verify_private_beta_artifact_script.py",
        "tests/test_prepare_public_export_repo_script.py",
        "tests/test_public_publish_guard_script.py",
        "tests/test_public_export_script.py",
        "tests/test_public_readiness_report_script.py",
        "tests/test_public_visibility_gate_script.py",
        "tests/test_refresh_beta_bundle_evidence_script.py",
        "tests/test_refresh_public_visibility_evidence_script.py",
        "tests/test_remote_browser_access_validation_script.py",
        "tests/test_verify_beta_freeze_script.py",
    ]

    assert all(module.release_metadata_only_path(path) for path in allowed_paths)


def test_release_metadata_policy_rejects_runtime_and_unlisted_non_markdown_docs() -> None:
    rejected_paths = [
        "docs/private-beta-handoff.json",
        ".github/workflows/release.yml",
        ".github/dependabot.yml",
        "src/hostmate/app.py",
        "static/app.js",
        "debian/control",
    ]

    assert not any(module.release_metadata_only_path(path) for path in rejected_paths)
