from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "public_publish_guard.py"

spec = importlib.util.spec_from_file_location("public_publish_guard", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def evidence_payload(*, ready: bool = True) -> dict:
    return {
        "schema": "hostmate.public-visibility-evidence.v1",
        "status": "ready" if ready else "blocked",
        "ready_for_public_visibility": ready,
        "publication_performed": False,
        "blockers": [] if ready else ["blocked"],
        "export_repo": {
            "branch": "main",
            "commit_count": 1,
            "remote_count": 0,
            "validation": {
                "status": "valid",
                "finding_count": 0,
                "valid_public_export": True,
            },
        },
        "public_readiness": {
            "status": "ready" if ready else "blocked",
            "ready_for_public_visibility": ready,
            "blockers": [] if ready else ["blocked"],
        },
        "live_secret_scan": {
            "required": True,
            "status": "clean",
            "clean": True,
            "scans": [
                {
                    "kind": "filesystem",
                    "tool": "gitleaks",
                    "returncode": 0,
                    "leaks_found": False,
                    "commits_scanned": None,
                },
                {
                    "kind": "history",
                    "tool": "gitleaks",
                    "returncode": 0,
                    "leaks_found": False,
                    "commits_scanned": 1,
                },
            ],
        },
        "manual_gates": [],
    }


def write_evidence(repo: Path, payload: dict | None = None) -> Path:
    path = repo / "docs" / "public-readiness" / "public-visibility-gate-2026-05-16.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(payload or evidence_payload()), encoding="utf-8")
    return path


def test_public_publish_guard_blocks_without_manual_confirmations(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    write_evidence(repo)

    report = module.build_public_publish_guard(repo)

    assert report["status"] == "blocked"
    assert report["ready_for_public_publish"] is False
    assert "manual confirmation missing: license_apache_2_0" in report["blockers"]
    assert report["publication_performed"] is False


def test_public_publish_guard_ready_with_clean_evidence_and_confirmations(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    write_evidence(repo)

    report = module.build_public_publish_guard(
        repo,
        confirm_license=True,
        confirm_readme_positioning=True,
        confirm_private_assets_excluded=True,
        confirm_security_policy=True,
        confirm_sanitized_export_only=True,
    )

    assert report["status"] == "ready"
    assert report["ready_for_public_publish"] is True
    assert report["allowed_publish_strategy"] == "new sanitized one-commit public repository"
    assert report["blocked_publish_strategy"] == "do not make the current private repository/history public directly"
    assert report["blockers"] == []


def test_public_publish_guard_blocks_bad_evidence_even_with_confirmations(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    write_evidence(repo, evidence_payload(ready=False))

    report = module.build_public_publish_guard(
        repo,
        confirm_license=True,
        confirm_readme_positioning=True,
        confirm_private_assets_excluded=True,
        confirm_security_policy=True,
        confirm_sanitized_export_only=True,
    )

    assert report["status"] == "blocked"
    assert "public visibility evidence is not ready" in report["blockers"]


def test_main_fails_when_blocked(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    write_evidence(repo)

    rc = module.main(["--repo-root", str(repo), "--fail-if-blocked"])

    assert rc == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "blocked"


def test_main_reports_malformed_evidence_without_traceback(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    evidence = repo / "evidence.json"
    evidence.write_text("[]", encoding="utf-8")

    rc = module.main(["--repo-root", str(repo), "--evidence", str(evidence)])

    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "top-level JSON value must be an object" in captured.out
    assert captured.err == ""
