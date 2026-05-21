from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "refresh_public_visibility_evidence.py"

spec = importlib.util.spec_from_file_location("refresh_public_visibility_evidence", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def gate_report(*, ready: bool = True) -> dict:
    blockers = [] if ready else ["live secret scan did not pass: blocked"]
    return {
        "schema": "hostmate.public-visibility-gate.v1",
        "status": "ready" if ready else "blocked",
        "ready_for_public_visibility": ready,
        "publication_performed": False,
        "branch": "main",
        "commit": "a" * 40,
        "commit_count": 1,
        "remote_count": 0,
        "remotes": [],
        "live_secret_scan_required": True,
        "live_secret_scan": {
            "requested_mode": "docker",
            "resolved_mode": "docker",
            "status": "clean" if ready else "blocked",
            "clean": ready,
            "scans": [
                {
                    "command": ["docker", "run", "zricethezav/gitleaks:latest", "dir", "/repo"],
                    "returncode": 0 if ready else 1,
                    "stderr_tail": ["INF no leaks found"] if ready else ["WRN leak found"],
                    "stdout_tail": [],
                },
                {
                    "command": ["docker", "run", "zricethezav/gitleaks:latest", "detect", "--source", "/repo"],
                    "returncode": 0,
                    "stderr_tail": ["INF 1 commits scanned.", "INF no leaks found"],
                    "stdout_tail": [],
                },
            ],
        },
        "export_repo": {
            "validation": {
                "status": "valid",
                "finding_count": 0,
                "valid_public_export": True,
            }
        },
        "public_readiness": {
            "status": "ready" if ready else "blocked",
            "ready_for_public_visibility": ready,
            "blockers": blockers,
            "manual_gates": ["maintainer confirms chosen license"],
        },
        "manual_gates": ["maintainer confirms chosen license"],
        "blockers": blockers,
    }


def test_public_visibility_evidence_summarizes_gate_without_local_paths() -> None:
    evidence = module.public_visibility_evidence(gate_report())

    assert evidence["schema"] == "hostmate.public-visibility-evidence.v1"
    assert evidence["status"] == "ready"
    assert evidence["publication_performed"] is False
    assert evidence["export_repo"]["commit_count"] == 1
    assert evidence["export_repo"]["remote_count"] == 0
    assert "commit" not in evidence["export_repo"]
    assert evidence["live_secret_scan"]["clean"] is True
    assert [scan["kind"] for scan in evidence["live_secret_scan"]["scans"]] == ["filesystem", "history"]
    assert "command" not in evidence["live_secret_scan"]["scans"][0]
    assert "stderr_tail" not in evidence["live_secret_scan"]["scans"][0]
    assert evidence["live_secret_scan"]["scans"][0]["leaks_found"] is False
    assert evidence["live_secret_scan"]["scans"][1]["commits_scanned"] == 1


def test_refresh_public_visibility_evidence_writes_json_and_summary(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    output = tmp_path / "export"
    evidence_output = repo / "docs" / "public-readiness" / "public-visibility.json"

    monkeypatch.setattr(module, "build_public_visibility_gate", lambda *args, **kwargs: gate_report())

    summary = module.refresh_public_visibility_evidence(repo, output_dir=output, evidence_output=evidence_output)

    evidence = json.loads(evidence_output.read_text(encoding="utf-8"))
    assert summary["schema"] == "hostmate.public-visibility-evidence-refresh.v1"
    assert summary["status"] == "ready"
    assert summary["evidence_path"] == "docs/public-readiness/public-visibility.json"
    assert summary["evidence_sha256"] == module.sha256_file(evidence_output)
    assert summary["export_commit"] == "a" * 40
    assert evidence["live_secret_scan"]["scans"][0]["kind"] == "filesystem"


def test_main_fails_when_blocked_with_fail_if_blocked(tmp_path: Path, monkeypatch, capsys) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    output = tmp_path / "export"
    evidence_output = tmp_path / "public-visibility.json"

    monkeypatch.setattr(module, "build_public_visibility_gate", lambda *args, **kwargs: gate_report(ready=False))

    rc = module.main(
        [
            "--repo-root",
            str(repo),
            "--output-dir",
            str(output),
            "--evidence-output",
            str(evidence_output),
            "--fail-if-blocked",
        ]
    )

    assert rc == 1
    summary = json.loads(capsys.readouterr().out)
    assert summary["status"] == "blocked"
    assert summary["blockers"] == ["live secret scan did not pass: blocked"]
