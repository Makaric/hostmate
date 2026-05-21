from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "public_visibility_gate.py"

spec = importlib.util.spec_from_file_location("public_visibility_gate", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def run_git(repo: Path, *args: str) -> str:
    result = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def write_source_repo(
    tmp_path: Path,
    *,
    include_public_files: bool = True,
    with_agent_tail: bool = False,
) -> Path:
    repo = tmp_path / "source"
    (repo / "docs" / "public-readiness").mkdir(parents=True)
    (repo / "src" / "hostmate").mkdir(parents=True)
    (repo / "README.md").write_text("# HostMate\n\nSee [Security](SECURITY.md).\n", encoding="utf-8")
    (repo / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
    (repo / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
    (repo / "CONTRIBUTING.md").write_text("# Contributing\n", encoding="utf-8")
    (repo / "docs" / "install-quickstart.md").write_text("# Install\n", encoding="utf-8")
    (repo / "docs" / "public-readiness" / "gitleaks-history-2026-05-16.json").write_text(
        '{"finding_count":0}\n',
        encoding="utf-8",
    )
    (repo / "src" / "hostmate" / "__init__.py").write_text("__version__ = '0.1.0'\n", encoding="utf-8")
    if include_public_files:
        (repo / ".github" / "ISSUE_TEMPLATE").mkdir(parents=True)
        (repo / ".github" / "ISSUE_TEMPLATE" / "bug_report.md").write_text("# Bug\n", encoding="utf-8")
        (repo / ".github" / "ISSUE_TEMPLATE" / "config.yml").write_text("blank_issues_enabled: false\n", encoding="utf-8")
        (repo / ".github" / "ISSUE_TEMPLATE" / "private_beta_feedback.md").write_text(
            "# Feedback\n",
            encoding="utf-8",
        )
    if with_agent_tail:
        (repo / "AGENTS.md").write_text("local-only agent instructions\n", encoding="utf-8")
    run_git(repo, "init", "-b", "main")
    run_git(repo, "add", ".")
    return repo


def test_public_visibility_gate_accepts_clean_one_commit_export(tmp_path: Path) -> None:
    source = write_source_repo(tmp_path)
    output = tmp_path / "public-export"

    report = module.build_public_visibility_gate(source, output)

    assert report["schema"] == "hostmate.public-visibility-gate.v1"
    assert report["status"] == "ready"
    assert report["ready_for_public_visibility"] is True
    assert report["publication_performed"] is False
    assert report["commit_count"] == 1
    assert report["remote_count"] == 0
    assert report["remotes"] == []
    assert report["blockers"] == []
    assert report["export_repo"]["push_performed"] is False
    assert report["live_secret_scan_required"] is False
    assert report["live_secret_scan"]["status"] == "skipped"


def test_public_visibility_gate_blocks_readiness_findings(tmp_path: Path) -> None:
    source = write_source_repo(tmp_path, include_public_files=False)
    output = tmp_path / "public-export"

    report = module.build_public_visibility_gate(source, output)

    assert report["status"] == "blocked"
    assert report["ready_for_public_visibility"] is False
    assert any("required public hygiene file is missing" in blocker for blocker in report["blockers"])
    assert report["publication_performed"] is False


def test_public_visibility_gate_fails_invalid_export_before_publication_check(tmp_path: Path) -> None:
    source = write_source_repo(tmp_path, with_agent_tail=True)
    output = tmp_path / "public-export"

    try:
        module.build_public_visibility_gate(source, output)
    except Exception as exc:
        assert "sanitized export validation failed" in str(exc)
    else:
        raise AssertionError("invalid export should fail before gate report")


def test_main_reports_invalid_export_without_traceback(tmp_path: Path, capsys) -> None:
    source = write_source_repo(tmp_path, with_agent_tail=True)
    output = tmp_path / "public-export"

    assert module.main(["--repo-root", str(source), "--output-dir", str(output)]) == 2

    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "sanitized export validation failed" in captured.out
    assert captured.err == ""


def test_public_visibility_gate_blocks_failed_live_secret_scan(tmp_path: Path, monkeypatch) -> None:
    source = write_source_repo(tmp_path)
    output = tmp_path / "public-export"

    monkeypatch.setattr(
        module,
        "live_secret_scan",
        lambda export_root, *, mode: {
            "requested_mode": mode,
            "resolved_mode": "local",
            "status": "blocked",
            "clean": False,
            "scans": [{"returncode": 1}],
        },
    )

    report = module.build_public_visibility_gate(source, output, secret_scan_mode="local")

    assert report["status"] == "blocked"
    assert report["live_secret_scan"]["status"] == "blocked"
    assert "live secret scan did not pass: blocked" in report["blockers"]


def test_public_visibility_gate_requires_live_secret_scan_when_requested(tmp_path: Path) -> None:
    source = write_source_repo(tmp_path)
    output = tmp_path / "public-export"

    report = module.build_public_visibility_gate(source, output, require_live_secret_scan=True)

    assert report["status"] == "blocked"
    assert report["live_secret_scan_required"] is True
    assert report["live_secret_scan"]["status"] == "skipped"
    assert "live secret scan is required but did not pass" in report["blockers"]


def test_live_secret_scan_reports_unavailable_mode(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(module.shutil, "which", lambda name: None)

    report = module.live_secret_scan(tmp_path, mode="local")

    assert report["status"] == "unavailable"
    assert report["clean"] is False
    assert report["scans"] == []


def test_command_output_tail_strips_ansi_codes() -> None:
    assert module.command_output_tail("\x1b[32mINF\x1b[0m no leaks found\n") == ["INF no leaks found"]


def test_main_fail_if_blocked_returns_one(tmp_path: Path, capsys) -> None:
    source = write_source_repo(tmp_path, include_public_files=False)
    output = tmp_path / "public-export"

    assert module.main(["--repo-root", str(source), "--output-dir", str(output), "--fail-if-blocked"]) == 1

    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "blocked"
    assert report["publication_performed"] is False


def test_main_blocks_required_live_secret_scan_when_skipped(tmp_path: Path, capsys) -> None:
    source = write_source_repo(tmp_path)
    output = tmp_path / "public-export"

    assert (
        module.main(
            [
                "--repo-root",
                str(source),
                "--output-dir",
                str(output),
                "--secret-scan-mode",
                "skip",
                "--require-live-secret-scan",
                "--fail-if-blocked",
            ]
        )
        == 1
    )

    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "blocked"
    assert report["live_secret_scan"]["status"] == "skipped"
    assert "live secret scan is required but did not pass" in report["blockers"]


def test_main_writes_report_output(tmp_path: Path, capsys) -> None:
    source = write_source_repo(tmp_path)
    output = tmp_path / "public-export"
    report_output = tmp_path / "evidence" / "public-visibility-gate.json"

    assert (
        module.main(
            [
                "--repo-root",
                str(source),
                "--output-dir",
                str(output),
                "--report-output",
                str(report_output),
                "--fail-if-blocked",
            ]
        )
        == 0
    )

    stdout_report = json.loads(capsys.readouterr().out)
    written_report = json.loads(report_output.read_text(encoding="utf-8"))
    assert written_report == stdout_report
    assert written_report["status"] == "ready"
