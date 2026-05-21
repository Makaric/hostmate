from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "prepare_public_export_repo.py"

spec = importlib.util.spec_from_file_location("prepare_public_export_repo", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def run_git(repo: Path, *args: str) -> str:
    result = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def write_minimal_source_repo(tmp_path: Path, *, with_agent_tail: bool = False) -> Path:
    repo = tmp_path / "source"
    (repo / "docs" / "public-readiness").mkdir(parents=True)
    (repo / "docs").mkdir(exist_ok=True)
    (repo / "src" / "hostmate").mkdir(parents=True)
    (repo / "README.md").write_text("# HostMate\n\nSee [Security](SECURITY.md).\n", encoding="utf-8")
    (repo / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
    (repo / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
    (repo / "docs" / "install-quickstart.md").write_text("# Install\n", encoding="utf-8")
    (repo / "docs" / "public-readiness" / "gitleaks-history-2026-05-16.json").write_text(
        '{"finding_count":0}\n',
        encoding="utf-8",
    )
    (repo / "src" / "hostmate" / "__init__.py").write_text("__version__ = '0.1.0'\n", encoding="utf-8")
    if with_agent_tail:
        (repo / "AGENTS.md").write_text("local-only agent instructions\n", encoding="utf-8")
    run_git(repo, "init", "-b", "main")
    run_git(repo, "add", ".")
    return repo


def test_prepare_public_export_repo_creates_clean_one_commit_repo(tmp_path: Path) -> None:
    source = write_minimal_source_repo(tmp_path)
    output = tmp_path / "public-export"

    report = module.prepare_public_export_repo(source, output)

    assert report["schema"] == "hostmate.public-export-repo.v1"
    assert report["status"] == "ready"
    assert report["branch"] == "main"
    assert report["commit_count"] == 1
    assert report["push_performed"] is False
    assert report["remote_url"] is None
    assert report["validation"]["valid_public_export"] is True
    assert (output / ".git").is_dir()
    assert run_git(output, "rev-list", "--count", "HEAD") == "1"
    assert run_git(output, "rev-parse", "--abbrev-ref", "HEAD") == "main"


def test_prepare_public_export_repo_blocks_invalid_export_before_commit(tmp_path: Path) -> None:
    source = write_minimal_source_repo(tmp_path, with_agent_tail=True)
    output = tmp_path / "public-export"

    try:
        module.prepare_public_export_repo(source, output)
    except module.PublicExportRepoError as exc:
        assert "sanitized export validation failed" in str(exc)
    else:
        raise AssertionError("invalid sanitized export should be blocked")

    assert not (output / ".git").exists()


def test_main_returns_json_for_prepared_repo(tmp_path: Path, capsys) -> None:
    source = write_minimal_source_repo(tmp_path)
    output = tmp_path / "public-export"

    assert module.main(["--repo-root", str(source), "--output-dir", str(output)]) == 0

    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "ready"
    assert report["commit_count"] == 1
    assert report["validation"]["finding_count"] == 0
