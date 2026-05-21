from __future__ import annotations

import importlib.util
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "run_dependency_audit.py"
SPEC = importlib.util.spec_from_file_location("run_dependency_audit", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_lock_pins_from_text_ignores_comments_and_deduplicates_names() -> None:
    pins = MODULE.lock_pins_from_text(
        "\n".join(
            [
                "# generated lock",
                "Example_Pkg==1.0.0",
                "example-pkg==2.0.0",
                "other==3.0.0 --hash=sha256:abc",
                "not-a-pin>=1",
            ]
        )
    )

    assert pins == ["Example_Pkg==1.0.0", "other==3.0.0"]


def test_audit_command_uses_repo_local_cache_dir(tmp_path: Path) -> None:
    command = MODULE.build_audit_command(
        requirement_path=tmp_path / "requirements.txt",
        output_path=tmp_path / "audit.json",
        cache_dir=tmp_path / "pip-audit-cache",
    )

    assert "--cache-dir" in command
    assert str(tmp_path / "pip-audit-cache") in command
    assert "--progress-spinner" in command
    assert "off" in command


def test_audit_command_appends_no_deps_for_lock_pin_scan(tmp_path: Path) -> None:
    command = MODULE.build_audit_command(
        requirement_path=tmp_path / "lock-pins.txt",
        output_path=tmp_path / "audit.json",
        cache_dir=tmp_path / "pip-audit-cache",
        no_deps=True,
    )

    assert command[-1] == "--no-deps"


def test_audit_summary_uses_repo_relative_paths(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    result = {
        "command": [
            str(repo_root / ".venv" / "bin" / "python"),
            "-m",
            "pip_audit",
            "-r",
            str(repo_root / "debian" / "requirements.txt"),
            "--cache-dir",
            str(repo_root / ".runtime" / "security" / "pip-audit-cache"),
        ],
        "returncode": 0,
        "stdout": "",
        "stderr": "No known vulnerabilities found\n",
    }

    summary = MODULE.summarize_audit_result(result, repo_root)

    assert summary["command"] == [
        ".venv/bin/python",
        "-m",
        "pip_audit",
        "-r",
        "debian/requirements.txt",
        "--cache-dir",
        ".runtime/security/pip-audit-cache",
    ]


def test_main_reports_missing_lockfile_without_traceback(tmp_path: Path, capsys) -> None:
    repo_root = tmp_path / "repo"
    (repo_root / "debian").mkdir(parents=True)
    (repo_root / "debian" / "hostmate-venv.requirements.txt").write_text("fastapi==1.0.0\n", encoding="utf-8")

    rc = MODULE.main(["--repo-root", str(repo_root), "--candidate", "0.1.0-test"])

    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "hostmate-venv.lock.txt" in captured.out
    assert captured.err == ""
