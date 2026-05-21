from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "private_beta_release_gate.py"
SPEC = importlib.util.spec_from_file_location("private_beta_release_gate", SCRIPT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load {SCRIPT_PATH}")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "pyproject.toml").write_text("[tool.pytest.ini_options]\n", encoding="utf-8")
    (repo / "scripts" / "verify_beta_freeze.py").write_text("print('ok')\n", encoding="utf-8")
    return repo


def test_default_gate_python_prefers_repo_windows_venv(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    python = repo / ".venv" / "Scripts" / "python.exe"
    python.parent.mkdir(parents=True)
    python.write_text("", encoding="utf-8")

    assert MODULE.default_gate_python(repo) == str(python)


def test_default_gate_python_prefers_repo_posix_venv(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    python = repo / ".venv" / "bin" / "python"
    python.parent.mkdir(parents=True)
    python.write_text("", encoding="utf-8")

    assert MODULE.default_gate_python(repo) == str(python)


def test_run_gate_runs_tests_then_freeze_verifier(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    calls: list[tuple[str, list[str], Path]] = []

    def fake_run_checked(label: str, args: list[str], *, cwd: Path) -> None:
        calls.append((label, args, cwd))

    monkeypatch.setattr(MODULE, "run_checked", fake_run_checked)
    monkeypatch.setattr(MODULE, "git_dirty_summary", lambda repo_root: "")
    monkeypatch.setattr(MODULE, "release_state_summary", lambda repo_root, python: "OK release state: frozen-current")
    monkeypatch.setattr(
        MODULE,
        "beta_bundle_rebuild_summary",
        lambda repo_root, python, *, allow_missing_artifacts: "OK beta bundle rebuild matches freeze manifest",
    )

    MODULE.run_gate(
        repo_root=repo,
        python="python",
        pytest_args=["tests/test_release_docs.py"],
        skip_tests=False,
        allow_missing_artifacts=False,
        allow_dirty=False,
    )

    assert calls == [
        ("pytest", ["python", "-m", "pytest", "tests/test_release_docs.py"], repo.resolve()),
        ("freeze manifest", ["python", str((repo / "scripts" / "verify_beta_freeze.py").resolve())], repo.resolve()),
    ]


def test_run_checked_reports_startup_errors(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def fail_run(*args, **kwargs):
        raise FileNotFoundError("missing executable")

    monkeypatch.setattr(MODULE.subprocess, "run", fail_run)

    with pytest.raises(MODULE.ReleaseGateError, match="pytest could not start"):
        MODULE.run_checked("pytest", ["missing-python", "-m", "pytest"], cwd=tmp_path)


def test_run_gate_can_skip_tests_and_allow_missing_artifacts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repo = make_repo(tmp_path)
    calls: list[list[str]] = []

    def fake_run_checked(label: str, args: list[str], *, cwd: Path) -> None:
        del label, cwd
        calls.append(args)

    monkeypatch.setattr(MODULE, "run_checked", fake_run_checked)
    monkeypatch.setattr(MODULE, "git_dirty_summary", lambda repo_root: "")
    monkeypatch.setattr(MODULE, "release_state_summary", lambda repo_root, python: "OK release state: frozen-current")
    monkeypatch.setattr(
        MODULE,
        "beta_bundle_rebuild_summary",
        lambda repo_root, python, *, allow_missing_artifacts: "WARN beta bundle rebuild: skipped",
    )

    MODULE.run_gate(
        repo_root=repo,
        python="python",
        pytest_args=[],
        skip_tests=True,
        allow_missing_artifacts=True,
        allow_dirty=False,
    )

    assert calls == [["python", str((repo / "scripts" / "verify_beta_freeze.py").resolve()), "--allow-missing"]]


def test_run_gate_rejects_dirty_tree(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    monkeypatch.setattr(MODULE, "run_checked", lambda *args, **kwargs: None)
    monkeypatch.setattr(MODULE, "git_dirty_summary", lambda repo_root: " M docs/beta-release.md")
    monkeypatch.setattr(MODULE, "release_state_summary", lambda repo_root, python: "OK release state: frozen-current")
    monkeypatch.setattr(
        MODULE,
        "beta_bundle_rebuild_summary",
        lambda repo_root, python, *, allow_missing_artifacts: "OK beta bundle rebuild matches freeze manifest",
    )

    with pytest.raises(MODULE.ReleaseGateError, match="working tree is not clean"):
        MODULE.run_gate(
            repo_root=repo,
            python="python",
            pytest_args=[],
            skip_tests=True,
            allow_missing_artifacts=False,
            allow_dirty=False,
        )


def test_run_gate_allows_dirty_tree_when_requested(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    monkeypatch.setattr(MODULE, "run_checked", lambda *args, **kwargs: None)
    monkeypatch.setattr(MODULE, "git_dirty_summary", lambda repo_root: " M docs/beta-release.md")
    monkeypatch.setattr(MODULE, "release_state_summary", lambda repo_root, python: "OK release state: frozen-current")
    monkeypatch.setattr(
        MODULE,
        "beta_bundle_rebuild_summary",
        lambda repo_root, python, *, allow_missing_artifacts: "OK beta bundle rebuild matches freeze manifest",
    )

    MODULE.run_gate(
        repo_root=repo,
        python="python",
        pytest_args=[],
        skip_tests=True,
        allow_missing_artifacts=False,
        allow_dirty=True,
    )


def test_main_returns_failure_for_bad_repo(tmp_path: Path) -> None:
    assert MODULE.main(["--repo-root", str(tmp_path), "--skip-tests"]) == 1


def test_main_strips_pytest_separator_before_run_gate(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    captured: dict[str, object] = {}

    def fake_run_gate(**kwargs: object) -> None:
        captured.update(kwargs)

    monkeypatch.setattr(MODULE, "run_gate", fake_run_gate)

    rc = MODULE.main(
        [
            "--repo-root",
            str(repo),
            "--python",
            "python",
            "--",
            "tests/test_release_docs.py",
            "-q",
        ]
    )

    assert rc == 0
    assert captured["pytest_args"] == ["tests/test_release_docs.py", "-q"]


def test_release_state_summary_warns_for_post_freeze_candidate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repo = make_repo(tmp_path)

    def fake_run(args: list[str], *, cwd: Path, capture_output: bool, text: bool):
        assert args[0] == "python"
        assert args[1].endswith("release_state.py")
        assert cwd == repo
        assert capture_output is True
        assert text is True
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                {
                    "status": "post-freeze-pending-validation",
                    "source_candidate_version": "0.1.0-80",
                    "frozen_beta_version": "0.1.0-79",
                    "packaged_validation_required": True,
                }
            ),
            stderr="",
        )

    monkeypatch.setattr(MODULE.subprocess, "run", fake_run)

    summary = MODULE.release_state_summary(repo, "python")

    assert summary.startswith("WARN release state: post-freeze-pending-validation")
    assert "0.1.0-80" in summary
    assert "0.1.0-79" in summary
    assert "packaged validation is required" in summary


def test_release_state_summary_warns_for_source_revision_drift(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repo = make_repo(tmp_path)

    def fake_run(args: list[str], *, cwd: Path, capture_output: bool, text: bool):
        del args, cwd, capture_output, text
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                {
                    "status": "post-freeze-source-drift",
                    "source_candidate_version": "0.1.0-86",
                    "frozen_beta_version": "0.1.0-86",
                    "packaged_validation_required": True,
                }
            ),
            stderr="",
        )

    monkeypatch.setattr(MODULE.subprocess, "run", fake_run)

    summary = MODULE.release_state_summary(repo, "python")

    assert summary.startswith("WARN release state: post-freeze-source-drift")
    assert "frozen beta 0.1.0-86 artifacts are complete" in summary
    assert "source revision metadata" in summary


def test_release_state_summary_warns_for_incomplete_frozen_artifacts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repo = make_repo(tmp_path)

    def fake_run(args: list[str], *, cwd: Path, capture_output: bool, text: bool):
        del args, cwd, capture_output, text
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                {
                    "status": "frozen-artifacts-incomplete",
                    "source_candidate_version": "0.1.0-80",
                    "frozen_beta_version": "0.1.0-80",
                    "packaged_validation_required": False,
                }
            ),
            stderr="",
        )

    monkeypatch.setattr(MODULE.subprocess, "run", fake_run)

    summary = MODULE.release_state_summary(repo, "python")

    assert summary == "WARN release state: frozen-artifacts-incomplete; inspect promotion blockers before handoff"


def test_load_release_state_rejects_invalid_json(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)

    def fake_run(args: list[str], *, cwd: Path, capture_output: bool, text: bool):
        del args, cwd, capture_output, text
        return SimpleNamespace(returncode=0, stdout="{not json", stderr="")

    monkeypatch.setattr(MODULE.subprocess, "run", fake_run)

    with pytest.raises(MODULE.ReleaseGateError, match="release state returned invalid JSON"):
        MODULE.load_release_state(repo, "python")


def test_load_release_state_reports_startup_errors(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)

    def fail_run(*args, **kwargs):
        raise FileNotFoundError("missing executable")

    monkeypatch.setattr(MODULE.subprocess, "run", fail_run)

    with pytest.raises(MODULE.ReleaseGateError, match="release state could not start"):
        MODULE.load_release_state(repo, "missing-python")


def test_load_release_state_rejects_non_object_json(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)

    def fake_run(args: list[str], *, cwd: Path, capture_output: bool, text: bool):
        del args, cwd, capture_output, text
        return SimpleNamespace(returncode=0, stdout='["not", "an", "object"]', stderr="")

    monkeypatch.setattr(MODULE.subprocess, "run", fake_run)

    with pytest.raises(MODULE.ReleaseGateError, match="release state returned a non-object JSON value"):
        MODULE.load_release_state(repo, "python")


def test_beta_bundle_rebuild_summary_skips_source_only_checkouts(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)

    summary = MODULE.beta_bundle_rebuild_summary(repo, "python", allow_missing_artifacts=True)

    assert summary == "WARN beta bundle rebuild: skipped because --allow-missing-artifacts was set"


def test_beta_bundle_rebuild_summary_fails_on_manifest_mismatch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repo = make_repo(tmp_path)
    expected_sha = hashlib.sha256(b"expected").hexdigest()
    actual_sha = hashlib.sha256(b"actual").hexdigest()

    monkeypatch.setattr(
        MODULE,
        "load_release_state",
        lambda repo_root, python: {
            "status": "frozen-current",
            "packaged_validation_required": False,
            "frozen_beta_version": "0.1.0-86",
            "frozen_beta_artifact": {"sha256": expected_sha},
        },
    )

    def fake_run(args: list[str], *, cwd: Path, capture_output: bool, text: bool):
        del cwd, capture_output, text
        output_root = Path(args[args.index("--output-root") + 1])
        output_root.mkdir(parents=True, exist_ok=True)
        (output_root / "hostmate-0.1.0-86-beta.zip").write_bytes(b"actual")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(MODULE.subprocess, "run", fake_run)

    with pytest.raises(MODULE.ReleaseGateError, match="beta bundle rebuild SHA-256 mismatch") as exc_info:
        MODULE.beta_bundle_rebuild_summary(repo, "python", allow_missing_artifacts=False)

    assert expected_sha in str(exc_info.value)
    assert actual_sha in str(exc_info.value)
    assert "rebuild dist/beta" in str(exc_info.value)
    assert "rerun bundle evidence and lab installer smoke" in str(exc_info.value)


def test_beta_bundle_rebuild_summary_reports_startup_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repo = make_repo(tmp_path)
    expected_sha = hashlib.sha256(b"bundle").hexdigest()

    monkeypatch.setattr(
        MODULE,
        "load_release_state",
        lambda repo_root, python: {
            "status": "frozen-current",
            "packaged_validation_required": False,
            "frozen_beta_version": "0.1.0-86",
            "frozen_beta_artifact": {"sha256": expected_sha},
        },
    )

    def fail_run(*args, **kwargs):
        raise FileNotFoundError("missing executable")

    monkeypatch.setattr(MODULE.subprocess, "run", fail_run)

    with pytest.raises(MODULE.ReleaseGateError, match="beta bundle rebuild could not start"):
        MODULE.beta_bundle_rebuild_summary(repo, "missing-python", allow_missing_artifacts=False)


def test_beta_bundle_rebuild_summary_accepts_matching_rebuild(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repo = make_repo(tmp_path)
    expected_sha = hashlib.sha256(b"bundle").hexdigest()

    monkeypatch.setattr(
        MODULE,
        "load_release_state",
        lambda repo_root, python: {
            "status": "frozen-current",
            "packaged_validation_required": False,
            "frozen_beta_version": "0.1.0-86",
            "frozen_beta_artifact": {"sha256": expected_sha},
        },
    )

    def fake_run(args: list[str], *, cwd: Path, capture_output: bool, text: bool):
        del cwd, capture_output, text
        output_root = Path(args[args.index("--output-root") + 1])
        output_root.mkdir(parents=True, exist_ok=True)
        (output_root / "hostmate-0.1.0-86-beta.zip").write_bytes(b"bundle")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(MODULE.subprocess, "run", fake_run)

    summary = MODULE.beta_bundle_rebuild_summary(repo, "python", allow_missing_artifacts=False)

    assert summary == f"OK beta bundle rebuild matches freeze manifest: {expected_sha}"
