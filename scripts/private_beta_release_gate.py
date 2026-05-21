from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path


class ReleaseGateError(Exception):
    pass


def command_text(args: list[str]) -> str:
    return " ".join(args)


def run_checked(label: str, args: list[str], *, cwd: Path) -> None:
    print(f"==> {label}: {command_text(args)}", flush=True)
    try:
        result = subprocess.run(args, cwd=cwd)
    except OSError as exc:
        raise ReleaseGateError(f"{label} could not start: {exc}") from exc
    if result.returncode != 0:
        raise ReleaseGateError(f"{label} failed with exit code {result.returncode}")


def git_dirty_summary(repo_root: Path) -> str:
    if not (repo_root / ".git").exists():
        return ""
    result = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise ReleaseGateError(f"git status failed with exit code {result.returncode}: {result.stderr.strip()}")
    return result.stdout.strip()


def default_gate_python(repo_root: Path) -> str:
    """Prefer the repo venv so `python scripts/...` does not depend on PATH."""
    repo_root = repo_root.resolve()
    candidates = [
        repo_root / ".venv" / "Scripts" / "python.exe",
        repo_root / ".venv" / "bin" / "python",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return sys.executable


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_release_state(repo_root: Path, python: str) -> dict[str, object]:
    script = repo_root / "scripts" / "release_state.py"
    try:
        result = subprocess.run(
            [python, str(script), "--repo-root", str(repo_root)],
            cwd=repo_root,
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        raise ReleaseGateError(f"release state could not start: {exc}") from exc
    if result.returncode != 0:
        raise ReleaseGateError(f"release state failed with exit code {result.returncode}: {result.stdout}{result.stderr}")

    try:
        loaded = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise ReleaseGateError(f"release state returned invalid JSON: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ReleaseGateError("release state returned a non-object JSON value")
    return loaded


def release_state_summary(repo_root: Path, python: str) -> str:
    state = load_release_state(repo_root, python)

    status = state.get("status")
    source_version = state.get("source_candidate_version")
    frozen_version = state.get("frozen_beta_version")
    if status == "post-freeze-source-drift":
        return (
            f"WARN release state: {status}; frozen beta {frozen_version} artifacts are complete, "
            "but source revision metadata does not match current HEAD"
        )
    if state.get("packaged_validation_required"):
        return (
            f"WARN release state: {status}; source candidate {source_version} is ahead of "
            f"frozen beta {frozen_version}; packaged validation is required before promotion"
        )
    if status != "frozen-current":
        return f"WARN release state: {status}; inspect promotion blockers before handoff"
    return f"OK release state: {status}; source candidate matches frozen beta {frozen_version}"


def beta_bundle_rebuild_summary(repo_root: Path, python: str, *, allow_missing_artifacts: bool) -> str:
    if allow_missing_artifacts:
        return "WARN beta bundle rebuild: skipped because --allow-missing-artifacts was set"

    state = load_release_state(repo_root, python)
    status = state.get("status")
    if status != "frozen-current" or state.get("packaged_validation_required"):
        return f"WARN beta bundle rebuild: skipped because release state is {status}"

    version = state.get("frozen_beta_version")
    artifact = state.get("frozen_beta_artifact")
    if not isinstance(version, str) or not version:
        raise ReleaseGateError("release state did not include frozen_beta_version")
    if not isinstance(artifact, dict):
        raise ReleaseGateError("release state did not include frozen_beta_artifact")
    expected_sha = artifact.get("sha256")
    if not isinstance(expected_sha, str) or not expected_sha:
        raise ReleaseGateError("release state did not include frozen beta zip SHA-256")

    builder = repo_root / "scripts" / "build_beta_bundle.py"
    with tempfile.TemporaryDirectory(prefix="hostmate-beta-bundle-rebuild-") as tmp:
        output_root = Path(tmp)
        try:
            result = subprocess.run(
                [
                    python,
                    str(builder),
                    "--repo-root",
                    str(repo_root),
                    "--output-root",
                    str(output_root),
                    "--zip",
                ],
                cwd=repo_root,
                capture_output=True,
                text=True,
            )
        except OSError as exc:
            raise ReleaseGateError(f"beta bundle rebuild could not start: {exc}") from exc
        if result.returncode != 0:
            raise ReleaseGateError(
                "beta bundle rebuild failed with exit code "
                f"{result.returncode}: {result.stdout}{result.stderr}"
            )
        rebuilt_zip = output_root / f"hostmate-{version}-beta.zip"
        if not rebuilt_zip.is_file():
            raise ReleaseGateError(f"beta bundle rebuild did not create {rebuilt_zip}")
        actual_sha = sha256_file(rebuilt_zip)

    if actual_sha != expected_sha:
        raise ReleaseGateError(
            "beta bundle rebuild SHA-256 mismatch: "
            f"expected {expected_sha}, got {actual_sha}; "
            "rebuild dist/beta, rerun bundle evidence and lab installer smoke, then update the freeze manifest"
        )
    return f"OK beta bundle rebuild matches freeze manifest: {expected_sha}"


def run_gate(
    *,
    repo_root: Path,
    python: str,
    pytest_args: list[str],
    skip_tests: bool,
    allow_missing_artifacts: bool,
    allow_dirty: bool,
) -> None:
    repo_root = repo_root.resolve()
    if not (repo_root / "pyproject.toml").exists():
        raise ReleaseGateError(f"repo root does not look like HostMate: {repo_root}")

    if not skip_tests:
        run_checked("pytest", [python, "-m", "pytest", *pytest_args], cwd=repo_root)

    verifier = repo_root / "scripts" / "verify_beta_freeze.py"
    verify_args = [python, str(verifier)]
    if allow_missing_artifacts:
        verify_args.append("--allow-missing")
    run_checked("freeze manifest", verify_args, cwd=repo_root)
    print(release_state_summary(repo_root, python), flush=True)
    print(beta_bundle_rebuild_summary(repo_root, python, allow_missing_artifacts=allow_missing_artifacts), flush=True)

    dirty = git_dirty_summary(repo_root)
    if dirty and not allow_dirty:
        raise ReleaseGateError("working tree is not clean; commit or stash changes before handoff:\n" + dirty)

    print("OK private beta release gate passed", flush=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="private_beta_release_gate")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument(
        "--python",
        default=None,
        help="Python interpreter for pytest and manifest verification; defaults to the repo .venv when present",
    )
    parser.add_argument("--skip-tests", action="store_true", help="only verify the freeze manifest and git state")
    parser.add_argument(
        "--allow-missing-artifacts",
        action="store_true",
        help="pass --allow-missing to verify_beta_freeze.py for source-only checkouts without dist artifacts",
    )
    parser.add_argument("--allow-dirty", action="store_true", help="do not fail when git status is not clean")
    parser.add_argument(
        "pytest_args",
        nargs=argparse.REMAINDER,
        help="optional pytest arguments, for example: -- tests/test_release_docs.py",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    pytest_args = args.pytest_args
    if pytest_args and pytest_args[0] == "--":
        pytest_args = pytest_args[1:]
    repo_root = args.repo_root.resolve()
    python = args.python or default_gate_python(repo_root)
    try:
        run_gate(
            repo_root=repo_root,
            python=python,
            pytest_args=pytest_args,
            skip_tests=args.skip_tests,
            allow_missing_artifacts=args.allow_missing_artifacts,
            allow_dirty=args.allow_dirty,
        )
    except ReleaseGateError as exc:
        print(f"FAIL {exc}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
