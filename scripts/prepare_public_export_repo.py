from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_public_export import build_public_export  # noqa: E402
from validate_public_export import validate_public_export  # noqa: E402


SCHEMA = "hostmate.public-export-repo.v1"
DEFAULT_COMMIT_MESSAGE = "Initial sanitized HostMate public export"
DEFAULT_AUTHOR_NAME = "HostMate Export"
DEFAULT_AUTHOR_EMAIL = "hostmate-export@example.invalid"


class PublicExportRepoError(Exception):
    pass


def run_git(args: list[str], *, cwd: Path) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit status {result.returncode}"
        raise PublicExportRepoError(f"git {' '.join(args)} failed in {cwd}: {detail}")
    return result.stdout.strip()


def validation_summary(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": report["schema"],
        "status": report["status"],
        "valid_public_export": report["valid_public_export"],
        "finding_count": report["finding_count"],
    }


def manifest_summary(manifest: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": manifest["schema"],
        "included_count": manifest["included_count"],
        "excluded_count": manifest["excluded_count"],
        "included_generated_paths": manifest["included_generated_paths"],
        "public_replacement_count": manifest["public_replacement_count"],
    }


def prepare_public_export_repo(
    repo_root: Path,
    output_dir: Path,
    *,
    branch: str = "main",
    commit_message: str = DEFAULT_COMMIT_MESSAGE,
    author_name: str = DEFAULT_AUTHOR_NAME,
    author_email: str = DEFAULT_AUTHOR_EMAIL,
) -> dict[str, Any]:
    output_dir = output_dir.resolve()
    manifest = build_public_export(repo_root, output_dir)
    validation = validate_public_export(output_dir)
    if not validation["valid_public_export"]:
        raise PublicExportRepoError(
            f"sanitized export validation failed with {validation['finding_count']} finding(s)"
        )

    run_git(["init", "-b", branch], cwd=output_dir)
    run_git(["add", "."], cwd=output_dir)
    run_git(
        [
            "-c",
            f"user.name={author_name}",
            "-c",
            f"user.email={author_email}",
            "commit",
            "-m",
            commit_message,
        ],
        cwd=output_dir,
    )
    commit = run_git(["rev-parse", "HEAD"], cwd=output_dir)
    commit_count = int(run_git(["rev-list", "--count", "HEAD"], cwd=output_dir))

    return {
        "schema": SCHEMA,
        "status": "ready",
        "output_dir": str(output_dir),
        "branch": branch,
        "commit": commit,
        "commit_count": commit_count,
        "push_performed": False,
        "remote_url": None,
        "publish_note": "No GitHub repository was created or pushed by this helper.",
        "export_manifest": manifest_summary(manifest),
        "validation": validation_summary(validation),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="prepare_public_export_repo")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--branch", default="main")
    parser.add_argument("--commit-message", default=DEFAULT_COMMIT_MESSAGE)
    parser.add_argument("--author-name", default=DEFAULT_AUTHOR_NAME)
    parser.add_argument("--author-email", default=DEFAULT_AUTHOR_EMAIL)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = prepare_public_export_repo(
            args.repo_root,
            args.output_dir,
            branch=args.branch,
            commit_message=args.commit_message,
            author_name=args.author_name,
            author_email=args.author_email,
        )
    except (OSError, RuntimeError, ValueError, PublicExportRepoError) as exc:
        print(f"FAIL {exc}", flush=True)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
