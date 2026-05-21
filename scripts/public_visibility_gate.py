from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from prepare_public_export_repo import PublicExportRepoError, prepare_public_export_repo  # noqa: E402
from public_readiness_report import build_public_readiness_report  # noqa: E402


SCHEMA = "hostmate.public-visibility-gate.v1"
DEFAULT_SECRET_SCAN_EVIDENCE = Path("docs/public-readiness/gitleaks-history-2026-05-16.json")
DEFAULT_EVIDENCE_DECISION = Path("docs/public-readiness/public-export-decision.json")
SECRET_SCAN_MODES = ("skip", "local", "docker", "auto")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")


class PublicVisibilityGateError(Exception):
    pass


def run_git(args: list[str], *, cwd: Path) -> str:
    result = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit status {result.returncode}"
        raise PublicVisibilityGateError(f"git {' '.join(args)} failed in {cwd}: {detail}")
    return result.stdout.strip()


def run_command(args: list[str], *, cwd: Path | None = None) -> dict[str, Any]:
    result = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    return {
        "command": args,
        "returncode": result.returncode,
        "stdout_tail": command_output_tail(result.stdout),
        "stderr_tail": command_output_tail(result.stderr),
    }


def command_output_tail(text: str) -> list[str]:
    return [ANSI_ESCAPE_RE.sub("", line) for line in text.strip().splitlines()[-8:]]


def remote_urls(repo_root: Path) -> list[str]:
    output = run_git(["remote", "-v"], cwd=repo_root)
    return [line for line in output.splitlines() if line.strip()]


def selected_secret_scan_mode(mode: str) -> str | None:
    if mode == "skip":
        return None
    if mode == "local":
        return "local" if shutil.which("gitleaks") else None
    if mode == "docker":
        return "docker" if shutil.which("docker") else None
    if mode == "auto":
        if shutil.which("gitleaks"):
            return "local"
        if shutil.which("docker"):
            return "docker"
        return None
    raise ValueError(f"unsupported secret scan mode: {mode}")


def gitleaks_commands(export_root: Path, mode: str) -> list[list[str]]:
    if mode == "local":
        return [
            ["gitleaks", "dir", str(export_root), "--no-banner", "--redact"],
            ["gitleaks", "detect", "--source", str(export_root), "--no-banner", "--redact"],
        ]
    if mode == "docker":
        mount = f"{export_root}:/repo:ro"
        return [
            [
                "docker",
                "run",
                "--rm",
                "-v",
                mount,
                "zricethezav/gitleaks:latest",
                "dir",
                "/repo",
                "--no-banner",
                "--redact",
            ],
            [
                "docker",
                "run",
                "--rm",
                "-v",
                mount,
                "zricethezav/gitleaks:latest",
                "detect",
                "--source",
                "/repo",
                "--no-banner",
                "--redact",
            ],
        ]
    raise ValueError(f"unsupported resolved secret scan mode: {mode}")


def live_secret_scan(export_root: Path, *, mode: str) -> dict[str, Any]:
    resolved_mode = selected_secret_scan_mode(mode)
    if mode == "skip":
        return {
            "requested_mode": mode,
            "resolved_mode": None,
            "status": "skipped",
            "clean": None,
            "scans": [],
        }
    if resolved_mode is None:
        return {
            "requested_mode": mode,
            "resolved_mode": None,
            "status": "unavailable",
            "clean": False,
            "scans": [],
        }

    scans = [run_command(command) for command in gitleaks_commands(export_root, resolved_mode)]
    clean = all(scan["returncode"] == 0 for scan in scans)
    return {
        "requested_mode": mode,
        "resolved_mode": resolved_mode,
        "status": "clean" if clean else "blocked",
        "clean": clean,
        "scans": scans,
    }


def build_public_visibility_gate(
    repo_root: Path,
    output_dir: Path,
    *,
    branch: str = "main",
    secret_scan_mode: str = "skip",
    require_live_secret_scan: bool = False,
) -> dict[str, Any]:
    output_dir = output_dir.resolve()
    export_repo = prepare_public_export_repo(repo_root, output_dir, branch=branch)
    readiness = build_public_readiness_report(
        output_dir,
        secret_scan_evidence=DEFAULT_SECRET_SCAN_EVIDENCE,
        evidence_decision=DEFAULT_EVIDENCE_DECISION,
    )
    remotes = remote_urls(output_dir)
    secret_scan = live_secret_scan(output_dir, mode=secret_scan_mode)

    blockers: list[str] = []
    if export_repo["status"] != "ready":
        blockers.append("sanitized export repo was not prepared successfully")
    if not export_repo["validation"]["valid_public_export"]:
        blockers.append("sanitized export validation failed")
    if export_repo["commit_count"] != 1:
        blockers.append(f"sanitized export repo must have exactly one commit; found {export_repo['commit_count']}")
    if export_repo["push_performed"]:
        blockers.append("sanitized export helper reported a push")
    if export_repo["remote_url"] is not None:
        blockers.append("sanitized export helper reported a remote URL")
    if remotes:
        blockers.append("sanitized export repo has configured git remotes")
    if not readiness["ready_for_public_visibility"]:
        blockers.extend(f"public readiness: {blocker}" for blocker in readiness["blockers"])
    if require_live_secret_scan and secret_scan["clean"] is not True:
        blockers.append("live secret scan is required but did not pass")
    if secret_scan["clean"] is False:
        blockers.append(f"live secret scan did not pass: {secret_scan['status']}")

    ready = not blockers
    return {
        "schema": SCHEMA,
        "status": "ready" if ready else "blocked",
        "ready_for_public_visibility": ready,
        "publication_performed": False,
        "output_dir": str(output_dir),
        "branch": export_repo["branch"],
        "commit": export_repo["commit"],
        "commit_count": export_repo["commit_count"],
        "remote_count": len(remotes),
        "remotes": remotes,
        "live_secret_scan_required": require_live_secret_scan,
        "live_secret_scan": secret_scan,
        "export_repo": export_repo,
        "public_readiness": {
            "schema": readiness["schema"],
            "status": readiness["status"],
            "ready_for_public_visibility": readiness["ready_for_public_visibility"],
            "blockers": readiness["blockers"],
            "manual_gates": readiness["manual_gates"],
        },
        "manual_gates": readiness["manual_gates"],
        "blockers": blockers,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="public_visibility_gate")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--branch", default="main")
    parser.add_argument(
        "--secret-scan-mode",
        choices=SECRET_SCAN_MODES,
        default="skip",
        help="optionally run gitleaks against the dry-run export repo using a local binary or Docker",
    )
    parser.add_argument(
        "--require-live-secret-scan",
        action="store_true",
        help="block the gate unless the live gitleaks tree/history scan passes",
    )
    parser.add_argument(
        "--report-output",
        type=Path,
        default=None,
        help="optional path for writing the public visibility gate JSON report",
    )
    parser.add_argument(
        "--fail-if-blocked",
        action="store_true",
        help="exit with status 1 when the dry-run public visibility gate is blocked",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = build_public_visibility_gate(
            args.repo_root,
            args.output_dir,
            branch=args.branch,
            secret_scan_mode=args.secret_scan_mode,
            require_live_secret_scan=args.require_live_secret_scan,
        )
        if args.report_output is not None:
            args.report_output.parent.mkdir(parents=True, exist_ok=True)
            args.report_output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, RuntimeError, ValueError, PublicExportRepoError, PublicVisibilityGateError) as exc:
        print(f"FAIL {exc}", flush=True)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True), flush=True)
    if args.fail_if_blocked and not report["ready_for_public_visibility"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
