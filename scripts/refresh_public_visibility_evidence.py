from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from public_visibility_gate import build_public_visibility_gate  # noqa: E402


SCHEMA = "hostmate.public-visibility-evidence.v1"
DEFAULT_EVIDENCE_OUTPUT = Path("docs/public-readiness/public-visibility-gate-2026-05-16.json")
COMMITS_SCANNED_RE = re.compile(r"\b(?P<count>[0-9]+) commits scanned\b")


class RefreshPublicVisibilityEvidenceError(Exception):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def repo_relative_path(repo_root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def scan_kind(scan: dict[str, Any]) -> str:
    command = scan.get("command")
    if isinstance(command, list):
        if "detect" in command:
            return "history"
        if "dir" in command:
            return "filesystem"
    return "unknown"


def summarized_scan(scan: dict[str, Any]) -> dict[str, Any]:
    kind = scan_kind(scan)
    stderr_tail = scan.get("stderr_tail", [])
    lines = stderr_tail if isinstance(stderr_tail, list) else []
    commits_scanned: int | None = None
    for line in lines:
        if not isinstance(line, str):
            continue
        match = COMMITS_SCANNED_RE.search(line)
        if match is not None:
            commits_scanned = int(match.group("count"))
            break
    return {
        "kind": kind,
        "tool": "gitleaks",
        "returncode": scan.get("returncode"),
        "leaks_found": scan.get("returncode") != 0,
        "commits_scanned": commits_scanned,
    }


def public_visibility_evidence(gate: dict[str, Any]) -> dict[str, Any]:
    export_repo = gate["export_repo"]
    validation = export_repo["validation"]
    readiness = gate["public_readiness"]
    live_secret_scan = gate["live_secret_scan"]

    return {
        "schema": SCHEMA,
        "status": gate["status"],
        "ready_for_public_visibility": gate["ready_for_public_visibility"],
        "publication_performed": gate["publication_performed"],
        "blockers": gate["blockers"],
        "export_repo": {
            "branch": gate["branch"],
            "commit_count": gate["commit_count"],
            "remote_count": gate["remote_count"],
            "validation": {
                "status": validation["status"],
                "finding_count": validation["finding_count"],
                "valid_public_export": validation["valid_public_export"],
            },
        },
        "public_readiness": {
            "status": readiness["status"],
            "ready_for_public_visibility": readiness["ready_for_public_visibility"],
            "blockers": readiness["blockers"],
        },
        "live_secret_scan": {
            "required": gate["live_secret_scan_required"],
            "requested_mode": live_secret_scan["requested_mode"],
            "resolved_mode": live_secret_scan["resolved_mode"],
            "status": live_secret_scan["status"],
            "clean": live_secret_scan["clean"],
            "scans": [summarized_scan(scan) for scan in live_secret_scan["scans"]],
        },
        "manual_gates": gate["manual_gates"],
    }


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def refresh_public_visibility_evidence(
    repo_root: Path,
    *,
    output_dir: Path,
    evidence_output: Path | None = None,
    secret_scan_mode: str = "docker",
    require_live_secret_scan: bool = True,
) -> dict[str, Any]:
    repo_root = repo_root.resolve()
    evidence_output = (evidence_output or repo_root / DEFAULT_EVIDENCE_OUTPUT).resolve()
    gate = build_public_visibility_gate(
        repo_root,
        output_dir,
        secret_scan_mode=secret_scan_mode,
        require_live_secret_scan=require_live_secret_scan,
    )
    evidence = public_visibility_evidence(gate)
    write_json(evidence_output, evidence)
    evidence_sha256 = sha256_file(evidence_output)

    return {
        "schema": "hostmate.public-visibility-evidence-refresh.v1",
        "status": evidence["status"],
        "ready_for_public_visibility": evidence["ready_for_public_visibility"],
        "evidence_path": repo_relative_path(repo_root, evidence_output),
        "evidence_sha256": evidence_sha256,
        "export_commit": gate["commit"],
        "live_secret_scan_status": evidence["live_secret_scan"]["status"],
        "blockers": evidence["blockers"],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="refresh_public_visibility_evidence")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--evidence-output", type=Path, default=None)
    parser.add_argument("--secret-scan-mode", choices=("local", "docker", "auto"), default="docker")
    parser.add_argument(
        "--allow-missing-live-secret-scan",
        action="store_true",
        help="write evidence even when the live gitleaks scan is skipped or unavailable",
    )
    parser.add_argument(
        "--fail-if-blocked",
        action="store_true",
        help="exit with status 1 when the refreshed public visibility evidence is blocked",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = refresh_public_visibility_evidence(
            args.repo_root,
            output_dir=args.output_dir,
            evidence_output=args.evidence_output,
            secret_scan_mode=args.secret_scan_mode,
            require_live_secret_scan=not args.allow_missing_live_secret_scan,
        )
    except (OSError, RuntimeError, ValueError, RefreshPublicVisibilityEvidenceError) as exc:
        print(f"FAIL {exc}", flush=True)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True), flush=True)
    if args.fail_if_blocked and not report["ready_for_public_visibility"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
