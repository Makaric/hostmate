from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


SCHEMA = "hostmate.public-publish-guard.v1"
DEFAULT_EVIDENCE = Path("docs/public-readiness/public-visibility-gate-2026-05-16.json")


class PublicPublishGuardError(Exception):
    pass


def load_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PublicPublishGuardError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise PublicPublishGuardError(f"{path}: top-level JSON value must be an object")
    return payload


def evidence_blockers(evidence: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    if evidence.get("schema") != "hostmate.public-visibility-evidence.v1":
        blockers.append("public visibility evidence schema is invalid")
    if evidence.get("status") != "ready" or evidence.get("ready_for_public_visibility") is not True:
        blockers.append("public visibility evidence is not ready")
    if evidence.get("publication_performed") is not False:
        blockers.append("public visibility evidence must not report an existing publication")
    if evidence.get("blockers"):
        blockers.append("public visibility evidence contains blockers")

    export_repo = evidence.get("export_repo")
    if not isinstance(export_repo, dict):
        blockers.append("public visibility evidence is missing export_repo")
    else:
        if export_repo.get("commit_count") != 1:
            blockers.append("sanitized export evidence must describe a one-commit repo")
        if export_repo.get("remote_count") != 0:
            blockers.append("sanitized export evidence must have zero remotes")
        validation = export_repo.get("validation")
        if not isinstance(validation, dict) or validation.get("valid_public_export") is not True:
            blockers.append("sanitized export validation evidence is not clean")

    public_readiness = evidence.get("public_readiness")
    if not isinstance(public_readiness, dict) or public_readiness.get("ready_for_public_visibility") is not True:
        blockers.append("public readiness evidence is not ready")

    live_secret_scan = evidence.get("live_secret_scan")
    if not isinstance(live_secret_scan, dict):
        blockers.append("public visibility evidence is missing live_secret_scan")
    else:
        if live_secret_scan.get("required") is not True:
            blockers.append("live secret scan evidence must be required")
        if live_secret_scan.get("clean") is not True or live_secret_scan.get("status") != "clean":
            blockers.append("live secret scan evidence is not clean")
        scans = live_secret_scan.get("scans")
        if not isinstance(scans, list):
            blockers.append("live secret scan evidence is missing scan list")
        else:
            kinds = {scan.get("kind") for scan in scans if isinstance(scan, dict)}
            if {"filesystem", "history"} - kinds:
                blockers.append("live secret scan evidence must include filesystem and history scans")
            for scan in scans:
                if not isinstance(scan, dict):
                    blockers.append("live secret scan evidence has malformed scan entry")
                    continue
                if scan.get("returncode") != 0 or scan.get("leaks_found") is not False:
                    blockers.append(f"live secret scan {scan.get('kind', 'unknown')} did not pass cleanly")

    return blockers


def build_public_publish_guard(
    repo_root: Path,
    *,
    evidence_path: Path | None = None,
    confirm_license: bool = False,
    confirm_readme_positioning: bool = False,
    confirm_private_assets_excluded: bool = False,
    confirm_security_policy: bool = False,
    confirm_sanitized_export_only: bool = False,
) -> dict[str, Any]:
    repo_root = repo_root.resolve()
    evidence_path = (evidence_path or repo_root / DEFAULT_EVIDENCE).resolve()
    evidence = load_json(evidence_path)

    blockers = evidence_blockers(evidence)
    confirmations = {
        "license_apache_2_0": confirm_license,
        "public_readme_positioning": confirm_readme_positioning,
        "private_beta_assets_excluded": confirm_private_assets_excluded,
        "security_policy_active": confirm_security_policy,
        "sanitized_export_only": confirm_sanitized_export_only,
    }
    for name, confirmed in confirmations.items():
        if not confirmed:
            blockers.append(f"manual confirmation missing: {name}")

    ready = not blockers
    return {
        "schema": SCHEMA,
        "status": "ready" if ready else "blocked",
        "ready_for_public_publish": ready,
        "publication_performed": False,
        "allowed_publish_strategy": "new sanitized one-commit public repository" if ready else None,
        "blocked_publish_strategy": "do not make the current private repository/history public directly",
        "evidence_path": str(evidence_path.relative_to(repo_root) if repo_root in evidence_path.parents else evidence_path),
        "confirmations": confirmations,
        "evidence_summary": {
            "status": evidence.get("status"),
            "ready_for_public_visibility": evidence.get("ready_for_public_visibility"),
            "export_commit_count": evidence.get("export_repo", {}).get("commit_count")
            if isinstance(evidence.get("export_repo"), dict)
            else None,
            "export_remote_count": evidence.get("export_repo", {}).get("remote_count")
            if isinstance(evidence.get("export_repo"), dict)
            else None,
            "live_secret_scan_status": evidence.get("live_secret_scan", {}).get("status")
            if isinstance(evidence.get("live_secret_scan"), dict)
            else None,
        },
        "blockers": blockers,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="public_publish_guard")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--evidence", type=Path, default=None)
    parser.add_argument("--confirm-license", action="store_true")
    parser.add_argument("--confirm-readme-positioning", action="store_true")
    parser.add_argument("--confirm-private-assets-excluded", action="store_true")
    parser.add_argument("--confirm-security-policy", action="store_true")
    parser.add_argument("--confirm-sanitized-export-only", action="store_true")
    parser.add_argument("--fail-if-blocked", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = build_public_publish_guard(
            args.repo_root,
            evidence_path=args.evidence,
            confirm_license=args.confirm_license,
            confirm_readme_positioning=args.confirm_readme_positioning,
            confirm_private_assets_excluded=args.confirm_private_assets_excluded,
            confirm_security_policy=args.confirm_security_policy,
            confirm_sanitized_export_only=args.confirm_sanitized_export_only,
        )
    except (OSError, PublicPublishGuardError) as exc:
        print(f"FAIL {exc}", flush=True)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True), flush=True)
    if args.fail_if_blocked and not report["ready_for_public_publish"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
