from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any


SCHEMA = "hostmate.release-state.v1"
CHANGELOG_VERSION_RE = re.compile(r"^hostmate \((?P<version>[^)]+)\)")
RELEASE_METADATA_ONLY_PATHS = {
    ".github/ISSUE_TEMPLATE/bug_report.md",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/ISSUE_TEMPLATE/private_beta_feedback.md",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "LICENSE",
    "README.md",
    "SECURITY.md",
    "docs/beta-freeze-manifest.json",
    "docs/public-readiness/gitleaks-history-2026-05-16.json",
    "docs/public-readiness/live-evidence-decision-2026-05-16.json",
    "docs/public-readiness/public-visibility-gate-2026-05-16.json",
    "scripts/build_public_export.py",
    "scripts/build_beta_bundle.py",
    "scripts/lab_beta_installer_smoke.py",
    "scripts/private_beta_install.sh",
    "scripts/private_beta_preflight.sh",
    "scripts/private_beta_readiness_report.py",
    "scripts/private_beta_release_channel_gate.py",
    "scripts/private_beta_release_gate.py",
    "scripts/verify_private_beta_artifact.py",
    "scripts/prepare_public_export_repo.py",
    "scripts/public_publish_guard.py",
    "scripts/public_readiness_report.py",
    "scripts/public_visibility_gate.py",
    "scripts/refresh_public_visibility_evidence.py",
    "scripts/refresh_beta_bundle_evidence.py",
    "scripts/refresh_debian_lock.py",
    "scripts/release_state.py",
    "scripts/run_dependency_audit.py",
    "scripts/validate_public_export.py",
    "scripts/validate_remote_browser_access.py",
    "scripts/verify_beta_freeze.py",
    "tests/test_beta_bundle_script.py",
    "tests/test_lab_beta_installer_smoke_script.py",
    "tests/test_packaging_lock.py",
    "tests/test_private_beta_install_script.py",
    "tests/test_private_beta_preflight_script.py",
    "tests/test_private_beta_readiness_report_script.py",
    "tests/test_private_beta_release_channel_gate_script.py",
    "tests/test_private_beta_release_gate_script.py",
    "tests/test_verify_private_beta_artifact_script.py",
    "tests/test_prepare_public_export_repo_script.py",
    "tests/test_public_publish_guard_script.py",
    "tests/test_public_export_script.py",
    "tests/test_public_readiness_report_script.py",
    "tests/test_public_visibility_gate_script.py",
    "tests/test_refresh_public_visibility_evidence_script.py",
    "tests/test_refresh_beta_bundle_evidence_script.py",
    "tests/test_release_docs.py",
    "tests/test_release_state.py",
    "tests/test_run_dependency_audit_script.py",
    "tests/test_validate_public_export_script.py",
    "tests/test_remote_browser_access_validation_script.py",
    "tests/test_verify_beta_freeze_script.py",
}


class ReleaseStateError(Exception):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_source_candidate_version(changelog_path: Path) -> str:
    try:
        lines = changelog_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ReleaseStateError(f"{changelog_path}: could not read changelog: {exc}") from exc
    if not lines:
        raise ReleaseStateError(f"{changelog_path}: changelog is empty")
    first_line = lines[0]
    match = CHANGELOG_VERSION_RE.match(first_line)
    if match is None:
        raise ReleaseStateError(f"could not parse top changelog version from {changelog_path}")
    return match.group("version")


def load_freeze_manifest(manifest_path: Path) -> dict[str, Any]:
    try:
        text = manifest_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReleaseStateError(f"{manifest_path}: could not read freeze manifest: {exc}") from exc
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ReleaseStateError(f"{manifest_path}: invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ReleaseStateError(f"{manifest_path}: top-level JSON value must be an object")
    return payload


def frozen_source_commit(manifest: dict[str, Any]) -> str | None:
    if "source_revision" not in manifest:
        return None
    source_revision = manifest["source_revision"]
    if not isinstance(source_revision, dict):
        raise ReleaseStateError("manifest.source_revision must be an object")
    git_commit = source_revision.get("git_commit")
    if isinstance(git_commit, str) and git_commit:
        return git_commit
    raise ReleaseStateError("manifest.source_revision.git_commit must be a non-empty string")


def current_git_commit(repo_root: Path) -> str | None:
    if not (repo_root / ".git").exists():
        return None
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
        )
    except OSError:
        return None
    if result.returncode != 0:
        return None
    commit = result.stdout.strip()
    return commit or None


def git_changed_paths_since(repo_root: Path, commit: str) -> list[str] | None:
    if not (repo_root / ".git").exists():
        return None
    try:
        result = subprocess.run(
            ["git", "diff", "--name-only", f"{commit}..HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
        )
    except OSError:
        return None
    if result.returncode != 0:
        return None
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def release_metadata_only_path(path: str) -> bool:
    if path in RELEASE_METADATA_ONLY_PATHS:
        return True
    return path.startswith("docs/") and path.endswith(".md")


def release_metadata_only_paths(paths: list[str]) -> bool:
    return bool(paths) and all(release_metadata_only_path(path) for path in paths)


def manifest_entries(manifest: dict[str, Any]) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    for section_name in ("artifacts", "validation_evidence"):
        section = manifest.get(section_name, {})
        if not isinstance(section, dict):
            continue
        for entry_name, raw_entry in section.items():
            if not isinstance(raw_entry, dict):
                continue
            raw_path = raw_entry.get("path")
            raw_sha = raw_entry.get("sha256")
            if isinstance(raw_path, str) and isinstance(raw_sha, str):
                entries.append(
                    {
                        "section": section_name,
                        "name": str(entry_name),
                        "path": raw_path,
                        "sha256": raw_sha,
                    }
                )
    return entries


def resolve_manifest_path(repo_root: Path, raw_path: str) -> Path | None:
    candidate = Path(raw_path)
    if candidate.is_absolute() or any(part == ".." for part in candidate.parts):
        return None
    root = repo_root.resolve()
    resolved = (root / candidate).resolve(strict=False)
    if resolved != root and root not in resolved.parents:
        return None
    return resolved


def artifact_health(repo_root: Path, manifest: dict[str, Any]) -> dict[str, Any]:
    missing: list[str] = []
    mismatched: list[str] = []
    invalid_paths: list[str] = []
    checked = 0
    entries = manifest_entries(manifest)

    for entry in entries:
        raw_path = entry["path"]
        resolved = resolve_manifest_path(repo_root, raw_path)
        label = f"{entry['section']}.{entry['name']}"
        if resolved is None:
            invalid_paths.append(f"{label}: {raw_path}")
            continue
        if not resolved.is_file():
            missing.append(f"{label}: {raw_path}")
            continue
        checked += 1
        actual_sha = sha256_file(resolved)
        if actual_sha != entry["sha256"]:
            mismatched.append(f"{label}: {raw_path}")

    ok = not missing and not mismatched and not invalid_paths
    return {
        "status": "ok" if ok else "incomplete",
        "entry_count": len(entries),
        "checked_count": checked,
        "missing_count": len(missing),
        "mismatch_count": len(mismatched),
        "invalid_path_count": len(invalid_paths),
        "missing": missing,
        "mismatched": mismatched,
        "invalid_paths": invalid_paths,
    }


def build_release_state(repo_root: Path, *, manifest_path: Path | None = None) -> dict[str, Any]:
    repo_root = repo_root.resolve()
    changelog_path = repo_root / "debian" / "changelog"
    manifest_path = manifest_path or repo_root / "docs" / "beta-freeze-manifest.json"

    source_version = read_source_candidate_version(changelog_path)
    manifest = load_freeze_manifest(manifest_path)
    frozen_version = manifest.get("version")
    if not isinstance(frozen_version, str) or not frozen_version:
        raise ReleaseStateError(f"{manifest_path}: version must be a non-empty string")

    source_matches_frozen = source_version == frozen_version
    frozen_commit = frozen_source_commit(manifest)
    current_commit = current_git_commit(repo_root) if frozen_commit else None
    source_revision_matches_frozen = None
    source_revision_drift_paths: list[str] | None = None
    source_revision_drift_allowed = False
    if frozen_commit and current_commit:
        source_revision_matches_frozen = current_commit == frozen_commit
        if not source_revision_matches_frozen:
            source_revision_drift_paths = git_changed_paths_since(repo_root, frozen_commit)
            source_revision_drift_allowed = (
                source_revision_drift_paths is not None
                and release_metadata_only_paths(source_revision_drift_paths)
            )
    package_source_matches_frozen = source_revision_matches_frozen is not False or source_revision_drift_allowed
    health = artifact_health(repo_root, manifest)
    status = "frozen-current"
    promotion_blockers: list[str] = []
    if not source_matches_frozen:
        status = "post-freeze-pending-validation"
        promotion_blockers.append(
            f"source candidate {source_version} differs from frozen beta {frozen_version}; "
            "run packaged validation and rebuild beta artifacts before promotion"
        )
    elif not package_source_matches_frozen:
        status = "post-freeze-source-drift"
        promotion_blockers.append(
            f"source HEAD {current_commit} differs from frozen beta source {frozen_commit}; "
            "move debian/changelog to a new candidate revision, run packaged validation, and rebuild beta artifacts "
            "unless the diff is limited to release metadata tooling"
        )
    elif health["status"] != "ok":
        status = "frozen-artifacts-incomplete"
        promotion_blockers.append("frozen beta manifest has missing, invalid, or SHA-mismatched artifact evidence")

    return {
        "schema": SCHEMA,
        "status": status,
        "source_candidate_version": source_version,
        "frozen_beta_version": frozen_version,
        "source_matches_frozen": source_matches_frozen,
        "current_git_commit": current_commit,
        "frozen_source_commit": frozen_commit,
        "source_revision_matches_frozen": source_revision_matches_frozen,
        "source_revision_drift_allowed": source_revision_drift_allowed,
        "source_revision_drift_paths": source_revision_drift_paths or [],
        "package_source_matches_frozen": package_source_matches_frozen,
        "artifact_health": health,
        "packaged_validation_required": not source_matches_frozen or not package_source_matches_frozen,
        "frozen_beta_artifact": manifest.get("artifacts", {}).get("beta_zip", {}),
        "promotion_blockers": promotion_blockers,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="release_state")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument(
        "--fail-if-pending",
        action="store_true",
        help="exit with status 1 when source candidate is ahead of the frozen beta",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        state = build_release_state(args.repo_root, manifest_path=args.manifest)
    except ReleaseStateError as exc:
        print(f"FAIL {exc}", flush=True)
        return 2

    print(json.dumps(state, indent=2, sort_keys=True), flush=True)
    if args.fail_if_pending and state["packaged_validation_required"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
