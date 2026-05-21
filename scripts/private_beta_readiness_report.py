from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from release_state import ReleaseStateError, build_release_state, load_freeze_manifest, sha256_file  # noqa: E402


SCHEMA = "hostmate.private_beta.readiness.v1"
REQUIRED_SUPPORTED_TARGETS = ("Debian 12", "Ubuntu 24.04")
EXPECTED_DECISION = "go for controlled private beta"
EXPECTED_WEB_BIND = "127.0.0.1"
EXPECTED_PUBLIC_UI_EXPOSURE = "not supported in this private beta"


def object_value(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    return value if isinstance(value, dict) else {}


def string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def validation_evidence_keys(manifest: dict[str, Any]) -> list[str]:
    evidence = manifest.get("validation_evidence")
    if not isinstance(evidence, dict):
        return []
    return sorted(str(key) for key in evidence)


def artifact_entry(manifest: dict[str, Any], name: str) -> dict[str, Any]:
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict):
        return {}
    entry = artifacts.get(name)
    return entry if isinstance(entry, dict) else {}


def beta_bundle_rebuild_health(repo_root: Path, *, version: object, expected_sha256: object) -> dict[str, Any]:
    if not isinstance(version, str) or not version:
        return {
            "status": "skipped",
            "checked": False,
            "reason": "frozen beta version is unavailable",
        }
    if not isinstance(expected_sha256, str) or not expected_sha256:
        return {
            "status": "skipped",
            "checked": False,
            "reason": "frozen beta zip SHA-256 is unavailable",
        }

    builder = repo_root / "scripts" / "build_beta_bundle.py"
    with tempfile.TemporaryDirectory(prefix="hostmate-readiness-bundle-rebuild-") as tmp:
        output_root = Path(tmp)
        try:
            result = subprocess.run(
                [
                    sys.executable,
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
            return {
                "status": "failed",
                "checked": True,
                "expected_sha256": expected_sha256,
                "error": f"build_beta_bundle.py could not start: {exc}",
            }
        if result.returncode != 0:
            return {
                "status": "failed",
                "checked": True,
                "expected_sha256": expected_sha256,
                "error": f"build_beta_bundle.py exited {result.returncode}",
                "stdout": result.stdout[-2000:],
                "stderr": result.stderr[-2000:],
            }
        rebuilt_zip = output_root / f"hostmate-{version}-beta.zip"
        if not rebuilt_zip.is_file():
            return {
                "status": "failed",
                "checked": True,
                "expected_sha256": expected_sha256,
                "error": f"build_beta_bundle.py did not create {rebuilt_zip.name}",
            }
        actual_sha256 = sha256_file(rebuilt_zip)

    return {
        "status": "ok" if actual_sha256 == expected_sha256 else "mismatch",
        "checked": True,
        "expected_sha256": expected_sha256,
        "actual_sha256": actual_sha256,
    }


def build_readiness_report(repo_root: Path, *, manifest_path: Path | None = None) -> dict[str, Any]:
    repo_root = repo_root.resolve()
    manifest_path = (manifest_path or repo_root / "docs" / "beta-freeze-manifest.json").resolve()
    manifest = load_freeze_manifest(manifest_path)
    release_state = build_release_state(repo_root, manifest_path=manifest_path)

    supported_targets = string_list(manifest.get("supported_targets"))
    missing_targets = [target for target in REQUIRED_SUPPORTED_TARGETS if target not in supported_targets]
    artifact_health = object_value(release_state, "artifact_health")
    operator_boundary = object_value(manifest, "operator_boundary")
    artifact_policy = object_value(manifest, "artifact_policy")
    beta_zip = artifact_entry(manifest, "beta_zip")
    package_artifact = artifact_entry(manifest, "deb")
    frozen_version = release_state.get("frozen_beta_version")
    beta_bundle_rebuild = beta_bundle_rebuild_health(
        repo_root,
        version=frozen_version,
        expected_sha256=beta_zip.get("sha256"),
    )

    blockers: list[str] = []
    if release_state.get("status") != "frozen-current":
        promotion_blockers = string_list(release_state.get("promotion_blockers"))
        blockers.extend(promotion_blockers or [f"release state is {release_state.get('status')!r}"])
    if release_state.get("packaged_validation_required"):
        blockers.append("packaged validation is required before private beta handoff")
    if artifact_health.get("status") != "ok":
        blockers.append("frozen artifact health is not ok")
    if manifest.get("decision") != EXPECTED_DECISION:
        blockers.append("freeze manifest decision is not go for controlled private beta")
    for target in missing_targets:
        blockers.append(f"freeze manifest is missing required supported target: {target}")
    if not isinstance(beta_zip.get("path"), str) or not isinstance(beta_zip.get("sha256"), str):
        blockers.append("freeze manifest is missing beta_zip artifact path or SHA-256")
    elif beta_bundle_rebuild.get("status") != "ok":
        blockers.append("rebuilt beta bundle does not match the freeze manifest SHA-256")
    if operator_boundary.get("web_bind") != EXPECTED_WEB_BIND:
        blockers.append("operator boundary must keep the web UI bound to 127.0.0.1 for this private beta")
    if operator_boundary.get("public_ui_exposure") != EXPECTED_PUBLIC_UI_EXPOSURE:
        blockers.append("operator boundary must keep public UI exposure unsupported for this private beta")

    warnings: list[str] = []
    if release_state.get("source_revision_drift_allowed"):
        warnings.append(
            "current HEAD differs from the frozen package-source commit only through release metadata/tooling"
        )

    ready = not blockers
    target_summary = ", ".join(REQUIRED_SUPPORTED_TARGETS)
    if ready:
        summary = f"HostMate {frozen_version} is ready for controlled private beta handoff on {target_summary}."
    else:
        summary = f"HostMate {frozen_version} is not ready for private beta handoff; inspect blockers."

    return {
        "schema": SCHEMA,
        "status": "ready" if ready else "blocked",
        "ready_for_private_beta": ready,
        "summary": summary,
        "candidate": {
            "version": frozen_version,
            "source_candidate_version": release_state.get("source_candidate_version"),
            "package_artifact": package_artifact,
            "beta_zip": beta_zip,
            "current_git_commit": release_state.get("current_git_commit"),
            "frozen_source_commit": release_state.get("frozen_source_commit"),
        },
        "release_state": {
            "status": release_state.get("status"),
            "packaged_validation_required": release_state.get("packaged_validation_required"),
            "source_revision_drift_allowed": release_state.get("source_revision_drift_allowed"),
            "promotion_blockers": string_list(release_state.get("promotion_blockers")),
        },
        "artifact_health": artifact_health,
        "beta_bundle_rebuild": beta_bundle_rebuild,
        "supported_targets": supported_targets,
        "validation_evidence_keys": validation_evidence_keys(manifest),
        "operator_boundary": operator_boundary,
        "package_rebuild_required_for": string_list(artifact_policy.get("package_rebuild_required_for")),
        "handoff_commands": {
            "verify_freeze": ".venv/bin/python scripts/verify_beta_freeze.py",
            "readiness_report": ".venv/bin/python scripts/private_beta_readiness_report.py --fail-if-not-ready",
            "release_gate": ".venv/bin/python scripts/private_beta_release_gate.py",
        },
        "warnings": warnings,
        "blockers": blockers,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="private_beta_readiness_report")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument(
        "--fail-if-not-ready",
        action="store_true",
        help="exit with status 1 when the frozen beta handoff is blocked",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = build_readiness_report(args.repo_root, manifest_path=args.manifest)
    except (OSError, ReleaseStateError) as exc:
        print(f"FAIL {exc}", flush=True)
        return 2

    print(json.dumps(report, indent=2, sort_keys=True), flush=True)
    if args.fail_if_not_ready and not report["ready_for_private_beta"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
