from __future__ import annotations

import argparse
import json
import sys
import zipfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_beta_bundle import build_bundle, build_zip, candidate_version_from_changelog  # noqa: E402
from verify_beta_freeze import sha256_file, validate_beta_zip  # noqa: E402


SCHEMA = "hostmate.beta_bundle.evidence.v1"
MANIFEST_TOP_LEVEL_ORDER = (
    "schema",
    "version",
    "status",
    "decision",
    "freeze_date",
    "source_revision",
    "supported_targets",
    "artifact_policy",
    "artifacts",
    "validation_evidence",
    "service_posture",
    "operator_boundary",
)
MANIFEST_SECTION_ORDER = {
    "artifact_policy": (
        "package_rebuild_required_for",
        "docs_only_after_freeze",
    ),
    "artifacts": (
        "deb",
        "validation_report",
        "dependency_audit_summary",
        "beta_zip",
    ),
    "validation_evidence": (
        "packaged_candidate",
        "current_beta_bundle_evidence",
        "current_beta_lab_installer_smoke",
        "previous_current_beta_0_1_0_84_lab_installer_smoke",
        "live_vps_upgrade_0_1_0_74",
        "previous_live_vps_private_beta_reinstall_0_1_0_83",
        "previous_live_vps_private_beta_reinstall_0_1_0_82",
        "previous_live_vps_private_beta_reinstall_0_1_0_81",
        "previous_live_vps_private_beta_reinstall_0_1_0_80",
        "previous_live_vps_private_beta_reinstall_0_1_0_78",
        "previous_live_vps_private_beta_reinstall",
        "previous_current_beta_0_1_0_79_bundle_evidence",
        "previous_current_beta_0_1_0_79_lab_first_step_smoke",
        "previous_live_vps_private_beta_reinstall_0_1_0_79",
    ),
    "service_posture": (
        "hostmate-exec.socket",
        "hostmate-web.service",
        "hostmate-maintenance.timer",
    ),
    "operator_boundary": (
        "web_bind",
        "access",
        "public_ui_exposure",
        "telemetry",
    ),
}


class RefreshBundleEvidenceError(Exception):
    pass


def repo_relative_path(repo_root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def bundle_zip_evidence(repo_root: Path, zip_path: Path, *, version: str) -> dict[str, Any]:
    validation_errors = validate_beta_zip(zip_path)
    try:
        with zipfile.ZipFile(zip_path) as archive:
            names = [name for name in archive.namelist() if not name.endswith("/")]
            checksum_files = [name for name in names if name.endswith("SHA256SUMS")]
            checksum_entries = 0
            if len(checksum_files) == 1:
                checksum_text = archive.read(checksum_files[0]).decode("utf-8")
                checksum_entries = sum(1 for line in checksum_text.splitlines() if line.strip())
            executable_members = sorted(
                name for name in names if ((archive.getinfo(name).external_attr >> 16) & 0o111)
            )
    except (OSError, zipfile.BadZipFile) as exc:
        raise RefreshBundleEvidenceError(f"could not inspect beta zip {zip_path}: {exc}") from exc

    return {
        "schema": SCHEMA,
        "candidate": version,
        "status": "ok" if not validation_errors else "failed",
        "zip_path": repo_relative_path(repo_root, zip_path),
        "zip_sha256": sha256_file(zip_path),
        "checksum_entries": checksum_entries,
        "executable_members": executable_members,
        "validation_errors": validation_errors,
    }


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def ordered_object(payload: dict[str, Any], preferred_order: tuple[str, ...]) -> dict[str, Any]:
    ordered: dict[str, Any] = {key: payload[key] for key in preferred_order if key in payload}
    for key, value in payload.items():
        if key not in ordered:
            ordered[key] = value
    return ordered


def ordered_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    ordered = ordered_object(manifest, MANIFEST_TOP_LEVEL_ORDER)
    for key, preferred_order in MANIFEST_SECTION_ORDER.items():
        value = ordered.get(key)
        if isinstance(value, dict):
            ordered[key] = ordered_object(value, preferred_order)
    return ordered


def write_manifest_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(ordered_manifest(payload), indent=2) + "\n", encoding="utf-8")


def load_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RefreshBundleEvidenceError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise RefreshBundleEvidenceError(f"{path}: top-level JSON value must be an object")
    return payload


def artifact_entry(manifest: dict[str, Any], section_name: str, entry_name: str) -> dict[str, Any]:
    section = manifest.get(section_name)
    if not isinstance(section, dict):
        raise RefreshBundleEvidenceError(f"manifest.{section_name} must be an object")
    entry = section.get(entry_name)
    if not isinstance(entry, dict):
        raise RefreshBundleEvidenceError(f"manifest.{section_name}.{entry_name} must be an object")
    return entry


def sync_manifest_hashes(
    *,
    repo_root: Path,
    manifest_path: Path,
    version: str,
    zip_path: Path,
    zip_sha256: str,
    evidence_path: Path,
    evidence_sha256: str,
    sync_lab_smoke: bool,
) -> None:
    manifest = load_json(manifest_path)
    if manifest.get("version") != version:
        raise RefreshBundleEvidenceError(
            f"{manifest_path}: manifest version {manifest.get('version')!r} does not match bundle {version!r}"
        )

    artifact_entry(manifest, "artifacts", "beta_zip").update(
        {
            "path": repo_relative_path(repo_root, zip_path),
            "sha256": zip_sha256,
        }
    )
    artifact_entry(manifest, "validation_evidence", "current_beta_bundle_evidence").update(
        {
            "path": repo_relative_path(repo_root, evidence_path),
            "sha256": evidence_sha256,
        }
    )

    if sync_lab_smoke:
        lab_entry = artifact_entry(manifest, "validation_evidence", "current_beta_lab_installer_smoke")
        raw_lab_path = lab_entry.get("path")
        if not isinstance(raw_lab_path, str) or not raw_lab_path:
            raise RefreshBundleEvidenceError("manifest.validation_evidence.current_beta_lab_installer_smoke.path missing")
        lab_path = (repo_root / raw_lab_path).resolve()
        lab_payload = load_json(lab_path)
        if lab_payload.get("status") != "ok":
            raise RefreshBundleEvidenceError(f"{raw_lab_path}: lab installer smoke status is not ok")
        beta_zip = lab_payload.get("beta_zip")
        if not isinstance(beta_zip, dict) or beta_zip.get("sha256") != zip_sha256:
            raise RefreshBundleEvidenceError(
                f"{raw_lab_path}: lab installer smoke does not cover beta zip {zip_sha256}"
            )
        lab_entry["sha256"] = sha256_file(lab_path)

    write_manifest_json(manifest_path, manifest)


def refresh_bundle_evidence(
    repo_root: Path,
    *,
    version: str | None = None,
    arch: str = "amd64",
    source_dir: Path | None = None,
    security_dir: Path | None = None,
    output_root: Path | None = None,
    evidence_output: Path | None = None,
    update_manifest: bool = False,
    manifest_path: Path | None = None,
    sync_lab_smoke: bool = False,
) -> dict[str, Any]:
    repo_root = repo_root.resolve()
    version = version or candidate_version_from_changelog(repo_root / "debian" / "changelog")
    source_dir = (source_dir or repo_root / "dist" / "release-validation").resolve()
    security_dir = (security_dir or repo_root / "dist" / "security").resolve()
    output_root = (output_root or repo_root / "dist" / "beta").resolve()
    evidence_output = (
        evidence_output
        or repo_root / "dist" / "release-validation" / f"current-beta-{version}-bundle-evidence.json"
    ).resolve()
    manifest_path = (manifest_path or repo_root / "docs" / "beta-freeze-manifest.json").resolve()

    bundle_dir = build_bundle(
        repo_root=repo_root,
        version=version,
        arch=arch,
        source_dir=source_dir,
        security_dir=security_dir,
        output_root=output_root,
    )
    zip_path = build_zip(bundle_dir)
    evidence = bundle_zip_evidence(repo_root, zip_path, version=version)
    write_json(evidence_output, evidence)
    evidence_sha256 = sha256_file(evidence_output)

    if evidence["status"] != "ok":
        raise RefreshBundleEvidenceError(f"beta bundle validation failed: {evidence['validation_errors']}")

    zip_sha256 = str(evidence["zip_sha256"])
    if update_manifest:
        sync_manifest_hashes(
            repo_root=repo_root,
            manifest_path=manifest_path,
            version=version,
            zip_path=zip_path,
            zip_sha256=zip_sha256,
            evidence_path=evidence_output,
            evidence_sha256=evidence_sha256,
            sync_lab_smoke=sync_lab_smoke,
        )

    return {
        "version": version,
        "bundle_dir": repo_relative_path(repo_root, bundle_dir),
        "zip_path": repo_relative_path(repo_root, zip_path),
        "zip_sha256": zip_sha256,
        "evidence_path": repo_relative_path(repo_root, evidence_output),
        "evidence_sha256": evidence_sha256,
        "manifest_updated": update_manifest,
        "lab_smoke_synced": sync_lab_smoke,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="refresh_beta_bundle_evidence")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--version")
    parser.add_argument("--arch", default="amd64")
    parser.add_argument("--source-dir", type=Path)
    parser.add_argument("--security-dir", type=Path)
    parser.add_argument("--output-root", type=Path)
    parser.add_argument("--evidence-output", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--update-manifest", action="store_true")
    parser.add_argument(
        "--sync-lab-smoke",
        action="store_true",
        help="also update the current lab-smoke evidence hash after verifying it covers the rebuilt beta zip",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        summary = refresh_bundle_evidence(
            args.repo_root,
            version=args.version,
            arch=args.arch,
            source_dir=args.source_dir,
            security_dir=args.security_dir,
            output_root=args.output_root,
            evidence_output=args.evidence_output,
            update_manifest=args.update_manifest,
            manifest_path=args.manifest,
            sync_lab_smoke=args.sync_lab_smoke,
        )
    except (OSError, ValueError, RefreshBundleEvidenceError) as exc:
        print(f"FAIL {exc}", flush=True)
        return 1

    print(json.dumps(summary, indent=2, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
