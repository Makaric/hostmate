from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import re
import zipfile
from pathlib import Path
from typing import Any


EXPECTED_SCHEMA = "hostmate.private_beta.freeze.v1"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
ALLOWED_EXECUTABLE_BUNDLE_FILES = ("HOSTMATE-INSTALL.sh", "HOSTMATE-PREFLIGHT.sh")


class FreezeManifestError(Exception):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise FreezeManifestError(f"{path}: could not read freeze manifest: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise FreezeManifestError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise FreezeManifestError(f"{path}: top-level JSON value must be an object")
    return data


def _require_object(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    if not isinstance(value, dict):
        raise FreezeManifestError(f"manifest.{key} must be an object")
    return value


def _manifest_entries(manifest: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    entries: list[tuple[str, str, dict[str, Any]]] = []
    for section_name in ("artifacts", "validation_evidence"):
        section = _require_object(manifest, section_name)
        for entry_name, value in section.items():
            if not isinstance(value, dict):
                raise FreezeManifestError(f"manifest.{section_name}.{entry_name} must be an object")
            entries.append((section_name, entry_name, value))
    return entries


def _validate_relative_path(repo_root: Path, raw_path: str) -> Path:
    candidate = Path(raw_path)
    if candidate.is_absolute():
        raise FreezeManifestError(f"manifest path must be relative: {raw_path}")
    if any(part == ".." for part in candidate.parts):
        raise FreezeManifestError(f"manifest path must not contain '..': {raw_path}")

    root = repo_root.resolve()
    resolved = (root / candidate).resolve(strict=False)
    if resolved != root and root not in resolved.parents:
        raise FreezeManifestError(f"manifest path escapes repo root: {raw_path}")
    return resolved


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def validate_beta_zip(path: Path) -> list[str]:
    errors: list[str] = []
    try:
        with zipfile.ZipFile(path) as archive:
            names = {name for name in archive.namelist() if not name.endswith("/")}
            checksum_files = sorted(name for name in names if name.endswith("SHA256SUMS"))
            if len(checksum_files) != 1:
                return [f"{path.name}: expected exactly one SHA256SUMS file, found {len(checksum_files)}"]

            checksum_name = checksum_files[0]
            bundle_prefix = posixpath.dirname(checksum_name)
            if bundle_prefix:
                bundle_prefix += "/"
            checksum_text = archive.read(checksum_name).decode("utf-8")

            for line_number, line in enumerate(checksum_text.splitlines(), start=1):
                if not line.strip():
                    continue
                try:
                    expected_sha, member_name = line.split(maxsplit=1)
                except ValueError:
                    errors.append(f"{path.name}: SHA256SUMS line {line_number} is malformed")
                    continue
                member_name = member_name.strip()
                if not SHA256_RE.fullmatch(expected_sha):
                    errors.append(f"{path.name}: SHA256SUMS line {line_number} has invalid digest")
                    continue
                member_path = bundle_prefix + member_name
                if member_path not in names:
                    errors.append(f"{path.name}: SHA256SUMS references missing file {member_name}")
                    continue
                actual_sha = _sha256_bytes(archive.read(member_path))
                if actual_sha != expected_sha:
                    errors.append(
                        f"{path.name}: bundled checksum mismatch for {member_name}: expected {expected_sha}, got {actual_sha}"
                    )

            for markdown_name in sorted(name for name in names if name.startswith(bundle_prefix) and name.endswith(".md")):
                markdown_text = archive.read(markdown_name).decode("utf-8")
                markdown_dir = posixpath.dirname(markdown_name)
                for match in MARKDOWN_LINK_RE.finditer(markdown_text):
                    raw_target = match.group(1)
                    target = raw_target.split("#", 1)[0]
                    if not target or "://" in target or target.startswith(("mailto:", "#")):
                        continue
                    if target.startswith("/"):
                        errors.append(f"{path.name}: {markdown_name} has absolute internal link {raw_target}")
                        continue
                    target_path = posixpath.normpath(posixpath.join(markdown_dir, target))
                    if not target_path.startswith(bundle_prefix) or target_path not in names:
                        errors.append(f"{path.name}: {markdown_name} links to missing bundle file {raw_target}")

            executable_members = sorted(
                name for name in names if ((archive.getinfo(name).external_attr >> 16) & 0o111)
            )
            allowed_executables = sorted(
                bundle_prefix + name for name in ALLOWED_EXECUTABLE_BUNDLE_FILES if bundle_prefix + name in names
            )
            if executable_members != allowed_executables:
                errors.append(
                    f"{path.name}: expected executable bundle files {allowed_executables}, got {executable_members}"
                )
    except zipfile.BadZipFile as exc:
        errors.append(f"{path.name}: invalid zip archive: {exc}")
    return errors


def validate_manifest(
    manifest: dict[str, Any],
    *,
    repo_root: Path,
    require_files: bool = True,
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []

    if manifest.get("schema") != EXPECTED_SCHEMA:
        errors.append(f"schema mismatch: expected {EXPECTED_SCHEMA}, got {manifest.get('schema')!r}")
    if not isinstance(manifest.get("version"), str) or not manifest["version"]:
        errors.append("version must be a non-empty string")
    if not isinstance(manifest.get("status"), str) or not manifest["status"]:
        errors.append("status must be a non-empty string")
    if not isinstance(manifest.get("decision"), str) or not manifest["decision"]:
        errors.append("decision must be a non-empty string")
    if not isinstance(manifest.get("supported_targets"), list) or not manifest["supported_targets"]:
        errors.append("supported_targets must be a non-empty list")

    try:
        entries = _manifest_entries(manifest)
    except FreezeManifestError as exc:
        errors.append(str(exc))
        entries = []

    seen_paths: set[str] = set()
    for section_name, entry_name, entry in entries:
        label = f"{section_name}.{entry_name}"
        raw_path = entry.get("path")
        expected_sha = entry.get("sha256")
        if not isinstance(raw_path, str) or not raw_path:
            errors.append(f"{label}.path must be a non-empty string")
            continue
        if not isinstance(expected_sha, str) or not SHA256_RE.fullmatch(expected_sha):
            errors.append(f"{label}.sha256 must be a lowercase SHA-256 hex digest")
            continue

        try:
            path = _validate_relative_path(repo_root, raw_path)
        except FreezeManifestError as exc:
            errors.append(f"{label}: {exc}")
            continue

        normalized_path = path.as_posix()
        if normalized_path in seen_paths and section_name == "artifacts":
            warnings.append(f"{label}: duplicate artifact path {raw_path}")
        seen_paths.add(normalized_path)

        if not path.exists():
            message = f"{label}: missing file {raw_path}"
            if require_files:
                errors.append(message)
            else:
                warnings.append(message)
            continue
        if not path.is_file():
            errors.append(f"{label}: not a regular file {raw_path}")
            continue

        actual_sha = sha256_file(path)
        if actual_sha != expected_sha:
            errors.append(f"{label}: SHA-256 mismatch for {raw_path}: expected {expected_sha}, got {actual_sha}")
        if section_name == "artifacts" and entry_name == "beta_zip":
            errors.extend(f"{label}: {error}" for error in validate_beta_zip(path))

    return errors, warnings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="verify_beta_freeze")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument(
        "--allow-missing",
        action="store_true",
        help="treat missing ignored dist artifacts as warnings instead of errors",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo_root = args.repo_root.resolve()
    manifest_path = (args.manifest or repo_root / "docs" / "beta-freeze-manifest.json").resolve()
    try:
        manifest = load_manifest(manifest_path)
        errors, warnings = validate_manifest(manifest, repo_root=repo_root, require_files=not args.allow_missing)
    except FreezeManifestError as exc:
        print(f"FAIL {exc}", flush=True)
        return 1

    for warning in warnings:
        print(f"WARN {warning}")
    if errors:
        for error in errors:
            print(f"FAIL {error}")
        return 1

    print(f"OK beta freeze manifest verified: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
