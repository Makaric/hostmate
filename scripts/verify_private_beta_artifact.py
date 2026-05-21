from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import re
import zipfile
from pathlib import Path
from typing import Any


SCHEMA = "hostmate.private-beta-artifact-verification.v1"
DEFAULT_VERSION = "0.1.0-92"
DEFAULT_BETA_ZIP_SHA256 = "f4611cc520a229489fea9519e1de68b10081a90288b179c8b7aea3ff3adbe548"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_EXECUTABLE_FILES = ("HOSTMATE-INSTALL.sh", "HOSTMATE-PREFLIGHT.sh")
BASE_REQUIRED_FILES = (
    "SHA256SUMS",
    "HOSTMATE-INSTALL.sh",
    "HOSTMATE-PREFLIGHT.sh",
    "INSTALL-QUICKSTART.md",
    "PRIVATE-BETA-HANDOFF.md",
    "PRIVATE-BETA.md",
    "BETA-CHECKLIST.md",
    "README.md",
)


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def required_files(version: str) -> tuple[str, ...]:
    return (
        *BASE_REQUIRED_FILES,
        f"hostmate_{version}_amd64.deb",
        f"hostmate-{version}-validation.json",
        f"dependency-audit-{version}.summary.json",
    )


def _parse_checksums(text: str) -> tuple[dict[str, str], list[str]]:
    entries: dict[str, str] = {}
    errors: list[str] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            expected_sha, raw_member = line.split(maxsplit=1)
        except ValueError:
            errors.append(f"SHA256SUMS line {line_number} is malformed")
            continue
        member = raw_member.strip()
        if not SHA256_RE.fullmatch(expected_sha):
            errors.append(f"SHA256SUMS line {line_number} has invalid digest")
            continue
        normalized = posixpath.normpath(member)
        if member.startswith("/") or normalized.startswith("../") or normalized == "..":
            errors.append(f"SHA256SUMS line {line_number} has unsafe path {member!r}")
            continue
        if member in entries:
            errors.append(f"SHA256SUMS line {line_number} duplicates {member}")
            continue
        entries[member] = expected_sha
    return entries, errors


def verify_artifact(path: Path, *, expected_sha256: str | None, expected_version: str) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    artifact_sha256: str | None = None
    checksum_entries: dict[str, str] = {}
    executable_members: list[str] = []
    required_status: dict[str, bool] = {name: False for name in required_files(expected_version)}
    bundle_prefix = f"hostmate-{expected_version}/"

    if expected_sha256 and not SHA256_RE.fullmatch(expected_sha256):
        errors.append("expected SHA-256 must be a lowercase 64-character hex digest")

    try:
        artifact_sha256 = sha256_file(path)
    except OSError as exc:
        return {
            "schema": SCHEMA,
            "status": "invalid",
            "artifact": str(path),
            "artifact_sha256": None,
            "expected_sha256": expected_sha256,
            "expected_version": expected_version,
            "bundle_prefix": bundle_prefix,
            "checksum_entry_count": 0,
            "required_files": required_status,
            "executable_members": [],
            "warnings": warnings,
            "errors": [f"could not read artifact: {exc}"],
        }

    if expected_sha256 and artifact_sha256 != expected_sha256:
        errors.append(f"artifact SHA-256 mismatch: expected {expected_sha256}, got {artifact_sha256}")

    try:
        with zipfile.ZipFile(path) as archive:
            file_names = sorted(name for name in archive.namelist() if not name.endswith("/"))
            unexpected_members = [name for name in file_names if not name.startswith(bundle_prefix)]
            if unexpected_members:
                errors.append(f"archive contains members outside {bundle_prefix}: {unexpected_members}")

            checksum_name = bundle_prefix + "SHA256SUMS"
            if checksum_name not in file_names:
                errors.append(f"missing {checksum_name}")
            else:
                checksum_text = archive.read(checksum_name).decode("utf-8")
                checksum_entries, checksum_errors = _parse_checksums(checksum_text)
                errors.extend(checksum_errors)

            for name in required_status:
                required_status[name] = bundle_prefix + name in file_names
                if not required_status[name]:
                    errors.append(f"missing required bundle file {name}")
                elif name != "SHA256SUMS" and name not in checksum_entries:
                    errors.append(f"required bundle file {name} is not listed in SHA256SUMS")

            for member, expected_member_sha in sorted(checksum_entries.items()):
                member_path = posixpath.normpath(posixpath.join(bundle_prefix, member))
                if not member_path.startswith(bundle_prefix):
                    errors.append(f"SHA256SUMS path escapes bundle root: {member}")
                    continue
                if member_path not in file_names:
                    errors.append(f"SHA256SUMS references missing file {member}")
                    continue
                actual_member_sha = sha256_bytes(archive.read(member_path))
                if actual_member_sha != expected_member_sha:
                    errors.append(
                        f"bundled checksum mismatch for {member}: expected {expected_member_sha}, got {actual_member_sha}"
                    )

            unchecked_members = sorted(
                name.removeprefix(bundle_prefix)
                for name in file_names
                if name.startswith(bundle_prefix)
                and name != checksum_name
                and name.removeprefix(bundle_prefix) not in checksum_entries
            )
            if unchecked_members:
                errors.append(f"bundle files missing from SHA256SUMS: {unchecked_members}")

            executable_members = sorted(
                name.removeprefix(bundle_prefix)
                for name in file_names
                if name.startswith(bundle_prefix) and ((archive.getinfo(name).external_attr >> 16) & 0o111)
            )
            if executable_members != sorted(ALLOWED_EXECUTABLE_FILES):
                errors.append(
                    f"expected executable bundle files {sorted(ALLOWED_EXECUTABLE_FILES)}, got {executable_members}"
                )
    except zipfile.BadZipFile as exc:
        errors.append(f"invalid zip archive: {exc}")
    except UnicodeDecodeError as exc:
        errors.append(f"could not decode SHA256SUMS as UTF-8: {exc}")
    except OSError as exc:
        errors.append(f"could not inspect artifact: {exc}")

    return {
        "schema": SCHEMA,
        "status": "ok" if not errors else "invalid",
        "artifact": str(path),
        "artifact_sha256": artifact_sha256,
        "expected_sha256": expected_sha256,
        "expected_version": expected_version,
        "bundle_prefix": bundle_prefix,
        "checksum_entry_count": len(checksum_entries),
        "required_files": required_status,
        "executable_members": executable_members,
        "warnings": warnings,
        "errors": errors,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="verify_private_beta_artifact")
    parser.add_argument("--artifact", "--beta-zip", type=Path, required=True, dest="artifact")
    parser.add_argument("--expected-sha256", default=DEFAULT_BETA_ZIP_SHA256)
    parser.add_argument("--expected-version", default=DEFAULT_VERSION)
    parser.add_argument("--fail-if-invalid", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = verify_artifact(
        args.artifact,
        expected_sha256=args.expected_sha256,
        expected_version=args.expected_version,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    if report["status"] != "ok" and args.fail_if_invalid:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
