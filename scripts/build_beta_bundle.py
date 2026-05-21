from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import zipfile
from pathlib import Path


ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)

BUNDLE_DOCS = (
    ("docs/beta-user-checklist.md", "BETA-CHECKLIST.md"),
    ("docs/private-beta-handoff.md", "PRIVATE-BETA-HANDOFF.md"),
    ("docs/install-quickstart.md", "INSTALL-QUICKSTART.md"),
    ("docs/remote-mode-quickstart.md", "REMOTE-MODE-QUICKSTART.md"),
    ("docs/platform-security-snapshot.md", "PLATFORM-SECURITY-SNAPSHOT.md"),
    ("docs/failure-modes.md", "FAILURE-MODES.md"),
    ("docs/private-beta.md", "PRIVATE-BETA.md"),
    ("docs/operator-responsibility.md", "OPERATOR-RESPONSIBILITY.md"),
    ("docs/notifications.md", "NOTIFICATIONS.md"),
    ("docs/real-world-vps-trial.md", "REAL-WORLD-VPS-TRIAL.md"),
    ("docs/real-world-vps-trial-report.md", "REAL-WORLD-VPS-TRIAL-REPORT.md"),
)
PREFLIGHT_SCRIPT = ("scripts/private_beta_preflight.sh", "HOSTMATE-PREFLIGHT.sh")
INSTALL_SCRIPT = ("scripts/private_beta_install.sh", "HOSTMATE-INSTALL.sh")
EXECUTABLE_BUNDLE_FILES = {PREFLIGHT_SCRIPT[1], INSTALL_SCRIPT[1]}

BUNDLE_LINK_REPLACEMENTS = {
    "(beta-release.md)": "(README.md)",
    "(beta-user-checklist.md)": "(BETA-CHECKLIST.md)",
    "(install-quickstart.md)": "(INSTALL-QUICKSTART.md)",
    "(remote-mode-quickstart.md)": "(REMOTE-MODE-QUICKSTART.md)",
    "(remote-browser-access.md)": "(README.md)",
    "(threat-model.md)": "(README.md)",
    "(beta-trial-guide.md)": "(BETA-TRIAL.md)",
    "(failure-modes.md)": "(FAILURE-MODES.md)",
    "(private-beta.md)": "(PRIVATE-BETA.md)",
    "(private-beta-handoff.md)": "(PRIVATE-BETA-HANDOFF.md)",
    "(operator-responsibility.md)": "(OPERATOR-RESPONSIBILITY.md)",
    "(platform-security-snapshot.md)": "(PLATFORM-SECURITY-SNAPSHOT.md)",
    "(notifications.md)": "(NOTIFICATIONS.md)",
    "(real-world-vps-trial.md)": "(REAL-WORLD-VPS-TRIAL.md)",
    "(real-world-vps-trial-report.md)": "(REAL-WORLD-VPS-TRIAL-REPORT.md)",
}


def candidate_version_from_changelog(changelog_path: Path) -> str:
    try:
        lines = changelog_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ValueError(f"{changelog_path}: could not read changelog: {exc}") from exc
    if not lines:
        raise ValueError(f"{changelog_path}: changelog is empty")
    first_line = lines[0]
    prefix = "hostmate ("
    suffix = ")"
    if not first_line.startswith(prefix) or suffix not in first_line:
        raise ValueError(f"Could not parse HostMate version from {changelog_path}")
    return first_line[len(prefix) : first_line.index(suffix)]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def beta_readme(
    version: str,
    deb_name: str,
    report_name: str,
    trial_guide_name: str,
    dependency_summary_name: str,
) -> str:
    return f"""# HostMate {version} Beta Bundle

This folder contains the validated HostMate private beta package, packaged validation report, and operator runbook files.

## Contents

- `{deb_name}` - Debian package candidate
- `{report_name}` - packaged validation report
- `{dependency_summary_name}` - dependency audit summary for the packaged runtime inputs
- `HOSTMATE-PREFLIGHT.sh` - read-only target preflight before package install
- `HOSTMATE-INSTALL.sh` - guided bundle-local installer that runs preflight, checksum verification, package install, readiness, and doctor checks
- `BETA-CHECKLIST.md` - short first-run checklist for private beta operators
- `PRIVATE-BETA-HANDOFF.md` - start-here operator handoff, artifact hashes, limits, and freeze decision
- `INSTALL-QUICKSTART.md` - cautious first install path
- `PLATFORM-SECURITY-SNAPSHOT.md` - current official Debian/Ubuntu source snapshot and package-status cautions
- `{trial_guide_name}` - first private beta trial checklist
- `FAILURE-MODES.md` - recovery and stop/remove paths
- `PRIVATE-BETA.md` - closed beta privacy, scope, and operator responsibility notes
- `OPERATOR-RESPONSIBILITY.md` - authorized-use, external data-flow, evidence, and no-warranty boundary
- `NOTIFICATIONS.md` - outbound SMTP/Telegram notification setup and limits
- `REAL-WORLD-VPS-TRIAL.md` - messy existing VPS trial checklist
- `REAL-WORLD-VPS-TRIAL-REPORT.md` - live-host trial report template
- `SHA256SUMS` - SHA-256 checksums for bundle files

## Supported Beta Targets

- Debian 12
- Ubuntu 24.04

## Private Beta Rule

Use this bundle only on hosts where you control recovery access. Keep HostMate bound to `127.0.0.1`, reach it through SSH port forwarding, and do not expose the web UI directly to the public internet.

Start with `BETA-CHECKLIST.md` or `PRIVATE-BETA-HANDOFF.md`, then follow `INSTALL-QUICKSTART.md` and `BETA-TRIAL.md`.

For the guided install path, run the bundle installer:

```bash
bash ./HOSTMATE-INSTALL.sh
```

For a reviewed non-interactive run after reading the preflight output, use:

```bash
bash ./HOSTMATE-INSTALL.sh --yes
```

If you want to inspect the host before installing anything, run the read-only preflight first:

```bash
bash ./HOSTMATE-PREFLIGHT.sh
```

## Verify Bundle Files

If you received the `.zip` archive on a Linux host, extract it with either `unzip` or Python:

```bash
unzip hostmate-{version}-beta.zip
# or, when unzip is not installed:
python3 -m zipfile -e hostmate-{version}-beta.zip .
```

Then run this from the extracted bundle directory before installing:

```bash
sha256sum -c SHA256SUMS
```

Every listed file should report `OK`. Stop if any checksum fails.

## Safe First Install

```bash
sudo dpkg -i ./{deb_name}
sudo apt-get install -f -y
hostmate-facts
systemctl is-enabled hostmate-exec.socket
systemctl is-active hostmate-exec.socket
sudo systemctl start hostmate-web.service
for i in $(seq 1 20); do
  curl -fsS http://127.0.0.1:8765/api/health && break
  if [ "$i" -eq 20 ]; then
    systemctl status hostmate-web.service --no-pager -l
    exit 1
  fi
  sleep 1
done
sudo hostmate-doctor
```

Do not enable `hostmate-maintenance.timer` until the host facts, detected surfaces, and operation mode are reviewed.
"""


def bundle_markdown_text(source_text: str) -> str:
    text = source_text
    for source, target in BUNDLE_LINK_REPLACEMENTS.items():
        text = text.replace(source, target)
    return text


def bundle_trial_guide_text(source_text: str) -> str:
    return bundle_markdown_text(source_text)


def prepare_bundle_dir(bundle_dir: Path, output_root: Path) -> None:
    resolved_bundle = bundle_dir.resolve()
    resolved_root = output_root.resolve()
    if resolved_bundle == resolved_root or resolved_root not in resolved_bundle.parents:
        raise ValueError(f"Refusing to reset unsafe bundle path: {resolved_bundle}")
    if bundle_dir.exists():
        shutil.rmtree(bundle_dir)
    bundle_dir.mkdir(parents=True, exist_ok=False)


def build_bundle(
    *,
    repo_root: Path,
    version: str,
    arch: str,
    source_dir: Path,
    output_root: Path,
    security_dir: Path | None = None,
) -> Path:
    deb_name = f"hostmate_{version}_{arch}.deb"
    report_name = f"hostmate-{version}-validation.json"
    dependency_summary_name = f"dependency-audit-{version}.summary.json"
    trial_guide_name = "BETA-TRIAL.md"
    deb_path = source_dir / deb_name
    report_path = source_dir / report_name
    dependency_summary_path = (security_dir or repo_root / "dist" / "security") / dependency_summary_name
    trial_guide_path = repo_root / "docs" / "beta-trial-guide.md"
    preflight_source_path = repo_root / PREFLIGHT_SCRIPT[0]
    preflight_target_name = PREFLIGHT_SCRIPT[1]
    install_source_path = repo_root / INSTALL_SCRIPT[0]
    install_target_name = INSTALL_SCRIPT[1]
    doc_paths = [(repo_root / source, target) for source, target in BUNDLE_DOCS]

    required_paths = (
        deb_path,
        report_path,
        dependency_summary_path,
        trial_guide_path,
        preflight_source_path,
        install_source_path,
        *(source for source, _ in doc_paths),
    )
    missing = [str(path) for path in required_paths if not path.exists()]
    if missing:
        raise FileNotFoundError("Missing release artifact(s): " + ", ".join(missing))

    bundle_dir = output_root / f"hostmate-{version}"
    prepare_bundle_dir(bundle_dir, output_root)

    shutil.copy2(deb_path, bundle_dir / deb_name)
    shutil.copy2(report_path, bundle_dir / report_name)
    shutil.copy2(dependency_summary_path, bundle_dir / dependency_summary_name)
    shutil.copy2(preflight_source_path, bundle_dir / preflight_target_name)
    os.chmod(bundle_dir / preflight_target_name, 0o755)
    shutil.copy2(install_source_path, bundle_dir / install_target_name)
    os.chmod(bundle_dir / install_target_name, 0o755)
    (bundle_dir / trial_guide_name).write_text(
        bundle_trial_guide_text(trial_guide_path.read_text(encoding="utf-8")),
        encoding="utf-8",
        newline="\n",
    )
    for source_path, target_name in doc_paths:
        (bundle_dir / target_name).write_text(
            bundle_markdown_text(source_path.read_text(encoding="utf-8")),
            encoding="utf-8",
            newline="\n",
        )
    (bundle_dir / "README.md").write_text(
        beta_readme(version, deb_name, report_name, trial_guide_name, dependency_summary_name),
        encoding="utf-8",
        newline="\n",
    )

    checksums = {
        deb_name: sha256_file(bundle_dir / deb_name),
        report_name: sha256_file(bundle_dir / report_name),
        dependency_summary_name: sha256_file(bundle_dir / dependency_summary_name),
        preflight_target_name: sha256_file(bundle_dir / preflight_target_name),
        install_target_name: sha256_file(bundle_dir / install_target_name),
        trial_guide_name: sha256_file(bundle_dir / trial_guide_name),
        **{target_name: sha256_file(bundle_dir / target_name) for _, target_name in doc_paths},
        "README.md": sha256_file(bundle_dir / "README.md"),
    }
    checksum_text = "".join(f"{digest}  {name}\n" for name, digest in checksums.items())
    (bundle_dir / "SHA256SUMS").write_text(checksum_text, encoding="utf-8", newline="\n")

    return bundle_dir


def build_zip(bundle_dir: Path) -> Path:
    zip_path = bundle_dir.parent / f"{bundle_dir.name}-beta.zip"
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(file for file in bundle_dir.rglob("*") if file.is_file()):
            relative_path = path.relative_to(bundle_dir.parent).as_posix()
            info = zipfile.ZipInfo(relative_path, ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if path.name in EXECUTABLE_BUNDLE_FILES else 0o644
            info.external_attr = mode << 16
            archive.writestr(info, path.read_bytes())
    return zip_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="build_beta_bundle")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--version")
    parser.add_argument("--arch", default="amd64")
    parser.add_argument("--source-dir", type=Path)
    parser.add_argument("--security-dir", type=Path)
    parser.add_argument("--output-root", type=Path)
    parser.add_argument("--zip", action="store_true", help="also create hostmate-<version>-beta.zip")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo_root = args.repo_root.resolve()
    try:
        version = args.version or candidate_version_from_changelog(repo_root / "debian" / "changelog")
        source_dir = (args.source_dir or repo_root / "dist" / "release-validation").resolve()
        security_dir = (args.security_dir or repo_root / "dist" / "security").resolve()
        output_root = (args.output_root or repo_root / "dist" / "beta").resolve()

        bundle_dir = build_bundle(
            repo_root=repo_root,
            version=version,
            arch=args.arch,
            source_dir=source_dir,
            security_dir=security_dir,
            output_root=output_root,
        )
        print(bundle_dir)
        if args.zip:
            print(build_zip(bundle_dir))
    except (OSError, ValueError) as exc:
        print(f"FAIL {exc}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
