from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import zipfile
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "build_beta_bundle.py"
SPEC = importlib.util.spec_from_file_location("build_beta_bundle", SCRIPT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load {SCRIPT_PATH}")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
REPO_ROOT = Path(__file__).resolve().parents[1]
MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def test_candidate_version_from_changelog_reads_top_entry(tmp_path: Path) -> None:
    changelog = tmp_path / "changelog"
    changelog.write_text(
        "hostmate (0.1.0-56) unstable; urgency=medium\n\n"
        " -- HostMate <ops@example.invalid>  Sat, 25 Apr 2026 12:40:00 +0000\n",
        encoding="utf-8",
    )

    assert MODULE.candidate_version_from_changelog(changelog) == "0.1.0-56"


def test_candidate_version_from_changelog_rejects_empty_file(tmp_path: Path) -> None:
    changelog = tmp_path / "changelog"
    changelog.write_text("", encoding="utf-8")

    try:
        MODULE.candidate_version_from_changelog(changelog)
    except ValueError as exc:
        assert "changelog is empty" in str(exc)
    else:
        raise AssertionError("empty changelog should be rejected")


def test_main_reports_changelog_errors_without_traceback(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    (repo / "debian").mkdir(parents=True)
    (repo / "debian" / "changelog").write_text("", encoding="utf-8")

    rc = MODULE.main(["--repo-root", str(repo)])

    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "changelog is empty" in captured.out
    assert captured.err == ""


def test_build_bundle_copies_artifacts_and_writes_checksums(tmp_path: Path) -> None:
    source_dir = tmp_path / "release-validation"
    security_dir = tmp_path / "security"
    output_root = tmp_path / "beta"
    docs_dir = tmp_path / "docs"
    source_dir.mkdir()
    security_dir.mkdir()
    docs_dir.mkdir()
    deb = source_dir / "hostmate_0.1.0-56_amd64.deb"
    report = source_dir / "hostmate-0.1.0-56-validation.json"
    dependency_summary = security_dir / "dependency-audit-0.1.0-56.summary.json"
    beta_checklist = docs_dir / "beta-user-checklist.md"
    trial_guide = docs_dir / "beta-trial-guide.md"
    private_beta_handoff = docs_dir / "private-beta-handoff.md"
    install_quickstart = docs_dir / "install-quickstart.md"
    remote_mode_quickstart = docs_dir / "remote-mode-quickstart.md"
    platform_security_snapshot = docs_dir / "platform-security-snapshot.md"
    failure_modes = docs_dir / "failure-modes.md"
    private_beta = docs_dir / "private-beta.md"
    operator_responsibility = docs_dir / "operator-responsibility.md"
    notifications = docs_dir / "notifications.md"
    real_world_trial = docs_dir / "real-world-vps-trial.md"
    real_world_report = docs_dir / "real-world-vps-trial-report.md"
    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    preflight_script = scripts_dir / "private_beta_preflight.sh"
    install_script = scripts_dir / "private_beta_install.sh"
    report_bytes = b'{"ok": true}\n'
    dependency_summary_bytes = b'{"candidate":"0.1.0-56","vulnerabilities":0}\n'
    deb.write_bytes(b"deb-bytes")
    report.write_bytes(report_bytes)
    dependency_summary.write_bytes(dependency_summary_bytes)
    beta_checklist.write_text(
        "# Checklist\n\nUse [Beta trial guide](beta-trial-guide.md) and [Install](install-quickstart.md).\n",
        encoding="utf-8",
    )
    trial_guide.write_text(
        "# Trial\n\nUse it together with:\n\n"
        "- [Beta release](beta-release.md)\n"
        "- [Beta user checklist](beta-user-checklist.md)\n"
        "- [Private beta handoff](private-beta-handoff.md)\n"
        "- [Install quickstart](install-quickstart.md)\n\n"
        "Keep SSH open.\n",
        encoding="utf-8",
    )
    private_beta_handoff.write_text(
        "# Handoff\n\nUse [Install quickstart](install-quickstart.md) and [Private beta policy](private-beta.md).\n",
        encoding="utf-8",
    )
    install_quickstart.write_text(
        "# Install\n\nUse the [Beta trial guide](beta-trial-guide.md) and [Platform](platform-security-snapshot.md).\n",
        encoding="utf-8",
    )
    remote_mode_quickstart.write_text(
        "# Remote\n\nFollow [Install quickstart](install-quickstart.md) first.\n",
        encoding="utf-8",
    )
    platform_security_snapshot.write_text(
        "# Platform\n\nUse [Install quickstart](install-quickstart.md).\n",
        encoding="utf-8",
    )
    failure_modes.write_text(
        "# Failure\n\nSee [Private beta policy](private-beta.md) and [External notifications](notifications.md).\n",
        encoding="utf-8",
    )
    private_beta.write_text(
        "# Private\n\nSee [Failure modes](failure-modes.md) and [Operator responsibility](operator-responsibility.md).\n",
        encoding="utf-8",
    )
    operator_responsibility.write_text(
        "# Responsibility\n\nSee [Private beta policy](private-beta.md).\n",
        encoding="utf-8",
    )
    notifications.write_text(
        "# Notify\n\nSee [Failure modes](failure-modes.md).\n",
        encoding="utf-8",
    )
    real_world_trial.write_text(
        "# Real World\n\nSee [Beta trial guide](beta-trial-guide.md) and [Report](real-world-vps-trial-report.md).\n",
        encoding="utf-8",
    )
    real_world_report.write_text(
        "# Report\n\nUse [Real World](real-world-vps-trial.md).\n",
        encoding="utf-8",
    )
    preflight_script.write_text("#!/usr/bin/env bash\nprintf 'preflight\\n'\n", encoding="utf-8")
    install_script.write_text("#!/usr/bin/env bash\nprintf 'install\\n'\n", encoding="utf-8")

    bundle_dir = MODULE.build_bundle(
        repo_root=tmp_path,
        version="0.1.0-56",
        arch="amd64",
        source_dir=source_dir,
        security_dir=security_dir,
        output_root=output_root,
    )

    assert bundle_dir == output_root / "hostmate-0.1.0-56"
    assert (bundle_dir / deb.name).read_bytes() == b"deb-bytes"
    assert (bundle_dir / report.name).read_text(encoding="utf-8") == '{"ok": true}\n'
    assert (bundle_dir / dependency_summary.name).read_bytes() == dependency_summary_bytes
    assert (bundle_dir / "HOSTMATE-PREFLIGHT.sh").read_text(encoding="utf-8") == "#!/usr/bin/env bash\nprintf 'preflight\\n'\n"
    assert (bundle_dir / "HOSTMATE-INSTALL.sh").read_text(encoding="utf-8") == "#!/usr/bin/env bash\nprintf 'install\\n'\n"
    bundle_trial = (bundle_dir / "BETA-TRIAL.md").read_text(encoding="utf-8")
    assert "(README.md)" in bundle_trial
    assert "(PRIVATE-BETA-HANDOFF.md)" in bundle_trial
    assert "(INSTALL-QUICKSTART.md)" in bundle_trial
    assert "(beta-release.md)" not in bundle_trial
    assert "(beta-user-checklist.md)" not in bundle_trial
    assert "(BETA-CHECKLIST.md)" in bundle_trial
    assert "(private-beta-handoff.md)" not in bundle_trial
    assert "(install-quickstart.md)" not in bundle_trial
    bundle_handoff = (bundle_dir / "PRIVATE-BETA-HANDOFF.md").read_text(encoding="utf-8")
    assert "(INSTALL-QUICKSTART.md)" in bundle_handoff
    assert "(PRIVATE-BETA.md)" in bundle_handoff
    bundle_checklist = (bundle_dir / "BETA-CHECKLIST.md").read_text(encoding="utf-8")
    assert "(BETA-TRIAL.md)" in bundle_checklist
    assert "(INSTALL-QUICKSTART.md)" in bundle_checklist
    assert "(beta-trial-guide.md)" not in bundle_checklist
    assert "(install-quickstart.md)" not in bundle_checklist
    bundle_quickstart = (bundle_dir / "INSTALL-QUICKSTART.md").read_text(encoding="utf-8")
    assert "(beta-trial-guide.md)" not in bundle_quickstart
    assert "(BETA-TRIAL.md)" in bundle_quickstart
    assert "(platform-security-snapshot.md)" not in bundle_quickstart
    assert "(PLATFORM-SECURITY-SNAPSHOT.md)" in bundle_quickstart
    assert "(INSTALL-QUICKSTART.md)" in (bundle_dir / "PLATFORM-SECURITY-SNAPSHOT.md").read_text(encoding="utf-8")
    assert "(NOTIFICATIONS.md)" in (bundle_dir / "FAILURE-MODES.md").read_text(encoding="utf-8")
    assert "(PRIVATE-BETA.md)" in (bundle_dir / "FAILURE-MODES.md").read_text(encoding="utf-8")
    assert "(FAILURE-MODES.md)" in (bundle_dir / "PRIVATE-BETA.md").read_text(encoding="utf-8")
    assert "(OPERATOR-RESPONSIBILITY.md)" in (bundle_dir / "PRIVATE-BETA.md").read_text(encoding="utf-8")
    assert "(PRIVATE-BETA.md)" in (bundle_dir / "OPERATOR-RESPONSIBILITY.md").read_text(encoding="utf-8")
    assert "(FAILURE-MODES.md)" in (bundle_dir / "NOTIFICATIONS.md").read_text(encoding="utf-8")
    assert "(BETA-TRIAL.md)" in (bundle_dir / "REAL-WORLD-VPS-TRIAL.md").read_text(encoding="utf-8")
    assert "(REAL-WORLD-VPS-TRIAL-REPORT.md)" in (bundle_dir / "REAL-WORLD-VPS-TRIAL.md").read_text(encoding="utf-8")
    assert "(REAL-WORLD-VPS-TRIAL.md)" in (bundle_dir / "REAL-WORLD-VPS-TRIAL-REPORT.md").read_text(encoding="utf-8")
    checksums = (bundle_dir / "SHA256SUMS").read_text(encoding="utf-8")
    assert f"{hashlib.sha256(b'deb-bytes').hexdigest()}  {deb.name}" in checksums
    assert f"{hashlib.sha256(report_bytes).hexdigest()}  {report.name}" in checksums
    assert f"{hashlib.sha256(dependency_summary_bytes).hexdigest()}  {dependency_summary.name}" in checksums
    assert (
        f"{hashlib.sha256((bundle_dir / 'HOSTMATE-PREFLIGHT.sh').read_bytes()).hexdigest()}  HOSTMATE-PREFLIGHT.sh"
        in checksums
    )
    assert (
        f"{hashlib.sha256((bundle_dir / 'HOSTMATE-INSTALL.sh').read_bytes()).hexdigest()}  HOSTMATE-INSTALL.sh"
        in checksums
    )
    assert f"{hashlib.sha256((bundle_dir / 'BETA-TRIAL.md').read_bytes()).hexdigest()}  BETA-TRIAL.md" in checksums
    assert (
        f"{hashlib.sha256((bundle_dir / 'BETA-CHECKLIST.md').read_bytes()).hexdigest()}  BETA-CHECKLIST.md"
        in checksums
    )
    assert (
        f"{hashlib.sha256((bundle_dir / 'PRIVATE-BETA-HANDOFF.md').read_bytes()).hexdigest()}  PRIVATE-BETA-HANDOFF.md"
        in checksums
    )
    assert (
        f"{hashlib.sha256((bundle_dir / 'INSTALL-QUICKSTART.md').read_bytes()).hexdigest()}  INSTALL-QUICKSTART.md"
        in checksums
    )
    assert (
        f"{hashlib.sha256((bundle_dir / 'PLATFORM-SECURITY-SNAPSHOT.md').read_bytes()).hexdigest()}  PLATFORM-SECURITY-SNAPSHOT.md"
        in checksums
    )
    assert f"{hashlib.sha256((bundle_dir / 'FAILURE-MODES.md').read_bytes()).hexdigest()}  FAILURE-MODES.md" in checksums
    assert f"{hashlib.sha256((bundle_dir / 'PRIVATE-BETA.md').read_bytes()).hexdigest()}  PRIVATE-BETA.md" in checksums
    assert (
        f"{hashlib.sha256((bundle_dir / 'OPERATOR-RESPONSIBILITY.md').read_bytes()).hexdigest()}  OPERATOR-RESPONSIBILITY.md"
        in checksums
    )
    assert f"{hashlib.sha256((bundle_dir / 'NOTIFICATIONS.md').read_bytes()).hexdigest()}  NOTIFICATIONS.md" in checksums
    assert (
        f"{hashlib.sha256((bundle_dir / 'REAL-WORLD-VPS-TRIAL.md').read_bytes()).hexdigest()}  REAL-WORLD-VPS-TRIAL.md"
        in checksums
    )
    assert (
        f"{hashlib.sha256((bundle_dir / 'REAL-WORLD-VPS-TRIAL-REPORT.md').read_bytes()).hexdigest()}  REAL-WORLD-VPS-TRIAL-REPORT.md"
        in checksums
    )
    assert f"{hashlib.sha256((bundle_dir / 'README.md').read_bytes()).hexdigest()}  README.md" in checksums
    readme = (bundle_dir / "README.md").read_text(encoding="utf-8")
    assert "HostMate 0.1.0-56 Beta Bundle" in readme
    assert deb.name in readme
    assert dependency_summary.name in readme
    assert "BETA-CHECKLIST.md" in readme
    assert readme.index("BETA-CHECKLIST.md") < readme.index("PRIVATE-BETA-HANDOFF.md")
    assert "Start with `BETA-CHECKLIST.md` or `PRIVATE-BETA-HANDOFF.md`" in readme
    assert "BETA-TRIAL.md" in readme
    assert "PRIVATE-BETA-HANDOFF.md" in readme
    assert "PLATFORM-SECURITY-SNAPSHOT.md" in readme
    assert "HOSTMATE-PREFLIGHT.sh" in readme
    assert "HOSTMATE-INSTALL.sh" in readme
    assert "bash ./HOSTMATE-INSTALL.sh" in readme
    assert "bash ./HOSTMATE-INSTALL.sh --yes" in readme
    assert "bash ./HOSTMATE-PREFLIGHT.sh" in readme
    assert "for i in $(seq 1 20)" in readme
    assert "sudo hostmate-doctor" in readme
    assert "FAILURE-MODES.md" in readme
    assert "PRIVATE-BETA.md" in readme
    assert "OPERATOR-RESPONSIBILITY.md" in readme
    assert "NOTIFICATIONS.md" in readme
    assert "REAL-WORLD-VPS-TRIAL.md" in readme
    assert "REAL-WORLD-VPS-TRIAL-REPORT.md" in readme
    assert "python3 -m zipfile -e hostmate-0.1.0-56-beta.zip ." in readme
    assert "sha256sum -c SHA256SUMS" in readme
    assert "Stop if any checksum fails." in readme


def test_build_bundle_resets_existing_bundle_folder(tmp_path: Path) -> None:
    source_dir = tmp_path / "release-validation"
    security_dir = tmp_path / "security"
    output_root = tmp_path / "beta"
    docs_dir = tmp_path / "docs"
    source_dir.mkdir()
    security_dir.mkdir()
    docs_dir.mkdir()
    (source_dir / "hostmate_0.1.0-56_amd64.deb").write_bytes(b"deb-bytes")
    (source_dir / "hostmate-0.1.0-56-validation.json").write_text('{"ok": true}\n', encoding="utf-8")
    (security_dir / "dependency-audit-0.1.0-56.summary.json").write_text('{"ok": true}\n', encoding="utf-8")
    for name in (
        "beta-trial-guide.md",
        "beta-user-checklist.md",
        "private-beta-handoff.md",
        "install-quickstart.md",
        "remote-mode-quickstart.md",
        "platform-security-snapshot.md",
        "failure-modes.md",
        "private-beta.md",
        "operator-responsibility.md",
        "notifications.md",
        "real-world-vps-trial.md",
        "real-world-vps-trial-report.md",
    ):
        (docs_dir / name).write_text(f"# {name}\n", encoding="utf-8")
    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    (scripts_dir / "private_beta_preflight.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    (scripts_dir / "private_beta_install.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    stale_dir = output_root / "hostmate-0.1.0-56"
    stale_dir.mkdir(parents=True)
    (stale_dir / "stale.txt").write_text("stale\n", encoding="utf-8")

    MODULE.build_bundle(
        repo_root=tmp_path,
        version="0.1.0-56",
        arch="amd64",
        source_dir=source_dir,
        security_dir=security_dir,
        output_root=output_root,
    )

    assert not (stale_dir / "stale.txt").exists()


def test_build_zip_archives_bundle_folder(tmp_path: Path) -> None:
    bundle_dir = tmp_path / "hostmate-0.1.0-56"
    bundle_dir.mkdir()
    (bundle_dir / "README.md").write_text("bundle\n", encoding="utf-8")

    zip_path = MODULE.build_zip(bundle_dir)

    assert zip_path == tmp_path / "hostmate-0.1.0-56-beta.zip"
    assert zip_path.exists()


def test_build_zip_is_reproducible_across_file_mtime_changes(tmp_path: Path) -> None:
    bundle_dir = tmp_path / "hostmate-0.1.0-56"
    bundle_dir.mkdir()
    readme = bundle_dir / "README.md"
    readme.write_text("bundle\n", encoding="utf-8")

    first_zip = MODULE.build_zip(bundle_dir)
    first_hash = hashlib.sha256(first_zip.read_bytes()).hexdigest()
    os.utime(readme, (1700000000, 1700000000))
    second_zip = MODULE.build_zip(bundle_dir)
    second_hash = hashlib.sha256(second_zip.read_bytes()).hexdigest()

    assert first_hash == second_hash


def test_build_zip_sets_only_bundle_scripts_executable(tmp_path: Path) -> None:
    bundle_dir = tmp_path / "hostmate-0.1.0-56"
    bundle_dir.mkdir()
    (bundle_dir / "README.md").write_text("bundle\n", encoding="utf-8")
    (bundle_dir / "HOSTMATE-PREFLIGHT.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    (bundle_dir / "HOSTMATE-INSTALL.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")

    zip_path = MODULE.build_zip(bundle_dir)

    with zipfile.ZipFile(zip_path) as archive:
        modes = {
            name: (archive.getinfo(name).external_attr >> 16) & 0o777
            for name in archive.namelist()
            if not name.endswith("/")
        }

    assert modes == {
        "hostmate-0.1.0-56/HOSTMATE-INSTALL.sh": 0o755,
        "hostmate-0.1.0-56/HOSTMATE-PREFLIGHT.sh": 0o755,
        "hostmate-0.1.0-56/README.md": 0o644,
    }


def test_real_bundle_markdown_links_stay_inside_bundle(tmp_path: Path) -> None:
    source_dir = tmp_path / "release-validation"
    security_dir = tmp_path / "security"
    output_root = tmp_path / "beta"
    source_dir.mkdir()
    security_dir.mkdir()
    (source_dir / "hostmate_0.1.0-74_amd64.deb").write_bytes(b"deb-bytes")
    (source_dir / "hostmate-0.1.0-74-validation.json").write_text('{"ok": true}\n', encoding="utf-8")
    (security_dir / "dependency-audit-0.1.0-74.summary.json").write_text('{"ok": true}\n', encoding="utf-8")

    bundle_dir = MODULE.build_bundle(
        repo_root=REPO_ROOT,
        version="0.1.0-74",
        arch="amd64",
        source_dir=source_dir,
        security_dir=security_dir,
        output_root=output_root,
    )

    missing: list[str] = []
    for markdown_path in bundle_dir.glob("*.md"):
        text = markdown_path.read_text(encoding="utf-8")
        for match in MARKDOWN_LINK_RE.finditer(text):
            target = match.group(1).split("#", 1)[0]
            if not target or "://" in target or target.startswith(("mailto:", "#")):
                continue
            target_path = (markdown_path.parent / target).resolve()
            if target_path.parent != bundle_dir.resolve() or not target_path.exists():
                missing.append(f"{markdown_path.name} -> {match.group(1)}")

    assert missing == []
