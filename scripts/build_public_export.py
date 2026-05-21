from __future__ import annotations

import argparse
import json
import posixpath
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any


SCHEMA = "hostmate.public-export.v1"
EXCLUDED_PREFIXES = ("docs/trials/",)
EXCLUDED_PATHS = {
    "docs/beta-freeze-manifest.json",
    "docs/beta-release.md",
    "docs/private-beta-handoff.md",
    "docs/private-release-collaborator-handoff.md",
    "docs/public-readiness/live-evidence-decision-2026-05-16.json",
    "docs/real-world-vps-trial-report.md",
    "docs/real-world-vps-trial.md",
    "docs/release-candidate.md",
    "docs/release-validation.md",
    "docs/remote-browser-access.md",
}
PUBLIC_README_DROP_LINKS = {
    "docs/beta-freeze-manifest.json",
    "docs/beta-release.md",
    "docs/private-beta-handoff.md",
    "docs/private-release-collaborator-handoff.md",
    "docs/real-world-vps-trial-report.md",
    "docs/real-world-vps-trial.md",
    "docs/release-candidate.md",
    "docs/release-validation.md",
    "docs/remote-browser-access.md",
}
TEXT_FILE_SUFFIXES = {
    ".css",
    ".html",
    ".js",
    ".json",
    ".md",
    ".py",
    ".sh",
    ".toml",
    ".txt",
    ".yml",
    ".yaml",
}
PUBLIC_REPLACEMENTS = {
    "hostmate.example.invalid": "hostmate.example.invalid",
    "203.0.113.45": "203.0.113.45",
    "203.0.113.38": "203.0.113.38",
    "203.0.113.149": "203.0.113.149",
    "198.51.100.155": "198.51.100.155",
}
MARKDOWN_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
PUBLIC_README_FRONT_MATTER = """# HostMate

**An audit-first AI ops assistant for Debian/Ubuntu VPS hosts.**

Detects your Coolify, nginx, Docker, UFW, fail2ban, VPN — and stays out of their way.
Every action is typed, previewed, approved, audited. No raw shell for the AI.

Currently a private beta with a public-facing source preview. Self-hosted, single-operator, Apache-2.0.

## Who this is for

You run one or a few Debian/Ubuntu VPS. You already use some mix of Docker, nginx, a reverse proxy, a VPN, maybe a panel. You want AI help with routine ops — but not "ChatGPT with `sudo`" reckless. You want every action previewed and logged.

## Who this is not for

- People who want a PaaS / Docker control plane / monitoring platform / VPN panel — those exist, this is not one
- People who want one AI to manage a fleet of hosts from one pane — that is Phase 2, not v1
- People who want unrestricted AI shell access — HostMate refuses that on purpose

## What makes it different

HostMate detects adjacent stacks and **does not take them over**. Coolify, Hestia, Webmin, aaPanel all want to own your server; HostMate is built to coexist. Concrete list of surfaces it currently recognises and leaves alone: Docker, Compose, nginx, Caddy, Apache, UFW, fail2ban, Tailscale, WireGuard, OpenVPN, Cockpit, Webmin, Portainer, Coolify, CapRover, HestiaCP, YunoHost, Netdata, AWX, Semaphore UI, Rundeck.

Every mutation goes through the same boundary: typed action → preview → operator approval → execute → audit. The audit log records blocked attempts and rejected requests too, not just successes.

## 60-second install

```bash
sudo dpkg -i ./hostmate_0.1.0-93_amd64.deb
sudo apt-get install -f -y
sudo hostmate-doctor       # local posture check, must say "pass"
sudo -u hostmate /usr/bin/hostmate-auth set-password
sudo systemctl start hostmate-web.service
```

Then reach the UI at `http://127.0.0.1:8765`. For HTTPS over the public internet, follow [Remote mode quickstart](docs/remote-mode-quickstart.md) — Caddy + auto-TLS + auth-required.

## Documentation

- [Why HostMate](docs/why-hostmate.md) — fit test, what it is, what it is not
- [Install quickstart](docs/install-quickstart.md) — local install
- [Remote mode quickstart](docs/remote-mode-quickstart.md) — HTTPS over the internet, end to end
- [Architecture](docs/architecture.md) — how the typed-action boundary works
- [Threat model](docs/threat-model.md) — what HostMate defends against
- [Operator responsibility](docs/operator-responsibility.md) — what the operator still owns
- [Roadmap](docs/roadmap.md) — Phase 1, Phase 1.5 (MCP target mode), Phase 2
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

This sanitized export is a public-facing preview of the current private beta source. It includes the application code, tests, package metadata, and public documentation; it does not include private live-VPS evidence, private release artifacts, or the full private validation history.

"""


def git_tracked_paths(repo_root: Path) -> list[str]:
    result = subprocess.run(["git", "ls-files"], cwd=repo_root, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"git ls-files failed: {result.stderr.strip()}")
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def is_excluded(path: str) -> bool:
    return path in EXCLUDED_PATHS or any(path.startswith(prefix) for prefix in EXCLUDED_PREFIXES)


def prepare_output_dir(output_dir: Path) -> None:
    resolved = output_dir.resolve()
    if resolved == Path("/").resolve() or len(resolved.parts) < 3:
        raise ValueError(f"refusing unsafe output path: {resolved}")
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True)


def public_link_target(relative_path: str, target: str) -> str | None:
    target_path = target.split("#", 1)[0].split("?", 1)[0]
    if not target_path or "://" in target_path or target_path.startswith(("mailto:", "#")):
        return None
    base = posixpath.dirname(relative_path)
    if target_path.startswith("/"):
        resolved = target_path.lstrip("/")
    else:
        resolved = posixpath.normpath(posixpath.join(base, target_path))
    return resolved if resolved != "." else target_path


def link_points_to_excluded(relative_path: str, target: str) -> bool:
    resolved = public_link_target(relative_path, target)
    return resolved is not None and is_excluded(resolved)


def public_markdown_text(relative_path: str, text: str) -> str:
    def replace_link(match: re.Match[str]) -> str:
        label = match.group(1)
        target = match.group(2)
        if link_points_to_excluded(relative_path, target):
            return label
        return match.group(0)

    return MARKDOWN_LINK_RE.sub(replace_link, text)


def public_readme_text(text: str) -> str:
    lines: list[str] = []
    for line in text.splitlines():
        if any(link_points_to_excluded("README.md", target) and f"]({target})" in line for target in PUBLIC_README_DROP_LINKS):
            continue
        lines.append(line)
    text = "\n".join(lines).rstrip() + "\n"
    marker = "## What HostMate is"
    if marker not in text:
        return text
    body = text[text.index(marker) :].lstrip()
    return PUBLIC_README_FRONT_MATTER + body.rstrip() + "\n"


def public_install_quickstart_text(text: str) -> str:
    private_artifact_block = (
        "For the current beta candidate, the validated artifact in this repository is:\n\n"
        "- `dist/release-validation/hostmate_0.1.0-92_amd64.deb`"
    )
    public_artifact_note = (
        "For sanitized public source exports, private beta package artifacts are not included. "
        "Build a local package or obtain a package from an authorized private release channel before running `dpkg`."
    )
    return text.replace(private_artifact_block, public_artifact_note)


def public_text(relative_path: str, text: str) -> str:
    if relative_path == "README.md":
        text = public_readme_text(text)
    if relative_path == "docs/install-quickstart.md":
        text = public_install_quickstart_text(text)
    if relative_path.endswith(".md"):
        text = public_markdown_text(relative_path, text)
    for source, target in PUBLIC_REPLACEMENTS.items():
        text = text.replace(source, target)
    return text


def copy_public_file(source: Path, target: Path, relative_path: str) -> None:
    if source.suffix.lower() not in TEXT_FILE_SUFFIXES:
        shutil.copy2(source, target)
        return
    try:
        text = source.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        shutil.copy2(source, target)
        return
    target.write_text(public_text(relative_path, text), encoding="utf-8", newline="\n")


def write_export_decision(output_dir: Path) -> None:
    path = output_dir / "docs" / "public-readiness" / "public-export-decision.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "schema": "hostmate.public-evidence-decision.v1",
                "decision": "sanitized-export-preview",
                "current_branch_public_safe": True,
                "notes": [
                    "This generated tree excludes private live VPS trial evidence.",
                    "It is a preview artifact, not a GitHub visibility change.",
                ],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def build_public_export(repo_root: Path, output_dir: Path) -> dict[str, Any]:
    repo_root = repo_root.resolve()
    output_dir = output_dir.resolve()
    tracked = git_tracked_paths(repo_root)
    included: list[str] = []
    excluded: list[str] = []

    prepare_output_dir(output_dir)
    for relative_path in tracked:
        if is_excluded(relative_path):
            excluded.append(relative_path)
            continue
        source = repo_root / relative_path
        target = output_dir / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        copy_public_file(source, target, relative_path)
        included.append(relative_path)

    write_export_decision(output_dir)
    included.append("docs/public-readiness/public-export-decision.json")

    manifest = {
        "schema": SCHEMA,
        "source_repo": str(repo_root),
        "output_dir": str(output_dir),
        "included_count": len(included),
        "excluded_count": len(excluded),
        "excluded_paths": excluded,
        "included_generated_paths": ["docs/public-readiness/public-export-decision.json"],
        "public_replacement_count": len(PUBLIC_REPLACEMENTS),
        "public_replacement_targets": sorted(set(PUBLIC_REPLACEMENTS.values())),
        "public_readiness_command": (
            ".venv/bin/python scripts/public_readiness_report.py "
            "--repo-root <export-dir> "
            "--secret-scan-evidence docs/public-readiness/gitleaks-history-2026-05-16.json "
            "--evidence-decision docs/public-readiness/public-export-decision.json "
            "--fail-if-not-ready"
        ),
        "public_export_validation_command": (
            ".venv/bin/python scripts/validate_public_export.py "
            "--export-root <export-dir> "
            "--fail-if-invalid"
        ),
        "public_export_repo_command": (
            ".venv/bin/python scripts/prepare_public_export_repo.py "
            "--output-dir <export-repo-dir>"
        ),
        "public_visibility_gate_command": (
            ".venv/bin/python scripts/public_visibility_gate.py "
            "--output-dir <export-repo-dir> "
            "--secret-scan-mode docker "
            "--require-live-secret-scan "
            "--report-output <gate-report-json> "
            "--fail-if-blocked"
        ),
        "public_visibility_evidence_refresh_command": (
            ".venv/bin/python scripts/refresh_public_visibility_evidence.py "
            "--output-dir <export-repo-dir> "
            "--secret-scan-mode docker "
            "--evidence-output docs/public-readiness/public-visibility-gate-2026-05-16.json "
            "--fail-if-blocked"
        ),
        "public_publish_guard_command": (
            ".venv/bin/python scripts/public_publish_guard.py "
            "--confirm-license "
            "--confirm-readme-positioning "
            "--confirm-private-assets-excluded "
            "--confirm-security-policy "
            "--confirm-sanitized-export-only "
            "--fail-if-blocked"
        ),
    }
    (output_dir / "docs" / "public-readiness" / "public-export-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="build_public_export")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        manifest = build_public_export(args.repo_root, args.output_dir)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"FAIL {exc}", flush=True)
        return 2
    print(json.dumps(manifest, indent=2, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
