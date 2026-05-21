from __future__ import annotations

import argparse
import json
import posixpath
import re
from pathlib import Path
from typing import Any


SCHEMA = "hostmate.public-export-validation.v1"
TEXT_SUFFIXES = {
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
REQUIRED_EXPORT_FILES = (
    "README.md",
    "LICENSE",
    "SECURITY.md",
    "docs/public-readiness/gitleaks-history-2026-05-16.json",
    "docs/public-readiness/public-export-decision.json",
    "docs/public-readiness/public-export-manifest.json",
)
PRIVATE_EVIDENCE_PATHS = {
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
PRIVATE_EVIDENCE_PREFIXES = ("docs/trials/",)
INTERNAL_AGENT_PATH_PARTS = ("/AI_SYNC/", "/.codex/", "/.claude/", "/.qwen/")
INTERNAL_AGENT_FILENAMES = {"AGENTS.md", "CLAUDE.md", "QWEN.md"}
FORBIDDEN_TEXT_PATTERNS = {
    "live-vps-45-ip": r"\b45\.89\.105\.241\b",
    "live-vps-38-ip": r"\b38\.180\.236\.180\b",
    "live-vps-149-ip": r"\b149\.33\.38\.81\b",
    "live-vps-146-ip": r"\b146\.70\.222\.155\b",
    "live-sslip-host": r"\bhostmate\.45\.89\.105\.241\.sslip\.io\b",
    "known-disposable-vps-password": re.escape("qjT4" + "QedD73"),
}
MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def iter_export_files(export_root: Path) -> list[Path]:
    return sorted(path for path in export_root.rglob("*") if path.is_file() and ".git" not in path.parts)


def read_text(path: Path) -> str | None:
    if path.suffix.lower() not in TEXT_SUFFIXES:
        return None
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return None


def is_private_evidence_path(relative_path: str) -> bool:
    return relative_path in PRIVATE_EVIDENCE_PATHS or any(
        relative_path.startswith(prefix) for prefix in PRIVATE_EVIDENCE_PREFIXES
    )


def is_internal_agent_path(relative_path: str) -> bool:
    normalized = f"/{relative_path}"
    return Path(relative_path).name in INTERNAL_AGENT_FILENAMES or any(part in normalized for part in INTERNAL_AGENT_PATH_PARTS)


def local_markdown_target(relative_path: str, target: str) -> str | None:
    target_path = target.split("#", 1)[0].split("?", 1)[0].strip()
    if not target_path or target_path.startswith("#") or "://" in target_path or target_path.startswith("mailto:"):
        return None
    if target_path.startswith("/"):
        resolved = target_path.lstrip("/")
    else:
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(relative_path), target_path))
    return resolved


def markdown_link_findings(export_root: Path, relative_path: str, text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for match in MARKDOWN_LINK_RE.finditer(text):
        target = match.group(1)
        resolved = local_markdown_target(relative_path, target)
        if resolved is None:
            continue
        if is_private_evidence_path(resolved):
            findings.append(
                {
                    "type": "private-evidence-link",
                    "path": relative_path,
                    "target": target,
                    "resolved_target": resolved,
                }
            )
            continue
        if not (export_root / resolved).exists():
            findings.append(
                {
                    "type": "missing-markdown-link",
                    "path": relative_path,
                    "target": target,
                    "resolved_target": resolved,
                }
            )
    return findings


def validate_public_export(export_root: Path) -> dict[str, Any]:
    export_root = export_root.resolve()
    findings: list[dict[str, Any]] = []

    for relative in REQUIRED_EXPORT_FILES:
        if not (export_root / relative).is_file():
            findings.append({"type": "missing-required-file", "path": relative})

    for path in iter_export_files(export_root):
        relative = path.relative_to(export_root).as_posix()
        if is_private_evidence_path(relative):
            findings.append({"type": "private-evidence-file", "path": relative})
        if is_internal_agent_path(relative):
            findings.append({"type": "internal-agent-file", "path": relative})

        text = read_text(path)
        if text is None:
            continue
        for name, pattern in FORBIDDEN_TEXT_PATTERNS.items():
            if re.search(pattern, text):
                findings.append({"type": "forbidden-private-identifier", "path": relative, "pattern": name})
        if relative.endswith(".md"):
            findings.extend(markdown_link_findings(export_root, relative, text))

    valid = not findings
    return {
        "schema": SCHEMA,
        "status": "valid" if valid else "invalid",
        "valid_public_export": valid,
        "finding_count": len(findings),
        "findings": findings,
        "export_root": str(export_root),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="validate_public_export")
    parser.add_argument("--export-root", type=Path, required=True)
    parser.add_argument(
        "--fail-if-invalid",
        action="store_true",
        help="exit with status 1 when the sanitized public export has validation findings",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = validate_public_export(args.export_root)
    except OSError as exc:
        print(f"FAIL {exc}", flush=True)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True), flush=True)
    if args.fail_if_invalid and not report["valid_public_export"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
