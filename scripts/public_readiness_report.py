from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any


SCHEMA = "hostmate.public-readiness.v1"
LICENSE_FILES = ("LICENSE", "LICENSE.md", "COPYING")
REQUIRED_PUBLIC_FILES = (
    "SECURITY.md",
    "CONTRIBUTING.md",
    ".github/ISSUE_TEMPLATE/bug_report.md",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/ISSUE_TEMPLATE/private_beta_feedback.md",
)
DEFAULT_EVIDENCE_DECISION = Path("docs/public-readiness/live-evidence-decision-2026-05-16.json")
TEXT_SUFFIXES = {".md", ".json", ".yml", ".yaml", ".txt"}
IPV4_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
SSLIP_RE = re.compile(r"\b[a-zA-Z0-9.-]+\.sslip\.io\b")
ROOT_EVIDENCE_RE = re.compile(r"/root/hostmate[-A-Za-z0-9_./]*")
VPN_TOPOLOGY_TERMS = ("Amnezia", "XRay", "OpenVPN Cloak")


def existing_paths(repo_root: Path, paths: tuple[str, ...]) -> list[str]:
    return [path for path in paths if (repo_root / path).is_file()]


def public_ipv4_addresses(text: str) -> list[str]:
    addresses: set[str] = set()
    for match in IPV4_RE.finditer(text):
        value = match.group(0)
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if address.version == 4 and address.is_global:
            addresses.add(value)
    return sorted(addresses)


def git_tracked_files(repo_root: Path) -> list[Path] | None:
    if not (repo_root / ".git").exists():
        return None
    result = subprocess.run(
        ["git", "ls-files"],
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return None
    return [repo_root / line for line in result.stdout.splitlines() if line.strip()]


def fallback_files(repo_root: Path) -> list[Path]:
    candidates: list[Path] = []
    for name in ("README.md", "SECURITY.md"):
        path = repo_root / name
        if path.is_file():
            candidates.append(path)
    docs = repo_root / "docs"
    if docs.is_dir():
        candidates.extend(path for path in docs.rglob("*") if path.is_file())
    return candidates


def public_evidence_scan_paths(repo_root: Path) -> list[Path]:
    tracked = git_tracked_files(repo_root)
    candidates = tracked if tracked is not None else fallback_files(repo_root)
    scan_paths: list[Path] = []
    for path in candidates:
        try:
            relative = path.relative_to(repo_root)
        except ValueError:
            continue
        relative_text = relative.as_posix()
        if relative_text in {"README.md", "SECURITY.md"} or relative_text.startswith("docs/"):
            if path.suffix.lower() in TEXT_SUFFIXES:
                scan_paths.append(path)
    return sorted(scan_paths)


def evidence_findings_for_path(repo_root: Path, path: Path) -> dict[str, Any] | None:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return None
    relative = path.relative_to(repo_root).as_posix()
    findings: dict[str, Any] = {"path": relative}

    ips = public_ipv4_addresses(text)
    sslip_hosts = sorted(set(SSLIP_RE.findall(text)))
    root_paths = sorted(set(ROOT_EVIDENCE_RE.findall(text)))
    topology_terms = [term for term in VPN_TOPOLOGY_TERMS if term in text]

    if ips:
        findings["public_ipv4_addresses"] = ips
    if sslip_hosts:
        findings["sslip_hostnames"] = sslip_hosts
    if root_paths:
        findings["root_evidence_paths"] = root_paths[:20]
        if len(root_paths) > 20:
            findings["root_evidence_paths_truncated"] = len(root_paths) - 20
    if topology_terms:
        findings["vpn_or_edge_topology_terms"] = topology_terms

    return findings if len(findings) > 1 else None


def public_evidence_findings(repo_root: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for path in public_evidence_scan_paths(repo_root):
        path_findings = evidence_findings_for_path(repo_root, path)
        if path_findings is not None:
            findings.append(path_findings)
    return findings


def secret_scan_status(repo_root: Path, evidence_path: Path | None = None) -> dict[str, Any]:
    scanner_path = shutil.which("gitleaks")
    status: dict[str, Any] = {
        "scanner": "gitleaks",
        "scanner_path": scanner_path,
        "scanner_available": scanner_path is not None,
        "history_scan_evidence": None,
        "status": "missing-evidence",
    }
    if evidence_path is not None:
        resolved = evidence_path if evidence_path.is_absolute() else repo_root / evidence_path
        if resolved.is_file() and resolved.stat().st_size > 0:
            status["history_scan_evidence"] = str(resolved)
            status["status"] = "recorded"
        else:
            status["history_scan_evidence"] = str(resolved)
            status["status"] = "evidence-missing"
    return status


def load_json_file(path: Path) -> dict[str, Any] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def evidence_decision_status(repo_root: Path, decision_path: Path | None = None) -> dict[str, Any]:
    path = decision_path or DEFAULT_EVIDENCE_DECISION
    resolved = path if path.is_absolute() else repo_root / path
    payload = load_json_file(resolved)
    if payload is None:
        return {
            "status": "missing",
            "path": str(resolved),
            "current_branch_public_safe": None,
            "decision": None,
        }
    public_safe = payload.get("current_branch_public_safe")
    decision = payload.get("decision")
    if public_safe is True:
        status = "current-branch-public-safe"
    elif public_safe is False:
        status = "sanitized-export-required"
    else:
        status = "invalid"
    return {
        "status": status,
        "path": str(resolved),
        "current_branch_public_safe": public_safe,
        "decision": decision if isinstance(decision, str) else None,
    }


def build_public_readiness_report(
    repo_root: Path,
    *,
    secret_scan_evidence: Path | None = None,
    evidence_decision: Path | None = None,
) -> dict[str, Any]:
    repo_root = repo_root.resolve()
    license_files = existing_paths(repo_root, LICENSE_FILES)
    missing_required = [path for path in REQUIRED_PUBLIC_FILES if not (repo_root / path).is_file()]
    evidence_findings = public_evidence_findings(repo_root)
    secret_scan = secret_scan_status(repo_root, evidence_path=secret_scan_evidence)
    evidence_decision_report = evidence_decision_status(repo_root, decision_path=evidence_decision)

    blockers: list[str] = []
    if not license_files:
        blockers.append("project license is missing")
    for path in missing_required:
        blockers.append(f"required public hygiene file is missing: {path}")
    if secret_scan["status"] != "recorded":
        blockers.append("full git-history secret scan evidence is missing")
    if secret_scan["status"] != "recorded" and not secret_scan["scanner_available"]:
        blockers.append("dedicated secret scanner is not installed: gitleaks")
    if evidence_findings and evidence_decision_report["status"] == "sanitized-export-required":
        blockers.append("current private branch/history must not be made public directly; use a sanitized export branch")
    elif evidence_findings:
        blockers.append("live VPS or private operator evidence needs review/redaction before public visibility")

    ready = not blockers
    return {
        "schema": SCHEMA,
        "status": "ready" if ready else "blocked",
        "ready_for_public_visibility": ready,
        "summary": (
            "HostMate is ready for public visibility checks."
            if ready
            else "HostMate is not ready for public visibility; inspect blockers."
        ),
        "license_files": license_files,
        "required_public_files": {
            "present": existing_paths(repo_root, REQUIRED_PUBLIC_FILES),
            "missing": missing_required,
        },
        "secret_scan": secret_scan,
        "public_evidence_review": {
            "finding_count": len(evidence_findings),
            "findings": evidence_findings,
            "decision": evidence_decision_report,
        },
        "manual_gates": [
            "maintainer confirms chosen license",
            "maintainer confirms public README positioning",
            "maintainer confirms private beta release assets can remain private or are replaced",
            "maintainer confirms security reporting path is active",
        ],
        "blockers": blockers,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="public_readiness_report")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument(
        "--secret-scan-evidence",
        type=Path,
        default=None,
        help="path to a non-empty full git-history secret scan evidence file",
    )
    parser.add_argument(
        "--evidence-decision",
        type=Path,
        default=None,
        help="path to the public evidence decision JSON",
    )
    parser.add_argument(
        "--fail-if-not-ready",
        action="store_true",
        help="exit with status 1 when public visibility is blocked",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = build_public_readiness_report(
            args.repo_root,
            secret_scan_evidence=args.secret_scan_evidence,
            evidence_decision=args.evidence_decision,
        )
    except OSError as exc:
        print(f"FAIL {exc}", flush=True)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True), flush=True)
    if args.fail_if_not_ready and not report["ready_for_public_visibility"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
