from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "public_readiness_report.py"

spec = importlib.util.spec_from_file_location("public_readiness_report", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def write_minimal_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / ".github" / "ISSUE_TEMPLATE").mkdir(parents=True)
    (repo / "README.md").write_text("# HostMate\n", encoding="utf-8")
    (repo / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
    (repo / "CONTRIBUTING.md").write_text("# Contributing\n", encoding="utf-8")
    (repo / ".github" / "ISSUE_TEMPLATE" / "bug_report.md").write_text("bug\n", encoding="utf-8")
    (repo / ".github" / "ISSUE_TEMPLATE" / "config.yml").write_text(
        "blank_issues_enabled: false\n",
        encoding="utf-8",
    )
    (repo / ".github" / "ISSUE_TEMPLATE" / "private_beta_feedback.md").write_text("feedback\n", encoding="utf-8")
    return repo


def write_evidence_decision(repo: Path, *, current_branch_public_safe: bool) -> Path:
    path = repo / "docs" / "public-readiness" / "live-evidence-decision.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "schema": "hostmate.public-evidence-decision.v1",
                "decision": "test",
                "current_branch_public_safe": current_branch_public_safe,
            }
        ),
        encoding="utf-8",
    )
    return path


def test_build_public_readiness_report_blocks_current_private_beta_risks(
    monkeypatch,
    tmp_path: Path,
) -> None:
    repo = write_minimal_repo(tmp_path)
    (repo / "docs" / "trial.md").write_text(
        "Validated on 203.0.113.45 with hostmate.example.invalid "
        "and /root/hostmate-live-private-beta evidence for Amnezia/XRay.\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(module.shutil, "which", lambda name: None)

    report = module.build_public_readiness_report(repo)

    assert report["schema"] == "hostmate.public-readiness.v1"
    assert report["status"] == "blocked"
    assert report["ready_for_public_visibility"] is False
    assert "project license is missing" in report["blockers"]
    assert "full git-history secret scan evidence is missing" in report["blockers"]
    assert "dedicated secret scanner is not installed: gitleaks" in report["blockers"]
    assert "live VPS or private operator evidence needs review/redaction before public visibility" in report["blockers"]
    assert report["public_evidence_review"]["decision"]["status"] == "missing"
    assert report["public_evidence_review"]["finding_count"] == 1
    finding = report["public_evidence_review"]["findings"][0]
    assert finding["path"] == "docs/trial.md"
    assert finding["public_ipv4_addresses"] == ["203.0.113.45"]
    assert finding["sslip_hostnames"] == ["hostmate.example.invalid"]
    assert finding["root_evidence_paths"] == ["/root/hostmate-live-private-beta"]
    assert finding["vpn_or_edge_topology_terms"] == ["Amnezia", "XRay"]


def test_build_public_readiness_report_can_pass_when_public_gates_have_evidence(
    monkeypatch,
    tmp_path: Path,
) -> None:
    repo = write_minimal_repo(tmp_path)
    (repo / "LICENSE").write_text("License text\n", encoding="utf-8")
    (repo / "docs" / "public.md").write_text("Uses example address 203.0.113.10 only.\n", encoding="utf-8")
    evidence = repo / "dist" / "security" / "gitleaks-history.json"
    evidence.parent.mkdir(parents=True)
    evidence.write_text('{"findings":[]}\n', encoding="utf-8")
    monkeypatch.setattr(module.shutil, "which", lambda name: "/usr/bin/gitleaks")

    report = module.build_public_readiness_report(repo, secret_scan_evidence=evidence)

    assert report["status"] == "ready"
    assert report["ready_for_public_visibility"] is True
    assert report["license_files"] == ["LICENSE"]
    assert report["secret_scan"]["status"] == "recorded"
    assert report["secret_scan"]["scanner_available"] is True
    assert report["public_evidence_review"]["finding_count"] == 0
    assert report["blockers"] == []


def test_recorded_secret_scan_evidence_does_not_require_local_scanner(
    monkeypatch,
    tmp_path: Path,
) -> None:
    repo = write_minimal_repo(tmp_path)
    (repo / "LICENSE").write_text("License text\n", encoding="utf-8")
    evidence = repo / "docs" / "public-readiness" / "gitleaks-history.json"
    evidence.parent.mkdir(parents=True)
    evidence.write_text('{"schema":"hostmate.secret-scan-evidence.v1","result":{"finding_count":0}}\n', encoding="utf-8")
    monkeypatch.setattr(module.shutil, "which", lambda name: None)

    report = module.build_public_readiness_report(repo, secret_scan_evidence=evidence)

    assert report["status"] == "ready"
    assert report["secret_scan"]["status"] == "recorded"
    assert report["secret_scan"]["scanner_available"] is False
    assert "dedicated secret scanner is not installed: gitleaks" not in report["blockers"]


def test_evidence_decision_turns_live_evidence_into_sanitized_export_blocker(
    monkeypatch,
    tmp_path: Path,
) -> None:
    repo = write_minimal_repo(tmp_path)
    (repo / "LICENSE").write_text("License text\n", encoding="utf-8")
    (repo / "docs" / "trial.md").write_text("Validated on 203.0.113.45.\n", encoding="utf-8")
    secret_evidence = repo / "docs" / "public-readiness" / "gitleaks-history.json"
    secret_evidence.parent.mkdir(parents=True)
    secret_evidence.write_text("[]\n", encoding="utf-8")
    evidence_decision = write_evidence_decision(repo, current_branch_public_safe=False)
    monkeypatch.setattr(module.shutil, "which", lambda name: None)

    report = module.build_public_readiness_report(
        repo,
        secret_scan_evidence=secret_evidence,
        evidence_decision=evidence_decision,
    )

    assert report["status"] == "blocked"
    assert report["public_evidence_review"]["decision"]["status"] == "sanitized-export-required"
    assert "live VPS or private operator evidence needs review/redaction before public visibility" not in report["blockers"]
    assert "current private branch/history must not be made public directly; use a sanitized export branch" in report["blockers"]


def test_main_fails_when_requested_and_report_is_blocked(
    monkeypatch,
    tmp_path: Path,
    capsys,
) -> None:
    repo = write_minimal_repo(tmp_path)
    monkeypatch.setattr(module.shutil, "which", lambda name: None)

    assert module.main(["--repo-root", str(repo), "--fail-if-not-ready"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ready_for_public_visibility"] is False


def test_main_reports_filesystem_errors_without_traceback(monkeypatch, tmp_path: Path, capsys) -> None:
    def fail_report(*args, **kwargs):
        raise OSError("workspace unavailable")

    monkeypatch.setattr(module, "build_public_readiness_report", fail_report)

    assert module.main(["--repo-root", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "workspace unavailable" in captured.out
    assert captured.err == ""
