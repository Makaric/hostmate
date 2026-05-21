from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "validate_public_export.py"

spec = importlib.util.spec_from_file_location("validate_public_export", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def write_minimal_export(tmp_path: Path) -> Path:
    export = tmp_path / "export"
    (export / "docs" / "public-readiness").mkdir(parents=True)
    (export / ".github" / "ISSUE_TEMPLATE").mkdir(parents=True)
    (export / "README.md").write_text("# HostMate\n\nSee [Security](SECURITY.md).\n", encoding="utf-8")
    (export / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
    (export / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
    (export / "docs" / "public-readiness" / "gitleaks-history-2026-05-16.json").write_text(
        '{"finding_count":0}\n',
        encoding="utf-8",
    )
    (export / "docs" / "public-readiness" / "public-export-decision.json").write_text(
        '{"current_branch_public_safe":true}\n',
        encoding="utf-8",
    )
    (export / "docs" / "public-readiness" / "public-export-manifest.json").write_text(
        '{"schema":"hostmate.public-export.v1"}\n',
        encoding="utf-8",
    )
    return export


def test_validate_public_export_accepts_minimal_export(tmp_path: Path) -> None:
    export = write_minimal_export(tmp_path)

    report = module.validate_public_export(export)

    assert report["schema"] == "hostmate.public-export-validation.v1"
    assert report["status"] == "valid"
    assert report["valid_public_export"] is True
    assert report["findings"] == []


def test_validate_public_export_finds_private_files_and_agent_tails(tmp_path: Path) -> None:
    export = write_minimal_export(tmp_path)
    (export / "docs" / "trials").mkdir(parents=True)
    (export / "docs" / "trials" / "live.md").write_text("trial\n", encoding="utf-8")
    (export / "CLAUDE.md").write_text("local assistant instructions\n", encoding="utf-8")
    (export / "AI_SYNC").mkdir()
    (export / "AI_SYNC" / "handoff.md").write_text("handoff\n", encoding="utf-8")

    report = module.validate_public_export(export)

    assert report["status"] == "invalid"
    findings = {(finding["type"], finding["path"]) for finding in report["findings"]}
    assert ("private-evidence-file", "docs/trials/live.md") in findings
    assert ("internal-agent-file", "CLAUDE.md") in findings
    assert ("internal-agent-file", "AI_SYNC/handoff.md") in findings


def test_validate_public_export_finds_forbidden_identifiers_and_links(tmp_path: Path) -> None:
    export = write_minimal_export(tmp_path)
    known_vps_password = "qjT4" + "QedD73"
    (export / "docs" / "guide.md").write_text(
        "See [private](private-beta-handoff.md), [missing](missing.md), "
        f"and hostmate.example.invalid with {known_vps_password}.\n",
        encoding="utf-8",
    )

    report = module.validate_public_export(export)

    assert report["status"] == "invalid"
    finding_types = [finding["type"] for finding in report["findings"]]
    assert "private-evidence-link" in finding_types
    assert "missing-markdown-link" in finding_types
    assert finding_types.count("forbidden-private-identifier") >= 2


def test_validate_public_export_rejects_private_release_handoff(tmp_path: Path) -> None:
    export = write_minimal_export(tmp_path)
    (export / "docs" / "private-release-collaborator-handoff.md").write_text("private release\n", encoding="utf-8")

    report = module.validate_public_export(export)

    assert report["status"] == "invalid"
    assert {
        "type": "private-evidence-file",
        "path": "docs/private-release-collaborator-handoff.md",
    } in report["findings"]


def test_main_fails_when_export_is_invalid(tmp_path: Path, capsys) -> None:
    export = write_minimal_export(tmp_path)
    (export / "README.md").write_text("Live host 203.0.113.38\n", encoding="utf-8")

    assert module.main(["--export-root", str(export), "--fail-if-invalid"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["valid_public_export"] is False
