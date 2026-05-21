from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "private_beta_readiness_report.py"
BETA_BYTES = b"beta"
BETA_SHA256 = hashlib.sha256(BETA_BYTES).hexdigest()

spec = importlib.util.spec_from_file_location("private_beta_readiness_report", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def write_minimal_repo(
    tmp_path: Path,
    *,
    source_version: str = "0.1.0-86",
    frozen_version: str = "0.1.0-86",
    supported_targets: list[str] | None = None,
    operator_boundary: dict[str, str] | None = None,
    decision: str = "go for controlled private beta",
) -> Path:
    repo = tmp_path / "repo"
    (repo / "debian").mkdir(parents=True)
    (repo / "docs").mkdir()
    (repo / "scripts").mkdir()
    (repo / "dist" / "beta").mkdir(parents=True)
    (repo / "dist" / "release-validation").mkdir(parents=True)

    beta_zip = repo / "dist" / "beta" / f"hostmate-{frozen_version}-beta.zip"
    deb = repo / "dist" / "release-validation" / f"hostmate_{frozen_version}_amd64.deb"
    validation = repo / "dist" / "release-validation" / f"hostmate-{frozen_version}-validation.json"
    for path in (beta_zip, deb, validation):
        path.write_bytes(BETA_BYTES)

    (repo / "debian" / "changelog").write_text(
        f"hostmate ({source_version}) unstable; urgency=medium\n\n"
        "  * test\n\n"
        " -- HostMate <ops@example.invalid>  Mon, 27 Apr 2026 00:00:00 +0000\n",
        encoding="utf-8",
    )
    (repo / "scripts" / "build_beta_bundle.py").write_text(
        "from pathlib import Path\n"
        "import argparse\n"
        "parser = argparse.ArgumentParser()\n"
        "parser.add_argument('--repo-root')\n"
        "parser.add_argument('--output-root', required=True)\n"
        "parser.add_argument('--version')\n"
        "parser.add_argument('--zip', action='store_true')\n"
        "args = parser.parse_args()\n"
        f"version = args.version or {frozen_version!r}\n"
        "output_root = Path(args.output_root)\n"
        "output_root.mkdir(parents=True, exist_ok=True)\n"
        "(output_root / f'hostmate-{version}').mkdir(parents=True, exist_ok=True)\n"
        "(output_root / f'hostmate-{version}-beta.zip').write_bytes(b'beta')\n",
        encoding="utf-8",
    )
    manifest = {
        "schema": "hostmate.private_beta.freeze.v1",
        "version": frozen_version,
        "status": "private-beta candidate",
        "decision": decision,
        "supported_targets": supported_targets or ["Debian 12", "Ubuntu 24.04"],
        "artifact_policy": {
            "package_rebuild_required_for": [
                "packaged runtime behavior",
                "install or first-use contract",
            ],
        },
        "artifacts": {
            "deb": {
                "path": f"dist/release-validation/hostmate_{frozen_version}_amd64.deb",
                "sha256": BETA_SHA256,
            },
            "beta_zip": {
                "path": f"dist/beta/hostmate-{frozen_version}-beta.zip",
                "sha256": BETA_SHA256,
            },
        },
        "validation_evidence": {
            "packaged_candidate": {
                "path": f"dist/release-validation/hostmate-{frozen_version}-validation.json",
                "sha256": BETA_SHA256,
            },
        },
        "operator_boundary": operator_boundary
        or {
            "web_bind": "127.0.0.1",
            "access": "SSH port forwarding",
            "public_ui_exposure": "not supported in this private beta",
            "telemetry": "no product telemetry or phone-home service",
        },
    }
    (repo / "docs" / "beta-freeze-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return repo


def test_build_readiness_report_marks_current_beta_ready(tmp_path: Path) -> None:
    repo = write_minimal_repo(tmp_path)

    report = module.build_readiness_report(repo)

    assert report["schema"] == "hostmate.private_beta.readiness.v1"
    assert report["status"] == "ready"
    assert report["ready_for_private_beta"] is True
    assert report["candidate"]["version"] == "0.1.0-86"
    assert report["release_state"]["status"] == "frozen-current"
    assert report["artifact_health"]["status"] == "ok"
    assert report["beta_bundle_rebuild"]["status"] == "ok"
    assert report["beta_bundle_rebuild"]["checked"] is True
    assert report["supported_targets"] == ["Debian 12", "Ubuntu 24.04"]
    assert report["operator_boundary"] == {
        "web_bind": "127.0.0.1",
        "access": "SSH port forwarding",
        "public_ui_exposure": "not supported in this private beta",
        "telemetry": "no product telemetry or phone-home service",
    }
    assert report["package_rebuild_required_for"] == [
        "packaged runtime behavior",
        "install or first-use contract",
    ]
    assert report["validation_evidence_keys"] == ["packaged_candidate"]
    assert report["blockers"] == []
    assert report["handoff_commands"] == {
        "readiness_report": ".venv/bin/python scripts/private_beta_readiness_report.py --fail-if-not-ready",
        "release_gate": ".venv/bin/python scripts/private_beta_release_gate.py",
        "verify_freeze": ".venv/bin/python scripts/verify_beta_freeze.py",
    }


def test_build_readiness_report_blocks_when_package_validation_is_required(tmp_path: Path) -> None:
    repo = write_minimal_repo(tmp_path, source_version="0.1.0-87", frozen_version="0.1.0-86")

    report = module.build_readiness_report(repo)

    assert report["status"] == "blocked"
    assert report["ready_for_private_beta"] is False
    assert report["release_state"]["packaged_validation_required"] is True
    assert "packaged validation is required before private beta handoff" in report["blockers"]


def test_build_readiness_report_blocks_public_ui_exposure(tmp_path: Path) -> None:
    repo = write_minimal_repo(
        tmp_path,
        operator_boundary={
            "web_bind": "127.0.0.1",
            "access": "HTTPS",
            "public_ui_exposure": "supported",
        },
    )

    report = module.build_readiness_report(repo)

    assert report["status"] == "blocked"
    assert "operator boundary must keep public UI exposure unsupported" in "\n".join(report["blockers"])


def test_build_readiness_report_blocks_beta_bundle_rebuild_mismatch(tmp_path: Path) -> None:
    repo = write_minimal_repo(tmp_path)
    (repo / "scripts" / "build_beta_bundle.py").write_text(
        "from pathlib import Path\n"
        "import argparse\n"
        "parser = argparse.ArgumentParser()\n"
        "parser.add_argument('--repo-root')\n"
        "parser.add_argument('--output-root', required=True)\n"
        "parser.add_argument('--version')\n"
        "parser.add_argument('--zip', action='store_true')\n"
        "args = parser.parse_args()\n"
        "version = args.version or '0.1.0-86'\n"
        "output_root = Path(args.output_root)\n"
        "output_root.mkdir(parents=True, exist_ok=True)\n"
        "(output_root / f'hostmate-{version}').mkdir(parents=True, exist_ok=True)\n"
        "(output_root / f'hostmate-{version}-beta.zip').write_bytes(b'drift')\n",
        encoding="utf-8",
    )

    report = module.build_readiness_report(repo)

    assert report["status"] == "blocked"
    assert report["beta_bundle_rebuild"]["status"] == "mismatch"
    assert "rebuilt beta bundle does not match the freeze manifest SHA-256" in report["blockers"]


def test_build_readiness_report_blocks_beta_bundle_rebuild_startup_error(
    monkeypatch,
    tmp_path: Path,
) -> None:
    repo = write_minimal_repo(tmp_path)

    def fail_run(*args, **kwargs):
        raise FileNotFoundError("missing executable")

    monkeypatch.setattr(module.subprocess, "run", fail_run)

    report = module.build_readiness_report(repo)

    assert report["status"] == "blocked"
    assert report["beta_bundle_rebuild"]["status"] == "failed"
    assert "build_beta_bundle.py could not start" in report["beta_bundle_rebuild"]["error"]
    assert "rebuilt beta bundle does not match the freeze manifest SHA-256" in report["blockers"]


def test_main_fails_when_requested_and_report_is_blocked(tmp_path: Path, capsys) -> None:
    repo = write_minimal_repo(tmp_path, source_version="0.1.0-87", frozen_version="0.1.0-86")

    assert module.main(["--repo-root", str(repo), "--fail-if-not-ready"]) == 1
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["ready_for_private_beta"] is False
    assert "packaged validation is required before private beta handoff" in report["blockers"]


def test_main_reports_readiness_filesystem_errors_without_traceback(monkeypatch, tmp_path: Path, capsys) -> None:
    def fail_report(*args, **kwargs):
        raise OSError("workspace unavailable")

    monkeypatch.setattr(module, "build_readiness_report", fail_report)

    assert module.main(["--repo-root", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "workspace unavailable" in captured.out
    assert captured.err == ""
