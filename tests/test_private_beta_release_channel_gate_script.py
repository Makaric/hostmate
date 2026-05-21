from __future__ import annotations

import importlib.util
import json
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "private_beta_release_channel_gate.py"
SPEC = importlib.util.spec_from_file_location("private_beta_release_channel_gate", SCRIPT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load {SCRIPT_PATH}")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


VERSION = "0.1.0-test"
TARGET = "abc123"
TAG = "v0.1.0-test-private-beta"
ASSET_SHA = "a" * 64


def write_manifest(repo: Path) -> Path:
    manifest = repo / "docs" / "beta-freeze-manifest.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(
        json.dumps(
            {
                "schema": "hostmate.private_beta.freeze.v1",
                "version": VERSION,
                "artifacts": {
                    "beta_zip": {
                        "path": f"dist/beta/hostmate-{VERSION}-beta.zip",
                        "sha256": ASSET_SHA,
                    }
                },
                "validation_evidence": {},
            }
        ),
        encoding="utf-8",
    )
    return manifest


def release_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "tagName": TAG,
        "targetCommitish": TARGET,
        "isDraft": True,
        "isPrerelease": True,
        "name": f"HostMate {VERSION} private beta",
        "assets": [
            {
                "name": f"hostmate-{VERSION}-beta.zip",
                "size": 123,
                "digest": f"sha256:{ASSET_SHA}",
            }
        ],
    }
    payload.update(overrides)
    return payload


def repo_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {"private": True, "visibility": "private"}
    payload.update(overrides)
    return payload


def build_report(tmp_path: Path, *, release: dict[str, object] | None = None, repo: dict[str, object] | None = None):
    return MODULE.build_private_beta_release_channel_gate(
        tmp_path,
        github_repo="Makaric/hostmate",
        tag=TAG,
        manifest_path=write_manifest(tmp_path),
        expected_target=TARGET,
        release_payload=release or release_payload(),
        repo_payload=repo or repo_payload(),
    )


def test_release_channel_gate_accepts_private_draft_prerelease_with_matching_asset(tmp_path: Path) -> None:
    report = build_report(tmp_path)

    assert report["schema"] == "hostmate.private-beta-release-channel.v1"
    assert report["status"] == "ready"
    assert report["ready_for_private_beta_release_channel"] is True
    assert report["publication_performed"] is False
    assert report["expected_asset"]["sha256"] == ASSET_SHA
    assert report["blockers"] == []


def test_release_channel_gate_blocks_public_repository(tmp_path: Path) -> None:
    report = build_report(tmp_path, repo=repo_payload(private=False, visibility="public"))

    assert report["status"] == "blocked"
    assert "GitHub repository is not private" in report["blockers"]


def test_release_channel_gate_blocks_target_mismatch(tmp_path: Path) -> None:
    report = build_report(tmp_path, release=release_payload(targetCommitish="old"))

    assert report["status"] == "blocked"
    assert any("release target mismatch" in blocker for blocker in report["blockers"])


def test_release_channel_gate_blocks_asset_digest_mismatch(tmp_path: Path) -> None:
    report = build_report(
        tmp_path,
        release=release_payload(
            assets=[
                {
                    "name": f"hostmate-{VERSION}-beta.zip",
                    "size": 123,
                    "digest": "sha256:" + "b" * 64,
                }
            ]
        ),
    )

    assert report["status"] == "blocked"
    assert any("release asset SHA-256 mismatch" in blocker for blocker in report["blockers"])


def test_release_channel_gate_blocks_extra_assets(tmp_path: Path) -> None:
    report = build_report(
        tmp_path,
        release=release_payload(
            assets=[
                {
                    "name": f"hostmate-{VERSION}-beta.zip",
                    "size": 123,
                    "digest": f"sha256:{ASSET_SHA}",
                },
                {"name": "unexpected.txt", "size": 10, "digest": "sha256:" + "c" * 64},
            ]
        ),
    )

    assert report["status"] == "blocked"
    assert any("unexpected private beta release assets" in blocker for blocker in report["blockers"])


def test_main_returns_failure_when_blocked_and_required(tmp_path: Path, capsys) -> None:
    manifest = write_manifest(tmp_path)
    release_json = tmp_path / "release.json"
    repo_json = tmp_path / "repo.json"
    release_json.write_text(json.dumps(release_payload(isDraft=False)), encoding="utf-8")
    repo_json.write_text(json.dumps(repo_payload()), encoding="utf-8")

    rc = MODULE.main(
        [
            "--repo-root",
            str(tmp_path),
            "--manifest",
            str(manifest),
            "--tag",
            TAG,
            "--expected-target",
            TARGET,
            "--release-json",
            str(release_json),
            "--repo-json",
            str(repo_json),
            "--fail-if-blocked",
        ]
    )

    assert rc == 1
    report_text = capsys.readouterr().out
    assert '"status": "blocked"' in report_text
    assert "private beta release must remain a draft" in report_text
