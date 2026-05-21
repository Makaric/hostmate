from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from typing import Any


SCHEMA = "hostmate.private-beta-release-channel.v1"
DEFAULT_REPO = "Makaric/hostmate"
DEFAULT_TAG = "v0.1.0-92-private-beta"
DEFAULT_MANIFEST = Path("docs/beta-freeze-manifest.json")


class PrivateBetaReleaseChannelError(Exception):
    pass


def load_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PrivateBetaReleaseChannelError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise PrivateBetaReleaseChannelError(f"{path}: top-level JSON value must be an object")
    return payload


def run_json(command: list[str], *, cwd: Path | None = None) -> dict[str, Any]:
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit status {result.returncode}"
        raise PrivateBetaReleaseChannelError(f"{' '.join(command)} failed: {detail}")
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise PrivateBetaReleaseChannelError(f"{' '.join(command)} returned invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise PrivateBetaReleaseChannelError(f"{' '.join(command)} JSON must be an object")
    return payload


def run_text(command: list[str], *, cwd: Path | None = None) -> str:
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit status {result.returncode}"
        raise PrivateBetaReleaseChannelError(f"{' '.join(command)} failed: {detail}")
    return result.stdout.strip()


def parse_github_repo(repo: str) -> tuple[str, str]:
    parts = repo.split("/")
    if len(parts) != 2 or not all(parts):
        raise PrivateBetaReleaseChannelError(f"GitHub repo must be owner/name, got {repo!r}")
    return parts[0], parts[1]


def expected_beta_zip(manifest: dict[str, Any]) -> dict[str, str]:
    version = manifest.get("version")
    artifacts = manifest.get("artifacts")
    if not isinstance(version, str) or not version:
        raise PrivateBetaReleaseChannelError("freeze manifest version must be a non-empty string")
    if not isinstance(artifacts, dict):
        raise PrivateBetaReleaseChannelError("freeze manifest artifacts must be an object")
    beta_zip = artifacts.get("beta_zip")
    if not isinstance(beta_zip, dict):
        raise PrivateBetaReleaseChannelError("freeze manifest must include artifacts.beta_zip")
    path = beta_zip.get("path")
    sha256 = beta_zip.get("sha256")
    if not isinstance(path, str) or not path:
        raise PrivateBetaReleaseChannelError("artifacts.beta_zip.path must be a non-empty string")
    if not isinstance(sha256, str) or not sha256:
        raise PrivateBetaReleaseChannelError("artifacts.beta_zip.sha256 must be a non-empty string")
    return {"version": version, "path": path, "name": Path(path).name, "sha256": sha256}


def release_assets(release: dict[str, Any]) -> list[dict[str, Any]]:
    assets = release.get("assets")
    if not isinstance(assets, list):
        return []
    return [asset for asset in assets if isinstance(asset, dict)]


def asset_digest(asset: dict[str, Any]) -> str | None:
    digest = asset.get("digest")
    if isinstance(digest, str) and digest.startswith("sha256:"):
        return digest.removeprefix("sha256:")
    return digest if isinstance(digest, str) else None


def build_private_beta_release_channel_gate(
    repo_root: Path,
    *,
    github_repo: str = DEFAULT_REPO,
    tag: str = DEFAULT_TAG,
    manifest_path: Path | None = None,
    expected_target: str | None = None,
    release_payload: dict[str, Any] | None = None,
    repo_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    repo_root = repo_root.resolve()
    manifest_path = (manifest_path or repo_root / DEFAULT_MANIFEST).resolve()
    manifest = load_json(manifest_path)
    expected_asset = expected_beta_zip(manifest)

    if expected_target is None:
        expected_target = run_text(["git", "rev-parse", "HEAD"], cwd=repo_root)

    owner, name = parse_github_repo(github_repo)
    if release_payload is None:
        release_payload = run_json(
            [
                "gh",
                "release",
                "view",
                tag,
                "--repo",
                github_repo,
                "--json",
                "tagName,targetCommitish,isDraft,isPrerelease,name,assets",
                "--jq",
                ".",
            ],
            cwd=repo_root,
        )
    if repo_payload is None:
        repo_payload = run_json(["gh", "api", f"repos/{owner}/{name}"], cwd=repo_root)

    blockers: list[str] = []
    if repo_payload.get("private") is not True and repo_payload.get("visibility") != "private":
        blockers.append("GitHub repository is not private")
    if release_payload.get("tagName") != tag:
        blockers.append(f"release tag mismatch: expected {tag}, got {release_payload.get('tagName')!r}")
    if release_payload.get("targetCommitish") != expected_target:
        blockers.append(
            f"release target mismatch: expected {expected_target}, got {release_payload.get('targetCommitish')!r}"
        )
    if release_payload.get("isDraft") is not True:
        blockers.append("private beta release must remain a draft")
    if release_payload.get("isPrerelease") is not True:
        blockers.append("private beta release must remain a prerelease")

    release_name = release_payload.get("name")
    if not isinstance(release_name, str) or expected_asset["version"] not in release_name:
        blockers.append("release name must include the frozen beta version")
    if not isinstance(release_name, str) or "private beta" not in release_name.lower():
        blockers.append("release name must keep private beta positioning")

    assets = release_assets(release_payload)
    matching_assets = [asset for asset in assets if asset.get("name") == expected_asset["name"]]
    if len(matching_assets) != 1:
        blockers.append(f"expected exactly one release asset named {expected_asset['name']}, found {len(matching_assets)}")
        selected_asset: dict[str, Any] | None = None
    else:
        selected_asset = matching_assets[0]

    if selected_asset is not None:
        digest = asset_digest(selected_asset)
        if digest != expected_asset["sha256"]:
            blockers.append(f"release asset SHA-256 mismatch: expected {expected_asset['sha256']}, got {digest!r}")

    extra_assets = sorted(
        str(asset.get("name")) for asset in assets if asset.get("name") != expected_asset["name"]
    )
    if extra_assets:
        blockers.append(f"unexpected private beta release assets: {extra_assets}")

    ready = not blockers
    return {
        "schema": SCHEMA,
        "status": "ready" if ready else "blocked",
        "ready_for_private_beta_release_channel": ready,
        "publication_performed": False,
        "github_repo": github_repo,
        "repository_private": repo_payload.get("private"),
        "repository_visibility": repo_payload.get("visibility"),
        "tag": tag,
        "expected_target": expected_target,
        "release": {
            "tagName": release_payload.get("tagName"),
            "targetCommitish": release_payload.get("targetCommitish"),
            "isDraft": release_payload.get("isDraft"),
            "isPrerelease": release_payload.get("isPrerelease"),
            "name": release_payload.get("name"),
        },
        "expected_asset": expected_asset,
        "asset_count": len(assets),
        "assets": [
            {"name": asset.get("name"), "size": asset.get("size"), "digest": asset.get("digest")}
            for asset in assets
        ],
        "blockers": blockers,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="private_beta_release_channel_gate")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--repo", default=DEFAULT_REPO)
    parser.add_argument("--tag", default=DEFAULT_TAG)
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--expected-target", default=None)
    parser.add_argument("--release-json", type=Path, default=None)
    parser.add_argument("--repo-json", type=Path, default=None)
    parser.add_argument("--fail-if-blocked", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = build_private_beta_release_channel_gate(
            args.repo_root,
            github_repo=args.repo,
            tag=args.tag,
            manifest_path=args.manifest,
            expected_target=args.expected_target,
            release_payload=load_json(args.release_json) if args.release_json else None,
            repo_payload=load_json(args.repo_json) if args.repo_json else None,
        )
    except (OSError, PrivateBetaReleaseChannelError) as exc:
        print(f"FAIL {exc}", flush=True)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True), flush=True)
    if args.fail_if_blocked and not report["ready_for_private_beta_release_channel"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
