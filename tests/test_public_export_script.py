from __future__ import annotations

import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "build_public_export.py"

spec = importlib.util.spec_from_file_location("build_public_export", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_is_excluded_private_evidence_paths() -> None:
    assert module.is_excluded("docs/trials/2026-05-16-vps.md")
    assert module.is_excluded("docs/beta-freeze-manifest.json")
    assert module.is_excluded("docs/remote-browser-access.md")
    assert module.is_excluded("docs/private-release-collaborator-handoff.md")
    assert not module.is_excluded("docs/install-quickstart.md")


def test_public_readme_text_drops_private_evidence_links() -> None:
    source = "\n".join(
        [
            "# HostMate",
            "- [Install](docs/install-quickstart.md)",
            "- [Beta release](docs/beta-release.md)",
            "- [Private release collaborator handoff](docs/private-release-collaborator-handoff.md)",
            "- [Remote browser access](docs/remote-browser-access.md)",
        ]
    )

    text = module.public_readme_text(source)

    assert "docs/install-quickstart.md" in text
    assert "docs/beta-release.md" not in text
    assert "docs/private-release-collaborator-handoff.md" not in text
    assert "docs/remote-browser-access.md" not in text


def test_public_readme_text_replaces_private_beta_front_matter() -> None:
    source = "\n".join(
        [
            "# HostMate",
            "Private intro.",
            "",
            "Current beta candidate:",
            "",
            "- validated package artifact: `dist/release-validation/hostmate_0.1.0-92_amd64.deb`",
            "- beta zip: `dist/beta/hostmate-0.1.0-92-beta.zip`",
            "",
            "The v1 beta focuses on:",
            "",
            "- many internal release bullets",
            "",
            "## What HostMate is",
            "",
            "HostMate is:",
            "",
            "- a private operator tool",
        ]
    )

    text = module.public_readme_text(source)

    assert "public-facing preview" in text
    assert "Current beta candidate" not in text
    assert "The v1 beta focuses on" not in text
    assert "dist/release-validation" not in text
    assert "dist/beta" not in text
    assert "## What HostMate is" in text
    assert "CONTRIBUTING.md" in text


def test_public_markdown_text_unlinks_excluded_relative_docs() -> None:
    source = (
        "Use [Private beta handoff](private-beta-handoff.md), "
        "[Private release handoff](private-release-collaborator-handoff.md), "
        "[Real trial](real-world-vps-trial.md), and "
        "[Install](install-quickstart.md)."
    )

    text = module.public_text("docs/beta-trial-guide.md", source)

    assert "[Private beta handoff](private-beta-handoff.md)" not in text
    assert "[Private release handoff](private-release-collaborator-handoff.md)" not in text
    assert "[Real trial](real-world-vps-trial.md)" not in text
    assert "Private beta handoff" in text
    assert "Private release handoff" in text
    assert "Real trial" in text
    assert "[Install](install-quickstart.md)" in text


def test_public_install_quickstart_removes_private_artifact_claim() -> None:
    source = (
        "Before.\n\n"
        "For the current beta candidate, the validated artifact in this repository is:\n\n"
        "- `dist/release-validation/hostmate_0.1.0-92_amd64.deb`\n\n"
        "After.\n"
    )

    text = module.public_text("docs/install-quickstart.md", source)

    assert "private beta package artifacts are not included" in text
    assert "dist/release-validation/hostmate_0.1.0-92_amd64.deb" not in text
    assert "Before." in text
    assert "After." in text


def test_public_text_replaces_private_identifiers() -> None:
    text = module.public_text(
        "tests/example.py",
        "hostmate.example.invalid 203.0.113.45 203.0.113.38",
    )

    assert "hostmate.example.invalid" not in text
    assert "203.0.113.45" not in text
    assert "203.0.113.38" not in text
    assert "hostmate.example.invalid" in text
    assert "203.0.113.45" in text
    assert "203.0.113.38" in text


def test_prepare_output_dir_rejects_unsafe_path() -> None:
    try:
        module.prepare_output_dir(Path("/"))
    except ValueError as exc:
        assert "refusing unsafe output path" in str(exc)
    else:
        raise AssertionError("unsafe output path should be rejected")
