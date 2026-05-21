from __future__ import annotations

import subprocess
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "scripts" / "private_beta_install.sh"


def read_script() -> str:
    return SCRIPT_PATH.read_text(encoding="utf-8")


def test_private_beta_installer_runs_verified_install_flow() -> None:
    script = read_script()

    assert "bash ./HOSTMATE-PREFLIGHT.sh" in script
    assert "sha256sum -c SHA256SUMS" in script
    assert "dpkg -i" in script
    assert "apt-get install -f -y" in script
    assert "hostmate-facts" in script
    assert "systemctl start hostmate-web.service" in script
    assert "http://127.0.0.1:8765/api/health" in script
    assert "hostmate-doctor" in script


def test_private_beta_installer_keeps_public_surface_and_timer_out_of_scope() -> None:
    script = read_script()
    lowered = script.lower()

    assert "systemctl enable" not in lowered
    assert "hostmate-maintenance.timer" not in lowered
    assert "0.0.0.0" not in script
    assert "Do not expose 8765 directly to the public internet" in script
    assert "ssh -L 8765:127.0.0.1:8765" in script


def test_private_beta_installer_supports_reviewed_noninteractive_mode() -> None:
    script = read_script()

    assert "--yes" in script
    assert "Non-interactive shell detected" in script
    assert "Type install to continue" in script
    assert "--no-start-web" in script


def test_private_beta_installer_help_and_unknown_arg_are_handled() -> None:
    help_result = subprocess.run(
        ["bash", str(SCRIPT_PATH), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_result.returncode == 0
    assert "Usage: bash ./HOSTMATE-INSTALL.sh [--yes] [--no-start-web]" in help_result.stdout
    assert "local-only web service start" in help_result.stdout

    unknown_result = subprocess.run(
        ["bash", str(SCRIPT_PATH), "--definitely-unknown"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert unknown_result.returncode == 1
    assert "Unknown argument: --definitely-unknown" in unknown_result.stderr
