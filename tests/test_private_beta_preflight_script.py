from __future__ import annotations

import re
import subprocess
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "scripts" / "private_beta_preflight.sh"


def read_script() -> str:
    return SCRIPT_PATH.read_text(encoding="utf-8")


def test_private_beta_preflight_keeps_read_only_contract() -> None:
    script = read_script()

    forbidden_snippets = (
        "apt-get install",
        "apt-get upgrade",
        "apt-get dist-upgrade",
        "apt-get remove",
        "apt-get purge",
        "apt-get autoremove",
        "apt-get autoclean",
        "apt-get clean",
        "apt-get update",
        "dpkg -i",
        "systemctl start",
        "systemctl stop",
        "systemctl restart",
        "systemctl enable",
        "systemctl disable",
        "systemctl daemon-reload",
        "ufw allow",
        "ufw deny",
        "ufw enable",
        "ufw disable",
        "firewall-cmd ",
        "iptables ",
        "nft add",
        "nft delete",
        "docker start",
        "docker stop",
        "docker restart",
        "rm -",
        "mktemp",
        "tee ",
        ">/tmp",
        "> /tmp",
    )
    lowered = script.lower()

    for snippet in forbidden_snippets:
        assert snippet not in lowered


def test_private_beta_preflight_reports_expected_decision_states() -> None:
    script = read_script()

    assert "HOSTMATE_PREFLIGHT_RESULT=pass" in script
    assert "HOSTMATE_PREFLIGHT_RESULT=review" in script
    assert "HOSTMATE_PREFLIGHT_RESULT=fail" in script
    assert "Debian 12" in script
    assert "Ubuntu 24.04" in script
    assert "VPN-like interfaces are present" in script
    assert "APT sources include non-default channel hints" in script
    assert "Recommended smoke tools" in script
    assert "curl is missing. Install can still proceed" in script
    assert "Usage: bash ./HOSTMATE-PREFLIGHT.sh [--help]" in script
    assert "Unknown argument" in script


def test_private_beta_preflight_help_and_unknown_arg_are_handled() -> None:
    help_result = subprocess.run(
        ["bash", str(SCRIPT_PATH), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_result.returncode == 0
    assert "Usage: bash ./HOSTMATE-PREFLIGHT.sh [--help]" in help_result.stdout
    assert "does not install packages" in help_result.stdout

    unknown_result = subprocess.run(
        ["bash", str(SCRIPT_PATH), "--definitely-unknown"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert unknown_result.returncode == 2
    assert "Unknown argument: --definitely-unknown" in unknown_result.stderr
    assert "Usage: bash ./HOSTMATE-PREFLIGHT.sh [--help]" in unknown_result.stderr


def test_private_beta_preflight_has_no_root_required_sudo_path() -> None:
    script = read_script()
    executable_lines = [
        line.strip()
        for line in script.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]

    assert not any(re.search(r"(^|[;&|]\s*)sudo(\s|$)", line) for line in executable_lines)
