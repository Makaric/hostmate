from __future__ import annotations

import importlib.util
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "lab_beta_installer_smoke.py"
SPEC = importlib.util.spec_from_file_location("lab_beta_installer_smoke", SCRIPT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load {SCRIPT_PATH}")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_parse_guest_requires_label_mapping() -> None:
    try:
        MODULE.parse_guest("192.168.251.124")
    except MODULE.LabInstallerSmokeError as exc:
        assert "label=host" in str(exc)
    else:
        raise AssertionError("expected LabInstallerSmokeError")


def test_parse_guest_rejects_unsafe_label() -> None:
    try:
        MODULE.parse_guest("bad/label=192.168.251.124")
    except MODULE.LabInstallerSmokeError as exc:
        assert "unsafe guest label" in str(exc)
    else:
        raise AssertionError("expected LabInstallerSmokeError")


def test_remote_trial_program_exercises_guided_installer_without_reinstall_flow() -> None:
    program = MODULE.remote_trial_program()

    assert "HOSTMATE-INSTALL.sh" in program
    assert "--yes" in program
    assert "sha256sum -c SHA256SUMS" in program
    assert "HOSTMATE-PREFLIGHT.sh" in program
    assert "hostmate-doctor" in program
    assert "restore_default_posture" in program
    assert "/api/actions/preview?action_id=refresh_package_metadata" in program
    assert "dpkg -r hostmate" not in program
    assert "hostmate-uninstall" not in program


def test_main_requires_explicit_lab_install_confirmation(tmp_path: Path, capsys) -> None:
    zip_path = tmp_path / "hostmate-0.1.0-86-beta.zip"
    zip_path.write_bytes(b"placeholder")

    rc = MODULE.main(["--guest", "ubuntu=192.168.251.124", "--beta-zip", str(zip_path)])

    assert rc == 2
    assert "--confirm-lab-install is required" in capsys.readouterr().out
