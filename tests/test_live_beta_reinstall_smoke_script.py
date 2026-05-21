from __future__ import annotations

import importlib.util
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "live_beta_reinstall_smoke.py"
SPEC = importlib.util.spec_from_file_location("live_beta_reinstall_smoke", SCRIPT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load {SCRIPT_PATH}")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_version_from_beta_zip_accepts_candidate_name() -> None:
    assert MODULE.version_from_beta_zip(Path("hostmate-0.1.0-74-beta.zip")) == "0.1.0-74"


def test_version_from_beta_zip_rejects_unexpected_name() -> None:
    try:
        MODULE.version_from_beta_zip(Path("hostmate.zip"))
    except MODULE.LiveBetaSmokeError as exc:
        assert "hostmate-<version>-beta.zip" in str(exc)
    else:
        raise AssertionError("expected LiveBetaSmokeError")


def test_version_from_beta_zip_rejects_shell_unsafe_version() -> None:
    try:
        MODULE.version_from_beta_zip(Path("hostmate-0.1.0;touch-bad-beta.zip"))
    except MODULE.LiveBetaSmokeError as exc:
        assert "unsafe characters" in str(exc)
    else:
        raise AssertionError("expected LiveBetaSmokeError")


def test_remote_root_rejects_shell_unsafe_path() -> None:
    try:
        MODULE.validate_remote_root("/root/hostmate trial;touch bad")
    except MODULE.LiveBetaSmokeError as exc:
        assert "absolute POSIX path" in str(exc)
    else:
        raise AssertionError("expected LiveBetaSmokeError")


def test_remote_trial_program_contains_reinstall_safety_flow() -> None:
    program = MODULE.remote_trial_program()

    assert "hostmate-uninstall" in program
    assert "dpkg -r hostmate" in program
    assert "dpkg -i" in program
    assert "sha256sum -c SHA256SUMS" in program
    assert "/api/health" in program
    assert "hostmate-doctor" in program
    assert "restore_default_posture" in program
    assert "/api/actions/preview?action_id=refresh_package_metadata" in program
    assert "403" in program
    assert "safe_extract_zip" in program
    assert "rm -rf -- {q(extract_root)}" in program
    assert "dpkg -i {q(deb_path)}" in program


def test_windows_ssh_helpers_use_exe_suffix(monkeypatch) -> None:
    monkeypatch.setattr(MODULE.sys, "platform", "win32")

    assert MODULE.ssh_base(host="example.test", user="root")[0] == "ssh.exe"
    assert MODULE.scp_base()[0] == "scp.exe"


def test_password_loader_prefers_explicit_value(monkeypatch) -> None:
    monkeypatch.setenv("HOSTMATE_LIVE_HOST_PASSWORD", "from-env")

    assert (
        MODULE.load_optional_password(explicit="from-arg", env_name="HOSTMATE_LIVE_HOST_PASSWORD")
        == "from-arg"
    )


def test_password_loader_falls_back_to_environment(monkeypatch) -> None:
    monkeypatch.setenv("HOSTMATE_LIVE_HOST_PASSWORD", "from-env")

    assert MODULE.load_optional_password(explicit=None, env_name="HOSTMATE_LIVE_HOST_PASSWORD") == "from-env"


def test_parser_exposes_paramiko_password_transport_options() -> None:
    parser = MODULE.build_parser()
    args = parser.parse_args(
        [
            "--transport",
            "paramiko",
            "--host",
            "example.test",
            "--password-env",
            "HOSTMATE_PASSWORD",
            "--jump-password-env",
            "HOSTMATE_JUMP_PASSWORD",
            "--beta-zip",
            "hostmate-0.1.0-79-beta.zip",
            "--confirm-live-reinstall",
        ]
    )

    assert args.transport == "paramiko"
    assert args.password_env == "HOSTMATE_PASSWORD"
    assert args.jump_password_env == "HOSTMATE_JUMP_PASSWORD"


def test_main_requires_explicit_live_reinstall_confirmation(tmp_path: Path, capsys) -> None:
    zip_path = tmp_path / "hostmate-0.1.0-74-beta.zip"
    zip_path.write_bytes(b"placeholder")

    rc = MODULE.main(["--host", "example.invalid", "--beta-zip", str(zip_path)])

    assert rc == 2
    assert "--confirm-live-reinstall is required" in capsys.readouterr().out
