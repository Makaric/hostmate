from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import subprocess
import tomllib


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "refresh_debian_lock.py"

spec = spec_from_file_location("refresh_debian_lock", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
module = module_from_spec(spec)
spec.loader.exec_module(module)


def test_parse_wheel_normalizes_names() -> None:
    name, version = module.parse_wheel(Path("pydantic_core-2.46.2-cp311-cp311-manylinux_2_17_x86_64.whl"))
    assert name == "pydantic-core"
    assert version == "2.46.2"


def test_render_lock_uses_stable_source_label_and_hash_grouping() -> None:
    rendered = module.render_lock(
        "hostmate-venv.requirements.txt",
        {
            ("demo", "1.2.3"): {"bbb", "aaa"},
            ("solo", "0.1.0"): {"ccc"},
        },
    )
    assert "# Source requirements: hostmate-venv.requirements.txt" in rendered
    assert "demo==1.2.3 \\" in rendered
    assert "    --hash=sha256:aaa \\" in rendered
    assert "    --hash=sha256:bbb" in rendered
    assert "solo==0.1.0 --hash=sha256:ccc" in rendered


def test_refresh_debian_lock_reports_download_errors_without_traceback(
    monkeypatch,
    tmp_path: Path,
    capsys,
) -> None:
    requirements = tmp_path / "requirements.txt"
    output = tmp_path / "lock.txt"
    requirements.write_text("fastapi==1.0.0\n", encoding="utf-8")

    def fail_download(*args, **kwargs):
        raise subprocess.CalledProcessError(1, ["python", "-m", "pip", "download"])

    monkeypatch.setattr(module, "pip_download", fail_download)

    rc = module.main(["--requirements", str(requirements), "--output", str(output)])

    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL ")
    assert "returned non-zero exit status 1" in captured.out
    assert captured.err == ""


def test_debian_links_expose_packaged_console_scripts() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    console_scripts = set(pyproject["project"]["scripts"])
    links = (ROOT / "debian" / "hostmate.links").read_text(encoding="utf-8")

    for script in console_scripts:
        assert f"/opt/hostmate/venv/bin/{script} /usr/bin/{script}" in links


def test_wheel_metadata_installs_browser_assets_for_venv_runtime() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    data_files = pyproject["tool"]["setuptools"]["data-files"]

    assert set(data_files["share/hostmate/static"]) == {"static/dashboard.js", "static/style.css"}
    assert set(data_files["share/hostmate/templates"]) == {
        "templates/actions.html",
        "templates/base.html",
        "templates/dashboard.html",
        "templates/diagnostics.html",
        "templates/login.html",
        "templates/maintenance.html",
        "templates/onboarding.html",
    }


def test_package_depends_include_listener_inspection_tooling() -> None:
    control = (ROOT / "debian" / "control").read_text(encoding="utf-8")

    assert "iproute2" in control
    assert "gpgv" in control


def test_postinst_hardens_existing_config_file() -> None:
    postinst = (ROOT / "debian" / "postinst").read_text(encoding="utf-8")

    assert "chown hostmate:hostmate /etc/hostmate/config.yaml" in postinst
    assert "chmod 0600 /etc/hostmate/config.yaml" in postinst
    assert "chmod 0664 /etc/hostmate/config.yaml" not in postinst


def test_postinst_uses_private_runtime_permissions() -> None:
    postinst = (ROOT / "debian" / "postinst").read_text(encoding="utf-8")

    assert "install -d -m 0750 -o hostmate -g hostmate /var/lib/hostmate" in postinst
    assert "install -d -m 0750 -o hostmate -g hostmate /var/log/hostmate" in postinst
    assert "install -d -m 0770 -o root -g hostmate /etc/hostmate" in postinst
    assert "/var/lib/hostmate/facts-state.json" in postinst
    assert "chmod 0660 \"$audit_path\"" in postinst
    assert "chmod 0664 \"$audit_path\"" not in postinst


def test_manual_install_uses_private_runtime_permissions() -> None:
    install_script = (ROOT / "scripts" / "install.sh").read_text(encoding="utf-8")

    assert "install -d -m 0750 -o hostmate -g hostmate /var/lib/hostmate" in install_script
    assert "install -d -m 0750 -o hostmate -g hostmate /var/log/hostmate" in install_script
    assert "install -d -m 0770 -o root -g hostmate /etc/hostmate" in install_script
    assert "install -m 0600 -o hostmate -g hostmate" in install_script
    assert "chmod 0600 \"$CONFIG_PATH\"" in install_script
    assert "/var/lib/hostmate/facts-state.json" in install_script
    assert "chmod 0660 \"$audit_path\"" in install_script
    assert "chmod 0664 \"$audit_path\"" not in install_script


def test_postinst_makes_exec_socket_install_state_idempotent() -> None:
    postinst = (ROOT / "debian" / "postinst").read_text(encoding="utf-8")

    assert "systemctl enable --now hostmate-exec.socket" in postinst


def test_prerm_stops_hostmate_units_before_package_removal() -> None:
    prerm = (ROOT / "debian" / "prerm").read_text(encoding="utf-8")

    assert "remove|deconfigure" in prerm
    assert "systemctl disable --now" in prerm
    assert "hostmate-web.service" in prerm
    assert "hostmate-maintenance.timer" in prerm
    assert "hostmate-exec.socket" in prerm


def test_postrm_removes_generated_runtime_venv_without_touching_state_dirs() -> None:
    postrm = (ROOT / "debian" / "postrm").read_text(encoding="utf-8")

    assert "rm -rf /opt/hostmate/venv /opt/hostmate/venvs" in postrm
    assert "/etc/hostmate" not in postrm
    assert "/var/lib/hostmate" not in postrm
    assert "/var/log/hostmate" not in postrm


def test_debian_rules_makes_linked_install_helpers_executable() -> None:
    rules = (ROOT / "debian" / "rules").read_text(encoding="utf-8")

    assert "override_dh_fixperms" in rules
    assert "chmod 0755" in rules
    assert "debian/hostmate/usr/share/hostmate/install.sh" in rules
    assert "debian/hostmate/usr/share/hostmate/uninstall.sh" in rules


def test_changelog_current_revision_mentions_drift_acknowledgement() -> None:
    changelog = (ROOT / "debian" / "changelog").read_text(encoding="utf-8")
    top_entry = changelog.split("\nhostmate (0.1.0-82)", 1)[0]

    assert "hostmate (0.1.0-90)" in top_entry
    assert "read-only HostMate engine update status" in top_entry
    assert "hostmate-update-check" in top_entry
    assert "HTTPS GitHub source hosts" in top_entry
    assert "configured official update manifest URL" in top_entry
    assert "operator inbox" in top_entry
    assert "checksummed signed artifacts" in top_entry
    assert "SHA-256 and gpgv checks" in top_entry
    assert "one-time token" in top_entry
    assert "guarded HostMate update install executor" in top_entry
    assert "post-install HostMate update verification command" in top_entry
    assert "disabled inbound webhook channels" in top_entry
    assert "quarantine-only inbound webhook receivers" in top_entry
    assert "local review decisions" in top_entry
    assert "non-executable local intent candidates" in top_entry
    assert "local safe-intent draft records" in top_entry
    assert "local review decisions for inbound safe-intent drafts" in top_entry
    assert "hostmate (0.1.0-89)" in top_entry
    assert "preserve preseeded settings" in top_entry
    assert "ambiguous boolean strings" in top_entry
    assert "localize first-run onboarding guidance" in top_entry
    assert "per-channel notification event routing" in top_entry
    assert "hostmate (0.1.0-86)" in top_entry
    assert "python-multipart" in top_entry
    assert "CVE-2026-42561" in top_entry
    assert "hostmate (0.1.0-85)" in top_entry
    assert "remote-browser runtime path" in top_entry
    assert "browser-origin checks" in top_entry
    assert "remote browser access validation" in top_entry
    assert "hostmate (0.1.0-84)" in top_entry
    assert "explicit HostMate acknowledgement" in top_entry
    assert "hostmate (0.1.0-83)" in top_entry
    assert "guided private beta bundle installer" in top_entry
    assert "first-use setup" in top_entry
