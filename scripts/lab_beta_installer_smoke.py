from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from live_beta_reinstall_smoke import (
    LiveBetaSmokeError,
    connect_paramiko_target,
    put_paramiko,
    run_paramiko,
    safe_host_label,
    sha256_file,
    validate_remote_root,
    version_from_beta_zip,
)


class LabInstallerSmokeError(Exception):
    pass


def parse_guest(value: str) -> tuple[str, str]:
    if "=" not in value:
        raise LabInstallerSmokeError("--guest must use label=host")
    label, host = value.split("=", 1)
    label = label.strip()
    host = host.strip()
    if not label or not host:
        raise LabInstallerSmokeError("--guest must include a non-empty label and host")
    if any(char in label for char in "/\\:"):
        raise LabInstallerSmokeError(f"unsafe guest label: {label!r}")
    return label, host


def load_password(*, env_name: str, fallback: str | None = None) -> str:
    value = os.environ.get(env_name) or fallback
    if not value:
        raise LabInstallerSmokeError(f"{env_name} must be set")
    return value


def remote_trial_program() -> str:
    return r'''
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(label, command, *, input_text=None, timeout=1800, display_command=None):
    proc = subprocess.run(command, shell=True, text=True, input=input_text, capture_output=True, timeout=timeout)
    steps[label] = {
        "command": display_command or command,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }
    return proc


def q(value):
    return shlex.quote(str(value))


def safe_extract_zip(zip_path, target_dir):
    target_root = target_dir.resolve()
    with zipfile.ZipFile(zip_path) as archive:
        for member in archive.infolist():
            candidate = (target_root / member.filename).resolve()
            if candidate != target_root and target_root not in candidate.parents:
                raise RuntimeError(f"unsafe zip member path: {member.filename}")
        archive.extractall(target_root)


def sudo(command, *, label, timeout=1800):
    return run(
        label,
        "sudo -S -p '' " + command,
        input_text=sudo_password + "\n",
        timeout=timeout,
        display_command="sudo -S -p '' " + command,
    )


remote_root = Path(os.environ["REMOTE_ROOT"])
version = os.environ["HOSTMATE_VERSION"]
guest_label = os.environ["HOSTMATE_GUEST_LABEL"]
host = os.environ["HOSTMATE_HOST"]
zip_name = os.environ["BETA_ZIP_NAME"]
expected_zip_sha256 = os.environ["EXPECTED_ZIP_SHA256"]
sudo_password = os.environ["SUDO_PASSWORD"]
zip_path = remote_root / zip_name
extract_root = remote_root / "extracted"
bundle_dir = extract_root / f"hostmate-{version}"
steps = {}
summary = {
    "schema": "hostmate.lab_beta_installer_smoke.guest.v1",
    "guest": guest_label,
    "host": host,
    "version": version,
    "remote_root": str(remote_root),
    "created_at": datetime.now(timezone.utc).isoformat(),
    "status": "ok",
    "steps": steps,
}

try:
    actual_zip_sha256 = sha256_file(zip_path)
    summary["beta_zip"] = {
        "name": zip_name,
        "sha256": actual_zip_sha256,
        "expected_sha256": expected_zip_sha256,
    }
    if actual_zip_sha256 != expected_zip_sha256:
        raise RuntimeError(f"remote beta zip sha256 mismatch: {actual_zip_sha256} != {expected_zip_sha256}")

    if extract_root.exists():
        shutil.rmtree(extract_root)
    extract_root.mkdir(parents=True, exist_ok=True)
    safe_extract_zip(zip_path, extract_root)
    if not bundle_dir.exists():
        raise RuntimeError(f"expected extracted bundle directory not found: {bundle_dir}")

    run("bundle_sha256sum", f"cd {q(bundle_dir)} && sha256sum -c SHA256SUMS")
    run("preflight_read_only", f"cd {q(bundle_dir)} && bash ./HOSTMATE-PREFLIGHT.sh", timeout=300)
    run("pre_package", "dpkg-query -W -f='${db:Status-Abbrev} ${Version}\\n' hostmate 2>/dev/null || true")

    install = sudo(f"bash {q(bundle_dir / 'HOSTMATE-INSTALL.sh')} --yes", label="guided_installer", timeout=2400)
    if install.returncode != 0:
        raise RuntimeError("HOSTMATE-INSTALL.sh --yes failed")

    run("post_package", "dpkg-query -W -f='${db:Status-Abbrev} ${Version}\\n' hostmate")
    run("health", "curl -fsS http://127.0.0.1:8765/api/health", timeout=60)
    run("doctor", "sudo -S -p '' hostmate-doctor", input_text=sudo_password + "\n", display_command="sudo -S -p '' hostmate-doctor", timeout=120)
    run("data_flow", "curl -fsS http://127.0.0.1:8765/api/diagnostics/data-flow")
    run("maintenance_readiness", "curl -fsS http://127.0.0.1:8765/api/diagnostics/maintenance-readiness")
    token_gate = run("action_preview_requires_token", "python3 - <<'PY'\nimport urllib.error, urllib.request\ntry:\n    urllib.request.urlopen('http://127.0.0.1:8765/api/actions/preview?action_id=refresh_package_metadata', timeout=10)\nexcept urllib.error.HTTPError as exc:\n    print(exc.code)\n    raise SystemExit(0 if exc.code == 403 else 1)\nraise SystemExit('preview unexpectedly allowed without token')\nPY")
    if token_gate.returncode != 0:
        raise RuntimeError("action preview token-gate check failed")

    restore = sudo(
        "sh -c 'systemctl disable --now hostmate-web.service hostmate-maintenance.timer 2>/dev/null || true; systemctl enable --now hostmate-exec.socket'",
        label="restore_default_posture",
        timeout=180,
    )
    if restore.returncode != 0:
        raise RuntimeError("default service posture restore failed")
    run("final_units", "systemctl is-enabled hostmate-exec.socket hostmate-web.service hostmate-maintenance.timer; systemctl is-active hostmate-exec.socket hostmate-web.service hostmate-maintenance.timer")
except Exception as exc:
    summary["status"] = "failed"
    summary["error"] = f"{type(exc).__name__}: {exc}"
finally:
    print(json.dumps(summary, indent=2, sort_keys=True))
    if summary["status"] != "ok":
        sys.exit(1)
'''


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lab_beta_installer_smoke")
    parser.add_argument("--guest", action="append", required=True, help="guest mapping as label=host")
    parser.add_argument("--user", default="codex")
    parser.add_argument("--password-env", default="HOSTMATE_GUEST_PASSWORD")
    parser.add_argument("--sudo-password-env", default="HOSTMATE_GUEST_SUDO_PASSWORD")
    parser.add_argument("--beta-zip", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--remote-root")
    parser.add_argument("--jump-host")
    parser.add_argument("--jump-user")
    parser.add_argument("--jump-password-env", default="HOSTMATE_JUMP_PASSWORD")
    parser.add_argument("--jump-key")
    parser.add_argument(
        "--confirm-lab-install",
        action="store_true",
        help="required because this installs or upgrades HostMate on the lab guest",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.confirm_lab_install:
        print("FAIL --confirm-lab-install is required", flush=True)
        return 2

    beta_zip = args.beta_zip.resolve()
    if not beta_zip.exists():
        print(f"FAIL beta zip not found: {beta_zip}", flush=True)
        return 2

    try:
        guests = [parse_guest(value) for value in args.guest]
        version = version_from_beta_zip(beta_zip)
        zip_sha256 = sha256_file(beta_zip)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        output = args.output or (
            Path("dist") / "release-validation" / f"current-beta-{version}-lab-installer-smoke.json"
        )
        password = load_password(env_name=args.password_env)
        sudo_password = load_password(env_name=args.sudo_password_env, fallback=password)
        jump_password = os.environ.get(args.jump_password_env) or None

        evidence: dict[str, object] = {
            "schema": "hostmate.lab_beta_installer_smoke.v1",
            "version": version,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "beta_zip": {
                "path": beta_zip.as_posix(),
                "sha256": zip_sha256,
            },
            "status": "ok",
            "guests": {},
        }
        guest_results: dict[str, object] = evidence["guests"]  # type: ignore[assignment]

        for label, host in guests:
            remote_root = validate_remote_root(
                args.remote_root
                or f"/home/{args.user}/hostmate-lab-installer-{version}-{safe_host_label(label)}-{stamp}"
            )
            remote_env = " ".join(
                [
                    f"REMOTE_ROOT={shlex.quote(remote_root)}",
                    f"HOSTMATE_VERSION={shlex.quote(version)}",
                    f"HOSTMATE_GUEST_LABEL={shlex.quote(label)}",
                    f"HOSTMATE_HOST={shlex.quote(host)}",
                    f"BETA_ZIP_NAME={shlex.quote(beta_zip.name)}",
                    f"EXPECTED_ZIP_SHA256={shlex.quote(zip_sha256)}",
                    f"SUDO_PASSWORD={shlex.quote(sudo_password)}",
                ]
            )
            client = connect_paramiko_target(
                host=host,
                user=args.user,
                password=password,
                key_path=None,
                jump_host=args.jump_host,
                jump_user=args.jump_user,
                jump_password=jump_password,
                jump_key=args.jump_key,
            )
            try:
                result = run_paramiko(client, f"mkdir -p {shlex.quote(remote_root)} && chmod 700 {shlex.quote(remote_root)}", timeout=120)
                if result.returncode != 0:
                    raise LabInstallerSmokeError(result.stderr.strip() or f"{label}: remote mkdir failed")
                put_paramiko(client, beta_zip, f"{remote_root}/{beta_zip.name}")
                result = run_paramiko(client, f"{remote_env} python3 -", input_text=remote_trial_program(), timeout=3600)
                parsed = json.loads(result.stdout)
                guest_results[label] = parsed
                if result.returncode != 0 or parsed.get("status") != "ok":
                    evidence["status"] = "failed"
                    raise LabInstallerSmokeError(result.stderr.strip() or f"{label}: lab installer smoke failed")
            finally:
                jump_client = getattr(client, "_hostmate_jump_client", None)
                client.close()
                if jump_client is not None:
                    jump_client.close()

        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"OK lab beta installer smoke passed: {output}", flush=True)
        print(f"SHA-256 {sha256_file(output)}", flush=True)
        return 0
    except (LabInstallerSmokeError, LiveBetaSmokeError, json.JSONDecodeError, OSError) as exc:
        print(f"FAIL {exc}", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
