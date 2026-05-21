from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


class LiveBetaSmokeError(Exception):
    pass


VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+:~_-]*")
REMOTE_ROOT_RE = re.compile(r"/[A-Za-z0-9_./-]+")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def version_from_beta_zip(path: Path) -> str:
    match = re.fullmatch(r"hostmate-(.+)-beta\.zip", path.name)
    if not match:
        raise LiveBetaSmokeError(f"beta zip name must look like hostmate-<version>-beta.zip: {path}")
    version = match.group(1)
    if not VERSION_RE.fullmatch(version):
        raise LiveBetaSmokeError(f"beta zip version contains unsafe characters: {version!r}")
    return version


def validate_remote_root(value: str) -> str:
    if not REMOTE_ROOT_RE.fullmatch(value):
        raise LiveBetaSmokeError("--remote-root must be an absolute POSIX path using only letters, digits, _, ., /, and -")
    parts = [part for part in value.split("/") if part]
    if any(part == ".." for part in parts):
        raise LiveBetaSmokeError("--remote-root must not contain '..' path segments")
    return value


def safe_host_label(host: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", host).strip("._") or "host"


def run_subprocess(args: list[str], *, input_text: str | None = None, timeout: int = 1800) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def load_optional_password(*, explicit: str | None, env_name: str) -> str | None:
    if explicit:
        return explicit
    value = os.environ.get(env_name)
    return value if value else None


def connect_paramiko(
    host: str,
    *,
    user: str,
    password: str | None = None,
    key_path: str | None = None,
    sock: object | None = None,
) -> object:
    import paramiko

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs: dict[str, object] = {
        "hostname": host,
        "username": user,
        "timeout": 20,
        "banner_timeout": 20,
        "auth_timeout": 20,
        "sock": sock,
    }
    if password is not None:
        kwargs["password"] = password
        kwargs["look_for_keys"] = False
        kwargs["allow_agent"] = False
    elif key_path is not None:
        kwargs["key_filename"] = key_path
        kwargs["look_for_keys"] = False
        kwargs["allow_agent"] = False
    else:
        kwargs["look_for_keys"] = True
        kwargs["allow_agent"] = True
    client.connect(**kwargs)
    return client


def connect_paramiko_target(
    *,
    host: str,
    user: str,
    password: str | None,
    key_path: str | None,
    jump_host: str | None,
    jump_user: str | None,
    jump_password: str | None,
    jump_key: str | None,
) -> object:
    if not jump_host:
        return connect_paramiko(host, user=user, password=password, key_path=key_path)
    if not jump_user:
        raise LiveBetaSmokeError("--jump-user is required with --jump-host for paramiko transport")
    jump = connect_paramiko(jump_host, user=jump_user, password=jump_password, key_path=jump_key)
    transport = jump.get_transport()
    if transport is None:
        jump.close()
        raise LiveBetaSmokeError("jump host transport unavailable")
    channel = transport.open_channel("direct-tcpip", (host, 22), ("127.0.0.1", 0), timeout=20)
    try:
        target = connect_paramiko(host, user=user, password=password, key_path=key_path, sock=channel)
    except Exception:
        jump.close()
        raise
    setattr(target, "_hostmate_jump_client", jump)
    return target


def run_paramiko(client: object, command: str, *, input_text: str | None = None, timeout: int = 1800) -> subprocess.CompletedProcess[str]:
    stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
    if input_text is not None:
        stdin.write(input_text)
        stdin.flush()
    stdin.channel.shutdown_write()
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    returncode = stdout.channel.recv_exit_status()
    return subprocess.CompletedProcess([command], returncode, out, err)


def put_paramiko(client: object, local_path: Path, remote_path: str) -> None:
    sftp = client.open_sftp()
    try:
        sftp.put(str(local_path), remote_path)
    finally:
        sftp.close()


def ssh_base(*, host: str, user: str, jump_host: str | None = None, jump_user: str | None = None) -> list[str]:
    command = [
        "ssh.exe" if sys.platform == "win32" else "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ConnectTimeout=20",
    ]
    if jump_host and jump_user:
        command.extend(["-J", f"{jump_user}@{jump_host}"])
    command.append(f"{user}@{host}")
    return command


def scp_base(*, jump_host: str | None = None, jump_user: str | None = None) -> list[str]:
    command = [
        "scp.exe" if sys.platform == "win32" else "scp",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ConnectTimeout=20",
    ]
    if jump_host and jump_user:
        command.extend(["-o", f"ProxyJump={jump_user}@{jump_host}"])
    return command


def remote_trial_program() -> str:
    return r'''
import hashlib
import json
import os
import shlex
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


def run(label, command, *, timeout=1800):
    proc = subprocess.run(command, shell=True, text=True, capture_output=True, timeout=timeout)
    steps[label] = {
        "command": command,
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


remote_root = Path(os.environ["REMOTE_ROOT"])
version = os.environ["HOSTMATE_VERSION"]
host = os.environ.get("HOSTMATE_HOST", "")
zip_name = os.environ["BETA_ZIP_NAME"]
expected_zip_sha256 = os.environ["EXPECTED_ZIP_SHA256"]
zip_path = remote_root / zip_name
extract_root = remote_root / "extracted"
bundle_dir = extract_root / f"hostmate-{version}"
trial_json = remote_root / f"live-private-beta-reinstall-{version}.json"
steps = {}
summary = {
    "schema": "hostmate.live_private_beta_reinstall_smoke.v1",
    "host": host,
    "version": version,
    "remote_root": str(remote_root),
    "created_at": datetime.now(timezone.utc).isoformat(),
    "status": "ok",
    "steps": steps,
}

try:
    if os.geteuid() != 0:
        raise RuntimeError("remote reinstall smoke must run as root so package lifecycle commands are explicit")

    actual_zip_sha256 = sha256_file(zip_path)
    summary["beta_zip"] = {
        "name": zip_name,
        "sha256": actual_zip_sha256,
        "expected_sha256": expected_zip_sha256,
    }
    if actual_zip_sha256 != expected_zip_sha256:
        raise RuntimeError(f"remote beta zip sha256 mismatch: {actual_zip_sha256} != {expected_zip_sha256}")

    if extract_root.exists():
        run("remove_previous_extract", f"rm -rf -- {q(extract_root)}")
    extract_root.mkdir(parents=True, exist_ok=True)
    safe_extract_zip(zip_path, extract_root)
    if not bundle_dir.exists():
        raise RuntimeError(f"expected extracted bundle directory not found: {bundle_dir}")

    run("bundle_sha256sum", f"cd {q(bundle_dir)} && sha256sum -c SHA256SUMS")
    run("preflight", f"cd {q(bundle_dir)} && bash ./HOSTMATE-PREFLIGHT.sh", timeout=300)
    run("pre_hostname", "hostname; uname -a; cat /etc/os-release | head -20")
    run("pre_package", "dpkg-query -W -f='${db:Status-Abbrev} ${Version}\\n' hostmate 2>/dev/null || true")
    run("pre_units", "systemctl is-active hostmate-web.service || true; systemctl is-enabled hostmate-web.service || true; systemctl is-active hostmate-maintenance.timer || true; systemctl is-enabled hostmate-maintenance.timer || true; systemctl is-active hostmate-exec.socket || true; systemctl is-enabled hostmate-exec.socket || true")
    run("pre_public_surfaces", "ss -ltnp '( sport = :80 or sport = :443 or sport = :8765 )' || true; docker ps --format '{{.Names}} {{.Ports}} {{.Status}}' 2>/dev/null || true; ufw status 2>/dev/null || true")
    run("support_bundle_before", f"hostmate-support-bundle --output-dir {q(remote_root)} --audit-limit 20 --journal-lines 30 2>/dev/null || true", timeout=600)

    run("stop_hostmate_services", "systemctl disable --now hostmate-maintenance.timer hostmate-web.service 2>/dev/null || true")
    run("hostmate_uninstall", "if command -v hostmate-uninstall >/dev/null 2>&1; then hostmate-uninstall; else true; fi", timeout=600)
    remove = run("dpkg_remove", "dpkg -r hostmate", timeout=900)
    if remove.returncode != 0:
        raise RuntimeError("dpkg -r hostmate failed")
    run("post_remove_state", "dpkg-query -W -f='${db:Status-Abbrev} ${Version}\\n' hostmate 2>/dev/null || true; systemctl is-active hostmate-web.service hostmate-maintenance.timer hostmate-exec.socket 2>/dev/null || true; systemctl is-enabled hostmate-web.service hostmate-maintenance.timer hostmate-exec.socket 2>/dev/null || true")

    deb_path = next(bundle_dir.glob("hostmate_*_amd64.deb"), None)
    if deb_path is None:
        raise RuntimeError("no hostmate_*_amd64.deb found in extracted bundle")
    install = run("dpkg_install", f"dpkg -i {q(deb_path)}", timeout=1800)
    if install.returncode != 0:
        raise RuntimeError("dpkg -i failed")
    apt_fix = run("apt_fix", "apt-get install -f -y", timeout=1800)
    if apt_fix.returncode != 0:
        raise RuntimeError("apt-get install -f -y failed")

    run("post_package", "dpkg-query -W -f='${db:Status-Abbrev} ${Version}\\n' hostmate")
    run("support_bundle_after", f"hostmate-support-bundle --output-dir {q(remote_root)} --audit-limit 20 --journal-lines 30", timeout=600)
    run("web_start", "systemctl start hostmate-web.service")
    health = run("health_readiness", "for i in $(seq 1 20); do curl -fsS http://127.0.0.1:8765/api/health && exit 0; sleep 1; done; systemctl status hostmate-web.service --no-pager -l; journalctl -u hostmate-web.service -n 80 --no-pager; exit 1", timeout=60)
    if health.returncode != 0:
        raise RuntimeError("HostMate web health readiness failed")
    doctor = run("doctor_post_install", "hostmate-doctor", timeout=120)
    if doctor.returncode != 0:
        raise RuntimeError("hostmate-doctor failed after reinstall")
    run("data_flow", "curl -fsS http://127.0.0.1:8765/api/diagnostics/data-flow")
    run("posture", "curl -fsS http://127.0.0.1:8765/api/diagnostics/posture")
    run("maintenance_readiness", "curl -fsS http://127.0.0.1:8765/api/diagnostics/maintenance-readiness")
    run("action_preview_requires_token", "python3 - <<'PY'\nimport urllib.error, urllib.request\ntry:\n    urllib.request.urlopen('http://127.0.0.1:8765/api/actions/preview?action_id=refresh_package_metadata', timeout=10)\nexcept urllib.error.HTTPError as exc:\n    print(exc.code)\n    raise SystemExit(0 if exc.code == 403 else 1)\nraise SystemExit('preview unexpectedly allowed without token')\nPY")
    run("restore_default_posture", "systemctl disable --now hostmate-web.service hostmate-maintenance.timer 2>/dev/null || true; systemctl enable --now hostmate-exec.socket")
    run("final_units", "systemctl is-enabled hostmate-exec.socket hostmate-web.service hostmate-maintenance.timer; systemctl is-active hostmate-exec.socket hostmate-web.service hostmate-maintenance.timer; ss -ltnp '( sport = :80 or sport = :443 or sport = :8765 )' || true; docker ps --format '{{.Names}} {{.Ports}} {{.Status}}' 2>/dev/null || true")
except Exception as exc:
    summary["status"] = "failed"
    summary["error"] = f"{type(exc).__name__}: {exc}"
finally:
    trial_json.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    if summary["status"] != "ok":
        sys.exit(1)
'''


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="live_beta_reinstall_smoke")
    parser.add_argument("--transport", choices=("auto", "ssh-cli", "paramiko"), default="auto")
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", default="root")
    parser.add_argument("--password", default=None, help="target SSH password; prefer --password-env to avoid shell history")
    parser.add_argument("--password-env", default="HOSTMATE_LIVE_HOST_PASSWORD")
    parser.add_argument("--key", default=None)
    parser.add_argument("--beta-zip", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--remote-root")
    parser.add_argument("--jump-host")
    parser.add_argument("--jump-user")
    parser.add_argument("--jump-password", default=None, help="jump SSH password; prefer --jump-password-env")
    parser.add_argument("--jump-password-env", default="HOSTMATE_LIVE_JUMP_PASSWORD")
    parser.add_argument("--jump-key", default=None)
    parser.add_argument(
        "--confirm-live-reinstall",
        action="store_true",
        help="required because this removes and reinstalls the hostmate package on the target host",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.confirm_live_reinstall:
        print("FAIL --confirm-live-reinstall is required", flush=True)
        return 2

    beta_zip = args.beta_zip.resolve()
    if not beta_zip.exists():
        print(f"FAIL beta zip not found: {beta_zip}", flush=True)
        return 2

    try:
        version = version_from_beta_zip(beta_zip)
        zip_sha256 = sha256_file(beta_zip)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        remote_root = validate_remote_root(args.remote_root or f"/root/hostmate-live-private-beta-{version}-{stamp}")
        output = args.output or (
            Path("dist")
            / "release-validation"
            / f"live-vps-{safe_host_label(args.host)}-private-beta-reinstall-{version}.json"
        )
        password = load_optional_password(explicit=args.password, env_name=args.password_env)
        jump_password = load_optional_password(explicit=args.jump_password, env_name=args.jump_password_env)
        transport = args.transport
        if transport == "auto":
            transport = "paramiko" if password or jump_password or args.key or args.jump_key else "ssh-cli"

        remote_env = " ".join(
            [
                f"REMOTE_ROOT={shlex.quote(remote_root)}",
                f"HOSTMATE_VERSION={shlex.quote(version)}",
                f"HOSTMATE_HOST={shlex.quote(args.host)}",
                f"BETA_ZIP_NAME={shlex.quote(beta_zip.name)}",
                f"EXPECTED_ZIP_SHA256={shlex.quote(zip_sha256)}",
            ]
        )
        if transport == "paramiko":
            client = connect_paramiko_target(
                host=args.host,
                user=args.user,
                password=password,
                key_path=args.key,
                jump_host=args.jump_host,
                jump_user=args.jump_user,
                jump_password=jump_password,
                jump_key=args.jump_key,
            )
            try:
                quoted_remote_root = shlex.quote(remote_root)
                result = run_paramiko(client, f"mkdir -p {quoted_remote_root} && chmod 700 {quoted_remote_root}", timeout=120)
                if result.returncode != 0:
                    raise LiveBetaSmokeError(result.stderr.strip() or "remote mkdir failed")
                put_paramiko(client, beta_zip, f"{remote_root}/{beta_zip.name}")
                result = run_paramiko(client, f"{remote_env} python3 -", input_text=remote_trial_program(), timeout=3600)
            finally:
                jump_client = getattr(client, "_hostmate_jump_client", None)
                client.close()
                if jump_client is not None:
                    jump_client.close()
        else:
            mkdir = ssh_base(host=args.host, user=args.user, jump_host=args.jump_host, jump_user=args.jump_user)
            quoted_remote_root = shlex.quote(remote_root)
            mkdir.append(f"mkdir -p {quoted_remote_root} && chmod 700 {quoted_remote_root}")
            result = run_subprocess(mkdir, timeout=120)
            if result.returncode != 0:
                raise LiveBetaSmokeError(result.stderr.strip() or "remote mkdir failed")

            scp = scp_base(jump_host=args.jump_host, jump_user=args.jump_user)
            scp.extend([str(beta_zip), f"{args.user}@{args.host}:{remote_root}/{beta_zip.name}"])
            result = run_subprocess(scp, timeout=1800)
            if result.returncode != 0:
                raise LiveBetaSmokeError(result.stderr.strip() or "scp beta zip failed")

            ssh = ssh_base(host=args.host, user=args.user, jump_host=args.jump_host, jump_user=args.jump_user)
            ssh.append(f"{remote_env} python3 -")
            result = run_subprocess(ssh, input_text=remote_trial_program(), timeout=3600)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(result.stdout, encoding="utf-8")
        if result.returncode != 0:
            raise LiveBetaSmokeError(result.stderr.strip() or f"remote reinstall smoke failed; evidence: {output}")
        parsed = json.loads(result.stdout)
        if parsed.get("status") != "ok":
            raise LiveBetaSmokeError(f"remote reinstall smoke status was {parsed.get('status')!r}; evidence: {output}")
        print(f"OK live beta reinstall smoke passed: {output}", flush=True)
        print(f"SHA-256 {sha256_file(output)}", flush=True)
        return 0
    except (LiveBetaSmokeError, json.JSONDecodeError, OSError, subprocess.SubprocessError) as exc:
        print(f"FAIL {exc}", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
