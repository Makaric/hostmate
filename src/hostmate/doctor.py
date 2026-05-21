from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
from typing import Callable, Sequence
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

from .config import SettingsStore, default_config_path, default_data_dir, default_log_dir
from .models import HostMateSettings, loopback_bind_host


DOCTOR_SCHEMA = "hostmate.doctor.v1"
DOCTOR_FAILURE_EXIT_CODE = 1
DOCTOR_STATUS_ORDER = {"pass": 0, "skip": 0, "review": 1, "fail": 2}
HOSTMATE_UNITS = (
    "hostmate-exec.socket",
    "hostmate-web.service",
    "hostmate-maintenance.timer",
)

CommandRunner = Callable[[Sequence[str], int], subprocess.CompletedProcess[str]]
UrlOpen = Callable[..., object]


def default_command_runner(command: Sequence[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(command),
        capture_output=True,
        check=False,
        text=True,
        timeout=timeout,
    )


def _check(check_id: str, status: str, summary: str, **details: object) -> dict[str, object]:
    return {
        "check_id": check_id,
        "status": status,
        "summary": summary,
        **{key: value for key, value in details.items() if value is not None},
    }


def _mode(path: Path) -> int | None:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None


def _private_path_check(
    *,
    check_id: str,
    path: Path,
    kind: str,
    missing_status: str,
    allow_group_bits: bool,
) -> dict[str, object]:
    if not path.exists():
        return _check(
            check_id,
            missing_status,
            f"{kind} is missing.",
            path=str(path),
        )
    if os.name != "posix":
        return _check(
            check_id,
            "skip",
            f"{kind} exists; POSIX mode check is skipped on this platform.",
            path=str(path),
        )
    mode = _mode(path)
    if mode is None:
        return _check(check_id, "review", f"{kind} mode could not be read.", path=str(path))
    world_bits = mode & 0o007
    group_bits = mode & 0o070
    if world_bits or (group_bits and not allow_group_bits):
        return _check(
            check_id,
            "fail",
            f"{kind} is too broadly readable or writable.",
            path=str(path),
            mode=oct(mode),
        )
    return _check(
        check_id,
        "pass",
        f"{kind} exists with private permissions.",
        path=str(path),
        mode=oct(mode),
    )


def _run_systemctl(
    command_runner: CommandRunner,
    subcommand: str,
    unit: str,
) -> tuple[str, int]:
    try:
        result = command_runner(["systemctl", subcommand, unit], 10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"error: {exc}", 124
    output = (result.stdout or result.stderr or "").strip()
    return output or f"rc={result.returncode}", result.returncode


def _systemd_checks(command_runner: CommandRunner) -> list[dict[str, object]]:
    if shutil.which("systemctl") is None:
        return [
            _check(
                "systemd.available",
                "review",
                "systemctl is not available; packaged unit posture cannot be checked.",
            )
        ]

    checks: list[dict[str, object]] = []
    states: dict[str, dict[str, object]] = {}
    for unit in HOSTMATE_UNITS:
        enabled, enabled_rc = _run_systemctl(command_runner, "is-enabled", unit)
        active, active_rc = _run_systemctl(command_runner, "is-active", unit)
        states[unit] = {
            "enabled": enabled,
            "enabled_rc": enabled_rc,
            "active": active,
            "active_rc": active_rc,
        }

    exec_state = states["hostmate-exec.socket"]
    if exec_state["enabled"] == "enabled" and exec_state["active"] == "active":
        checks.append(_check("systemd.exec-socket", "pass", "hostmate-exec.socket is enabled and active.", **exec_state))
    else:
        checks.append(
            _check(
                "systemd.exec-socket",
                "fail",
                "hostmate-exec.socket is not in the expected enabled/active install posture.",
                **exec_state,
            )
        )

    web_state = states["hostmate-web.service"]
    if web_state["enabled"] in {"not-found", "masked"}:
        checks.append(_check("systemd.web-service", "fail", "hostmate-web.service is not installed normally.", **web_state))
    else:
        checks.append(
            _check(
                "systemd.web-service",
                "pass",
                "hostmate-web.service is installed; active state is operator-controlled.",
                **web_state,
            )
        )

    timer_state = states["hostmate-maintenance.timer"]
    if timer_state["enabled"] in {"not-found", "masked"}:
        checks.append(
            _check("systemd.maintenance-timer", "fail", "hostmate-maintenance.timer is not installed normally.", **timer_state)
        )
    elif timer_state["enabled"] == "enabled" or timer_state["active"] == "active":
        checks.append(
            _check(
                "systemd.maintenance-timer",
                "review",
                "hostmate-maintenance.timer is enabled or active; confirm this was intentional.",
                **timer_state,
            )
        )
    else:
        checks.append(
            _check(
                "systemd.maintenance-timer",
                "pass",
                "hostmate-maintenance.timer is installed and not enabled by default.",
                **timer_state,
            )
        )
    return checks


def _package_check(command_runner: CommandRunner) -> dict[str, object]:
    if shutil.which("dpkg-query") is None:
        return _check("package.installed", "review", "dpkg-query is not available; package version cannot be checked.")
    try:
        result = command_runner(["dpkg-query", "-W", "-f=${db:Status-Abbrev} ${Version}", "hostmate"], 10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _check("package.installed", "review", f"HostMate package query failed: {exc}")
    output = (result.stdout or result.stderr or "").strip()
    if result.returncode == 0 and output.startswith("ii "):
        return _check("package.installed", "pass", "HostMate Debian package is installed.", package=output)
    return _check("package.installed", "fail", "HostMate Debian package is not fully installed.", package=output)


def _settings_checks(settings_store: SettingsStore) -> tuple[HostMateSettings, list[dict[str, object]]]:
    checks: list[dict[str, object]] = []
    config_path = settings_store.path
    checks.append(
        _private_path_check(
            check_id="path.config",
            path=config_path,
            kind="HostMate config file",
            missing_status="review",
            allow_group_bits=False,
        )
    )
    try:
        settings = settings_store.load()
    except Exception as exc:
        checks.append(_check("settings.load", "fail", f"HostMate settings cannot be loaded: {exc}", path=str(config_path)))
        return HostMateSettings(), checks
    if loopback_bind_host(settings.bind_host):
        checks.append(
            _check(
                "settings.bind-host",
                "pass",
                "HostMate web bind host is loopback-only.",
                bind_host=settings.bind_host,
                bind_port=settings.bind_port,
                onboarding_complete=settings.onboarding_complete,
            )
        )
    else:
        checks.append(
            _check(
                "settings.bind-host",
                "fail",
                "HostMate web bind host is not loopback-only.",
                bind_host=settings.bind_host,
                bind_port=settings.bind_port,
            )
        )
    return settings, checks


def _auth_posture_check(
    settings: HostMateSettings,
    health_check: dict[str, object],
    listener_check: dict[str, object],
) -> dict[str, object]:
    if health_check.get("status") != "pass":
        return _check(
            "web.auth-posture",
            "skip",
            "Auth posture could not be inspected; local web health is not pass.",
        )
    payload = health_check.get("payload")
    if not isinstance(payload, dict) or "enforce_auth" not in payload:
        return _check(
            "web.auth-posture",
            "review",
            "Local web health did not report enforce_auth; auth posture is unknown.",
        )
    enforce_auth = bool(payload.get("enforce_auth"))
    exposed = listener_check.get("exposed_listeners") or []
    if enforce_auth:
        return _check(
            "web.auth-posture",
            "pass",
            "HostMate web is running with enforce_auth=True.",
            enforce_auth=True,
            bind_loopback_only=not exposed,
        )
    if exposed:
        return _check(
            "web.auth-posture",
            "fail",
            "HostMate web is exposed on a non-loopback address with enforce_auth=False. "
            "Enable auth (--auth-required / HOSTMATE_WEB_AUTH_REQUIRED=1) or rebind to loopback.",
            enforce_auth=False,
            bind_host=settings.bind_host,
            exposed_listeners=exposed,
        )
    return _check(
        "web.auth-posture",
        "review",
        "HostMate web is running with enforce_auth=False (INSECURE LOCAL MODE). "
        "Acceptable for loopback-only private beta; remote deployments must enable auth.",
        enforce_auth=False,
        bind_loopback_only=True,
    )


def _health_check(settings: HostMateSettings, web_active: bool, opener: UrlOpen) -> dict[str, object]:
    if not web_active:
        return _check("web.health", "skip", "hostmate-web.service is inactive; local HTTP health check was skipped.")
    host = settings.bind_host
    if host == "::1":
        host = "[::1]"
    url = f"http://{host}:{settings.bind_port}/api/health"
    try:
        with opener(url, timeout=5) as response:
            body = response.read().decode("utf-8", "replace")
    except (HTTPError, URLError, OSError, TimeoutError) as exc:
        return _check("web.health", "review", f"Local web health check failed: {exc}", url=url)
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return _check("web.health", "review", "Local web health returned non-JSON output.", url=url)
    if payload.get("ok") is True:
        return _check("web.health", "pass", "Local web health endpoint is responding.", url=url, payload=payload)
    return _check("web.health", "review", "Local web health endpoint returned a non-ok payload.", url=url, payload=payload)


def _split_listener_host_port(local_address: str) -> tuple[str, int | None]:
    text = local_address.strip()
    if not text:
        return "", None
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return text, None
        host = text[1:end]
        _, _, port_text = text[end + 1 :].rpartition(":")
    else:
        host, _, port_text = text.rpartition(":")
    if not port_text.isdecimal():
        return host, None
    if "%" in host:
        host = host.split("%", 1)[0]
    return host, int(port_text)


def _web_listener_exposure_check(settings: HostMateSettings, command_runner: CommandRunner) -> dict[str, object]:
    if shutil.which("ss") is None:
        return _check("web.listener-exposure", "review", "ss is not available; HostMate listener exposure cannot be checked.")
    try:
        result = command_runner(["ss", "-H", "-ltn"], 10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _check("web.listener-exposure", "review", f"HostMate listener exposure check failed: {exc}")
    output = (result.stdout or result.stderr or "").strip()
    if result.returncode != 0:
        return _check(
            "web.listener-exposure",
            "review",
            "HostMate listener exposure check returned a non-zero status.",
            returncode=result.returncode,
            output=output,
        )

    listeners: list[dict[str, object]] = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        local_address = fields[3]
        host, port = _split_listener_host_port(local_address)
        if port != settings.bind_port:
            continue
        listeners.append(
            {
                "local_address": local_address,
                "host": host,
                "port": port,
                "loopback": loopback_bind_host(host),
            }
        )

    if not listeners:
        return _check(
            "web.listener-exposure",
            "pass",
            "No HostMate TCP listener is currently present on the configured port.",
            bind_port=settings.bind_port,
            listeners=[],
        )
    exposed = [listener for listener in listeners if not listener["loopback"]]
    if exposed:
        return _check(
            "web.listener-exposure",
            "fail",
            "HostMate TCP port is listening on a non-loopback address.",
            bind_port=settings.bind_port,
            listeners=listeners,
            exposed_listeners=exposed,
        )
    return _check(
        "web.listener-exposure",
        "pass",
        "HostMate TCP listener is loopback-only.",
        bind_port=settings.bind_port,
        listeners=listeners,
    )


def run_doctor_checks(
    *,
    settings_store: SettingsStore | None = None,
    command_runner: CommandRunner = default_command_runner,
    opener: UrlOpen = urlopen,
) -> dict[str, object]:
    store = settings_store or SettingsStore()
    settings, checks = _settings_checks(store)
    checks.extend(
        [
            _private_path_check(
                check_id="path.etc-dir",
                path=default_config_path().parent,
                kind="HostMate config directory",
                missing_status="review",
                allow_group_bits=True,
            ),
            _private_path_check(
                check_id="path.data-dir",
                path=default_data_dir(),
                kind="HostMate data directory",
                missing_status="review",
                allow_group_bits=True,
            ),
            _private_path_check(
                check_id="path.log-dir",
                path=default_log_dir(),
                kind="HostMate log directory",
                missing_status="review",
                allow_group_bits=True,
            ),
            _private_path_check(
                check_id="path.audit-db",
                path=default_data_dir() / "audit.sqlite3",
                kind="HostMate audit database",
                missing_status="review",
                allow_group_bits=True,
            ),
            _package_check(command_runner),
        ]
    )
    systemd_checks = _systemd_checks(command_runner)
    checks.extend(systemd_checks)
    web_active = any(
        check.get("check_id") == "systemd.web-service" and check.get("active") == "active"
        for check in systemd_checks
    )
    listener_check = _web_listener_exposure_check(settings, command_runner)
    checks.append(listener_check)
    health_check = _health_check(settings, web_active, opener)
    checks.append(health_check)
    checks.append(_auth_posture_check(settings, health_check, listener_check))
    failed = sum(1 for check in checks if check["status"] == "fail")
    review = sum(1 for check in checks if check["status"] == "review")
    status = "fail" if failed else "review" if review else "pass"
    headline = "HostMate installed posture looks healthy."
    if failed:
        headline = "HostMate installed posture has failures."
    elif review:
        headline = "HostMate installed posture needs operator review."
    return {
        "schema": DOCTOR_SCHEMA,
        "status": status,
        "headline": headline,
        "failed_count": failed,
        "review_count": review,
        "checks": checks,
    }
