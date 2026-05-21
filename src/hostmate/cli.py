from __future__ import annotations

import argparse
import getpass
import json
import os
from pathlib import Path
import sys

import uvicorn

from .actions import ActionPolicyError
from .checkpoints import CheckpointManager
from .config import SettingsStore
from .doctor import DOCTOR_FAILURE_EXIT_CODE, run_doctor_checks
from .linux_assets import hostmate_default_config, write_linux_runtime_assets
from .models import AuditEntry, ControlLevel
from .privileged import run_apply_request, run_exec_broker
from .service import build_services
from .support_bundle import create_support_bundle
from .update_check import DEFAULT_UPDATE_CHANNEL, hostmate_update_status, load_update_manifest, load_update_manifest_url
from .update_prepare import (
    UpdatePrepareError,
    create_hostmate_update_install_plan,
    execute_hostmate_update_install_plan,
    load_install_plan_verification_target,
    prepare_hostmate_update,
    redact_install_execution_response,
    redact_install_plan_response,
    verify_hostmate_update_install,
)

BLOCKED_EXIT_CODE = 75
MAINTENANCE_PROFILE_ACTIONS = {
    "package-metadata-refresh": "refresh_package_metadata",
    "security-first": "run_security_maintenance",
    "full-maintenance": "run_full_maintenance",
}
SCHEDULED_PROFILE_ALLOWLIST = {
    ControlLevel.RELAXED.value: {"package-metadata-refresh"},
    ControlLevel.BALANCED.value: {"package-metadata-refresh", "security-first"},
    ControlLevel.HARDCORE.value: {"package-metadata-refresh", "security-first", "full-maintenance"},
}
SCHEDULED_PROFILE_CONTROL_BLOCK_REASON = (
    "Configured control level does not allow this scheduled maintenance profile. "
    "Change the control level or run the action manually through preview and approval."
)
DEFAULT_FORWARDED_ALLOW_IPS = "127.0.0.1,::1"
DEFAULT_TRUSTED_HOSTS = ("127.0.0.1", "localhost")
ENV_TRUE_VALUES = {"1", "true", "yes", "on"}
ENV_FALSE_VALUES = {"0", "false", "no", "off", ""}


def _env_bool(name: str, *, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in ENV_TRUE_VALUES:
        return True
    if normalized in ENV_FALSE_VALUES:
        return False
    raise ValueError(f"{name} must be one of: 1, true, yes, on, 0, false, no, off")


def _default_forwarded_allow_ips() -> str:
    return os.environ.get("HOSTMATE_FORWARDED_ALLOW_IPS") or os.environ.get("FORWARDED_ALLOW_IPS") or DEFAULT_FORWARDED_ALLOW_IPS


def _split_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def _trusted_hosts_for_auth(cli_hosts: list[str] | None, *, auth_required: bool) -> list[str] | None:
    explicit = [host for value in cli_hosts or [] for host in _split_csv(value)]
    env_hosts = _split_csv(os.environ.get("HOSTMATE_TRUSTED_HOSTS"))
    hosts = explicit or env_hosts
    if hosts:
        return hosts
    if auth_required:
        return list(DEFAULT_TRUSTED_HOSTS)
    return None


def _notify_if_enabled(
    services,
    *,
    subject: str,
    text: str,
    actor: str,
    source_event_type: str,
    source_action_id: str | None = None,
) -> None:
    notify_operator = getattr(services, "notify_operator", None)
    if notify_operator is None:
        return
    notify_operator(
        subject=subject,
        text=text,
        actor=actor,
        source_event_type=source_event_type,
        source_action_id=source_action_id,
    )


def run_web(argv: list[str] | None = None) -> int:
    from .app import create_app

    parser = argparse.ArgumentParser(prog="hostmate-web")
    parser.add_argument("--reload", action="store_true")
    parser.add_argument(
        "--auth-required",
        action="store_true",
        help="Require authenticated HostMate sessions for admin HTML and API routes.",
    )
    parser.add_argument(
        "--forwarded-allow-ips",
        default=_default_forwarded_allow_ips(),
        help="Comma-separated proxy IPs allowed to supply X-Forwarded-* headers.",
    )
    parser.add_argument(
        "--trusted-host",
        action="append",
        default=None,
        help="Host header allowed for remote authenticated mode; repeat or pass comma-separated values.",
    )
    args = parser.parse_args(argv)
    try:
        auth_required = args.auth_required or _env_bool("HOSTMATE_WEB_AUTH_REQUIRED")
    except ValueError as exc:
        parser.error(str(exc))
    services = build_services()
    settings = services.settings
    uvicorn.run(
        create_app(
            services,
            enforce_auth=auth_required,
            trusted_hosts=_trusted_hosts_for_auth(args.trusted_host, auth_required=auth_required),
        ),
        host=settings.bind_host,
        port=settings.bind_port,
        proxy_headers=True,
        forwarded_allow_ips=args.forwarded_allow_ips,
        reload=args.reload,
    )
    return 0


def run_maintenance(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate-maintenance")
    parser.add_argument(
        "--profile",
        choices=sorted(MAINTENANCE_PROFILE_ACTIONS),
        default=None,
    )
    args = parser.parse_args(argv)
    services = build_services()
    settings = services.settings
    profile = args.profile or settings.maintenance_profile.value
    action_id = MAINTENANCE_PROFILE_ACTIONS[profile]
    allowed_profiles = SCHEDULED_PROFILE_ALLOWLIST[settings.control_level.value]
    if profile not in allowed_profiles:
        payload = {
            "ok": False,
            "maintenance_profile": profile,
            "control_level": settings.control_level.value,
            "action_id": action_id,
            "error": SCHEDULED_PROFILE_CONTROL_BLOCK_REASON,
        }
        services.audit_store.append(
            AuditEntry(
                event_type="maintenance.blocked",
                actor="timer",
                action_id=action_id,
                summary=f"Scheduled {profile} run blocked by {settings.control_level.value} control level",
                payload=payload,
            )
        )
        _notify_if_enabled(
            services,
            subject="HostMate scheduled maintenance blocked",
            text=f"Scheduled {profile} run was blocked by {settings.control_level.value} control level.",
            actor="timer",
            source_event_type="maintenance.blocked",
            source_action_id=action_id,
        )
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return BLOCKED_EXIT_CODE
    facts = services.collect_facts()
    try:
        report = services.action_service().execute(
            action_id,
            facts=facts,
            actor="timer",
            confirmed=True,
            observed_state_token=facts.observation.state_token,
        )
    except ActionPolicyError as exc:
        payload = {
            "ok": False,
            "maintenance_profile": profile,
            "action_id": action_id,
            "observed_state_token": facts.observation.state_token,
            "error": str(exc),
        }
        services.audit_store.append(
            AuditEntry(
                event_type="maintenance.blocked",
                actor="timer",
                action_id=action_id,
                summary=f"Scheduled {profile} run blocked",
                payload=payload,
            )
        )
        _notify_if_enabled(
            services,
            subject="HostMate scheduled maintenance blocked",
            text=f"Scheduled {profile} run was blocked: {exc}",
            actor="timer",
            source_event_type="maintenance.blocked",
            source_action_id=action_id,
        )
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return BLOCKED_EXIT_CODE
    services.acknowledge_current_facts()
    payload = dict(report)
    payload["maintenance_profile"] = profile
    services.audit_store.append(
        AuditEntry(
            event_type="maintenance.run",
            actor="timer",
            action_id=action_id,
            summary=f"Scheduled {profile} run completed",
            payload=payload,
        )
    )
    _notify_if_enabled(
        services,
        subject="HostMate scheduled maintenance completed",
        text=f"Scheduled {profile} run completed.",
        actor="timer",
        source_event_type="maintenance.run",
        source_action_id=action_id,
    )
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def render_linux_assets(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate-render-assets")
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args(argv)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    config_path = output_dir / "config.yaml"
    settings = SettingsStore().load()
    config_path.write_text(hostmate_default_config(settings), encoding="utf-8")
    generated = write_linux_runtime_assets(output_dir, settings)
    print(config_path)
    for path in generated:
        print(path)
    return 0


def print_facts(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate-facts")
    parser.parse_args(argv)
    print(build_services().collect_facts().model_dump_json(indent=2))
    return 0


def run_audit_export(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate-audit-export")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args(argv)
    manifest = build_services().audit_store.export_jsonl(Path(args.output_dir), limit=args.limit)
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


def run_support_bundle(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate-support-bundle")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--audit-limit", type=int, default=200)
    parser.add_argument("--journal-lines", type=int, default=200)
    parser.add_argument("--no-archive", action="store_true")
    args = parser.parse_args(argv)
    result = create_support_bundle(
        services=build_services(),
        output_root=Path(args.output_dir),
        audit_limit=args.audit_limit,
        journal_lines=args.journal_lines,
        archive=not args.no_archive,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def run_doctor(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate-doctor")
    parser.parse_args(argv)
    result = run_doctor_checks()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return DOCTOR_FAILURE_EXIT_CODE if result["status"] == "fail" else 0


def run_update_check(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate-update-check")
    parser.add_argument("--channel", default=DEFAULT_UPDATE_CHANNEL)
    parser.add_argument("--current-version", default=None)
    manifest_source = parser.add_mutually_exclusive_group()
    manifest_source.add_argument("--manifest", type=Path, default=None)
    manifest_source.add_argument("--manifest-url", default=None)
    args = parser.parse_args(argv)

    try:
        if args.manifest is not None:
            manifest = load_update_manifest(args.manifest)
            source_kind = "local-file"
            source_trusted = False
        elif args.manifest_url is not None:
            manifest = load_update_manifest_url(args.manifest_url)
            source_kind = "official-url"
            source_trusted = True
        else:
            manifest = None
            source_kind = "none"
            source_trusted = False
    except ValueError as exc:
        payload = hostmate_update_status(
            current_version=args.current_version,
            channel=args.channel,
            manifest={},
            source_kind="official-url" if args.manifest_url is not None else "local-file",
        ).model_dump(mode="json")
        payload.update({"ok": False, "status": "source_invalid", "message": str(exc), "operator_action": "fix_update_source"})
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 1

    payload = hostmate_update_status(
        current_version=args.current_version,
        channel=args.channel,
        manifest=manifest,
        source_kind=source_kind,
        source_trusted=source_trusted,
    ).model_dump(mode="json")
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 1 if payload.get("ok") is False else 0


def run_update_prepare(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate-update-prepare")
    parser.add_argument("--manifest-url", required=True)
    parser.add_argument("--trusted-keyring", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--current-version", default=None)
    parser.add_argument("--channel", default=DEFAULT_UPDATE_CHANNEL)
    args = parser.parse_args(argv)
    try:
        manifest = load_update_manifest_url(args.manifest_url)
        payload = prepare_hostmate_update(
            manifest=manifest,
            output_dir=args.output_dir,
            trusted_keyring=args.trusted_keyring,
            current_version=args.current_version,
            channel=args.channel,
        )
    except (ValueError, UpdatePrepareError) as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "status": "prepare_failed",
                    "error": str(exc),
                    "operator_action": "Fix the update source, trusted keyring, or downloaded artifact before retrying.",
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 1
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def run_update_plan_install(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate-update-plan-install")
    parser.add_argument("--prepare-report", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--token-ttl-seconds", type=int, default=900)
    args = parser.parse_args(argv)
    try:
        services = build_services()
        facts = services.collect_facts()
        checkpoint = CheckpointManager().create_pre_action_checkpoint(
            action_id="install_hostmate_update",
            actor="cli",
            facts=facts,
            settings=services.settings,
            audit=services.audit_store,
        )
        services.audit_store.append(
            AuditEntry(
                event_type="checkpoint.created",
                actor="cli",
                action_id="install_hostmate_update",
                summary="Created pre-install checkpoint for HostMate update",
                payload=checkpoint.model_dump(mode="json"),
            )
        )
        payload = create_hostmate_update_install_plan(
            prepare_report_path=args.prepare_report,
            output_dir=args.output_dir,
            rollback_checkpoint=checkpoint,
            token_ttl_seconds=args.token_ttl_seconds,
        )
        services.audit_store.append(
            AuditEntry(
                event_type="update.install_plan.created",
                actor="cli",
                action_id="install_hostmate_update",
                summary="Created HostMate update install plan",
                payload=redact_install_plan_response(payload),
            )
        )
    except (OSError, ValueError, UpdatePrepareError) as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "status": "install_plan_failed",
                    "error": str(exc),
                    "operator_action": "Recreate the verified prepare report and rollback checkpoint before retrying.",
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 1
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def run_update_install(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate-update-install")
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--confirmation-token", required=True)
    parser.add_argument("--confirmation-phrase", required=True)
    parser.add_argument("--observed-state-token", required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    try:
        payload = execute_hostmate_update_install_plan(
            plan_path=args.plan,
            confirmation_token=args.confirmation_token,
            confirmation_phrase=args.confirmation_phrase,
            observed_state_token=args.observed_state_token,
            execute=args.execute,
        )
        services = build_services()
        services.audit_store.append(
            AuditEntry(
                event_type="update.install.executed" if args.execute else "update.install.validated",
                actor="cli",
                action_id="install_hostmate_update",
                summary="Executed HostMate update install" if args.execute else "Validated HostMate update install request",
                payload=redact_install_execution_response(payload),
            )
        )
    except (OSError, ValueError, UpdatePrepareError) as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "status": "install_failed",
                    "error": str(exc),
                    "operator_action": "Recreate the install plan or retry with the exact phrase, token, and fresh state token.",
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 1
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def run_update_verify_install(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate-update-verify-install")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--plan", type=Path, default=None)
    source.add_argument("--expected-version", default=None)
    args = parser.parse_args(argv)
    try:
        rollback_checkpoint = None
        if args.plan is not None:
            expected_version, rollback_checkpoint = load_install_plan_verification_target(args.plan)
        else:
            expected_version = args.expected_version
        payload = verify_hostmate_update_install(
            expected_version=expected_version,
            rollback_checkpoint=rollback_checkpoint,
        )
        event_type = {
            "verified": "update.install.verified",
            "verification_review": "update.install.verification_review",
            "verification_failed": "update.install.verification_failed",
        }.get(str(payload.get("status")), "update.install.verification_review")
        build_services().audit_store.append(
            AuditEntry(
                event_type=event_type,
                actor="cli",
                action_id="verify_hostmate_update_install",
                summary=f"HostMate update install verification status: {payload.get('status')}",
                payload=payload,
            )
        )
    except (OSError, ValueError, UpdatePrepareError) as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "status": "verification_failed",
                    "error": str(exc),
                    "operator_action": "Keep the rollback checkpoint and rerun install verification with a valid plan or expected version.",
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 1
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if payload["status"] == "verified" else 1


def _read_password_from_prompt() -> str:
    password = getpass.getpass("HostMate admin password: ")
    confirmation = getpass.getpass("Confirm HostMate admin password: ")
    if password != confirmation:
        raise ValueError("Passwords did not match.")
    return password


def _read_password_from_stdin() -> str:
    text = sys.stdin.read()
    if not text:
        raise ValueError("No password was provided on stdin.")
    return text.splitlines()[0] if "\n" in text else text


def _root_owned_auth_state_error(*, allow_root_owned_state: bool) -> str | None:
    if allow_root_owned_state or os.name != "posix":
        return None
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or geteuid() != 0:
        return None
    data_dir = Path(os.environ.get("HOSTMATE_DATA_DIR", "/var/lib/hostmate")).expanduser()
    try:
        normalized = data_dir.resolve()
    except OSError:
        normalized = data_dir.absolute()
    if normalized == Path("/var/lib/hostmate") or Path("/var/lib/hostmate") in normalized.parents:
        return (
            "Refusing to create root-owned auth state under /var/lib/hostmate. "
            "Run this as the hostmate service user, for example: "
            "sudo -u hostmate env HOSTMATE_CONFIG_PATH=/etc/hostmate/config.yaml "
            "HOSTMATE_DATA_DIR=/var/lib/hostmate HOSTMATE_LOG_DIR=/var/log/hostmate "
            "/usr/bin/hostmate-auth set-password"
        )
    return None


def run_auth(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate-auth")
    subparsers = parser.add_subparsers(dest="command", required=True)
    set_password_parser = subparsers.add_parser("set-password")
    password_source = set_password_parser.add_mutually_exclusive_group()
    password_source.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read the admin password from stdin instead of prompting.",
    )
    password_source.add_argument(
        "--password-env",
        metavar="ENV_VAR",
        help="Read the admin password from the named environment variable.",
    )
    set_password_parser.add_argument(
        "--allow-root-owned-state",
        action="store_true",
        help="Allow root-owned auth state creation for explicit recovery or isolated test paths.",
    )
    args = parser.parse_args(argv)

    if args.command == "set-password":
        try:
            root_error = _root_owned_auth_state_error(allow_root_owned_state=args.allow_root_owned_state)
            if root_error is not None:
                raise ValueError(root_error)
            if args.password_stdin:
                password = _read_password_from_stdin()
            elif args.password_env:
                password = os.environ.get(args.password_env, "")
                if not password:
                    raise ValueError(f"{args.password_env} was empty or unset.")
            else:
                password = _read_password_from_prompt()
            credential = build_services().set_admin_password(password, actor="cli")
        except ValueError as exc:
            parser.error(str(exc))
        payload = {
            "ok": True,
            "password_configured": True,
            "subject": credential.subject,
            "updated_at": credential.updated_at.isoformat(),
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0
    raise ValueError(f"Unknown auth command: {args.command}")


def run_privileged_exec_broker(argv: list[str] | None = None) -> int:
    return run_exec_broker(argv)


def run_apply_privileged_request(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate-apply-request")
    parser.add_argument("request_id")
    args = parser.parse_args(argv)
    return run_apply_request([args.request_id])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostmate")
    subparsers = parser.add_subparsers(dest="command", required=True)

    web_parser = subparsers.add_parser("web")
    web_parser.add_argument("--reload", action="store_true")
    web_parser.add_argument("--auth-required", action="store_true")
    web_parser.add_argument("--forwarded-allow-ips", default=None)
    web_parser.add_argument("--trusted-host", action="append", default=None)

    maintenance_parser = subparsers.add_parser("maintenance")
    maintenance_parser.add_argument("--profile", choices=sorted(MAINTENANCE_PROFILE_ACTIONS), default=None)

    render_parser = subparsers.add_parser("render-linux-assets")
    render_parser.add_argument("--output-dir", required=True)

    subparsers.add_parser("facts")

    audit_export_parser = subparsers.add_parser("audit-export")
    audit_export_parser.add_argument("--output-dir", required=True)
    audit_export_parser.add_argument("--limit", type=int, default=None)

    support_bundle_parser = subparsers.add_parser("support-bundle")
    support_bundle_parser.add_argument("--output-dir", required=True)
    support_bundle_parser.add_argument("--audit-limit", type=int, default=200)
    support_bundle_parser.add_argument("--journal-lines", type=int, default=200)
    support_bundle_parser.add_argument("--no-archive", action="store_true")

    subparsers.add_parser("doctor")

    update_check_parser = subparsers.add_parser("update-check")
    update_check_parser.add_argument("--channel", default=DEFAULT_UPDATE_CHANNEL)
    update_check_parser.add_argument("--current-version", default=None)
    update_check_source = update_check_parser.add_mutually_exclusive_group()
    update_check_source.add_argument("--manifest", default=None)
    update_check_source.add_argument("--manifest-url", default=None)

    update_prepare_parser = subparsers.add_parser("update-prepare")
    update_prepare_parser.add_argument("--manifest-url", required=True)
    update_prepare_parser.add_argument("--trusted-keyring", required=True)
    update_prepare_parser.add_argument("--output-dir", required=True)
    update_prepare_parser.add_argument("--current-version", default=None)
    update_prepare_parser.add_argument("--channel", default=DEFAULT_UPDATE_CHANNEL)

    update_plan_install_parser = subparsers.add_parser("update-plan-install")
    update_plan_install_parser.add_argument("--prepare-report", required=True)
    update_plan_install_parser.add_argument("--output-dir", required=True)
    update_plan_install_parser.add_argument("--token-ttl-seconds", type=int, default=900)

    update_install_parser = subparsers.add_parser("update-install")
    update_install_parser.add_argument("--plan", required=True)
    update_install_parser.add_argument("--confirmation-token", required=True)
    update_install_parser.add_argument("--confirmation-phrase", required=True)
    update_install_parser.add_argument("--observed-state-token", required=True)
    update_install_parser.add_argument("--execute", action="store_true")

    update_verify_install_parser = subparsers.add_parser("update-verify-install")
    update_verify_install_source = update_verify_install_parser.add_mutually_exclusive_group(required=True)
    update_verify_install_source.add_argument("--plan", default=None)
    update_verify_install_source.add_argument("--expected-version", default=None)

    auth_parser = subparsers.add_parser("auth")
    auth_subparsers = auth_parser.add_subparsers(dest="auth_command", required=True)
    set_password_parser = auth_subparsers.add_parser("set-password")
    password_source = set_password_parser.add_mutually_exclusive_group()
    password_source.add_argument("--password-stdin", action="store_true")
    password_source.add_argument("--password-env", metavar="ENV_VAR")
    set_password_parser.add_argument("--allow-root-owned-state", action="store_true")

    subparsers.add_parser("privileged-exec-broker")

    apply_request_parser = subparsers.add_parser("apply-request")
    apply_request_parser.add_argument("request_id")

    args = parser.parse_args(argv)
    if args.command == "web":
        forwarded = ["--reload"] if args.reload else []
        if args.auth_required:
            forwarded.append("--auth-required")
        if args.forwarded_allow_ips is not None:
            forwarded.extend(["--forwarded-allow-ips", args.forwarded_allow_ips])
        for trusted_host in args.trusted_host or []:
            forwarded.extend(["--trusted-host", trusted_host])
        return run_web(forwarded)
    if args.command == "maintenance":
        forwarded = ["--profile", args.profile] if args.profile else []
        return run_maintenance(forwarded)
    if args.command == "render-linux-assets":
        return render_linux_assets(["--output-dir", args.output_dir])
    if args.command == "facts":
        return print_facts([])
    if args.command == "audit-export":
        forwarded = ["--output-dir", args.output_dir]
        if args.limit is not None:
            forwarded.extend(["--limit", str(args.limit)])
        return run_audit_export(forwarded)
    if args.command == "support-bundle":
        forwarded = [
            "--output-dir",
            args.output_dir,
            "--audit-limit",
            str(args.audit_limit),
            "--journal-lines",
            str(args.journal_lines),
        ]
        if args.no_archive:
            forwarded.append("--no-archive")
        return run_support_bundle(forwarded)
    if args.command == "doctor":
        return run_doctor([])
    if args.command == "update-check":
        forwarded = ["--channel", args.channel]
        if args.current_version is not None:
            forwarded.extend(["--current-version", args.current_version])
        if args.manifest is not None:
            forwarded.extend(["--manifest", args.manifest])
        if args.manifest_url is not None:
            forwarded.extend(["--manifest-url", args.manifest_url])
        return run_update_check(forwarded)
    if args.command == "update-prepare":
        forwarded = [
            "--manifest-url",
            args.manifest_url,
            "--trusted-keyring",
            args.trusted_keyring,
            "--output-dir",
            args.output_dir,
            "--channel",
            args.channel,
        ]
        if args.current_version is not None:
            forwarded.extend(["--current-version", args.current_version])
        return run_update_prepare(forwarded)
    if args.command == "update-plan-install":
        return run_update_plan_install(
            [
                "--prepare-report",
                args.prepare_report,
                "--output-dir",
                args.output_dir,
                "--token-ttl-seconds",
                str(args.token_ttl_seconds),
            ]
        )
    if args.command == "update-install":
        forwarded = [
            "--plan",
            args.plan,
            "--confirmation-token",
            args.confirmation_token,
            "--confirmation-phrase",
            args.confirmation_phrase,
            "--observed-state-token",
            args.observed_state_token,
        ]
        if args.execute:
            forwarded.append("--execute")
        return run_update_install(forwarded)
    if args.command == "update-verify-install":
        if args.plan is not None:
            return run_update_verify_install(["--plan", args.plan])
        return run_update_verify_install(["--expected-version", args.expected_version])
    if args.command == "auth":
        forwarded = [args.auth_command]
        if args.password_stdin:
            forwarded.append("--password-stdin")
        if args.password_env:
            forwarded.extend(["--password-env", args.password_env])
        if args.allow_root_owned_state:
            forwarded.append("--allow-root-owned-state")
        return run_auth(forwarded)
    if args.command == "privileged-exec-broker":
        return run_privileged_exec_broker([])
    if args.command == "apply-request":
        return run_apply_privileged_request([args.request_id])
    raise ValueError(f"Unknown command: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
