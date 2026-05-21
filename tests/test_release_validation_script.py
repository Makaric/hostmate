from __future__ import annotations

import importlib.util
import json
import tarfile
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "validate_packaged_candidate.py"
DEPENDENCY_AUDIT_SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "run_dependency_audit.py"
SPEC = importlib.util.spec_from_file_location("validate_packaged_candidate", SCRIPT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load {SCRIPT_PATH}")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
DEPENDENCY_AUDIT_SPEC = importlib.util.spec_from_file_location("run_dependency_audit", DEPENDENCY_AUDIT_SCRIPT_PATH)
if DEPENDENCY_AUDIT_SPEC is None or DEPENDENCY_AUDIT_SPEC.loader is None:
    raise RuntimeError(f"Could not load {DEPENDENCY_AUDIT_SCRIPT_PATH}")
DEPENDENCY_AUDIT_MODULE = importlib.util.module_from_spec(DEPENDENCY_AUDIT_SPEC)
DEPENDENCY_AUDIT_SPEC.loader.exec_module(DEPENDENCY_AUDIT_MODULE)


def data_flow_payload() -> dict[str, object]:
    channels = [
        {
            "channel_id": "local-web-ui",
            "title": "Local web UI and API",
            "scope": "local-only",
            "status": "local-only",
            "destination": "127.0.0.1:8765",
            "transport": "HTTP on loopback",
            "encryption": "Local loopback only.",
            "trigger": "Operator browser or API client",
            "data_sent": ["request token"],
            "secrets_used": ["request token"],
            "operator_action": "Keep local.",
            "risks": [],
        },
        {
            "channel_id": "privileged-socket",
            "title": "Privileged execution broker",
            "scope": "local-only",
            "status": "local-only",
            "destination": "/run/hostmate-exec.sock",
            "transport": "Unix domain socket",
            "encryption": "Filesystem permissions.",
            "trigger": "Approved typed action execution",
            "data_sent": ["allowlisted action request"],
            "secrets_used": [],
            "operator_action": "Keep socket local.",
            "risks": [],
        },
        {
            "channel_id": "openai-proposals",
            "title": "OpenAI proposal generation",
            "scope": "external",
            "status": "disabled",
            "destination": "OpenAI API endpoint selected by the SDK",
            "transport": "HTTPS",
            "encryption": "TLS",
            "trigger": "Token-gated action proposal API",
            "data_sent": ["host fact snapshot JSON"],
            "secrets_used": [],
            "operator_action": "Leave disabled unless needed.",
            "risks": [],
        },
        {
            "channel_id": "telegram-notifications",
            "title": "Telegram Bot API notifications",
            "scope": "external",
            "status": "disabled",
            "destination": "https://api.telegram.org",
            "transport": "HTTPS POST sendMessage",
            "encryption": "TLS",
            "trigger": "Notification events",
            "data_sent": ["notification text"],
            "secrets_used": ["Telegram bot token"],
            "operator_action": "Use notify-only delivery.",
            "risks": ["Telegram receives message content."],
        },
        {
            "channel_id": "telegram-webhook-ingress",
            "title": "Telegram webhook ingress",
            "scope": "inbound",
            "status": "disabled",
            "destination": "No inbound Telegram webhook receiver is registered",
            "transport": "HTTPS webhook receiver",
            "encryption": "Disabled.",
            "trigger": "Future operator-approved Telegram webhook intake",
            "data_sent": ["incoming Telegram update payload"],
            "secrets_used": [],
            "operator_action": "Keep disabled.",
            "risks": ["Remote payloads are untrusted."],
        },
        {
            "channel_id": "operator-webhook-ingress",
            "title": "Operator webhook ingress",
            "scope": "inbound",
            "status": "disabled",
            "destination": "No generic inbound webhook receiver is registered",
            "transport": "HTTPS webhook receiver",
            "encryption": "Disabled.",
            "trigger": "Future operator-approved webhook intake",
            "data_sent": ["incoming webhook JSON payload"],
            "secrets_used": [],
            "operator_action": "Keep disabled.",
            "risks": ["Remote payloads are untrusted."],
        },
        {
            "channel_id": "webhook-notifications",
            "title": "HTTPS webhook notifications",
            "scope": "external",
            "status": "disabled",
            "destination": "https://hooks.example.invalid/hostmate",
            "transport": "HTTPS POST JSON",
            "encryption": "TLS",
            "trigger": "Notification events",
            "data_sent": ["notification subject", "notification text"],
            "secrets_used": ["Webhook bearer secret"],
            "operator_action": "Use a public HTTPS endpoint.",
            "risks": ["Webhook provider receives message content."],
        },
        {
            "channel_id": "smtp-notifications",
            "title": "SMTP email notifications",
            "scope": "external",
            "status": "disabled",
            "destination": "smtp.example.invalid:587",
            "transport": "SMTP with STARTTLS",
            "encryption": "STARTTLS",
            "trigger": "Notification events",
            "data_sent": ["email body"],
            "secrets_used": ["SMTP password"],
            "operator_action": "Use STARTTLS or SMTP SSL.",
            "risks": ["Provider receives mail metadata."],
        },
        {
            "channel_id": "apt-repositories",
            "title": "APT repository access",
            "scope": "external",
            "status": "available",
            "destination": "Configured APT repositories on the host",
            "transport": "APT repository protocol",
            "encryption": "Depends on repository URLs.",
            "trigger": "Approved package metadata refresh",
            "data_sent": ["repository paths"],
            "secrets_used": [],
            "operator_action": "Prefer official HTTPS repositories.",
            "risks": ["HTTP repositories expose metadata lookups."],
        },
    ]
    return {
        "headline": "HostMate is currently local-first.",
        "channel_count": len(channels),
        "external_active_count": 0,
        "external_available_count": 1,
        "blocked_count": 0,
        "local_only_count": 2,
        "inbound_count": 2,
        "channels": channels,
    }


def test_candidate_version_from_changelog_reads_top_entry(tmp_path: Path) -> None:
    changelog = tmp_path / "changelog"
    changelog.write_text(
        "hostmate (0.1.0-10) unstable; urgency=medium\n\n"
        " -- HostMate <ops@example.invalid>  Thu, 23 Apr 2026 18:00:00 +0000\n\n"
        "hostmate (0.1.0-9) unstable; urgency=medium\n",
        encoding="utf-8",
    )

    assert MODULE.candidate_version_from_changelog(changelog) == "0.1.0-10"


def test_parse_guest_accepts_name_equals_host() -> None:
    assert MODULE.parse_guest("debian12-base=192.168.251.192") == ("debian12-base", "192.168.251.192")


def test_ssh_target_formats_user_and_host() -> None:
    assert MODULE.ssh_target("10.153.254.126", "codex") == "codex@10.153.254.126"


def test_redact_sensitive_values_removes_sudo_stdin_passwords() -> None:
    payload = {
        "command": "printf '%s\\n' 1234 | sudo -S dpkg -i /tmp/hostmate.deb",
        "nested": [
            {
                "command": "printf '%s\\n' 'secret value' | sudo -S systemctl restart hostmate-web.service",
            }
        ],
    }

    redacted = MODULE.redact_sensitive_values(payload)

    assert "1234" not in str(redacted)
    assert "secret value" not in str(redacted)
    assert redacted["command"] == "printf '%s\\n' [redacted] | sudo -S dpkg -i /tmp/hostmate.deb"
    assert redacted["nested"][0]["command"].startswith("printf '%s\\n' [redacted] | sudo -S")


def test_redact_sensitive_values_removes_validation_tokens() -> None:
    payload = {
        "approval_token": "secret-approval",
        "nested": {
            "request_token": "secret-request",
            "observed_state_token": "secret-state",
            "stdout": (
                '{"approval_token": "secret-approval", "request_token": "secret-request", '
                '"observed_state_token": "secret-state"}'
            ),
            "html": '<input type="hidden" name="request_token" value="secret-html">',
            "header": "X-HostMate-Request-Token: secret-header",
            "query": "approval_token=secret-query&request_token=secret-query-request",
        },
    }

    redacted = MODULE.redact_sensitive_values(payload)
    rendered = str(redacted)

    assert "secret-approval" not in rendered
    assert "secret-request" not in rendered
    assert "secret-state" not in rendered
    assert "secret-html" not in rendered
    assert "secret-header" not in rendered
    assert "secret-query" not in rendered
    assert redacted["approval_token"] == "[redacted]"
    assert redacted["nested"]["request_token"] == "[redacted]"
    assert redacted["nested"]["observed_state_token"] == "[redacted]"
    assert '"approval_token": "[redacted]"' in redacted["nested"]["stdout"]
    assert 'value="[redacted]"' in redacted["nested"]["html"]
    assert redacted["nested"]["header"] == "X-HostMate-Request-Token: [redacted]"
    assert redacted["nested"]["query"] == "approval_token=[redacted]&request_token=[redacted]"


def test_build_source_archive_skips_runtime_noise(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "module.py").write_text("print('ok')\n", encoding="utf-8")
    (repo / ".venv").mkdir()
    (repo / ".venv" / "marker.txt").write_text("skip\n", encoding="utf-8")
    (repo / "__pycache__").mkdir()
    (repo / "__pycache__" / "module.pyc").write_bytes(b"x")
    (repo / ".runtime").mkdir()
    (repo / ".runtime" / "state.json").write_text("{}\n", encoding="utf-8")
    (repo / "pytest-cache-files-demo").mkdir()
    (repo / "pytest-cache-files-demo" / "cache.txt").write_text("skip\n", encoding="utf-8")
    (repo / ".gitignore").write_text("dist/\n", encoding="utf-8")

    archive = tmp_path / "source.tar.gz"
    MODULE.build_source_archive(repo, archive)

    with tarfile.open(archive, "r:gz") as tar:
        names = set(tar.getnames())

    assert "README.md" in names
    assert "src/module.py" in names
    assert ".venv/marker.txt" not in names
    assert "__pycache__/module.pyc" not in names
    assert ".runtime/state.json" not in names
    assert "pytest-cache-files-demo/cache.txt" not in names
    assert ".gitignore" not in names


def test_dependency_audit_lock_pin_normalizer_strips_hashes_and_deduplicates() -> None:
    pins = DEPENDENCY_AUDIT_MODULE.lock_pins_from_text(
        """
        # comment
        demo_pkg==1.2.3 \\
            --hash=sha256:aaa
        demo-pkg==1.2.3 --hash=sha256:bbb
        solo==4.5.6 --hash=sha256:ccc
        """
    )

    assert pins == ["demo_pkg==1.2.3", "solo==4.5.6"]


def test_build_parser_accepts_transport_option() -> None:
    parser = MODULE.build_parser()
    args = parser.parse_args(
        [
            "--transport",
            "ssh-cli",
            "--jump-host",
            "10.153.254.126",
            "--jump-user",
            "codex",
            "--guest",
            "debian12-base=192.168.251.192",
        ]
    )
    assert args.transport == "ssh-cli"


def test_build_parser_accepts_optional_real_host() -> None:
    parser = MODULE.build_parser()
    args = parser.parse_args(
        [
            "--jump-host",
            "10.8.0.10",
            "--jump-user",
            "codex",
            "--guest",
            "debian12-base=192.168.251.192",
            "--real-host",
            "lab-host=10.8.0.10",
        ]
    )
    assert args.real_host == ("lab-host", "10.8.0.10")


def test_build_parser_accepts_lifecycle_guest() -> None:
    parser = MODULE.build_parser()
    args = parser.parse_args(
        [
            "--jump-host",
            "10.8.0.10",
            "--jump-user",
            "codex",
            "--guest",
            "debian12-base=192.168.251.192",
            "--lifecycle-guest",
            "debian12-base",
        ]
    )
    assert args.lifecycle_guest == "debian12-base"


def test_build_parser_accepts_real_host_upgrade_mode() -> None:
    parser = MODULE.build_parser()
    args = parser.parse_args(
        [
            "--jump-host",
            "10.8.0.10",
            "--jump-user",
            "codex",
            "--guest",
            "debian12-base=192.168.251.192",
            "--real-host",
            "lab-host=10.8.0.10",
            "--real-host-upgrade",
            "--real-host-backup-root",
            "/srv/lab/backups",
        ]
    )
    assert args.real_host_upgrade is True
    assert args.real_host_backup_root == "/srv/lab/backups"


def test_validate_adjacent_guidance_payload_accepts_structured_shape() -> None:
    MODULE.validate_adjacent_guidance_payload(
        {
            "headline": "ok",
            "action_required_count": 1,
            "caution_count": 2,
            "protective_count": 0,
            "items": [],
        }
    )


def test_validate_adjacent_proposals_payload_accepts_structured_shape() -> None:
    MODULE.validate_adjacent_proposals_payload(
        {
            "headline": "ok",
            "urgent_count": 1,
            "review_count": 2,
            "watch_count": 0,
            "items": [],
        }
    )


def test_validate_adjacent_proposals_requires_scoped_metadata_when_broad_maintenance_is_blocked() -> None:
    try:
        MODULE.validate_adjacent_proposals_payload(
            {
                "headline": "ok",
                "urgent_count": 1,
                "review_count": 0,
                "watch_count": 0,
                "items": [{"proposal_id": "surface-blocked-maintenance"}],
            }
        )
    except RuntimeError as exc:
        assert "scoped metadata refresh" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_operator_inbox_payload_accepts_structured_shape() -> None:
    MODULE.validate_operator_inbox_payload(
        {
            "headline": "ok",
            "changed_count": 1,
            "blocked_count": 2,
            "review_count": 3,
            "watch_count": 0,
            "changed_now": [],
            "blocked_now": [],
            "review_next": [],
            "watch_items": [],
        }
    )


def test_validate_operator_inbox_requires_scoped_metadata_when_broad_maintenance_is_blocked() -> None:
    try:
        MODULE.validate_operator_inbox_payload(
            {
                "headline": "ok",
                "changed_count": 0,
                "blocked_count": 1,
                "review_count": 0,
                "watch_count": 0,
                "changed_now": [],
                "blocked_now": [{"inbox_id": "surface-blocked-maintenance"}],
                "review_next": [],
                "watch_items": [],
            }
        )
    except RuntimeError as exc:
        assert "scoped metadata refresh" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_host_health_payload_accepts_structured_shape() -> None:
    MODULE.validate_host_health_payload(
        {
            "status": "attention",
            "headline": "Host runtime health needs operator attention before broad maintenance.",
            "load_status": "watch",
            "memory_status": "ok",
            "failed_unit_count": 1,
            "recent_error_count": 2,
            "items": [
                {
                    "health_id": "failed-systemd-units",
                    "severity": "attention",
                    "title": "Failed systemd units need review",
                    "summary": "One or more systemd units are failed in the current snapshot.",
                    "signals": ["broken.service: failed/failed Broken Service"],
                }
            ],
        }
    )


def test_validate_host_health_payload_rejects_unknown_status() -> None:
    try:
        MODULE.validate_host_health_payload(
            {
                "status": "critical",
                "headline": "bad",
                "load_status": "ok",
                "memory_status": "ok",
                "failed_unit_count": 0,
                "recent_error_count": 0,
                "items": [],
            }
        )
    except RuntimeError as exc:
        assert "recognized status" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_maintenance_readiness_payload_accepts_structured_shape() -> None:
    MODULE.validate_maintenance_readiness_payload(
        {
            "status": "blocked",
            "headline": "Broad maintenance is not ready.",
            "execution_mode": "execute",
            "supported_for_execute": True,
            "fact_age_seconds": 1,
            "fact_stale": False,
            "broad_maintenance_blocked": True,
            "scoped_metadata_refresh_available": True,
            "blocker_count": 1,
            "review_count": 0,
            "watch_count": 0,
            "items": [
                {
                    "readiness_id": "surface-policy",
                    "severity": "blocked",
                    "title": "Adjacent host surfaces block broad maintenance",
                    "summary": "blocked",
                    "operator_action": "scope it",
                    "signals": ["VPN"],
                }
            ],
        }
    )


def test_validate_maintenance_readiness_payload_rejects_unknown_item_severity() -> None:
    try:
        MODULE.validate_maintenance_readiness_payload(
            {
                "status": "ready",
                "headline": "bad",
                "execution_mode": "execute",
                "supported_for_execute": True,
                "fact_age_seconds": 1,
                "fact_stale": False,
                "broad_maintenance_blocked": False,
                "scoped_metadata_refresh_available": True,
                "blocker_count": 0,
                "review_count": 0,
                "watch_count": 1,
                "items": [{"readiness_id": "x", "severity": "info", "signals": []}],
            }
        )
    except RuntimeError as exc:
        assert "recognized severity" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_data_flow_payload_accepts_expected_channels() -> None:
    MODULE.validate_data_flow_payload(data_flow_payload())


def test_validate_data_flow_payload_rejects_secret_leak() -> None:
    payload = data_flow_payload()
    channels = payload["channels"]
    assert isinstance(channels, list)
    assert isinstance(channels[0], dict)
    channels[0]["destination"] = "smtp-secret-validation"

    try:
        MODULE.validate_data_flow_payload(payload)
    except RuntimeError as exc:
        assert "leaked a configured secret" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def notification_status_payload() -> dict[str, object]:
    return {
        "enabled_channels": [],
        "policy": {
            "action_executed": True,
            "action_blocked": True,
            "maintenance_completed": True,
            "maintenance_blocked": True,
        },
        "event_policy": [
            {
                "event_type": "action.execute",
                "title": "Action executed",
                "title_i18n": "notifications.eventPolicy.actionExecute",
                "enabled": True,
                "setting": "notification_event_action_executed",
            },
            {
                "event_type": "action.blocked",
                "title": "Action blocked",
                "title_i18n": "notifications.eventPolicy.actionBlocked",
                "enabled": True,
                "setting": "notification_event_action_blocked",
            },
            {
                "event_type": "maintenance.run",
                "title": "Maintenance completed",
                "title_i18n": "notifications.eventPolicy.maintenanceRun",
                "enabled": True,
                "setting": "notification_event_maintenance_completed",
            },
            {
                "event_type": "maintenance.blocked",
                "title": "Maintenance blocked",
                "title_i18n": "notifications.eventPolicy.maintenanceBlocked",
                "enabled": True,
                "setting": "notification_event_maintenance_blocked",
            },
        ],
        "enabled_event_types": ["action.execute", "action.blocked", "maintenance.run", "maintenance.blocked"],
        "disabled_event_types": [],
        "channel_event_policy": [
            {
                "channel": "email",
                "enabled": False,
                "configured_event_types": ["maintenance.run"],
                "effective_event_types": ["maintenance.run"],
            },
            {
                "channel": "telegram",
                "enabled": False,
                "configured_event_types": ["action.blocked"],
                "effective_event_types": ["action.blocked"],
            },
            {
                "channel": "webhook",
                "enabled": False,
                "configured_event_types": ["maintenance.blocked"],
                "effective_event_types": ["maintenance.blocked"],
            },
        ],
        "duplicate_cooldown_seconds": 300,
        "latest": {
            "id": 1,
            "created_at": "2026-04-28T00:00:00+00:00",
            "event_type": "notification.test",
            "actor": "operator",
            "summary": "test",
            "source_event_type": "notification.test",
            "source_action_id": None,
            "channels": [{"channel": "none", "status": "disabled"}],
        },
        "recent": [],
    }


def remote_auth_runtime_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "schema": "hostmate.remote_auth_runtime.v1",
        "invalid_host_status": 400,
        "unauth_root_status": 303,
        "unauth_root_leaked_request_token": False,
        "unauth_diagnostics_status": 401,
        "login_status": 200,
        "actions_status": 200,
        "actions_has_request_token": True,
        "actions_has_csrf_token": True,
        "csrf_missing_status": 403,
        "csrf_success_status": 200,
    }
    payload.update(overrides)
    return payload


def test_validate_notification_status_payload_accepts_event_policy() -> None:
    MODULE.validate_notification_status_payload(notification_status_payload(), context_label="test")


def test_validate_notification_status_payload_requires_event_policy() -> None:
    payload = notification_status_payload()
    payload["event_policy"] = []

    try:
        MODULE.validate_notification_status_payload(payload, context_label="test")
    except RuntimeError as exc:
        assert "missed event types" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_notification_status_payload_requires_channel_event_policy() -> None:
    payload = notification_status_payload()
    payload["channel_event_policy"] = []

    try:
        MODULE.validate_notification_status_payload(payload, context_label="test")
    except RuntimeError as exc:
        assert "missed channels" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_control_plane_boundary_payload_accepts_expected_ids() -> None:
    MODULE.validate_control_plane_boundary_payload(
        {
            "adjacent_guidance": {"items": [{"guidance_id": "external-control-planes"}]},
            "adjacent_proposals": {
                "items": [
                    {
                        "proposal_id": "control-plane-boundary",
                        "signals": ["Detected tools: Cockpit, Portainer"],
                    },
                    {
                        "proposal_id": "control-plane-package-updates",
                        "signals": ["portainer 2.30.0 -> 2.30.1"],
                    },
                ]
            },
            "operator_inbox": {
                "review_next": [
                    {
                        "inbox_id": "control-plane-boundary",
                        "signals": ["Detected tools: Cockpit, Portainer"],
                    },
                    {
                        "inbox_id": "control-plane-package-updates",
                        "signals": ["portainer 2.30.0 -> 2.30.1"],
                    },
                ]
            },
        }
    )


def test_validate_control_plane_boundary_payload_requires_inbox_review() -> None:
    try:
        MODULE.validate_control_plane_boundary_payload(
            {
                "adjacent_guidance": {"items": [{"guidance_id": "external-control-planes"}]},
                "adjacent_proposals": {
                    "items": [
                        {
                            "proposal_id": "control-plane-boundary",
                            "signals": ["Detected tools: Cockpit, Portainer"],
                        },
                        {
                            "proposal_id": "control-plane-package-updates",
                            "signals": ["portainer 2.30.0 -> 2.30.1"],
                        },
                    ]
                },
                "operator_inbox": {"review_next": []},
            }
        )
    except RuntimeError as exc:
        assert "inbox review" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_control_plane_boundary_payload_requires_tool_names() -> None:
    try:
        MODULE.validate_control_plane_boundary_payload(
            {
                "adjacent_guidance": {"items": [{"guidance_id": "external-control-planes"}]},
                "adjacent_proposals": {
                    "items": [
                        {"proposal_id": "control-plane-boundary", "signals": []},
                        {
                            "proposal_id": "control-plane-package-updates",
                            "signals": ["portainer 2.30.0 -> 2.30.1"],
                        },
                    ]
                },
                "operator_inbox": {
                    "review_next": [
                        {"inbox_id": "control-plane-boundary", "signals": []},
                        {
                            "inbox_id": "control-plane-package-updates",
                            "signals": ["portainer 2.30.0 -> 2.30.1"],
                        },
                    ]
                },
            }
        )
    except RuntimeError as exc:
        assert "concrete external tool names" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_control_plane_boundary_payload_requires_tool_package_update_details() -> None:
    try:
        MODULE.validate_control_plane_boundary_payload(
            {
                "adjacent_guidance": {"items": [{"guidance_id": "external-control-planes"}]},
                "adjacent_proposals": {
                    "items": [
                        {
                            "proposal_id": "control-plane-boundary",
                            "signals": ["Detected tools: Cockpit, Portainer"],
                        },
                        {"proposal_id": "control-plane-package-updates", "signals": []},
                    ]
                },
                "operator_inbox": {
                    "review_next": [
                        {
                            "inbox_id": "control-plane-boundary",
                            "signals": ["Detected tools: Cockpit, Portainer"],
                        },
                        {"inbox_id": "control-plane-package-updates", "signals": []},
                    ]
                },
            }
        )
    except RuntimeError as exc:
        assert "external tool package update details" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_access_critical_package_payload_accepts_expected_shape() -> None:
    MODULE.validate_access_critical_package_payload(
        {
            "adjacent_proposals": {
                "items": [
                    {
                        "proposal_id": "access-critical-package-updates",
                        "signals": [
                            "openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8 needs manual review before package maintenance. (remote-access)"
                        ],
                    }
                ]
            },
            "operator_inbox": {
                "review_next": [
                    {
                        "inbox_id": "access-critical-package-updates",
                        "signals": [
                            "openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8 needs manual review before package maintenance. (remote-access)"
                        ],
                    }
                ]
            },
            "maintenance_decision": {
                "manual_review_count": 1,
                "access_critical_count": 1,
            },
        }
    )


def test_validate_access_critical_package_payload_requires_access_impact() -> None:
    try:
        MODULE.validate_access_critical_package_payload(
            {
                "adjacent_proposals": {
                    "items": [
                        {
                            "proposal_id": "access-critical-package-updates",
                            "signals": ["openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8"],
                        }
                    ]
                },
                "operator_inbox": {
                    "review_next": [
                        {
                            "inbox_id": "access-critical-package-updates",
                            "signals": ["openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8"],
                        }
                    ]
                },
                "maintenance_decision": {
                    "manual_review_count": 1,
                    "access_critical_count": 1,
                },
            }
        )
    except RuntimeError as exc:
        assert "access impact details" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_edge_surface_payload_accepts_expected_shape() -> None:
    MODULE.validate_edge_surface_payload(
        {
            "adjacent_guidance": {
                "items": [
                    {"guidance_id": "apache-configured-inactive", "rationale": ["Configured resources: 000-default.conf"]},
                    {"guidance_id": "caddy-configured-inactive", "rationale": ["Configured resources: Caddyfile"]},
                ]
            },
            "adjacent_proposals": {
                "items": [
                    {
                        "proposal_id": "package-decision-blocked-maintenance",
                        "signals": ["caddy 2.8.4 -> 2.8.5", "apache2-bin 2.4.58 -> 2.4.59"],
                    },
                    {
                        "proposal_id": "adjacent-stack-updates",
                        "signals": ["caddy 2.8.4 -> 2.8.5", "apache2-bin 2.4.58 -> 2.4.59"],
                    },
                    {
                        "proposal_id": "edge-surface-review",
                        "signals": ["Caddy is configured but not currently active"],
                    },
                ]
            },
            "operator_inbox": {
                "blocked_now": [
                    {
                        "inbox_id": "package-decision-blocked-maintenance",
                        "signals": ["caddy 2.8.4 -> 2.8.5", "apache2-bin 2.4.58 -> 2.4.59"],
                    }
                ],
                "review_next": [
                    {
                        "inbox_id": "adjacent-stack-updates",
                        "signals": ["caddy 2.8.4 -> 2.8.5", "apache2-bin 2.4.58 -> 2.4.59"],
                    },
                    {
                        "inbox_id": "edge-surface-review",
                        "signals": ["Configured resources: Caddyfile"],
                    },
                ],
            },
            "maintenance_decision": {
                "manual_review_count": 2,
                "adjacent_sensitive_count": 2,
            },
        }
    )


def test_validate_edge_surface_payload_requires_guidance() -> None:
    try:
        MODULE.validate_edge_surface_payload(
            {
                "adjacent_guidance": {"items": [{"guidance_id": "apache-configured-inactive"}]},
                "adjacent_proposals": {
                    "items": [
                        {"proposal_id": "package-decision-blocked-maintenance", "signals": ["caddy 2.8.4 -> 2.8.5"]},
                        {"proposal_id": "adjacent-stack-updates", "signals": ["caddy 2.8.4 -> 2.8.5"]},
                        {"proposal_id": "edge-surface-review", "signals": ["Caddyfile"]},
                    ]
                },
                "operator_inbox": {
                    "blocked_now": [{"inbox_id": "package-decision-blocked-maintenance", "signals": []}],
                    "review_next": [
                        {"inbox_id": "adjacent-stack-updates", "signals": []},
                        {"inbox_id": "edge-surface-review", "signals": ["Caddyfile"]},
                    ],
                },
                "maintenance_decision": {"manual_review_count": 2, "adjacent_sensitive_count": 2},
            }
        )
    except RuntimeError as exc:
        assert "inactive Apache and Caddy guidance" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_remote_access_payload_accepts_expected_shape() -> None:
    MODULE.validate_remote_access_payload(
        {
            "adjacent_guidance": {
                "items": [
                    {
                        "guidance_id": "remote-access-active",
                        "rationale": ["Active units: ssh.service"],
                    }
                ]
            },
            "adjacent_proposals": {
                "items": [
                    {
                        "proposal_id": "access-critical-package-updates",
                        "signals": [
                            "openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8 (remote-access)"
                        ],
                    }
                ]
            },
            "operator_inbox": {
                "review_next": [
                    {
                        "inbox_id": "access-critical-package-updates",
                        "signals": [
                            "openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8 (remote-access)"
                        ],
                    }
                ],
                "watch_items": [
                    {
                        "inbox_id": "protective-boundaries",
                        "signals": ["Remote access services are active"],
                    }
                ]
            },
            "maintenance_decision": {
                "manual_review_count": 1,
                "access_critical_count": 1,
            },
        }
    )


def test_validate_remote_access_payload_requires_active_ssh_detail() -> None:
    try:
        MODULE.validate_remote_access_payload(
            {
                "adjacent_guidance": {"items": [{"guidance_id": "remote-access-active", "rationale": []}]},
                "adjacent_proposals": {"items": [{"proposal_id": "access-critical-package-updates", "signals": []}]},
                "operator_inbox": {
                    "review_next": [{"inbox_id": "access-critical-package-updates", "signals": []}],
                    "watch_items": [{"inbox_id": "protective-boundaries", "signals": []}],
                },
                "maintenance_decision": {"manual_review_count": 1, "access_critical_count": 1},
            }
        )
    except RuntimeError as exc:
        assert "active SSH service detail" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_remote_access_payload_rejects_adjacent_stack_duplicate() -> None:
    try:
        MODULE.validate_remote_access_payload(
            {
                "adjacent_guidance": {
                    "items": [{"guidance_id": "remote-access-active", "rationale": ["Active units: ssh.service"]}]
                },
                "adjacent_proposals": {
                    "items": [
                        {
                            "proposal_id": "access-critical-package-updates",
                            "signals": [
                                "openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8 (remote-access)"
                            ],
                        },
                        {"proposal_id": "adjacent-stack-updates", "signals": []},
                    ]
                },
                "operator_inbox": {
                    "review_next": [
                        {
                            "inbox_id": "access-critical-package-updates",
                            "signals": [
                                "openssh-server 1:9.6p1-3ubuntu13.7 -> 1:9.6p1-3ubuntu13.8 (remote-access)"
                            ],
                        }
                    ],
                    "watch_items": [{"inbox_id": "protective-boundaries", "signals": []}],
                },
                "maintenance_decision": {"manual_review_count": 1, "access_critical_count": 1},
            }
        )
    except RuntimeError as exc:
        assert "duplicated SSH package updates" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_packaged_control_plane_validation_command_uses_installed_venv() -> None:
    command = MODULE.packaged_control_plane_validation_command()
    assert command.startswith("/opt/hostmate/venv/bin/python - <<'PY'")
    assert "external_control_planes" in command
    assert "portainer 2.30.0 -> 2.30.1" in command
    assert "control-plane-boundary" not in command


def test_packaged_access_critical_validation_command_uses_installed_venv() -> None:
    command = MODULE.packaged_access_critical_validation_command()
    assert command.startswith("/opt/hostmate/venv/bin/python - <<'PY'")
    assert "openssh-server" in command
    assert "access-critical-package-updates" not in command


def test_packaged_edge_surface_validation_command_uses_installed_venv() -> None:
    command = MODULE.packaged_edge_surface_validation_command()
    assert command.startswith("/opt/hostmate/venv/bin/python - <<'PY'")
    assert "caddy" in command
    assert "apache2-bin" in command
    assert "caddy-configured-inactive" not in command
    assert "edge-surface-review" not in command


def test_packaged_remote_access_validation_command_uses_installed_venv() -> None:
    command = MODULE.packaged_remote_access_validation_command()
    assert command.startswith("/opt/hostmate/venv/bin/python - <<'PY'")
    assert "remote_access" in command
    assert "ssh.service" in command
    assert "openssh-server" in command
    assert "remote-access-active" not in command
    assert "access-critical-package-updates" not in command


def test_validate_remote_auth_runtime_payload_accepts_auth_and_csrf_shape() -> None:
    MODULE.validate_remote_auth_runtime_payload(remote_auth_runtime_payload())


def test_validate_remote_auth_runtime_payload_rejects_status_failures() -> None:
    try:
        MODULE.validate_remote_auth_runtime_payload(remote_auth_runtime_payload(csrf_success_status=403))
    except RuntimeError as exc:
        assert "unexpected statuses" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_remote_auth_runtime_payload_rejects_public_token_leak() -> None:
    try:
        MODULE.validate_remote_auth_runtime_payload(remote_auth_runtime_payload(unauth_root_leaked_request_token=True))
    except RuntimeError as exc:
        assert "unauthenticated root response" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_packaged_remote_auth_runtime_validation_command_exercises_auth_required_surface() -> None:
    command = MODULE.packaged_remote_auth_runtime_validation_command()
    assert command.startswith("/opt/hostmate/venv/bin/python - <<'PY'")
    assert "--auth-required" in command
    assert "--trusted-host" in command
    assert "--forwarded-allow-ips" in command
    assert "hostmate.remote_auth_runtime.v1" in command
    assert "hostmate.example.invalid" in command
    assert "attacker.example.invalid" in command
    assert "HOSTMATE_CONFIG_PATH" in command
    assert "/usr/bin/hostmate-auth" in command
    assert "set-password" in command
    assert "--password-stdin" in command
    assert "X-HostMate-Request-Token" in command
    assert "X-HostMate-CSRF-Token" in command
    assert "csrf_missing_status" in command
    assert "csrf_success_status" in command
    assert "unauth_root_leaked_request_token" in command


def test_packaged_notification_runtime_validation_command_checks_webhook_redirects() -> None:
    command = MODULE.packaged_notification_runtime_validation_command()
    assert command.startswith("/opt/hostmate/venv/bin/python - <<'PY'")
    assert "_NoWebhookRedirectHandler" in command
    assert "webhook_redirects" in command
    assert "validate_webhook_runtime_destination" in command
    assert "webhook_dns_private_blocked" in command
    assert "send_webhook_message" in command
    assert "webhook_direct_validated_address" in command
    assert "disabled" in command


def test_validate_update_review_payload_accepts_structured_shape() -> None:
    MODULE.validate_update_review_payload(
        {
            "headline": "ok",
            "pending_updates": 2,
            "detailed_count": 2,
            "adjacent_sensitive_count": 1,
            "ordinary_count": 1,
            "detail_gap": False,
            "items": [],
        }
    )


def test_validate_maintenance_decision_payload_accepts_structured_shape() -> None:
    MODULE.validate_maintenance_decision_payload(
        {
            "headline": "ok",
            "pending_updates": 2,
            "maintenance_candidate_count": 1,
            "manual_review_count": 1,
            "access_critical_count": 1,
            "adjacent_sensitive_count": 1,
            "detail_gap": False,
            "broad_maintenance_blocked": True,
            "notes": [],
            "items": [
                {
                    "package": "openvpn",
                    "decision": "manual-review",
                    "priority": "high",
                    "summary": "openvpn needs review",
                    "rationale": ["Touches detected adjacent surfaces: vpn."],
                },
                {
                    "package": "ubuntu-pro-client",
                    "decision": "maintenance-window-candidate",
                    "priority": "normal",
                    "summary": "ordinary candidate",
                    "rationale": [],
                },
            ],
        }
    )


def test_validate_maintenance_decision_payload_rejects_unknown_decision() -> None:
    try:
        MODULE.validate_maintenance_decision_payload(
            {
                "headline": "bad",
                "pending_updates": 1,
                "maintenance_candidate_count": 0,
                "manual_review_count": 1,
                "access_critical_count": 0,
                "adjacent_sensitive_count": 0,
                "detail_gap": False,
                "broad_maintenance_blocked": True,
                "notes": [],
                "items": [{"decision": "safe", "rationale": []}],
            }
        )
    except RuntimeError as exc:
        assert "unknown decision" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_maintenance_decision_payload_requires_block_when_manual_review_exists() -> None:
    try:
        MODULE.validate_maintenance_decision_payload(
            {
                "headline": "bad",
                "pending_updates": 1,
                "maintenance_candidate_count": 0,
                "manual_review_count": 1,
                "access_critical_count": 1,
                "adjacent_sensitive_count": 0,
                "detail_gap": False,
                "broad_maintenance_blocked": False,
                "notes": [],
                "items": [{"decision": "manual-review", "rationale": []}],
            }
        )
    except RuntimeError as exc:
        assert "package blockers" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_package_awareness_payload_allows_empty_apt_history() -> None:
    result = MODULE.validate_package_awareness_payload(
        {
            "latest_change_entry": {"source": "dpkg-log", "summary": "upgrade hostmate"},
            "latest_history_entry": None,
        },
        context_label="test",
    )

    assert result == {"latest_history_status": "not-observed"}


def test_validate_package_awareness_payload_rejects_malformed_apt_history() -> None:
    try:
        MODULE.validate_package_awareness_payload(
            {
                "latest_change_entry": {"source": "dpkg-log", "summary": "upgrade hostmate"},
                "latest_history_entry": {"actions": ["Install: hostmate"]},
            },
            context_label="test",
        )
    except RuntimeError as exc:
        assert "unusable latest_history_entry" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_packaged_web_payload_requires_inbox_package_decision_blocker() -> None:
    payload = {
        "root_has_operator_inbox": True,
        "root_has_surface_snapshot": True,
        "root_cache_control": "no-store",
        "root_security_headers": {
            "content_security_policy": "default-src 'self'; frame-ancestors 'none'; form-action 'self'",
            "referrer_policy": "no-referrer",
            "x_content_type_options": "nosniff",
            "x_frame_options": "DENY",
        },
        "health": {"ok": True},
        "onboarding": {"status": "skipped"},
        "adjacent_guidance": {
            "headline": "ok",
            "action_required_count": 0,
            "caution_count": 0,
            "protective_count": 0,
            "items": [],
        },
        "adjacent_proposals": {
            "headline": "ok",
            "urgent_count": 0,
            "review_count": 0,
            "watch_count": 0,
            "items": [],
        },
        "operator_inbox": {
            "headline": "ok",
            "changed_count": 0,
            "blocked_count": 0,
            "review_count": 0,
            "watch_count": 0,
            "changed_now": [],
            "blocked_now": [],
            "review_next": [],
            "watch_items": [],
        },
        "host_health": {
            "status": "ok",
            "headline": "Host runtime health is quiet in the current snapshot.",
            "load_status": "ok",
            "memory_status": "ok",
            "failed_unit_count": 0,
            "recent_error_count": 0,
            "items": [],
        },
        "update_review": {
            "headline": "ok",
            "pending_updates": 1,
            "detailed_count": 1,
            "adjacent_sensitive_count": 0,
            "ordinary_count": 0,
            "detail_gap": False,
            "items": [],
        },
        "maintenance_decision": {
            "headline": "ok",
            "pending_updates": 1,
            "maintenance_candidate_count": 0,
            "manual_review_count": 1,
            "access_critical_count": 1,
            "adjacent_sensitive_count": 0,
            "detail_gap": False,
            "broad_maintenance_blocked": True,
            "notes": [],
            "items": [{"decision": "manual-review", "rationale": []}],
        },
        "maintenance_readiness": {
            "status": "blocked",
            "headline": "Broad maintenance is not ready; resolve or explicitly scope the blockers first.",
            "execution_mode": "execute",
            "supported_for_execute": True,
            "fact_age_seconds": 1,
            "fact_stale": False,
            "broad_maintenance_blocked": True,
            "scoped_metadata_refresh_available": True,
            "blocker_count": 1,
            "review_count": 0,
            "watch_count": 0,
            "items": [
                {
                    "readiness_id": "package-decisions",
                    "severity": "blocked",
                    "title": "Package decisions block broad maintenance",
                    "summary": "blocked",
                    "operator_action": "review",
                    "signals": ["Manual-review package updates: 1"],
                }
            ],
        },
        "scoped_action_preview": {
            "action_id": "refresh_package_metadata",
            "planned_commands": [{"command": ["apt-get", "update"]}],
            "execution_blocked_reasons": [],
        },
        "scoped_action_preview_cache_control": "no-store",
        "action_preview_without_token": {"status": 403},
        "action_propose_without_token": {"status": 403},
        "maintenance_report": {
            "latest_outcome": None,
            "latest_blocked": None,
            "latest_checkpoint": None,
        },
        "maintenance_report_cache_control": "no-store",
        "maintenance_report_without_token": {"status": 403},
        "scoped_metadata_refresh": {
            "status": "not-run",
            "headline": "ok",
            "command_results": [],
            "broad_maintenance_blocked": False,
            "blocked_broad_actions": [],
            "notes": [],
        },
        "audit_health": {
            "status": "ok",
            "headline": "ok",
            "db_size_bytes": 1,
            "wal_size_bytes": 0,
            "shm_size_bytes": 0,
            "total_storage_bytes": 1,
            "entry_count": 0,
            "rejected_attempt_rows": 0,
            "rejected_attempt_total": 0,
            "db_path": "/var/lib/hostmate/audit.sqlite3",
            "event_type_counts": [],
            "notes": [],
        },
        "audit_trail": {
            "headline": "ok",
            "total_returned": 0,
            "action_execute_count": 0,
            "action_blocked_count": 0,
            "action_rejected_count": 0,
            "repeated_attempt_count": 0,
            "items": [],
        },
        "raw_audit_without_token": {"status": 403},
        "raw_facts_without_token": {"status": 403},
        "config_file_mode": "0o600",
        "runtime_permissions": {
            "/etc/hostmate": "0o770",
            "/var/lib/hostmate": "0o750",
            "/var/log/hostmate": "0o750",
            "/etc/hostmate/config.yaml": "0o600",
            "/var/lib/hostmate/audit.sqlite3": "0o660",
            "/var/lib/hostmate/audit.sqlite3-wal": "missing",
            "/var/lib/hostmate/audit.sqlite3-shm": "missing",
        },
        "data_flow": data_flow_payload(),
        "package_awareness": {
            "latest_change_entry": {"source": "dpkg-log", "summary": "upgrade hostmate"},
            "latest_history_entry": {"commandline": "apt-get install hostmate"},
        },
    }
    try:
        MODULE.validate_packaged_web_payload(payload, context_label="test")
    except RuntimeError as exc:
        assert "package-decision broad maintenance blocker" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_scoped_action_preview_payload_accepts_metadata_refresh_shape() -> None:
    MODULE.validate_scoped_action_preview_payload(
        {
            "action_id": "refresh_package_metadata",
            "planned_commands": [
                {
                    "command": ["apt-get", "update"],
                    "timeout": 600,
                    "summary": "Refresh APT package metadata without installing, removing, or upgrading packages.",
                }
            ],
            "execution_blocked_reasons": [],
        }
    )


def test_validate_runtime_permissions_payload_rejects_world_readable_audit() -> None:
    try:
        MODULE.validate_runtime_permissions_payload(
            {
                "/etc/hostmate": "0o770",
                "/var/lib/hostmate": "0o750",
                "/var/log/hostmate": "0o750",
                "/etc/hostmate/config.yaml": "0o600",
                "/var/lib/hostmate/audit.sqlite3": "0o664",
                "/var/lib/hostmate/audit.sqlite3-wal": "missing",
                "/var/lib/hostmate/audit.sqlite3-shm": "missing",
            },
            context_label="test",
            require_config=True,
        )
    except RuntimeError as exc:
        assert "audit database mode" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_packaged_web_payload_requires_non_loopback_onboarding_rejection() -> None:
    payload = {
        "onboarding": {"status": 200},
        "config_file_mode": "0o600",
        "onboarding_bind_host_rejection": {"status": 200},
    }

    try:
        MODULE.validate_packaged_web_payload(payload, context_label="test")
    except RuntimeError as exc:
        assert "non-loopback bind_host" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_scoped_metadata_refresh_report_payload_accepts_structured_shape() -> None:
    MODULE.validate_scoped_metadata_refresh_report_payload(
        {
            "status": "completed",
            "headline": "Latest HostMate metadata refresh completed without package installation.",
            "command_results": [
                {
                    "command": ["apt-get", "update"],
                    "ok": True,
                    "returncode": 0,
                    "duration_ms": 12,
                }
            ],
            "broad_maintenance_blocked": True,
            "blocked_broad_actions": ["Security-first maintenance"],
            "notes": ["Scoped metadata refresh runs apt-get update only."],
        }
    )


def test_validate_scoped_metadata_refresh_report_rejects_non_scoped_command() -> None:
    try:
        MODULE.validate_scoped_metadata_refresh_report_payload(
            {
                "status": "completed",
                "headline": "bad",
                "command_results": [{"command": ["apt-get", "upgrade", "-y"]}],
                "broad_maintenance_blocked": False,
                "blocked_broad_actions": [],
                "notes": [],
            }
        )
    except RuntimeError as exc:
        assert "non-scoped command" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_audit_trail_payload_accepts_structured_shape() -> None:
    MODULE.validate_audit_trail_payload(
        {
            "headline": "ok",
            "total_returned": 1,
            "action_execute_count": 0,
            "action_blocked_count": 0,
            "action_rejected_count": 2,
            "repeated_attempt_count": 1,
            "items": [
                {
                    "event_type": "action.rejected",
                    "severity": "warning",
                    "payload_summary": ["error: Approval token rejected."],
                }
            ],
        }
    )


def test_validate_audit_trail_payload_requires_known_severity() -> None:
    try:
        MODULE.validate_audit_trail_payload(
            {
                "headline": "bad",
                "total_returned": 1,
                "action_execute_count": 0,
                "action_blocked_count": 0,
                "action_rejected_count": 1,
                "repeated_attempt_count": 0,
                "items": [{"event_type": "action.rejected", "severity": "critical", "payload_summary": []}],
            }
        )
    except RuntimeError as exc:
        assert "recognized severity" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_parse_installed_package_probe_accepts_installed_version() -> None:
    assert MODULE.parse_installed_package_probe({"returncode": 0, "stdout": "0.1.0-16\n", "stderr": ""}) == {
        "status": "installed",
        "version": "0.1.0-16",
    }


def test_parse_installed_package_probe_accepts_status_abbrev() -> None:
    assert MODULE.parse_installed_package_probe({"returncode": 0, "stdout": "ii  0.1.0-61\n", "stderr": ""}) == {
        "status": "installed",
        "version": "0.1.0-61",
        "status_abbrev": "ii",
    }


def test_parse_installed_package_probe_marks_config_files_as_missing() -> None:
    assert MODULE.parse_installed_package_probe({"returncode": 0, "stdout": "rc  0.1.0-61\n", "stderr": ""}) == {
        "status": "missing",
        "version": "0.1.0-61",
        "status_abbrev": "rc",
    }


def test_parse_installed_package_probe_marks_missing_package() -> None:
    assert MODULE.parse_installed_package_probe(
        {"returncode": 1, "stdout": "", "stderr": "no packages found matching hostmate"}
    ) == {
        "status": "missing",
        "version": None,
        "stderr": "no packages found matching hostmate",
    }


def test_parse_service_active_probe_marks_active_state() -> None:
    assert MODULE.parse_service_active_probe({"returncode": 0, "stdout": "active\n", "stderr": ""}) == {
        "active": True,
        "state": "active",
    }


def test_parse_service_active_probe_marks_inactive_state() -> None:
    assert MODULE.parse_service_active_probe({"returncode": 3, "stdout": "inactive\n", "stderr": ""}) == {
        "active": False,
        "state": "inactive",
    }


def test_lifecycle_unit_state_probe_command_checks_expected_units() -> None:
    command = MODULE.lifecycle_unit_state_probe_command()

    assert "hostmate-web.service" in command
    assert "hostmate-exec.socket" in command
    assert "hostmate-maintenance.timer" in command
    assert "systemctl is-enabled" in command
    assert "systemctl is-active" in command


def test_parse_lifecycle_unit_states_reads_enabled_and_active_columns() -> None:
    states = MODULE.parse_lifecycle_unit_states(
        {
            "stdout": (
                "hostmate-web.service\tdisabled\tinactive\n"
                "hostmate-exec.socket\tenabled\tactive\n"
                "hostmate-maintenance.timer\tdisabled\tinactive\n"
            )
        }
    )

    assert states["hostmate-web.service"] == {"enabled": "disabled", "active": "inactive"}
    assert states["hostmate-exec.socket"] == {"enabled": "enabled", "active": "active"}


def test_validate_reboot_lifecycle_state_requires_exec_socket_active() -> None:
    MODULE.validate_reboot_lifecycle_state(
        {
            "hostmate-web.service": {"enabled": "disabled", "active": "inactive"},
            "hostmate-exec.socket": {"enabled": "enabled", "active": "active"},
            "hostmate-maintenance.timer": {"enabled": "disabled", "active": "inactive"},
        }
    )
    try:
        MODULE.validate_reboot_lifecycle_state(
            {
                "hostmate-web.service": {"enabled": "disabled", "active": "inactive"},
                "hostmate-exec.socket": {"enabled": "enabled", "active": "inactive"},
                "hostmate-maintenance.timer": {"enabled": "disabled", "active": "inactive"},
            }
        )
    except RuntimeError as exc:
        assert "hostmate-exec.socket" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_post_remove_state_requires_missing_package_inactive_units_and_removed_runtime() -> None:
    MODULE.validate_post_remove_state(
        package_probe={"returncode": 1, "stdout": "", "stderr": "no packages found matching hostmate"},
        unit_states={
            "hostmate-web.service": {"enabled": "not-found", "active": "inactive"},
            "hostmate-exec.socket": {"enabled": "not-found", "active": "inactive"},
            "hostmate-maintenance.timer": {"enabled": "not-found", "active": "inactive"},
        },
        runtime_probe={"returncode": 0, "stdout": "", "stderr": ""},
    )
    try:
        MODULE.validate_post_remove_state(
            package_probe={"returncode": 0, "stdout": "0.1.0-60\n", "stderr": ""},
            unit_states={},
            runtime_probe={"returncode": 0, "stdout": "", "stderr": ""},
        )
    except RuntimeError as exc:
        assert "still installed" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_real_host_backup_command_targets_hostmate_specific_bundle() -> None:
    command = MODULE.real_host_backup_command(backup_root="/srv/lab/backups", owner="codex")
    assert "/srv/lab/backups/${ts}-hostmate-real-host-upgrade" in command
    assert "hostmate-runtime.tar.gz" in command
    assert "chown -R codex:codex" in command


def test_packaged_audit_export_validation_command_checks_manifest_and_hash() -> None:
    command = MODULE.packaged_audit_export_validation_command("sudo")
    assert "hostmate-audit-export" in command
    assert "--limit 1" in command
    assert "hostmate-audit-jsonl-v1" in command
    assert "sha256" in command


def test_packaged_support_bundle_validation_command_checks_redaction_and_archive() -> None:
    command = MODULE.packaged_support_bundle_validation_command("sudo")
    assert "hostmate-support-bundle" in command
    assert "--audit-limit 5" in command
    assert "hostmate-support-bundle-v1" in command
    assert "hostmate-audit-redacted-jsonl-v1" in command
    assert "hostmate-doctor-redacted-json-v1" in command
    assert "support-secret-token" in command
    assert "archive sha256 mismatch" in command
    assert "doctor sha256 mismatch" in command


def _doctor_payload_with_required_pass(*, status: str = "pass", extra_checks=None):
    checks = [
        {"check_id": "package.installed", "status": "pass"},
        {"check_id": "settings.bind-host", "status": "pass"},
        {"check_id": "systemd.exec-socket", "status": "pass"},
        {"check_id": "systemd.web-service", "status": "pass"},
        {"check_id": "path.config", "status": "pass"},
        {"check_id": "path.etc-dir", "status": "pass"},
        {"check_id": "path.data-dir", "status": "pass"},
        {"check_id": "path.log-dir", "status": "pass"},
        {"check_id": "path.audit-db", "status": "pass"},
        {"check_id": "web.listener-exposure", "status": "pass"},
        {"check_id": "web.health", "status": "pass"},
    ]
    if extra_checks:
        checks.extend(extra_checks)
    return {
        "schema": "hostmate.doctor.v1",
        "status": status,
        "failed_count": 0,
        "checks": checks,
    }


def test_validate_doctor_payload_accepts_all_pass() -> None:
    MODULE.validate_doctor_payload(_doctor_payload_with_required_pass())


def test_validate_doctor_payload_accepts_auth_posture_review_in_insecure_local_mode() -> None:
    MODULE.validate_doctor_payload(
        _doctor_payload_with_required_pass(
            status="review",
            extra_checks=[{"check_id": "web.auth-posture", "status": "review"}],
        )
    )


def test_validate_doctor_payload_rejects_unexpected_review() -> None:
    try:
        MODULE.validate_doctor_payload(
            _doctor_payload_with_required_pass(
                status="review",
                extra_checks=[{"check_id": "systemd.maintenance-timer", "status": "review"}],
            )
        )
    except RuntimeError as exc:
        assert "unexpected reviews" in str(exc)
        assert "systemd.maintenance-timer" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_doctor_payload_rejects_missing_required_check() -> None:
    try:
        MODULE.validate_doctor_payload(
            {"schema": "hostmate.doctor.v1", "status": "review", "failed_count": 0, "checks": []}
        )
    except RuntimeError as exc:
        assert "did not return checks" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_validate_doctor_payload_rejects_failed_count() -> None:
    payload = _doctor_payload_with_required_pass()
    payload["failed_count"] = 1
    try:
        MODULE.validate_doctor_payload(payload)
    except RuntimeError as exc:
        assert "reported failed checks" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_packaged_doctor_validation_command_uses_sudo_entrypoint() -> None:
    assert MODULE.packaged_doctor_validation_command("sudo") == "sudo /usr/bin/hostmate-doctor"


def test_installed_runtime_validation_restores_inactive_web_service(monkeypatch) -> None:
    class FakeChannel:
        def __init__(self, returncode: int) -> None:
            self._returncode = returncode

        def recv_exit_status(self) -> int:
            return self._returncode

    class FakeStream:
        def __init__(self, returncode: int, text: str = "") -> None:
            self.channel = FakeChannel(returncode)
            self._text = text

        def read(self) -> bytes:
            return self._text.encode()

    class FakeClient:
        def __init__(self) -> None:
            self.commands: list[str] = []

        def exec_command(self, command: str, timeout: int = 1800):
            self.commands.append(command)
            if command == MODULE.service_active_probe_command("hostmate-web.service"):
                return None, FakeStream(3, "inactive\n"), FakeStream(0, "")
            if command in {"WEB_CHECK", "CONTROL_CHECK", "ACCESS_CHECK", "EDGE_CHECK", "REMOTE_CHECK"}:
                return None, FakeStream(0, "{}\n"), FakeStream(0, "")
            if command == "REMOTE_AUTH_RUNTIME_CHECK":
                return None, FakeStream(0, json.dumps(remote_auth_runtime_payload()) + "\n"), FakeStream(0, "")
            if command == "RUNTIME_PERMISSION_CHECK":
                payload = (
                    '{"/etc/hostmate":"0o770","/var/lib/hostmate":"0o750",'
                    '"/var/log/hostmate":"0o750","/etc/hostmate/config.yaml":"0o600",'
                    '"/var/lib/hostmate/audit.sqlite3":"0o660",'
                    '"/var/lib/hostmate/audit.sqlite3-wal":"missing",'
                    '"/var/lib/hostmate/audit.sqlite3-shm":"missing"}\n'
                )
                return None, FakeStream(0, payload), FakeStream(0, "")
            if command == "NOTIFICATION_RUNTIME_CHECK":
                return None, FakeStream(0, '{"status":"ok","webhook_redirects":"disabled","webhook_dns_private_blocked":true,"webhook_direct_validated_address":true}\n'), FakeStream(0, "")
            if command == "AUDIT_EXPORT_CHECK":
                payload = (
                    '{"format":"hostmate-audit-jsonl-v1","entry_count":0,'
                    '"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",'
                    '"jsonl_path":"/tmp/a.jsonl","manifest_path":"/tmp/a.manifest.json"}\n'
                )
                return None, FakeStream(0, payload), FakeStream(0, "")
            if command == "SUPPORT_BUNDLE_CHECK":
                payload = (
                    '{"format":"hostmate-support-bundle-v1",'
                    '"bundle_dir":"/tmp/support/20260426T000000Z-hostmate-support-bundle",'
                    '"manifest_path":"/tmp/support/20260426T000000Z-hostmate-support-bundle/manifest.json",'
                    '"audit":{"format":"hostmate-audit-redacted-jsonl-v1",'
                    '"sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},'
                    '"doctor":{"format":"hostmate-doctor-redacted-json-v1",'
                    '"path":"/tmp/support/20260426T000000Z-hostmate-support-bundle/diagnostics/doctor.redacted.json",'
                    '"sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},'
                    '"archive":{"path":"/tmp/support/20260426T000000Z-hostmate-support-bundle.tar.gz",'
                    '"sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}\n'
                )
                return None, FakeStream(0, payload), FakeStream(0, "")
            if command == "DOCTOR_CHECK":
                payload = (
                    '{"schema":"hostmate.doctor.v1","status":"pass","failed_count":0,'
                    '"checks":['
                    '{"check_id":"package.installed","status":"pass"},'
                    '{"check_id":"settings.bind-host","status":"pass"},'
                    '{"check_id":"systemd.exec-socket","status":"pass"},'
                    '{"check_id":"systemd.web-service","status":"pass"},'
                    '{"check_id":"path.config","status":"pass"},'
                    '{"check_id":"path.etc-dir","status":"pass"},'
                    '{"check_id":"path.data-dir","status":"pass"},'
                    '{"check_id":"path.log-dir","status":"pass"},'
                    '{"check_id":"path.audit-db","status":"pass"},'
                    '{"check_id":"web.listener-exposure","status":"pass"},'
                    '{"check_id":"web.health","status":"pass"}]}\n'
                )
                return None, FakeStream(0, payload), FakeStream(0, "")
            return None, FakeStream(0, ""), FakeStream(0, "")

    monkeypatch.setattr(MODULE, "packaged_http_validation_command", lambda allow_onboarding=True: "WEB_CHECK")
    monkeypatch.setattr(MODULE, "packaged_runtime_permissions_command", lambda sudo_prefix="sudo": "RUNTIME_PERMISSION_CHECK")
    monkeypatch.setattr(MODULE, "packaged_notification_runtime_validation_command", lambda: "NOTIFICATION_RUNTIME_CHECK")
    monkeypatch.setattr(MODULE, "packaged_control_plane_validation_command", lambda: "CONTROL_CHECK")
    monkeypatch.setattr(MODULE, "packaged_access_critical_validation_command", lambda: "ACCESS_CHECK")
    monkeypatch.setattr(MODULE, "packaged_edge_surface_validation_command", lambda: "EDGE_CHECK")
    monkeypatch.setattr(MODULE, "packaged_remote_access_validation_command", lambda: "REMOTE_CHECK")
    monkeypatch.setattr(MODULE, "packaged_remote_auth_runtime_validation_command", lambda: "REMOTE_AUTH_RUNTIME_CHECK")
    monkeypatch.setattr(MODULE, "packaged_audit_export_validation_command", lambda sudo_prefix="sudo": "AUDIT_EXPORT_CHECK")
    monkeypatch.setattr(MODULE, "packaged_support_bundle_validation_command", lambda sudo_prefix="sudo": "SUPPORT_BUNDLE_CHECK")
    monkeypatch.setattr(MODULE, "packaged_doctor_validation_command", lambda sudo_prefix="sudo": "DOCTOR_CHECK")
    monkeypatch.setattr(MODULE, "validate_packaged_web_payload", lambda payload, context_label: {})
    monkeypatch.setattr(MODULE, "validate_control_plane_boundary_payload", lambda payload: None)
    monkeypatch.setattr(MODULE, "validate_access_critical_package_payload", lambda payload: None)
    monkeypatch.setattr(MODULE, "validate_edge_surface_payload", lambda payload: None)
    monkeypatch.setattr(MODULE, "validate_remote_access_payload", lambda payload: None)
    client = FakeClient()

    result = MODULE.validate_installed_runtime(
        client,
        sudo_password="pw",
        reset_config=True,
        allow_onboarding=True,
    )

    assert result["web_active_before"] == {"active": False, "state": "inactive"}
    assert result["notification_runtime_payload"]["webhook_redirects"] == "disabled"
    assert result["notification_runtime_payload"]["webhook_dns_private_blocked"] is True
    assert result["notification_runtime_payload"]["webhook_direct_validated_address"] is True
    assert result["remote_auth_runtime_payload"]["schema"] == "hostmate.remote_auth_runtime.v1"
    assert result["audit_export_payload"]["format"] == "hostmate-audit-jsonl-v1"
    assert result["support_bundle_payload"]["format"] == "hostmate-support-bundle-v1"
    assert result["doctor_payload"]["schema"] == "hostmate.doctor.v1"
    assert "systemctl stop hostmate-web.service" in result["web_restore"]["command"]
    assert any("systemctl stop hostmate-web.service" in command for command in client.commands)


def test_packaged_http_validation_command_exercises_first_use_flow() -> None:
    command = MODULE.packaged_http_validation_command()
    assert "def wait_for_health" in command
    assert "HostMate health endpoint did not become ready" in command
    assert "/onboarding" in command
    assert "/api/diagnostics/operator-inbox" in command
    assert "/api/diagnostics/host-health" in command
    assert "/api/diagnostics/update-review" in command
    assert "/api/diagnostics/audit-health" in command
    assert "/api/diagnostics/audit-trail" in command
    assert "/api/diagnostics/inbound-quarantine" in command
    assert "/api/diagnostics/inbound-intents" in command
    assert "/api/diagnostics/inbound-intent-specs" in command
    assert "/api/diagnostics/maintenance-readiness" in command
    assert "/api/audit" in command
    assert "raw_audit_without_token" in command
    assert "/api/facts" in command
    assert "raw_facts_without_token" in command
    assert "/api/maintenance/report" in command
    assert "maintenance_report_without_token" in command
    assert "root_cache_control" in command
    assert "root_security_headers" in command
    assert "X-Frame-Options" in command
    assert "header_value(headers, 'Cache-Control')" in command
    assert "action_preview_without_token" in command
    assert "action_propose_without_token" in command
    assert "X-HostMate-Request-Token" in command
    assert "/api/actions/preview?action_id=refresh_package_metadata" in command
    assert "onboarding_bind_host_rejection" in command
    assert "'bind_host': '0.0.0.0'" in command
    assert "Operator inbox" in command


def test_packaged_http_validation_command_can_run_without_mutating_onboarding() -> None:
    command = MODULE.packaged_http_validation_command(allow_onboarding=False)
    assert "ALLOW_ONBOARDING = False" in command
    assert "first-use required" in command
