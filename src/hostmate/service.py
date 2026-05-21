from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
import os
import secrets
from urllib.parse import urlparse

from .auth import (
    AuthSession,
    CreatedCsrfToken,
    CreatedSession,
    CredentialStore,
    LoginThrottleState,
    LoginThrottleStore,
    PasswordCredential,
    SessionStore,
)
from .approval import ApprovalTokenStore
from .actions import ActionService
from .actions import PACKAGE_DETAIL_GAP_BLOCK_REASON, PACKAGE_MANUAL_REVIEW_BLOCK_REASON, STALE_FACTS_REASON
from .actions import VPN_MAINTENANCE_BLOCK_REASON
from .audit import AuditStore
from .checkpoints import CheckpointManager
from .config import SettingsStore
from .facts import FactMonitor
from .llm import NullProposalProvider, OpenAIProposalProvider, ProposalProvider, openai_sdk_available
from .maintenance import MaintenancePlanner
from .models import (
    AuditEventTypeCount,
    AdjacentProposalItem,
    AdjacentProposalReport,
    AdjacentGuidanceItem,
    AdjacentGuidanceReport,
    AuditEntry,
    AuditHealthReport,
    InboundIntentCandidateItem,
    InboundIntentCandidateReport,
    InboundIntentSpecDraftItem,
    InboundIntentSpecDraftReport,
    InboundQuarantineItem,
    InboundQuarantineReport,
    AuditTrailItem,
    AuditTrailReport,
    DataFlowChannel,
    DataFlowReport,
    FactSnapshot,
    HostHealthItem,
    HostHealthReport,
    HostMateSettings,
    MaintenanceCheckpointSummary,
    MaintenanceEventSummary,
    MaintenanceReadinessItem,
    MaintenanceReadinessReport,
    MaintenanceProfile,
    MaintenanceStatusReport,
    OperationMode,
    OperatorInboxItem,
    OperatorInboxReport,
    PackageAwarenessReport,
    PackageMaintenanceDecisionItem,
    PackageMaintenanceDecisionReport,
    PackageUpdateReviewItem,
    PackageUpdateReviewReport,
    HostMateUpdateStatus,
    ScopedMetadataRefreshReport,
    ScopedRefreshCommandOutcome,
    SurfaceActionImpact,
    SurfaceCategorySummary,
    SurfacePostureReport,
    loopback_bind_host,
)
from .notifications import NotificationResult, NotificationService, smtp_transport_encrypted
from .update_check import hostmate_update_status, load_update_manifest_url
from .package_policy import (
    access_impacts_for_package,
    package_detail_gap,
    related_surfaces_for_package,
    source_channel_review_reason,
)
from .privileged import LocalPlannerExecutor, SystemdBrokerExecutionClient, privileged_socket_available


ACTION_REJECTION_COALESCE_KEYS = ("error", "stage", "route", "observed_state_token")
AUDIT_HEALTH_ENTRY_ATTENTION_COUNT = 10_000
AUDIT_HEALTH_STORAGE_ATTENTION_BYTES = 50 * 1024 * 1024
AUDIT_TRAIL_PAYLOAD_SUMMARY_KEYS = (
    "error",
    "stage",
    "route",
    "maintenance_profile",
    "package_summary",
    "cleanup_summary",
    "status",
)
INBOUND_QUARANTINE_EVENT_TYPES = {
    "inbound.telegram.quarantined",
    "inbound.operator.quarantined",
}
INBOUND_REVIEW_DECISIONS = {"ignore", "archive", "promote_intent"}
NOTIFICATION_EVENT_POLICY = (
    ("action.execute", "Action executed", "notifications.eventPolicy.actionExecute", "notification_event_action_executed"),
    ("action.blocked", "Action blocked", "notifications.eventPolicy.actionBlocked", "notification_event_action_blocked"),
    (
        "maintenance.run",
        "Maintenance completed",
        "notifications.eventPolicy.maintenanceRun",
        "notification_event_maintenance_completed",
    ),
    (
        "maintenance.blocked",
        "Maintenance blocked",
        "notifications.eventPolicy.maintenanceBlocked",
        "notification_event_maintenance_blocked",
    ),
)


def _redacted_webhook_destination(url: str) -> str:
    if not url:
        return "unconfigured HTTPS webhook"
    parsed = urlparse(url)
    host = parsed.hostname or "configured webhook host"
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{host}{port}/..."


@dataclass
class HostMateServices:
    settings_store: SettingsStore
    audit_store: AuditStore
    fact_collector: object
    request_token: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    approval_tokens: ApprovalTokenStore = field(default_factory=ApprovalTokenStore)
    session_store: SessionStore | None = None
    credential_store: CredentialStore | None = None
    login_throttle_store: LoginThrottleStore | None = None

    @property
    def settings(self) -> HostMateSettings:
        return self.settings_store.load()

    def auth_session_store(self) -> SessionStore:
        if self.session_store is None:
            self.session_store = SessionStore(self.audit_store.db_path.with_name("auth-sessions.sqlite3"))
        return self.session_store

    def auth_credential_store(self) -> CredentialStore:
        if self.credential_store is None:
            self.credential_store = CredentialStore(self.audit_store.db_path.with_name("auth-credentials.sqlite3"))
        return self.credential_store

    def auth_login_throttle_store(self) -> LoginThrottleStore:
        if self.login_throttle_store is None:
            self.login_throttle_store = LoginThrottleStore(self.audit_store.db_path.with_name("auth-login-attempts.sqlite3"))
        return self.login_throttle_store

    def planner(self) -> MaintenancePlanner:
        settings = self.settings
        return MaintenancePlanner(journal_max_use=settings.journald_max_use)

    def execution_backend(self):
        planner = self.planner()
        geteuid = getattr(os, "geteuid", None)
        if os.name == "posix" and geteuid is not None and geteuid() != 0 and privileged_socket_available():
            return SystemdBrokerExecutionClient()
        return LocalPlannerExecutor(planner)

    def action_service(self) -> ActionService:
        return ActionService(
            planner=self.planner(),
            audit=self.audit_store,
            mode=self.settings.operation_mode,
            executor=self.execution_backend(),
            checkpoint_manager=CheckpointManager(),
            settings=self.settings,
        )

    def notification_service(self) -> NotificationService:
        return NotificationService(self.settings, self.audit_store)

    def notify_operator(
        self,
        *,
        subject: str,
        text: str,
        actor: str,
        source_event_type: str,
        source_action_id: str | None = None,
    ) -> list[NotificationResult]:
        service = self.notification_service()
        if not service.enabled_channels():
            return []
        return service.send(
            subject=subject,
            text=text,
            actor=actor,
            source_event_type=source_event_type,
            source_action_id=source_action_id,
        )

    def notification_status_report(self, limit: int = 10) -> dict[str, object]:
        service = self.notification_service()
        settings = self.settings
        recent: list[dict[str, object]] = []
        for entry in self.audit_store.list_recent(100):
            if entry.event_type not in {"notification.sent", "notification.test", "notification.suppressed"}:
                continue
            channels = entry.payload.get("channels", [])
            recent.append(
                {
                    "id": entry.id,
                    "created_at": entry.created_at.isoformat() if isinstance(entry.created_at, datetime) else str(entry.created_at),
                    "event_type": entry.event_type,
                    "actor": entry.actor,
                    "summary": entry.summary,
                    "source_event_type": entry.payload.get("source_event_type"),
                    "source_action_id": entry.payload.get("source_action_id"),
                    "channels": channels if isinstance(channels, list) else [],
                }
            )
            if len(recent) >= limit:
                break
        event_policy = [
            {
                "event_type": event_type,
                "title": title,
                "title_i18n": title_i18n,
                "enabled": bool(getattr(settings, field_name)),
                "setting": field_name,
            }
            for event_type, title, title_i18n, field_name in NOTIFICATION_EVENT_POLICY
        ]
        enabled_event_types = [item["event_type"] for item in event_policy if item["enabled"]]
        disabled_event_types = [item["event_type"] for item in event_policy if not item["enabled"]]
        channel_event_policy = [
            {
                "channel": channel,
                "enabled": channel in service.enabled_channels(),
                "configured_event_types": service.configured_channel_event_types(channel),
                "effective_event_types": [
                    event_type
                    for event_type in enabled_event_types
                    if service.channel_enabled_for_event(channel, event_type)
                ],
            }
            for channel in ("email", "telegram", "webhook")
        ]
        return {
            "enabled_channels": service.enabled_channels(),
            "policy": {
                "action_executed": settings.notification_event_action_executed,
                "action_blocked": settings.notification_event_action_blocked,
                "maintenance_completed": settings.notification_event_maintenance_completed,
                "maintenance_blocked": settings.notification_event_maintenance_blocked,
            },
            "event_policy": event_policy,
            "enabled_event_types": enabled_event_types,
            "disabled_event_types": disabled_event_types,
            "channel_event_policy": channel_event_policy,
            "duplicate_cooldown_seconds": settings.notification_duplicate_cooldown_seconds,
            "latest": recent[0] if recent else None,
            "recent": recent,
        }

    def hostmate_update_status(self) -> HostMateUpdateStatus:
        settings = self.settings
        source_url = settings.hostmate_update_manifest_url.strip()
        if not source_url:
            return hostmate_update_status(channel=settings.hostmate_update_channel)
        try:
            manifest = load_update_manifest_url(source_url)
        except ValueError as exc:
            report = hostmate_update_status(
                channel=settings.hostmate_update_channel,
                manifest={},
                source_kind="official-url",
                source_trusted=True,
            )
            report.message = str(exc)
            return report
        return hostmate_update_status(
            channel=settings.hostmate_update_channel,
            manifest=manifest,
            source_kind="official-url",
            source_trusted=True,
        )

    def data_flow_report(self) -> DataFlowReport:
        settings = self.settings
        channels: list[DataFlowChannel] = []

        bind_host = settings.bind_host.strip() or "127.0.0.1"
        local_bind = loopback_bind_host(bind_host)
        channels.append(
            DataFlowChannel(
                channel_id="local-web-ui",
                title="Local web UI and API",
                scope="local-only" if local_bind else "inbound-review",
                status="local-only" if local_bind else "review",
                destination=f"{bind_host}:{settings.bind_port}",
                transport="HTTP on loopback" if local_bind else "HTTP listener",
                encryption="Local loopback only; use SSH/WireGuard/Tailscale forwarding for remote access."
                if local_bind
                else "No built-in TLS on this listener.",
                trigger="Operator browser or API client",
                data_sent=["request token", "operator form inputs", "read-only diagnostic responses"],
                secrets_used=["request token"],
                operator_action="Keep the bind host at 127.0.0.1 unless a later TLS/reverse-proxy hardening pass owns the exposure.",
                risks=[] if local_bind else ["Binding outside loopback can expose request tokens and admin responses over cleartext HTTP."],
            )
        )
        channels.append(
            DataFlowChannel(
                channel_id="privileged-socket",
                title="Privileged execution broker",
                scope="local-only",
                status="local-only",
                destination="/run/hostmate-exec.sock",
                transport="Unix domain socket",
                encryption="Not a network channel; protected by local filesystem permissions.",
                trigger="Approved typed action execution",
                data_sent=["allowlisted action request", "bounded command result"],
                secrets_used=[],
                operator_action="Keep the socket local and group-restricted; do not replace it with a TCP broker.",
                risks=["A compromised local hostmate user or root account can observe local broker traffic."],
            )
        )

        openai_active = settings.llm_enabled and bool(settings.openai_api_key)
        openai_blocked = settings.llm_enabled and not settings.openai_api_key
        channels.append(
            DataFlowChannel(
                channel_id="openai-proposals",
                title="OpenAI proposal generation",
                scope="external",
                status="active" if openai_active else "blocked" if openai_blocked else "disabled",
                destination="OpenAI API endpoint selected by the SDK",
                transport="HTTPS",
                encryption="TLS via the OpenAI Python SDK",
                trigger="Token-gated action proposal API when LLM proposals are enabled",
                data_sent=["host fact snapshot JSON", "action catalog metadata", "selected model name"],
                secrets_used=["OpenAI API key"] if settings.openai_api_key else [],
                operator_action="Leave disabled unless host-derived diagnostic context may be sent to OpenAI.",
                risks=[
                    "Network observers can still see HTTPS metadata such as destination, timing, and traffic volume.",
                    "OpenAI receives the submitted host fact snapshot when this channel is active.",
                ],
            )
        )

        update_manifest_configured = bool(settings.hostmate_update_manifest_url)
        channels.append(
            DataFlowChannel(
                channel_id="hostmate-update-manifest",
                title="HostMate update manifest",
                scope="external",
                status="active" if update_manifest_configured else "disabled",
                destination=settings.hostmate_update_manifest_url or "unconfigured official GitHub manifest URL",
                transport="HTTPS",
                encryption="TLS to an allowlisted GitHub host",
                trigger="Read-only update status diagnostics",
                data_sent=["HostMate version check request metadata"],
                secrets_used=[],
                operator_action="Configure only the official HostMate release manifest URL when update status checks are desired.",
                risks=[
                    "Network observers can see HTTPS destination, timing, and traffic volume when this check is active.",
                ],
            )
        )
        telegram_ingress_enabled = settings.inbound_telegram_webhook_enabled
        telegram_ingress_configured = bool(settings.inbound_telegram_webhook_secret)
        channels.append(
            DataFlowChannel(
                channel_id="telegram-webhook-ingress",
                title="Telegram webhook ingress",
                scope="inbound",
                status=(
                    "active"
                    if telegram_ingress_enabled and telegram_ingress_configured
                    else "blocked"
                    if telegram_ingress_enabled
                    else "disabled"
                ),
                destination="POST /api/inbound/telegram-webhook",
                transport="HTTPS webhook receiver",
                encryption="Shared secret token check; accepted payloads are quarantined to audit only.",
                trigger="Operator-approved Telegram webhook intake",
                data_sent=["incoming Telegram update payload"],
                secrets_used=["Telegram webhook secret"] if settings.inbound_telegram_webhook_secret else [],
                operator_action=(
                    "Receiver is enabled for quarantine-only intake; review audit entries before adding any command mapping."
                    if telegram_ingress_enabled and telegram_ingress_configured
                    else "Intent is enabled, but this channel is blocked until a webhook secret is configured."
                    if telegram_ingress_enabled
                    else "Keep disabled unless Telegram webhook intake is explicitly needed."
                ),
                risks=[
                    "Enabling this without strict signature/secret checks would create a remote command injection surface.",
                    "Telegram updates can contain untrusted user-controlled text and metadata.",
                ],
            )
        )
        operator_ingress_enabled = settings.inbound_operator_webhook_enabled
        operator_ingress_configured = bool(settings.inbound_operator_webhook_secret)
        channels.append(
            DataFlowChannel(
                channel_id="operator-webhook-ingress",
                title="Operator webhook ingress",
                scope="inbound",
                status=(
                    "active"
                    if operator_ingress_enabled and operator_ingress_configured
                    else "blocked"
                    if operator_ingress_enabled
                    else "disabled"
                ),
                destination="POST /api/inbound/operator-webhook",
                transport="HTTPS webhook receiver",
                encryption="HMAC signature, timestamp, and nonce check; accepted payloads are quarantined to audit only.",
                trigger="Operator-approved webhook intake",
                data_sent=["incoming webhook JSON payload"],
                secrets_used=["Operator webhook HMAC secret"] if settings.inbound_operator_webhook_secret else [],
                operator_action=(
                    "Receiver is enabled for quarantine-only intake; review audit entries before adding any command mapping."
                    if operator_ingress_enabled and operator_ingress_configured
                    else "Intent is enabled, but this channel is blocked until an HMAC secret is configured."
                    if operator_ingress_enabled
                    else "Keep disabled unless generic webhook intake is explicitly needed."
                ),
                risks=[
                    "A public receiver would be actively probed and must not map directly to action execution.",
                    "Webhook payloads can contain untrusted user-controlled JSON.",
                ],
            )
        )

        telegram_configured = bool(settings.notification_telegram_bot_token and settings.notification_telegram_chat_id)
        telegram_enabled = settings.notification_telegram_enabled
        channels.append(
            DataFlowChannel(
                channel_id="telegram-notifications",
                title="Telegram Bot API notifications",
                scope="external",
                status="active" if telegram_enabled and telegram_configured else "blocked" if telegram_enabled else "disabled",
                destination="https://api.telegram.org",
                transport="HTTPS POST sendMessage",
                encryption="TLS to Telegram Bot API",
                trigger="Enabled notification events or explicit test notification",
                data_sent=["notification text", "chat ID", "delivery status"],
                secrets_used=["Telegram bot token"] if settings.notification_telegram_bot_token else [],
                operator_action="Use only for notify-only delivery; HostMate does not need Telegram webhook or polling.",
                risks=[
                    "Telegram receives message content and chat metadata.",
                    "The bot token authorizes that bot until rotated in BotFather.",
                ],
            )
        )

        webhook_enabled = settings.notification_webhook_enabled
        webhook_configured = bool(settings.notification_webhook_url)
        webhook_destination = _redacted_webhook_destination(settings.notification_webhook_url)
        channels.append(
            DataFlowChannel(
                channel_id="webhook-notifications",
                title="HTTPS webhook notifications",
                scope="external",
                status="active" if webhook_enabled and webhook_configured else "blocked" if webhook_enabled else "disabled",
                destination=webhook_destination,
                transport="HTTPS POST JSON",
                encryption="TLS to the operator-configured webhook endpoint",
                trigger="Enabled notification events or explicit test notification",
                data_sent=["notification subject", "notification text", "delivery status"],
                secrets_used=["Webhook bearer secret"] if settings.notification_webhook_secret else [],
                operator_action=(
                    "Use a public HTTPS endpoint owned by the operator. HostMate rejects plaintext, localhost, and non-public webhook targets."
                ),
                risks=[
                    "The webhook provider receives notification content and request metadata.",
                    "The destination is operator-configured, so treat the request token as permission to create outbound egress.",
                ],
            )
        )

        smtp_enabled = settings.notification_email_enabled
        smtp_encrypted = smtp_transport_encrypted(settings)
        smtp_host = settings.notification_email_smtp_host or "unconfigured SMTP relay"
        if settings.notification_email_smtp_ssl:
            smtp_transport = "SMTP over SSL"
            smtp_encryption = "TLS from connection start."
        elif settings.notification_email_smtp_starttls:
            smtp_transport = "SMTP with STARTTLS"
            smtp_encryption = "Plain SMTP handshake upgraded with STARTTLS before authentication."
        else:
            smtp_transport = "SMTP plaintext"
            smtp_encryption = "Blocked by HostMate; plaintext SMTP is not allowed for email notifications."
        channels.append(
            DataFlowChannel(
                channel_id="smtp-notifications",
                title="SMTP email notifications",
                scope="external",
                status="active" if smtp_enabled and smtp_encrypted else "blocked" if smtp_enabled else "disabled",
                destination=f"{smtp_host}:{settings.notification_email_smtp_port}",
                transport=smtp_transport,
                encryption=smtp_encryption,
                trigger="Enabled notification events or explicit test notification",
                data_sent=["email subject", "email body", "sender address", "recipient address"],
                secrets_used=["SMTP username", "SMTP password"] if settings.notification_email_password else [],
                operator_action="Use STARTTLS or SMTP SSL with a narrow app password; plaintext SMTP is blocked.",
                risks=[
                    "The SMTP provider receives notification content and mail metadata.",
                    "STARTTLS can be affected by broken provider policy; SMTP-over-SSL is simpler when supported.",
                ],
            )
        )

        channels.append(
            DataFlowChannel(
                channel_id="apt-repositories",
                title="APT repository access",
                scope="external",
                status="available",
                destination="Configured APT repositories on the host",
                transport="APT repository protocol from system sources",
                encryption="Depends on repository URLs; package integrity is still checked through APT signatures.",
                trigger="Approved package metadata refresh or broader maintenance action",
                data_sent=["repository paths", "package index requests", "OS/package-manager metadata"],
                secrets_used=[],
                operator_action="Prefer official HTTPS repositories where practical and review non-default channels before broad maintenance.",
                risks=[
                    "HTTP repositories can expose package metadata lookups to the network path.",
                    "APT signatures protect package integrity, but not all metadata privacy.",
                ],
            )
        )

        external_active_count = sum(1 for channel in channels if channel.scope == "external" and channel.status == "active")
        external_available_count = sum(
            1 for channel in channels if channel.scope == "external" and channel.status in {"active", "available"}
        )
        blocked_count = sum(1 for channel in channels if channel.status == "blocked")
        local_only_count = sum(1 for channel in channels if channel.status == "local-only")
        inbound_count = sum(1 for channel in channels if channel.scope.startswith("inbound"))
        if blocked_count:
            headline = "One or more HostMate data-flow channels need operator review before they can send safely."
        elif external_active_count:
            headline = "HostMate has active outbound channels; review what data can leave this host."
        else:
            headline = "HostMate is currently local-first; no optional external notification or LLM channel is active."
        return DataFlowReport(
            headline=headline,
            channel_count=len(channels),
            external_active_count=external_active_count,
            external_available_count=external_available_count,
            blocked_count=blocked_count,
            local_only_count=local_only_count,
            inbound_count=inbound_count,
            channels=channels,
        )

    def audit_health_report(self) -> AuditHealthReport:
        stats = self.audit_store.stats()
        entry_count = int(stats["entry_count"])
        total_storage_bytes = int(stats["total_storage_bytes"])
        notes: list[str] = []
        status = "ok"
        if entry_count >= AUDIT_HEALTH_ENTRY_ATTENTION_COUNT:
            status = "attention"
            notes.append(
                f"Audit entry count is at or above {AUDIT_HEALTH_ENTRY_ATTENTION_COUNT}; plan a retention/export policy before it keeps growing."
            )
        if total_storage_bytes >= AUDIT_HEALTH_STORAGE_ATTENTION_BYTES:
            status = "attention"
            notes.append(
                f"Audit storage is at or above {AUDIT_HEALTH_STORAGE_ATTENTION_BYTES} bytes; review database size before it becomes an operational issue."
            )
        rejected_rows = int(stats["rejected_attempt_rows"])
        rejected_total = int(stats["rejected_attempt_total"])
        if rejected_total > rejected_rows:
            notes.append(
                f"Rejected action attempts include {rejected_total - rejected_rows} coalesced repeat(s), so replay bursts are not growing one row per repeat."
            )
        if entry_count == 0:
            headline = "Audit store is initialized but has no entries yet."
        elif status == "attention":
            headline = "Audit store needs operator review before it keeps growing."
        else:
            headline = "Audit store is within the current local health thresholds."
        return AuditHealthReport(
            status=status,
            headline=headline,
            db_path=str(stats["db_path"]),
            db_size_bytes=int(stats["db_size_bytes"]),
            wal_size_bytes=int(stats["wal_size_bytes"]),
            shm_size_bytes=int(stats["shm_size_bytes"]),
            total_storage_bytes=total_storage_bytes,
            entry_count=entry_count,
            oldest_entry_at=stats["oldest_entry_at"],
            newest_entry_at=stats["newest_entry_at"],
            event_type_counts=[
                AuditEventTypeCount.model_validate(item) for item in stats["event_type_counts"]  # type: ignore[arg-type]
            ],
            rejected_attempt_rows=rejected_rows,
            rejected_attempt_total=rejected_total,
            notes=notes,
        )

    @staticmethod
    def _audit_event_severity(event_type: str) -> str:
        if event_type in {"action.blocked", "maintenance.blocked", "action.rejected"}:
            return "warning"
        if event_type == "action.execute":
            return "success"
        return "info"

    @staticmethod
    def _audit_payload_summary(payload: dict[str, Any]) -> list[str]:
        summary: list[str] = []
        for key in AUDIT_TRAIL_PAYLOAD_SUMMARY_KEYS:
            value = payload.get(key)
            if value not in (None, "", [], {}):
                summary.append(f"{key}: {value}")
        command_results = payload.get("command_results")
        if isinstance(command_results, list):
            summary.append(f"command_results: {len(command_results)}")
        checkpoint = payload.get("checkpoint")
        if isinstance(checkpoint, dict):
            checkpoint_id = checkpoint.get("checkpoint_id")
            if checkpoint_id:
                summary.append(f"checkpoint: {checkpoint_id}")
        return summary

    def audit_trail_report(self, limit: int = 20) -> AuditTrailReport:
        bounded_limit = min(max(1, limit), 100)
        entries = self.audit_store.list_recent(bounded_limit)
        items: list[AuditTrailItem] = []
        action_execute_count = 0
        action_blocked_count = 0
        action_rejected_count = 0
        repeated_attempt_count = 0

        for entry in entries:
            repeat_count = self._payload_repeat_count(entry.payload)
            flags: list[str] = []
            if entry.event_type == "action.execute":
                action_execute_count += 1
                flags.append("typed action executed")
            elif entry.event_type in {"action.blocked", "maintenance.blocked"}:
                action_blocked_count += 1
                flags.append("execution blocked")
            elif entry.event_type == "action.rejected":
                action_rejected_count += repeat_count
                repeated_attempt_count += max(0, repeat_count - 1)
                flags.append("mutation boundary rejected")
            elif entry.event_type == "facts.drift_detected":
                flags.append("state drift observed")
            if repeat_count > 1:
                flags.append(f"coalesced repeats: {repeat_count}")

            items.append(
                AuditTrailItem(
                    id=entry.id,
                    created_at=entry.created_at,
                    event_type=entry.event_type,
                    actor=entry.actor,
                    action_id=entry.action_id,
                    summary=entry.summary,
                    severity=self._audit_event_severity(entry.event_type),
                    repeat_count=repeat_count,
                    flags=flags,
                    payload_summary=self._audit_payload_summary(entry.payload),
                )
            )

        if not items:
            headline = "No audit events have been recorded yet."
        elif action_rejected_count:
            headline = "Recent audit events include rejected mutation attempts that deserve review."
        elif action_blocked_count:
            headline = "Recent audit events include blocked execution attempts."
        else:
            headline = "Recent audit events are available for operator review."

        return AuditTrailReport(
            headline=headline,
            total_returned=len(items),
            latest_event_at=items[0].created_at if items else None,
            latest_event_type=items[0].event_type if items else None,
            action_execute_count=action_execute_count,
            action_blocked_count=action_blocked_count,
            action_rejected_count=action_rejected_count,
            repeated_attempt_count=repeated_attempt_count,
            items=items,
        )

    @staticmethod
    def _inbound_quarantine_kind(event_type: str) -> str:
        parts = event_type.split(".")
        return parts[1] if len(parts) >= 3 else "unknown"

    @staticmethod
    def _inbound_quarantine_item(entry: AuditEntry) -> InboundQuarantineItem | None:
        if entry.id is None or entry.event_type not in INBOUND_QUARANTINE_EVENT_TYPES:
            return None
        payload = entry.payload
        keys = payload.get("top_level_keys", [])
        return InboundQuarantineItem(
            id=entry.id,
            created_at=entry.created_at,
            kind=HostMateServices._inbound_quarantine_kind(entry.event_type),
            status=str(payload.get("review_status") or "pending_review"),
            decision=str(payload.get("review_decision") or ""),
            replay_id=str(payload.get("replay_id") or ""),
            payload_sha256=str(payload.get("payload_sha256") or ""),
            payload_bytes=int(payload.get("payload_bytes") or 0),
            top_level_keys=[str(key) for key in keys] if isinstance(keys, list) else [],
            client_host=str(payload.get("client_host") or ""),
            operator_action=str(
                payload.get("operator_action")
                or "Review locally; this inbound item is quarantined and cannot execute actions."
            ),
        )

    def inbound_quarantine_report(self, limit: int = 50) -> InboundQuarantineReport:
        bounded_limit = min(max(1, limit), 100)
        entries = [
            entry
            for entry in self.audit_store.list_recent(200)
            if entry.event_type in INBOUND_QUARANTINE_EVENT_TYPES
        ]
        all_items = [
            item
            for entry in entries
            if (item := self._inbound_quarantine_item(entry)) is not None
        ]
        items = all_items[:bounded_limit]
        pending_count = sum(1 for item in all_items if item.status == "pending_review")
        reviewed_count = len(all_items) - pending_count
        if pending_count:
            headline = "Inbound webhook payloads are quarantined and waiting for local operator review."
        elif items:
            headline = "Inbound webhook quarantine has no pending items in the returned window."
        else:
            headline = "No inbound webhook payloads have reached quarantine yet."
        return InboundQuarantineReport(
            headline=headline,
            pending_count=pending_count,
            reviewed_count=reviewed_count,
            total_returned=len(items),
            items=items,
        )

    def review_inbound_quarantine_entry(self, entry_id: int, decision: str, *, actor: str = "api") -> AuditEntry:
        normalized_decision = decision.strip()
        if normalized_decision not in INBOUND_REVIEW_DECISIONS:
            raise ValueError("Inbound quarantine decision must be ignore, archive, or promote_intent.")
        entry = self.audit_store.get(entry_id)
        if entry is None or entry.event_type not in INBOUND_QUARANTINE_EVENT_TYPES:
            raise LookupError("Inbound quarantine entry was not found.")
        payload = dict(entry.payload)
        if payload.get("review_status") == "reviewed":
            raise ValueError("Inbound quarantine entry was already reviewed.")
        payload.update(
            {
                "review_status": "reviewed",
                "review_decision": normalized_decision,
                "reviewed_by": actor,
                "reviewed_at": datetime.now(timezone.utc).isoformat(),
                "operator_action": (
                    "Draft a local safe-intent specification before any future command mapping."
                    if normalized_decision == "promote_intent"
                    else "No HostMate action was executed from this inbound payload."
                ),
            }
        )
        updated = self.audit_store.update_payload(entry, payload)
        self.audit_store.append(
            AuditEntry(
                event_type="inbound.reviewed",
                actor=actor,
                action_id=entry.action_id,
                summary="Reviewed inbound quarantined payload",
                payload={
                    "quarantine_entry_id": entry.id,
                    "source_event_type": entry.event_type,
                    "decision": normalized_decision,
                    "replay_id": payload.get("replay_id"),
                    "payload_sha256": payload.get("payload_sha256"),
                    "operator_action": "No HostMate command was executed by this review decision.",
                },
            )
        )
        if normalized_decision == "promote_intent":
            self.audit_store.append(
                AuditEntry(
                    event_type="inbound.intent_candidate",
                    actor=actor,
                    action_id="inbound_intent_candidate",
                    summary="Created local inbound intent candidate",
                    payload={
                        "status": "needs_local_spec",
                        "source_quarantine_entry_id": entry.id,
                        "source_event_type": entry.event_type,
                        "kind": self._inbound_quarantine_kind(entry.event_type),
                        "replay_id": payload.get("replay_id"),
                        "payload_sha256": payload.get("payload_sha256"),
                        "top_level_keys": (
                            payload.get("top_level_keys")
                            if isinstance(payload.get("top_level_keys"), list)
                            else []
                        ),
                        "operator_action": (
                            "Draft and review a local safe-intent specification before any command mapping exists."
                        ),
                    },
                )
            )
        return updated

    @staticmethod
    def _inbound_intent_candidate_item(entry: AuditEntry) -> InboundIntentCandidateItem | None:
        if entry.id is None or entry.event_type != "inbound.intent_candidate":
            return None
        payload = entry.payload
        source_id = payload.get("source_quarantine_entry_id")
        if not isinstance(source_id, int):
            return None
        keys = payload.get("top_level_keys", [])
        return InboundIntentCandidateItem(
            id=entry.id,
            created_at=entry.created_at,
            source_quarantine_entry_id=source_id,
            kind=str(payload.get("kind") or "unknown"),
            status=str(payload.get("status") or "needs_local_spec"),
            replay_id=str(payload.get("replay_id") or ""),
            payload_sha256=str(payload.get("payload_sha256") or ""),
            top_level_keys=[str(key) for key in keys] if isinstance(keys, list) else [],
            operator_action=str(
                payload.get("operator_action")
                or "Draft and review a local safe-intent specification before any command mapping exists."
            ),
        )

    def inbound_intent_candidates_report(self, limit: int = 50) -> InboundIntentCandidateReport:
        bounded_limit = min(max(1, limit), 100)
        entries = [
            entry
            for entry in self.audit_store.list_recent(200)
            if entry.event_type == "inbound.intent_candidate"
        ]
        items = [
            item
            for entry in entries[:bounded_limit]
            if (item := self._inbound_intent_candidate_item(entry)) is not None
        ]
        if items:
            headline = "Inbound intent candidates need local specification before they can become any typed action."
        else:
            headline = "No inbound intent candidates have been promoted from quarantine review."
        return InboundIntentCandidateReport(
            headline=headline,
            candidate_count=len(entries),
            total_returned=len(items),
            items=items,
        )

    def draft_inbound_intent_spec(
        self,
        candidate_entry_id: int,
        *,
        title: str,
        goal: str,
        constraints: str = "",
        actor: str = "api",
    ) -> AuditEntry:
        candidate = self.audit_store.get(candidate_entry_id)
        if candidate is None or candidate.event_type != "inbound.intent_candidate":
            raise LookupError("Inbound intent candidate was not found.")
        candidate_payload = dict(candidate.payload)
        if candidate_payload.get("status") == "spec_drafted":
            raise ValueError("Inbound intent candidate already has a local spec draft.")
        draft = self.audit_store.append(
            AuditEntry(
                event_type="inbound.intent_spec_draft",
                actor=actor,
                action_id="inbound_intent_spec_draft",
                summary="Drafted local inbound safe-intent specification",
                payload={
                    "status": "spec_draft",
                    "candidate_entry_id": candidate.id,
                    "source_quarantine_entry_id": candidate_payload.get("source_quarantine_entry_id"),
                    "kind": candidate_payload.get("kind") or "unknown",
                    "replay_id": candidate_payload.get("replay_id"),
                    "payload_sha256": candidate_payload.get("payload_sha256"),
                    "title": title,
                    "goal": goal,
                    "constraints": constraints,
                    "execution_enabled": False,
                    "operator_action": (
                        "Review this draft locally; it is not connected to any executable action."
                    ),
                },
            )
        )
        candidate_payload.update(
            {
                "status": "spec_drafted",
                "spec_draft_entry_id": draft.id,
                "operator_action": "Review the local spec draft before considering any future typed action mapping.",
            }
        )
        self.audit_store.update_payload(candidate, candidate_payload)
        return draft

    @staticmethod
    def _inbound_intent_spec_draft_item(entry: AuditEntry) -> InboundIntentSpecDraftItem | None:
        if entry.id is None or entry.event_type != "inbound.intent_spec_draft":
            return None
        payload = entry.payload
        candidate_id = payload.get("candidate_entry_id")
        if not isinstance(candidate_id, int):
            return None
        return InboundIntentSpecDraftItem(
            id=entry.id,
            created_at=entry.created_at,
            candidate_entry_id=candidate_id,
            kind=str(payload.get("kind") or "unknown"),
            status=str(payload.get("status") or "spec_draft"),
            title=str(payload.get("title") or ""),
            goal=str(payload.get("goal") or ""),
            constraints=str(payload.get("constraints") or ""),
            review_decision=str(payload.get("review_decision") or ""),
            execution_enabled=bool(payload.get("execution_enabled") is True),
            operator_action=str(
                payload.get("operator_action")
                or "Review this draft locally; it is not connected to any executable action."
            ),
        )

    def inbound_intent_spec_drafts_report(self, limit: int = 50) -> InboundIntentSpecDraftReport:
        bounded_limit = min(max(1, limit), 100)
        entries = [
            entry
            for entry in self.audit_store.list_recent(200)
            if entry.event_type == "inbound.intent_spec_draft"
        ]
        items = [
            item
            for entry in entries[:bounded_limit]
            if (item := self._inbound_intent_spec_draft_item(entry)) is not None
        ]
        if items:
            headline = "Inbound safe-intent spec drafts are local documentation only; none are executable."
        else:
            headline = "No inbound safe-intent spec drafts have been created."
        return InboundIntentSpecDraftReport(
            headline=headline,
            draft_count=len(entries),
            total_returned=len(items),
            items=items,
        )

    def review_inbound_intent_spec_draft(
        self,
        draft_entry_id: int,
        *,
        decision: str,
        notes: str = "",
        actor: str = "api",
    ) -> AuditEntry:
        normalized_decision = decision.strip()
        if normalized_decision not in {"accepted_documentation", "needs_changes"}:
            raise ValueError("Inbound intent spec review decision must be accepted_documentation or needs_changes.")
        draft = self.audit_store.get(draft_entry_id)
        if draft is None or draft.event_type != "inbound.intent_spec_draft":
            raise LookupError("Inbound intent spec draft was not found.")
        payload = dict(draft.payload)
        if payload.get("review_decision"):
            raise ValueError("Inbound intent spec draft was already reviewed.")
        payload.update(
            {
                "status": normalized_decision,
                "review_decision": normalized_decision,
                "reviewed_by": actor,
                "reviewed_at": datetime.now(timezone.utc).isoformat(),
                "review_notes": notes,
                "execution_enabled": False,
                "operator_action": (
                    "Keep this accepted documentation disconnected from execution until a separate typed-action implementation is reviewed."
                    if normalized_decision == "accepted_documentation"
                    else "Revise the local safe-intent draft; no command mapping exists."
                ),
            }
        )
        updated = self.audit_store.update_payload(draft, payload)
        self.audit_store.append(
            AuditEntry(
                event_type="inbound.intent_spec_reviewed",
                actor=actor,
                action_id="inbound_intent_spec_review",
                summary="Reviewed local inbound safe-intent specification",
                payload={
                    "draft_entry_id": draft.id,
                    "candidate_entry_id": payload.get("candidate_entry_id"),
                    "decision": normalized_decision,
                    "execution_enabled": False,
                    "operator_action": "No HostMate command was executed or mapped by this spec review.",
                },
            )
        )
        return updated

    @staticmethod
    def _format_bytes(value: int | None) -> str:
        if value is None:
            return "unknown"
        units = ("B", "KiB", "MiB", "GiB", "TiB")
        amount = float(value)
        unit = units[0]
        for unit in units:
            if amount < 1024 or unit == units[-1]:
                break
            amount /= 1024
        if unit == "B":
            return f"{int(amount)} {unit}"
        return f"{amount:.1f} {unit}"

    def host_health_report(self, facts: FactSnapshot) -> HostHealthReport:
        health = facts.runtime_health
        items: list[HostHealthItem] = []
        load_status = "unknown"
        memory_status = "unknown"

        if health.load_1m is not None and health.cpu_count:
            load_ratio = health.load_1m / max(1, health.cpu_count)
            load_values = [
                f"{value:.2f}" if value is not None else "unknown"
                for value in (health.load_1m, health.load_5m, health.load_15m)
            ]
            load_status = "ok"
            if load_ratio >= 2:
                load_status = "attention"
                severity = "attention"
            elif load_ratio >= 1:
                load_status = "watch"
                severity = "watch"
            else:
                severity = ""
            if severity:
                items.append(
                    HostHealthItem(
                        health_id="load-pressure",
                        severity=severity,
                        title="Host load is elevated",
                        summary="The current one-minute load is high relative to available CPU capacity.",
                        signals=[
                            f"Load average: {', '.join(load_values)}",
                            f"CPU count: {health.cpu_count}",
                        ],
                    )
                )

        if health.memory_available_percent is not None:
            memory_status = "ok"
            if health.memory_available_percent < 10:
                memory_status = "attention"
                severity = "attention"
            elif health.memory_available_percent < 20:
                memory_status = "watch"
                severity = "watch"
            else:
                severity = ""
            if severity:
                items.append(
                    HostHealthItem(
                        health_id="memory-pressure",
                        severity=severity,
                        title="Available memory is low",
                        summary="The host is running with reduced memory headroom.",
                        signals=[
                            f"Available memory: {health.memory_available_percent:.1f}%",
                            f"Available bytes: {self._format_bytes(health.memory_available_bytes)}",
                            f"Total bytes: {self._format_bytes(health.memory_total_bytes)}",
                        ],
                    )
                )

        if health.failed_units:
            items.append(
                HostHealthItem(
                    health_id="failed-systemd-units",
                    severity="attention",
                    title="Failed systemd units need review",
                    summary="One or more systemd units are failed in the current snapshot.",
                    signals=[
                        f"{unit.unit}: {unit.active}/{unit.sub} {unit.description}".strip()
                        for unit in health.failed_units[:5]
                    ],
                )
            )

        if health.recent_errors:
            items.append(
                HostHealthItem(
                    health_id="recent-system-errors",
                    severity="watch",
                    title="Recent system errors were logged",
                    summary="The current boot has recent journal errors that may explain instability or failed services.",
                    signals=[item.message for item in health.recent_errors[:5]],
                )
            )

        status = "ok"
        if any(item.severity == "attention" for item in items):
            status = "attention"
        elif items:
            status = "watch"

        if status == "attention":
            headline = "Host runtime health needs operator attention before broad maintenance."
        elif status == "watch":
            headline = "Host runtime health has warning signals to review."
        else:
            headline = "Host runtime health is quiet in the current snapshot."

        return HostHealthReport(
            status=status,
            headline=headline,
            load_status=load_status,
            memory_status=memory_status,
            failed_unit_count=len(health.failed_units),
            recent_error_count=len(health.recent_errors),
            items=items,
        )

    def maintenance_readiness_report(self, facts: FactSnapshot) -> MaintenanceReadinessReport:
        surface_posture = self.surface_posture_report(facts)
        maintenance_decision = self.package_maintenance_decision_report(facts)
        host_health = self.host_health_report(facts)
        package_awareness = self.package_awareness_report(facts)
        action_previews = self.action_service().preview_catalog(facts)
        metadata_preview = action_previews["refresh_package_metadata"]

        items: list[MaintenanceReadinessItem] = []
        broad_maintenance_blocked = False

        def add_item(
            *,
            readiness_id: str,
            severity: str,
            title: str,
            summary: str,
            operator_action: str,
            signals: list[str],
        ) -> None:
            items.append(
                MaintenanceReadinessItem(
                    readiness_id=readiness_id,
                    severity=severity,
                    title=title,
                    summary=summary,
                    operator_action=operator_action,
                    signals=signals,
                )
            )

        if not facts.supported_for_execute:
            broad_maintenance_blocked = True
            add_item(
                readiness_id="unsupported-platform",
                severity="blocked",
                title="Execution is disabled on this platform",
                summary="HostMate can observe this host, but typed maintenance execution is not supported here.",
                operator_action="Use diagnostics only, or move execution validation to a supported Debian or Ubuntu host.",
                signals=[f"Distro: {facts.distro.pretty_name}"],
            )

        if self.settings.operation_mode is not OperationMode.EXECUTE:
            broad_maintenance_blocked = True
            add_item(
                readiness_id="execution-mode",
                severity="blocked",
                title="Execution mode is not enabled",
                summary="Mutating maintenance remains blocked until the operator explicitly switches HostMate to execute mode.",
                operator_action="Keep reviewing diagnostics, or switch operation mode only when you are ready to approve typed actions.",
                signals=[f"Current mode: {self.settings.operation_mode.value}"],
            )

        if facts.is_stale():
            broad_maintenance_blocked = True
            add_item(
                readiness_id="stale-facts",
                severity="blocked",
                title="Fact snapshot is stale",
                summary="The current snapshot is older than the action freshness window.",
                operator_action="Refresh diagnostics before previewing or approving any maintenance action.",
                signals=[
                    f"Snapshot age: {facts.age_seconds()}s",
                    f"Maximum safe age: {facts.observation.max_safe_age_seconds}s",
                ],
            )

        if surface_posture.blocked_actions:
            broad_maintenance_blocked = True
            blocked_titles = ", ".join(impact.title for impact in surface_posture.blocked_actions)
            blocked_reasons = list(
                dict.fromkeys(reason for impact in surface_posture.blocked_actions for reason in impact.blocked_reasons)
            )
            add_item(
                readiness_id="surface-policy",
                severity="blocked",
                title="Adjacent host surfaces block broad maintenance",
                summary="Current surface policy prevents generic broad maintenance from running over sensitive active services.",
                operator_action="Keep broad work scoped away from VPN or similar adjacent stacks, and use narrower actions where available.",
                signals=[f"Blocked actions: {blocked_titles}", *blocked_reasons],
            )

        if maintenance_decision.manual_review_count or maintenance_decision.detail_gap:
            broad_maintenance_blocked = True
            signals = [
                f"Manual-review package updates: {maintenance_decision.manual_review_count}",
                f"Access-critical package updates: {maintenance_decision.access_critical_count}",
                f"Adjacent-sensitive package updates: {maintenance_decision.adjacent_sensitive_count}",
            ]
            if maintenance_decision.detail_gap:
                signals.append("Package-level update detail is incomplete.")
            add_item(
                readiness_id="package-decisions",
                severity="blocked",
                title="Package decisions block broad maintenance",
                summary="Generic package-changing actions must stay blocked until manual-review or incomplete package detail is resolved.",
                operator_action="Review maintenance-decision details and split access-critical or adjacent-sensitive packages into explicit scope.",
                signals=signals,
            )

        known_action_blockers = {
            "Current mode is not EXECUTE.",
            "Execution is disabled on unsupported distros.",
            STALE_FACTS_REASON,
            VPN_MAINTENANCE_BLOCK_REASON,
            PACKAGE_MANUAL_REVIEW_BLOCK_REASON,
            PACKAGE_DETAIL_GAP_BLOCK_REASON,
        }
        broad_preflight_blockers = list(
            dict.fromkeys(
                reason
                for preview in action_previews.values()
                if preview.action_id in {"run_security_maintenance", "run_full_maintenance"}
                for reason in preview.execution_blocked_reasons
                if reason not in known_action_blockers
            )
        )
        if broad_preflight_blockers:
            broad_maintenance_blocked = True
            add_item(
                readiness_id="action-preflight",
                severity="blocked",
                title="Action preflight blocks broad maintenance",
                summary="One or more broad maintenance previews currently fail preflight before execution.",
                operator_action="Resolve the preflight condition, then refresh the action preview before approving maintenance.",
                signals=broad_preflight_blockers,
            )

        if package_awareness.external_package_change_detected or package_awareness.external_metadata_refresh_detected:
            add_item(
                readiness_id="package-drift",
                severity="review",
                title="Package state changed since the previous observation",
                summary=package_awareness.headline,
                operator_action="Review package-awareness details and refresh previews before trusting older decisions.",
                signals=package_awareness.notes,
            )
        elif facts.observation.changed_since_last_observation:
            add_item(
                readiness_id="state-drift",
                severity="review",
                title="Host state changed since the previous observation",
                summary="HostMate detected drift that may invalidate stale assumptions.",
                operator_action="Review the current change reasons before treating older maintenance decisions as current.",
                signals=facts.observation.change_reasons,
            )

        if host_health.status != "ok":
            add_item(
                readiness_id="runtime-health",
                severity="review",
                title="Runtime health needs review",
                summary=host_health.headline,
                operator_action="Open host-health diagnostics and resolve failed units, resource pressure, or recent errors before broad work.",
                signals=[item.title for item in host_health.items[:5]],
            )

        if not items and facts.package_state.pending_updates:
            add_item(
                readiness_id="ordinary-updates",
                severity="watch",
                title="Pending updates are maintenance-window candidates",
                summary="HostMate sees pending updates that are currently classified as ordinary maintenance-window candidates.",
                operator_action="Use the action preview flow when you are ready for an explicit maintenance window.",
                signals=[f"Pending updates: {facts.package_state.pending_updates}"],
            )

        blocker_count = sum(1 for item in items if item.severity == "blocked")
        review_count = sum(1 for item in items if item.severity == "review")
        watch_count = sum(1 for item in items if item.severity == "watch")
        if blocker_count:
            status = "blocked"
            headline = "Broad maintenance is not ready; resolve or explicitly scope the blockers first."
        elif review_count:
            status = "review"
            headline = "Broad maintenance has no hard blocker, but review signals should be checked first."
        else:
            status = "ready"
            headline = "No broad-maintenance blockers are visible in the current snapshot."

        return MaintenanceReadinessReport(
            status=status,
            headline=headline,
            execution_mode=self.settings.operation_mode.value,
            control_level=self.settings.control_level.value,
            supported_for_execute=facts.supported_for_execute,
            fact_age_seconds=facts.age_seconds(),
            fact_stale=facts.is_stale(),
            broad_maintenance_blocked=broad_maintenance_blocked,
            scoped_metadata_refresh_available=metadata_preview.can_execute,
            blocker_count=blocker_count,
            review_count=review_count,
            watch_count=watch_count,
            items=items,
        )

    def collect_facts(self) -> FactSnapshot:
        facts = self.fact_collector.collect()  # type: ignore[call-arg]
        if facts.observation.changed_since_last_observation:
            package_awareness = self.package_awareness_report(facts)
            summary = "Detected actionable system drift since the previous HostMate observation"
            if package_awareness.external_package_change_detected:
                summary = "Detected package-state drift since the previous HostMate observation"
            elif package_awareness.external_metadata_refresh_detected:
                summary = "Detected APT metadata drift since the previous HostMate observation"
            self.audit_store.append(
                AuditEntry(
                    event_type="facts.drift_detected",
                    actor="system",
                    summary=summary,
                    payload={
                        **facts.observation.model_dump(mode="json"),
                        "package_awareness": package_awareness.model_dump(mode="json"),
                    },
                )
            )
        return facts

    def acknowledge_current_facts(self) -> FactSnapshot:
        acknowledge = getattr(self.fact_collector, "acknowledge_current", None)
        if callable(acknowledge):
            return acknowledge()
        return self.fact_collector.collect()  # type: ignore[call-arg]

    def proposal_provider(self) -> ProposalProvider:
        if self.settings.llm_enabled and self.settings.openai_api_key and openai_sdk_available():
            return OpenAIProposalProvider()
        return NullProposalProvider()

    @staticmethod
    def _checkpoint_summary(payload: dict[str, Any] | None) -> MaintenanceCheckpointSummary | None:
        if not isinstance(payload, dict):
            return None
        if "checkpoint_id" not in payload or "directory" not in payload:
            return None
        return MaintenanceCheckpointSummary.model_validate(payload)

    def _maintenance_event_summary(self, entry: AuditEntry) -> MaintenanceEventSummary:
        payload = entry.payload if isinstance(entry.payload, dict) else {}
        checkpoint = self._checkpoint_summary(payload.get("checkpoint"))
        if checkpoint is None and entry.event_type == "checkpoint.created":
            checkpoint = self._checkpoint_summary(payload)
        status = "completed"
        if entry.event_type in {"maintenance.blocked", "action.blocked"}:
            status = "blocked"
        return MaintenanceEventSummary(
            status=status,
            event_type=entry.event_type,
            action_id=entry.action_id,
            actor=entry.actor,
            summary=entry.summary,
            created_at=entry.created_at,
            maintenance_profile=payload.get("maintenance_profile"),
            error=payload.get("error"),
            checkpoint=checkpoint,
        )

    def maintenance_report(self) -> MaintenanceStatusReport:
        entries = self.audit_store.list_recent(100)
        latest_outcome = next(
            (
                entry
                for entry in entries
                if entry.event_type in {"maintenance.run", "maintenance.blocked", "action.execute", "action.blocked"}
            ),
            None,
        )
        latest_blocked = next(
            (entry for entry in entries if entry.event_type in {"maintenance.blocked", "action.blocked"}),
            None,
        )
        checkpoint = None
        if latest_outcome is not None:
            checkpoint = self._checkpoint_summary(latest_outcome.payload.get("checkpoint"))
        if checkpoint is None:
            latest_checkpoint_entry = next((entry for entry in entries if entry.event_type == "checkpoint.created"), None)
            if latest_checkpoint_entry is not None:
                checkpoint = self._checkpoint_summary(latest_checkpoint_entry.payload)
        return MaintenanceStatusReport(
            latest_outcome=self._maintenance_event_summary(latest_outcome) if latest_outcome is not None else None,
            latest_blocked=self._maintenance_event_summary(latest_blocked) if latest_blocked is not None else None,
            latest_checkpoint=checkpoint,
        )

    @staticmethod
    def _payload_datetime(value: object) -> datetime | None:
        if isinstance(value, datetime):
            return value
        if not isinstance(value, str) or not value.strip():
            return None
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None

    def scoped_metadata_refresh_report(self, facts: FactSnapshot) -> ScopedMetadataRefreshReport:
        package_awareness = self.package_awareness_report(facts)
        surface_posture = self.surface_posture_report(facts)
        blocked_broad_actions = [
            impact.title
            for impact in surface_posture.blocked_actions
            if impact.action_id in {"run_security_maintenance", "run_full_maintenance"}
        ]
        latest_entry = next(
            (
                entry
                for entry in self.audit_store.list_recent(100)
                if entry.event_type == "action.execute" and entry.action_id == "refresh_package_metadata"
            ),
            None,
        )
        notes = [
            "Scoped metadata refresh runs apt-get update only.",
            "It does not install, remove, upgrade, autoremove, autoclean, or restart packages.",
        ]
        if blocked_broad_actions:
            notes.append("Broad package maintenance remains blocked by the current surface policy.")

        if latest_entry is None:
            return ScopedMetadataRefreshReport(
                status="not-run",
                headline="No HostMate-scoped metadata refresh has been recorded yet.",
                latest_apt_metadata_refresh_at=package_awareness.last_apt_metadata_refresh_at,
                broad_maintenance_blocked=bool(blocked_broad_actions),
                blocked_broad_actions=blocked_broad_actions,
                notes=notes,
            )

        payload = latest_entry.payload if isinstance(latest_entry.payload, dict) else {}
        command_results: list[ScopedRefreshCommandOutcome] = []
        for raw_result in payload.get("command_results", []):
            if not isinstance(raw_result, dict):
                continue
            command = raw_result.get("command")
            if not isinstance(command, list):
                continue
            command_results.append(
                ScopedRefreshCommandOutcome(
                    command=[str(part) for part in command],
                    ok=bool(raw_result.get("ok", False)),
                    returncode=int(raw_result.get("returncode", 0)),
                    duration_ms=int(raw_result.get("duration_ms", 0)),
                )
            )

        preflight = payload.get("preflight") if isinstance(payload.get("preflight"), dict) else {}
        preflight_ok = bool(preflight.get("ok", False)) if isinstance(preflight, dict) else False
        commands_ok = bool(command_results) and all(result.ok for result in command_results)
        commands_are_scoped = bool(command_results) and all(
            result.command == ["apt-get", "update"] for result in command_results
        )
        profile_ok = payload.get("profile") == MaintenanceProfile.PACKAGE_METADATA_REFRESH.value

        if preflight_ok and commands_ok and commands_are_scoped and profile_ok:
            status = "completed"
            headline = "Latest HostMate metadata refresh completed without package installation."
        elif not preflight_ok:
            status = "blocked"
            headline = "Latest HostMate metadata refresh did not pass preflight."
        else:
            status = "attention"
            headline = "Latest HostMate metadata refresh needs operator review."

        return ScopedMetadataRefreshReport(
            status=status,
            headline=headline,
            latest_run_at=latest_entry.created_at,
            completed_at=self._payload_datetime(payload.get("completed_at")),
            actor=latest_entry.actor,
            package_summary=str(payload.get("package_summary") or "") or None,
            cleanup_summary=str(payload.get("cleanup_summary") or "") or None,
            latest_apt_metadata_refresh_at=package_awareness.last_apt_metadata_refresh_at,
            command_results=command_results,
            broad_maintenance_blocked=bool(blocked_broad_actions),
            blocked_broad_actions=blocked_broad_actions,
            notes=notes,
        )

    @staticmethod
    def _surface_policy_notes(notes: list[str]) -> list[str]:
        prefixes = (
            "Adjacent host surfaces detected:",
            "An active VPN surface was detected.",
        )
        return [note for note in notes if note.startswith(prefixes)]

    def surface_posture_report(self, facts: FactSnapshot) -> SurfacePostureReport:
        category_map: dict[str, SurfaceCategorySummary] = {}
        boundary_notes = list(
            dict.fromkeys(
                note
                for surface in facts.detected_surfaces
                for note in surface.interference_notes
                if note.strip()
            )
        )
        active_surfaces = [surface.title for surface in facts.detected_surfaces if surface.active]
        for surface in facts.detected_surfaces:
            category = category_map.setdefault(
                surface.category,
                SurfaceCategorySummary(category=surface.category),
            )
            category.present_count += 1
            category.active_count += 1 if surface.active else 0
            category.titles.append(surface.title)
        categories = sorted(category_map.values(), key=lambda item: item.category)

        blocked_actions: list[SurfaceActionImpact] = []
        caution_actions: list[SurfaceActionImpact] = []
        unaffected_actions: list[SurfaceActionImpact] = []
        for preview in self.action_service().preview_catalog(facts).values():
            surface_notes = self._surface_policy_notes(preview.notes)
            surface_blockers = [
                reason for reason in preview.execution_blocked_reasons if reason == VPN_MAINTENANCE_BLOCK_REASON
            ]
            if surface_blockers:
                blocked_actions.append(
                    SurfaceActionImpact(
                        action_id=preview.action_id,
                        title=preview.title,
                        status="surface-blocked",
                        summary="Broad maintenance is blocked while VPN services stay active.",
                        notes=surface_notes,
                        blocked_reasons=surface_blockers,
                    )
                )
                continue
            if surface_notes:
                caution_actions.append(
                    SurfaceActionImpact(
                        action_id=preview.action_id,
                        title=preview.title,
                        status="caution",
                        summary="Adjacent services were detected. Validate those stacks before and after this action.",
                        notes=surface_notes,
                    )
                )
                continue
            unaffected_actions.append(
                SurfaceActionImpact(
                    action_id=preview.action_id,
                    title=preview.title,
                    status="unaffected",
                    summary="Current detected surfaces do not add extra policy restrictions for this action.",
                )
            )

        if not facts.detected_surfaces:
            headline = "No adjacent host surfaces were detected in the current snapshot."
        elif blocked_actions:
            headline = "Active adjacent services currently block some HostMate actions."
        elif caution_actions:
            headline = "Adjacent services were detected. HostMate will warn before broad maintenance touches this host."
        else:
            headline = "Detected host surfaces are currently informational only."

        return SurfacePostureReport(
            headline=headline,
            total_present=len(facts.detected_surfaces),
            active_count=len(active_surfaces),
            categories=categories,
            active_surfaces=active_surfaces,
            boundary_notes=boundary_notes,
            blocked_actions=blocked_actions,
            caution_actions=caution_actions,
            unaffected_actions=unaffected_actions,
        )

    def adjacent_guidance_report(self, facts: FactSnapshot) -> AdjacentGuidanceReport:
        items: list[AdjacentGuidanceItem] = []
        surfaces = {surface.surface_id: surface for surface in facts.detected_surfaces}

        vpn = surfaces.get("vpn")
        if vpn is not None and vpn.active:
            active_units = [
                resource.title for resource in vpn.resources if resource.kind == "service" and resource.status == "active"
            ] or [unit.unit for unit in vpn.units if unit.present and unit.active_state == "active"]
            rationale = []
            if active_units:
                rationale.append(f"Active units: {', '.join(active_units)}")
            rationale.extend(vpn.interference_notes)
            items.append(
                AdjacentGuidanceItem(
                    guidance_id="vpn-active",
                    severity="action-required",
                    title="VPN services are active on this host",
                    summary="Broad HostMate maintenance stays blocked until VPN-affecting work is explicitly scoped.",
                    rationale=rationale,
                    related_surfaces=[vpn.surface_id],
                )
            )

        docker = surfaces.get("docker")
        if docker is not None:
            published_ports: list[str] = []
            for resource in docker.resources:
                port_details = []
                for detail in resource.details:
                    if detail.startswith("Ports:"):
                        _, _, value = detail.partition(":")
                        if value.strip():
                            port_details.append(value.strip())
                if port_details:
                    published_ports.append(f"{resource.title}: {', '.join(port_details)}")
            if published_ports:
                items.append(
                    AdjacentGuidanceItem(
                        guidance_id="docker-published-ports",
                        severity="caution",
                        title="Docker is publishing host ports outside HostMate ownership",
                        summary="Validate exposed container listeners before broader host maintenance changes.",
                        rationale=published_ports,
                        related_surfaces=[docker.surface_id],
                    )
                )

        for edge_surface_id, resource_kind, guidance_id, title, summary in (
            (
                "nginx",
                "nginx-site",
                "nginx-enabled-inactive",
                "nginx is configured but not currently active",
                "Edge configuration exists on the host, but the main nginx unit is not serving traffic right now.",
            ),
            (
                "caddy",
                "caddy-config",
                "caddy-configured-inactive",
                "Caddy is configured but not currently active",
                "Caddy edge configuration exists on the host, but the main Caddy unit is not serving traffic right now.",
            ),
            (
                "apache",
                "apache-site",
                "apache-configured-inactive",
                "Apache is configured but not currently active",
                "Apache edge configuration exists on the host, but the main Apache unit is not serving traffic right now.",
            ),
        ):
            edge_surface = surfaces.get(edge_surface_id)
            if edge_surface is None:
                continue
            enabled_inactive_units = [
                unit
                for unit in edge_surface.units
                if unit.present and unit.enabled_state.startswith("enabled") and unit.active_state != "active"
            ]
            if enabled_inactive_units:
                rationale = [
                    f"{unit.unit}: enabled {unit.enabled_state}, active {unit.active_state}"
                    for unit in enabled_inactive_units
                ]
                configured_resources = [resource.title for resource in edge_surface.resources if resource.kind == resource_kind]
                if configured_resources:
                    rationale.append(f"Configured resources: {', '.join(configured_resources)}")
                items.append(
                    AdjacentGuidanceItem(
                        guidance_id=guidance_id,
                        severity="caution",
                        title=title,
                        summary=summary,
                        rationale=rationale,
                        related_surfaces=[edge_surface.surface_id],
                    )
                )

        ufw = surfaces.get("ufw")
        if ufw is not None and ufw.active:
            rationale = [
                detail
                for resource in ufw.resources
                if resource.kind == "firewall-policy"
                for detail in (resource.details or [resource.title])
            ]
            items.append(
                AdjacentGuidanceItem(
                    guidance_id="ufw-active",
                    severity="protective",
                    title="A host firewall policy is active",
                    summary="UFW is already shaping exposure on this host; keep that boundary in mind before changing services or ports.",
                    rationale=rationale,
                    related_surfaces=[ufw.surface_id],
                )
            )

        fail2ban = surfaces.get("fail2ban")
        if fail2ban is not None and fail2ban.active:
            jail_names = [resource.title for resource in fail2ban.resources if resource.kind == "jail"]
            rationale = [f"Configured jails: {', '.join(jail_names)}"] if jail_names else []
            items.append(
                AdjacentGuidanceItem(
                    guidance_id="fail2ban-active",
                    severity="protective",
                    title="fail2ban is actively protecting exposed services",
                    summary="The host already has active abuse protection; treat it as an existing security boundary, not a HostMate-owned policy surface.",
                    rationale=rationale,
                    related_surfaces=[fail2ban.surface_id],
                )
            )

        remote_access = surfaces.get("remote_access")
        if remote_access is not None and remote_access.active:
            active_units = [
                resource.title
                for resource in remote_access.resources
                if resource.kind == "service" and resource.status == "active"
            ] or [unit.unit for unit in remote_access.units if unit.present and unit.active_state == "active"]
            rationale = [f"Active units: {', '.join(active_units)}"] if active_units else []
            rationale.extend(remote_access.interference_notes)
            items.append(
                AdjacentGuidanceItem(
                    guidance_id="remote-access-active",
                    severity="protective",
                    title="Remote access services are active",
                    summary="SSH or equivalent remote-access state is part of the operator's access path and should remain explicitly protected.",
                    rationale=rationale,
                    related_surfaces=[remote_access.surface_id],
                )
            )

        external = surfaces.get("external_control_planes")
        if external is not None:
            tools = [resource.title for resource in external.resources] or [external.title]
            rationale = [f"Detected tools: {', '.join(tools)}"]
            rationale.extend(external.interference_notes)
            items.append(
                AdjacentGuidanceItem(
                    guidance_id="external-control-planes",
                    severity="caution",
                    title="External control/admin tools already exist on this host",
                    summary="Treat those tools as owner surfaces; HostMate should detect and warn, not duplicate their control planes.",
                    rationale=rationale,
                    related_surfaces=[external.surface_id],
                )
            )

        severity_order = {"action-required": 0, "caution": 1, "protective": 2}
        items.sort(key=lambda item: (severity_order.get(item.severity, 99), item.guidance_id))

        action_required_count = sum(1 for item in items if item.severity == "action-required")
        caution_count = sum(1 for item in items if item.severity == "caution")
        protective_count = sum(1 for item in items if item.severity == "protective")
        if action_required_count:
            headline = "Some adjacent services need explicit operator attention before broad maintenance."
        elif caution_count:
            headline = "Adjacent host surfaces warrant review before broader host changes."
        elif protective_count:
            headline = "Protective host boundaries are active and visible in this snapshot."
        elif facts.detected_surfaces:
            headline = "Adjacent host surfaces were detected, but no additional guidance items were triggered."
        else:
            headline = "No adjacent host surfaces were detected in the current snapshot."

        return AdjacentGuidanceReport(
            headline=headline,
            action_required_count=action_required_count,
            caution_count=caution_count,
            protective_count=protective_count,
            items=items,
        )

    def adjacent_proposal_report(self, facts: FactSnapshot) -> AdjacentProposalReport:
        package_awareness = self.package_awareness_report(facts)
        update_review = self.package_update_review_report(facts)
        maintenance_decision = self.package_maintenance_decision_report(facts)
        surface_posture = self.surface_posture_report(facts)
        adjacent_guidance = self.adjacent_guidance_report(facts)
        items: list[AdjacentProposalItem] = []

        if package_awareness.external_package_change_detected:
            signals = list(package_awareness.notes)
            if package_awareness.latest_change_entry is not None and package_awareness.latest_change_entry.summary:
                signals.append(f"Latest package change: {package_awareness.latest_change_entry.summary}")
            if package_awareness.latest_history_entry is not None and package_awareness.latest_history_entry.commandline:
                signals.append(f"Latest apt history command: {package_awareness.latest_history_entry.commandline}")
            items.append(
                AdjacentProposalItem(
                    proposal_id="package-state-drift",
                    priority="urgent",
                    title="Re-review package state before trusting older maintenance decisions",
                    summary="HostMate detected package-state drift outside its previous observation window.",
                    operator_action="Review package-awareness details and refresh any stale previews before you approve broad host changes.",
                    signals=signals,
                )
            )

        if surface_posture.blocked_actions:
            blocked_titles = ", ".join(impact.title for impact in surface_posture.blocked_actions)
            blocked_reasons = list(
                dict.fromkeys(reason for impact in surface_posture.blocked_actions for reason in impact.blocked_reasons)
            )
            items.append(
                AdjacentProposalItem(
                    proposal_id="surface-blocked-maintenance",
                    priority="urgent",
                    title="Keep broad maintenance scoped away from active adjacent stacks",
                    summary="Current host boundaries already block some broad HostMate actions.",
                    operator_action="Treat VPN or similarly sensitive services as a separate maintenance scope before retrying broad package work.",
                    signals=[
                        f"Blocked actions: {blocked_titles}",
                        *blocked_reasons,
                    ],
                )
            )
            if facts.supported_for_execute:
                items.append(
                    AdjacentProposalItem(
                        proposal_id="scoped-metadata-refresh",
                        priority="review",
                        title="Use metadata refresh as the first scoped package step",
                        summary="Broad package maintenance is blocked, but HostMate can still refresh APT indexes without installing packages.",
                        operator_action="Preview and approve refresh_package_metadata, then reopen update review before deciding on broader package work.",
                        signals=[
                            "Available scoped action: refresh_package_metadata",
                            "Planned command: apt-get update",
                            "This action does not install, remove, upgrade, autoremove, autoclean, or restart packages.",
                        ],
                    )
                )

        if maintenance_decision.manual_review_count or maintenance_decision.detail_gap:
            signals = [
                f"Manual-review package updates: {maintenance_decision.manual_review_count}",
                f"Access-critical package updates: {maintenance_decision.access_critical_count}",
                f"Adjacent-sensitive package updates: {maintenance_decision.adjacent_sensitive_count}",
            ]
            if maintenance_decision.detail_gap:
                signals.append("Package-level detail is incomplete in this snapshot.")
            signals.extend(item.summary for item in maintenance_decision.items if item.decision == "manual-review")
            items.append(
                AdjacentProposalItem(
                    proposal_id="package-decision-blocked-maintenance",
                    priority="urgent",
                    title="Keep broad maintenance blocked until package decisions are scoped",
                    summary="Current package decisions include manual-review items or incomplete detail, so generic package maintenance must stay blocked.",
                    operator_action="Review maintenance-decision details and split access-critical or adjacent-sensitive package work into an explicit maintenance scope before retrying broad package changes.",
                    signals=signals,
                )
            )

        access_critical_items = [item for item in maintenance_decision.items if item.access_impacts]
        if access_critical_items:
            items.append(
                AdjacentProposalItem(
                    proposal_id="access-critical-package-updates",
                    priority="review",
                    title="Pending updates touch access-critical packages",
                    summary="Some pending updates match remote-access, networking, firewall, VPN, or service-manager package hints.",
                    operator_action="Review these packages in an explicit access-preserving maintenance window before retrying broad package actions.",
                    signals=[
                        f"{item.summary} ({', '.join(item.access_impacts)})"
                        for item in access_critical_items
                    ],
                )
            )

        if package_awareness.reboot_required:
            items.append(
                AdjacentProposalItem(
                    proposal_id="reboot-required",
                    priority="review",
                    title="Decide whether this host needs a controlled reboot window",
                    summary="The current snapshot still carries a reboot-required state.",
                    operator_action="Review why reboot is required and decide whether to clear that state before stacking additional changes.",
                    signals=[
                        "The current facts snapshot reports reboot_required = true.",
                    ],
                )
            )

        adjacent_stack_update_items = [
            item
            for item in update_review.items
            if item.related_surfaces
            and any(surface not in {"external_control_planes", "remote_access"} for surface in item.related_surfaces)
        ]
        if adjacent_stack_update_items:
            items.append(
                AdjacentProposalItem(
                    proposal_id="adjacent-stack-updates",
                    priority="review",
                    title="Pending updates touch adjacent stack packages",
                    summary="Some pending package updates overlap surfaces that HostMate already treats as adjacent, operator-owned boundaries.",
                    operator_action="Review those package changes as a separate scope before you treat the host as maintenance-neutral.",
                    signals=[item.summary for item in adjacent_stack_update_items],
                )
            )

        control_plane_update_items = [
            item for item in update_review.items if "external_control_planes" in item.related_surfaces
        ]
        if control_plane_update_items:
            items.append(
                AdjacentProposalItem(
                    proposal_id="control-plane-package-updates",
                    priority="review",
                    title="Pending updates touch external admin tools",
                    summary="Some pending package updates overlap tools that may already own hosting, deployment, monitoring, or runbook workflows.",
                    operator_action="Review those packages through the owning tool or during an explicit control-plane maintenance window before retrying broad HostMate package actions.",
                    signals=[item.summary for item in control_plane_update_items],
                )
            )

        edge_guidance_ids = {
            "docker-published-ports",
            "nginx-enabled-inactive",
            "caddy-configured-inactive",
            "apache-configured-inactive",
        }
        edge_guidance_items = [item for item in adjacent_guidance.items if item.guidance_id in edge_guidance_ids]
        if edge_guidance_items:
            items.append(
                AdjacentProposalItem(
                    proposal_id="edge-surface-review",
                    priority="review",
                    title="Review edge-facing services before broader host changes",
                    summary="Current diagnostics show container-published ports or inactive-but-enabled edge services that deserve a manual check.",
                    operator_action="Verify expected listeners, reverse-proxy intent, and published ports before you treat the host as maintenance-neutral.",
                    signals=[
                        f"{item.title}: {item.summary}" for item in edge_guidance_items
                    ],
                )
            )

        control_plane_items = [item for item in adjacent_guidance.items if item.guidance_id == "external-control-planes"]
        if control_plane_items:
            control_plane_signals = [
                signal
                for item in control_plane_items
                for signal in [f"{item.title}: {item.summary}", *item.rationale]
            ]
            items.append(
                AdjacentProposalItem(
                    proposal_id="control-plane-boundary",
                    priority="review",
                    title="Keep existing admin tools as external ownership surfaces",
                    summary="HostMate detected one or more tools that may already manage hosting, deployments, monitoring, or runbooks on this host.",
                    operator_action="Use those tools for their owned domains and keep HostMate scoped to inspection, typed maintenance, warnings, and audit.",
                    signals=list(dict.fromkeys(control_plane_signals)),
                )
            )

        protective_items = [item for item in adjacent_guidance.items if item.severity == "protective"]
        if protective_items:
            items.append(
                AdjacentProposalItem(
                    proposal_id="protective-boundaries",
                    priority="watch",
                    title="Preserve existing host protection layers while you review changes",
                    summary="The host already has active protective boundaries that HostMate should not silently absorb or overwrite.",
                    operator_action="Keep firewall and abuse-protection ownership explicit whenever adjacent service work touches exposure or ingress policy.",
                    signals=[f"{item.title}: {item.summary}" for item in protective_items],
                )
            )

        priority_order = {"urgent": 0, "review": 1, "watch": 2}
        items.sort(key=lambda item: (priority_order.get(item.priority, 99), item.proposal_id))

        urgent_count = sum(1 for item in items if item.priority == "urgent")
        review_count = sum(1 for item in items if item.priority == "review")
        watch_count = sum(1 for item in items if item.priority == "watch")
        if urgent_count:
            headline = "Current diagnostics suggest immediate review before broader host changes."
        elif review_count:
            headline = "Current diagnostics suggest a small set of operator reviews before broader host changes."
        elif watch_count:
            headline = "Current diagnostics mainly reinforce protective host boundaries."
        else:
            headline = "No additional operator proposals are triggered by the current snapshot."

        return AdjacentProposalReport(
            headline=headline,
            urgent_count=urgent_count,
            review_count=review_count,
            watch_count=watch_count,
            items=items,
        )

    @staticmethod
    def _payload_repeat_count(payload: dict[str, Any]) -> int:
        try:
            return max(1, int(payload.get("repeat_count", 1)))
        except (TypeError, ValueError):
            return 1

    @staticmethod
    def _inbox_item(
        *,
        inbox_id: str,
        lane: str,
        title: str,
        summary: str,
        operator_action: str,
        signals: list[str] | None = None,
    ) -> OperatorInboxItem:
        return OperatorInboxItem(
            inbox_id=inbox_id,
            lane=lane,
            title=title,
            summary=summary,
            operator_action=operator_action,
            signals=[value for value in dict.fromkeys(signals or []) if value],
        )

    def operator_inbox_report(self, facts: FactSnapshot) -> OperatorInboxReport:
        package_awareness = self.package_awareness_report(facts)
        update_review = self.package_update_review_report(facts)
        surface_posture = self.surface_posture_report(facts)
        adjacent_guidance = self.adjacent_guidance_report(facts)
        adjacent_proposals = self.adjacent_proposal_report(facts)
        host_health = self.host_health_report(facts)

        proposal_map = {item.proposal_id: item for item in adjacent_proposals.items}
        changed_now: list[OperatorInboxItem] = []
        blocked_now: list[OperatorInboxItem] = []
        review_next: list[OperatorInboxItem] = []
        watch_items: list[OperatorInboxItem] = []

        drift_proposal = proposal_map.get("package-state-drift")
        if drift_proposal is not None:
            changed_now.append(
                self._inbox_item(
                    inbox_id=drift_proposal.proposal_id,
                    lane="changed",
                    title=drift_proposal.title,
                    summary=drift_proposal.summary,
                    operator_action=drift_proposal.operator_action,
                    signals=drift_proposal.signals,
                )
            )
        elif facts.observation.changed_since_last_observation:
            changed_now.append(
                self._inbox_item(
                    inbox_id="state-drift",
                    lane="changed",
                    title="Host state changed since the previous HostMate observation",
                    summary="The current snapshot no longer matches the last reviewed state window.",
                    operator_action="Refresh the relevant preview or diagnostics view before treating older decisions as current.",
                    signals=facts.observation.change_reasons,
                )
            )

        if self.settings.operation_mode is not OperationMode.EXECUTE:
            blocked_now.append(
                self._inbox_item(
                    inbox_id="mode-not-execute",
                    lane="blocked",
                    title="HostMate is not in EXECUTE mode",
                    summary="Mutating actions remain blocked until the operator explicitly switches execution mode.",
                    operator_action="Keep the host in observe/propose mode or switch to EXECUTE during a controlled maintenance window.",
                    signals=[
                        f"Current mode: {self.settings.operation_mode.value}",
                        "Bounded maintenance execution is intentionally disabled outside EXECUTE mode.",
                    ],
                )
            )

        if not facts.supported_for_execute:
            blocked_now.append(
                self._inbox_item(
                    inbox_id="unsupported-distro",
                    lane="blocked",
                    title="This platform is currently observe-only",
                    summary="HostMate does not allow bounded execution on the current distro family/version.",
                    operator_action="Use diagnostics only or move execution work onto a supported Debian/Ubuntu target.",
                    signals=[f"Distro: {facts.distro.pretty_name}"],
                )
            )

        blocked_proposal = proposal_map.get("surface-blocked-maintenance")
        if blocked_proposal is not None:
            blocked_now.append(
                self._inbox_item(
                    inbox_id=blocked_proposal.proposal_id,
                    lane="blocked",
                    title=blocked_proposal.title,
                    summary=blocked_proposal.summary,
                    operator_action=blocked_proposal.operator_action,
                    signals=blocked_proposal.signals,
                )
            )
        elif surface_posture.blocked_actions:
            blocked_now.append(
                self._inbox_item(
                    inbox_id="surface-blocked-maintenance",
                    lane="blocked",
                    title="Current host boundaries block broad maintenance",
                    summary="Active adjacent stacks are already preventing some broad HostMate actions.",
                    operator_action="Separate sensitive host stacks into an explicitly scoped maintenance window before retrying broad package work.",
                    signals=[
                        f"Blocked actions: {', '.join(impact.title for impact in surface_posture.blocked_actions)}",
                        *[
                            reason
                            for impact in surface_posture.blocked_actions
                            for reason in impact.blocked_reasons
                        ],
                    ],
                )
            )

        package_decision_proposal = proposal_map.get("package-decision-blocked-maintenance")
        if package_decision_proposal is not None:
            blocked_now.append(
                self._inbox_item(
                    inbox_id=package_decision_proposal.proposal_id,
                    lane="blocked",
                    title=package_decision_proposal.title,
                    summary=package_decision_proposal.summary,
                    operator_action=package_decision_proposal.operator_action,
                    signals=package_decision_proposal.signals,
                )
            )

        scoped_metadata_proposal = proposal_map.get("scoped-metadata-refresh")
        if scoped_metadata_proposal is not None:
            review_next.append(
                self._inbox_item(
                    inbox_id=scoped_metadata_proposal.proposal_id,
                    lane="review",
                    title=scoped_metadata_proposal.title,
                    summary=scoped_metadata_proposal.summary,
                    operator_action=scoped_metadata_proposal.operator_action,
                    signals=scoped_metadata_proposal.signals,
                )
            )

        if host_health.status != "ok":
            health_signals = [
                f"Status: {host_health.status}",
                f"Failed units: {host_health.failed_unit_count}",
                f"Recent system errors: {host_health.recent_error_count}",
            ]
            health_signals.extend(item.title for item in host_health.items[:3])
            review_next.append(
                self._inbox_item(
                    inbox_id="host-runtime-health",
                    lane="review",
                    title="Review host runtime health before broad changes",
                    summary=host_health.headline,
                    operator_action="Open diagnostics and resolve failed units, resource pressure, or recent system errors before treating the host as stable.",
                    signals=health_signals,
                )
            )

        update_status = self.hostmate_update_status()
        if update_status.status in {
            "update_available",
            "security_update_available",
            "manual_required",
            "blocked",
            "source_invalid",
        }:
            update_signals = [
                f"Status: {update_status.status}",
                f"Channel: {update_status.channel}",
                f"Current version: {update_status.current_version}",
            ]
            if update_status.latest_version:
                update_signals.append(f"Latest version: {update_status.latest_version}")
            if update_status.security_version:
                update_signals.append(f"Security version: {update_status.security_version}")
            if update_status.release_notes_url:
                update_signals.append(f"Release notes: {update_status.release_notes_url}")
            if update_status.manifest_published_at:
                update_signals.append(f"Manifest published: {update_status.manifest_published_at}")
            if update_status.manifest_expires_at:
                update_signals.append(f"Manifest expires: {update_status.manifest_expires_at}")
            review_next.append(
                self._inbox_item(
                    inbox_id="hostmate-update-review",
                    lane="review",
                    title="Review HostMate engine update status",
                    summary=update_status.message or "HostMate update diagnostics require operator review.",
                    operator_action="Review the official update manifest and decide whether to schedule a HostMate engine update.",
                    signals=update_signals,
                )
            )

        inbound_missing_secret: list[str] = []
        if self.settings.inbound_telegram_webhook_enabled and not self.settings.inbound_telegram_webhook_secret:
            inbound_missing_secret.append("Telegram webhook ingress")
        if self.settings.inbound_operator_webhook_enabled and not self.settings.inbound_operator_webhook_secret:
            inbound_missing_secret.append("Operator webhook ingress")
        if inbound_missing_secret:
            blocked_now.append(
                self._inbox_item(
                    inbox_id="inbound-webhook-intent-blocked",
                    lane="blocked",
                    title="Inbound webhook intent is missing a receiver secret",
                    summary="Inbound webhook intent is configured, but HostMate will not accept payloads without the channel secret.",
                    operator_action="Configure the channel secret or disable the inbound intent; accepted payloads remain quarantine-only.",
                    signals=[f"Missing secret: {channel}" for channel in inbound_missing_secret],
                )
            )

        inbound_quarantine = self.inbound_quarantine_report(limit=20)
        pending_inbound = [item for item in inbound_quarantine.items if item.status == "pending_review"]
        if pending_inbound:
            signals = [
                f"Pending quarantined payloads: {inbound_quarantine.pending_count}",
                f"Latest kind: {pending_inbound[0].kind}",
                f"Latest entry id: {pending_inbound[0].id}",
            ]
            if pending_inbound[0].replay_id:
                signals.append(f"Latest replay id: {pending_inbound[0].replay_id}")
            review_next.append(
                self._inbox_item(
                    inbox_id="inbound-quarantine-review",
                    lane="review",
                    title="Review quarantined inbound webhook payloads",
                    summary="Inbound webhook payloads were authenticated and quarantined without executing any HostMate action.",
                    operator_action="Review each quarantine item locally and choose ignore, archive, or promote_intent for future manual specification.",
                    signals=signals,
                )
            )

        inbound_candidates = self.inbound_intent_candidates_report(limit=20)
        if inbound_candidates.items:
            latest_candidate = inbound_candidates.items[0]
            signals = [
                f"Intent candidates: {inbound_candidates.candidate_count}",
                f"Latest kind: {latest_candidate.kind}",
                f"Latest source quarantine id: {latest_candidate.source_quarantine_entry_id}",
            ]
            if latest_candidate.replay_id:
                signals.append(f"Latest replay id: {latest_candidate.replay_id}")
            review_next.append(
                self._inbox_item(
                    inbox_id="inbound-intent-candidate-review",
                    lane="review",
                    title="Draft local specs for promoted inbound intent candidates",
                    summary="Inbound payloads were promoted only to non-executable local intent candidates.",
                    operator_action="Write an explicit local safe-intent specification before adding any future typed action mapping.",
                    signals=signals,
                )
            )

        inbound_spec_drafts = self.inbound_intent_spec_drafts_report(limit=20)
        pending_spec_drafts = [
            item for item in inbound_spec_drafts.items if item.status in {"spec_draft", "needs_changes"}
        ]
        if pending_spec_drafts:
            latest_draft = pending_spec_drafts[0]
            review_next.append(
                self._inbox_item(
                    inbox_id="inbound-intent-spec-draft-review",
                    lane="review",
                    title="Review local inbound safe-intent spec drafts",
                    summary="Inbound intent spec drafts are local documentation only and are not executable.",
                    operator_action="Review the draft and keep command mapping out until a future typed-action design is explicit.",
                    signals=[
                        f"Pending spec drafts: {len(pending_spec_drafts)}",
                        f"Latest kind: {latest_draft.kind}",
                        f"Latest candidate id: {latest_draft.candidate_entry_id}",
                        f"Latest status: {latest_draft.status}",
                    ],
                )
            )

        rejected_action_entries = [
            entry for entry in self.audit_store.list_recent(100) if entry.event_type == "action.rejected"
        ]
        if rejected_action_entries:
            latest_rejected = rejected_action_entries[0]
            latest_payload = latest_rejected.payload
            rejected_attempt_count = sum(self._payload_repeat_count(entry.payload) for entry in rejected_action_entries)
            rejected_signals = [
                f"Recent rejected attempts: {rejected_attempt_count}",
                f"Latest action: {latest_rejected.action_id or 'unknown'}",
            ]
            stage = str(latest_payload.get("stage", "")).strip()
            route = str(latest_payload.get("route", "")).strip()
            error = str(latest_payload.get("error", "")).strip()
            if stage:
                rejected_signals.append(f"Latest stage: {stage}")
            if route:
                rejected_signals.append(f"Latest route: {route}")
            if error:
                rejected_signals.append(f"Latest reason: {error}")
            review_next.append(
                self._inbox_item(
                    inbox_id="action-rejection-review",
                    lane="review",
                    title="Review rejected action mutation attempts",
                    summary="Recent UI/API action mutation requests were rejected before execution.",
                    operator_action="Open the audit log and confirm whether these were stale UI/API submissions or suspicious automation.",
                    signals=rejected_signals,
                )
            )

        if facts.package_state.pending_updates > 0:
            update_signals = [f"Pending updates: {facts.package_state.pending_updates}"]
            update_signals.extend(item.summary for item in update_review.items[:3])
            if update_review.detail_gap:
                update_signals.append("Package-level detail is incomplete in this snapshot.")
            review_next.append(
                self._inbox_item(
                    inbox_id="pending-updates-review",
                    lane="review",
                    title="Review pending package updates before the next maintenance window",
                    summary="The current snapshot reports pending package updates that still need an operator decision.",
                    operator_action="Decide whether those updates belong in the next bounded maintenance window or should stay deferred.",
                    signals=update_signals,
                )
            )

        for proposal_id in (
            "adjacent-stack-updates",
            "access-critical-package-updates",
            "control-plane-package-updates",
            "control-plane-boundary",
            "reboot-required",
            "edge-surface-review",
        ):
            proposal = proposal_map.get(proposal_id)
            if proposal is None:
                continue
            review_next.append(
                self._inbox_item(
                    inbox_id=proposal.proposal_id,
                    lane="review",
                    title=proposal.title,
                    summary=proposal.summary,
                    operator_action=proposal.operator_action,
                    signals=proposal.signals,
                )
            )

        watch_proposal = proposal_map.get("protective-boundaries")
        if watch_proposal is not None:
            watch_items.append(
                self._inbox_item(
                    inbox_id=watch_proposal.proposal_id,
                    lane="watch",
                    title=watch_proposal.title,
                    summary=watch_proposal.summary,
                    operator_action=watch_proposal.operator_action,
                    signals=watch_proposal.signals,
                )
            )
        elif adjacent_guidance.protective_count:
            watch_items.append(
                self._inbox_item(
                    inbox_id="protective-boundaries",
                    lane="watch",
                    title="Protective host boundaries are active",
                    summary="The host already has active protective context that HostMate should keep treating as adjacent, operator-owned state.",
                    operator_action="Preserve firewall, abuse-protection, and similar guardrails as explicit boundaries while reviewing host changes.",
                    signals=[item.title for item in adjacent_guidance.items if item.severity == "protective"],
                )
            )

        changed_count = len(changed_now)
        blocked_count = len(blocked_now)
        review_count = len(review_next)
        watch_count = len(watch_items)
        if blocked_count:
            headline = "The dashboard inbox currently includes active blockers that should be resolved or explicitly scoped before broader host changes."
        elif changed_count:
            headline = "The dashboard inbox currently reflects recent host drift and follow-up review items."
        elif review_count:
            headline = "The dashboard inbox is clear of blockers but still has concrete review items for the operator."
        elif watch_count:
            headline = "The dashboard inbox is mostly quiet and is only reinforcing protective host boundaries."
        else:
            headline = "The dashboard inbox is clear. No immediate blockers or review items are visible in this snapshot."

        return OperatorInboxReport(
            headline=headline,
            changed_count=changed_count,
            blocked_count=blocked_count,
            review_count=review_count,
            watch_count=watch_count,
            changed_now=changed_now,
            blocked_now=blocked_now,
            review_next=review_next,
            watch_items=watch_items,
        )

    @staticmethod
    def _related_surfaces_for_package(package_name: str, active_surface_ids: set[str]) -> list[str]:
        return related_surfaces_for_package(package_name, active_surface_ids)

    def package_update_review_report(self, facts: FactSnapshot) -> PackageUpdateReviewReport:
        updates = facts.package_state.upgradable_packages
        active_surface_ids = {surface.surface_id for surface in facts.detected_surfaces if surface.present}
        items: list[PackageUpdateReviewItem] = []
        adjacent_sensitive_count = 0
        ordinary_count = 0
        for update in updates:
            related_surfaces = self._related_surfaces_for_package(update.package, active_surface_ids)
            source_review_reason = source_channel_review_reason(update.source_channel)
            priority = "review" if related_surfaces or source_review_reason else "normal"
            if related_surfaces:
                adjacent_sensitive_count += 1
            if not related_surfaces and not source_review_reason:
                ordinary_count += 1
            items.append(
                PackageUpdateReviewItem(
                    package=update.package,
                    priority=priority,
                    summary=update.summary or update.package,
                    current_version=update.current_version,
                    candidate_version=update.candidate_version,
                    architecture=update.architecture,
                    source_channel=update.source_channel,
                    related_surfaces=related_surfaces,
                )
            )

        detail_gap = facts.package_state.pending_updates > len(updates)
        if facts.package_state.pending_updates == 0:
            headline = "No pending package updates are visible in the current snapshot."
        elif adjacent_sensitive_count:
            headline = "Some pending updates overlap adjacent host surfaces and deserve separate review."
        elif any(source_channel_review_reason(update.source_channel) for update in updates):
            headline = "Some pending updates come from non-default channels and deserve separate review."
        elif updates:
            headline = "Pending package updates are visible and currently look maintenance-neutral."
        else:
            headline = "Pending package updates exist, but HostMate could not extract package-level detail from this snapshot."

        return PackageUpdateReviewReport(
            headline=headline,
            pending_updates=facts.package_state.pending_updates,
            detailed_count=len(updates),
            adjacent_sensitive_count=adjacent_sensitive_count,
            ordinary_count=ordinary_count,
            detail_gap=detail_gap,
            items=items,
        )

    def package_maintenance_decision_report(self, facts: FactSnapshot) -> PackageMaintenanceDecisionReport:
        updates = facts.package_state.upgradable_packages
        active_surface_ids = {surface.surface_id for surface in facts.detected_surfaces if surface.present}
        surface_posture = self.surface_posture_report(facts)
        surface_broad_maintenance_blocked = any(
            impact.action_id in {"run_security_maintenance", "run_full_maintenance"}
            for impact in surface_posture.blocked_actions
        )
        items: list[PackageMaintenanceDecisionItem] = []
        maintenance_candidate_count = 0
        manual_review_count = 0
        access_critical_count = 0
        adjacent_sensitive_count = 0

        for update in updates:
            related_surfaces = self._related_surfaces_for_package(update.package, active_surface_ids)
            access_impacts = access_impacts_for_package(update.package)
            source_review_reason = source_channel_review_reason(update.source_channel)
            rationale: list[str] = []
            if related_surfaces:
                adjacent_sensitive_count += 1
                rationale.append(f"Touches detected adjacent surfaces: {', '.join(related_surfaces)}.")
            if access_impacts:
                access_critical_count += 1
                rationale.append(f"Matches access-critical package hints: {', '.join(access_impacts)}.")
            if source_review_reason:
                rationale.append(source_review_reason)

            if related_surfaces or access_impacts or source_review_reason:
                decision = "manual-review"
                priority = "high"
                manual_review_count += 1
                summary = f"{update.summary or update.package} needs manual review before package maintenance."
            else:
                decision = "maintenance-window-candidate"
                priority = "normal"
                maintenance_candidate_count += 1
                summary = f"{update.summary or update.package} is an ordinary maintenance-window candidate."
                rationale.append("No detected adjacent surface or access-critical package hint matched this package.")

            if surface_broad_maintenance_blocked:
                rationale.append(
                    "Broad maintenance is currently blocked by surface policy; this classification is review-only until a controlled window exists."
                )

            items.append(
                PackageMaintenanceDecisionItem(
                    package=update.package,
                    decision=decision,
                    priority=priority,
                    summary=summary,
                    current_version=update.current_version,
                    candidate_version=update.candidate_version,
                    architecture=update.architecture,
                    source_channel=update.source_channel,
                    related_surfaces=related_surfaces,
                    access_impacts=access_impacts,
                    rationale=rationale,
                )
            )

        detail_gap = package_detail_gap(facts.package_state.pending_updates, updates)
        broad_maintenance_blocked = surface_broad_maintenance_blocked or manual_review_count > 0 or detail_gap
        notes = ["HostMate classifies update lanes; it does not mark packages as automatically safe."]
        if surface_broad_maintenance_blocked:
            notes.append("Broad maintenance remains blocked by current adjacent surface policy.")
        if manual_review_count:
            notes.append("Broad maintenance is blocked until manual-review package updates are explicitly scoped.")
        if detail_gap:
            notes.append("Broad maintenance is blocked because some pending updates were not available as package-level detail in this snapshot.")

        if facts.package_state.pending_updates == 0:
            headline = "No pending package updates need a maintenance decision in the current snapshot."
        elif manual_review_count:
            headline = "Some pending updates need manual review before any maintenance window."
        elif broad_maintenance_blocked:
            headline = "Pending updates look ordinary, but broad maintenance is still blocked by current host surfaces."
        elif items:
            headline = "Pending updates are classified as ordinary maintenance-window candidates."
        else:
            headline = "Pending updates exist, but HostMate could not classify package-level details from this snapshot."

        return PackageMaintenanceDecisionReport(
            headline=headline,
            pending_updates=facts.package_state.pending_updates,
            maintenance_candidate_count=maintenance_candidate_count,
            manual_review_count=manual_review_count,
            access_critical_count=access_critical_count,
            adjacent_sensitive_count=adjacent_sensitive_count,
            detail_gap=detail_gap,
            broad_maintenance_blocked=broad_maintenance_blocked,
            notes=notes,
            items=items,
        )

    @staticmethod
    def _timestamp_to_datetime(value: int | None) -> datetime | None:
        if value is None:
            return None
        return datetime.fromtimestamp(value, tz=timezone.utc)

    def package_awareness_report(self, facts: FactSnapshot) -> PackageAwarenessReport:
        reasons = facts.observation.change_reasons
        package_change_reasons = {
            "The dpkg package database changed since HostMate last observed it.",
            "Package activity was recorded since HostMate last observed it.",
            "Pending update count changed since HostMate last observed it.",
            "Reboot-required state changed since HostMate last observed it.",
        }
        metadata_change_reason = "APT metadata refresh state changed since HostMate last observed it."
        package_change_notes = [reason for reason in reasons if reason in package_change_reasons]
        metadata_changed = metadata_change_reason in reasons

        package_activity_markers = [
            marker
            for marker in (
                facts.state_markers.package_db_mtime,
                facts.state_markers.package_log_mtime,
                facts.state_markers.apt_history_mtime,
            )
            if marker is not None
        ]
        last_package_activity_at = self._timestamp_to_datetime(max(package_activity_markers)) if package_activity_markers else None
        last_apt_metadata_refresh_at = self._timestamp_to_datetime(facts.state_markers.apt_update_success_mtime)

        if facts.observation.previous_state_token is None:
            headline = "HostMate has not yet established a previous package-state baseline for comparison."
            notes = [
                "This is the first observation in the current HostMate state window, so package drift cannot be classified yet."
            ]
            status = "initial"
        elif package_change_notes:
            headline = "Package state changed outside HostMate's previous observation window."
            notes = package_change_notes
            if metadata_changed:
                notes = [*notes, metadata_change_reason]
            status = "external-package-change"
        elif metadata_changed:
            headline = "APT metadata refresh changed since HostMate last observed this host."
            notes = [metadata_change_reason]
            status = "apt-metadata-change"
        else:
            headline = "No package-state drift has been detected since HostMate last observed this host."
            notes = []
            status = "stable"

        return PackageAwarenessReport(
            status=status,
            headline=headline,
            notes=notes,
            external_package_change_detected=bool(package_change_notes),
            external_metadata_refresh_detected=metadata_changed,
            last_package_activity_at=last_package_activity_at,
            last_apt_metadata_refresh_at=last_apt_metadata_refresh_at,
            pending_updates=facts.package_state.pending_updates,
            reboot_required=facts.package_state.reboot_required,
            latest_history_entry=facts.package_state.last_history_entry,
            latest_change_entry=facts.package_state.latest_change_entry,
        )

    def validate_request_token(self, token: str | None) -> None:
        supplied = (token or "").strip()
        if not supplied or not secrets.compare_digest(supplied, self.request_token):
            raise ValueError("Invalid request token.")

    def issue_auth_session(
        self,
        *,
        subject: str = "operator",
        actor: str = "auth",
        now: datetime | None = None,
    ) -> CreatedSession:
        created = self.auth_session_store().create_session(subject=subject, now=now)
        self.audit_store.append(
            AuditEntry(
                event_type="auth.session.created",
                actor=actor,
                summary="Created operator session",
                payload={
                    "session_id": created.record.session_id,
                    "subject": created.record.subject,
                    "idle_expires_at": created.record.idle_expires_at.isoformat(),
                    "absolute_expires_at": created.record.absolute_expires_at.isoformat(),
                },
            )
        )
        return created

    def validate_auth_session(self, token: str | None, *, now: datetime | None = None) -> AuthSession | None:
        session_store = self.auth_session_store()
        session = session_store.validate_session(token, now=now)
        if session is not None:
            return session
        expired = session_store.expired_session_for_token(token, now=now)
        if expired is None:
            return None
        session_store.revoke_session(token, now=now)
        self.audit_store.append(
            AuditEntry(
                event_type="auth.session.expired",
                actor="auth",
                summary="Expired operator session",
                payload={
                    "session_id": expired.record.session_id,
                    "subject": expired.record.subject,
                    "reason": expired.reason,
                    "idle_expires_at": expired.record.idle_expires_at.isoformat(),
                    "absolute_expires_at": expired.record.absolute_expires_at.isoformat(),
                },
            )
        )
        return None

    def issue_csrf_token(self, *, session_id: str) -> CreatedCsrfToken:
        return self.auth_session_store().issue_csrf_token(session_id=session_id)

    def validate_csrf_token(self, *, session_id: str, token: str | None) -> bool:
        return self.auth_session_store().validate_csrf_token(session_id=session_id, token=token)

    def admin_password_configured(self) -> bool:
        return self.auth_credential_store().password_configured()

    def set_admin_password(
        self,
        password: str,
        *,
        actor: str = "auth",
        now: datetime | None = None,
    ) -> PasswordCredential:
        credential = self.auth_credential_store().set_password(password, now=now)
        self.audit_store.append(
            AuditEntry(
                event_type="auth.password.updated",
                actor=actor,
                summary="Updated operator password",
                payload={
                    "subject": credential.subject,
                    "updated_at": credential.updated_at.isoformat(),
                    "hash_scheme": "argon2id",
                },
            )
        )
        return credential

    def verify_admin_password(self, password: str) -> bool:
        return self.auth_credential_store().verify_password(password)

    def login_limited(self, *, source: str, subject: str = "operator", now: datetime | None = None) -> bool:
        return self.auth_login_throttle_store().limited(subject=subject, source=source, now=now)

    def record_failed_login(
        self,
        *,
        source: str,
        subject: str = "operator",
        actor: str = "auth",
        now: datetime | None = None,
    ) -> LoginThrottleState:
        state = self.auth_login_throttle_store().record_failure(subject=subject, source=source, now=now)
        payload: dict[str, object] = {
            "subject": state.subject,
            "source": state.source,
            "failure_count": state.failure_count,
        }
        if state.locked_until is not None:
            payload["locked_until"] = state.locked_until.isoformat()
        self.audit_store.append(
            AuditEntry(
                event_type="auth.login.rejected",
                actor=actor,
                summary="Rejected operator login",
                payload=payload,
            )
        )
        return state

    def record_throttled_login(
        self,
        *,
        source: str,
        subject: str = "operator",
        actor: str = "auth",
        now: datetime | None = None,
    ) -> LoginThrottleState:
        state = self.auth_login_throttle_store().get_state(subject=subject, source=source)
        payload: dict[str, object] = {
            "subject": state.subject,
            "source": state.source,
            "failure_count": state.failure_count,
        }
        if state.locked_until is not None:
            payload["locked_until"] = state.locked_until.isoformat()
        self.audit_store.append(
            AuditEntry(
                event_type="auth.login.throttled",
                actor=actor,
                summary="Throttled operator login",
                payload=payload,
            )
        )
        return state

    def clear_login_failures(self, *, source: str, subject: str = "operator") -> bool:
        return self.auth_login_throttle_store().clear(subject=subject, source=source)

    def revoke_auth_session(
        self,
        token: str | None,
        *,
        actor: str = "auth",
        now: datetime | None = None,
    ) -> bool:
        session = self.auth_session_store().validate_session(token, now=now)
        revoked = self.auth_session_store().revoke_session(token, now=now)
        if revoked:
            payload: dict[str, object] = {}
            if session is not None:
                payload["session_id"] = session.session_id
                payload["subject"] = session.subject
            self.audit_store.append(
                AuditEntry(
                    event_type="auth.session.revoked",
                    actor=actor,
                    summary="Revoked operator session",
                    payload=payload,
                )
            )
        return revoked

    def record_action_rejection(
        self,
        *,
        action_id: str | None,
        actor: str,
        reason: str,
        stage: str,
        route: str,
        observed_state_token: str | None = None,
    ) -> AuditEntry:
        normalized_action_id = (action_id or "").strip() or None
        payload = {
            "error": reason,
            "stage": stage,
            "route": route,
            "observed_state_token": (observed_state_token or "").strip(),
        }
        latest = self.audit_store.latest("action.rejected")
        if (
            latest is not None
            and latest.actor == actor
            and latest.action_id == normalized_action_id
            and all(str(latest.payload.get(key, "")) == str(payload[key]) for key in ACTION_REJECTION_COALESCE_KEYS)
        ):
            updated_payload = dict(latest.payload)
            updated_payload["repeat_count"] = self._payload_repeat_count(latest.payload) + 1
            updated_payload.setdefault("first_seen_at", latest.created_at.isoformat())
            updated_payload["last_seen_at"] = datetime.now(timezone.utc).isoformat()
            return self.audit_store.update_payload(latest, updated_payload)
        return self.audit_store.append(
            AuditEntry(
                event_type="action.rejected",
                actor=actor,
                action_id=normalized_action_id,
                summary="Rejected action mutation request",
                payload=payload,
            )
        )

    def attach_approval_token(self, preview):
        token = self.approval_tokens.issue(
            action_id=preview.action_id,
            observed_state_token=preview.observed_state_token,
        )
        return preview.model_copy(update={"approval_token": token})

    def preview_with_approval(self, action_id: str, facts: FactSnapshot):
        preview = self.action_service().preview(action_id, facts)
        return self.attach_approval_token(preview)

    def preview_catalog_with_approval(self, facts: FactSnapshot):
        previews = self.action_service().preview_catalog(facts)
        return {action_id: self.attach_approval_token(preview) for action_id, preview in previews.items()}

    def consume_approval_token(self, *, token: str | None, action_id: str, observed_state_token: str | None) -> None:
        self.approval_tokens.consume(
            token=token or "",
            action_id=action_id,
            observed_state_token=observed_state_token or "",
        )


def build_services() -> HostMateServices:
    return HostMateServices(
        settings_store=SettingsStore(),
        audit_store=AuditStore(),
        fact_collector=FactMonitor(),
    )
