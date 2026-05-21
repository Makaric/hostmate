from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import ipaddress
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field, SecretStr, field_validator

from .update_sources import DEFAULT_UPDATE_CHANNEL, normalize_update_channel, validate_update_manifest_url


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


JOURNALD_SIZE_SUFFIXES = {"K", "M", "G", "T", "P", "E"}
NOTIFICATION_EVENT_TYPES = (
    "action.execute",
    "action.blocked",
    "maintenance.run",
    "maintenance.blocked",
)


def normalize_journald_size(value: str) -> str:
    text = value.strip()
    if not text:
        raise ValueError("journald size cannot be empty")
    suffix = ""
    number = text
    if text[-1].isalpha():
        suffix = text[-1].upper()
        number = text[:-1]
        if suffix not in JOURNALD_SIZE_SUFFIXES:
            raise ValueError("journald size suffix must be one of K, M, G, T, P, or E")
    if not number or not number.isdecimal():
        raise ValueError("journald size must be an integer optionally followed by K, M, G, T, P, or E")
    if len(number) > 12:
        raise ValueError("journald size is too large")
    return f"{number}{suffix}"


def normalize_single_line_setting(value: str, field_name: str) -> str:
    text = value.strip()
    if not text:
        raise ValueError(f"{field_name} cannot be empty")
    if any(ord(character) < 32 or ord(character) == 127 for character in text):
        raise ValueError(f"{field_name} cannot contain control characters")
    return text


def loopback_bind_host(value: str) -> bool:
    text = value.strip().lower().rstrip(".")
    if text in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return bool(ipaddress.ip_address(text).is_loopback)
    except ValueError:
        return False


def normalize_loopback_bind_host(value: str, field_name: str = "bind_host") -> str:
    text = normalize_single_line_setting(value, field_name)
    if not loopback_bind_host(text):
        raise ValueError(f"{field_name} must be loopback-only for private beta")
    return text


def normalize_secret_setting(value: Any, field_name: str) -> Any:
    if value in (None, ""):
        return value
    text = value.get_secret_value() if isinstance(value, SecretStr) else str(value)
    if any(ord(character) < 32 or ord(character) == 127 for character in text):
        raise ValueError(f"{field_name} cannot contain control characters")
    return value


def normalize_notification_event_types(value: Any, field_name: str) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, str):
        raw_items: list[Any] = value.split(",")
    elif isinstance(value, list | tuple | set):
        raw_items = list(value)
    else:
        raise ValueError(f"{field_name} must be a list of notification event types")

    normalized: list[str] = []
    seen: set[str] = set()
    allowed = set(NOTIFICATION_EVENT_TYPES)
    for raw_item in raw_items:
        item = normalize_single_line_setting(str(raw_item), field_name)
        if item not in allowed:
            raise ValueError(f"{field_name} contains unsupported notification event type: {item}")
        if item not in seen:
            normalized.append(item)
            seen.add(item)
    return normalized


def normalize_https_webhook_url(value: str, field_name: str) -> str:
    text = normalize_single_line_setting(value, field_name)
    parsed = urlparse(text)
    if parsed.scheme != "https":
        raise ValueError(f"{field_name} must use https")
    if not parsed.hostname:
        raise ValueError(f"{field_name} must include a hostname")
    if parsed.username or parsed.password:
        raise ValueError(f"{field_name} cannot include credentials")
    if parsed.fragment:
        raise ValueError(f"{field_name} cannot include a fragment")
    host = parsed.hostname.strip().lower().rstrip(".")
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost") or host.endswith(".local"):
        raise ValueError(f"{field_name} cannot target localhost or local-only names")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return text
    if not public_webhook_ip_address(str(address)):
        raise ValueError(f"{field_name} cannot target non-public addresses")
    return text


def public_webhook_ip_address(value: str) -> bool:
    address = ipaddress.ip_address(value)
    return bool(address.is_global)


class OperationMode(str, Enum):
    OBSERVE = "observe"
    PROPOSE = "propose"
    EXECUTE = "execute"


class ControlLevel(str, Enum):
    RELAXED = "relaxed"
    BALANCED = "balanced"
    HARDCORE = "hardcore"


class MaintenanceProfile(str, Enum):
    PACKAGE_METADATA_REFRESH = "package-metadata-refresh"
    SECURITY_FIRST = "security-first"
    FULL_MAINTENANCE = "full-maintenance"


class MaintenanceInterval(str, Enum):
    HOURS_48 = "48h"
    HOURS_72 = "72h"

    @property
    def hours(self) -> int:
        return 48 if self is MaintenanceInterval.HOURS_48 else 72


class DistroInfo(BaseModel):
    id: str = "unknown"
    version_id: str | None = None
    pretty_name: str = "Unknown"
    supported: bool = False
    family: str = "unknown"


class DiskSnapshot(BaseModel):
    path: str
    total_bytes: int
    used_bytes: int
    free_bytes: int
    percent_used: float


class LogFinding(BaseModel):
    path: str
    size_bytes: int
    message: str


class SystemdUnitDetection(BaseModel):
    unit: str
    present: bool = False
    enabled_state: str = "unknown"
    active_state: str = "unknown"


class FailedSystemdUnitSummary(BaseModel):
    unit: str
    load: str = "unknown"
    active: str = "unknown"
    sub: str = "unknown"
    description: str = ""


class RuntimeWarningSummary(BaseModel):
    source: str = "journal"
    message: str


class RuntimeHealthSnapshot(BaseModel):
    load_1m: float | None = None
    load_5m: float | None = None
    load_15m: float | None = None
    cpu_count: int | None = None
    memory_total_bytes: int | None = None
    memory_available_bytes: int | None = None
    memory_available_percent: float | None = None
    failed_units: list[FailedSystemdUnitSummary] = Field(default_factory=list)
    recent_errors: list[RuntimeWarningSummary] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class SurfaceResourceSummary(BaseModel):
    kind: str
    title: str
    status: str = "informational"
    details: list[str] = Field(default_factory=list)


class HostSurfaceDetection(BaseModel):
    surface_id: str
    title: str
    category: str
    present: bool = False
    active: bool = False
    summary: str | None = None
    details: list[str] = Field(default_factory=list)
    resources: list[SurfaceResourceSummary] = Field(default_factory=list)
    units: list[SystemdUnitDetection] = Field(default_factory=list)
    interference_notes: list[str] = Field(default_factory=list)


class PackageHistoryEntry(BaseModel):
    start_at: str | None = None
    end_at: str | None = None
    commandline: str | None = None
    requested_by: str | None = None
    actions: list[str] = Field(default_factory=list)


class PackageChangeEntry(BaseModel):
    source: str
    timestamp: str | None = None
    action: str | None = None
    package: str | None = None
    from_version: str | None = None
    to_version: str | None = None
    summary: str = ""


class PendingPackageUpdate(BaseModel):
    package: str
    source_channel: str | None = None
    candidate_version: str | None = None
    current_version: str | None = None
    architecture: str | None = None
    summary: str = ""


class PackageState(BaseModel):
    pending_updates: int = 0
    reboot_required: bool = False
    package_manager: str = "unknown"
    last_history_entry: PackageHistoryEntry | None = None
    latest_change_entry: PackageChangeEntry | None = None
    upgradable_packages: list[PendingPackageUpdate] = Field(default_factory=list)


class SystemStateMarkers(BaseModel):
    distro_id: str = "unknown"
    distro_version_id: str | None = None
    supported_for_execute: bool = False
    pending_updates: int = 0
    reboot_required: bool = False
    logrotate_present: bool = False
    boot_id: str | None = None
    package_db_mtime: int | None = None
    package_log_mtime: int | None = None
    apt_history_mtime: int | None = None
    apt_update_success_mtime: int | None = None
    failed_systemd_units: list[str] = Field(default_factory=list)


class FactObservation(BaseModel):
    state_token: str = ""
    previous_state_token: str | None = None
    previous_collected_at: datetime | None = None
    changed_since_last_observation: bool = False
    change_reasons: list[str] = Field(default_factory=list)
    max_safe_age_seconds: int = 300


class FactStateRecord(BaseModel):
    collected_at: datetime
    state_token: str
    state_markers: SystemStateMarkers = Field(default_factory=SystemStateMarkers)


class FactSnapshot(BaseModel):
    collected_at: datetime = Field(default_factory=utc_now)
    host: str
    distro: DistroInfo
    supported_for_execute: bool
    disk_root: DiskSnapshot | None = None
    disk_var_log: DiskSnapshot | None = None
    journal_usage_bytes: int | None = None
    package_state: PackageState = Field(default_factory=PackageState)
    oversized_logs: list[LogFinding] = Field(default_factory=list)
    logrotate_present: bool = False
    logrotate_status_path: str | None = None
    detected_surfaces: list[HostSurfaceDetection] = Field(default_factory=list)
    runtime_health: RuntimeHealthSnapshot = Field(default_factory=RuntimeHealthSnapshot)
    state_markers: SystemStateMarkers = Field(default_factory=SystemStateMarkers)
    observation: FactObservation = Field(default_factory=FactObservation)
    notes: list[str] = Field(default_factory=list)

    def age_seconds(self, now: datetime | None = None) -> int:
        current = now or utc_now()
        return max(0, int((current - self.collected_at).total_seconds()))

    def is_stale(self, now: datetime | None = None) -> bool:
        return self.age_seconds(now) > self.observation.max_safe_age_seconds


class CommandResult(BaseModel):
    ok: bool
    command: list[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0


class MaintenancePreflight(BaseModel):
    ok: bool
    reasons: list[str] = Field(default_factory=list)


class MaintenanceReport(BaseModel):
    profile: MaintenanceProfile
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None
    preflight: MaintenancePreflight
    command_results: list[CommandResult] = Field(default_factory=list)
    reboot_required: bool = False
    package_summary: str = ""
    cleanup_summary: str = ""
    notes: list[str] = Field(default_factory=list)


class PlannedCommand(BaseModel):
    command: list[str]
    timeout: int
    summary: str = ""


class ActionDefinition(BaseModel):
    action_id: str
    title: str
    description: str
    dangerous: bool = False
    requires_supported_distro: bool = True
    confirmation_text: str
    broad_host_maintenance: bool = False
    mutates_packages: bool = False


class ActionProposal(BaseModel):
    action_id: str
    title: str
    rationale: str
    risk: str
    requires_confirmation: bool = True


class ActionPreview(BaseModel):
    action_id: str
    title: str
    description: str
    dangerous: bool = False
    confirmation_text: str
    preflight: MaintenancePreflight | None = None
    planned_commands: list[PlannedCommand] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    execution_blocked_reasons: list[str] = Field(default_factory=list)
    can_execute: bool = False
    requires_confirmation: bool = True
    facts_collected_at: datetime | None = None
    observed_state_token: str = ""
    stale_state_warning: str | None = None
    state_change_reasons: list[str] = Field(default_factory=list)
    checkpoint_note: str | None = None
    approval_token: str = Field(default="", exclude=True)


class CheckpointRecord(BaseModel):
    checkpoint_id: str
    created_at: datetime = Field(default_factory=utc_now)
    action_id: str
    actor: str
    host: str
    observed_state_token: str
    directory: str
    manifest_path: str
    warnings: list[str] = Field(default_factory=list)


class MaintenanceCheckpointSummary(BaseModel):
    checkpoint_id: str
    created_at: datetime | None = None
    action_id: str | None = None
    actor: str | None = None
    directory: str
    manifest_path: str | None = None
    warnings: list[str] = Field(default_factory=list)


class MaintenanceEventSummary(BaseModel):
    status: str
    event_type: str
    action_id: str | None = None
    actor: str | None = None
    summary: str
    created_at: datetime
    maintenance_profile: str | None = None
    error: str | None = None
    checkpoint: MaintenanceCheckpointSummary | None = None


class MaintenanceStatusReport(BaseModel):
    latest_outcome: MaintenanceEventSummary | None = None
    latest_blocked: MaintenanceEventSummary | None = None
    latest_checkpoint: MaintenanceCheckpointSummary | None = None


class DataFlowChannel(BaseModel):
    channel_id: str
    title: str
    scope: str
    status: str
    destination: str
    transport: str
    encryption: str
    trigger: str
    data_sent: list[str] = Field(default_factory=list)
    secrets_used: list[str] = Field(default_factory=list)
    operator_action: str
    risks: list[str] = Field(default_factory=list)


class DataFlowReport(BaseModel):
    headline: str = ""
    channel_count: int = 0
    external_active_count: int = 0
    external_available_count: int = 0
    blocked_count: int = 0
    local_only_count: int = 0
    inbound_count: int = 0
    channels: list[DataFlowChannel] = Field(default_factory=list)


class SurfaceCategorySummary(BaseModel):
    category: str
    present_count: int = 0
    active_count: int = 0
    titles: list[str] = Field(default_factory=list)


class SurfaceActionImpact(BaseModel):
    action_id: str
    title: str
    status: str
    summary: str
    notes: list[str] = Field(default_factory=list)
    blocked_reasons: list[str] = Field(default_factory=list)


class SurfacePostureReport(BaseModel):
    headline: str = ""
    total_present: int = 0
    active_count: int = 0
    categories: list[SurfaceCategorySummary] = Field(default_factory=list)
    active_surfaces: list[str] = Field(default_factory=list)
    boundary_notes: list[str] = Field(default_factory=list)
    blocked_actions: list[SurfaceActionImpact] = Field(default_factory=list)
    caution_actions: list[SurfaceActionImpact] = Field(default_factory=list)
    unaffected_actions: list[SurfaceActionImpact] = Field(default_factory=list)


class AdjacentGuidanceItem(BaseModel):
    guidance_id: str
    severity: str
    title: str
    summary: str
    rationale: list[str] = Field(default_factory=list)
    related_surfaces: list[str] = Field(default_factory=list)


class AdjacentGuidanceReport(BaseModel):
    headline: str = ""
    action_required_count: int = 0
    caution_count: int = 0
    protective_count: int = 0
    items: list[AdjacentGuidanceItem] = Field(default_factory=list)


class AdjacentProposalItem(BaseModel):
    proposal_id: str
    priority: str
    title: str
    summary: str
    operator_action: str
    signals: list[str] = Field(default_factory=list)


class AdjacentProposalReport(BaseModel):
    headline: str = ""
    urgent_count: int = 0
    review_count: int = 0
    watch_count: int = 0
    items: list[AdjacentProposalItem] = Field(default_factory=list)


class OperatorInboxItem(BaseModel):
    inbox_id: str
    lane: str
    title: str
    summary: str
    operator_action: str
    signals: list[str] = Field(default_factory=list)


class OperatorInboxReport(BaseModel):
    headline: str = ""
    changed_count: int = 0
    blocked_count: int = 0
    review_count: int = 0
    watch_count: int = 0
    changed_now: list[OperatorInboxItem] = Field(default_factory=list)
    blocked_now: list[OperatorInboxItem] = Field(default_factory=list)
    review_next: list[OperatorInboxItem] = Field(default_factory=list)
    watch_items: list[OperatorInboxItem] = Field(default_factory=list)


class HostHealthItem(BaseModel):
    health_id: str
    severity: str
    title: str
    summary: str
    signals: list[str] = Field(default_factory=list)


class HostHealthReport(BaseModel):
    status: str = "ok"
    headline: str = ""
    load_status: str = "unknown"
    memory_status: str = "unknown"
    failed_unit_count: int = 0
    recent_error_count: int = 0
    items: list[HostHealthItem] = Field(default_factory=list)


class MaintenanceReadinessItem(BaseModel):
    readiness_id: str
    severity: str
    title: str
    summary: str
    operator_action: str
    signals: list[str] = Field(default_factory=list)


class MaintenanceReadinessReport(BaseModel):
    status: str = "ready"
    headline: str = ""
    execution_mode: str = ""
    control_level: str = ""
    supported_for_execute: bool = False
    fact_age_seconds: int = 0
    fact_stale: bool = False
    broad_maintenance_blocked: bool = False
    scoped_metadata_refresh_available: bool = False
    blocker_count: int = 0
    review_count: int = 0
    watch_count: int = 0
    items: list[MaintenanceReadinessItem] = Field(default_factory=list)


class AuditEventTypeCount(BaseModel):
    event_type: str
    count: int = 0


class AuditHealthReport(BaseModel):
    status: str = "ok"
    headline: str = ""
    db_path: str = ""
    db_size_bytes: int = 0
    wal_size_bytes: int = 0
    shm_size_bytes: int = 0
    total_storage_bytes: int = 0
    entry_count: int = 0
    oldest_entry_at: datetime | None = None
    newest_entry_at: datetime | None = None
    event_type_counts: list[AuditEventTypeCount] = Field(default_factory=list)
    rejected_attempt_rows: int = 0
    rejected_attempt_total: int = 0
    notes: list[str] = Field(default_factory=list)


class AuditTrailItem(BaseModel):
    id: int | None = None
    created_at: datetime
    event_type: str
    actor: str
    action_id: str | None = None
    summary: str
    severity: str = "info"
    repeat_count: int = 1
    flags: list[str] = Field(default_factory=list)
    payload_summary: list[str] = Field(default_factory=list)


class AuditTrailReport(BaseModel):
    headline: str = ""
    total_returned: int = 0
    latest_event_at: datetime | None = None
    latest_event_type: str | None = None
    action_execute_count: int = 0
    action_blocked_count: int = 0
    action_rejected_count: int = 0
    repeated_attempt_count: int = 0
    items: list[AuditTrailItem] = Field(default_factory=list)


class InboundQuarantineItem(BaseModel):
    id: int
    created_at: datetime
    kind: str
    status: str = "pending_review"
    decision: str = ""
    replay_id: str = ""
    payload_sha256: str = ""
    payload_bytes: int = 0
    top_level_keys: list[str] = Field(default_factory=list)
    client_host: str = ""
    operator_action: str = "Review locally; this item is not executable."


class InboundQuarantineReport(BaseModel):
    headline: str = ""
    pending_count: int = 0
    reviewed_count: int = 0
    total_returned: int = 0
    items: list[InboundQuarantineItem] = Field(default_factory=list)


class InboundIntentCandidateItem(BaseModel):
    id: int
    created_at: datetime
    source_quarantine_entry_id: int
    kind: str
    status: str = "needs_local_spec"
    replay_id: str = ""
    payload_sha256: str = ""
    top_level_keys: list[str] = Field(default_factory=list)
    operator_action: str = "Draft and review a local safe-intent specification before any command mapping exists."


class InboundIntentCandidateReport(BaseModel):
    headline: str = ""
    candidate_count: int = 0
    total_returned: int = 0
    items: list[InboundIntentCandidateItem] = Field(default_factory=list)


class InboundIntentSpecDraftItem(BaseModel):
    id: int
    created_at: datetime
    candidate_entry_id: int
    kind: str
    status: str = "spec_draft"
    title: str
    goal: str
    constraints: str = ""
    review_decision: str = ""
    execution_enabled: bool = False
    operator_action: str = "Review this draft locally; it is not connected to any executable action."


class InboundIntentSpecDraftReport(BaseModel):
    headline: str = ""
    draft_count: int = 0
    total_returned: int = 0
    items: list[InboundIntentSpecDraftItem] = Field(default_factory=list)


class PackageAwarenessReport(BaseModel):
    status: str = "initial"
    headline: str = ""
    notes: list[str] = Field(default_factory=list)
    external_package_change_detected: bool = False
    external_metadata_refresh_detected: bool = False
    last_package_activity_at: datetime | None = None
    last_apt_metadata_refresh_at: datetime | None = None
    pending_updates: int = 0
    reboot_required: bool = False
    latest_history_entry: PackageHistoryEntry | None = None
    latest_change_entry: PackageChangeEntry | None = None


class PackageUpdateReviewItem(BaseModel):
    package: str
    priority: str = "normal"
    summary: str
    current_version: str | None = None
    candidate_version: str | None = None
    architecture: str | None = None
    source_channel: str | None = None
    related_surfaces: list[str] = Field(default_factory=list)


class PackageUpdateReviewReport(BaseModel):
    headline: str = ""
    pending_updates: int = 0
    detailed_count: int = 0
    adjacent_sensitive_count: int = 0
    ordinary_count: int = 0
    detail_gap: bool = False
    items: list[PackageUpdateReviewItem] = Field(default_factory=list)


class HostMateUpdateStatus(BaseModel):
    ok: bool = True
    status: str = "source_unconfigured"
    channel: str = "stable"
    current_version: str
    latest_version: str | None = None
    security_version: str | None = None
    release_notes_url: str | None = None
    download_url: str | None = None
    signature_url: str | None = None
    artifact_sha256: str | None = None
    manifest_published_at: str | None = None
    manifest_expires_at: str | None = None
    verification_ready: bool = False
    source_kind: str = "none"
    source_trusted: bool = False
    operator_action: str = "configure_update_source"
    message: str = ""
    notes: list[str] = Field(default_factory=list)


class PackageMaintenanceDecisionItem(BaseModel):
    package: str
    decision: str
    priority: str = "normal"
    summary: str
    current_version: str | None = None
    candidate_version: str | None = None
    architecture: str | None = None
    source_channel: str | None = None
    related_surfaces: list[str] = Field(default_factory=list)
    access_impacts: list[str] = Field(default_factory=list)
    rationale: list[str] = Field(default_factory=list)


class PackageMaintenanceDecisionReport(BaseModel):
    headline: str = ""
    pending_updates: int = 0
    maintenance_candidate_count: int = 0
    manual_review_count: int = 0
    access_critical_count: int = 0
    adjacent_sensitive_count: int = 0
    detail_gap: bool = False
    broad_maintenance_blocked: bool = False
    notes: list[str] = Field(default_factory=list)
    items: list[PackageMaintenanceDecisionItem] = Field(default_factory=list)


class ScopedRefreshCommandOutcome(BaseModel):
    command: list[str] = Field(default_factory=list)
    ok: bool = False
    returncode: int = 0
    duration_ms: int = 0


class ScopedMetadataRefreshReport(BaseModel):
    status: str = "not-run"
    headline: str = ""
    latest_run_at: datetime | None = None
    completed_at: datetime | None = None
    actor: str | None = None
    package_summary: str | None = None
    cleanup_summary: str | None = None
    latest_apt_metadata_refresh_at: datetime | None = None
    command_results: list[ScopedRefreshCommandOutcome] = Field(default_factory=list)
    broad_maintenance_blocked: bool = False
    blocked_broad_actions: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class AuditEntry(BaseModel):
    id: int | None = None
    created_at: datetime = Field(default_factory=utc_now)
    event_type: str
    actor: str
    action_id: str | None = None
    summary: str
    payload: dict[str, Any] = Field(default_factory=dict)


class HostMateSettings(BaseModel):
    bind_host: str = "127.0.0.1"
    bind_port: int = Field(default=8765, ge=1, le=65535)
    operation_mode: OperationMode = OperationMode.PROPOSE
    control_level: ControlLevel = ControlLevel.BALANCED
    maintenance_profile: MaintenanceProfile = MaintenanceProfile.PACKAGE_METADATA_REFRESH
    maintenance_interval: MaintenanceInterval = MaintenanceInterval.HOURS_72
    hostmate_update_channel: str = DEFAULT_UPDATE_CHANNEL
    hostmate_update_manifest_url: str = ""
    inbound_telegram_webhook_enabled: bool = False
    inbound_telegram_webhook_secret: SecretStr | None = None
    inbound_operator_webhook_enabled: bool = False
    inbound_operator_webhook_secret: SecretStr | None = None
    journald_max_use: str = "500M"
    journald_keep_free: str = "200M"
    oversized_log_threshold_bytes: int = 100 * 1024 * 1024
    llm_enabled: bool = False
    openai_model: str = "gpt-5.4-mini"
    openai_api_key: SecretStr | None = None
    llm_send_full_facts: bool = False
    notification_email_enabled: bool = False
    notification_email_smtp_host: str = ""
    notification_email_smtp_port: int = 587
    notification_email_smtp_starttls: bool = True
    notification_email_smtp_ssl: bool = False
    notification_email_username: str = ""
    notification_email_password: SecretStr | None = None
    notification_email_from: str = ""
    notification_email_to: str = ""
    notification_telegram_enabled: bool = False
    notification_telegram_bot_token: SecretStr | None = None
    notification_telegram_chat_id: str = ""
    notification_webhook_enabled: bool = False
    notification_webhook_url: str = ""
    notification_webhook_secret: SecretStr | None = None
    notification_email_event_types: list[str] = Field(default_factory=list)
    notification_telegram_event_types: list[str] = Field(default_factory=list)
    notification_webhook_event_types: list[str] = Field(default_factory=list)
    notification_event_action_executed: bool = True
    notification_event_action_blocked: bool = True
    notification_event_maintenance_completed: bool = True
    notification_event_maintenance_blocked: bool = True
    notification_duplicate_cooldown_seconds: int = 300
    tailscale_hint: bool = True
    onboarding_complete: bool = False

    @field_validator("bind_host")
    @classmethod
    def _validate_bind_host(cls, value: str) -> str:
        return normalize_loopback_bind_host(value)

    @field_validator("journald_max_use", "journald_keep_free")
    @classmethod
    def _validate_journald_size(cls, value: str) -> str:
        return normalize_journald_size(value)

    @field_validator("hostmate_update_channel")
    @classmethod
    def _validate_hostmate_update_channel(cls, value: str) -> str:
        return normalize_update_channel(value)

    @field_validator("hostmate_update_manifest_url")
    @classmethod
    def _validate_hostmate_update_manifest_url(cls, value: str) -> str:
        text = value.strip()
        return validate_update_manifest_url(text, "hostmate_update_manifest_url") if text else ""

    @field_validator(
        "openai_model",
        "notification_email_smtp_host",
        "notification_email_username",
        "notification_email_from",
        "notification_email_to",
        "notification_telegram_chat_id",
    )
    @classmethod
    def _validate_single_line_settings(cls, value: str, info) -> str:
        if value == "":
            return value
        return normalize_single_line_setting(value, info.field_name)

    @field_validator("notification_webhook_url")
    @classmethod
    def _validate_webhook_url(cls, value: str) -> str:
        if value == "":
            return value
        return normalize_https_webhook_url(value, "notification_webhook_url")

    @field_validator("notification_email_smtp_port")
    @classmethod
    def _validate_smtp_port(cls, value: int) -> int:
        if value < 1 or value > 65535:
            raise ValueError("notification_email_smtp_port must be between 1 and 65535")
        return value

    @field_validator("notification_duplicate_cooldown_seconds")
    @classmethod
    def _validate_notification_cooldown(cls, value: int) -> int:
        if value < 0 or value > 86400:
            raise ValueError("notification_duplicate_cooldown_seconds must be between 0 and 86400")
        return value

    @field_validator(
        "notification_email_event_types",
        "notification_telegram_event_types",
        "notification_webhook_event_types",
        mode="before",
    )
    @classmethod
    def _validate_notification_event_types(cls, value: Any, info) -> list[str]:
        return normalize_notification_event_types(value, info.field_name)

    @field_validator(
        "openai_api_key",
        "notification_email_password",
        "notification_telegram_bot_token",
        "notification_webhook_secret",
        "inbound_telegram_webhook_secret",
        "inbound_operator_webhook_secret",
        mode="before",
    )
    @classmethod
    def _validate_secrets(cls, value: Any, info) -> Any:
        return normalize_secret_setting(value, info.field_name)

    def redacted(self) -> dict[str, Any]:
        data = self.model_dump()
        data["openai_api_key"] = "configured" if self.openai_api_key else ""
        data["notification_email_password"] = "configured" if self.notification_email_password else ""
        data["notification_telegram_bot_token"] = "configured" if self.notification_telegram_bot_token else ""
        data["notification_webhook_url"] = "configured" if self.notification_webhook_url else ""
        data["notification_webhook_secret"] = "configured" if self.notification_webhook_secret else ""
        data["inbound_telegram_webhook_secret"] = "configured" if self.inbound_telegram_webhook_secret else ""
        data["inbound_operator_webhook_secret"] = "configured" if self.inbound_operator_webhook_secret else ""
        return data

    def with_updates(self, **updates: Any) -> "HostMateSettings":
        payload = self.model_dump()
        payload.update(updates)
        return HostMateSettings.model_validate(payload)
