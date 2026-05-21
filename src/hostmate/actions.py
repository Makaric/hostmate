from __future__ import annotations

from dataclasses import dataclass

from .audit import AuditStore
from .checkpoints import CheckpointError, CheckpointManager
from .maintenance import MaintenancePlanner
from .models import (
    ActionDefinition,
    ActionPreview,
    ActionProposal,
    AuditEntry,
    FactSnapshot,
    HostMateSettings,
    OperationMode,
)
from .package_policy import manual_review_updates, package_detail_gap
from .privileged import (
    ExecutionBackend,
    LocalPlannerExecutor,
    PrivilegedExecutionError,
    ROOT_REQUIRED_REASON,
)


class ActionPolicyError(RuntimeError):
    pass


STALE_FACTS_REASON = "Facts are older than the safe execution window. Refresh the current snapshot before executing actions."
DRIFTED_APPROVAL_REASON = (
    "Host state changed after this action was reviewed. Refresh the current facts and preview again before execution."
)
VPN_MAINTENANCE_BLOCK_REASON = (
    "Active VPN-related services are present. Broad package maintenance is blocked until HostMate has an explicitly scoped VPN-aware maintenance path."
)
PACKAGE_MANUAL_REVIEW_BLOCK_REASON = (
    "Pending package updates include manual-review items. Broad package maintenance is blocked until those updates are reviewed or explicitly scoped."
)
PACKAGE_DETAIL_GAP_BLOCK_REASON = (
    "Pending package update detail is incomplete. Broad package maintenance is blocked until HostMate can classify every pending package."
)


def default_action_catalog() -> dict[str, ActionDefinition]:
    return {
        "refresh_package_metadata": ActionDefinition(
            action_id="refresh_package_metadata",
            title="Refresh package metadata",
            description="Run apt-get update only, refreshing package indexes without installing, removing, or upgrading packages.",
            dangerous=True,
            confirmation_text="Refresh package metadata now without installing package updates?",
        ),
        "run_security_maintenance": ActionDefinition(
            action_id="run_security_maintenance",
            title="Security-first maintenance",
            description="Refresh package metadata, run unattended-upgrades, clean caches, and vacuum archived journal logs.",
            dangerous=True,
            confirmation_text="Run the security-first maintenance profile now?",
            broad_host_maintenance=True,
            mutates_packages=True,
        ),
        "run_full_maintenance": ActionDefinition(
            action_id="run_full_maintenance",
            title="Full maintenance",
            description="Run apt-get update/upgrade/autoremove/autoclean and then vacuum archived journal logs.",
            dangerous=True,
            confirmation_text="Run full maintenance now? This may install non-security updates.",
            broad_host_maintenance=True,
            mutates_packages=True,
        ),
        "rotate_journal": ActionDefinition(
            action_id="rotate_journal",
            title="Rotate and vacuum journal",
            description="Rotate active journals and vacuum archived journal files to the configured size threshold.",
            dangerous=False,
            confirmation_text="Rotate and vacuum journal logs now?",
        ),
    }


@dataclass
class ActionService:
    planner: MaintenancePlanner
    audit: AuditStore
    mode: OperationMode
    executor: ExecutionBackend | None = None
    checkpoint_manager: CheckpointManager | None = None
    settings: HostMateSettings | None = None

    def __post_init__(self) -> None:
        if self.executor is None:
            self.executor = LocalPlannerExecutor(self.planner)
        if self.settings is None:
            self.settings = HostMateSettings()

    def catalog(self) -> dict[str, ActionDefinition]:
        return default_action_catalog()

    def ensure_allowed(self, action_id: str, facts: FactSnapshot) -> ActionDefinition:
        definition = self.catalog().get(action_id)
        if definition is None:
            raise ActionPolicyError(f"Unknown action '{action_id}'.")
        if definition.requires_supported_distro and not facts.supported_for_execute:
            raise ActionPolicyError("Execution is disabled on unsupported distros.")
        return definition

    def _block_execution(
        self,
        *,
        definition: ActionDefinition,
        actor: str,
        reason: str,
        facts: FactSnapshot,
        confirmed: bool,
        submitted_state_token: str = "",
        preview: ActionPreview | None = None,
    ) -> None:
        payload = {
            "error": reason,
            "submitted_state_token": submitted_state_token,
            "current_state_token": facts.observation.state_token,
            "confirmed": confirmed,
            "facts_collected_at": facts.collected_at.isoformat(),
            "state_change_reasons": facts.observation.change_reasons,
        }
        if preview is not None:
            payload["preview"] = preview.model_dump(mode="json")
        self.audit.append(
            AuditEntry(
                event_type="action.blocked",
                actor=actor,
                action_id=definition.action_id,
                summary=f"Blocked {definition.title}",
                payload=payload,
            )
        )
        raise ActionPolicyError(reason)

    def _surface_policy(self, definition: ActionDefinition, facts: FactSnapshot) -> tuple[list[str], list[str]]:
        notes: list[str] = []
        execution_blocked_reasons: list[str] = []
        surfaces = {surface.surface_id: surface for surface in facts.detected_surfaces if surface.present}

        if not definition.broad_host_maintenance:
            return notes, execution_blocked_reasons

        active_adjacent: list[str] = []
        for surface_id in ("docker", "compose", "nginx", "caddy", "apache", "fail2ban", "ufw", "external_control_planes"):
            surface = surfaces.get(surface_id)
            if surface is None:
                continue
            if surface.active or surface.present:
                active_adjacent.append(surface.title)
        if active_adjacent:
            ordered = ", ".join(active_adjacent)
            notes.append(
                "Adjacent host surfaces detected: "
                f"{ordered}. Broad maintenance may restart or perturb those services. "
                "HostMate will not take ownership of them; validate those stacks separately before and after execution."
            )

        vpn_surface = surfaces.get("vpn")
        if definition.mutates_packages and vpn_surface is not None and vpn_surface.active:
            execution_blocked_reasons.append(VPN_MAINTENANCE_BLOCK_REASON)
            notes.append(
                "An active VPN surface was detected. HostMate treats generic package maintenance as too risky here because service restarts can cut off tunnel-dependent access."
            )

        if definition.mutates_packages:
            active_surface_ids = set(surfaces)
            manual_updates = manual_review_updates(facts.package_state.upgradable_packages, active_surface_ids)
            if manual_updates:
                execution_blocked_reasons.append(PACKAGE_MANUAL_REVIEW_BLOCK_REASON)
                summaries: list[str] = []
                for update, related_surfaces, access_impacts, source_review_reason in manual_updates[:5]:
                    context = []
                    if related_surfaces:
                        context.append(f"surfaces: {', '.join(related_surfaces)}")
                    if access_impacts:
                        context.append(f"access impacts: {', '.join(access_impacts)}")
                    if source_review_reason:
                        context.append(f"source: {update.source_channel}")
                    suffix = f" ({'; '.join(context)})" if context else ""
                    summaries.append(f"{update.package}{suffix}")
                notes.append(
                    "Manual-review package updates detected: "
                    f"{', '.join(summaries)}. HostMate will not run generic broad package maintenance over this set."
                )
            if package_detail_gap(facts.package_state.pending_updates, facts.package_state.upgradable_packages):
                execution_blocked_reasons.append(PACKAGE_DETAIL_GAP_BLOCK_REASON)
                notes.append(
                    "HostMate sees more pending updates than it can describe individually. Generic package maintenance is blocked until the package queue can be fully classified."
                )

        return notes, execution_blocked_reasons

    def preview(self, action_id: str, facts: FactSnapshot) -> ActionPreview:
        definition = self.catalog().get(action_id)
        if definition is None:
            raise ActionPolicyError(f"Unknown action '{action_id}'.")
        preflight = None
        planned_commands = []
        notes: list[str] = []
        execution_blocked_reasons: list[str] = []
        stale_state_warning: str | None = None
        state_change_reasons = list(facts.observation.change_reasons)
        if definition.requires_supported_distro and not facts.supported_for_execute:
            execution_blocked_reasons.append("Execution is disabled on unsupported distros.")
        if action_id == "refresh_package_metadata":
            preflight = self.planner.preflight()
            planned_commands = self.planner.package_metadata_refresh_commands()
            notes.append(
                "Scoped maintenance path: refreshes APT indexes only and does not install packages or restart services."
            )
        elif action_id == "run_security_maintenance":
            preflight = self.planner.preflight()
            planned_commands = self.planner.security_first_commands()
            notes.append("Security-first uses unattended-upgrade plus cache and journal cleanup.")
        elif action_id == "run_full_maintenance":
            preflight = self.planner.preflight()
            planned_commands = self.planner.full_maintenance_commands()
            notes.append("Full maintenance uses the exact noninteractive apt update/upgrade/autoremove/autoclean chain.")
        elif action_id == "rotate_journal":
            preflight = self.planner.preflight()
            planned_commands = self.planner.journal_cleanup_commands()
            notes.append("This action does not change packages; it only rotates and trims journald archives.")
        else:
            raise ActionPolicyError(f"No preview handler for '{action_id}'.")
        if self.executor is not None and self.executor.provides_privileged_execution and preflight:
            filtered_reasons = [reason for reason in preflight.reasons if reason != ROOT_REQUIRED_REASON]
            preflight = preflight.model_copy(update={"ok": not filtered_reasons, "reasons": filtered_reasons})
        if facts.observation.changed_since_last_observation:
            stale_state_warning = "HostMate detected actionable system drift since the previous observation. Review the current snapshot before acting."
            notes.append(stale_state_warning)
        surface_notes, surface_blocked_reasons = self._surface_policy(definition, facts)
        notes.extend(surface_notes)
        checkpoint_note = None
        if definition.broad_host_maintenance:
            checkpoint_note = "HostMate will create a pre-execution checkpoint bundle before this action runs."
            notes.append(checkpoint_note)
        if facts.is_stale():
            stale_state_warning = STALE_FACTS_REASON
            execution_blocked_reasons.append(STALE_FACTS_REASON)
        if self.mode is not OperationMode.EXECUTE:
            execution_blocked_reasons.append("Current mode is not EXECUTE.")
        if preflight and not preflight.ok:
            execution_blocked_reasons.extend(preflight.reasons)
        execution_blocked_reasons.extend(surface_blocked_reasons)
        return ActionPreview(
            action_id=definition.action_id,
            title=definition.title,
            description=definition.description,
            dangerous=definition.dangerous,
            confirmation_text=definition.confirmation_text,
            preflight=preflight,
            planned_commands=planned_commands,
            notes=notes,
            execution_blocked_reasons=execution_blocked_reasons,
            can_execute=not execution_blocked_reasons,
            requires_confirmation=definition.dangerous,
            facts_collected_at=facts.collected_at,
            observed_state_token=facts.observation.state_token,
            stale_state_warning=stale_state_warning,
            state_change_reasons=state_change_reasons,
            checkpoint_note=checkpoint_note,
        )

    def preview_catalog(self, facts: FactSnapshot) -> dict[str, ActionPreview]:
        return {action_id: self.preview(action_id, facts) for action_id in self.catalog()}

    def request(
        self,
        action_id: str,
        facts: FactSnapshot,
        actor: str = "ui",
        observed_state_token: str | None = None,
    ) -> ActionPreview:
        preview = self.preview(action_id, facts)
        submitted_state_token = (observed_state_token or "").strip() or preview.observed_state_token
        self.audit.append(
            AuditEntry(
                event_type="action.requested",
                actor=actor,
                action_id=action_id,
                summary=f"Requested {preview.title}",
                payload={
                    **preview.model_dump(mode="json"),
                    "submitted_state_token": submitted_state_token,
                    "state_changed_before_request": submitted_state_token != preview.observed_state_token,
                },
            )
        )
        return preview

    def execute(
        self,
        action_id: str,
        facts: FactSnapshot,
        actor: str = "ui",
        confirmed: bool = False,
        observed_state_token: str | None = None,
    ) -> dict[str, object]:
        definition = self.catalog().get(action_id)
        if definition is None:
            raise ActionPolicyError(f"Unknown action '{action_id}'.")
        submitted_state_token = (observed_state_token or "").strip()
        if definition.requires_supported_distro and not facts.supported_for_execute:
            self._block_execution(
                definition=definition,
                actor=actor,
                reason="Execution is disabled on unsupported distros.",
                facts=facts,
                confirmed=confirmed,
                submitted_state_token=submitted_state_token,
            )
        if facts.is_stale():
            self._block_execution(
                definition=definition,
                actor=actor,
                reason=STALE_FACTS_REASON,
                facts=facts,
                confirmed=confirmed,
                submitted_state_token=submitted_state_token,
            )
        if submitted_state_token and submitted_state_token != facts.observation.state_token:
            self._block_execution(
                definition=definition,
                actor=actor,
                reason=DRIFTED_APPROVAL_REASON,
                facts=facts,
                confirmed=confirmed,
                submitted_state_token=submitted_state_token,
            )
        preview = self.preview(action_id, facts)
        if self.mode is not OperationMode.EXECUTE:
            self._block_execution(
                definition=definition,
                actor=actor,
                reason="Current mode is not EXECUTE.",
                facts=facts,
                confirmed=confirmed,
                submitted_state_token=submitted_state_token,
                preview=preview,
            )
        preview_blockers = [
            reason for reason in preview.execution_blocked_reasons if reason != "Current mode is not EXECUTE."
        ]
        if preview_blockers:
            self._block_execution(
                definition=definition,
                actor=actor,
                reason=preview_blockers[0],
                facts=facts,
                confirmed=confirmed,
                submitted_state_token=submitted_state_token,
                preview=preview,
            )
        if definition.dangerous and not confirmed:
            self._block_execution(
                definition=definition,
                actor=actor,
                reason="Dangerous actions require explicit confirmation.",
                facts=facts,
                confirmed=confirmed,
                submitted_state_token=submitted_state_token,
                preview=preview,
            )
        checkpoint = None
        if definition.broad_host_maintenance:
            try:
                if self.checkpoint_manager is None:
                    self.checkpoint_manager = CheckpointManager()
                assert self.settings is not None
                checkpoint = self.checkpoint_manager.create_pre_action_checkpoint(
                    action_id=action_id,
                    actor=actor,
                    facts=facts,
                    settings=self.settings,
                    audit=self.audit,
                )
            except CheckpointError as exc:
                self._block_execution(
                    definition=definition,
                    actor=actor,
                    reason=str(exc),
                    facts=facts,
                    confirmed=confirmed,
                    submitted_state_token=submitted_state_token,
                    preview=preview,
                )
            self.audit.append(
                AuditEntry(
                    event_type="checkpoint.created",
                    actor=actor,
                    action_id=action_id,
                    summary=f"Created pre-execution checkpoint for {definition.title}",
                    payload=checkpoint.model_dump(mode="json"),
                )
            )
        try:
            assert self.executor is not None
            report = self.executor.execute(action_id, actor=actor)
        except PrivilegedExecutionError as exc:
            raise ActionPolicyError(str(exc)) from exc
        payload = report.model_dump(mode="json")
        payload["preview"] = preview.model_dump(mode="json")
        payload["confirmed"] = confirmed
        payload["submitted_state_token"] = submitted_state_token
        payload["executed_state_token"] = facts.observation.state_token
        payload["checkpoint"] = checkpoint.model_dump(mode="json") if checkpoint is not None else None
        self.audit.append(
            AuditEntry(
                event_type="action.execute",
                actor=actor,
                action_id=action_id,
                summary=f"Executed {definition.title}",
                payload=payload,
            )
        )
        result = report.model_dump(mode="json")
        result["checkpoint"] = payload["checkpoint"]
        return result

    def heuristic_proposals(self, facts: FactSnapshot) -> list[ActionProposal]:
        proposals: list[ActionProposal] = []
        active_vpn = any(surface.surface_id == "vpn" and surface.active for surface in facts.detected_surfaces)
        if facts.package_state.pending_updates:
            risk = "Low to moderate. Package changes may still require a reboot."
            if active_vpn:
                risk = (
                    "High. Active VPN services were detected, and broad package maintenance is currently blocked "
                    "until HostMate has an explicitly scoped VPN-aware maintenance path."
                )
            proposals.append(
                ActionProposal(
                    action_id="run_security_maintenance",
                    title="Security-first maintenance",
                    rationale=f"{facts.package_state.pending_updates} package updates are pending.",
                    risk=risk,
                )
            )
            if active_vpn:
                proposals.append(
                    ActionProposal(
                        action_id="refresh_package_metadata",
                        title="Refresh package metadata",
                        rationale="Active VPN services block broad package maintenance; metadata refresh can update the review picture without installing packages.",
                        risk="Low. Runs apt-get update only and does not install, remove, upgrade, or restart packages.",
                    )
                )
        if facts.oversized_logs:
            proposals.append(
                ActionProposal(
                    action_id="rotate_journal",
                    title="Rotate and vacuum journal",
                    rationale="Large log files were detected under /var/log.",
                    risk="Low. Archived journal files may be trimmed to the configured size limit.",
                )
            )
        return proposals
