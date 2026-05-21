from __future__ import annotations

from pathlib import Path

from .models import HostMateSettings


def timer_override_contents(settings: HostMateSettings) -> str:
    return (
        "[Timer]\n"
        f"OnUnitActiveSec={settings.maintenance_interval.value}\n"
        "Persistent=true\n"
    )


def journald_dropin_contents(settings: HostMateSettings) -> str:
    return (
        "[Journal]\n"
        f"SystemMaxUse={settings.journald_max_use}\n"
        f"SystemKeepFree={settings.journald_keep_free}\n"
    )


def hostmate_default_config(settings: HostMateSettings | None = None) -> str:
    effective = settings or HostMateSettings()
    return (
        f"bind_host: {effective.bind_host}\n"
        f"bind_port: {effective.bind_port}\n"
        f"operation_mode: {effective.operation_mode.value}\n"
        f"control_level: {effective.control_level.value}\n"
        f"maintenance_profile: {effective.maintenance_profile.value}\n"
        f"maintenance_interval: {effective.maintenance_interval.value}\n"
        f"journald_max_use: {effective.journald_max_use}\n"
        f"journald_keep_free: {effective.journald_keep_free}\n"
        f"oversized_log_threshold_bytes: {effective.oversized_log_threshold_bytes}\n"
        f"llm_enabled: {str(effective.llm_enabled).lower()}\n"
        f"openai_model: {effective.openai_model}\n"
        "openai_api_key: null\n"
        f"tailscale_hint: {str(effective.tailscale_hint).lower()}\n"
        f"onboarding_complete: {str(effective.onboarding_complete).lower()}\n"
    )


def write_linux_runtime_assets(base_dir: Path, settings: HostMateSettings) -> list[Path]:
    generated: list[Path] = []
    timer_dir = base_dir / "systemd" / "hostmate-maintenance.timer.d"
    journald_dir = base_dir / "journald.conf.d"
    timer_dir.mkdir(parents=True, exist_ok=True)
    journald_dir.mkdir(parents=True, exist_ok=True)
    timer_override = timer_dir / "override.conf"
    timer_override.write_text(timer_override_contents(settings), encoding="utf-8")
    generated.append(timer_override)
    journald_dropin = journald_dir / "hostmate.conf"
    journald_dropin.write_text(journald_dropin_contents(settings), encoding="utf-8")
    generated.append(journald_dropin)
    return generated
