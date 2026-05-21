from pathlib import Path

from hostmate.linux_assets import (
    hostmate_default_config,
    journald_dropin_contents,
    timer_override_contents,
    write_linux_runtime_assets,
)
from hostmate.models import HostMateSettings, MaintenanceInterval


def test_linux_asset_rendering_uses_settings() -> None:
    settings = HostMateSettings(maintenance_interval=MaintenanceInterval.HOURS_48, journald_max_use="700M", journald_keep_free="300M")
    assert "OnUnitActiveSec=48h" in timer_override_contents(settings)
    assert "SystemMaxUse=700M" in journald_dropin_contents(settings)
    assert "journald_keep_free: 300M" in hostmate_default_config(settings)
    assert "control_level: balanced" in hostmate_default_config(HostMateSettings())
    assert "maintenance_profile: package-metadata-refresh" in hostmate_default_config(HostMateSettings())


def test_write_linux_runtime_assets(tmp_path: Path) -> None:
    settings = HostMateSettings()
    generated = write_linux_runtime_assets(tmp_path, settings)
    assert len(generated) == 2
    assert (tmp_path / "systemd" / "hostmate-maintenance.timer.d" / "override.conf").exists()
    assert (tmp_path / "journald.conf.d" / "hostmate.conf").exists()
