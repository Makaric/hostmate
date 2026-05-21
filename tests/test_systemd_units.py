from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SYSTEMD_DIR = ROOT / "systemd"


def read_unit(name: str) -> str:
    return (SYSTEMD_DIR / name).read_text(encoding="utf-8")


def test_web_service_uses_strict_filesystem_sandbox() -> None:
    content = read_unit("hostmate-web.service")
    for line in (
        "NoNewPrivileges=yes",
        "UMask=0007",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectHome=yes",
        "ProtectSystem=strict",
        "ReadWritePaths=/etc/hostmate /var/lib/hostmate /var/log/hostmate",
        "Environment=HOSTMATE_WEB_AUTH_REQUIRED=0",
        "ProtectClock=yes",
        "ProtectControlGroups=yes",
        "ProtectKernelLogs=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelTunables=yes",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "RestrictNamespaces=yes",
        "RestrictRealtime=yes",
        "RestrictSUIDSGID=yes",
        "SystemCallArchitectures=native",
        "LockPersonality=yes",
    ):
        assert line in content


def test_exec_broker_uses_runtime_only_write_surface() -> None:
    content = read_unit("hostmate-exec@.service")
    for line in (
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectHome=yes",
        "ProtectSystem=strict",
        "ReadWritePaths=/run/hostmate",
        "ProtectClock=yes",
        "ProtectControlGroups=yes",
        "ProtectKernelLogs=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelTunables=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "RestrictNamespaces=yes",
        "RestrictRealtime=yes",
        "RestrictSUIDSGID=yes",
        "SystemCallArchitectures=native",
        "LockPersonality=yes",
    ):
        assert line in content


def test_broad_maintenance_units_only_take_low_risk_hardening() -> None:
    request_content = read_unit("hostmate-request@.service")
    maintenance_content = read_unit("hostmate-maintenance.service")
    for content in (request_content, maintenance_content):
        for line in (
            "UMask=0007",
            "ProtectHome=yes",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            "RestrictRealtime=yes",
            "SystemCallArchitectures=native",
            "LockPersonality=yes",
        ):
            assert line in content
    assert "ProtectSystem=strict" not in request_content
    assert "ProtectSystem=strict" not in maintenance_content
