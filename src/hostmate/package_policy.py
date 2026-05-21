from __future__ import annotations

from .models import PendingPackageUpdate


SURFACE_PACKAGE_HINTS: dict[str, tuple[str, ...]] = {
    "docker": ("docker", "containerd", "docker-buildx", "docker-compose", "docker-ce", "docker.io", "moby"),
    "compose": ("docker-compose", "docker-compose-plugin", "compose-switch"),
    "nginx": ("nginx", "nginx-common", "nginx-core", "nginx-full", "libnginx"),
    "caddy": ("caddy",),
    "apache": ("apache2", "apache2-bin", "apache2-data", "apache2-utils", "httpd"),
    "ufw": ("ufw",),
    "fail2ban": ("fail2ban",),
    "remote_access": ("openssh", "ssh", "libssh"),
    "vpn": ("openvpn", "wireguard", "wg-quick", "tailscale", "amnezia", "xray", "cloak"),
    "external_control_planes": (
        "cockpit",
        "webmin",
        "portainer",
        "coolify",
        "caprover",
        "hestia",
        "hestiacp",
        "yunohost",
        "netdata",
        "awx",
        "semaphore",
        "rundeck",
    ),
}

ACCESS_CRITICAL_PACKAGE_HINTS: dict[str, tuple[str, ...]] = {
    "remote-access": ("openssh", "ssh", "libssh"),
    "networking": ("network-manager", "netplan", "iproute2", "ifupdown", "systemd-networkd"),
    "firewall": ("ufw", "iptables", "nftables", "firewalld", "fail2ban"),
    "service-manager": ("systemd", "libsystemd", "dbus"),
    "vpn-or-tunnel": ("openvpn", "wireguard", "wg-", "tailscale", "amnezia", "xray", "cloak", "sing-box"),
}

MANUAL_REVIEW_SOURCE_CHANNEL_HINTS = (
    "proposed",
    "backports",
    "unstable",
    "experimental",
    "testing",
    "devel",
    "development",
    "beta",
    "alpha",
    "nightly",
    "snapshot",
    "sid",
)


def normalized_package_name(package_name: str) -> str:
    return package_name.lower().split(":", 1)[0]


def package_matches_hint(package_name: str, hint: str) -> bool:
    normalized = normalized_package_name(package_name)
    if hint.endswith("-"):
        return normalized.startswith(hint)
    return normalized == hint or normalized.startswith(f"{hint}-") or normalized.startswith(hint)


def related_surfaces_for_package(package_name: str, active_surface_ids: set[str]) -> list[str]:
    related: list[str] = []
    for surface_id in sorted(active_surface_ids):
        hints = SURFACE_PACKAGE_HINTS.get(surface_id, ())
        if any(package_matches_hint(package_name, hint) for hint in hints):
            related.append(surface_id)
    return related


def access_impacts_for_package(package_name: str) -> list[str]:
    impacts: list[str] = []
    for impact, hints in ACCESS_CRITICAL_PACKAGE_HINTS.items():
        if any(package_matches_hint(package_name, hint) for hint in hints):
            impacts.append(impact)
    return impacts


def source_channel_requires_manual_review(source_channel: str | None) -> bool:
    if not source_channel:
        return False
    normalized = source_channel.strip().lower()
    if not normalized:
        return False
    parts = [part for chunk in normalized.replace("_", "-").split() for part in chunk.split("-") if part]
    return any(hint in parts or hint in normalized for hint in MANUAL_REVIEW_SOURCE_CHANNEL_HINTS)


def source_channel_review_reason(source_channel: str | None) -> str | None:
    if not source_channel_requires_manual_review(source_channel):
        return None
    return f"Candidate source channel '{source_channel}' needs manual review before broad maintenance."


def package_detail_gap(pending_updates: int, upgradable_packages: list[PendingPackageUpdate]) -> bool:
    return pending_updates > len(upgradable_packages)


def manual_review_updates(
    upgradable_packages: list[PendingPackageUpdate],
    active_surface_ids: set[str],
) -> list[tuple[PendingPackageUpdate, list[str], list[str], str | None]]:
    results: list[tuple[PendingPackageUpdate, list[str], list[str], str | None]] = []
    for update in upgradable_packages:
        related_surfaces = related_surfaces_for_package(update.package, active_surface_ids)
        access_impacts = access_impacts_for_package(update.package)
        source_review_reason = source_channel_review_reason(update.source_channel)
        if related_surfaces or access_impacts or source_review_reason:
            results.append((update, related_surfaces, access_impacts, source_review_reason))
    return results
