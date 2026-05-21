from __future__ import annotations

from pathlib import Path

from .models import DistroInfo


SUPPORTED_MATRIX = {
    "debian": {"12", "13"},
    "ubuntu": {"22.04", "24.04"},
}


def parse_os_release(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        parsed[key] = value.strip().strip('"')
    return parsed


def distro_from_mapping(data: dict[str, str]) -> DistroInfo:
    distro_id = data.get("ID", "unknown").lower()
    version_id = data.get("VERSION_ID")
    pretty_name = data.get("PRETTY_NAME", distro_id or "Unknown")
    family = "debian" if distro_id in {"debian", "ubuntu"} else "unknown"
    supported = version_id in SUPPORTED_MATRIX.get(distro_id, set())
    return DistroInfo(
        id=distro_id,
        version_id=version_id,
        pretty_name=pretty_name,
        supported=supported,
        family=family,
    )


def detect_distro(path: Path = Path("/etc/os-release")) -> DistroInfo:
    if not path.exists():
        return DistroInfo()
    return distro_from_mapping(parse_os_release(path.read_text(encoding="utf-8")))

