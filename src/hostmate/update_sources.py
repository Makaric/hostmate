from __future__ import annotations

import re
from urllib.parse import urlsplit


DEFAULT_UPDATE_CHANNEL = "stable"
HOSTMATE_UPDATE_CHANNELS = frozenset({"stable", "beta", "security"})
MAX_UPDATE_MANIFEST_BYTES = 1024 * 1024
OFFICIAL_UPDATE_MANIFEST_HOSTS = frozenset(
    {
        "api.github.com",
        "github.com",
        "raw.githubusercontent.com",
    }
)
OFFICIAL_UPDATE_REPO_OWNER = "Makaric"
OFFICIAL_UPDATE_REPO_NAME = "hostmate"
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def normalize_update_channel(value: str, field_name: str = "hostmate_update_channel") -> str:
    channel = value.strip().lower()
    if channel not in HOSTMATE_UPDATE_CHANNELS:
        allowed = ", ".join(sorted(HOSTMATE_UPDATE_CHANNELS))
        raise ValueError(f"{field_name} must be one of: {allowed}")
    return channel


def _official_update_path_allowed(host: str, path: str) -> bool:
    repo_prefix = f"/{OFFICIAL_UPDATE_REPO_OWNER}/{OFFICIAL_UPDATE_REPO_NAME}/"
    if host == "api.github.com":
        return path.startswith(f"/repos{repo_prefix}")
    if host in {"github.com", "raw.githubusercontent.com"}:
        return path.startswith(repo_prefix)
    return False


def validate_update_manifest_url(url: str, field_name: str = "update manifest URL") -> str:
    text = url.strip()
    if not text:
        raise ValueError(f"{field_name} cannot be empty")
    try:
        parsed = urlsplit(text)
    except ValueError as exc:
        raise ValueError(f"{field_name} is invalid: {exc}") from exc
    if parsed.scheme != "https":
        raise ValueError(f"{field_name} must use https")
    host = (parsed.hostname or "").lower().rstrip(".")
    if host not in OFFICIAL_UPDATE_MANIFEST_HOSTS:
        allowed = ", ".join(sorted(OFFICIAL_UPDATE_MANIFEST_HOSTS))
        raise ValueError(f"{field_name} host must be one of: {allowed}")
    if parsed.username or parsed.password:
        raise ValueError(f"{field_name} cannot include credentials")
    if parsed.fragment:
        raise ValueError(f"{field_name} cannot include a fragment")
    if not _official_update_path_allowed(host, parsed.path):
        raise ValueError(f"{field_name} must target the {OFFICIAL_UPDATE_REPO_OWNER}/{OFFICIAL_UPDATE_REPO_NAME} repository")
    return text


def normalize_sha256(value: str, field_name: str = "artifact_sha256") -> str:
    text = value.strip().lower()
    if not SHA256_RE.fullmatch(text):
        raise ValueError(f"{field_name} must be a 64-character SHA-256 hex digest")
    return text
