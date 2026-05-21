from __future__ import annotations

import os
from pathlib import Path
import tempfile

import yaml

from .models import HostMateSettings


PRIVATE_CONFIG_FILE_MODE = 0o600


def source_checkout_root() -> Path | None:
    candidate = Path(__file__).resolve().parents[2]
    if (candidate / "pyproject.toml").exists() and (candidate / "src" / "hostmate").exists():
        return candidate
    return None


def default_runtime_root() -> Path:
    checkout_root = source_checkout_root()
    if checkout_root is not None:
        return checkout_root / ".runtime"
    return Path.home() / ".local" / "share" / "hostmate"


def prefer_posix_system_paths() -> bool:
    if os.name != "posix":
        return False
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return False
    return geteuid() == 0


def default_path(env_var: str, system_path: str, runtime_relative: str) -> Path:
    env_override = os.environ.get(env_var)
    if env_override:
        return Path(env_override)
    if prefer_posix_system_paths():
        return Path(system_path)
    return default_runtime_root() / runtime_relative


def default_config_path() -> Path:
    return default_path("HOSTMATE_CONFIG_PATH", "/etc/hostmate/config.yaml", "config.yaml")


def default_data_dir() -> Path:
    return default_path("HOSTMATE_DATA_DIR", "/var/lib/hostmate", "data")


def default_log_dir() -> Path:
    return default_path("HOSTMATE_LOG_DIR", "/var/log/hostmate", "logs")


def posix_private_file_permissions_supported() -> bool:
    return os.name == "posix"


def write_private_text(path: Path, text: str) -> None:
    if not posix_private_file_permissions_supported():
        path.write_text(text, encoding="utf-8")
        return
    temp_name = ""
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temp_path = Path(temp_name)
    try:
        os.fchmod(fd, PRIVATE_CONFIG_FILE_MODE)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temp_path, path)
        os.chmod(path, PRIVATE_CONFIG_FILE_MODE)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass
        raise


class SettingsStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or default_config_path()

    def load(self) -> HostMateSettings:
        if not self.path.exists():
            return HostMateSettings()
        data = yaml.safe_load(self.path.read_text(encoding="utf-8")) or {}
        return HostMateSettings.model_validate(data)

    def save(self, settings: HostMateSettings) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = settings.model_dump(mode="json")
        payload["openai_api_key"] = (
            settings.openai_api_key.get_secret_value() if settings.openai_api_key else None
        )
        payload["notification_email_password"] = (
            settings.notification_email_password.get_secret_value()
            if settings.notification_email_password
            else None
        )
        payload["notification_telegram_bot_token"] = (
            settings.notification_telegram_bot_token.get_secret_value()
            if settings.notification_telegram_bot_token
            else None
        )
        payload["notification_webhook_secret"] = (
            settings.notification_webhook_secret.get_secret_value()
            if settings.notification_webhook_secret
            else None
        )
        payload["inbound_telegram_webhook_secret"] = (
            settings.inbound_telegram_webhook_secret.get_secret_value()
            if settings.inbound_telegram_webhook_secret
            else None
        )
        payload["inbound_operator_webhook_secret"] = (
            settings.inbound_operator_webhook_secret.get_secret_value()
            if settings.inbound_operator_webhook_secret
            else None
        )
        write_private_text(
            self.path,
            yaml.safe_dump(payload, sort_keys=False),
        )
