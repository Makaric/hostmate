from __future__ import annotations

import os
import shutil
from pathlib import Path


SYSTEM_DATA_DIR = Path("/var/lib/hostmate")
SYSTEM_RUNTIME_USER = "hostmate"
SYSTEM_RUNTIME_GROUP = "hostmate"


def _is_system_data_path(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path.absolute()
    return resolved == SYSTEM_DATA_DIR or SYSTEM_DATA_DIR in resolved.parents


def harden_private_runtime_file(path: Path, mode: int) -> None:
    if os.name != "posix":
        return
    if not path.exists():
        return
    if _is_system_data_path(path) and getattr(os, "geteuid", lambda: -1)() == 0:
        try:
            shutil.chown(path, user=SYSTEM_RUNTIME_USER, group=SYSTEM_RUNTIME_GROUP)
        except (LookupError, OSError):
            pass
    os.chmod(path, mode)
