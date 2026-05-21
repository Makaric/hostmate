from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass

from .models import CommandResult


@dataclass
class ShellRunner:
    env: dict[str, str] | None = None

    def run(self, command: list[str], timeout: int = 300) -> CommandResult:
        started = time.perf_counter()
        merged_env = os.environ.copy()
        if self.env:
            merged_env.update(self.env)
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=merged_env,
            check=False,
        )
        duration_ms = int((time.perf_counter() - started) * 1000)
        return CommandResult(
            ok=process.returncode == 0,
            command=command,
            returncode=process.returncode,
            stdout=process.stdout,
            stderr=process.stderr,
            duration_ms=duration_ms,
        )

