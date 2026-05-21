#!/usr/bin/env bash
set -euo pipefail

echo "[hostmate] stop services before removing the package"
systemctl disable --now hostmate-web.service hostmate-maintenance.timer hostmate-exec.socket >/dev/null 2>&1 || true
echo "[hostmate] package-managed files can now be removed safely; dpkg removal also clears the generated /opt/hostmate runtime venv"
