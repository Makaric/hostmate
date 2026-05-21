#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG_PATH="${HOSTMATE_CONFIG_PATH:-/etc/hostmate/config.yaml}"
ASSET_STAGING="$(mktemp -d)"
HOSTMATE_BIN_DIR="${HOSTMATE_BIN_DIR:-/opt/hostmate/venv/bin}"

echo "[hostmate] creating system user and directories"
id -u hostmate >/dev/null 2>&1 || useradd --system --home /var/lib/hostmate --shell /usr/sbin/nologin hostmate
install -d -m 0750 -o hostmate -g hostmate /var/lib/hostmate
install -d -m 0750 -o hostmate -g hostmate /var/log/hostmate
install -d -m 0770 -o root -g hostmate /etc/hostmate
install -d -o root -g root /etc/systemd/system/hostmate-maintenance.timer.d
install -d -o root -g root /etc/systemd/journald.conf.d

if [ ! -f "$CONFIG_PATH" ]; then
  echo "[hostmate] generating default config at $CONFIG_PATH"
  "$HOSTMATE_BIN_DIR/hostmate-render-assets" --output-dir "$ASSET_STAGING"
  install -m 0600 -o hostmate -g hostmate "$ASSET_STAGING/config.yaml" "$CONFIG_PATH"
else
  echo "[hostmate] preserving existing config at $CONFIG_PATH"
  HOSTMATE_CONFIG_PATH="$CONFIG_PATH" "$HOSTMATE_BIN_DIR/hostmate-render-assets" --output-dir "$ASSET_STAGING"
fi

chown hostmate:hostmate "$CONFIG_PATH" || true
chmod 0600 "$CONFIG_PATH" || true

for audit_path in /var/lib/hostmate/audit.sqlite3 /var/lib/hostmate/audit.sqlite3-shm /var/lib/hostmate/audit.sqlite3-wal /var/lib/hostmate/facts-state.json; do
  if [ -e "$audit_path" ]; then
    chown hostmate:hostmate "$audit_path" || true
    chmod 0660 "$audit_path" || true
  fi
done

install -m 0644 "$ASSET_STAGING/systemd/hostmate-maintenance.timer.d/override.conf" /etc/systemd/system/hostmate-maintenance.timer.d/override.conf
install -m 0644 "$ASSET_STAGING/journald.conf.d/hostmate.conf" /etc/systemd/journald.conf.d/hostmate.conf
install -m 0644 "$ROOT_DIR/logrotate/hostmate" /etc/logrotate.d/hostmate

echo "[hostmate] copy config and units from package payload as part of deb post-install"
echo "[hostmate] reload systemd and journald so timer and retention settings apply"
systemctl daemon-reload || true
systemctl enable --now hostmate-exec.socket || true
systemctl restart systemd-journald || true
echo "[hostmate] onboarding will be available at http://127.0.0.1:8765 once the web service starts"

rm -rf "$ASSET_STAGING"
