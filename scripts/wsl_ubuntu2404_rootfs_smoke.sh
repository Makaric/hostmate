#!/usr/bin/env bash
set -euo pipefail

ROOT=/var/tmp/hostmate-ubuntu2404-rootfs
WORKDIR="$ROOT/workspace/hostmate"

cleanup_mounts() {
  umount -lf "$ROOT/dev/pts" 2>/dev/null || true
  umount -lf "$ROOT/dev" 2>/dev/null || true
  umount -lf "$ROOT/proc" 2>/dev/null || true
  umount -lf "$ROOT/sys" 2>/dev/null || true
}

prepare_rootfs() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y debootstrap ca-certificates curl tar
  if [ ! -x "$ROOT/usr/bin/apt" ]; then
    rm -rf "$ROOT"
    mkdir -p "$ROOT"
    debootstrap --variant=minbase noble "$ROOT" http://archive.ubuntu.com/ubuntu/
  fi
  cp /etc/resolv.conf "$ROOT/etc/resolv.conf"
  cat > "$ROOT/etc/apt/sources.list" <<EOF
deb http://archive.ubuntu.com/ubuntu noble main universe
deb http://archive.ubuntu.com/ubuntu noble-updates main universe
deb http://archive.ubuntu.com/ubuntu noble-backports main universe
deb http://security.ubuntu.com/ubuntu noble-security main universe
EOF
}

mount_rootfs() {
  cleanup_mounts
  mkdir -p "$ROOT/dev/pts" "$WORKDIR"
  mount --bind /dev "$ROOT/dev"
  mount --bind /dev/pts "$ROOT/dev/pts"
  mount -t proc proc "$ROOT/proc"
  mount -t sysfs sys "$ROOT/sys"
}

install_chroot_packages() {
  chroot "$ROOT" /bin/bash -lc "apt-get update && apt-get install -y python3 python3-venv python3-pip curl"
}

copy_workspace() {
  cd /mnt/f/dev/projects/hostmate
  tar --exclude=.venv --exclude=.pytest_cache --exclude=.runtime --exclude=__pycache__ -cf - . | tar -C "$WORKDIR" -xf -
}

write_inner_script() {
  cat > "$ROOT/tmp/hostmate-ubuntu2404-smoke.sh" <<'INNER'
#!/usr/bin/env bash
set -euo pipefail
cd /workspace/hostmate
python3 -m venv .runtime/ubuntu2404-smoke-venv
source .runtime/ubuntu2404-smoke-venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
pytest -q | tee .runtime/ubuntu2404-pytest.txt
export HOSTMATE_CONFIG_PATH=/workspace/hostmate/.runtime/ubuntu2404-smoke-runtime/config.yaml
export HOSTMATE_DATA_DIR=/workspace/hostmate/.runtime/ubuntu2404-smoke-runtime/data
export HOSTMATE_LOG_DIR=/workspace/hostmate/.runtime/ubuntu2404-smoke-runtime/logs
python -m hostmate.cli facts | tee .runtime/ubuntu2404-facts.json
python -m hostmate.cli render-linux-assets --output-dir /workspace/hostmate/.runtime/ubuntu2404-smoke-assets | tee .runtime/ubuntu2404-assets.txt
nohup python -m hostmate.cli web >/workspace/hostmate/.runtime/ubuntu2404-web.log 2>&1 &
echo $! > /workspace/hostmate/.runtime/ubuntu2404-web.pid
sleep 4
curl -fsS http://127.0.0.1:8765/ > /workspace/hostmate/.runtime/ubuntu2404-root-before.html
curl -fsS -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8765/onboarding \
  --data-urlencode bind_host=127.0.0.1 \
  --data-urlencode bind_port=8765 \
  --data-urlencode operation_mode=propose \
  --data-urlencode maintenance_profile=security-first \
  --data-urlencode maintenance_interval=72h \
  --data-urlencode journald_max_use=500M \
  --data-urlencode journald_keep_free=200M \
  --data-urlencode openai_model=gpt-5.4-mini \
  > /workspace/hostmate/.runtime/ubuntu2404-onboarding-status.txt
curl -fsS http://127.0.0.1:8765/ > /workspace/hostmate/.runtime/ubuntu2404-root-after.html
curl -fsS http://127.0.0.1:8765/maintenance > /workspace/hostmate/.runtime/ubuntu2404-maintenance.html
curl -fsS http://127.0.0.1:8765/api/diagnostics/audit-trail > /workspace/hostmate/.runtime/ubuntu2404-audit-trail.json
kill "$(cat /workspace/hostmate/.runtime/ubuntu2404-web.pid)"
wait "$(cat /workspace/hostmate/.runtime/ubuntu2404-web.pid)" || true
INNER
  chmod +x "$ROOT/tmp/hostmate-ubuntu2404-smoke.sh"
}

main() {
  trap cleanup_mounts EXIT
  prepare_rootfs
  mount_rootfs
  install_chroot_packages
  copy_workspace
  write_inner_script
  chroot "$ROOT" /bin/bash /tmp/hostmate-ubuntu2404-smoke.sh
}

main "$@"
