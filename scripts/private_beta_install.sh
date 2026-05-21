#!/usr/bin/env bash
set -u

assume_yes=0
start_web=1

section() {
  printf '\n== %s ==\n' "$1"
}

info() {
  printf '[INFO] %s\n' "$1"
}

pass() {
  printf '[PASS] %s\n' "$1"
}

warn() {
  printf '[WARN] %s\n' "$1"
}

fail() {
  printf '[FAIL] %s\n' "$1" >&2
  exit 1
}

usage() {
  cat <<'USAGE'
Usage: bash ./HOSTMATE-INSTALL.sh [--yes] [--no-start-web]

Runs the bundled HostMate private beta install path:
  1. read-only preflight
  2. SHA256SUMS verification
  3. bundled .deb install
  4. local-only web service start
  5. /api/health readiness loop
  6. hostmate-doctor

Options:
  --yes           do not ask for interactive confirmation
  --no-start-web install package but do not start hostmate-web.service
  --help          show this help
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --yes|-y)
      assume_yes=1
      ;;
    --no-start-web)
      start_web=0
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      fail "Unknown argument: $1"
      ;;
  esac
  shift
done

script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || fail "Cannot resolve script directory."
cd "$script_dir" || fail "Cannot enter bundle directory: $script_dir"

section "HostMate bundle installer"
info "This installer must be run from an extracted, checksum-verifiable HostMate beta bundle."
info "It does not expose the web UI publicly and does not enable scheduled maintenance."

if [ "$(id -u)" = "0" ]; then
  sudo_cmd=()
elif command -v sudo >/dev/null 2>&1; then
  sudo_cmd=(sudo)
else
  fail "Run as root or install sudo before using this installer."
fi

for required in HOSTMATE-PREFLIGHT.sh SHA256SUMS; do
  [ -f "$required" ] || fail "Missing required bundle file: $required"
done

deb_count=$(find . -maxdepth 1 -type f -name 'hostmate_*_amd64.deb' | wc -l | tr -d ' ')
[ "$deb_count" = "1" ] || fail "Expected exactly one hostmate_*_amd64.deb in the bundle, found $deb_count."
deb_path=$(find . -maxdepth 1 -type f -name 'hostmate_*_amd64.deb' | sort | head -n 1)
[ -n "$deb_path" ] || fail "Could not locate bundled .deb."

section "Preflight"
bash ./HOSTMATE-PREFLIGHT.sh || fail "Preflight failed. Stop and fix the reported blockers before installing."

section "Bundle integrity"
sha256sum -c SHA256SUMS || fail "Bundle checksum verification failed. Do not install from this bundle."
pass "Bundle checksums verified."

if [ "$assume_yes" -ne 1 ]; then
  if [ ! -t 0 ]; then
    fail "Non-interactive shell detected. Re-run with --yes after reviewing preflight output."
  fi
  printf '\nType install to continue with package installation: '
  read -r reply
  [ "$reply" = "install" ] || fail "Install cancelled."
fi

section "Package install"
info "Installing $deb_path"
if ! "${sudo_cmd[@]}" dpkg -i "$deb_path"; then
  warn "dpkg reported an install/configure problem. Running apt-get install -f -y for dependency repair."
fi
"${sudo_cmd[@]}" apt-get install -f -y || fail "apt-get install -f -y failed."
pass "Package install step completed."

section "Installed posture"
hostmate-facts >/dev/null || fail "hostmate-facts failed after package install."
systemctl is-enabled hostmate-exec.socket >/dev/null || fail "hostmate-exec.socket is not enabled."
systemctl is-active hostmate-exec.socket >/dev/null || fail "hostmate-exec.socket is not active."
pass "Bounded privileged socket is enabled and active."

if [ "$start_web" -eq 1 ]; then
  section "Local web readiness"
  "${sudo_cmd[@]}" systemctl start hostmate-web.service || fail "Could not start hostmate-web.service."
  if command -v curl >/dev/null 2>&1; then
    health_ok=0
    for _ in $(seq 1 20); do
      if curl -fsS http://127.0.0.1:8765/api/health >/dev/null; then
        health_ok=1
        break
      fi
      sleep 1
    done
    if [ "$health_ok" -ne 1 ]; then
      systemctl status hostmate-web.service --no-pager -l || true
      fail "hostmate-web.service started but /api/health did not become ready."
    fi
    pass "Local web health is ready on 127.0.0.1:8765."
  else
    warn "curl is missing; skipped /api/health readiness loop."
  fi
else
  info "Skipped hostmate-web.service start because --no-start-web was set."
fi

section "Doctor"
"${sudo_cmd[@]}" hostmate-doctor || fail "hostmate-doctor reported a failed installed-posture check."
pass "hostmate-doctor passed."

section "Next step"
cat <<'NEXT'
HostMate is installed.

Keep the UI local-only. From your admin machine, open an SSH tunnel:

  ssh -L 8765:127.0.0.1:8765 user@your-host

Then open:

  http://127.0.0.1:8765

Do not expose 8765 directly to the public internet for this beta.
NEXT
