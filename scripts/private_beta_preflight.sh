#!/usr/bin/env bash
set -u

fail_count=0
warn_count=0

section() {
  printf '\n== %s ==\n' "$1"
}

pass() {
  printf '[PASS] %s\n' "$1"
}

warn() {
  warn_count=$((warn_count + 1))
  printf '[WARN] %s\n' "$1"
}

fail() {
  fail_count=$((fail_count + 1))
  printf '[FAIL] %s\n' "$1"
}

info() {
  printf '[INFO] %s\n' "$1"
}

have() {
  command -v "$1" >/dev/null 2>&1
}

usage() {
  cat <<'USAGE'
Usage: bash ./HOSTMATE-PREFLIGHT.sh [--help]

Runs read-only HostMate private beta preflight checks:
  1. supported OS and architecture
  2. required local tools
  3. privilege path
  4. existing HostMate state
  5. resource floor
  6. local port and adjacent surface hints
  7. APT channel hints

This script does not install packages, change services, edit firewall rules, or modify VPN state.
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --help|-h)
      usage
      exit 0
      ;;
    *)
      printf '[FAIL] Unknown argument: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

section "HostMate private beta preflight"
info "This script is read-only. It does not install packages, change services, edit firewall rules, or modify VPN state."
info "Keep an existing SSH session and provider console/reinstall path available before installing HostMate."

section "OS support"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  os_id=${ID:-unknown}
  os_version=${VERSION_ID:-unknown}
  pretty_name=${PRETTY_NAME:-"$os_id $os_version"}
  info "Detected: $pretty_name"
  if [ "$os_id" = "debian" ] && [ "$os_version" = "12" ]; then
    pass "Debian 12 is supported by this beta."
  elif [ "$os_id" = "ubuntu" ] && [ "$os_version" = "24.04" ]; then
    pass "Ubuntu 24.04 is supported by this beta."
  else
    fail "Unsupported OS for this beta. Use Debian 12 or Ubuntu 24.04."
  fi
else
  fail "Cannot read /etc/os-release."
fi

arch=$(uname -m 2>/dev/null || printf 'unknown')
case "$arch" in
  x86_64|amd64)
    pass "Architecture looks compatible: $arch."
    ;;
  *)
    fail "Unsupported architecture for the amd64 beta package: $arch."
    ;;
esac

section "Required local tools"
for cmd in dpkg apt-get systemctl ss ip sha256sum; do
  if have "$cmd"; then
    pass "$cmd is available."
  else
    fail "$cmd is missing."
  fi
done

section "Recommended smoke tools"
if have curl; then
  pass "curl is available for the documented /api/health smoke."
else
  warn "curl is missing. Install can still proceed, but use another local HTTP client or install curl before running the documented /api/health smoke."
fi

section "Privilege path"
if [ "$(id -u)" = "0" ]; then
  pass "Running as root."
elif have sudo; then
  pass "sudo is available. Package install may prompt for a password."
else
  fail "Neither root nor sudo is available."
fi

section "Existing HostMate state"
if have dpkg-query && installed_version=$(dpkg-query -W -f='${Version}' hostmate 2>/dev/null); then
  warn "HostMate is already installed: $installed_version. Treat this as an upgrade/reinstall, not a first install."
else
  pass "HostMate package is not currently installed."
fi

for path in /etc/hostmate /var/lib/hostmate /var/log/hostmate /opt/hostmate; do
  if [ -e "$path" ]; then
    warn "Existing HostMate path found: $path"
  fi
done

section "Resource floor"
if have df; then
  free_kb=$(df -Pk / 2>/dev/null | awk 'NR==2 {print $4}')
  if [ -n "${free_kb:-}" ]; then
    free_mb=$((free_kb / 1024))
    info "Free space on /: ${free_mb} MiB"
    if [ "$free_mb" -lt 1024 ]; then
      fail "Less than 1 GiB free on /. Free space before installing."
    elif [ "$free_mb" -lt 2048 ]; then
      warn "Less than 2 GiB free on /. Install may work, but evidence/support bundles have little headroom."
    else
      pass "Root filesystem has enough free space for beta install."
    fi
  else
    warn "Could not determine free space on /."
  fi
fi

if [ -r /proc/meminfo ]; then
  mem_avail_kb=$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)
  if [ -n "${mem_avail_kb:-}" ]; then
    mem_avail_mb=$((mem_avail_kb / 1024))
    info "Available memory: ${mem_avail_mb} MiB"
    if [ "$mem_avail_mb" -lt 512 ]; then
      fail "Less than 512 MiB memory available."
    elif [ "$mem_avail_mb" -lt 1024 ]; then
      warn "Less than 1 GiB memory available. Expect a tight small-VPS trial."
    else
      pass "Memory headroom looks usable for beta smoke."
    fi
  fi
fi

section "Local HostMate port"
if have ss; then
  if ss -ltn 2>/dev/null | awk '{print $4}' | grep -Eq '(^|:|\])8765$'; then
    warn "TCP port 8765 is already listening. Review before starting hostmate-web.service."
    ss -ltnp 2>/dev/null | grep ':8765' || true
  else
    pass "TCP port 8765 is not currently listening."
  fi
fi

section "Adjacent surfaces"
if have ip; then
  vpn_interfaces=$(ip -br link 2>/dev/null | awk '$1 ~ /^(tun|tap|wg|tailscale|zt|ipsec|amn|ppp)/ {print $0}')
  if [ -n "$vpn_interfaces" ]; then
    warn "VPN-like interfaces are present. Do not run broad maintenance until HostMate explains the surface."
    printf '%s\n' "$vpn_interfaces"
  else
    pass "No VPN-like interfaces detected by name."
  fi
fi

if have systemctl; then
  docker_units=$(systemctl list-units --type=service --all --no-legend 2>/dev/null | grep -Ei 'docker|containerd|podman' || true)
  if [ -n "$docker_units" ]; then
    warn "Container runtime services are present."
    printf '%s\n' "$docker_units"
  else
    pass "No active/inactive Docker/Podman/containerd service units reported by systemd."
  fi

  firewall_units=$(systemctl list-units --type=service --all --no-legend 2>/dev/null | grep -Ei 'ufw|firewalld|nftables|fail2ban' || true)
  if [ -n "$firewall_units" ]; then
    warn "Firewall/security services are present."
    printf '%s\n' "$firewall_units"
  else
    pass "No common firewall/security service units reported by systemd."
  fi
fi

if have ss; then
  listeners=$(ss -ltn 2>/dev/null | awk 'NR>1 {print $4}' | sort -u)
  if [ -n "$listeners" ]; then
    info "TCP listeners visible before install:"
    printf '%s\n' "$listeners"
  else
    pass "No TCP listeners reported by ss."
  fi
fi

section "APT channel hints"
apt_sources=$(grep -RhsE 'proposed|backports|unstable|experimental|testing|sid|beta|nightly' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null || true)
if [ -n "$apt_sources" ]; then
  warn "APT sources include non-default channel hints. HostMate should treat broad package changes as manual review."
  printf '%s\n' "$apt_sources"
else
  pass "No obvious risky APT channel hints found."
fi

section "Decision"
if [ "$fail_count" -gt 0 ]; then
  printf 'HOSTMATE_PREFLIGHT_RESULT=fail failures=%s warnings=%s\n' "$fail_count" "$warn_count"
  exit 2
fi

if [ "$warn_count" -gt 0 ]; then
  printf 'HOSTMATE_PREFLIGHT_RESULT=review failures=0 warnings=%s\n' "$warn_count"
  exit 0
fi

printf 'HOSTMATE_PREFLIGHT_RESULT=pass failures=0 warnings=0\n'
