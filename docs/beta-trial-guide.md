# HostMate Beta Trial Guide

This guide is for the first private beta run on a real Debian 12 or Ubuntu 24.04 host.

Use it together with:

- Beta release
- [Beta user checklist](beta-user-checklist.md)
- Private beta handoff
- [Install quickstart](install-quickstart.md)
- Real-world VPS trial
- [Private beta policy](private-beta.md)
- [Operator responsibility](operator-responsibility.md)
- [External notifications](notifications.md)

## Trial goal

A successful beta trial proves that HostMate can be installed, opened locally, onboarded, and used for read-only host inspection without taking over existing services.

Do not treat the first beta trial as a broad maintenance run. The first pass should validate visibility and safety boundaries before execution.

## Before touching the host

Prepare a recovery path:

- keep SSH access open in a separate terminal
- keep provider console or snapshot access available if this is a VPS
- confirm the host is Debian 12 or Ubuntu 24.04
- confirm whether the host runs VPN, firewall, reverse proxy, Docker, or another control panel
- do not change VPN, firewall, routes, or reverse proxy rules just to install HostMate

If the target host is your only VPN path, start in `PROPOSE` mode and do not enable `hostmate-maintenance.timer`.

## Install and first smoke

If you received the `.zip` archive on the target host, extract it first:

```bash
unzip hostmate-0.1.0-92-beta.zip
# or, when unzip is not installed:
python3 -m zipfile -e hostmate-0.1.0-92-beta.zip .
cd hostmate-0.1.0-92
```

From the extracted beta bundle folder, the guided path is:

```bash
bash ./HOSTMATE-INSTALL.sh --help
bash ./HOSTMATE-INSTALL.sh
```

For a reviewed non-interactive run after reading the preflight output:

```bash
bash ./HOSTMATE-INSTALL.sh --yes
```

Manual fallback:

```bash
bash ./HOSTMATE-PREFLIGHT.sh --help
bash ./HOSTMATE-PREFLIGHT.sh
sha256sum -c SHA256SUMS
sudo dpkg -i ./hostmate_0.1.0-92_amd64.deb
sudo apt-get install -f -y
hostmate-facts
systemctl is-enabled hostmate-exec.socket
systemctl is-active hostmate-exec.socket
sudo systemctl start hostmate-web.service
for i in $(seq 1 20); do
  curl -fsS http://127.0.0.1:8765/api/health && break
  if [ "$i" -eq 20 ]; then
    systemctl status hostmate-web.service --no-pager -l
    exit 1
  fi
  sleep 1
done
sudo hostmate-doctor
```

Expected result:

- `HOSTMATE-PREFLIGHT.sh` returns `pass` or `review` with warnings you understand
- `HOSTMATE-INSTALL.sh` completes the same preflight/checksum/install/readiness/doctor flow if you use the guided path
- every bundled file reports `OK` from `sha256sum -c SHA256SUMS`
- `hostmate-facts` prints a facts payload
- `hostmate-doctor` reports the installed package, unit posture, loopback bind, private paths, and local health with no failed checks
- `hostmate-exec.socket` is `enabled` and `active`
- `/api/health` responds from localhost
- `hostmate-maintenance.timer` remains disabled unless you explicitly enable it later

## Open the UI safely

From your admin machine:

```bash
ssh -L 8765:127.0.0.1:8765 user@your-host
```

Then open:

- [http://127.0.0.1:8765](http://127.0.0.1:8765)

During onboarding:

- keep bind host as `127.0.0.1`
- choose `PROPOSE` for the first trial
- review detected host surfaces before switching to `EXECUTE`
- keep scheduled maintenance disabled until manual previews make sense

## First UI checks

On the dashboard and diagnostics pages, verify:

- distro and host facts are visible
- active VPN or firewall surfaces appear as protective context
- Docker, reverse proxy, or control-panel surfaces appear as adjacent context if present
- operator inbox separates blockers, review items, watch items, and recent changes
- broad maintenance is blocked when active VPN or manual-review package conditions exist
- `refresh_package_metadata` previews only `apt-get update`

## Optional notification smoke

If this beta trial includes external notifications, test them before any real maintenance action:

- keep HostMate bound to `127.0.0.1`
- configure only SMTP, Telegram, and/or HTTPS webhook outbound delivery
- do not configure Telegram webhook or polling
- do not point webhook delivery at localhost, non-public addresses, or internal admin surfaces
- call `/api/notifications/test`
- confirm the test reaches the mailbox, Telegram chat, or webhook sink
- export or inspect audit evidence and confirm no SMTP password, Telegram bot token, or webhook bearer secret appears
- confirm rejected notification settings do not reflect submitted secret-like URLs, passwords, or tokens in API error responses

## Evidence to collect for a beta bug

Collect evidence before uninstalling or changing config. Prefer the packaged redacted support bundle:

```bash
sudo hostmate-support-bundle --output-dir /tmp/hostmate-beta-evidence
```

The command writes a manifest, redacted facts/settings/audit evidence, selected HostMate service status and journal snippets, and a `.tar.gz` archive. It is read-only and does not run maintenance actions.

If the support bundle command is unavailable, collect the manual fallback evidence:

```bash
mkdir -p /tmp/hostmate-beta-evidence
hostmate-facts > /tmp/hostmate-beta-evidence/facts.json
systemctl status hostmate-web.service --no-pager > /tmp/hostmate-beta-evidence/web-service.txt || true
systemctl status hostmate-exec.socket --no-pager > /tmp/hostmate-beta-evidence/exec-socket.txt || true
journalctl -u hostmate-web.service -n 200 --no-pager > /tmp/hostmate-beta-evidence/web-journal.txt || true
journalctl -u hostmate-exec@'*' -n 200 --no-pager > /tmp/hostmate-beta-evidence/exec-journal.txt || true
sudo hostmate-audit-export --output-dir /tmp/hostmate-beta-evidence/audit-export || true
tar -C /tmp -czf /tmp/hostmate-beta-evidence.tar.gz hostmate-beta-evidence
```

Do not paste request tokens, approval tokens, API keys, or full config secrets into a public issue.

## Stop or remove HostMate

To stop the beta without removing the package:

```bash
sudo systemctl disable --now hostmate-maintenance.timer hostmate-web.service
```

To stop HostMate services before package removal:

```bash
sudo hostmate-uninstall
```

To remove package-managed files while keeping local data for inspection:

```bash
sudo dpkg -r hostmate
```

Important data paths are intentionally not the first thing to delete:

- `/etc/hostmate/config.yaml`
- `/var/lib/hostmate`
- `/var/log/hostmate`

Archive those paths before manual cleanup if the beta run produced useful evidence.

## What not to do during the first trial

- Do not expose HostMate directly to the public internet.
- Do not enable the maintenance timer before manual previews are reviewed.
- Do not run broad maintenance on a VPN-critical host just to prove the beta works.
- Do not delete `/var/lib/hostmate` before exporting audit evidence.
- Do not edit firewall, route, VPN, or reverse proxy settings unless that is the explicit test goal.
