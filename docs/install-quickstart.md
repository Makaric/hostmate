# HostMate Install Quickstart

This guide is for the packaged Debian/Ubuntu path. It stops at a working local-only HostMate.

To take a working install and expose it over HTTPS with auth, continue with the [Remote mode quickstart](remote-mode-quickstart.md).

For a cautious first run on a real host, start with the [Beta user checklist](beta-user-checklist.md), then use the [Beta trial guide](beta-trial-guide.md).

It assumes:

- Debian 12 or Ubuntu 24.04
- `sudo` access
- local shell access or SSH access to the target host

For the current official Debian/Ubuntu source snapshot, including the Ubuntu release-index boundary, Ubuntu 24.04 NASM advisory regression note, and Debian 12 support-window note, see [Supported platform security snapshot](platform-security-snapshot.md).

## 0. Run the read-only preflight

If you are installing from the private beta bundle and want the guided path, run:

```bash
bash ./HOSTMATE-INSTALL.sh --help
bash ./HOSTMATE-INSTALL.sh
```

For a reviewed non-interactive run after reading the preflight output:

```bash
bash ./HOSTMATE-INSTALL.sh --yes
```

The guided installer runs the preflight, verifies `SHA256SUMS`, installs the bundled package, starts the local-only web service, waits for `/api/health`, runs `hostmate-doctor`, and prints the SSH tunnel command.

For a read-only check before installing anything, run:

```bash
bash ./HOSTMATE-PREFLIGHT.sh --help
bash ./HOSTMATE-PREFLIGHT.sh
```

The preflight does not install packages or change services. It checks OS support, architecture, basic tools, disk and memory headroom, existing HostMate state, port `8765`, VPN-like interfaces, container/firewall services, TCP listeners, and risky APT channel hints.

Stop on `HOSTMATE_PREFLIGHT_RESULT=fail`. On `review`, read the warnings before continuing.

## What the package does by default

HostMate installs conservatively.

After package installation:

- `hostmate-exec.socket` is enabled and active
- `hostmate-web.service` is installed but not started
- `hostmate-maintenance.timer` is installed but not started
- the packaged runtime lives under `/opt/hostmate/venvs/<id>`
- `/opt/hostmate/venv` is the stable runtime symlink used by the CLI and systemd units
- `/etc/hostmate`, `/var/lib/hostmate`, `/var/log/hostmate`, config, and audit files are created with private `root`/`hostmate` permissions
- first-use onboarding accepts loopback-only `bind_host` values for this private beta

This is intentional. HostMate brings up the bounded privileged surface by default, but it does not silently take over the host's steady-state web or timer lifecycle.

## 1. Install the package

```bash
sudo dpkg -i ./hostmate_0.1.0-92_amd64.deb
sudo apt-get install -f -y
```

For sanitized public source exports, private beta package artifacts are not included. Build a local package or obtain a package from an authorized private release channel before running `dpkg`.

## 2. Verify the bounded privileged surface

```bash
systemctl is-enabled hostmate-exec.socket
systemctl is-active hostmate-exec.socket
```

Expected result:

- `enabled`
- `active`

If this host previously ran a manual or lab-only HostMate install, check for stale systemd unit overrides before trusting the result:

```bash
systemctl cat hostmate-web.service
systemctl cat hostmate-maintenance.service
systemctl cat hostmate-exec.socket
```

If those units resolve to old paths under `/etc/systemd/system/...` instead of the packaged unit directories, clean up the stale overrides before validating the packaged runtime.

## 3. Start the local web UI

```bash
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

The loop avoids a false failure while the `systemd` service has started but Uvicorn is still binding the local HTTP listener.

`hostmate-doctor` is a read-only installed-posture check. It reports package state, systemd unit posture, loopback bind settings, private listener exposure for the HostMate web port, private file permissions, and local health when the web service is active.

If you want it persistent across reboot:

```bash
sudo systemctl enable hostmate-web.service
```

The web UI binds to `127.0.0.1:8765` by default.

## 4. Reach the UI safely

From your admin machine:

```bash
ssh -L 8765:127.0.0.1:8765 user@your-host
```

Then open:

- [http://127.0.0.1:8765](http://127.0.0.1:8765)

## 5. Complete onboarding

On first load, complete onboarding and choose:

- bind host
- bind port
- control level
- maintenance profile
- maintenance interval
- operation mode

Start conservatively:

- `PROPOSE` if you want previews and audit without execution
- `EXECUTE` only when you are ready for HostMate to run bounded actions

The current beta defaults scheduled maintenance to `package-metadata-refresh`. It checks package metadata and updates HostMate's review picture, but it does not install package updates. Use `security-first` or `full-maintenance` only for an explicit maintenance window.

HostMate does not add package repositories or choose a separate beta/dev feed. Package installation uses the host's configured APT repositories. Pending candidates from channels such as `proposed`, `backports`, `unstable`, `experimental`, `testing`, `sid`, `beta`, or `nightly` are treated as manual-review blockers before broad maintenance.

For package-specific vulnerability status, use the target distro's official tracker and the host's installed package metadata. Ubuntu security notices and the Debian security tracker can diverge on the same CVE, so do not treat a fix in one distro as proof that the other distro is fixed too.

Choose a control level for scheduled/autopilot posture:

- `relaxed` keeps scheduled runs metadata-only.
- `balanced` allows scheduled metadata refresh and security-first maintenance.
- `hardcore` allows scheduled full maintenance too, but still keeps all hard safety blockers active.

## 6. Inspect the current host state

Useful packaged commands:

```bash
hostmate-facts
hostmate-render-assets --output-dir /tmp/hostmate-assets
hostmate-support-bundle --output-dir /tmp/hostmate-support
```

## 7. Understand maintenance behavior

HostMate now treats all execution surfaces consistently:

- web/API actions go through the bounded `ActionService` path
- execute requests require a fresh approval token from the current preview
- scheduled maintenance goes through the same bounded path
- the default scheduled profile runs `apt-get update` only
- `refresh_package_metadata` is available as a scoped action that runs `apt-get update` only
- broad maintenance creates a pre-execution checkpoint bundle
- blocked timer runs are recorded as `maintenance.blocked`
- blocked scheduled runs are treated as an expected clean unit outcome, not a broken `systemd` service failure

That means HostMate does not silently bypass its own mode checks, drift checks, policy guards, or checkpoint rules.

## 8. Enable the maintenance timer only when intended

Timer execution is opt-in:

```bash
sudo systemctl start hostmate-maintenance.timer
sudo systemctl enable hostmate-maintenance.timer
```

Before enabling it, make sure:

- onboarding is complete
- the operation mode is what you actually want
- you understand that blocked runs will be recorded honestly instead of forced through

## 9. Useful paths

- config: `/etc/hostmate/config.yaml`
- runtime data and audit: `/var/lib/hostmate`
- logs: `/var/log/hostmate`
- packaged templates/static/wheels: `/usr/share/hostmate`
- runtime symlink: `/opt/hostmate/venv`

## 10. Optional external notifications

HostMate can send outbound notifications through SMTP email, a user-owned Telegram bot, or an operator-owned HTTPS webhook.

Use the `External notifications` section on `Maintenance & Audit`, or use the [external notifications guide](notifications.md), after onboarding if you want this beta feature. Keep it notify-only for the first trial:

- configure the channel through `/api/settings/notifications`
- send `/api/notifications/test`
- check `/api/diagnostics/notification-status` or the `External notifications` card for the latest delivery/suppression result and enabled event policy
- check `/api/diagnostics/data-flow` or the `Data flow & egress` card to confirm which outbound channels are active before trusting notifications
- confirm the API response and audit export do not expose SMTP passwords, Telegram bot tokens, or webhook bearer secrets
- do not configure Telegram webhooks or polling for HostMate
- do not point webhook delivery at localhost, non-public addresses, or internal admin surfaces
- keep SMTP on STARTTLS or SMTP SSL; plaintext SMTP is rejected by default

## 11. Safe first checks

```bash
hostmate-facts
systemctl status hostmate-web.service --no-pager
systemctl status hostmate-exec.socket --no-pager
sudo systemd-analyze verify /lib/systemd/system/hostmate-web.service /lib/systemd/system/hostmate-exec@.service /lib/systemd/system/hostmate-request@.service /lib/systemd/system/hostmate-maintenance.service
```

Inside the UI, verify:

- facts are loading
- the dashboard shows an operator inbox that separates changed-now, blocking-now, review-next, and watchlist signals
- the dashboard shows the current surface policy snapshot and HostMate boundaries when adjacent services are detected
- diagnostics shows read-only adjacent-surface summaries when Docker, Compose, nginx, Caddy, Apache, UFW, fail2ban, or VPN context is available
- diagnostics shows the data-flow/egress report with local-only, active external, available external, and blocked channels
- diagnostics shows compact adjacent guidance so the operator can tell which adjacent stacks need attention and which ones are simply protective context
- diagnostics shows compact operator proposals that turn drift, blocked maintenance, and adjacent-stack context into suggested manual reviews
- diagnostics shows typed update-review items so pending packages touching adjacent stacks are visible before you decide whether to update anything
- diagnostics shows inbound quarantine, local intent candidates, and safe-intent spec drafts without turning inbound payloads into executable actions
- the dashboard or diagnostics page shows whether package state changed outside HostMate's previous observation window
- the package-awareness section shows the latest apt-history command and action summary when `history.log` is available
- the package-awareness section also shows the latest package mutation from `dpkg.log`, which is often the more truthful last-change signal for direct package installs
- maintenance previews show planned commands
- the `refresh_package_metadata` preview should show only `apt-get update`
- `/maintenance` shows the latest outcome and latest checkpoint metadata
- `/diagnostics` explains current action impact from detected surfaces instead of only dumping raw facts JSON

If you want the same posture model through automation instead of the HTML UI, use:

```bash
curl http://127.0.0.1:8765/api/diagnostics/posture
curl http://127.0.0.1:8765/api/diagnostics/adjacent-guidance
curl http://127.0.0.1:8765/api/diagnostics/adjacent-proposals
curl http://127.0.0.1:8765/api/diagnostics/operator-inbox
curl http://127.0.0.1:8765/api/diagnostics/package-awareness
curl http://127.0.0.1:8765/api/diagnostics/update-review
curl http://127.0.0.1:8765/api/diagnostics/inbound-quarantine
curl http://127.0.0.1:8765/api/diagnostics/inbound-intents
curl http://127.0.0.1:8765/api/diagnostics/inbound-intent-specs
```

If you want to inspect the packaged sandbox boundary itself, this is the honest rule of thumb:

- `hostmate-web.service` and `hostmate-exec@.service` should now score materially better under `systemd-analyze security`
- `hostmate-request@.service` and `hostmate-maintenance.service` will still look comparatively exposed, because they front broad package-maintenance paths and HostMate intentionally does not fake an over-tight sandbox there

## 12. What not to expect

HostMate is not:

- a PaaS
- a Docker control plane
- a VPN panel
- unrestricted shell automation
- magical automatic rollback for arbitrary package changes

The checkpoint bundle is a forensic safety aid, not a fake promise of universal rollback.
