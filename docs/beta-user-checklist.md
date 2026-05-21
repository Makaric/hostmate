# HostMate Beta User Checklist

Use this as the short first-run checklist. The longer runbook is [Beta trial guide](beta-trial-guide.md).

## Before Install

- Confirm the host is Debian 12 or Ubuntu 24.04.
- Keep SSH open in another terminal.
- Keep provider console, snapshot, or reinstall access available.
- Know whether the host runs VPN, firewall, reverse proxy, Docker, or a control panel.
- Do not change VPN, firewall, route, or reverse proxy rules just to install HostMate.

## Install From The Bundle

From the extracted `hostmate-0.1.0-92` bundle:

```bash
bash ./HOSTMATE-INSTALL.sh --help
bash ./HOSTMATE-INSTALL.sh
```

For a reviewed non-interactive run after reading the preflight output:

```bash
bash ./HOSTMATE-INSTALL.sh --yes
```

Expected install result:

- `SHA256SUMS` verification reports `OK` for every file.
- `HOSTMATE-PREFLIGHT.sh` reports `pass` or `review` with warnings you understand.
- `hostmate-exec.socket` is `enabled` and `active`.
- `hostmate-web.service` responds on `127.0.0.1:8765`.
- `hostmate-doctor` reports no failed checks.
- `hostmate-maintenance.timer` remains disabled unless you explicitly enable it later.

## Open The UI

From your admin machine:

```bash
ssh -L 8765:127.0.0.1:8765 user@your-host
```

Then open:

- [http://127.0.0.1:8765](http://127.0.0.1:8765)

## First Onboarding Choices

- Keep bind host as `127.0.0.1`.
- Start in `PROPOSE` mode.
- Keep scheduled maintenance disabled for the first trial.
- Review dashboard and diagnostics before switching to `EXECUTE`.

## First Things To Check

- Distro and host facts are visible.
- VPN, firewall, Docker, reverse proxy, or control-panel surfaces appear as protective context when present.
- Operator inbox separates blockers, review items, watch items, and recent changes.
- `refresh_package_metadata` previews only `apt-get update`.
- Broad maintenance stays blocked when VPN-critical or manual-review package conditions exist.

## Do Not Do This In The First Trial

- Do not expose HostMate directly to the public internet.
- Do not enable `hostmate-maintenance.timer` before manual previews are reviewed.
- Do not run broad maintenance on a VPN-critical host just to prove the beta works.
- Do not delete `/var/lib/hostmate` before exporting audit evidence.
- Do not paste request tokens, approval tokens, API keys, SMTP passwords, Telegram bot tokens, webhook secrets, or full config files into public issues.

## Evidence For A Bug

Prefer the packaged redacted support bundle:

```bash
sudo hostmate-support-bundle --output-dir /tmp/hostmate-beta-evidence
```

Attach the generated archive only after confirming it does not contain local secrets.
