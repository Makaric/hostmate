# HostMate Linux Smoke Run

This document captures the current Linux validation sequence for HostMate v1.

## Current status

The current Linux smoke-run coverage has been completed on:

- WSL Ubuntu 24.04
- Debian GNU/Linux 12 (bookworm) via a debootstrap rootfs/chroot inside WSL
- Ubuntu 24.04 (noble) via a debootstrap rootfs/chroot inside WSL
- Ubuntu 24.04 guest VM in the dedicated lab
- Debian GNU/Linux 12 guest VM in the dedicated lab

Validated successfully:

- editable install in a Linux Python environment
- `pytest`
- `python -m hostmate.cli facts`
- `python -m hostmate.cli render-linux-assets --output-dir ...`
- live web UI startup on `127.0.0.1:8765`
- first-run onboarding
- config persistence
- SQLite audit creation and audit rendering
- real maintenance execution validation
- bounded privileged execution through the `systemd` socket/request-unit path

## WSL run sequence

From the repo root inside Linux:

```bash
cd /mnt/f/dev/projects/hostmate
python3 -m venv .runtime/wsl-smoke-venv
source .runtime/wsl-smoke-venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
pytest -q
```

Use a writable runtime override:

```bash
export HOSTMATE_CONFIG_PATH=/mnt/f/dev/projects/hostmate/.runtime/wsl-smoke-runtime/config.yaml
export HOSTMATE_DATA_DIR=/mnt/f/dev/projects/hostmate/.runtime/wsl-smoke-runtime/data
export HOSTMATE_LOG_DIR=/mnt/f/dev/projects/hostmate/.runtime/wsl-smoke-runtime/logs
```

CLI smoke:

```bash
python -m hostmate.cli facts
python -m hostmate.cli render-linux-assets --output-dir /mnt/f/dev/projects/hostmate/.runtime/wsl-smoke-assets
```

Live web smoke:

```bash
python -m hostmate.cli web
```

Then verify from the client side:

- `GET /` shows onboarding on a fresh runtime
- `POST /onboarding` redirects to `/`
- `GET /` shows dashboard after onboarding
- `GET /maintenance` shows audit history
- `GET /api/diagnostics/audit-trail` returns safe recent audit summaries
- `GET /api/audit` returns raw audit entries only when called with `X-HostMate-Request-Token`
- `GET /api/maintenance/report` returns administrative maintenance status only when called with `X-HostMate-Request-Token`

## Linux issues found and fixed during WSL smoke-run

1. Non-root POSIX fallback paths
- Problem: default Linux paths used `/etc/hostmate` and `/var/lib/hostmate`, which caused immediate failures in non-root local Linux development and even test import.
- Fix: default config/data/log paths now fall back to repo-local `.runtime` paths unless HostMate is running as root on POSIX or explicit env overrides are set.

2. Template rendering on current Starlette
- Problem: `TemplateResponse(...)` used an outdated call shape and caused live UI rendering to fail with `TypeError: unhashable type: 'dict'`.
- Fix: template calls now use the current signature with `request` as the first argument.

3. Test fragility around maintenance preflight
- Problem: the maintenance test assumed the full-maintenance shell chain was the first command executed, but Linux preflight legitimately runs `pgrep` first.
- Fix: the test now locates the shell-chain command by content rather than brittle ordering.

4. Post-v2 preview/request test fragility on Linux
- Problem: after the new preview/request/approve flow was added, two tests incorrectly assumed preview and request would run no shell commands at all. On Linux, preflight legitimately performs `pgrep` and that is still non-execution behavior.
- Fix: the tests now allow preflight-only `pgrep` activity while still asserting that no maintenance commands are executed during preview/request.

## Guest VM execution validation

The dedicated Ubuntu lab host now provides two real guest targets:

- `ubuntu2404-base`
- `debian12-base`

Those guests validated more than smoke:

- `pytest` passed at `32 passed`
- `systemd-analyze verify` accepted:
  - `hostmate-exec.socket`
  - `hostmate-exec@.service`
  - `hostmate-request@.service`
  - `hostmate-web.service`
  - `hostmate-maintenance.service`
- `hostmate-exec.socket` was enabled and listening
- a non-root `hostmate` process executed `rotate_journal` through the privileged socket broker
- the root-owned `hostmate-request@...` unit completed successfully
- the final `action.execute` audit record was written by the app-side process

One realistic upgrade-state issue was also found:

- if a stale root-owned `/var/lib/hostmate/audit.sqlite3` was left behind from an earlier run, the app later failed with `sqlite3.OperationalError: attempt to write a readonly database`

That was fixed in the package/install helpers by healing the ownership of:

- `audit.sqlite3`
- `audit.sqlite3-shm`
- `audit.sqlite3-wal`

Representative validation artifact:

- `F:\dev\projects\.agent\tmp\hostmate-privexec-guest-validation.json`

## Next phase

The next meaningful step is no longer "prove privileged execution exists." That step is done.

The next phase is:

- install/runtime polish around the validated privileged path
- then add new privileged actions only when they deserve the same bounded treatment

## Debian 12 chroot run sequence

Because the current Windows session did not have the required Hyper-V permissions, the Debian 12 pass was executed through a real Debian 12 `debootstrap` rootfs hosted on the WSL ext4 filesystem rather than through a managed VM.

Key validation points from the Debian run:

- distro facts resolved as `Debian GNU/Linux 12 (bookworm)`
- `supported_for_execute: true`
- editable install succeeded under Debian Python 3.11
- `pytest` passed with `16 passed`
- `render-linux-assets` emitted the expected `config.yaml`, timer override, and journald drop-in
- live onboarding wrote `config.yaml`
- audit created `audit.sqlite3` and rendered the onboarding event

Representative runtime artifacts from the Debian run:

- `/var/tmp/hostmate-debian12-rootfs/workspace/hostmate/.runtime/debian12-smoke-runtime/config.yaml`
- `/var/tmp/hostmate-debian12-rootfs/workspace/hostmate/.runtime/debian12-smoke-runtime/data/audit.sqlite3`
- `/var/tmp/hostmate-debian12-rootfs/workspace/hostmate/.runtime/debian12-smoke-assets/systemd/hostmate-maintenance.timer.d/override.conf`
- `/var/tmp/hostmate-debian12-rootfs/workspace/hostmate/.runtime/debian12-smoke-assets/journald.conf.d/hostmate.conf`

## Ubuntu 24.04 noble rootfs run sequence

Because the Windows session still did not have the required Hyper-V permissions, the Ubuntu 24.04 pass was completed through a real Ubuntu 24.04 `debootstrap` rootfs hosted on the WSL ext4 filesystem rather than through a managed VM.

Key validation points from the Ubuntu run:

- distro facts resolved as `Ubuntu 24.04 LTS`
- `supported_for_execute: true`
- editable install succeeded under Ubuntu Python 3.12
- `pytest` passed with `24 passed`
- `render-linux-assets` emitted the expected `config.yaml`, timer override, and journald drop-in
- live onboarding returned `303`
- dashboard rendered after onboarding
- audit created `audit.sqlite3` and stored the onboarding event

Representative runtime artifacts from the Ubuntu run:

- `/var/tmp/hostmate-ubuntu2404-rootfs/workspace/hostmate/.runtime/ubuntu2404-smoke-runtime/config.yaml`
- `/var/tmp/hostmate-ubuntu2404-rootfs/workspace/hostmate/.runtime/ubuntu2404-smoke-runtime/data/audit.sqlite3`
- `/var/tmp/hostmate-ubuntu2404-rootfs/workspace/hostmate/.runtime/ubuntu2404-smoke-assets/systemd/hostmate-maintenance.timer.d/override.conf`
- `/var/tmp/hostmate-ubuntu2404-rootfs/workspace/hostmate/.runtime/ubuntu2404-smoke-assets/journald.conf.d/hostmate.conf`
- `/var/tmp/hostmate-ubuntu2404-rootfs/workspace/hostmate/.runtime/ubuntu2404-audit.json`
