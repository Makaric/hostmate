# HostMate Failure Modes

This page is the private-beta recovery checklist. It is intentionally conservative.

Use it together with the [Private beta policy](private-beta.md).

## First rule

Keep an independent recovery path open before testing HostMate:

- provider console, VM console, snapshot, or out-of-band SSH path
- current SSH session kept open during package install and first web start
- no HostMate testing on the only VPN/control host unless the VPN path is already understood

HostMate is not a rollback product. Its checkpoints and validation reports are evidence for recovery decisions, not an automatic undo button.

## Package install fails

Start with the package-manager state:

```bash
sudo dpkg --configure -a
sudo apt-get install -f
dpkg -l hostmate
systemctl status hostmate-exec.socket --no-pager
```

Expected package lifecycle after a successful install:

- `hostmate-exec.socket` is `enabled` and `active`
- `hostmate-web.service` is installed but not auto-started
- `hostmate-maintenance.timer` is installed but not auto-started

If install fails midway, do not manually delete `/opt/hostmate` first. Let `dpkg --configure -a`, `apt-get install -f`, or `dpkg -r hostmate` own the package state.

## Web UI does not start

The web UI is intentionally opt-in:

```bash
sudo systemctl start hostmate-web.service
systemctl status hostmate-web.service --no-pager
journalctl -u hostmate-web.service -n 80 --no-pager
```

Expected default listener is `127.0.0.1:8765`. Do not expose it directly to the public internet.

## Privileged socket is missing

Check the bounded privileged surface:

```bash
systemctl is-enabled hostmate-exec.socket
systemctl is-active hostmate-exec.socket
systemctl status hostmate-exec.socket --no-pager
```

If it is disabled after a reinstall, reinstall the current package candidate. Current package configure explicitly enables and starts the socket.

## Reboot behavior

After reboot, expected state:

- `hostmate-exec.socket`: `enabled` and `active`
- `hostmate-web.service`: inactive unless the operator explicitly enabled it
- `hostmate-maintenance.timer`: inactive unless the operator explicitly enabled it

Validate with:

```bash
systemctl is-enabled hostmate-web.service hostmate-exec.socket hostmate-maintenance.timer
systemctl is-active hostmate-web.service hostmate-exec.socket hostmate-maintenance.timer
```

## Remove HostMate

For normal package removal:

```bash
sudo hostmate-uninstall
sudo dpkg -r hostmate
```

Expected removal behavior:

- HostMate units are stopped and disabled before removal.
- Generated `/opt/hostmate` runtime virtualenvs are removed.
- Operator config, audit data, and logs under `/etc/hostmate`, `/var/lib/hostmate`, and `/var/log/hostmate` are preserved.

If you want to manually archive evidence before removal:

```bash
sudo hostmate-support-bundle --output-dir /tmp/hostmate-support
sudo hostmate-audit-export --output-dir /tmp/hostmate-audit-export
sudo tar -C / -czf /tmp/hostmate-runtime-backup.tar.gz etc/hostmate var/lib/hostmate var/log/hostmate
```

## Dependency scan

The release-readiness dependency scan uses project-local tooling only:

```bash
.venv/bin/python scripts/run_dependency_audit.py --candidate 0.1.0-92
```

Windows fallback:

```powershell
.\.venv\Scripts\python.exe .\scripts\run_dependency_audit.py --candidate 0.1.0-92
```

Current `0.1.0-92` evidence:

- `dist/security/pip-audit-runtime-0.1.0-92.json`
- `dist/security/pip-audit-lock-pins-0.1.0-92.json`
- `dist/security/dependency-audit-0.1.0-92.summary.json`

Both runtime requirements and normalized lock pins reported zero known vulnerabilities at scan time.

## Validation timeout

If release validation times out:

1. Check whether `dpkg`, `apt`, or a reboot is still running on the guest.
2. Do not kill remote package-manager processes blindly.
3. If only the local validation process is stuck waiting for credentials, stop the local process and rerun with `HOSTMATE_*_PASSWORD` environment variables set for that shell.

Keep lab guests shut down after validation unless they are actively being used.
