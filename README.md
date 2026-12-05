# HostMate

**An audit-first AI ops assistant for Debian/Ubuntu VPS hosts.**

Detects your Coolify, nginx, Docker, UFW, fail2ban, VPN — and stays out of their way.
Every action is typed, previewed, approved, audited. No raw shell for the AI.

Currently a private beta with a public-facing source preview. Self-hosted, single-operator, Apache-2.0.

## Who this is for

You run one or a few Debian/Ubuntu VPS. You already use some mix of Docker, nginx, a reverse proxy, a VPN, maybe a panel. You want AI help with routine ops — but not "ChatGPT with `sudo`" reckless. You want every action previewed and logged.

## Who this is not for

- People who want a PaaS / Docker control plane / monitoring platform / VPN panel — those exist, this is not one
- People who want one AI to manage a fleet of hosts from one pane — that is Phase 2, not v1
- People who want unrestricted AI shell access — HostMate refuses that on purpose

## What makes it different

HostMate detects adjacent stacks and **does not take them over**. Coolify, Hestia, Webmin, aaPanel all want to own your server; HostMate is built to coexist. Concrete list of surfaces it currently recognises and leaves alone: Docker, Compose, nginx, Caddy, Apache, UFW, fail2ban, Tailscale, WireGuard, OpenVPN, Cockpit, Webmin, Portainer, Coolify, CapRover, HestiaCP, YunoHost, Netdata, AWX, Semaphore UI, Rundeck.

Every mutation goes through the same boundary: typed action → preview → operator approval → execute → audit. The audit log records blocked attempts and rejected requests too, not just successes.

## Installation: private beta or public source

**Private beta package:** If you already have an authorized `.deb` for your
architecture, use the [install quickstart](docs/install-quickstart.md) for
preflight, installation, and first startup.

**Public source preview:** This repository does not include the private beta
package. Start with [Local development](#local-development) to work from source.
To use the package-based quickstart from a public checkout, build a local Debian
package first; see [Debian package direction](#debian-package-direction) for
packaging context.

## Documentation

- [Why HostMate](docs/why-hostmate.md) — fit test, what it is, what it is not
- [Install quickstart](docs/install-quickstart.md) — local install
- [Remote mode quickstart](docs/remote-mode-quickstart.md) — HTTPS over the internet, end to end
- [Architecture](docs/architecture.md) — how the typed-action boundary works
- [Threat model](docs/threat-model.md) — what HostMate defends against
- [Operator responsibility](docs/operator-responsibility.md) — what the operator still owns
- [Roadmap](docs/roadmap.md) — Phase 1, Phase 1.5 (MCP target mode), Phase 2
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

This sanitized export is a public-facing preview of the current private beta source. It includes the application code, tests, package metadata, and public documentation; it does not include private live-VPS evidence, private release artifacts, or the full private validation history.

## What HostMate is

HostMate is:

- a private operator tool
- a safety and policy layer above a Linux host
- a typed maintenance assistant with preview and approval
- an audit-friendly execution surface for Debian and Ubuntu machines
- a compatibility layer that detects adjacent stacks before proposing changes

## What HostMate is not

HostMate is not:

- a PaaS
- a Docker control plane
- a monitoring suite
- a VPN panel
- a replacement for Ansible
- a generic AI shell with unrestricted command execution

## When HostMate makes sense

Use HostMate if you want:

- a safer way to inspect and maintain Debian or Ubuntu hosts
- to see existing host surfaces before HostMate proposes anything that could conflict with them
- to understand which current host surfaces are merely informative and which ones are actively constraining HostMate actions
- to get compact adjacent-stack guidance without handing HostMate ownership of those stacks
- exact command previews before changes
- a pre-execution checkpoint bundle before broad maintenance changes
- explicit approval before dangerous execution
- a tool that respects the rest of your stack instead of taking it over

Skip HostMate if you need:

- a full DevOps platform
- broad infrastructure orchestration
- multi-tenant SaaS administration
- a product that replaces your existing Docker, monitoring, VPN, or automation stack

## Repository layout

- `src/hostmate/` - application code
- `templates/` - Jinja templates for the web UI
- `static/` - CSS assets
- `systemd/` - service and timer units
- `debian/` - Debian package metadata
- `scripts/` - install and uninstall helpers
- `docs/` - architecture and threat model notes

## Local development

Ubuntu/Linux primary workflow:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/python -m pytest -q
```

Windows fallback:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e .[dev]
.\.venv\Scripts\python.exe -m pytest -q
```

OpenAI proposal support is optional. The base app runs without the OpenAI SDK; install the `llm` extra if you want live OpenAI-backed proposals outside the development extra.

## Debian package direction

The Debian package path now builds a bundled wheelhouse during package build, then creates a target-native virtualenv during package installation without reaching back out to PyPI from `postinst`. The build fetch step is now locked to exact wheel hashes through `debian/hostmate-venv.lock.txt`, so the build no longer trusts whatever matching dependency artifact the index serves on a given day. The package bootstraps a versioned runtime under `/opt/hostmate/venvs/<id>` and keeps `/opt/hostmate/venv` as the stable symlink used by `/usr/bin/hostmate-*` and the systemd units.

That runtime path has been validated on both Debian 12 and Ubuntu 24.04 lab guests:

- `hostmate-facts` works after install
- `hostmate-render-assets` works after install
- installed checkpoint bundle creation works after install
- packaged web imports resolve correctly from `/usr/share/hostmate`
- only `hostmate-exec.socket` is auto-enabled by default
- packaged `systemd` units pass `systemd-analyze verify`
- packaged `hostmate-web.service` starts cleanly under its stricter sandbox profile
- packaged broker execution still works through the installed socket/request-unit path

The service hardening split is deliberate:

- `hostmate-web.service` and `hostmate-exec@.service` use stronger sandboxing (`ProtectSystem=strict`, bounded address families, namespace restrictions, and related low-risk guards)
- `hostmate-request@.service` and `hostmate-maintenance.service` stay on a lighter profile because they can legitimately run `apt/dpkg` and package maintainer scripts, which are too broad to pretend-safe inside an aggressive filesystem sandbox

Current caveat: installation is now offline from the guest's point of view, but the package build still downloads wheels up front. That is good enough for private reproducible builds, but it is not yet a Debian-pure source-package story.

The repeatable release-freeze gate now lives in:

- `scripts/validate_packaged_candidate.py`
- `scripts/private_beta_release_gate.py`

For the final local private-beta handoff check:

```bash
.venv/bin/python scripts/private_beta_release_gate.py
```

Windows fallback:

```powershell
python .\scripts\private_beta_release_gate.py
```

The gate prefers the repository `.venv` when present, so it does not depend on the global `python` having pytest installed.

Lab addresses are intentionally treated as run-time inputs. Before package validation, verify the current Ubuntu lab host address over SSH and do not assume a stale VPN address such as `10.8.0.10` still points at the lab.

If the direct dependency set changes, refresh the build lock with:

```bash
.venv/bin/python scripts/refresh_debian_lock.py --python .venv/bin/python
```

Windows fallback:

```powershell
.\.venv\Scripts\python.exe .\scripts\refresh_debian_lock.py --python .\.venv\Scripts\python.exe
```

For the cleanest target-accurate lock, prefer running that refresh helper on Debian or Ubuntu. Running it on Windows can add harmless host-marker noise that the Linux package build does not actually need.

Run the web UI:

```bash
HOSTMATE_CONFIG_PATH="$PWD/.runtime/config.yaml" .venv/bin/python -m hostmate.cli web --reload
```

Windows fallback:

```powershell
$env:HOSTMATE_CONFIG_PATH = "F:\dev\projects\hostmate\.runtime\config.yaml"
.\.venv\Scripts\python.exe -m hostmate.cli web --reload
```

Render the self-contained dashboard design preview:

```bash
.venv/bin/python scripts/render_dashboard_preview.py
```

Windows fallback:

```powershell
.\.venv\Scripts\python.exe .\scripts\render_dashboard_preview.py
```

Serve the dashboard design preview over a local HTTP URL:

```bash
.venv/bin/python scripts/serve_dashboard_preview.py --port 8879
```

Windows fallback:

```powershell
.\.venv\Scripts\python.exe .\scripts\serve_dashboard_preview.py --port 8879
```

Open `http://127.0.0.1:8879/dashboard-preview.html` while the command is running. This avoids `file://` link handling differences between terminals, browsers, and the Codex desktop app.

Render Linux runtime assets from the current config:

```bash
.venv/bin/python -m hostmate.cli render-linux-assets --output-dir .runtime/linux-assets
```

Windows fallback:

```powershell
.\.venv\Scripts\python.exe -m hostmate.cli render-linux-assets --output-dir .runtime\linux-assets
```

## Maintenance profiles

### Package metadata refresh

`package-metadata-refresh` is the default scheduled maintenance profile. It maps to the scoped `refresh_package_metadata` action and runs:

```bash
apt-get update
```

It refreshes package indexes so HostMate can show a fresher update-review picture, but it does not install, remove, upgrade, autoremove, autoclean, or restart packages. This is the default timer-safe lane: HostMate learns that updates exist, updates the inbox/review/decision layers, and leaves package installation to explicit preview and approval.

Broad package maintenance only uses the host's configured APT repositories. HostMate does not add package repositories or choose a separate beta/dev feed. If a pending package candidate comes from review-oriented channels such as `proposed`, `backports`, `unstable`, `experimental`, `testing`, `sid`, `beta`, `nightly`, or similar non-default channels, HostMate classifies that update as manual-review and blocks generic broad maintenance until the operator explicitly scopes it.

### Security-first

- refresh package metadata
- run `unattended-upgrade`
- run `apt-get autoremove -y`
- run `apt-get autoclean -y`
- rotate and vacuum journald archives

### Full maintenance

HostMate uses the exact scripted maintenance chain requested by the product spec:

```bash
export DEBIAN_FRONTEND=noninteractive
apt-get update && apt-get upgrade -y && apt-get autoremove -y && apt-get autoclean -y
```

`apt-get` is used instead of `apt` because HostMate treats this as an automation-safe path.

Scheduled maintenance now goes through the same bounded `ActionService` execution path as the web/API surface. That means timer-triggered runs respect the same mode checks, policy guards, drift checks, and checkpoint behavior instead of silently bypassing them. If HostMate is not in `EXECUTE` mode, the timer path records `maintenance.blocked` rather than pretending it can run, and the packaged `systemd` unit treats that blocked state as an expected clean outcome rather than a broken timer failure.

Scheduled/autopilot posture is also capped by `control_level`:

- `relaxed` allows scheduled `package-metadata-refresh` only.
- `balanced` allows scheduled `package-metadata-refresh` and `security-first`.
- `hardcore` allows scheduled `package-metadata-refresh`, `security-first`, and `full-maintenance`.

This is not a safety bypass. All levels still enforce hard blockers such as unsupported distro, stale facts, drifted approval, missing confirmation, active VPN broad-maintenance blocks, incomplete package detail, access-critical packages, adjacent-sensitive packages, non-default package channels, and checkpoint/preflight failures.

## Checkpoint bundles

Broad maintenance actions create a pre-execution checkpoint bundle before HostMate mutates package state.

This is intentionally a forensic recovery aid, not a fake promise of automatic rollback. The bundle currently captures:

- the reviewed facts snapshot and state token
- the recent audit tail
- a redacted settings snapshot
- package inventory and manually-installed package lists
- running and enabled systemd units
- basic host identity files such as hostname and `/etc/os-release`

The checkpoint path has been validated both from the source tree on the Ubuntu lab host and from the installed packaged runtime on Debian 12 and Ubuntu 24.04 guests.

## Audit export

HostMate keeps raw audit inspection explicit. To export the audit log for backup or review:

```bash
hostmate-audit-export --output-dir /var/lib/hostmate/audit-exports
```

The command writes a chronological JSONL export plus a manifest containing the entry count, output paths, and SHA-256 checksum. It does not prune, rotate, or delete audit rows.

For private beta support, prefer the redacted support bundle command:

```bash
hostmate-support-bundle --output-dir /tmp/hostmate-support
```

It writes a manifest, redacted facts/settings/audit evidence, selected HostMate service status and journal snippets, and a `.tar.gz` archive. It is read-only and does not run maintenance actions.

## Linux runtime assets

HostMate can render Linux-side runtime files from the active config:

- `config.yaml`
- `systemd/hostmate-maintenance.timer.d/override.conf`
- `journald.conf.d/hostmate.conf`

The install flow uses these rendered assets so the configured maintenance interval and journald retention settings stay aligned with HostMate settings.
