# HostMate Private Beta Policy

This document defines the operating boundary for controlled private beta use.

It is an engineering and operator-safety note, not a substitute for legal review.

Read it together with [Operator responsibility](operator-responsibility.md). The short version is: use HostMate only on hosts you are allowed to administer, keep a recovery path, and treat every external data flow as an explicit operator choice.

## Beta status

HostMate is currently a private beta tool for trusted operators on Debian 12 and Ubuntu 24.04 hosts.

Do not treat this build as:

- a public SaaS product
- a managed service
- a multi-tenant admin panel
- a replacement for provider console access, backups, snapshots, or SSH recovery
- a warranty that package maintenance can always be rolled back automatically

Use it only on hosts where you control the machine, the credentials, and the recovery path.

## Privacy model

HostMate is local-first.

By default, HostMate stores its runtime state on the host:

- config: `/etc/hostmate/config.yaml`
- runtime data and audit: `/var/lib/hostmate`
- logs: `/var/log/hostmate`
- packaged runtime: `/opt/hostmate/venv`

HostMate does not include product telemetry in the private beta bundle. It does not phone home to a HostMate service.

Outbound network use happens only when the operator enables or invokes a feature that needs it, such as:

- package-manager metadata refresh through the operating system package repositories
- optional OpenAI-backed proposal generation when configured by the operator
- optional SMTP email notifications
- optional Telegram Bot API `sendMessage` notifications
- optional operator-configured HTTPS webhook notifications

Optional notification and LLM features can send host-derived context or operator-provided message text to the configured external provider. Do not enable those features on a host unless that data flow is acceptable for that host.

## Secret handling

The beta stores secrets locally in HostMate configuration. Current controls redact SMTP passwords, Telegram bot tokens, webhook URLs, webhook bearer secrets, request tokens, approval tokens, and API keys from normal API responses and audit payloads.

Current limitations:

- HostMate does not yet use an OS secret store.
- A local root/admin user can read HostMate config and data paths.
- Screenshots, shell history, copied curl commands, and pasted logs can still leak secrets if the operator includes them manually.

Rotate any token or password that was pasted into chat, screenshots, public issues, or shared logs.

## Operator responsibilities

Before a private beta trial:

- confirm the target is Debian 12 or Ubuntu 24.04
- review the current [Supported platform security snapshot](platform-security-snapshot.md) and the target host's own package metadata before treating old CVEs as fixed or irrelevant
- keep SSH, provider console, VM console, or snapshot recovery available
- keep HostMate bound to `127.0.0.1` unless a later hardening pass explicitly changes that posture
- do not expose the HostMate web UI directly to the public internet
- do not enable scheduled maintenance until manual previews and detected surfaces are reviewed
- keep the scheduled profile at `package-metadata-refresh` until update-review and maintenance-decision output are understood
- treat `hardcore` as a scheduled-maintenance posture only, not as permission to bypass HostMate safety blockers
- do not run broad maintenance on a VPN-critical host just to prove the beta works
- review existing VPN, firewall, reverse proxy, Docker, and control-panel surfaces before allowing execution

If you do not control the host or do not have permission to administer it, do not install HostMate there.

## Evidence sharing

Safe bug reports should prefer the packaged redacted support bundle:

```bash
sudo hostmate-support-bundle --output-dir /tmp/hostmate-beta-evidence
```

If the support bundle command is unavailable or cannot run, collect sanitized evidence manually:

- HostMate version
- Debian/Ubuntu version
- whether the host has VPN/firewall/reverse proxy/Docker/control-panel surfaces
- redacted `hostmate-facts` output
- redacted service status and HostMate journal excerpts
- redacted validation or audit-export snippets

Do not share:

- request tokens
- approval tokens
- SSH keys
- OpenAI API keys
- SMTP passwords
- Telegram bot tokens
- full `/etc/hostmate/config.yaml`
- private hostnames or IPs unless they are needed and intentionally disclosed

## Stop rule

Stop the beta run before continuing if:

- SSH or console recovery becomes unstable
- package management is already broken before HostMate is installed
- active VPN, firewall, or reverse proxy state is not understood
- HostMate reports a blocker you cannot explain
- logs or audit output appear to contain secrets

Use [Failure modes](failure-modes.md) for stop, removal, and evidence-preservation commands.
