# HostMate Legal and Privacy Notes

This document is an operator-facing product note, not legal advice. Before public distribution, replace it with counsel-reviewed terms and a jurisdiction-specific privacy policy.

## Current Scope

HostMate private beta is a self-hosted Debian/Ubuntu operations assistant. It runs on infrastructure controlled by the operator and is intended for trusted private testing only.

Do not use this beta as:

- a public SaaS service
- a multi-tenant control panel
- an unrestricted shell automation tool
- a substitute for backups, snapshots, SSH recovery, or provider console access
- a guarantee that maintenance can always be rolled back

## Authorized Use

Use HostMate only on hosts where you have permission to administer the machine.

Do not use HostMate to access, modify, conceal, scan, or disrupt systems you do not own or operate with explicit authorization.

The operator remains responsible for:

- choosing the target host
- reviewing detected surfaces before execution
- preserving recovery access
- approving or rejecting typed actions
- complying with provider, workplace, and local rules

## Privacy Model

HostMate is local-first in this private beta. It does not include HostMate product telemetry and does not phone home to a HostMate service.

By default, HostMate stores state on the target host:

- `/etc/hostmate/config.yaml`
- `/var/lib/hostmate`
- `/var/log/hostmate`
- `/opt/hostmate/venv`

Optional outbound data flows are operator-controlled. External data may leave the host only when the operator configures or invokes features such as:

- operating system package repository metadata refresh
- OpenAI-backed proposal generation
- SMTP notifications
- Telegram Bot API notifications
- HTTPS webhook notifications

Do not enable optional external channels unless the host-derived data flow is acceptable for that machine.

## Secrets

HostMate redacts known secret classes from normal diagnostics, audit surfaces, and support bundles where possible. This includes request tokens, approval tokens, API keys, SMTP passwords, Telegram bot tokens, and webhook secrets.

Current limits:

- root or equivalent local administrators can read HostMate config and data
- HostMate does not yet use an OS secret store
- screenshots, shell history, manually copied logs, and pasted chat messages can still leak secrets

Rotate any secret that was shared outside the host boundary.

## No Warranty

This private beta is provided for controlled testing. It is not offered with uptime, fitness, data-loss, rollback, security, or maintenance-success guarantees.

Checkpoint bundles, audit exports, and support bundles are evidence and recovery aids. They are not a universal restore system.

## Related Docs

- [Private beta policy](private-beta.md)
- [Operator responsibility](operator-responsibility.md)
- [Failure modes](failure-modes.md)
- [Threat model](threat-model.md)
