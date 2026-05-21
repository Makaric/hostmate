# Security Policy

HostMate is currently in controlled private beta.

Do not publish live exploit details, private host data, request tokens, approval tokens, API keys, SMTP passwords, Telegram bot tokens, webhook secrets, SSH keys, or full HostMate configuration files in public issues or discussions.

## Supported Versions

The current private beta candidate is:

| Version | Status |
| --- | --- |
| 0.1.0-92 | Controlled private beta |

Older beta builds are retained as validation history only.

## Reporting A Vulnerability

If you have repository access, use GitHub private vulnerability reporting or a private security advisory for this repository.

If you are a private beta operator without advisory access, report the issue through the private onboarding channel that gave you the beta artifact. Include only redacted evidence unless the maintainer explicitly requests a secure transfer path.

Useful redacted evidence:

- HostMate version
- Debian or Ubuntu version
- whether the host has VPN, firewall, reverse proxy, Docker, or control-panel surfaces
- redacted `hostmate-facts` output
- redacted service status and HostMate journal excerpts
- redacted `hostmate-support-bundle` archive when available

Do not include:

- request tokens or approval tokens
- SSH keys
- OpenAI API keys
- SMTP passwords
- Telegram bot tokens
- webhook bearer secrets or full webhook URLs
- full `/etc/hostmate/config.yaml`
- private hostnames or IP addresses unless they are needed and intentionally disclosed

## Security Boundary

For the private beta, HostMate is local-first and loopback-first. Keep the web UI bound to `127.0.0.1` and access it through SSH port forwarding unless a later hardening pass explicitly owns a remote browser topology.

HostMate is not currently offered as:

- a public SaaS product
- a multi-tenant admin panel
- a public internet control panel
- a VPN management panel
- a replacement for provider console access, backups, snapshots, or SSH recovery
