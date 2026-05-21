# HostMate Operator Responsibility

This document defines the operator responsibility boundary for private beta use.

It is not legal advice and it is not a substitute for local policy review. It is a product-safety contract: HostMate can help inspect, preview, block, and execute a narrow set of typed host actions, but the operator remains responsible for choosing where and how to use it.

## Authorized use only

Use HostMate only on machines where you have permission to administer the host.

Do not use HostMate to:

- administer a machine you do not own or control
- hide changes from the host owner or provider
- bypass provider, workplace, or legal restrictions
- expose the HostMate web UI directly to the public internet
- run broad maintenance when you do not have a recovery path
- turn HostMate into an unrestricted shell, botnet controller, scanner, or abuse tool

If the permission boundary is unclear, do not install HostMate on that host.

## Operator owns the change decision

HostMate private beta is a decision-support and execution-boundary tool. It is not an autonomous administrator.

Before executing a typed action, the operator is responsible for checking:

- the target host is supported by this beta
- SSH, provider console, VM console, or snapshot recovery is available
- detected VPN, firewall, reverse proxy, Docker, and control-panel surfaces are understood
- the action preview matches the intended change
- the approval token corresponds to the current reviewed state
- the change is acceptable for the services already running on the host

HostMate safety blockers remain active in every control level. Do not treat `hardcore` mode as permission to ignore blockers.

## Data and external services

HostMate is local-first and has no product telemetry in this private beta. External data flow only happens when the operator configures or invokes a feature that needs it.

Before enabling optional external channels, the operator is responsible for accepting that data flow:

- OpenAI-backed proposal generation may send host-derived context and operator prompts to the configured model provider.
- SMTP email notifications may send event text through the configured mail server.
- Telegram notifications may send event text to the Telegram Bot API.
- HTTPS webhook notifications may send event payloads to the configured endpoint.

Do not enable these channels on a host if the data flow is not acceptable for that host.

## Evidence hygiene

Prefer the redacted support bundle for private beta diagnostics:

```bash
sudo hostmate-support-bundle --output-dir /tmp/hostmate-beta-evidence
```

Before sharing evidence, the operator is responsible for checking that it does not contain:

- request tokens
- approval tokens
- SSH keys
- OpenAI API keys
- SMTP passwords
- Telegram bot tokens
- webhook secrets
- full `/etc/hostmate/config.yaml`
- private hostnames, domains, or IPs that should not be disclosed

Rotate any secret that was pasted into chat, screenshots, public issues, or shared logs.

## No warranty or automatic rollback guarantee

The private beta is provided for controlled testing. It does not guarantee uptime, successful package maintenance, automatic rollback, or recovery from arbitrary host changes.

HostMate checkpoint bundles and audit exports are forensic aids. They help preserve context, but they are not a universal restore mechanism.

Use [Private beta policy](private-beta.md), [Failure modes](failure-modes.md), and Private beta handoff as the operating boundary before any real-host trial.
