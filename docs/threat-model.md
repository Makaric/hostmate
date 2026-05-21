# HostMate Threat Model

## Goals

- help ordinary VPS owners inspect health and run safe maintenance
- avoid exposing a public root bot
- preserve an audit log of all meaningful actions

## Non-goals

- public internet administration surface
- direct public or LAN binding of the HostMate web process
- arbitrary shell execution by the LLM
- broad cross-distro mutation in v1

## Primary controls

- default bind address `127.0.0.1`
- mutating routes require a per-runtime request token
- execute routes also require a single-use approval token bound to the reviewed action and state token
- JSON action preview requires the request token before issuing an approval token
- JSON action proposal generation requires the request token before heuristic or LLM-backed proposal building
- passive dashboard rendering uses local heuristic proposals only and does not trigger LLM proposal calls
- typed actions only
- explicit confirmation for execute mode
- audit logging in SQLite and structured JSON payloads
- rejected UI/API mutation attempts are audited as `action.rejected` after the request-token boundary, while request-token and approval-token values are never stored in audit payloads
- action request and execute APIs use strict payload schemas that reject unexpected fields before handler logic
- settings mutation APIs use strict payload schemas that reject unexpected fields before handler logic
- UI form boundaries enforce port and notification-cooldown ranges before handler logic
- journald size settings reject newline/config fragments before generated systemd drop-ins are written
- single-line generated-config settings reject control characters before persistence
- OpenAI API key settings reject control characters before persistence
- recent rejected mutation attempts are surfaced as operator-inbox review signals so suspicious boundary activity is not buried in raw audit history
- consecutive identical rejected mutation attempts are coalesced with repeat counters to reduce audit-database growth during replay bursts
- audit-health diagnostics expose storage size and event counts before any retention or deletion policy is considered
- recent audit-trail diagnostics expose safe event summaries and repeat counts without making raw payload inspection the default operator workflow
- audit export is an explicit local CLI operation that writes JSONL plus a checksum manifest and does not delete source audit rows
- raw audit export requires the HostMate request token, even though safe diagnostics summaries remain read-only
- raw facts export requires the HostMate request token; structured diagnostics remain the default read-only facts surface
- maintenance report API export requires the HostMate request token because it exposes administrative outcome and checkpoint metadata
- token-bearing admin and action-preview responses send `Cache-Control: no-store`
- browser-facing responses set baseline CSP, frame, referrer, and content-sniffing headers
- request-token validation uses constant-time comparison
- OpenAI API key stored in config, redacted in UI and logs
- SMTP password, Telegram bot token, webhook URL, and webhook bearer secret stored in config, redacted in API responses and audit payloads
- diagnostics expose a read-only data-flow/egress report so operators can see which local and outbound channels are active, available, disabled, or blocked
- external notification settings and notification test-send APIs require the HostMate request token
- notification settings reject unexpected JSON fields and control-character injection before persistence
- plaintext SMTP is rejected before notification settings are saved and before email delivery is attempted
- Telegram notifications use a fixed Bot API base URL and plain text `sendMessage`; generic webhook notifications are outbound-only, HTTPS-only, and reject localhost/non-public destinations
- notification delivery errors are bounded and do not include credential values
- notification event policy lets operators disable action/maintenance event groups independently and route enabled event types per outbound channel
- duplicate notification cooldown suppresses repeated identical outbound sends and records a redacted local `notification.suppressed` audit entry
- unsupported distro execution blocked by policy
- privileged broker requests are fixed-schema, allowlisted, and size-bounded
- privileged request/result files are root-owned and narrowed to root-only file permissions
- broad maintenance creates a pre-execution checkpoint bundle before package-mutating execution
- package-related drift is surfaced as an explicit operator signal instead of only a generic "state changed" warning
- access-critical package updates are promoted into explicit review signals before broad maintenance can proceed
- the operator can now inspect the latest apt-history transaction summary without opening raw package logs
- the web UI no longer pulls a third-party CDN script for core functionality
- browser-facing responses include a local CSP with `object-src 'none'`, `Permissions-Policy`, frame, referrer, and content-sniffing headers
- packaged `systemd` units now use conservative sandboxing, with the strongest file/network/process restrictions applied to the non-root web surface and the root broker surface
- package removal now stops HostMate units and removes generated `/opt/hostmate` runtime virtualenvs without deleting operator config, data, or logs
- package lifecycle validation covers reboot survival for the privileged execution socket and removal cleanup on a disposable lab guest

## Remote access boundary

HostMate is a private operator tool. The supported access model is local loopback HTTP reached directly on the host, through SSH port forwarding, or through a private operator-controlled network path.

HostMate must not support opening the application server directly on `0.0.0.0`, a public address, or a LAN address as a shortcut around authentication and TLS. The current request token is an operation boundary for local/private use, not a public authentication mechanism. In the current UI, unauthenticated HTML pages can render request tokens into forms and read-only diagnostics intentionally remain reachable on the loopback surface; that is acceptable only inside the private access model.

If remote browser access becomes a product feature, it must be an explicit hardening mode with all of these properties:

- the HostMate origin remains bound to `127.0.0.1`
- public ingress terminates at an operator-owned reverse proxy on HTTPS
- TLS is mandatory before any browser-facing admin surface is reachable
- a real authenticated session gates admin HTML and API routes before request or approval tokens are rendered or issued
- unauthenticated public surface is limited to minimal health/status, if any
- the host firewall and any provider security group keep port `8765` private

This keeps remote access distinct from a public control panel. The feature can improve a single operator's access path, but it must not become a SaaS-style or multi-tenant administration surface.

### Insecure local mode

When HostMate is launched without `--auth-required` / `HOSTMATE_WEB_AUTH_REQUIRED=1`, the process runs in *insecure local mode*. CSRF, Origin, and session-expiry middleware short-circuit. This is a deliberate convenience for the private-beta loopback case and is surfaced loudly:

- a stderr warning at startup
- a persistent `INSECURE LOCAL MODE` banner across every rendered page
- a `web.auth-posture` doctor check that REVIEWs loopback-only insecure mode and FAILs the joint condition of insecure mode plus a non-loopback listener

Remote deployments (reverse proxy + TLS) must run with auth enabled. A non-loopback bind without auth is unsupported and is treated as a misconfiguration by `hostmate doctor`.

The current source includes the private remote-browser hardening pieces for this boundary: route security classification, server-side sessions, Argon2id password storage, login/logout entrypoints, login throttling, token-gated and CLI password setup, a disabled-by-default `HOSTMATE_WEB_AUTH_REQUIRED=1` / `--auth-required` switch for admin/read-only/mutation routes, explicit trusted-host allowlisting, CSRF checks for unsafe authenticated mutations, same-origin browser metadata checks, packaged remote-auth runtime validation, a documented HTTPS reverse-proxy reference path, and a read-only remote-browser validator. The disposable VPS trial evidence in Remote browser access covered HTTPS reverse proxying, HSTS, same-origin unauthenticated redirects, authenticated CSRF rejection/pass behavior, blocked direct app-port access, and reachable SSH recovery. This supports the documented opt-in single-operator path, but it does not make direct public app binding, multi-user auth, or SaaS-style exposure supported; each materially different proxy/firewall topology must still be validated before use.

## Systemd hardening boundary

HostMate now treats `systemd` hardening as another trust boundary, but not as theater.

Current rule:

- harden `hostmate-web.service` and `hostmate-exec@.service` aggressively where the runtime surface is narrow and predictable
- keep `hostmate-request@.service` and `hostmate-maintenance.service` on a lighter profile because they can legitimately run package-manager flows and maintainer scripts

That means HostMate explicitly does **not** claim that broad package maintenance is safely containerized or fully sandboxed. The security model there is still primarily:

- typed actions
- allowlist-only privileged execution
- approval + drift checks
- non-interference policy guards
- checkpoint bundles
- audit

instead of pretending `ProtectSystem=strict` can safely wrap arbitrary `apt/dpkg` side effects.

## Adjacent-stack protection

HostMate must assume the host may already be running unrelated but critical systems.

Current bounded detection covers:

- Docker Engine
- Docker Compose
- nginx
- Caddy
- Apache
- UFW
- fail2ban
- SSH or equivalent remote access services
- common VPN service families
- common external control/admin tools, including server consoles, hosting panels, PaaS tools, monitoring tools, and runbook platforms

The goal is not ownership. The goal is early detection so HostMate can avoid blind interference with network, firewall, VPN, and container surfaces.

Current bounded policy hardening on top of that detection is:

- adjacent-stack surfaces can add explicit warnings to broad maintenance previews
- external control/admin tools are treated as adjacent ownership context and surfaced through guidance/proposal/inbox review signals, not as HostMate-controlled integrations
- active remote access services are treated as protective context and surfaced in guidance/watchlist without becoming a generic broad-maintenance blocker
- active VPN surfaces block broad package maintenance until HostMate has an explicitly scoped connectivity-aware path
- journal-only cleanup remains available because it does not change package or listener state

## Checkpoint and rollback boundary

HostMate now creates a checkpoint bundle before broad package-maintenance execution.

That control is intentionally framed narrowly:

- it gives the operator a durable point-in-time record of host state before HostMate mutates package state
- it improves incident review and rollback planning
- it does not claim magical automatic rollback of arbitrary package or service changes

This matters for security too: HostMate should not imply stronger recovery guarantees than it actually has.

## External notification boundary

External notifications are treated as an outbound-only operator convenience, not as a remote control plane.

Current supported channels:

- SMTP email
- Telegram Bot API `sendMessage`
- generic HTTPS webhook POST

Current non-goals:

- Telegram polling/update handling
- command handling from chat messages
- public notification management endpoint
- alert fan-out, retry queues, or monitoring-suite semantics

Main threats and controls:

- Credential leakage: SMTP passwords, Telegram bot tokens, webhook URLs, and webhook bearer secrets are redacted from API responses and audit payloads.
- Config injection: notification host, address, chat ID, token, webhook URL, and secret fields reject control characters before persistence.
- Plaintext SMTP leakage: email notification settings must use STARTTLS or SMTP-over-SSL; plaintext SMTP is blocked before persistence and before delivery.
- Webhook exposure: inbound Telegram and operator webhook receivers are disabled by default; when explicitly enabled they require per-channel secrets, replay protection, and quarantine review before any future command mapping can be considered.
- Telegram formatting injection: messages are sent as plain text with no Markdown or HTML parse mode.
- URL/SSRF expansion: Telegram uses the fixed `https://api.telegram.org` base URL, while generic webhook URLs must use HTTPS, cannot target localhost, `.local`, private IP, loopback, link-local, multicast, reserved, shared, or otherwise non-public IP destinations, are resolved before delivery, connect to the already-validated public address with the original hostname preserved for TLS SNI and the `Host` header, and are delivered without following redirects.
- Alert loops: delivery is finite and does not retry indefinitely.
- Alert floods: repeated identical events are suppressed during a configured cooldown window.

Residual risks:

- Local config still contains notification credentials until an OS secret-store integration exists.
- SMTP host is operator-configured; do not give the HostMate request token to untrusted users.
- A compromised Telegram bot token can send messages as that bot until rotated in BotFather.
- A compromised webhook bearer secret can authorize notification writes to that webhook until rotated at the destination.

## Data-flow and egress boundary

The `/api/diagnostics/data-flow` report and matching UI cards show HostMate's own local and outbound data paths without exposing configured secret values.

Current channel classes:

- local web UI/API on the configured bind host and port
- local privileged Unix socket at `/run/hostmate-exec.sock`
- optional OpenAI HTTPS proposal generation
- optional quarantine-only Telegram webhook ingress
- optional quarantine-only operator webhook ingress
- optional Telegram Bot API HTTPS notifications
- optional operator-configured HTTPS webhook notifications
- optional SMTP email notifications
- available APT repository access when package metadata refresh or broader maintenance actions are approved

This report is not a firewall or packet capture tool. It describes HostMate's configured behavior and known triggers so the operator can decide whether a channel belongs on that host.

The inbound Telegram and generic webhook entries are quarantine-only receivers when explicitly enabled with their own secrets. Accepted payloads are reduced to audit metadata and do not map remote messages to actions. Operators can mark quarantined entries as `ignore`, `archive`, or `promote_intent` from Diagnostics or the JSON API; those decisions update audit metadata and never execute a command. A `promote_intent` decision creates a non-executable local intent candidate. Operators can draft and review a local safe-intent specification for a candidate, but that draft is still documentation only and does not accept or create an action mapping.
If an operator sets inbound intent flags without configuring receiver secrets, HostMate reports those channels as blocked until authentication is configured.

Residual risks:

- HTTPS still exposes destination, timing, and traffic-volume metadata to the local network path or VPN exit.
- APT repository privacy depends on the host's configured repository URLs; package signatures protect integrity, not all metadata.
- The local web UI should remain bound to `127.0.0.1` unless a separate TLS/reverse-proxy hardening pass owns the exposure.
