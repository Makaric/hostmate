# External notifications

HostMate supports optional outbound notifications for private operators.

The beta notification layer is intentionally narrow:

- SMTP email delivery
- Telegram Bot API `sendMessage`
- generic outbound HTTPS webhook delivery
- request-token gated configuration
- redacted audit records
- no inbound webhook
- no Telegram polling
- no public listener or extra open port

This gives the operator useful alerts without turning HostMate into a public bot backend, webhook receiver, or monitoring platform.

## Current event coverage

HostMate can notify when:

- a typed action executes successfully
- a typed action is blocked by policy
- scheduled maintenance completes
- scheduled maintenance is blocked
- the operator sends an explicit test notification

The operator can enable or disable these event groups independently:

- action executed
- action blocked
- maintenance completed
- maintenance blocked

Each enabled channel can also carry a channel-specific event allow-list. Leave a channel list empty to inherit the global event policy for that channel. Set a list to route only those event types through that channel, for example sending `action.blocked` to Telegram while sending `maintenance.run` to email.

Repeated identical event notifications are suppressed during the configured duplicate cooldown window. Suppression prevents another outbound send and records a local redacted `notification.suppressed` audit entry.

Disabled notification channels do not create background notification audit noise. The explicit test endpoint still records a redacted `notification.test` audit entry so the operator can prove what happened.

## UI setup

The packaged web UI includes an `External notifications` section on the `Maintenance & Audit` page.

Use it for:

- enabling email or Telegram channels
- enabling a single outbound HTTPS webhook
- setting event policy
- setting duplicate cooldown seconds
- sending a test notification
- checking the latest delivery or suppression status
- checking which notification event types are currently enabled or disabled

`/api/diagnostics/notification-status` returns the same operator-facing delivery status plus an explicit `event_policy` list. Each item includes the source event type, human title, enabled flag, and backing setting name, so external smoke checks can verify the policy without reading the private config file.

## Telegram setup

Create the bot through BotFather and keep the token secret. HostMate only needs the bot token and a chat ID for outbound delivery.

HostMate does not need:

- webhook URL
- polling worker
- public HTTPS ingress
- command handlers
- inline mode

Telegram configuration fields:

- `telegram_enabled`
- `telegram_bot_token`
- `telegram_chat_id`
- `event_action_executed`
- `event_action_blocked`
- `event_maintenance_completed`
- `event_maintenance_blocked`
- `telegram_event_types`
- `duplicate_cooldown_seconds`

Example:

```bash
curl -X POST http://127.0.0.1:8765/api/settings/notifications \
  -H "Content-Type: application/json" \
  -H "X-HostMate-Request-Token: $HOSTMATE_TOKEN" \
  -d '{
    "telegram_enabled": true,
    "telegram_bot_token": "123456:replace-with-your-token",
    "telegram_chat_id": "123456789",
    "telegram_event_types": ["action.blocked", "maintenance.blocked"],
    "event_action_blocked": true,
    "event_maintenance_blocked": true,
    "duplicate_cooldown_seconds": 300
  }'
```

Then send a test:

```bash
curl -X POST http://127.0.0.1:8765/api/notifications/test \
  -H "Content-Type: application/json" \
  -H "X-HostMate-Request-Token: $HOSTMATE_TOKEN" \
  -d '{"message":"HostMate notification smoke"}'
```

Expected result:

- response includes `enabled_channels: ["telegram"]`
- response result has `ok: true`
- audit contains `notification.test`
- bot token is not present in the response or audit payload

## HTTPS webhook setup

Webhook delivery is for operator-owned outbound alert sinks such as a private automation endpoint, notification gateway, or team incident router. It is not an inbound HostMate webhook server.

Webhook configuration fields:

- `webhook_enabled`
- `webhook_url`
- `webhook_secret`
- `event_action_executed`
- `event_action_blocked`
- `event_maintenance_completed`
- `event_maintenance_blocked`
- `webhook_event_types`
- `duplicate_cooldown_seconds`

Example:

```bash
curl -X POST http://127.0.0.1:8765/api/settings/notifications \
  -H "Content-Type: application/json" \
  -H "X-HostMate-Request-Token: $HOSTMATE_TOKEN" \
  -d '{
    "webhook_enabled": true,
    "webhook_url": "https://hooks.example.com/hostmate",
    "webhook_secret": "replace-with-narrow-bearer-secret",
    "webhook_event_types": ["maintenance.blocked"],
    "event_action_blocked": true,
    "event_maintenance_blocked": true
  }'
```

HostMate sends a JSON `POST` with `source`, `subject`, `text`, and `sent_at`. If `webhook_secret` is configured, it is sent as an `Authorization: Bearer ...` header and is redacted from settings responses and audit payloads.

The webhook URL is also treated as sensitive in operator-facing redacted payloads because many providers embed credentials in URL paths. The UI shows whether a URL is configured, but does not render the full stored URL back into the page.

Webhook redirects are disabled. The first configured HTTPS endpoint must accept the POST directly; HostMate will not follow `3xx` responses to avoid sending notification content or bearer credentials to a different destination.

Webhook URLs must:

- use `https://`
- avoid embedded username/password credentials
- avoid URL fragments
- avoid localhost, `.local`, private IP, loopback, link-local, multicast, reserved, shared, or otherwise non-public IP destinations

Those restrictions keep the beta feature from becoming an SSRF path into local admin surfaces. HostMate also resolves the webhook hostname again immediately before delivery, fails closed if it resolves to a non-public address or cannot be resolved, and then opens the HTTPS connection to the already-validated public address while preserving the original hostname for TLS SNI and the `Host` header. That avoids a second DNS lookup during delivery.

## Email setup

Email delivery uses Python's standard SMTP client. Configure either STARTTLS or SMTP-over-SSL depending on the provider.

Email configuration fields:

- `email_enabled`
- `email_smtp_host`
- `email_smtp_port`
- `email_smtp_starttls`
- `email_smtp_ssl`
- `email_username`
- `email_password`
- `email_from`
- `email_to`
- `email_event_types`

STARTTLS example:

```bash
curl -X POST http://127.0.0.1:8765/api/settings/notifications \
  -H "Content-Type: application/json" \
  -H "X-HostMate-Request-Token: $HOSTMATE_TOKEN" \
  -d '{
    "email_enabled": true,
    "email_smtp_host": "smtp.example.com",
    "email_smtp_port": 587,
    "email_smtp_starttls": true,
    "email_smtp_ssl": false,
    "email_username": "ops@example.com",
    "email_password": "replace-with-app-password",
    "email_from": "hostmate@example.com",
    "email_to": "ops@example.com",
    "email_event_types": ["maintenance.run"]
  }'
```

SMTP-over-SSL usually means port `465`, `email_smtp_ssl: true`, and `email_smtp_starttls: false`.

Plaintext SMTP is not supported for HostMate notifications. If `email_enabled` is true while both `email_smtp_starttls` and `email_smtp_ssl` are false, HostMate rejects the settings update and refuses email delivery.

## Security posture

Notification settings are an admin surface because they contain credentials and external destinations.

Current controls:

- configuration API requires the HostMate request token
- test-send API requires the HostMate request token
- unexpected JSON fields are rejected before handler logic
- single-line fields reject control characters before persistence
- SMTP password and Telegram token reject control characters
- webhook bearer secret rejects control characters
- secrets and the configured webhook URL are stored locally in the HostMate config but redacted from API responses and audit payloads
- email delivery requires STARTTLS or SMTP-over-SSL; plaintext SMTP is blocked before settings persistence and before delivery
- Telegram uses a fixed `https://api.telegram.org` base URL, not a user-supplied URL
- Telegram messages use plain text, with no Markdown or HTML parse mode
- webhook delivery requires HTTPS and rejects local/private literal destinations before settings persistence
- webhook delivery resolves hostnames before sending and rejects non-public resolved addresses
- webhook delivery does not follow redirects
- data-flow diagnostics show only the webhook scheme and host, not the full URL path or query
- delivery errors are bounded and do not include secret values
- sends use finite timeouts and no infinite retry loop
- duplicate event sends are suppressed during the configured cooldown window
- per-channel event routing can limit which enabled event types each outbound channel receives
- delivery/suppression diagnostics expose channel status without exposing credentials

Current limitations:

- HostMate does not yet use an OS secret store.
- HostMate does not yet provide retry queues or backoff.
- SMTP host is operator-configured, so only trusted admins should hold the request token.
- Telegram delivery depends on the bot token, chat permissions, and outbound HTTPS availability.
- Webhook delivery depends on the operator-owned endpoint and intentionally does not retry or queue failed sends yet.

## Pre-test checklist

Before enabling notifications on a real host:

- keep HostMate bound to `127.0.0.1`
- do not expose HostMate directly to the public internet
- set Telegram bot privacy and BotFather settings intentionally
- use an app password or narrowly scoped SMTP credential when available
- use a narrow webhook bearer secret if enabling webhook delivery
- send one test notification before relying on event notifications
- check `Maintenance & Audit -> External notifications` for the latest delivery status
- check `Maintenance & Audit -> Data flow & egress` or `/api/diagnostics/data-flow` to confirm which outbound channels are active
- inspect `/api/audit` or the audit export and confirm no token/password values appear
- rotate the Telegram bot token, SMTP password, or webhook secret if any of them were pasted into logs, chat, or screenshots
