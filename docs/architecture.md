# HostMate Architecture

HostMate is now split into five layers:

1. `hostmate-core`
   - distro detection
   - fact collection
   - audit logging
   - typed action catalog
   - maintenance planning
2. `hostmate-web`
   - FastAPI endpoints
   - Jinja templates
   - onboarding and settings persistence
3. `hostmate-privileged`
   - bounded execution broker for maintenance actions that need root
   - request validation and allowlist enforcement
   - `systemd` socket and oneshot request units
4. `hostmate-llm`
   - OpenAI Responses API integration
   - structured action proposals
5. `packaging/system integration`
   - systemd services
   - timer units
   - install and uninstall scripts

## Runtime split

The runtime is intentionally asymmetric:

- `hostmate-web.service` runs as `hostmate`
- scheduled maintenance and privileged request units run as `root`
- settings live in `/etc/hostmate/config.yaml`
- runtime data and audit live in `/var/lib/hostmate`
- logs live in `/var/log/hostmate`

This keeps the normal web surface non-root while still allowing a narrow root-backed path for maintenance actions.

## Systemd sandbox split

HostMate now uses two different hardening profiles for packaged `systemd` units.

The stricter profile applies to:

- `hostmate-web.service`
- `hostmate-exec@.service`

Those units now use conservative, bounded sandboxing such as:

- `ProtectSystem=strict` with narrowly-scoped writable paths where needed
- restricted address families
- namespace restrictions
- device isolation
- kernel/control-group protections
- `SystemCallArchitectures=native`
- `LockPersonality=yes`

The lighter profile applies to:

- `hostmate-request@.service`
- `hostmate-maintenance.service`

That is intentional. Those units can legitimately reach `apt`, `dpkg`, and package maintainer scripts. HostMate should not pretend those broad package-management paths can be wrapped in an aggressive filesystem sandbox without real breakage risk. For those units the current model is:

- keep low-risk guards such as bounded address families, `ProtectHome=yes`, `PrivateTmp=yes`, and ABI/personality constraints
- keep the harder safety boundary in typed actions, policy guards, approval flow, drift checks, and checkpoints
- accept that `systemd-analyze security` will still rate those broad root maintenance paths as relatively exposed

## Privileged execution path

HostMate does not give the web app raw root shell access.

Instead the execution path is:

1. the non-root app builds a typed action request
2. `ActionService` selects the local planner or the privileged broker based on runtime context
3. the privileged path connects to `/run/hostmate-exec.sock`
4. `hostmate-exec@.service` runs a tiny root broker for that connection
5. the broker writes a request file and starts `hostmate-request@<request-id>.service`
6. the request unit runs the fixed allowlisted action as root and returns a serialized report
7. the non-root app records the resulting audit entry

The current allowlist is intentionally small:

- `refresh_package_metadata`
- `run_security_maintenance`
- `run_full_maintenance`
- `rotate_journal`

See [Privileged execution](privileged-execution.md) for the detailed trust boundary.

The same bounded path now applies to scheduled maintenance. `hostmate-maintenance` no longer calls the planner directly; it goes through `ActionService.execute()` so timer-triggered runs cannot bypass mode checks, policy guards, drift checks, or checkpoint creation.

Blocked scheduled runs deliberately return a dedicated non-zero exit code from the CLI so shell callers can still tell they did not execute. The packaged `hostmate-maintenance.service` maps that specific exit to `SuccessExitStatus=TEMPFAIL`, which keeps an expected blocked timer run from looking like a broken unit in `systemd`.

Scheduled maintenance is additionally capped by `control_level`. `relaxed` only permits scheduled metadata refresh. `balanced` permits scheduled metadata refresh and security-first maintenance. `hardcore` permits scheduled full maintenance too, but it does not disable hard blockers. VPN-sensitive hosts, unsupported distros, stale or drifted facts, incomplete package detail, access-critical package updates, adjacent-sensitive package updates, non-default package channels, and failed preflight/checkpoint paths remain blocked in every control level.

The web/API execute path now adds one more boundary on top of the per-runtime request token: preview and request responses issue a single-use approval token bound to `action_id + observed_state_token`. Execute requests must present that token, and HostMate consumes it before execution. That makes replaying an old approve form or stale API execute payload materially harder even if an attacker somehow learns the long-lived runtime request token.

The JSON `/api/actions/preview` endpoint now requires the HostMate request token before issuing an approval token. The HTML `/actions` page remains the normal local UI preview surface, while API callers must prove they already crossed the request-token boundary before receiving an execute-capable approval grant.

The JSON `/api/actions/propose` endpoint follows the same rule before building heuristic or LLM-backed proposals. That keeps proposal generation, including any configured model call, behind the same local request-token boundary as other action-oriented API workflows.

Passive dashboard rendering deliberately uses local heuristic proposals only. If LLM proposals are enabled, they are generated through the explicit token-gated proposal API path instead of as a side effect of loading the dashboard.

Token-bearing admin and API responses now send `Cache-Control: no-store`, and request-token validation uses constant-time comparison. Browser-facing responses also include baseline CSP with `object-src 'none'`, `Permissions-Policy`, frame, referrer, and content-sniffing headers. This is not a substitute for binding HostMate to localhost, but it reduces avoidable token exposure through browser/proxy caches, accidental embedding, and cheap timing mistakes.

## Maintenance reporting

HostMate now builds a first-class maintenance report from audit state instead of exposing only raw payload fragments.

That report normalizes:

- the latest maintenance outcome
- the latest blocked timer-triggered run
- the latest checkpoint bundle metadata

The `/maintenance` page and `/api/maintenance/report` now share this same report builder so the operator sees the same status model in both UI and API. The API endpoint is request-token gated because it exposes administrative outcome and checkpoint metadata rather than a public health signal.

## Facts freshness and drift

HostMate now treats fact snapshots as reviewed state, not just transient JSON.

The path is:

1. `FactCollector` gathers the current Debian/Ubuntu snapshot plus a bounded actionable state marker set
2. `FactMonitor` compares that marker set with the last acknowledged HostMate observation
3. the resulting `FactSnapshot` carries:
   - `collected_at`
   - a `state_token`
   - whether actionable drift was seen since the previous observation
   - specific change reasons when drift is detected
4. action preview and request payloads carry the reviewed `state_token`
5. action execute recollects current facts and refuses execution if the reviewed token no longer matches the current token

This closes a real product gap: the UI can no longer pretend that "the state the operator saw" and "the state being executed against" are automatically the same thing.

Ordinary read-only collection does not advance that acknowledgement baseline after the first observation. External drift stays visible until HostMate explicitly acknowledges the current host state, usually after a successful HostMate-owned maintenance action. HostMate also acknowledges its own successful maintenance runs afterward so the next page load does not mislabel HostMate-caused package changes as unexplained external drift.

HostMate now also turns package-related drift into a first-class operator report instead of leaving it buried in generic change reasons. The dashboard, diagnostics page, and `/api/diagnostics/package-awareness` expose:

- whether package state changed outside HostMate's previous observation window
- whether only APT metadata refresh changed
- the latest observed package-activity timestamp
- the latest observed APT metadata refresh timestamp
- the latest package-mutation summary from `dpkg.log`
- the current pending-update and reboot-required state
- the latest apt-history transaction, including commandline, requester, and action summary when `history.log` is available

That matters because "the host changed" is too vague for package-management safety. If `apt`, `dpkg`, unattended-upgrades, or another operator changed package state after the last reviewed HostMate snapshot, the operator should see that as an explicit package-maintenance signal before treating a preview as current.

HostMate now also builds a typed update-review layer on top of that package-awareness state. Instead of only saying "pending updates exist", the dashboard, diagnostics page, and `/api/diagnostics/update-review` now expose:

- which concrete packages are pending review
- current and candidate versions when they can be derived from `apt list --upgradable`
- the package channel and architecture
- whether a pending package overlaps detected adjacent surfaces such as VPN, Docker, nginx, Caddy, Apache, UFW, or fail2ban
- whether HostMate has a detail gap between the aggregate pending-update count and the packages it could describe concretely

This remains read-only. It does not widen execution scope or let HostMate take ownership of adjacent stacks. Its job is narrower: give the operator enough package-level context to decide whether a pending update is ordinary background churn or something that touches an already-detected sensitive surface.

HostMate also builds a maintenance decision report on top of update review. It does not approve package installation; it classifies pending package updates into `maintenance-window-candidate` and `manual-review` lanes. A package becomes manual review if it overlaps detected adjacent surfaces such as VPN, Docker, nginx, Caddy, Apache, UFW, or fail2ban, or if it matches access-critical hints such as OpenSSH, networking, firewall, VPN/tunnel, or service-manager packages. Ordinary packages remain only maintenance-window candidates, especially while broad maintenance is still blocked by surface policy.

That decision layer now feeds the same broad action policy used by preview and execute. Generic package-changing actions stay blocked when manual-review package updates exist or when HostMate sees more pending updates than it can classify at package level. The scoped `refresh_package_metadata` action remains exempt because it only runs `apt-get update` and does not install or restart packages.

The same blocker is also promoted into the operator inbox. If maintenance decisions include manual-review package updates or an incomplete package-detail queue, HostMate creates a `package-decision-blocked-maintenance` blocked item before the operator reaches the action page. This keeps access-critical package blockers visible on the first dashboard screen even when no active VPN surface is detected.

The decision layer also treats non-default candidate channels as manual-review. HostMate does not add repositories or pull from its own package feed; it uses the host's configured APT sources. If APT reports a candidate from channels such as `proposed`, `backports`, `unstable`, `experimental`, `testing`, `sid`, `beta`, `nightly`, or similar review-oriented sources, generic broad maintenance stays blocked until the operator scopes that update explicitly.

HostMate also exposes a read-only maintenance-readiness report. It aggregates execution mode, platform support, fact freshness, package drift, surface policy, package-decision blockers, broad-action preflight blockers, and runtime health into a single `ready`, `review`, or `blocked` status. This report is deliberately advisory and does not add a new mutation path; the actual action policy still lives in typed action preview and execute.

Blocked execute attempts are durable audit events. `ActionService.execute()` records `action.blocked` for known typed actions that HostMate refuses because of unsupported distro state, stale facts, drifted approval tokens, disabled execute mode, preflight blockers, surface policy, package-decision policy, missing confirmation, or checkpoint failure. `action.execute` remains success-only, and maintenance reporting treats `action.blocked` as a blocked latest outcome.

Rejected mutation attempts are recorded separately. The UI/API boundary records `action.rejected` when a request with a valid request token is rejected before execution policy, such as an unknown action request or a missing, expired, replayed, or mismatched approval token. Those audit payloads include the route, stage, action ID, observed state token, and error text, but deliberately do not persist request-token or approval-token values.

The action mutation API now has an explicit JSON contract as well. `/api/actions/request` and `/api/actions/execute` use strict Pydantic payload models with `extra="forbid"`, so fields such as `command`, `script`, or protocol overrides are rejected with validation errors before request-token checks, approval checks, or action mutation logic run.

Settings mutation APIs follow the same schema discipline. `/api/settings/maintenance` and `/api/settings/llm` use strict payload models and reject unexpected fields before settings are saved or audit rows are written.

Journald size settings are validated as plain integer sizes with optional systemd-style binary suffixes before they can be saved or rendered into generated drop-ins. Newlines and arbitrary config fragments are rejected at the settings boundary instead of being passed through to `journald.conf.d` output.

Other single-line settings rendered into generated config surfaces, including `bind_host` and `openai_model`, are normalized and rejected if they contain control characters. For the private beta, `bind_host` is also restricted to loopback-only values so first-use onboarding cannot accidentally expose the local HTTP UI on a public or LAN interface. YAML persistence still uses `safe_dump`; this extra guard is for the hand-rendered local asset path.

The dashboard operator inbox also watches for recent `action.rejected` entries. When they exist, HostMate adds an `action-rejection-review` item to the review lane with the recent count, latest action, stage, route, and reason. This is a visibility signal only; it does not widen execution scope or treat rejected attempts as successful maintenance outcomes.

Consecutive identical `action.rejected` events are coalesced into the latest audit row. HostMate preserves `repeat_count`, `first_seen_at`, and `last_seen_at`, and the operator inbox sums those repeat counts. Different rejection fingerprints still append separate audit rows, so distinct boundary failures remain visible while simple replay bursts do not grow the SQLite audit one row per repeat.

Audit storage now has its own read-only health report. `AuditStore.stats()` reports SQLite DB/WAL/SHM sizes, total audit rows, oldest/newest entries, event-type counts, and rejected-attempt totals including coalesced repeats. The diagnostics view and `/api/diagnostics/audit-health` expose that as an `AuditHealthReport`, so operators can see audit growth pressure before deciding on any export or retention policy.

Audit history also has a safer recent-trail view. `/api/diagnostics/audit-trail` and the diagnostics page expose recent event type, actor, action, severity, repeat counts, and small allowlisted payload summaries. That keeps routine operator review out of raw payload inspection. The lower-level `/api/audit` endpoint is still available for explicit audit export/debug use, but it now requires the HostMate request token before returning raw payloads.

Inbound webhook review follows the same metadata-first pattern. The Telegram and operator webhook receivers are disabled by default; when explicitly enabled, accepted payloads are reduced to quarantine metadata and cannot execute commands. Operators can review quarantined entries from Diagnostics or the JSON API as `ignore`, `archive`, or `promote_intent`. A promoted item becomes a local intent candidate, and Diagnostics can draft and review a local safe-intent specification for that candidate. Those records remain documentation only: `execution_enabled` stays false, no `action_id` mapping is accepted, and no HostMate action is executed by quarantine review, spec drafting, or spec review.

For offline review or backup, `hostmate-audit-export` writes the audit table as chronological JSONL and creates a companion manifest with entry count, source DB path, output paths, and SHA-256 checksum. This is deliberately export-only: it does not implement pruning, retention, or deletion, so audit lifecycle decisions stay explicit.

The first scoped maintenance lane builds on that same idea. `refresh_package_metadata` is a typed action that runs `apt-get update` only. It updates the package index used for review, but deliberately stops before package installation or cleanup. That gives VPN-sensitive hosts a useful next step while preserving the broad-maintenance block. This is also the default scheduled profile through `package-metadata-refresh`, so a timer run discovers and records pending updates before any package installation path is considered.

The scoped refresh loop now has a read-only result report as well. `HostMateServices.scoped_metadata_refresh_report()` reads the latest `action.execute` audit entry for `refresh_package_metadata`, verifies that the recorded command path is still only `apt-get update`, combines that with the current APT metadata timestamp, and shows whether broad maintenance remains blocked by surface policy. The dashboard and `/api/diagnostics/scoped-metadata-refresh` expose that report so operators can distinguish "metadata refreshed" from "packages installed"; the latter is intentionally not part of this action.

## Non-interference detection

HostMate now collects a bounded compatibility view of the host alongside the core package and disk facts.

The current detected surfaces are:

- Docker Engine
- Docker Compose
- nginx
- Caddy
- Apache HTTP Server
- UFW
- fail2ban
- remote access services such as SSH
- common VPN service families
- external control/admin tools such as Cockpit, Webmin, Portainer, Coolify, CapRover, HestiaCP, YunoHost, Netdata, AWX, Semaphore UI, and Rundeck

This layer is intentionally read-only. Its job is to answer:

- what adjacent systems are present?
- which of them appear active right now?
- where should HostMate avoid pretending it owns the machine?

The product rule stays the same:

1. detect
2. understand
3. warn
4. propose
5. act only if explicitly scoped

That means detection can influence warnings, policy, and future proposals, but it does not silently mutate those external systems.

The current concrete policy effect is intentionally narrow:

- broad package-maintenance actions warn when adjacent stack surfaces such as Docker, Compose, nginx, Caddy, Apache, fail2ban, or UFW are present
- broad package-maintenance actions warn when external control/admin tools are detected, because those tools may own resources HostMate should not duplicate or silently mutate
- broad package-maintenance actions hard-block when active VPN services are detected
- `refresh_package_metadata` stays available on active VPN hosts because it only refreshes APT indexes and does not install, remove, upgrade, or restart packages
- journal-only cleanup stays available because it does not mutate package state or service versions

That policy is now surfaced in a first-class operator-facing report instead of living only inside raw facts and action previews. The dashboard and diagnostics views summarize:

- how many adjacent surfaces were detected and how many are active
- which ownership boundaries HostMate is respecting on this host
- which actions are currently surface-blocked
- which actions are still available but deserve extra validation around adjacent stacks
- which concrete systemd units were observed for those surfaces

The same report is now available as a structured API payload through `/api/diagnostics/posture`, so downstream automation does not need to scrape the HTML views or reverse-engineer raw `FactSnapshot` JSON into operator intent.

The raw `/api/facts` snapshot remains available for explicit debug/export use, but it now requires the HostMate request token. Normal integrations should prefer the structured diagnostics endpoints because they expose operator intent without dumping every collected host detail.

This is a deliberate product tradeoff: HostMate would rather stop than pretend it can safely update a tunnel-dependent host without a scoped connectivity-aware path.

External control/admin tools follow the same non-interference rule. HostMate detects common server consoles, hosting panels, PaaS tools, monitoring tools, and runbook platforms as `external_control_planes`, then turns that into guidance, proposal, and inbox review signals. It does not add control actions for those tools.

If pending package updates touch those detected external admin tools, HostMate keeps them out of generic broad package maintenance by classifying them as adjacent-sensitive manual-review items and adding a dedicated `control-plane-package-updates` review signal.

That signal is intentionally separate from the generic `adjacent-stack-updates` proposal. A package update that only touches an external admin tool should produce the specific control-plane review, not duplicate review noise under both headings.

Remote access services are treated as protective read-only context. HostMate detects `ssh.service`, `sshd.service`, `sshd`, and `/etc/ssh` markers as `remote_access`, surfaces active SSH state in adjacent guidance and the operator watchlist, and keeps SSH package updates in the access-critical package review path.

SSH package updates use the dedicated `access-critical-package-updates` review path and do not duplicate into generic `adjacent-stack-updates` unless another non-access adjacent surface is also involved.

HostMate now also builds a second, narrower read-only report on top of those detected surfaces: adjacent guidance. That layer does not widen execution or probing. It turns existing facts into compact operator-facing signals such as:

- active VPN services that currently block broad HostMate maintenance
- Docker containers publishing host ports outside HostMate ownership
- reverse-proxy units such as nginx, Caddy, or Apache that are configured but not currently active
- active UFW policy and fail2ban jails as protective boundaries already present on the host

That report is exposed both in diagnostics and through `/api/diagnostics/adjacent-guidance`, so automation can consume the same operator intent without scraping HTML or re-deriving heuristics from raw surface records.

HostMate now also builds a third read-only report on top of package-awareness, surface posture, and adjacent guidance: adjacent proposals. This layer still does not widen execution or probing. Instead it turns existing diagnostics into compact next-step suggestions such as:

- re-reviewing package state when HostMate detects package drift outside its previous observation window
- re-reviewing pending package changes when they overlap active adjacent surfaces such as VPN services
- keeping broad maintenance scoped away from currently blocked adjacent stacks
- using `refresh_package_metadata` as the first scoped package step when broad maintenance is blocked
- checking the latest scoped metadata-refresh outcome before moving from package review into any broader maintenance decision
- deciding whether a reboot-required state should be cleared before stacking more changes
- reviewing edge-facing listeners when Docker-published ports or inactive-but-enabled reverse-proxy units are present
- preserving active firewall and abuse-protection boundaries as explicit operator-owned surfaces

That report is exposed both in diagnostics and through `/api/diagnostics/adjacent-proposals`, so the same operator guidance is available to automation without scraping HTML or rebuilding heuristics from multiple lower-level reports.

HostMate now also builds a typed operator inbox on top of those same report layers. This is not a fourth detector. It is a first-screen curation layer for the dashboard that answers:

- what changed since the operator last trusted this host state?
- what is blocked right now?
- what should be reviewed next?
- which protective boundaries should stay explicit on the watchlist?

The inbox is intentionally read-only and is also exposed through `/api/diagnostics/operator-inbox`, so packaged validation and downstream tooling can consume the same first-screen summary instead of scraping the dashboard HTML.

## Checkpoint bundles

Broad maintenance actions now create a pre-execution checkpoint bundle before HostMate mutates package state.

The bundle is intentionally narrow and forensic:

- reviewed facts snapshot and observed state token
- recent audit history
- redacted settings snapshot
- package inventory and manual package list
- running and enabled systemd unit snapshots
- basic host identity files

This is not presented as automatic rollback. It is a trust boundary improvement: if HostMate changes package state on a real host, the operator gets a durable point-in-time record of what HostMate thought it was touching before execution started.

## Key boundaries

- the LLM never receives raw shell access
- actions are allowlisted and typed
- unsupported distros remain observe-only
- the web UI binds to `127.0.0.1` by default
- dangerous actions still require explicit confirmation
- the privileged path is systemd-mediated and maintenance-only
- broad maintenance creates a checkpoint bundle before execution
- HostMate keeps its non-interference rule with existing Docker, VPN, firewall, and monitoring stacks
