# HostMate Roadmap

## What HostMate is building toward

HostMate is a private ops assistant for Debian and Ubuntu hosts.

It is meant to help an operator:

- understand the current state of a host
- review a bounded set of safe actions
- approve execution intentionally
- keep an audit trail
- avoid routine maintenance mistakes

It is not meant to replace Docker platforms, monitoring stacks, VPN panels, or general-purpose infrastructure automation.

## Current state

Today HostMate already has:

- FastAPI web UI
- onboarding and config persistence
- distro and fact collection
- drift-aware fact snapshots with reviewable state tokens
- non-interference detection for common host surfaces
- policy guards that turn adjacent-stack detection into warnings and VPN-sensitive maintenance blocks
- operator-facing surface posture reporting so those boundaries and current action impacts are visible without reading raw facts JSON
- read-only adjacent-surface summaries for common stacks so the operator can see small structured context without giving HostMate ownership
- read-only remote-access detection so SSH access paths appear as protective operator context
- read-only adjacent guidance so detected host surfaces turn into compact action-required, caution, and protective operator signals
- read-only adjacent proposals so existing diagnostics signals turn into concrete operator review suggestions without widening the execution surface
- a typed dashboard inbox that curates the most important changed/blocking/review/watch signals into a first-screen operator summary
- a read-only maintenance-readiness gate that summarizes whether broad work is blocked, review-only, or clear in the current snapshot
- a scoped metadata-refresh next-step proposal when broad maintenance is blocked by adjacent host surfaces
- a scoped metadata-refresh result report that closes the safe `apt-get update` loop without implying package installation is safe
- typed update-review reporting so pending packages touching adjacent sensitive surfaces are explicit before any maintenance decision
- read-only maintenance-decision reporting so ordinary pending updates, adjacent-sensitive updates, and access-critical updates land in different operator lanes
- action-policy enforcement so generic broad package maintenance cannot ignore manual-review package decisions or incomplete package detail
- first-screen operator-inbox blockers for package-decision gates before broad action preview
- durable `action.blocked` audit events for refused typed execute attempts
- durable `action.rejected` audit events for UI/API action mutation attempts rejected before execution policy
- strict action API payload schemas that reject unexpected mutation fields before handler logic
- strict settings mutation API payload schemas that reject unexpected fields before handler logic
- journald size setting validation before generated systemd drop-ins are rendered
- single-line generated-config setting validation before persistence
- no-store cache headers for token-bearing admin/API responses and constant-time request-token validation
- baseline browser security headers for the local admin web surface
- operator-inbox review signals for recent rejected action mutation attempts
- coalesced repeat counters for consecutive identical rejected action attempts
- read-only audit-health diagnostics for row counts, event mix, storage footprint, and rejected-attempt totals
- read-only recent audit trail diagnostics for safe operator-facing event review without raw payload-first inspection
- explicit audit JSONL export with manifest and checksum, without automatic retention or deletion
- read-only host runtime-health diagnostics for load pressure, memory headroom, failed systemd units, and recent journal errors
- request-token gating for raw audit export so detailed payload inspection is explicit instead of the default diagnostics path
- request-token gating for raw facts export so structured diagnostics stay the default read-only facts path
- request-token gating for the maintenance report API so administrative outcome and checkpoint metadata are explicit exports
- read-only external control/admin tool detection for common adjacent ownership surfaces
- operator guidance, proposal, and inbox review signals for detected external control/admin tools
- dedicated package-update review signals when pending updates touch detected external control/admin tools
- dedicated access-critical package update review signals for remote-access, networking, firewall, VPN, and service-manager package hints
- packaged validation for remote-access protective guidance and watchlist signals
- a scoped metadata-only package refresh action for VPN-sensitive hosts where broad package maintenance is blocked
- pre-execution checkpoint bundles for broad maintenance actions
- typed actions
- preview, request, approve, and execute flow
- a systemd-mediated privileged execution path for bounded maintenance actions
- scheduled maintenance that respects the same bounded execution path and records blocked timer runs honestly
- SQLite audit
- maintenance profiles
- Linux runtime asset rendering
- Linux smoke-run coverage across the current validation harness
- guest-validated execution coverage on Ubuntu 24.04 and Debian 12 lab VMs
- guest-validated installed-package runtime coverage on Ubuntu 24.04 and Debian 12 lab VMs

## Phase 1: Must Have

This is the work that makes HostMate worth using at all.

### Safety and control

- keep `facts first` as the entry point for every decision
- keep typed actions as the only execution surface
- preserve preview, request, approve, and execute as a hard safety path
- require request-token boundary before JSON action preview issues approval tokens
- require request-token boundary before JSON action proposal generation, including optional LLM-backed proposals
- keep passive dashboard rendering local-only so model-backed proposals are explicit API work
- keep dangerous actions blocked without explicit confirmation
- keep pre-execution checkpoint bundles for risky broad maintenance actions, and only expand them with evidence instead of claiming automatic rollback

### Non-interference

- detect existing systems before proposing changes
- explicitly recognize common host surfaces such as:
  - Docker
  - Compose
  - nginx
  - Caddy
  - Apache
  - UFW
  - fail2ban
  - VPN services
  - existing systemd units
- refuse silent takeover of existing services
- add stronger policy guards around network, firewall, VPN, and route-affecting changes
- keep local web and broker protocol surfaces narrow enough that forged or replayed requests fail closed
- keep execute approval state one-time and short-lived so replayed approve requests fail closed
- keep packaged `systemd` hardening strongest on the predictable web/broker surfaces, and resist fake over-hardening of the broad package-maintenance path

### Operational trustworthiness

- validate real maintenance execution on Linux
- keep fact freshness and state-drift checks explicit before dangerous execution
- keep package-state drift visible as a first-class operator report instead of burying it in raw fact diffs
- improve install and runtime polish
- harden the target-native packaged runtime so `.deb` installs are less network-dependent and more reproducible
- keep the build-side wheel lock current so package builds are pinned to reviewed dependency artifacts instead of floating index responses
- keep installed-runtime checkpoint creation green on both Debian 12 and Ubuntu 24.04
- make audit history easy to inspect
- keep the product local-first and private by default

## Phase 1.5: MCP target mode

Bet: the same typed-action / preview / approval / audit engine that gates HostMate's own browser UI is more valuable to the AI-tooling ecosystem if it is also reachable as an MCP server.

External MCP clients — Claude Desktop, Cursor, Warp, any LLM agent that speaks Model Context Protocol — currently choose between two bad options on a real host: raw shell (reckless) or a hand-rolled allowlist (every team reinvents). HostMate already has the right shape for the middle path: typed actions, explicit preview, operator approval, durable audit, adjacent-stack non-interference. Surfacing that as MCP turns HostMate from "a panel you visit" into "the safe MCP target your existing AI client connects to".

This is an identity layer over the same engine, not a rewrite. The Phase 1.5 framing exists because it is small enough to sit between v1 (browser-first) and Phase 2 (multi-host), and big enough to change who the buyer is.

In scope:

- expose the existing action catalog as MCP tools, with the same `route_security` classification governing which tools require an authenticated session
- reuse `service.HostMateServices` preview/approval/execute boundary so MCP-driven actions go through the same audit trail as UI-driven ones
- bind the MCP server to loopback by default, with the same enforce_auth / remote-mode contract as the web surface
- offer one MCP resource that returns the FactSnapshot (with the existing redaction layer in `llm.py`) so a model can ground proposals without raw filesystem access
- document the connection recipes for Claude Desktop, Cursor, and Warp

Out of scope for Phase 1.5:

- multi-host MCP fan-out (Phase 2)
- new action types — the MCP surface inherits whatever the action catalog already supports
- a HostMate-hosted MCP gateway service — the server stays operator-owned and local-first

Success looks like: an operator can point Claude Desktop at their HostMate instance, ask "is anything stuck?", and get a model-generated answer plus a typed action preview that the operator approves in the HostMate UI before anything mutates the host.

## Phase 2: Good Later

This work is useful only after the core is solid.

### Read-only integration layer

- first slice complete:
  - Docker and Compose now expose small read-only summaries
  - nginx, Caddy, Apache, UFW, fail2ban, and VPN surfaces now expose small structured resource context where available
- read Docker and Compose state without owning it
- read common reverse proxy and service state
- show configuration drift and change proposals
- expose host health summaries without pretending to be a monitoring platform

### Central panel for multi-host (Phase 2)

v1 ships one independent HostMate install per VPS. A central panel that aggregates several hosts behind one operator UI is Phase 2 work — not part of the v1 scope.

- support a small set of hosts with consistent facts and policies
- reuse the same typed action and approval model across hosts
- keep scope small and private, not enterprise multi-tenant

### Playbooks and recipes

- safe maintenance recipes
- scoped metadata-refresh and review recipes for adjacent-sensitive hosts
- journald and disk hygiene recipes
- nginx sanity checks
- service restart and status playbooks

### Remote access hardening

Remote browser access may be considered only as a hardening feature for a single private operator path, not as direct public exposure.

- keep the HostMate origin bound to `127.0.0.1`
- place any remote browser path behind an operator-owned HTTPS reverse proxy
- require a real authenticated session before admin HTML or API routes render request or approval tokens
- keep port `8765` private at the host firewall and provider edge
- keep this separate from public SaaS, multi-tenant control panels, and direct `0.0.0.0` binding

Current source has the application-side pieces for this path: explicit route security classification, disabled default FastAPI docs/schema routes, server-side session storage, Argon2id password storage, login/logout entrypoints, login throttling, token-gated and CLI password setup, CSRF enforcement for unsafe authenticated mutations, same-origin browser metadata checks, explicit trusted-host allowlisting, a disabled-by-default runtime switch for auth-required surfaces, packaged remote-auth runtime validation, and a read-only remote-browser validator. A reference Caddy loopback proxy shape is documented in Remote browser access, along with disposable VPS evidence that exercised HTTPS reverse proxying, HSTS, same-origin login redirects, authenticated CSRF behavior, blocked direct app-port access, and reachable SSH recovery. The supported default beta access model is still local/private; any remote browser path remains opt-in, single-operator, loopback-origin, and evidence-gated for the exact proxy/firewall topology being used.

## Phase 3: Explicitly Out of Scope

These are not "later". These should stay outside HostMate.

- building a new PaaS
- building a Docker control plane
- building a monitoring suite
- building a log platform
- building a VPN admin panel
- building a full configuration management system
- giving the LLM unrestricted shell access
- expanding into a public SaaS control panel
- trying to become the single pane of glass for everything on the server

## How to decide whether HostMate is useful

HostMate is a fit if you want:

- a safer way to inspect and maintain Debian or Ubuntu hosts
- explicit previews before changes
- operator approval before dangerous execution
- audit and bounded automation
- a tool that respects the rest of your stack

HostMate is not a fit if you want:

- a platform that replaces your existing ops stack
- broad infrastructure orchestration
- a public control panel
- magic AI automation with no hard boundaries

## Roadmap guardrail

HostMate should grow only when a new feature strengthens one of these:

- situational awareness
- safe execution
- operator control
- auditability
- compatibility with existing tools

If a feature mainly duplicates a mature external tool, it should not enter the roadmap.

Use [Competitive Boundary](competitive-boundary.md) as the product check before accepting larger roadmap items. HostMate should remain a protective maintenance layer, not a weaker clone of Cockpit, Webmin, Portainer, Coolify, Netdata, AWX, Semaphore, or Rundeck.
