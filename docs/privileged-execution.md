# HostMate Privileged Execution

## Why this exists

`HostMate` runs its normal web surface as the non-root `hostmate` user, but some maintenance actions are only meaningful with root privileges.

The product goal is not to turn the web app into a disguised root shell. The goal is to let a very small allowlist of maintenance actions cross the privilege boundary in a way that is:

- typed
- reviewable
- auditable
- narrow enough to defend

## Chosen pattern

HostMate uses a `systemd`-mediated pattern instead of a generic `sudo` shell bridge or a headless `polkit` flow.

The current path is:

1. `hostmate-web.service` runs as `hostmate`
2. the non-root app connects to `/run/hostmate-exec.sock`
3. `hostmate-exec.socket` activates `hostmate-exec@.service`
4. the broker validates the requested action against a fixed allowlist
5. the broker writes a root-owned request file under `/run/hostmate/requests`
6. the broker starts `hostmate-request@<request-id>.service`
7. the request unit runs the fixed root-owned action and writes a root-owned result file under `/run/hostmate/results`
8. the non-root app receives the serialized report and records the audit entry

This gives HostMate a bounded privileged surface without handing the app broad root powers.

## Packaging behavior

For the Debian package path, the installable unit is the socket:

- `hostmate-exec.socket` is the unit that should be enabled and started automatically

The following units stay opt-in:

- `hostmate-web.service`
- `hostmate-maintenance.timer`

The triggered units stay static:

- `hostmate-exec@.service`
- `hostmate-request@.service`

That keeps package install behavior aligned with the product model: install the bounded privileged surface by default, but do not silently take over the host's steady-state web and timer lifecycle.

## Why this pattern won

Compared to the plausible alternatives:

- a raw `sudoers` command bridge is too easy to widen accidentally
- a generic root daemon is harder to reason about and own safely
- `polkit` is the wrong default fit for a headless private VPS flow

The `systemd` route matches HostMate's existing timer-based maintenance model and keeps the root-owned execution surface explicit.

## Current allowlist

Only these actions can cross the privileged boundary today:

- `refresh_package_metadata`
- `run_security_maintenance`
- `run_full_maintenance`
- `rotate_journal`

Any other action id is rejected before execution.

## Trust boundary

### Non-root side

The non-root app is responsible for:

- loading facts
- building previews
- collecting explicit confirmation
- requesting execution
- recording the final audit entry

### Root side

The root-owned units are responsible for:

- accepting only fixed typed action ids
- accepting only a narrow actor string shape for audit attribution
- running the corresponding maintenance planner path
- returning a serialized report
- keeping request/result files root-owned and non-world-readable

They are not responsible for:

- arbitrary shell execution
- free-form argument parsing
- Docker, VPN, firewall, or route manipulation

## Runtime ownership model

HostMate's installed runtime expects:

- config at `/etc/hostmate/config.yaml`
- data at `/var/lib/hostmate`
- logs at `/var/log/hostmate`

The packaged units now set those paths explicitly through environment variables instead of relying on repo-relative fallbacks.

`/etc/hostmate/config.yaml` is kept writable for the `hostmate` service user through group-based permissions, and `hostmate-web.service` explicitly grants `/etc/hostmate` as a writable sandbox exception. That is necessary because onboarding and settings updates come from the non-root web UI.

The packaged install path keeps `/etc/hostmate` at `0770`, `/var/lib/hostmate` and `/var/log/hostmate` at `0750`, config at `0600`, and audit SQLite files at `0660`. The web and maintenance services use `UMask=0007` so newly created runtime files stay private to `root`/`hostmate` instead of becoming world-readable.

## Audit ownership note

The privileged request unit intentionally returns a report instead of writing SQLite audit records directly. The app-side process records the `action.execute` audit entry afterward.

That design keeps the normal audit DB ownership centered on the `hostmate` user and avoids making the root path the primary owner of the app's SQLite file.

Install and package scripts also heal stale `audit.sqlite3` ownership and mode if an older run left it with incompatible permissions.

## Non-goals

This is deliberately not:

- a general root RPC bus
- a `systemd` control plane for arbitrary units
- unrestricted `sudo`
- a path for network, firewall, or VPN changes by default

If HostMate needs to grow, it should grow by adding typed maintenance verbs one at a time, not by widening this bridge into a generic privileged shell. The first post-v1 scoped addition is `refresh_package_metadata`, which runs `apt-get update` only so adjacent-sensitive hosts can refresh package review data without package installation.

## Current validation

The current implementation has been validated in the lab on:

- Ubuntu 24.04 guest VM
- Debian 12 guest VM

The validated path covers:

- non-root preview without the false root block when the privileged socket is actually usable
- privileged execution of `rotate_journal` through the socket and request units
- app-side audit recording after the root request returns
- unit verification through `systemd-analyze verify`
