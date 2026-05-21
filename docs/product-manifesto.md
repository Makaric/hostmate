# HostMate Product Manifesto

## One-line definition

HostMate is a private, self-hosted ops assistant for Debian and Ubuntu hosts that helps an operator inspect state, review safe maintenance actions, and execute a limited set of changes with preview, approval, and audit.

## Core promise

HostMate should reduce routine admin mistakes without taking ownership of the whole server.

That means:

- facts before opinions
- typed actions before raw shell freedom
- preview before execution
- explicit approval before dangerous changes
- audit after every meaningful action

## Product shape

HostMate is not a new infrastructure platform.

HostMate is:

- a safety and policy layer above a Linux host
- a maintenance and inspection assistant
- a private operator tool for small VPS fleets
- an execution surface with boundaries, not a free-form shell bot

The competitive boundary is documented separately in [Competitive Boundary](competitive-boundary.md). When a proposed feature starts to look like a control panel, PaaS, monitoring stack, runbook platform, or Docker UI, check that document before adding it to the roadmap.

## Non-interference rule

HostMate must not replace existing tools and must not interfere with them by default.

Its compatibility model is:

1. detect
2. understand
3. warn
4. propose
5. act only if explicitly scoped

HostMate may coexist with:

- Docker
- Docker Compose
- Coolify
- nginx
- Caddy
- Apache
- UFW
- fail2ban
- VPN stacks
- monitoring tools
- existing systemd services

It must not silently take ownership of those systems.

## What HostMate should do well

- collect accurate distro and host facts
- show what is installed and what is active
- show small read-only summaries of adjacent stacks without taking control of them
- expose a typed action catalog instead of arbitrary command execution
- render action previews with exact planned commands
- require explicit approval for dangerous execution
- keep the privileged execution surface narrow and system-mediated
- keep a durable audit trail
- create checkpoints before risky changes
- support small-host maintenance workflows without hiding what happens

## What HostMate should not become

HostMate should not become:

- a PaaS
- a Docker control plane
- a monitoring stack
- a logging platform
- a VPN management panel
- a replacement for Ansible
- a public internet admin surface
- a generic AI shell with unrestricted command execution

If the product starts doing those things, it stops being HostMate and turns into a weak copy of existing tools.

## Who this is for

HostMate is for operators who:

- run Debian or Ubuntu VPS machines
- want a safer maintenance workflow
- want visibility before execution
- want a private, self-hosted control surface
- prefer explicit approval over automation magic

## Who this is not for

HostMate is not for people who need:

- a multi-tenant control panel
- a full DevOps platform
- a hosted SaaS admin product
- a complete PaaS
- unrestricted shell automation by the model

Those users should use existing mature tools directly.

## Decision filter

Every new HostMate feature should survive these questions:

1. Does this improve safe inspection, preview, approval, audit, or bounded maintenance?
2. Does this respect existing tools instead of replacing them?
3. Would a small VPS operator actually use this weekly?
4. Can this stay typed and policy-bounded?
5. If we remove the LLM, does the feature still make operational sense?

If the answer to most of these is no, the feature probably does not belong in HostMate.
