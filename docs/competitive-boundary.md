# HostMate Competitive Boundary

Last reviewed: 2026-04-24

## Primary recommendation

HostMate should stay a **Protective VPS Maintenance Layer**.

That means HostMate should help an operator inspect a Debian or Ubuntu host, understand risk, preview a bounded action, approve it intentionally, execute through a narrow privileged path, and audit the result.

HostMate should not become a hosting control panel, Docker control plane, monitoring suite, PaaS, runbook platform, VPN panel, or unrestricted AI shell. Those categories already have mature open-source tools. Competing with them directly would turn HostMate into a weaker copy instead of a focused product.

## Market map

| Category | Examples | What they already own | HostMate stance |
| --- | --- | --- | --- |
| Linux server web console | [Cockpit](https://cockpit-project.org/) | Broad server administration UI, terminal access, system/service/storage/network visibility | Do not compete as a general server console. HostMate should be narrower and safer. |
| Classic web admin panel | [Webmin](https://webmin.com/), [Webmin docs](https://webmin.com/docs/intro/) | Broad Unix/Linux administration modules, privileged configuration editing | Do not copy full root administration. HostMate should keep typed actions and explicit policy gates. |
| Web hosting control panel | [HestiaCP](https://hestiacp.com/) | Websites, domains, mail, DNS, databases, hosting accounts | Stay out. HostMate can detect these surfaces but must not own them. |
| Self-hosting appliance | [YunoHost](https://doc.yunohost.org/en/admin) | Opinionated self-hosting distribution and app administration | Stay out. HostMate is not an app store or server distribution. |
| Self-hosted PaaS | [Coolify](https://coolify.io/), [CapRover](https://caprover.com/docs/get-started) | Git/app deployment, databases, Docker-based app lifecycle, one-click services | Stay out. HostMate may warn before maintenance touches these stacks, but should not deploy apps. |
| Container management | [Portainer](https://docs.portainer.io/) | Docker, Swarm, Kubernetes, Podman management UI and control plane | Do read-only detection and summaries only. Do not become a container UI. |
| Monitoring and observability | [Netdata](https://www.netdata.cloud/open-source/) | Metrics, dashboards, alerts, troubleshooting views | Do not build a monitoring platform. HostMate can show small health facts and link/integrate later. |
| Automation and runbooks | [AWX](https://github.com/ansible/awx), [Semaphore UI](https://semaphoreui.com/docs), [Rundeck](https://docs.rundeck.com/docs/) | Inventories, playbooks, workflows, RBAC, job execution, scheduling | Do not become Ansible/Rundeck. HostMate actions should remain small, local, typed, and policy-bounded. |

## Closest substitutes

The closest broad substitutes are Cockpit and Webmin.

Use Cockpit or Webmin if the user wants a full web UI for server administration.

Use Portainer if the user wants to manage containers.

Use Coolify or CapRover if the user wants to deploy web apps and databases.

Use Netdata if the user wants metrics and dashboards.

Use AWX, Semaphore UI, or Rundeck if the user wants multi-host automation, runbooks, RBAC, inventories, and job execution.

Use HostMate only if the user wants a smaller safety layer that reduces maintenance mistakes without taking over the server.

## Why HostMate is still relevant

HostMate is relevant only if it keeps a narrower promise than the tools above:

- It detects sensitive existing surfaces before proposing changes.
- It treats VPN, SSH, firewall, routes, reverse proxies, Docker, and hosting panels as things it must not casually break.
- It uses typed actions instead of unrestricted shell execution.
- It separates preview, request, approval, execution, and audit.
- It performs drift checks before execution so stale state does not silently drive privileged changes.
- It gives the operator a first-screen inbox of blockers, rejected attempts, warnings, and review items.
- It keeps a narrow privileged broker instead of making the web app a root control plane.

This is the useful product shape: not "manage my whole server", but "help me not break my server while doing bounded maintenance".

## Anti-roadmap

These should remain explicitly out of scope:

- Building a PaaS.
- Building a Docker or Kubernetes control plane.
- Building a hosting panel for domains, mail, databases, and users.
- Building a monitoring, metrics, alerting, or log platform.
- Building a VPN management panel.
- Building an Ansible, AWX, Semaphore, or Rundeck clone.
- Adding a general root terminal.
- Letting the LLM run arbitrary commands with weak approval.
- Becoming a public multi-tenant SaaS admin surface.
- Becoming the single pane of glass for everything on a host.

## What HostMate may integrate with

HostMate may integrate with existing tools only when the integration is compatible with non-interference:

- Read Docker and Compose state, but do not manage containers.
- Read nginx, Caddy, Apache, or reverse-proxy presence, but do not rewrite configs without a future typed action and a precise diff.
- Read UFW, nftables, fail2ban, SSH, and VPN state, but default to caution for access-affecting changes.
- Detect Cockpit, Webmin, Portainer, Coolify, CapRover, HestiaCP, YunoHost, Netdata, AWX, Semaphore, or Rundeck and explain ownership boundaries.
- Link out to the owning tool when HostMate is not the right surface for the operation.
- Use external tools as facts sources when they expose stable local APIs or files, but avoid becoming their controller.

The first implemented slice of this rule is read-only `external_control_planes` detection plus adjacent guidance, proposal, and inbox review signals. HostMate can now report common external admin, hosting, PaaS, monitoring, and runbook tools as adjacent ownership context without adding any new mutating control path.

## Feature admission test

A new feature belongs in HostMate only if it strengthens at least one of these:

- Accurate host inspection.
- Drift detection.
- Non-interference with existing server tools.
- Typed action preview.
- Explicit approval.
- Narrow privileged execution.
- Auditability.
- Operator review and recovery.

If a feature mainly duplicates a mature external tool, it should be rejected or converted into read-only detection.

## Implementation consequences

The architecture should keep these constraints:

- The web UI is not a root shell.
- Privileged work goes through a narrow, auditable broker.
- Every mutating action has a typed schema.
- Unexpected action fields are rejected before handler logic.
- Approval tokens are short-lived, scoped, and one-time.
- Facts and state tokens are checked close to execution time.
- VPN, SSH, firewall, package, and service surfaces get stronger policy gates than ordinary read-only diagnostics.
- Rejected and blocked attempts are first-class audit events, not hidden validation noise.
- The dashboard inbox should prefer meaningful operator signals over full control-panel sprawl.

## Product decision

HostMate should be positioned as:

> A private, self-hosted protective maintenance assistant for Debian and Ubuntu hosts.

Not:

> A new control panel for everything running on a server.

That boundary is the difference between a useful focused product and a bicycle.

## Source coverage

Primary sources checked in this pass:

- [Cockpit Project](https://cockpit-project.org/)
- [Webmin](https://webmin.com/)
- [HestiaCP](https://hestiacp.com/)
- [YunoHost documentation](https://doc.yunohost.org/en/admin)
- [Coolify](https://coolify.io/)
- [CapRover documentation](https://caprover.com/docs/get-started)
- [Portainer documentation](https://docs.portainer.io/)
- [Netdata open source](https://www.netdata.cloud/open-source/)
- [AWX repository](https://github.com/ansible/awx)
- [Semaphore UI documentation](https://semaphoreui.com/docs)
- [Rundeck documentation](https://docs.rundeck.com/docs/)

## Blocked Sources

No critical sources were blocked during this pass.

## Manual Fetch Queue

None required for the current product-boundary decision.

## Coverage Gaps

- No hands-on installation comparison was performed for each competing product.
- No detailed license, CVE, or hardening audit was performed for each competing product.
- No user-interview or field-evidence pass was performed.

These gaps do not block the product-boundary decision. They would matter only if HostMate starts planning direct integrations with a specific external tool.
