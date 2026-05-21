# Why HostMate

## The short version

HostMate is for people who want a safer way to inspect and maintain Debian or Ubuntu hosts without handing a language model unrestricted shell access.

It is useful when you want:

- facts before decisions
- previews before changes
- approval before dangerous execution
- audit after every meaningful action
- a tool that respects the rest of your stack

## Use HostMate if

Use HostMate if you:

- run one or a few Debian or Ubuntu VPS machines, with one independent HostMate install per host
- want help with routine maintenance without losing visibility
- want a typed, bounded action model instead of raw AI shell execution
- care about audit, review, and rollback thinking
- already have tools like Docker, nginx, VPN, or monitoring and do not want them silently taken over

A centralised dashboard that manages a fleet of hosts from one pane is explicitly Phase 2 work, not part of v1. Each VPS today runs its own HostMate with its own audit trail.

## Skip HostMate if

Skip HostMate if you want:

- a PaaS
- a Docker control plane
- a monitoring platform
- a VPN panel
- a general-purpose infrastructure orchestrator
- a public multi-tenant control panel
- an AI that can run arbitrary commands with minimal friction

In those cases, existing mature tools are a better fit.

## What makes it different

HostMate is not trying to replace your stack.

Its job is narrower:

- understand the host
- show a bounded set of actions
- preview what will happen
- require explicit approval for risky changes
- leave a durable audit trail

## The fit test

HostMate is probably a fit if the sentence below sounds right:

> I want a private Linux ops assistant that helps me avoid routine mistakes without taking ownership of the whole server.

HostMate is probably not a fit if this sentence sounds right:

> I want one product that replaces my Docker platform, monitoring, VPN management, and infrastructure automation.

## The boundary in one line

HostMate is a safe operator layer above a Linux host, not a replacement for the rest of your infrastructure tooling.
