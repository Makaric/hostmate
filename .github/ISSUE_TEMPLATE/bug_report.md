---
name: Bug report
about: Report a HostMate private beta bug with redacted evidence
title: "[Bug]: "
labels: bug
assignees: ""
---

## Summary

Describe what failed and what you expected to happen.

## Environment

- HostMate version:
- OS and version:
- Install path: beta zip / Debian package / source checkout
- Host surfaces present: VPN / firewall / reverse proxy / Docker / control panel / none / unknown

## Steps To Reproduce

1.
2.
3.

## Actual Result

Paste the relevant redacted output or UI behavior.

## Expected Result

Describe the expected behavior.

## Evidence

Prefer a redacted support bundle:

```bash
sudo hostmate-support-bundle --output-dir /tmp/hostmate-beta-evidence
```

Before attaching evidence, confirm it does not contain request tokens, approval tokens, SSH keys, API keys, SMTP passwords, Telegram bot tokens, webhook secrets, full config files, private hostnames, or private IPs.

## Safety Notes

- Did HostMate remain bound to `127.0.0.1`?
- Did SSH or provider console recovery remain available?
- Were any VPN, firewall, Docker, reverse proxy, or package changes applied?
