# HostMate Public Readiness

This document tracks the gap between the current controlled private beta and a future public repository or public release.

Current verdict: do not make the current private branch or its full history public directly. Use a sanitized export branch or rewritten public history for any public repository.

The `0.1.0-92` beta is ready for trusted private operators, but the repository still contains private-beta validation history and operational evidence that should be reviewed before public exposure.

License decision: `Apache-2.0`.

Live-evidence decision: do not open the current private branch or its full history directly. A future public repository should be published from a sanitized export branch or rewritten public history that preserves product documentation and validation summaries without private host identifiers.

Preview the sanitized tree with:

```bash
.venv/bin/python scripts/build_public_export.py --output-dir /tmp/hostmate-public-export
.venv/bin/python scripts/validate_public_export.py \
  --export-root /tmp/hostmate-public-export \
  --fail-if-invalid
.venv/bin/python scripts/public_readiness_report.py \
  --repo-root /tmp/hostmate-public-export \
  --secret-scan-evidence docs/public-readiness/gitleaks-history-2026-05-16.json \
  --evidence-decision docs/public-readiness/public-export-decision.json \
  --fail-if-not-ready
```

Prepare a one-commit local dry-run repository without publishing anything with:

```bash
.venv/bin/python scripts/prepare_public_export_repo.py \
  --output-dir /tmp/hostmate-public-export-repo
```

Run the consolidated dry-run public visibility gate with:

```bash
.venv/bin/python scripts/public_visibility_gate.py \
  --output-dir /tmp/hostmate-public-export-repo \
  --secret-scan-mode docker \
  --require-live-secret-scan \
  --report-output /tmp/hostmate-public-visibility-gate.json \
  --fail-if-blocked
```

Refresh the portable public visibility evidence JSON with:

```bash
.venv/bin/python scripts/refresh_public_visibility_evidence.py \
  --output-dir /tmp/hostmate-public-export-repo \
  --secret-scan-mode docker \
  --evidence-output docs/public-readiness/public-visibility-gate-2026-05-16.json \
  --fail-if-blocked
```

After the maintainer has confirmed the manual gates, check the final publish boundary with:

```bash
.venv/bin/python scripts/public_publish_guard.py \
  --confirm-license \
  --confirm-readme-positioning \
  --confirm-private-assets-excluded \
  --confirm-security-policy \
  --confirm-sanitized-export-only \
  --fail-if-blocked
```

## Current Boundary

HostMate is currently:

- a private beta tool
- local-first and loopback-first
- intended for trusted operators on Debian 12 and Ubuntu 24.04 hosts
- distributed through private repository access, a private pre-release, or a private artifact channel

HostMate is not currently:

- a public SaaS product
- a multi-tenant admin panel
- a public internet control panel
- a VPN management panel
- a replacement for provider console access, backups, snapshots, or SSH recovery

## Public-Opening Gate

Before changing repository visibility to public, complete these checks:

- run a full secret scan across tracked files and git history
- run `.venv/bin/python scripts/public_visibility_gate.py --output-dir /tmp/hostmate-public-export-repo --secret-scan-mode docker --require-live-secret-scan --report-output /tmp/hostmate-public-visibility-gate.json --fail-if-blocked` for a clean one-commit sanitized export dry-run with required live gitleaks tree/history checks
- refresh `docs/public-readiness/public-visibility-gate-2026-05-16.json` with `scripts/refresh_public_visibility_evidence.py` after the strict dry-run gate passes
- run `scripts/public_publish_guard.py --fail-if-blocked` with the explicit maintainer confirmations before creating any public repository
- run `.venv/bin/python scripts/public_readiness_report.py --fail-if-not-ready`
- run `.venv/bin/python scripts/validate_public_export.py --export-root /tmp/hostmate-public-export --fail-if-invalid` for sanitized export previews
- when a clean history scan is recorded, pass it with `--secret-scan-evidence docs/public-readiness/gitleaks-history-2026-05-16.json`
- keep the live-evidence decision in `docs/public-readiness/live-evidence-decision-2026-05-16.json`
- decide whether live VPS trial evidence belongs in the public repository
- redact or move real host IPs, remote evidence paths, provider topology, and VPN/edge-service details that should not be public
- confirm the chosen license
- keep the Apache-2.0 license file present
- keep `SECURITY.md` current and confirm private vulnerability reporting is enabled
- keep issue templates focused on redacted evidence and private beta safety
- decide whether private beta release assets should stay private-only
- prepare public-facing README positioning that does not imply public exposure or SaaS support

Do not rely on a quick grep as the final secret gate. Use a dedicated secret scanner for git history before public visibility changes.

## Evidence Policy

Live VPS evidence is useful engineering proof, but it is not automatically public-safe.

Treat these as public-readiness review items:

- real public IP addresses
- real `sslip.io` hostnames or equivalent temporary hostnames
- remote backup or evidence paths under root-owned directories
- VPN, reverse proxy, firewall, Docker, or control-panel topology details
- support bundle paths, command transcripts, and service inventories
- screenshots or logs that could reveal private hostnames, IPs, tokens, credentials, or provider metadata

Public-safe evidence should prefer:

- synthetic addresses from documentation ranges such as `192.0.2.0/24`, `198.51.100.0/24`, or `203.0.113.0/24`
- summarized behavior instead of real topology
- redacted support bundle excerpts
- validation command names and result status without private host identifiers
- artifact hashes and release-gate pass counts

## Private Beta Distribution

While the repository remains private, use one of these distribution paths:

- add a trusted operator as a GitHub collaborator with minimum required access
- publish a pre-release inside the private repository for collaborator download
- share the beta zip over a private channel with its SHA-256

For the private GitHub draft release path, verify the channel before sharing:

```bash
.venv/bin/python scripts/private_beta_release_channel_gate.py --fail-if-blocked
```

Use Private release collaborator handoff for the trusted-operator download, verification, install, and feedback path.

For `0.1.0-92`, the private beta artifact is:

- `dist/beta/hostmate-0.1.0-92-beta.zip`
- SHA-256: `f4611cc520a229489fea9519e1de68b10081a90288b179c8b7aea3ff3adbe548`

Before a collaborator extracts or installs the shared zip, verify it from a checkout or standalone copy of the verifier:

```bash
.venv/bin/python scripts/verify_private_beta_artifact.py \
  --artifact dist/beta/hostmate-0.1.0-92-beta.zip \
  --fail-if-invalid
```

## License Status

License selected: `Apache-2.0`.

Do not make the repository public unless the `LICENSE` file is present and still matches the maintainer's intended Apache-2.0 release boundary.

## Stop Rule

Stop the public-opening process if any of these are true:

- a real secret or credential appears in tracked files or git history
- live evidence cannot be safely redacted without losing important context
- the selected license file is missing or no longer matches the intended public boundary
- security reporting is not ready
- the README or release page could reasonably be read as supporting public internet exposure of the HostMate UI
