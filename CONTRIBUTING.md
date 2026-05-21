# Contributing to HostMate

HostMate is currently a private beta project with a sanitized public source export path. Contributions should preserve the same safety boundary as the product: typed review, explicit operator approval, no unrestricted AI shell, and no public exposure of private host evidence.

## What To Send

Good public contributions include:

- documentation fixes that do not include private host data
- tests for existing safety, packaging, validation, or export gates
- UI copy improvements that make operator decisions clearer
- bug reports with redacted evidence
- small patches that preserve the local-first and loopback-first default

Do not send:

- request tokens, approval tokens, API keys, SSH keys, or webhook secrets
- full HostMate config files
- private hostnames, public IPs, screenshots, logs, or support bundles that identify a real operator host
- patches that expose the HostMate web UI publicly by default
- patches that add arbitrary shell execution or bypass typed action review

## Development

Use the local test gate before proposing changes:

```bash
.venv/bin/python -m pytest
```

For release and public-readiness tooling changes, also run:

```bash
.venv/bin/python scripts/private_beta_release_gate.py --allow-dirty
.venv/bin/python scripts/public_visibility_gate.py \
  --output-dir /tmp/hostmate-public-export-repo \
  --secret-scan-mode docker \
  --require-live-secret-scan \
  --fail-if-blocked
```

## Public Export Boundary

Do not make the private repository or its full history public directly. Public repository work should be based on the sanitized one-commit export flow documented in `docs/public-readiness.md`. See `docs/branch-policy.md` for the hard rules about which branches can flow where.

## Security

Report vulnerabilities through `SECURITY.md`. Do not open public issues that contain exploit details, secrets, private infrastructure metadata, or unredacted HostMate evidence.
