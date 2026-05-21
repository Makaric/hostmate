# Branch Policy

This is the contract for how HostMate uses git branches between private development and any future public release. It exists so a single accidental `git push` cannot leak private validation history into a public repository.

## The branches

- **`codex/hostmate-v1-baseline`** — active private development. All work, releases, and validation evidence land here.
- **`main`** — hibernated historic reference. Contains the older private snapshot from before the v1 baseline branch was opened. It is **not** the public-export branch and is **not** the integration target for the private baseline. Do not push the baseline into it.
- **public export branches** — created on demand by `scripts/build_public_export.py` (and `prepare_public_export_repo.py`). These are one-commit, sanitized snapshots; private history is **not** preserved in them.

## Hard rules

1. **Never push `codex/hostmate-v1-baseline` into `main`.** The baseline carries private validation history that the public-readiness flow has not approved.
2. **Never push the private baseline to a public remote.** The only sanctioned path from private to public is `scripts/build_public_export.py` → reviewed sanitized snapshot → publish.
3. **Never delete `main`.** It is historical reference. Hibernated does not mean disposable.
4. **No force-push to either `main` or any published public branch.** Force-pushing the private baseline among private collaborators is allowed only after explicit coordination.
5. **Public-readiness gates run on the sanitized export, not on a live private branch.** See `docs/public-readiness.md` for the gate sequence.

## When a public release happens

1. Decide the scope (a single product-doc release, a code release, etc.) in `docs/public-readiness.md`.
2. Build the sanitized export:
   ```bash
   .venv/bin/python scripts/build_public_export.py --output-dir /tmp/hostmate-public-export
   .venv/bin/python scripts/validate_public_export.py \
     --export-root /tmp/hostmate-public-export \
     --fail-if-invalid
   ```
3. Run the readiness + visibility gates documented in `public-readiness.md`. Do not skip the live secret-scan requirement.
4. Publish from the sanitized tree to the chosen public remote. The private baseline never participates in this push.
5. Tag the corresponding private commit on `codex/hostmate-v1-baseline` so it is reachable from history, and record the public commit hash in the release artifacts.

## Why this matters

The private baseline contains real-world VPS trial reports with public IP addresses, beta freeze manifests with operator identifiers, and validation outputs that were never intended for public review. Even one squash-merge of the baseline into a public-facing branch would leak that history through the reflog. The sanitized-export flow exists specifically to prevent that class of accident.

## Recovery if something is pushed by mistake

If the private baseline is accidentally pushed to a public branch:

1. Stop further pushes immediately.
2. Treat any leaked secrets (tokens, webhook URLs, passwords visible in trial logs) as compromised. Rotate them before doing anything else.
3. Coordinate with all collaborators before any history rewrite; force-pushing to remove the commit will not remove it from GitHub's cache or from forks that already pulled.
4. Open an incident note under `.agent/handoffs/<date>-public-leak-recovery.md` with the leaked paths and the rotation status.

There is no clean undo for a leaked public commit. Prevention is the only strategy.
