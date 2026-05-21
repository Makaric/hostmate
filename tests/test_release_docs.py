from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
CURRENT_BETA_DEB = "hostmate_0.1.0-92_amd64.deb"
CURRENT_BETA_REPORT = "hostmate-0.1.0-92-validation.json"
CURRENT_BETA_DEB_SHA256 = "425afeb5655b74c05a34353c6fbec555166ce37f54c8340262f34b4253bf8bc8"
CURRENT_BETA_REPORT_SHA256 = "7513f4d7447bb28deaf0cbd6532e5b2dbc5eecacbda54b5f083ae2ccbaeedcf1"
CURRENT_DEPENDENCY_AUDIT_SHA256 = "9974c762286352e4c8489809a3a354d3fb4428129552e10c9e3014ac440587db"
CURRENT_BETA_ZIP_SHA256 = "f4611cc520a229489fea9519e1de68b10081a90288b179c8b7aea3ff3adbe548"


def read_text(path: str) -> str:
    return (REPO_ROOT / path).read_text(encoding="utf-8")


def current_evidence_payload(entry_name: str) -> dict[str, object] | None:
    manifest = json.loads(read_text("docs/beta-freeze-manifest.json"))
    evidence_path = REPO_ROOT / manifest["validation_evidence"][entry_name]["path"]
    if not evidence_path.exists():
        return None
    return json.loads(evidence_path.read_text(encoding="utf-8"))


def current_bundle_evidence() -> dict[str, object] | None:
    return current_evidence_payload("current_beta_bundle_evidence")


MARKDOWN_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")


def test_docs_internal_markdown_links_exist() -> None:
    missing: list[str] = []

    markdown_paths = [REPO_ROOT / "README.md", *sorted((REPO_ROOT / "docs").rglob("*.md"))]
    for markdown_path in markdown_paths:
        text = markdown_path.read_text(encoding="utf-8")
        for match in MARKDOWN_LINK_RE.finditer(text):
            raw_target = match.group(1).strip()
            if not raw_target or raw_target.startswith(("http://", "https://", "mailto:", "#")):
                continue

            target = urllib.parse.unquote(raw_target.split("#", 1)[0])
            if not target:
                continue

            target_path = (markdown_path.parent / target).resolve()
            try:
                target_path.relative_to(REPO_ROOT)
            except ValueError:
                missing.append(f"{markdown_path.relative_to(REPO_ROOT)} -> {raw_target} escapes the repo")
                continue
            if not target_path.exists():
                missing.append(
                    f"{markdown_path.relative_to(REPO_ROOT)} -> {raw_target} -> {target_path.relative_to(REPO_ROOT)}"
                )

    assert missing == []


def test_install_quickstart_uses_current_beta_artifact() -> None:
    text = read_text("docs/install-quickstart.md")

    assert CURRENT_BETA_DEB in text
    assert "hostmate_0.1.0-16_amd64.deb" not in text


def test_beta_release_doc_names_artifact_and_validation_report() -> None:
    text = read_text("docs/beta-release.md")

    assert CURRENT_BETA_DEB in text
    assert CURRENT_BETA_REPORT in text
    assert CURRENT_BETA_DEB_SHA256 in text
    assert CURRENT_BETA_REPORT_SHA256 in text
    assert CURRENT_BETA_ZIP_SHA256 in text
    assert "Debian 12" in text
    assert "Ubuntu 24.04" in text
    assert "sha256sum -c SHA256SUMS" in text
    assert "live validation-error redaction smoke" in text
    assert "live support-bundle smoke" in text
    assert "hostmate-support-bundle-v1" in text
    assert "hostmate-doctor" in text
    assert "Live private beta reinstall trial" in text
    assert "Clean private beta reinstall smoke" in text
    assert "Debian 12 and Ubuntu 24.04" in text
    assert "BETA-CHECKLIST.md" in text
    assert "17 bundled checksums" in text
    assert "PRIVATE-BETA-HANDOFF.md" in text
    assert "PLATFORM-SECURITY-SNAPSHOT.md" in text
    assert "HOSTMATE-INSTALL.sh --yes" in text
    assert "unauthenticated action preview remains `403`" in text
    assert "per-channel notification event routing" in text
    assert "`0.1.0-87` adds per-channel notification event routing" in text
    assert "`0.1.0-89` adds per-channel notification event routing" not in text
    assert "`0.1.0-89` preserves preseeded onboarding settings" in text
    assert "status: `frozen-current`" in text
    assert "scripts/private_beta_readiness_report.py --fail-if-not-ready" in text
    assert "hostmate.private_beta.readiness.v1" in text
    assert "pending fresh packaged validation" not in text


def test_current_bundle_evidence_checksum_count_matches_docs() -> None:
    evidence = current_bundle_evidence()
    if evidence is None:
        return

    checksum_count = evidence["checksum_entries"]
    expected_text = f"{checksum_count} bundled checksums"

    assert expected_text in read_text("docs/beta-release.md")
    assert expected_text in read_text("docs/release-candidate.md")


def test_current_bundle_evidence_executable_members_match_docs() -> None:
    evidence = current_bundle_evidence()
    if evidence is None:
        return

    executable_names = sorted(Path(member).name for member in evidence["executable_members"])
    assert executable_names == ["HOSTMATE-INSTALL.sh", "HOSTMATE-PREFLIGHT.sh"]

    for path in ("docs/beta-release.md", "docs/release-candidate.md", "docs/release-validation.md"):
        text = read_text(path)
        assert "executable" in text
        for name in executable_names:
            assert f"`{name}`" in text


def test_current_bundle_evidence_validation_status_matches_docs() -> None:
    evidence = current_bundle_evidence()
    if evidence is None:
        return

    assert evidence["status"] == "ok"
    assert evidence["validation_errors"] == []
    assert "zero broken internal markdown links" in read_text("docs/beta-release.md")
    assert "zero broken internal markdown links" in read_text("docs/release-candidate.md")


def test_current_lab_installer_smoke_matches_docs() -> None:
    evidence = current_evidence_payload("current_beta_lab_installer_smoke")
    if evidence is None:
        return

    assert evidence["status"] == "ok"
    assert evidence["beta_zip"]["sha256"] == CURRENT_BETA_ZIP_SHA256
    guests = evidence["guests"]
    assert sorted(guests) == ["debian12-base", "ubuntu2404-base"]
    for guest in guests.values():
        assert guest["status"] == "ok"
        assert guest["beta_zip"]["sha256"] == CURRENT_BETA_ZIP_SHA256

    for path in ("docs/beta-release.md", "docs/release-candidate.md", "docs/private-beta-handoff.md"):
        text = read_text(path)
        assert "guided installer smoke" in text
        assert "Debian 12" in text
        assert "Ubuntu 24.04" in text


def test_readme_and_release_candidate_link_beta_notes() -> None:
    readme = read_text("README.md")
    release_candidate = read_text("docs/release-candidate.md")
    beta_release = read_text("docs/beta-release.md")
    install_quickstart = read_text("docs/install-quickstart.md")

    assert "[Beta release](docs/beta-release.md)" in readme
    assert "[Supported platform security snapshot](docs/platform-security-snapshot.md)" in readme
    assert "[Beta user checklist](docs/beta-user-checklist.md)" in readme
    assert "[Private beta handoff](docs/private-beta-handoff.md)" in readme
    assert "[Beta trial guide](docs/beta-trial-guide.md)" in readme
    assert "[Real-world VPS trial](docs/real-world-vps-trial.md)" in readme
    assert "[Real-world VPS trial report](docs/real-world-vps-trial-report.md)" in readme
    assert "[Private beta policy](docs/private-beta.md)" in readme
    assert "[Operator responsibility](docs/operator-responsibility.md)" in readme
    assert "[Legal and privacy notes](docs/legal-and-privacy.md)" in readme
    assert "[Failure modes](docs/failure-modes.md)" in readme
    assert "[External notifications](docs/notifications.md)" in readme
    assert "[Remote browser access](docs/remote-browser-access.md)" in readme
    assert "[Beta freeze manifest](docs/beta-freeze-manifest.json)" in readme
    assert "scripts/private_beta_readiness_report.py --fail-if-not-ready" in readme
    assert "scripts/private_beta_release_gate.py" in readme
    assert ".venv/bin/python -m pytest -q" in readme
    assert "HOSTMATE_CONFIG_PATH=\"$PWD/.runtime/config.yaml\" .venv/bin/python -m hostmate.cli web --reload" in readme
    assert CURRENT_BETA_ZIP_SHA256 in readme
    assert "only `HOSTMATE-PREFLIGHT.sh` and `HOSTMATE-INSTALL.sh` are marked executable" in read_text("docs/release-validation.md")
    assert ".venv/bin/python scripts/private_beta_release_gate.py" in read_text("docs/release-validation.md")
    assert ".venv/bin/python scripts/private_beta_readiness_report.py --fail-if-not-ready" in beta_release
    assert "hostmate.private_beta.readiness.v1" in read_text("docs/release-validation.md")
    assert "temporary beta bundle rebuild matches the freeze manifest SHA-256" in beta_release
    assert "rebuilds the beta bundle into a temporary directory" in read_text("docs/release-validation.md")
    assert "release metadata/tooling" in read_text("docs/release-validation.md")
    assert "post-freeze-source-drift" in read_text("docs/release-validation.md")
    assert "scripts/refresh_beta_bundle_evidence.py --update-manifest" in read_text("docs/release-validation.md")
    assert "--update-manifest --sync-lab-smoke" in read_text("docs/release-validation.md")
    assert "catch source-vs-bundle drift" in beta_release
    assert "remote-auth runtime smoke for `hostmate-web --auth-required`" in read_text("docs/release-validation.md")
    assert "hostmate-auth set-password" in read_text("docs/release-validation.md")
    assert "trusted-host rejection" in read_text("docs/release-validation.md")
    assert "missing-CSRF rejection" in read_text("docs/release-validation.md")
    assert "scripts/validate_remote_browser_access.py" in read_text("docs/release-validation.md")
    assert "--blocked-url http://PUBLIC_IP:8765/api/health" in read_text("docs/release-validation.md")
    assert "--recovery-tcp PUBLIC_IP:22" in read_text("docs/release-validation.md")
    assert "browser-facing HTTPS URL returns `Strict-Transport-Security`" in read_text("docs/release-validation.md")
    assert "any recovery TCP endpoint passed through `--recovery-tcp` is reachable" in read_text(
        "docs/release-validation.md"
    )
    assert "HTTP `400` or `403` from a blocked URL still means the direct app port is reachable" in read_text(
        "docs/release-validation.md"
    )
    assert "does not redirect browsers to an internal loopback URL" in read_text("docs/release-validation.md")
    assert ".venv/bin/python scripts/build_beta_bundle.py --zip" in beta_release
    assert ".venv/bin/python scripts/verify_beta_freeze.py" in beta_release
    assert "[Beta release](beta-release.md)" in release_candidate
    assert "[Private beta handoff](private-beta-handoff.md)" in release_candidate
    assert "[Beta user checklist](beta-user-checklist.md)" in release_candidate
    assert "[Supported platform security snapshot](platform-security-snapshot.md)" in release_candidate
    assert "[Private beta policy](private-beta.md)" in release_candidate
    assert "[Operator responsibility](operator-responsibility.md)" in release_candidate
    assert "[Legal and privacy notes](legal-and-privacy.md)" in release_candidate
    assert "[Failure modes](failure-modes.md)" in release_candidate
    assert "validation-error redaction smoke, and support-bundle smoke on a Docker/VPN host" in release_candidate
    assert "previous live private-beta reinstall evidence" in release_candidate
    assert "hostmate-doctor" in release_candidate
    assert "live `0.1.0-74` upgrade evidence" in release_candidate
    assert "clean private beta bundle evidence" in release_candidate
    assert "[Beta freeze manifest](beta-freeze-manifest.json)" in release_candidate
    assert "scripts/private_beta_readiness_report.py" in release_candidate
    assert "scripts/private_beta_release_gate.py" in release_candidate
    assert "temporary beta bundle rebuild matches the freeze manifest SHA-256" in release_candidate
    assert "temporary beta bundle rebuild check" in release_candidate
    assert "per-channel notification event routing" in release_candidate
    assert "channel-event-policy" in release_candidate
    assert "preserves preseeded settings during onboarding" in release_candidate
    assert "rejects ambiguous boolean strings in settings APIs" in release_candidate
    assert CURRENT_BETA_ZIP_SHA256 in release_candidate
    assert "on Debian 12 and Ubuntu 24.04" in release_candidate
    assert "source candidate: `hostmate 0.1.0-92`" in release_candidate
    assert "`0.1.0-92` is `frozen-current`" in release_candidate
    assert "guided installer smoke on both supported lab guests" in release_candidate
    assert "17 bundled checksums" in release_candidate
    assert "guided installer, and beta checklist" in release_candidate
    assert "[Beta trial guide](beta-trial-guide.md)" in beta_release
    assert "[Beta user checklist](beta-user-checklist.md)" in beta_release
    assert "[Private beta handoff](private-beta-handoff.md)" in beta_release
    assert "[Private beta policy](private-beta.md)" in beta_release
    assert "[Operator responsibility](operator-responsibility.md)" in beta_release
    assert "[Legal and privacy notes](legal-and-privacy.md)" in beta_release
    assert "[Failure modes](failure-modes.md)" in beta_release
    assert "PRIVATE-BETA.md" in beta_release
    assert "OPERATOR-RESPONSIBILITY.md" in beta_release
    assert "PLATFORM-SECURITY-SNAPSHOT.md" in beta_release
    assert "[Beta trial guide](beta-trial-guide.md)" in install_quickstart
    assert "[Beta user checklist](beta-user-checklist.md)" in install_quickstart
    assert "[Supported platform security snapshot](platform-security-snapshot.md)" in install_quickstart
    assert "for i in $(seq 1 20)" in install_quickstart
    assert "for i in $(seq 1 20)" in read_text("docs/beta-trial-guide.md")
    assert "for i in $(seq 1 20)" in read_text("docs/private-beta-handoff.md")
    assert "for i in $(seq 1 20)" in read_text("docs/real-world-vps-trial.md")
    assert "sudo hostmate-doctor" in install_quickstart
    assert "bash ./HOSTMATE-INSTALL.sh --help" in install_quickstart
    assert "bash ./HOSTMATE-PREFLIGHT.sh --help" in install_quickstart
    assert "bash ./HOSTMATE-INSTALL.sh --help" in read_text("docs/beta-trial-guide.md")
    assert "bash ./HOSTMATE-PREFLIGHT.sh --help" in read_text("docs/beta-trial-guide.md")
    assert "bash ./HOSTMATE-INSTALL.sh --help" in read_text("docs/beta-user-checklist.md")
    assert "sudo hostmate-support-bundle --output-dir /tmp/hostmate-beta-evidence" in read_text(
        "docs/beta-user-checklist.md"
    )
    assert "bash ./HOSTMATE-INSTALL.sh --help" in read_text("docs/private-beta-handoff.md")
    assert "bash ./HOSTMATE-PREFLIGHT.sh --help" in read_text("docs/private-beta-handoff.md")
    assert "[external notifications guide](notifications.md)" in install_quickstart
    assert "[Real-world VPS trial](real-world-vps-trial.md)" in read_text("docs/beta-trial-guide.md")
    assert "[Private beta handoff](private-beta-handoff.md)" in read_text("docs/beta-trial-guide.md")
    assert "[Operator responsibility](operator-responsibility.md)" in read_text("docs/beta-trial-guide.md")
    assert "scripts\\live_beta_reinstall_smoke.py" in read_text("docs/release-validation.md")
    assert "--confirm-live-reinstall" in read_text("docs/release-validation.md")


def test_platform_security_snapshot_tracks_official_distro_sources() -> None:
    text = read_text("docs/platform-security-snapshot.md")
    handoff = read_text("docs/private-beta-handoff.md")
    private_beta = read_text("docs/private-beta.md")

    assert "Last checked: 2026-05-12." in text
    assert "https://www.releases.ubuntu.com/" in text
    assert "https://ubuntu.com/security/notices" in text
    assert "https://www.debian.org/releases/bookworm/" in text
    assert "https://security-tracker.debian.org/tracker/" in text
    assert "Ubuntu 24.04.4 LTS" in text
    assert "Ubuntu 26.04 LTS" in text
    assert "Ubuntu 26.04 is not a HostMate beta target" in text
    assert "USN-8248-1" in text
    assert "USN-8248-2" in text
    assert "CVE-2021-33450" in text
    assert "CVE-2021-33452" in text
    assert "Debian 12.13" in text
    assert "2026-06-10" in text
    assert "2028-06-30" in text
    assert "Do not carry Ubuntu's NASM advisory state into Debian decisions." in text
    assert "[Supported platform security snapshot](platform-security-snapshot.md)" in handoff
    assert "current Ubuntu release index including Ubuntu 26.04 LTS" in handoff
    assert "[Supported platform security snapshot](platform-security-snapshot.md)" in private_beta


def test_private_beta_handoff_covers_freeze_artifacts_and_recovery() -> None:
    text = read_text("docs/private-beta-handoff.md")

    assert "Status: `private-beta candidate`" in text
    assert CURRENT_BETA_DEB in text
    assert CURRENT_BETA_REPORT in text
    assert CURRENT_BETA_DEB_SHA256 in text
    assert CURRENT_BETA_REPORT_SHA256 in text
    assert CURRENT_DEPENDENCY_AUDIT_SHA256 in text
    assert "docs/beta-freeze-manifest.json" in text
    assert "sha256sum -c SHA256SUMS" in text
    assert "Debian 12" in text
    assert "Ubuntu 24.04" in text
    assert "sudo hostmate-support-bundle" in text
    assert "sudo hostmate-uninstall" in text
    assert "sudo dpkg -r hostmate" in text
    assert "Do not cut a new package just because docs changed." in text


def test_beta_freeze_manifest_locks_current_artifacts() -> None:
    manifest = json.loads(read_text("docs/beta-freeze-manifest.json"))

    assert manifest["schema"] == "hostmate.private_beta.freeze.v1"
    assert manifest["version"] == "0.1.0-92"
    assert manifest["status"] == "private-beta candidate"
    assert manifest["decision"] == "go for controlled private beta"
    assert isinstance(manifest["source_revision"]["git_commit"], str)
    assert manifest["source_revision"]["git_commit"]
    assert manifest["supported_targets"] == ["Debian 12", "Ubuntu 24.04"]
    assert manifest["artifacts"]["deb"]["path"].endswith(CURRENT_BETA_DEB)
    assert manifest["artifacts"]["deb"]["sha256"] == CURRENT_BETA_DEB_SHA256
    assert manifest["artifacts"]["validation_report"]["path"].endswith(CURRENT_BETA_REPORT)
    assert manifest["artifacts"]["validation_report"]["sha256"] == CURRENT_BETA_REPORT_SHA256
    assert manifest["artifacts"]["dependency_audit_summary"]["sha256"] == CURRENT_DEPENDENCY_AUDIT_SHA256
    assert manifest["artifacts"]["beta_zip"]["sha256"] == CURRENT_BETA_ZIP_SHA256
    assert "documentation-only" in manifest["artifact_policy"]["docs_only_after_freeze"]
    assert manifest["operator_boundary"]["web_bind"] == "127.0.0.1"
    assert manifest["operator_boundary"]["public_ui_exposure"] == "not supported in this private beta"
    assert "previous_live_vps_private_beta_reinstall_0_1_0_83" in manifest["validation_evidence"]
    assert "current_beta_lab_installer_smoke" in manifest["validation_evidence"]
    assert "previous_current_beta_0_1_0_84_lab_installer_smoke" in manifest["validation_evidence"]
    assert "previous_live_vps_private_beta_reinstall_0_1_0_82" in manifest["validation_evidence"]
    assert "previous_live_vps_private_beta_reinstall_0_1_0_81" in manifest["validation_evidence"]
    assert "previous_live_vps_private_beta_reinstall_0_1_0_80" in manifest["validation_evidence"]
    assert "previous_live_vps_private_beta_reinstall_0_1_0_78" in manifest["validation_evidence"]
    assert "previous_live_vps_private_beta_reinstall" in manifest["validation_evidence"]
    assert "live_vps_private_beta_reinstall_0_1_0_92" in manifest["validation_evidence"]
    assert "live_vps_upgrade_0_1_0_74" in manifest["validation_evidence"]
    assert "current_beta_bundle_evidence" in manifest["validation_evidence"]

    for item in [*manifest["artifacts"].values(), *manifest["validation_evidence"].values()]:
        path = REPO_ROOT / item["path"]
        if path.exists():
            assert hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"]


def test_public_ui_boundary_requires_explicit_remote_access_hardening() -> None:
    threat_model = read_text("docs/threat-model.md")
    roadmap = read_text("docs/roadmap.md")
    remote_browser_access = read_text("docs/remote-browser-access.md")
    manifest = json.loads(read_text("docs/beta-freeze-manifest.json"))

    assert manifest["operator_boundary"]["web_bind"] == "127.0.0.1"
    assert manifest["operator_boundary"]["public_ui_exposure"] == "not supported in this private beta"

    assert "Remote access boundary" in threat_model
    assert "direct public or LAN binding of the HostMate web process" in threat_model
    assert "current request token is an operation boundary" in threat_model
    assert "not a public authentication mechanism" in threat_model
    assert "the HostMate origin remains bound to `127.0.0.1`" in threat_model
    assert "public ingress terminates at an operator-owned reverse proxy on HTTPS" in threat_model
    assert "a real authenticated session gates admin HTML and API routes" in threat_model
    assert "keep port `8765` private" in threat_model
    assert "HOSTMATE_WEB_AUTH_REQUIRED=1" in threat_model
    assert "--auth-required" in threat_model
    assert "explicit trusted-host allowlisting" in threat_model
    assert "read-only remote-browser validator" in threat_model
    assert "blocked direct app-port access" in threat_model
    assert "must land before remote browser access is treated as a supported private-beta mode" not in threat_model

    assert "Remote access hardening" in roadmap
    assert "not as direct public exposure" in roadmap
    assert "direct `0.0.0.0` binding" in roadmap
    assert "public control panel" in roadmap
    assert "[Remote browser access](remote-browser-access.md)" in roadmap
    assert "read-only remote-browser validator" in roadmap
    assert "blocked direct app-port access" in roadmap
    assert "must land before remote browser mode can be treated as supported" not in roadmap

    assert "Do not expose the HostMate application server directly on `0.0.0.0`" in remote_browser_access
    assert "reverse_proxy 127.0.0.1:8765" in remote_browser_access
    assert "max_size 1MB" in remote_browser_access
    assert 'Strict-Transport-Security "max-age=31536000"' in remote_browser_access
    assert "dial_timeout 3s" in remote_browser_access
    assert "read_timeout 30s" in remote_browser_access
    assert "client_max_body_size 1m;" in remote_browser_access
    assert "proxy_read_timeout 30s;" in remote_browser_access
    assert "proxy_set_header Host $host;" in remote_browser_access
    assert "proxy_set_header X-Forwarded-Proto $scheme;" in remote_browser_access
    assert "provider firewall or security group" in remote_browser_access
    assert "keeps `8765` closed on IPv4 and IPv6" in remote_browser_access
    assert "do not mix UFW-managed policy with hand-managed native nftables rules" in remote_browser_access
    assert "HOSTMATE_TRUSTED_HOSTS=hostmate.example.com" in remote_browser_access
    assert "HOSTMATE_FORWARDED_ALLOW_IPS=127.0.0.1,::1" in remote_browser_access
    assert "/usr/bin/hostmate-auth set-password" in remote_browser_access
    assert "--password-stdin" in remote_browser_access
    assert "scripts/validate_remote_browser_access.py" in remote_browser_access
    assert "--recovery-tcp PUBLIC_IP:22" in remote_browser_access
    assert "Any `--recovery-tcp` entries" in remote_browser_access
    assert "HTTPS responses include `Strict-Transport-Security`" in remote_browser_access
    assert "same-origin `/login`" in remote_browser_access
    assert "internal loopback URL" in remote_browser_access
    assert "HTTP `400` or `403` response still means the app port is reachable" in remote_browser_access
    assert "--allow-http-localhost" in remote_browser_access
    assert "https://caddyserver.com/docs/caddyfile/directives/request_body" in remote_browser_access
    assert "https://caddyserver.com/docs/caddyfile/directives/header" in remote_browser_access
    assert "https://docs.nginx.com/nginx/admin-guide/web-server/reverse-proxy" in remote_browser_access
    assert "https://nginx.org/r/proxy_read_timeout" in remote_browser_access
    assert "https://nginx.org/r/client_max_body_size" in remote_browser_access
    assert "https://nginx.org/r/add_header" in remote_browser_access
    assert "https://www.uvicorn.org/settings/#http" in remote_browser_access
    assert "https://www.starlette.io/middleware/#trustedhostmiddleware" in remote_browser_access


def test_real_world_vps_trial_covers_messy_host_safety_boundary() -> None:
    text = read_text("docs/real-world-vps-trial.md")
    report = read_text("docs/real-world-vps-trial-report.md")

    assert "VPN, Docker, domain" in text
    assert "Debian 12" in text
    assert "Ubuntu 24.04" in text
    assert CURRENT_BETA_DEB in text
    assert "hostmate-maintenance.timer" in text
    assert "Data Flow / Egress" in text
    assert "plaintext SMTP" in text
    assert "Support Gate" in report
    assert "Existing Surfaces" in report
    assert "Safety Outcome" in report


def test_beta_trial_guide_covers_recovery_evidence_and_stop_paths() -> None:
    text = read_text("docs/beta-trial-guide.md")

    assert "keep SSH access open" in text
    assert "hostmate-beta-evidence" in text
    assert "hostmate-audit-export" in text
    assert "sudo hostmate-uninstall" in text
    assert "sudo dpkg -r hostmate" in text
    assert "HOSTMATE-PREFLIGHT.sh" in text
    assert "HOSTMATE-INSTALL.sh" in text
    assert "python3 -m zipfile -e hostmate-0.1.0-92-beta.zip ." in text
    assert "sha256sum -c SHA256SUMS" in text
    assert "Do not expose HostMate directly to the public internet" in text
    assert "Private beta policy" in text
    assert "External notifications" in read_text("docs/notifications.md")
    assert "no inbound webhook" in read_text("docs/notifications.md")
    assert "Webhook redirects are disabled" in read_text("docs/notifications.md")
    assert "hostmate-support-bundle" in text
    assert "hostmate-doctor" in text


def test_private_beta_policy_covers_privacy_scope_and_secrets() -> None:
    text = read_text("docs/private-beta.md")

    assert "Operator responsibility" in text
    assert "HostMate does not include product telemetry" in text
    assert "does not phone home" in text
    assert "OpenAI-backed proposal generation" in text
    assert "SMTP email notifications" in text
    assert "Telegram Bot API" in text
    assert "HTTPS webhook" in text
    assert "Do not share:" in text
    assert "hostmate-support-bundle" in text
    assert "request tokens" in text
    assert "Telegram bot tokens" in text
    assert "Stop the beta run" in text


def test_operator_responsibility_covers_authorized_use_data_flow_and_no_warranty() -> None:
    text = read_text("docs/operator-responsibility.md")

    assert "Use HostMate only on machines where you have permission" in text
    assert "expose the HostMate web UI directly to the public internet" in text
    assert "HostMate safety blockers remain active in every control level" in text
    assert "OpenAI-backed proposal generation" in text
    assert "Telegram notifications" in text
    assert "hostmate-support-bundle" in text
    assert "No warranty or automatic rollback guarantee" in text
    assert "[Private beta policy](private-beta.md)" in text


def test_legal_and_privacy_notes_cover_beta_boundary() -> None:
    text = read_text("docs/legal-and-privacy.md")

    assert "not legal advice" in text
    assert "does not include HostMate product telemetry" in text
    assert "Optional outbound data flows are operator-controlled" in text
    assert "Use HostMate only on hosts where you have permission" in text
    assert "No Warranty" in text
    assert "[Threat model](threat-model.md)" in text
