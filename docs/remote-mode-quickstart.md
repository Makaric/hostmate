# Remote Mode Quickstart

This is the end-to-end path for getting HostMate reachable over HTTPS from your laptop browser, with authentication enabled. It assumes you already finished [Install quickstart](install-quickstart.md) and have HostMate running locally on the target VPS.

This is the **only** supported remote shape: Caddy (or another operator-owned reverse proxy) terminates TLS in front of a loopback-bound HostMate with `enforce_auth=True`. Do not bind HostMate to `0.0.0.0` and call that "remote mode" — `hostmate doctor` will hard-fail that posture.

For deep reference on every flag and field, see Remote browser access. This page is a numbered runbook; that page is the spec.

## Prerequisites

- Debian 12 or Ubuntu 24.04 VPS with HostMate `0.1.0-92` or later installed and `hostmate doctor` passing in local mode
- A DNS A/AAAA record pointing to the VPS public IP (e.g. `hostmate.example.com`)
- Public `80/443` open at both the host firewall and the provider security group
- Public `8765` **closed** at both layers
- A maintenance path that does not depend on the new HTTPS surface (SSH on `22`, or provider console)

## 1. Set the operator password

While the host is still reachable through SSH-only, set the password as the `hostmate` service user:

```bash
sudo -u hostmate env \
  HOSTMATE_CONFIG_PATH=/etc/hostmate/config.yaml \
  HOSTMATE_DATA_DIR=/var/lib/hostmate \
  HOSTMATE_LOG_DIR=/var/log/hostmate \
  /usr/bin/hostmate-auth set-password
```

Do not run this under plain `sudo`; it would create root-owned auth state the service can't read.

## 2. Enable auth on the packaged service

Create a systemd drop-in (do not edit the unit file in place):

```bash
sudo install -d /etc/systemd/system/hostmate-web.service.d
sudo tee /etc/systemd/system/hostmate-web.service.d/remote-auth.conf <<'EOF'
[Service]
Environment=HOSTMATE_WEB_AUTH_REQUIRED=1
Environment=HOSTMATE_TRUSTED_HOSTS=hostmate.example.com
Environment=HOSTMATE_FORWARDED_ALLOW_IPS=127.0.0.1,::1
EOF
sudo systemctl daemon-reload
sudo systemctl restart hostmate-web.service
```

Replace `hostmate.example.com` with your actual hostname. Do not use `*` for either env var — they're intentionally narrow.

After restart, `hostmate doctor` should show `web.auth-posture: pass` and the `INSECURE LOCAL MODE` banner should no longer appear.

## 3. Install Caddy

On Ubuntu 24.04:

```bash
sudo apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt-get update
sudo apt-get install -y caddy
```

On Debian 12 the same recipe works; check the Cloudsmith page if the keyring URL has rotated.

## 4. Write the Caddyfile

```bash
sudo tee /etc/caddy/Caddyfile <<'EOF'
hostmate.example.com {
    request_body {
        max_size 1MB
    }

    header {
        Strict-Transport-Security "max-age=31536000"
    }

    reverse_proxy 127.0.0.1:8765 {
        transport http {
            dial_timeout 3s
            response_header_timeout 10s
            read_timeout 30s
            write_timeout 30s
        }
    }
}
EOF
sudo systemctl reload caddy
```

Caddy will request a Let's Encrypt certificate automatically on first request. Watch the journal until the certificate is issued:

```bash
sudo journalctl -u caddy -f
```

## 5. Lock the firewall

```bash
sudo ufw allow 22/tcp comment 'ssh'
sudo ufw allow 80/tcp comment 'caddy http (acme)'
sudo ufw allow 443/tcp comment 'caddy https'
sudo ufw deny 8765 comment 'hostmate app port stays private'
sudo ufw enable
sudo ufw status numbered
```

Then mirror the same shape in the provider security group: SSH from your management IP, public `80/443`, no `8765`.

Pick **one** firewall policy owner. Do not mix UFW with hand-managed nftables for HostMate unless you own the full chain order and rollback path.

## 6. Verify

In order:

```bash
# Local health still works
curl -fsS http://127.0.0.1:8765/api/health

# Public HTTPS reaches HostMate through Caddy
curl -fsS https://hostmate.example.com/api/health

# Direct public app-port fails (this is what we want)
curl --max-time 5 http://YOUR_PUBLIC_IP:8765/api/health || echo "blocked as expected"

# Doctor is clean
sudo hostmate-doctor
```

`hostmate-doctor` should print `pass` overall, including `web.auth-posture: pass`. If `web.auth-posture` is `fail`, your auth drop-in is not taking effect — check `systemctl show hostmate-web.service -p Environment`.

Then run the read-only browser validator from a checkout (it does not need to live on the same host):

```bash
HOSTMATE_REMOTE_PASSWORD="<admin-password>" \
.venv/bin/python scripts/validate_remote_browser_access.py \
  --base-url https://hostmate.example.com \
  --password-env HOSTMATE_REMOTE_PASSWORD \
  --recovery-tcp YOUR_PUBLIC_IP:22 \
  --blocked-url http://YOUR_PUBLIC_IP:8765/api/health
```

Expected: every check passes — `/login` is the only useful entrypoint, unauthenticated diagnostics return `401`, missing CSRF returns `403`, valid CSRF returns `200`, and the direct app port is unreachable.

## 7. First login

Open `https://hostmate.example.com/` in your browser. You should be redirected to `/login`. Sign in with the operator subject and the password set in step 1. The `INSECURE LOCAL MODE` banner must not appear.

## Recovery checklist

Keep these ready before changing proxy or firewall rules:

- `ssh root@YOUR_PUBLIC_IP` still works
- Provider web console as second recovery path
- `sudo systemctl stop caddy` + `sudo systemctl disable caddy` returns the host to "no public HostMate surface" without touching HostMate itself
- `sudo rm /etc/systemd/system/hostmate-web.service.d/remote-auth.conf && sudo systemctl daemon-reload && sudo systemctl restart hostmate-web.service` returns HostMate to local-only behaviour

## Rotation

After any change that exposed credentials:

- `sudo -u hostmate /usr/bin/hostmate-auth set-password` to rotate the operator password
- regenerate any operator webhook secrets through the UI
- if the SSH password was used to bootstrap the VPS, rotate it or switch to key-only auth before relying on this surface

## What this does NOT cover

- Multi-operator auth. Remote mode is single-operator by design; the audit boundary lives in [Threat model](threat-model.md).
- Multi-host fleet management. Each VPS runs its own independent HostMate; centralised dashboards are a Phase 2 item.
- Letting CDNs or third-party WAFs sit in front of Caddy. The same-origin checks expect a direct path from the browser to the proxy.
