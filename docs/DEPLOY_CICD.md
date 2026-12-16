# POSTLINE OS — CI/CD (GitHub Actions) / VPS Deploy (postlineOs)

Repo target: `https://github.com/i2stech-ltd/postlineOs` (main branch).

This sets up **DevSecOps-friendly CI** and a **manual, auditable CD pipeline** to deploy POSTLINE OS to your VPS. It is intentionally safe: deployment does **not** auto-enable live sending.

## What was added

- `.github/workflows/ci.yml` — CI on push/PR: dependency install, `compileall`, `node --check` for dashboard JS, `bash -n` for deploy script, full `pytest`.
- `.github/workflows/deploy.yml` — manual `workflow_dispatch` deploy to VPS over SSH (uploads release bundle, runs `deploy-postline-os.sh`, restarts systemd services, optional health check).
- `.github/workflows/post-deploy-smoke.yml` — manual smoke check; can optionally send a **small** test message (sandbox by default; live only when explicitly configured).
- `scripts/post_deploy_smoke.py` — health/setup check + optional send.

## Required GitHub Environment (recommended: `production`)

Create a GitHub Environment (Settings -> Environments -> `production`) and add:

### Secrets (sensitive)
- `VPS_HOST` — VPS IP/hostname
- `VPS_USER` — SSH user (must be able to `sudo` non-interactively for deploy)
- `VPS_PASSWORD` — VPS SSH password (used by GitHub Actions SCP/SSH; prefer a dedicated deploy user)
- `VPS_PORT` — optional (default `22`)
- `POSTLINE_API_KEY` — *optional*; only for post-deploy smoke/send (tenant API key)

> Password-based deploy is supported as requested. For stronger DevSecOps, prefer SSH keys + restricted deploy user + IP allowlist, or a self-hosted runner inside your network.


### Variables (non-secret)
- `POSTLINE_PUBLIC_ORIGIN` — e.g. `https://mail.example.com` (used for post-deploy health check)
- `POST_DEPLOY_SEND_MODE` — `sandbox` (default) or `live`
- `POST_DEPLOY_SENDER` — verified sender (e.g. `no-reply@mail.example.com`)
- `POST_DEPLOY_RECIPIENTS` — comma-separated small test list
- `POST_DEPLOY_SUBJECT` / `POST_DEPLOY_TEXT` — optional

### Optional Cloudflare/VPS bootstrap secrets/vars (end-to-end DNS bootstrap)
If set, the deploy workflow passes them to `deploy-postline-os.sh`, which can bootstrap Cloudflare DNS + DKIM artifacts automatically (safe, API-supported). Do **not** commit these values.

Secrets (choose ONE Cloudflare auth method):
- **Option A (recommended):** `CF_API_TOKEN`
- **Option B:** `CF_API_KEY` (Global API key) + `CF_EMAIL` (Cloudflare account email)
- `HETZNER_SERVER_ID` + `HETZNER_TOKEN` (optional PTR automation)
- `POSTLINE_ADMIN_EMAIL` + `POSTLINE_ADMIN_PASSWORD` (optional initial admin)

Vars:
- `CF_ZONE_ID`, `CF_DOMAIN`, `CF_SOURCE_IP`, `CF_INBOUND_MX`, `CF_EHLO` (optional), `CF_SELECTOR` (optional)
- `POSTLINE_ADMIN_NAME` (optional)

**Where to enter Cloudflare creds (recommended options):**
1. **GitHub Environment secrets/vars** (for CI/CD bootstrap): add `CF_API_TOKEN`/`CF_ZONE_ID` etc. as above.
2. **POSTLINE OS Console (recommended for manual/operator use):** sign in -> `/#setup` -> “Cloudflare DNS bootstrap (optional)” form. Credentials are used once and not stored.
3. **Direct API (headless/operator):** `POST /v1/bootstrap/cloudflare` with session + CSRF and `confirm=true` (same safe bootstrap; no creds stored).
4. **VPS env for installer (one-time):** run `deploy-postline-os.sh` with `CF_*`/`HETZNER_*` env vars on the VPS.

Never put Cloudflare tokens in git, logs, or screenshots. Rotate tokens after setup.

## One-time VPS prep

1. Ubuntu 24.04 / Debian 12/13 VPS, DNS control, static IP.
2. Ensure SSH password auth works for the deploy user (or root) and that the user can run `sudo` non-interactively for install/systemctl.
3. Ensure firewall allows SSH and (for web console) 80/443; keep app port internal when using reverse proxy.
4. (Recommended) Put POSTLINE OS behind HTTPS reverse proxy and set `SAAS_PUBLIC_ORIGIN=https://...` in `/etc/postline-os/postline-os.env`.

## End-to-end deploy (automated)

- **CI** runs on push/PR (`.github/workflows/ci.yml`).
- **Deploy** runs automatically on push to `main` and can also be run manually (`.github/workflows/deploy.yml`). It runs CI, uploads the bundle to the VPS, executes `deploy-postline-os.sh`, restarts services, prints recent logs, and runs a health/smoke check.
- **DevSecOps Audit** runs on push/PR + daily (`.github/workflows/devsecops-audit.yml`): dependency audit (`pip-audit`), syntax/compile checks, tests, basic secret-hygiene checks.
- **VPS Audit** runs every 30 minutes + manually (`.github/workflows/vps-audit.yml`): collects systemd status, recent `journalctl` logs for POSTLINE OS/autonomy, local/public health checks. Output is visible in GitHub Actions logs.
- **Production Env Checklist** (`.github/workflows/production-env-checklist.yml`): manual workflow that validates required GitHub Environment secrets/vars are present (VPS password auth + Cloudflare auth/vars) and prints the go-live checklist.

## First deploy

0. Run **Actions -> Production Env Checklist** (environment `production`) to confirm secrets/vars.
1. Push repo to GitHub (main branch triggers CI+Deploy when environment secrets are present).
2. Confirm **Actions -> CI** and **Deploy (VPS, end-to-end)** are green.
3. SSH to VPS and complete real mail setup (or use the console `/#setup` bootstrap):
   - run Cloudflare bootstrap (UI/API/deploy env vars)
   - run generated Postfix/OpenDKIM bootstrap script on VPS
   - confirm PTR/FCrDNS, SPF/DKIM/DMARC, open TCP/25, Postfix/OpenDKIM running
   - set required `SAAS_*` live env in `/etc/postline-os/postline-os.env`
   - keep `SAAS_LIVE_SENDING=false` until checks pass

## Send the first emails after configuration (safe)

### Option A — Console (recommended for first real send)
- Open `https://your-host/#send`
- Use a valid API key
- Select **Sandbox** first (safe), then **Live (gated)** after readiness is green
- Send to a small verified/consented recipient

### Option B — CLI on VPS
```bash
/opt/postline-os/app/.venv/bin/python -m saas.cli \
  --origin https://your-host --key "$POSTLINE_API_KEY" \
  send --mode sandbox --sender you@mail.example.com --recipient you@example.com \
  --subject "POSTLINE OS test" --text "Hello" --idempotency-key "$(uuidgen)"
```
Switch `--mode live` only after live is explicitly enabled and gates pass.

### Option C — Post-deploy smoke workflow (controlled)
- Run **Actions -> Post-Deploy Smoke (optional send)**.
- `send_test=false` = health/setup check only.
- `send_test=true` uses env vars; default mode is `sandbox`. Set `POST_DEPLOY_SEND_MODE=live` only when live is configured/enabled.

## Live delivery worker (POSTLINE OS queue)
- `saas.delivery` (`python -m saas.delivery`) processes queued live `/v1/messages` **only when** live pilot is configured/enabled (operator-gated). It builds a minimal RFC/MIME message and sends via the configured transport (direct signed SMTP or local Postfix submission).
- `deploy-postline-os.sh` installs `postline-os-delivery.timer` (every 30s) alongside the autonomy timer. It is safe when live is not configured (messages will be marked blocked with a clear reason).
- Manual: `/opt/postline-os/app/.venv/bin/python -m saas.cli --origin https://your-host --key $POSTLINE_API_KEY process-delivery --limit 10`

## Important safety/ops notes

- **Live sending is intentionally gated** (`SAAS_LIVE_SENDING` must be explicitly enabled after infra checks). CI/CD does not bypass this.
- Do not store real secrets in git. Use GitHub Environment secrets and VPS `/etc/postline-os/postline-os.env` (chmod 600).
- Outbound TCP/25 and PTR/FCrDNS are provider/network prerequisites; code cannot bypass them.
- The deploy workflow runs the installer (idempotent) and restarts services; it preserves existing env file.
- For production hardening: HTTPS, firewall, backups (SQLite + DKIM + env), monitoring `/v1/health`, key rotation.

## Quick verification
- `Actions -> CI` green
- `curl -fsS https://your-host/v1/health`
- Console `/#setup` shows readiness / missing blockers
- Sandbox send accepted; live send only after explicit enablement
