# POSTLINE OS — Go Live / Production Guide

This guide documents the current live-send behavior, what is required for real production delivery, recommended VPS providers, how to evaluate them manually, and the best supporting services for this project.

> **Safety model (intentional):** POSTLINE OS is sandbox-first and operator-gated. It does **not** support spam evasion, spoofing, filter dodging, suppression bypass, or deceptive sending. Real live delivery is only possible when your infrastructure is legitimately configured and live sending is explicitly enabled.

---

## 1) Live test mode (UI) — what changed

Sandbox **safety/gates were not removed** (they are required for legitimate/production-safe operation). The sandbox-only UI was replaced with a **Live (gated) test mode** so you can test real delivery once configured.

### What changed (additive/safe)
- `saas/static/index.html`: “Sandbox” section -> **Send test** (`#send`) with a **Mode** selector: `Sandbox (default)` or `Live (operator-enabled, gated)`. Updated copy/route note to “Sandbox first / Live gated” (no “console only submits sandbox sends”).
- `saas/static/dashboard.js`: send form now submits selected `mode` (`sandbox` or `live`), updates UI labels, and shows a clear gate-block message for live when config/eligibility is not ready.
- Backend/API behavior unchanged.

### How to test Live (once configured)
1. Complete Setup (`/#setup`) + DNS/DKIM/PTR/FCrDNS/port25/MTA/preflight; verify sender domain.
2. Set live env (EHLO/source IP/sender/DKIM key/domains/transport) and explicitly set `SAAS_LIVE_SENDING=true`, then restart `postline-os.service`.
3. In console: API Keys -> paste key in **Send test** -> choose **Mode: Live (gated)** -> send.
4. CLI alternative:
   ```bash
   python -m saas.cli --origin https://your-host --key $POSTLINE_API_KEY send \
     --sender you@mail.example.com --recipient you@example.com \
     --subject "Live test" --text "Hello from POSTLINE OS" \
     --mode live --idempotency-key $(uuidgen)
   ```

### Safety preserved (intentional)
- Live still requires verified domain + subscription/eligibility + quotas/rate limits + explicit operator enablement/config.
- Sandbox remains available as the safe default.
- No bypasses for suppression/verification/quota/rate-limit/guardrails.

---

## 2) What it takes to truly go live (production)

### Already built into POSTLINE OS
- Sandbox-first flow, verified-domain + suppression + quota/rate-limit checks, CSRF/session/API-key auth, strict CSP, audit logs.
- Live sending is **operator-gated** and blocked unless config/infra is ready.
- Setup automation (safe, API-supported): `POST /v1/bootstrap/cloudflare` (confirm required) provisions DNS records, generates/stores DKIM locally, optional Hetzner PTR; generates a VPS Postfix/OpenDKIM bootstrap script. Setup/readiness: `GET /v1/setup/status` and `/#setup`.
- Headless ops: API + `postline-os` CLI + console + autonomy timer (`python -m saas.autonomy`).

### Real production infra (you must provide)
- A VPS you control (Ubuntu 24.04 / Debian 12/13 recommended), static public IP, DNS control for your domain.
- **Outbound TCP/25 must be open** (many providers block it; code cannot bypass this). If blocked, use a provider that allows port 25 or an approved relay (but keep identity/verification honest).
- A real domain/subdomain for mail (e.g. `mail.example.com`) and a sender mailbox identity you own.

### Deploy (turnkey)
```bash
sudo bash deploy-postline-os.sh
```
Installs `/opt/postline-os`, `/etc/postline-os/postline-os.env`, `postline-os.service`, `postline-os-autonomy.timer`.

For production, put it behind HTTPS (Caddy/Nginx + TLS) and set:
```env
SAAS_PUBLIC_ORIGIN=https://your-host
```

### Near-zero-click bootstrap (secrets/inputs still required)
```bash
sudo POSTLINE_PUBLIC_ORIGIN=https://mail.example.com \
  POSTLINE_ADMIN_EMAIL=ops@i2sltd.tech POSTLINE_ADMIN_PASSWORD='...' \
  CF_API_TOKEN=... CF_ZONE_ID=... CF_DOMAIN=mail.example.com \
  CF_SOURCE_IP=<VPS_IP> CF_INBOUND_MX=mx.your-inbound.example CF_EHLO=mta.mail.example.com \
  HETZNER_SERVER_ID=... HETZNER_TOKEN=... \
  bash deploy-postline-os.sh
```

### Configure DNS + MTA
1. Sign in to console (`/#setup`) or use CLI/API.
2. Run safe bootstrap (UI Setup form or `POST /v1/bootstrap/cloudflare` with `confirm=true`). This can set A/MX/SPF/DKIM/DMARC and optional Hetzner PTR.
3. Copy/run the generated Postfix/OpenDKIM bootstrap script on the VPS (root/SSH) and install the generated DKIM key at the configured path.
4. Confirm outside-POSTLINE requirements:
   - PTR/rDNS for your VPS IP -> your HELO host
   - FCrDNS (forward/reverse match)
   - SPF/DKIM/DMARC aligned to your sending domain
   - Postfix/OpenDKIM running, TLS/certs valid, port 25 reachable
5. Set production env in `/etc/postline-os/postline-os.env` and restart service:

```env
SAAS_PUBLIC_ORIGIN=https://...
SAAS_DB_PATH=/var/lib/postline-os/saas.sqlite3
SAAS_AI_PROVIDER=local
SAAS_DELIVERY_TRANSPORT=direct
SAAS_LIVE_SENDING=false  # set true only after DNS/PTR/port25/MTA are verified
SAAS_LIVE_DOMAINS=mail.example.com
SAAS_DIRECT_EHLO=mta.mail.example.com
SAAS_DIRECT_SOURCE_IP=<VPS_PUBLIC_IP>
SAAS_DIRECT_SENDER=no-reply@mail.example.com
SAAS_DIRECT_DKIM_SELECTOR=postline
SAAS_DIRECT_DKIM_KEY_FILE=/var/lib/postline-os/dkim/<domain>/postline.pem
SAAS_DIRECT_RECIPIENTS=
```

### Enable live (explicit)
- Verify domain in POSTLINE OS and confirm setup status shows no blockers.
- Run preflight/sandbox tests (console/CLI, AI preflight, workflows).
- Only after PTR/FCrDNS/port25/MTA/DKIM/SPF/DMARC are confirmed: set `SAAS_LIVE_SENDING=true`, restart `postline-os.service`.
- Start with small, consented/transactional sends to verified recipients; monitor events/webhooks/timeline/audit.

### Production hardening
- HTTPS + firewall (expose only 80/443; keep 8000 internal), trusted reverse-proxy headers configured correctly.
- Secure secrets/env file permissions; rotate API keys; strong admin credentials.
- Backups for SQLite + DKIM keys + env; monitoring/alerts (service health, disk, queue/send failures).
- Keep `SAAS_AI_PROVIDER=local` unless you intentionally configure remote AI (HTTPS + key + model + limits).
- Use Stripe/billing config only if charging users (`SAAS_STRIPE_*`).

---

## 3) Best VPS providers (practical shortlist)

“Best” depends on your use case. For **POSTLINE OS / real email delivery**, the key requirements are: **outbound TCP/25 allowed (or a clear policy), PTR/rDNS control, static IP, root access, Ubuntu/Debian, stable network, and good abuse handling**.

| Provider | Why it’s strong | Email/POSTLINE notes |
|---|---|---|
| **Hetzner** (DE/FI/US/SG) | Excellent price/performance, reliable, good API | Good fit; PTR controllable via API (POSTLINE OS already supports Hetzner PTR). Confirm port-25 policy for your account/region and keep usage legitimate. |
| **OVHcloud** | Large global infra, solid dedicated/VPS range, DDoS protection | Generally workable for mail infra; verify port-25/rDNS rules per product/region before committing. |
| **Vultr** | Simple VPS, many locations, fast provisioning | Popular for self-hosted apps; **confirm port 25 status for the account** (policies can vary/restrict). |
| **DigitalOcean** | Very easy UX, good docs, stable | Great for app hosting; **outbound port 25 is commonly restricted on new accounts**—check before choosing for direct mail. |
| **Linode (Akamai)** | Stable, developer-friendly, good network | Solid general VPS; verify current SMTP/port-25 policy for new accounts. |
| **Scaleway** | Good EU option, flexible products | Check port-25/rDNS specifics per instance type. |
| **AWS (EC2/Lightsail)** / **Google Cloud** / **Azure** | Enterprise-grade, global, integrations | Powerful but often **port 25 blocked/restricted by default**; may require request/approval. Better when using approved relay architecture or when you have approval. |
| **Netcup / Contabo / BuyVM / RamNode** | Budget/niche options | Can be cost-effective; evaluate carefully (IP reputation, support, mail policy, abuse history). |

**For POSTLINE OS specifically:** Hetzner/OVH-style VPSs with controllable PTR + open port 25 are usually the smoothest path. Avoid any provider that won’t give PTR or blocks 25 unless you intentionally use an approved relay.

---

## 4) How to manually find the best VPS (reliable method)

### 1. Define requirements
- Purpose: POSTLINE OS live delivery (needs TCP/25) or app-only.
- Region (near recipients/users), CPU/RAM/disk, budget/month.
- Must-haves: static IPv4, root SSH, Ubuntu 24.04/Debian 12+, snapshots/backups, API.
- Mail must-haves: **outbound/inbound 25**, **PTR/rDNS self-service/API**, no forced shared mail IP, clean IP reputation.

### 2. Build a candidate list (manual sources)
- Provider docs/pricing pages (search: `"<provider> VPS SMTP port 25"`, `"<provider> rDNS PTR"`).
- Pre-sales/support chat: ask “Is outbound TCP/25 open on this VPS? Can I set reverse DNS/PTR for my IP? Any restrictions?”
- Independent communities (read recent threads): LowEndTalk, Reddit r/selfhosted/r/webhosting, Hacker News, provider status pages.
- Network/quality checks: PeeringDB, AS info, looking glass, uptime/status history.
- Reputation checks for IP ranges/ASNs: Spamhaus/SBL lookups, Talos, abuse reports.

### 3. Verify before committing (hands-on test)
- Buy the smallest monthly instance (no long contract).
- **Port 25 test (from VPS):**
  ```bash
  # legit connectivity check
  nc -vz -w5 gmail-smtp-in.l.google.com 25
  nc -vz -w5 aspmx.l.google.com 25
  ```
- **PTR/rDNS test:** set PTR in panel/API, then confirm:
  ```bash
  dig -x <VPS_IP> +short
  dig +short <your-ehlo-host>
  ```
  Forward and reverse should match (FCrDNS).
- **Basic server checks:** CPU steal, disk I/O, network latency/loss, reboot speed, support response time.
- **IP cleanliness:** check the assigned IP against blocklists before sending anything.
- **Mail stack test (POSTLINE OS):** run deploy, bootstrap DNS/DKIM, run VPS bootstrap script, preflight, send only consented/verified test mail.

### 4. Score providers (simple rubric)
Rate 1–5: port25/PTR (must-pass), reliability/uptime, network, support, price, panel/API, IP reputation, backup/restore. **Disqualify any provider that fails port 25 or PTR for a mail node.**

### Red flags (avoid for live mail)
- Port 25 blocked with no exception.
- No PTR/rDNS control.
- Dirty/recycled IP ranges with poor reputation.
- Opaque abuse policy or slow support on false positives.
- “Unlimited” cheap offers with weak network/overselling (fine for labs, risky for production).
- Requires shady “bypass” tactics (don’t do it; harms deliverability and violates policies).

---

## 5) Best services for this project (recommended stack)

Pick services that keep identity, consent, and deliverability **legitimate**. Use only what you need.

| Layer | Recommended services | Why / how POSTLINE OS uses it |
|---|---|---|
| DNS / zone control | **Cloudflare** (best current fit), Route 53, Gandi DNS | POSTLINE OS has safe Cloudflare bootstrap (`/v1/bootstrap/cloudflare`) for A/MX/SPF/DKIM/DMARC + ownership TXT. |
| VPS / compute | **Hetzner**, OVHcloud, Vultr (evaluate per checklist) | Runs POSTLINE OS + Postfix/OpenDKIM. Hetzner PTR is already supported by POSTLINE OS bootstrap. |
| MTA (self-hosted) | **Postfix** + **OpenDKIM** | Matches deploy/bootstrap flow; you control queue/TLS/policies. |
| Reverse proxy / HTTPS | **Caddy** (simple automatic TLS) or **Nginx + Certbot** | Put POSTLINE OS behind HTTPS; expose 80/443 only; keep app on internal port 8000. |
| TLS certs | **Let’s Encrypt** | Free, automated certs for console/API origin. |
| Transactional relay (only if port 25 blocked / approved architecture) | **Amazon SES**, **Mailgun**, **Postmark**, **SMTP2GO** | Use an approved relay with proper identity/verification. Do not use relays to bypass abuse rules. (Transport support depends on your configured POSTLINE OS transport.) |
| Billing (optional) | **Stripe** | Already integrated when `SAAS_STRIPE_*` is configured. |
| Monitoring / uptime | **Uptime Kuma**, Prometheus + Grafana, Netdata, Healthchecks.io | Watch `/v1/health`, service status, disk, CPU, queue, bounce/failure rates. |
| Logs / alerting | journald + Grafana Loki (optional), Sentry (optional app errors) | Centralize diagnostics; alert on failures. |
| Backups | **restic** / Borg to Backblaze B2, S3-compatible storage, or rsync.net | Backup SQLite DB, DKIM keys, `/etc/postline-os/postline-os.env`, and MTA config. |
| DNS/Mail diagnostics | MXToolbox, dig/nslookup, mail-tester, Google Postmaster Tools | Verify SPF/DKIM/DMARC/FCrDNS and monitor reputation (for legitimate mail). |
| IP reputation / blocklist checks | Spamhaus lookup, Talos Intelligence, Abusix | Check IP before go-live; investigate issues quickly. |
| Domain registrar | Cloudflare Registrar, Porkbun, Namecheap, Gandi | Use a reputable registrar with DNSSEC/control you need. |
| Security baseline | UFW/nftables, Fail2ban, SSH keys, unattended-upgrades | Minimize exposed surface; protect admin access. |

### Minimal recommended production stack (POSTLINE OS)
- **Hetzner VPS** (Ubuntu 24.04, static IP, PTR via API)
- **Cloudflare DNS** (bootstrap supported)
- **POSTLINE OS + Postfix + OpenDKIM** (deploy script)
- **Caddy** HTTPS reverse proxy
- **UFW + Fail2ban + SSH keys**
- **restic** backups (DB + DKIM + env)
- **Uptime Kuma** + basic host metrics

---

## 6) Manual go-live checklist

- [ ] VPS: static IP + Ubuntu 24.04/Debian 12/13 + root SSH.
- [ ] Confirm TCP/25 open.
- [ ] `deploy-postline-os.sh` installed successfully.
- [ ] Console reachable over HTTPS (`SAAS_PUBLIC_ORIGIN` correct).
- [ ] Cloudflare/DNS bootstrap completed (or records created manually).
- [ ] DKIM key installed; Postfix/OpenDKIM bootstrap script run.
- [ ] PTR set to EHLO host; FCrDNS matches.
- [ ] SPF/DKIM/DMARC valid.
- [ ] Domain verified in POSTLINE OS.
- [ ] Sandbox test passes.
- [ ] Preflight passes; setup status has no blockers.
- [ ] `SAAS_LIVE_SENDING=true` set explicitly only after checks.
- [ ] Small consented/transactional live test sent and observed in timeline/audit/events.

*Provider policies/pricing change often—always verify port-25/PTR and IP reputation at purchase time (the manual test above is the source of truth).*
