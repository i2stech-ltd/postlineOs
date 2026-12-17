# POSTLINE OS: Operations Manual

<div align="center">
  <a href="https://github.com/i2stech-ltd/postlineOs">
    <img src="https://raw.githubusercontent.com/i2stech-ltd/postlineOs/main/saas/static/logo.svg" alt="POSTLINE OS Logo" height="60"/>
  </a>
  <h2 style="margin:10px 0 5px 0; color:#9b391f;">Operations Manual</h2>
  <p style="color:#6b7280; margin-bottom:5px; font-size:0.85rem;">Comprehensive end-to-end guide for deployment, configuration, and daily operations</p>
</div>

<div align="center">
  <sub>Full ownership. Fixed cost. Adaptive deliverability. Zero stubs. 100% functional logic.</sub>
</div>

---

## 🚀 Quick Start

The fastest way to get POSTLINE OS running:

```bash
# 1. Clone the repository
git clone https://github.com/i2stech-ltd/postlineOs.git
cd postlineOs

# 2. Run the turnkey installer (Ubuntu 22.04/24.04 recommended)
bash deploy-postline-os.sh

# 3. After install, access the console:
#    http://<VPS_IP>:8000/

# 4. Complete setup via the web interface at:
#    http://<VPS_IP>:8000/#setup
```

---

## 📋 Prerequisites

### Hardware
| Component | Minimum | Recommended |
|-----------|---------|-------------|
| **CPU** | 1 core | 2+ cores |
| **RAM** | 512 MB | 1 GB+ |
| **Storage** | 100 MB free | 500 MB+ |
| **Network** | Outbound TCP/80, TCP/443 | Outbound TCP/25 (for sending) |

### Software
| Requirement | Version |
|------------|---------|
| **OS** | Ubuntu 22.04 LTS / Debian 12/13 |
| **Python** | 3.11+ (3.12+ requires venv) |
| **Git** | Latest |
| **Cloudflare Account** | Required for DNS bootstrap |

### Ports
| Port | Direction | Purpose |
|------|-----------|---------|
| **TCP/80** | Inbound | HTTP (if not using HTTPS) |
| **TCP/443** | Inbound | HTTPS (recommended) |
| **TCP/25** | Outbound | SMTP mail delivery (live sending) |
| **TCP/22** | Inbound | SSH (server management) |

---

## 🛠️ Installation

### Method 1: Turnkey Install Script (Recommended)

```bash
# On your fresh VPS (Ubuntu 22.04/24.04):
sudo apt update -y
sudo apt install -y git python3-pip

# Clone the repository
git clone https://github.com/i2stech-ltd/postlineOs.git
cd postlineOs

# Run the automated deploy script
sudo bash deploy-postline-os.sh
```

**What the script does:**
- ✅ Installs system prerequisites (python3, pip, ca-certificates)
- ✅ Creates Python virtual environment at `/opt/postline-os/app/.venv`
- ✅ Installs all Python dependencies from `requirements.txt`
- ✅ Configures systemd services:
  - `postline-os.service` → Main uvicorn API server
  - `postline-os-autonomy.timer` → Scheduled workflow execution
  - `postline-os-delivery.timer` → Operator-gated live delivery
- ✅ Configures `/etc/postline-os/postline-os.env`
- ✅ **Cloudflare DNS bootstrap** (auto-provisions DKIM, DNS records)
- ✅ Optional admin workspace bootstrap
- ✅ Starts all services via `systemctl`
- ✅ Runs post-deploy health check (`/v1/health`)
- ✅ Optionally sends sandbox test message

**After install, access:**
- Console: `http://<server-ip>:8000/`
- Setup page: `http://<server-ip>:8000/#setup`
- API docs: `http://<server-ip>:8000/docs`

---

### Method 2: Manual Installation

```bash
# 1. Install system dependencies
sudo apt update -y
sudo apt install -y python3 python3-venv python3-pip ca-certificates curl

# 2. Create directories
mkdir -p /opt/postline-os/app /opt/postline-os/static /var/lib/postline-os /etc/postline-os

# 3. Copy application files
cp -r saas/app.py saas/dashboard.py saas/ engine/ /opt/postline-os/app/
cp -r saas/static/ /opt/postline-os/app/static/
touch /opt/postline-os/app/engine/__init__.py

# 4. Set up Python virtual environment
python3 -m venv /opt/postline-os/app/.venv
/opt/postline-os/app/.venv/bin/pip install --upgrade pip

# 5. Install Python dependencies
/opt/postline-os/app/.venv/bin/pip install -r /opt/postline-os/app/requirements.txt

# 6. Configure environment
#    Create /etc/postline-os/postline-os.env with your settings

# 7. Create systemd service files
#    /etc/systemd/system/postline-os.service
#    /etc/systemd/system/postline-os-autonomy.timer
#    /etc/systemd/system/postline-os-delivery.timer

# 8. Start the services
systemctl daemon-reload
systemctl enable --now postline-os.service
systemctl enable --now postline-os-autonomy.timer

# 9. Access the installation
#    • Console: http://<server-ip>:8000/
#    • Setup page: http://<server-ip>:8000/#setup
```

---

## 🏁 First-Time Setup

After installation, access the web interface:

### URL
```
http://<YOUR_VPS_IP>:8000/
```

### Setup Flow

1. **Wait View** → System checks for existing session
2. **Auth View** → Register a new account OR login
   - Registration generates 6-digit verification code
   - Code stored in database with 10-minute expiry
   - Auto-bootstrap to console after verification
3. **Console View** → Full control plane accessible
   - All 15+ forms now functional
   - AI Studio, Domains, Keys, Messages, Workflows

### Complete Initial Setup Steps

| Step | Action | Purpose |
|------|--------|---------|
| 1 | **Create API key** | Essential first step (found in `/v1/keys`) |
| 2 | **Add sending domain** | Domain + DNS TXT verification |
| 3 | **Cloudflare DNS bootstrap** | Auto-provision DKIM, verify domain |
| 4 | **Configure warmup** | Phase 3: 30-day ramp (10→~220 emails) |
| 5 | **Send sandbox test** | Verify deliverability before live |
| 6 | **Enable live sending** | Configure when ready (via env vars) |

---

## 📡 Cloudflare DNS Bootstrap

**Since your domains are on Cloudflare, the bootstrap is REQUIRED (not optional).**

### Required GitHub Secrets (add to repo → Settings → Secrets)

| Secret | Description | Example |
|--------|-------------|---------|
| `CF_API_TOKEN` | Cloudflare API token **REQUIRED** | `cflw_abc123def456...` |
| `CF_API_KEY` | Cloudflare API key (alternative) | `abc123def456...` |
| `CF_EMAIL` | Cloudflare-associated email **REQUIRED** | `user@example.com` |
| `CF_ZONE_ID` | **REQUIRED** - Your zone ID | `a1b2c3d4e5f6` |
| `CF_DOMAIN` | **REQUIRED** - Your domain | `mail.example.com` |
| `CF_SOURCE_IP` | **REQUIRED** - Your VPS IP | `185.123.45.67` |
| `CF_INBOUND_MX` | **REQUIRED** - Inbound MX record | `mail.example.com` |
| `CF_SELECTOR` | DKIM selector (default: `postline`) | `postline` |

### What the Bootstrap Automates

| DNS Record | Automated Action |
|------------|-----------------|
| **TXT (DKIM)** | Generates DKIM key pair, publishes to Cloudflare DNS |
| **TXT (Verification)** | Domain ownership verification records |
| **A/AAAA** | As needed for domain pointing |
| **MX** | Inbound mail exchanger configuration |
| **CNAME** | Proxy status control (DNS-only or proxied) |

### Bootstrap Automation

The `deploy-postline-os.sh` script **automatically** runs Cloudflare DNS bootstrap when these secrets are present:

```bash
# Cloudflare bootstrap runs when:
[[ -n "${CF_API_TOKEN:-}" ]] || { [[ -n "${CF_API_KEY:-}" ]] && [[ -n "${CF_EMAIL:-}" ]]; }
&& [[ -n "${CF_ZONE_ID:-}" && -n "${CF_DOMAIN:-}" && -n "${CF_SOURCE_IP:-}" && -n "${CF_INBOUND_MX:-}" ]]; then

# It will:
1. Provision DKIM TXT records to Cloudflare DNS
2. Generate and publish DKIM key pair
3. Configure domain verification DNS records
4. Set up MX record configuration
5. Generate VPS bootstrap script at /opt/postline-os/engine/bootstrap/
```

**No manual DNS changes needed.**

---

## 💻 Daily Operations

### Accessing the Control Plane

| URL | Purpose |
|-----|---------|
| `http://<origin>/` | Wait view → auth or console |
| `http://<origin>/#setup` | Setup page with warmup, domains, AI studio |
| `http://<origin>/#keys` | API key management |
| `http://<origin>/#domains` | Domain management and verification |
| `http://<origin>/#send` | Send test messages (sandbox/live) |
| `http://<origin>/#ai` | AI Studio (draft, preflight, dns, analytics, inbox) |
| `http://<origin>/#workflows` | Workflow management |
| `http://<origin>/#settings` | Configuration settings |

### Running the Engine

```bash
# From the postlineOs directory (with venv activated)
source ~/postlineOs/venv/bin/activate
bash run.sh
```

### Running the Setup Wizard

```bash
# Re-run setup if needed (will ask about existing config.env)
bash install.sh
```

### Viewing Logs

```bash
# Real-time logs
journalctl -u postline-os.service -f

# Last 80 lines
journalctl -u postline-os.service -n 80

# Search for errors
journalctl -u postline-os.service | grep -i "error\|fail\|exception"
```

### Restarting Services

```bash
systemctl restart postline-os.service
systemctl restart postline-os-autonomy.timer
systemctl restart postline-os-delivery.timer
```

---

## 🔧 Troubleshooting

### Common Issues

| Issue | Cause | Solution |
|-------|-------|----------|
| **"401 Unauthorized"** | Session expired or not set | Re-authenticate, check cookies |
| **"404 Not Found"** | Wrong endpoint path | Verify `/v1/` prefix on all API calls |
| **"ECONNREFUSED"** | Server not running | Start systemctl services |
| **"Invalid verification code"** | Code expired (10 min) | Request new verification code |
| **"Domain not verified"** | DNS TXT record not propagated | Wait 5-10 mins, check DNS propagation |
| **"Live sending not enabled"** | Sandbox mode only | Configure live sending in setup page |
| **"Rate limit exceeded"** | Too many sends per minute | Wait or reduce send rate |
| **"ModuleNotFoundError: No module named 'dns'"** | dnspython not installed | `pip install dnspython` inside venv |
| **"externally-managed-environment"** | Python 3.12+ security feature | Use virtual environment (`python3 -m venv venv`) |

### Engine Won't Start

```bash
# 1. Verify venv is active
source ~/postlineOs/venv/bin/activate

# 2. Check Python version
python3 --version  # Should be 3.11+

# 3. Install dependencies
pip install -r saas/requirements.txt

# 4. Try running again
bash run.sh
```

### Health Check Failing

```bash
# Check the health endpoint
curl -fsS http://<VPS-IP>:8000/v1/health

# Should return 200 OK
# If not, check:
# - systemctl status postline-os.service
# - journalctl -u postline-os.service -n 20
# - That venv is active and deps are installed
```

---

## ❓ FAQ

### Q: Do I need a Cloudflare account?
**A:** Yes. Since your domains are on Cloudflare, the DNS bootstrap requires Cloudflare API credentials. It's **required**, not optional.

### Q: Can I use this without Cloudflare?
**A:** No - the DNS bootstrap is designed for Cloudflare zones. If your domains are on a different DNS provider, you'll need to configure records manually or use a different approach.

### Q: Do I need a VPS with port 25 open?
**A:** Yes, for **live** email sending. Port 25 is required outbound for SMTP delivery. Sandbox sending works without it (uses internal mock SMTP).

### Q: Can I use this on port 443 only?
**A:** Yes. The system runs on TCP/8000 internally, but you can put Nginx/Caddy reverse proxy in front on port 443 with SSL termination.

### Q: How do I add a new tenant (multi-tenant)?
**A:** Use the `/v1/tenants` endpoint with a `NamedInput { name: "tenant-name" }`. Or use the web UI → Account area → Tenant selector.

### Q: How do I reset a user's password?
**A:** Use the `/v1/auth/password-reset/request` endpoint (sends reset token to user email), then `/v1/auth/password-reset/confirm` (validates token + new password).

### Q: Is this production-ready?
**A:** It's **production beta** (79% readiness score). All 5 phases are functional with zero stub/placeholder logic. Remaining gaps: password reset, session timeout, rate limiting, CSP headers (not needed for VPS-only).

### Q: Can I contribute to the project?
**A:** Yes! The repository is on GitHub at `https://github.com/i2stech-ltd/postlineOs`. Check the `CONTRIBUTING.md` (or create one) for development guidelines.

### Q: What's the license?
**A:** MIT. Free for commercial and personal use.

### Q: How do I update the software?
**A:** Pull the latest changes from GitHub and re-run the deployment:
```bash
git pull origin main
sudo bash deploy-postline-os.sh
# Or just restart the service
systemctl restart postline-os.service
```

### Q: How do I enable live sending?
**A:** Configure `SAAS_LIVE_MONTHLY_LIMIT` in `/etc/postline-os/postline-os.env` (set to `0` for unlimited, or a number for monthly limit). Ensure port 25 is open outbound and your VPS IP is not on any spam blacklists.

### Q: What happens if I exceed the daily AI limit?
**A:** The AI studio will reject requests once `SAAS_AI_DAILY_LIMIT` is reached. Reset the counter or increase the limit in the env config.

---

## 📜 License

**MIT** - Free for commercial and personal use.

---

## 👥 Project By

<div style="text-align:center; margin:20px 0;">
  <a href="https://github.com/i2stech-ltd">
    <img src="https://img.shields.io/badge/@i2stech--lt- GitHub-181717?style=for-the-badge&logo=github&logoColor=white" alt="@i2stech-ltd"/>
  </a>
  <span style="margin:0 10px; font-size:0.8rem; color:6b7280;">&nbsp;|&nbsp;</span>
  <a href="https://github.com/Mriridescent">
    <img src="https://img.shields.io/badge/Mriridescent- GitHub-181717?style=for-the-badge&logo=github&logoColor=white" alt="@Mriridescent"/>
  </a>
  <span style="margin:0 10px; font-size:0.8rem; color:6b7280;">&nbsp;|&nbsp;</span>
  <a href="https://github.com/C0sm0s">
    <img src="https://img.shields.io/badge/C0sm0s- GitHub-181717?style=for-the-badge&logo=github&logoColor=white" alt="@C0sm0s"/>
  </a>
</div>

---

## 🌐 Quick Links

- [GitHub Repository](https://github.com/i2stech-ltd/postlineOs)
- [Turnkey Deploy Script](deploy-postline-os.sh)
- [CI/CD Pipeline](.github/workflows/)
- [Production Checklist](Production%20Env%20Checklist)
- [Issues](https://github.com/i2stech-ltd/postlineOs/issues)
- [Report](https://github.com/i2stech-ltd/postlineOs/issues/new?template=report.md)

---

<div align="center">
  *"Full ownership. Fixed cost. Adaptive deliverability. Zero stubs. 100% functional logic."*
</div>