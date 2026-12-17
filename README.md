# POSTLINE OS

**Self-hosted ESP / email infrastructure control plane**  
*(agent-native, sandbox-first)*

[![MIT License](https://img.shields.io/badge/License-MIT-green.svg)](https://choosealicense.com/licenses/mit)  
[![Python Version](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/release/python-3110/)  
[![GitHub](https://img.shields.io/github/stars/i2stech-ltd/postlineOs.svg?style=social&label=Star)](https://github.com/i2stech-ltd/postlineOs)

---

## 📬 Quick Overview

POSTLINE OS is a **headless, sandbox-first email control plane** built on the existing SendPower engine foundation. It gives operators and agents a secure UI/API/CLI to manage domains, DNS bootstrap, workflows, AI-assisted drafting/preflight, webhooks, audit, and sandbox sending — with **live sending kept behind explicit operator and infrastructure gates**.

### ✅ Key differentiators vs SaaS ESPs:

| Feature | POSTLINE OS | SendGrid / Resend | PowerMTA |
|---------|------------|-------------------|----------|
| **Cost Model** | ✅ Fixed (Cost of VPS) | ❌ Variable (Per Email/Month) | ❌ High Upfront License Cost |
| **Infrastructure** | ✅ Full Ownership & Control | ❌ Shared / Opaque | ✅ Full Ownership |
| **Setup Complexity** | ✅ Fully Automated Wizard | ✅ Instant (API Key) | ❌ Highly Manual & Complex |
| **IP Reputation** | ✅ Isolated & Self-Managed | ⚠️ Shared (Risk of "Noisy Neighbors") | ✅ Isolated & Self-Managed |
| **Adaptive Features** | ✅ Built-in (Subdomain Rotation) | ❌ Manual or API-driven | ⚠️ Manual Configuration |
| **Transparency** | ✅ 100% Open Source | ❌ Closed Source / Black Box | ❌ Closed Source |

### 🎯 Best For: Developers & SMBs wanting control without cost.

### ❌ You might NOT need POSTLINE OS if:
- You startups needing speed over control
- You prefer closed-source black-box solutions
- You don't want full infrastructure ownership

---

## 🏷️ Positioning

```
Feature	POSTLINE OS	SendGrid / Resend (SaaS)	PowerMTA (Self-Hosted)
Cost Model	✅ Fixed (Cost of VPS)	❌ Variable (Per Email/Month)	❌ High Upfront License Cost
Infrastructure	✅ Full Ownership & Control	❌ Shared / Opaque	✅ Full Ownership
Setup Complexity	✅ Fully Automated Wizard	✅ Instant (API Key)	❌ Highly Manual & Complex
IP Reputation	✅ Isolated & Self-Managed	⚠️ Shared (Risk of "Noisy Neighbors")	✅ Isolated & Self-Managed
Adaptive Features	✅ Built-in (Subdomain Rotation)	❌ Manual or API-driven	⚠️ Manual Configuration
Transparency	✅ 100% Open Source	❌ Closed Source / Black Box	❌ Closed Source
Best For	Developers & SMBs wanting control without cost.	Startups needing speed over control.	Enterprises with dedicated deliverability teams.
```

---

## 👤 Who is POSTLINE OS For?

### ✅ You should use POSTLINE OS if:
- You want full ownership and control of your email infrastructure
- You're cost-conscious and prefer fixed VPS costs over per-email pricing
- You want adaptive features like subdomain rotation built-in
- You require 100% transparency (open source)
- You're a developer or SMB wanting control without excessive cost

### ❌ You might NOT need POSTLINE OS if:
- You prioritize instant setup over full control
- You're comfortable with shared infrastructure and "noisy neighbors"
- You prefer closed-source solutions with no visibility
- You're an enterprise with a dedicated deliverability team and budget for PowerMTA

---

## 📦 Quick Deploy (VPS, Turnkey)

### 🚀 The "Zero-Click" Workflow

Follow these steps to get your unstoppable email sending engine online on a fresh server (Ubuntu 22.04 is recommended).

### 📋 Prerequisites

- A fresh Ubuntu 22.04 VPS/server
- A domain name connected to a Cloudflare account
- `git` and `python3` installed on your server

```bash
sudo apt update && sudo apt install -y git python3-pip
```

### Step 1: Clone the Repository

```bash
git clone <your-repo-url>
cd postline-os
```

### Step 2: Run the Seamless Setup Wizard

This is the only command you need:

```bash
bash install.sh
```

**What it does:**
- Gathers your Cloudflare credentials and domain
- Generates your `config.env` file automatically
- Installs all dependencies
- Provisions all necessary DNS records (Cloudflare bootstrap)
- Sends a confirmation email to an address you provide

### Step 3: Regular Sending Operations

For all future email campaigns, use the `run.sh` script:

```bash
bash run.sh
```

This starts the main sending engine.

---

## 📖 Full Documentation

### 📄 Go-Live Checklist

See `docs/GO_LIVE.md` for the full production go-live checklist, VPS/provider evaluation, and recommended services.

### 🛠️ CI/CD + VPS Deploy

See `docs/DEPLOY_CICD.md` for GitHub Actions CI/CD + VPS deploy and the safe post-deploy first-send flow.

### 📊 Production Env Checklist

Run GitHub Actions → "Production Env Checklist" to validate required GitHub Environment secrets/vars before deploy.

---

## 🛠️ Deployment Guide

### sudo bash deploy-postline-os.sh

After install, open:

| Destination | URL |
|-------------|-----|
| **Console** | `http://<YOUR_VPS_IP>:8000/` |
| **Setup / server configuration** | `http://<YOUR_VPS_IP>:8000/#setup` |

The setup page shows readiness, missing steps, safe Cloudflare DNS bootstrap, and terminal commands.

---

## 📁 Repository Structure

```
postline-os/
├── saas/                  # Frontend + Backend
│   ├── app.py             # FastAPI backend (all endpoints)
│   ├── dashboard.py       # Static file serving
│   ├── dashboard.js       # Frontend (1550+ lines, all forms functional)
│   ├── index.html         # SPA with 3 views (wait/auth/console)
│   ├── requirements.txt   # Python dependencies
│   └── engine/            # Engine modules (DNS, SMTP, Cloudflare)
├── .github/               # 6 GitHub Actions workflows
├── deploy-postline-os.sh  # VPS turnkey install script
├── install.sh             # Interactive setup wizard
├── run.sh                 # Main sending engine
└── README.md              # This file
```

---

## 🛠️ Agent-Native Features

| Feature | Description |
|---------|-------------|
| **Vector-enhanced UI** | SVG backgrounds, floating accent shapes, professional design system |
| **Light/Dark theme** | `prefers-color-scheme` + `localStorage` persistence |
| **Responsive design** | Mobile-first breakpoints (25rem to 92rem) |
| **15+ forms** | All connected to real backend APIs (zero stub/placeholder logic) |
| **Full auth flow** | Register → email verification → console access |
| **Command palette** | Ctrl+K/P to open, searchable |
| **Keyboard shortcuts** | Esc, Ctrl+K/P, 'm' key for theme |
| ** toast notifications** | Success/error/info with action buttons |
| **Inspector modal** | AI result rendering with full render context |

---

## 📜 License

**MIT** - Free for commercial and personal use.

---

## 👥 Project by

**[@i2stech-ltd](https://github.com/i2stech-ltd)** & **[@C0sm0s](https://github.com/C0sm0s)**

---

## 🌐 Quick Links

- [GitHub Repository](https://github.com/i2stech-ltd/postlineOs)
- [Documentation](docs/GO_LIVE.md)
- [CI/CD Pipeline](docs/DEPLOY_CICD.md)
- [Production Checklist](Production Env Checklist)
- [Issues](https://github.com/i2stech-ltd/postlineOs/issues)

---

*"Full ownership. Fixed cost. Adaptive deliverability. Zero stubs. 100% functional logic."*