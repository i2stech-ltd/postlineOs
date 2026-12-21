
<div align="center">

```
███████╗███████╗███╗   ██╗██████╗ ██████╗  ██████╗ ██╗    ██╗███████╗██████╗ 
██╔════╝██╔════╝████╗  ██║██╔══██╗██╔══██╗██╔═══██╗██║    ██║██╔════╝██╔══██╗
███████╗█████╗  ██╔██╗ ██║██║  ██║██████╔╝██║   ██║██║ █╗ ██║█████╗  ██████╔╝
╚════██║██╔══╝  ██║╚██╗██║██║  ██║██╔══██╗██║   ██║██║███╗██║██╔══╝  ██╔══██╗
███████║███████╗██║ ╚████║██████╔╝██║  ██║╚██████╔╝╚███╔███╔╝███████╗██║  ██║
╚══════╝╚══════╝╚═╝  ╚═══╝╚═════╝ ╚═╝  ╚═╝ ╚═════╝  ╚══╝╚══╝ ╚══════╝╚═╝  ╚═╝
```

### The Adaptive Deliverability Engine: The Unfair Advantage for Your Inbox

**A project by [@i2stech-ltd](https://github.com/i2stech-ltd) & [@C0sm0s](https://github.com/C0sm0s)**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python Version](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![Contributions Welcome](https://img.shields.io/badge/contributions-welcome-brightgreen.svg?style=flat)](https://github.com/i2stech-ltd/postline/issues)

</div>

---

**POSTLINE OS** is not just a mail server. It is a sophisticated, self-configuring, and fully automated email sending system designed to achieve one goal: **guaranteeing your message hits the inbox.**

It combines a rock-solid, authenticated sending foundation with an adaptive layer, making it a powerful and accessible deliverability solution for developers, marketers, and businesses who demand full control over their email infrastructure.

## Market Landscape: POSTLINE OS vs. The World

| Feature                | **POSTLINE OS**                                       | **SendGrid / Resend (SaaS)**                        | **PowerMTA (Self-Hosted)**                            |
| ---------------------- | --------------------------------------------------- | --------------------------------------------------- | ----------------------------------------------------- |
| **Cost Model**         | ✅ **Fixed (Cost of VPS)**                          | ❌ **Variable (Per Email/Month)**                   | ❌ **High Upfront License Cost**                        |
| **Infrastructure**     | ✅ **Full Ownership & Control**                     | ❌ **Shared / Opaque**                              | ✅ **Full Ownership**                                   |
| **Setup Complexity**   | ✅ **Fully Automated Wizard**                       | ✅ **Instant (API Key)**                            | ❌ **Highly Manual & Complex**                          |
| **IP Reputation**      | ✅ **Isolated & Self-Managed**                      | ⚠️ **Shared (Risk of "Noisy Neighbors")**           | ✅ **Isolated & Self-Managed**                          |
| **Adaptive Features**  | ✅ **Built-in (Subdomain Rotation)**                | ❌ **Manual or API-driven**                         | ⚠️ **Manual Configuration**                            |
| **Transparency**       | ✅ **100% Open Source**                             | ❌ **Closed Source / Black Box**                    | ❌ **Closed Source**                                    |
| **Best For**           | **Developers & SMBs wanting control without cost.** | **Startups needing speed over control.**            | **Enterprises with dedicated deliverability teams.**  |

---

## Who is POSTLINE OS for?

<details>
<summary><strong>✅ You should use POSTLINE OS if:</strong></summary>

- You are a developer, marketer, or small business that wants to send a high volume of emails without paying per-email fees.
- You want full control and transparency over your sending infrastructure.
- You value the ability to build and manage your own sender reputation.
- You are comfortable with the basics of running a VPS.
</details>

<details>
<summary><strong>❌ You might NOT need POSTLINE OS if:</strong></summary>

- You send a very low volume of emails (a few hundred a month).
- You have zero technical expertise and are not willing to manage a VPS.
- You require a massive, globally distributed infrastructure from day one.
</in_details>

---

## Deployment Guide: The "Zero-Click" Workflow

Follow these simple steps to get your unstoppable email sending engine online on a fresh server (Ubuntu 22.04 is recommended).

### Prerequisites

1.  A fresh Ubuntu 22.04 VPS/server.
2.  A domain name connected to a Cloudflare account.
3.  `git` and `python3` installed on your server (`sudo apt update && sudo apt install -y git python3-pip`).

### Step 1: Clone the Repository

Log into your server and run the following command:

```bash
git clone https://github.com/i2stech-ltd/postline.git
cd postline
```

### Step 2: Run the Seamless Setup Wizard

This is the **only** command you need to run to get your system online. It will launch an interactive wizard that:

1.  Gathers your Cloudflare credentials and domain.
2.  Generates your `config.env` file automatically.
3.  Installs all dependencies.
4.  Provisions all necessary DNS records.
5.  Sends a confirmation email to an address you provide.

```bash
bash install.sh
```

Upon completion, your system is live and ready.

### Step 3: Regular Sending Operations

For all future email campaigns, simply use the `run.sh` script. This will start the main sending engine.

```bash
bash run.sh
```