# PostLine OS Deployment Manual

This manual provides the definitive step-by-step workflow for deploying the PostLine OS platform on a fresh server.

## The "Zero-Click" Workflow

Follow these simple steps to get your unstoppable email sending engine online on a fresh server (Ubuntu 22.04 is recommended).

### Prerequisites

1.  A fresh Ubuntu 22.04 VPS/server.
2.  A domain name connected to a Cloudflare account.
3.  `git` and `python3` installed on your server (`sudo apt update && sudo apt install -y git python3-pip`).

### Step 1: Clone the Repository

Log into your server and run the following command:

```bash
git clone <your-github-repository-url>
cd <your-repository-directory>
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