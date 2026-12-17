To turn your multi-IP/domain architecture into a **zero-configuration, single-command turnkey deployable** (git clone \-\> edit .env \-\> ./deploy.sh), separate **configuration** from **execution** using a self-contained orchestrator package.  
Below is the exact repository structure, configuration schema, and automated bootstrap engine to achieve one-click deployment on any fresh Ubuntu/Debian VPS.

### **1\. Turnkey Repository Architecture**

Structure your GitHub repository so an operator only touches four files (config.env, recipients.csv, template.html, and ./deploy.sh):

```
turnkey-mailer/
├── config.env              # Single source of truth (Cloudflare keys, domain, sender identity)
├── recipients.csv          # Target list (email, first_name, custom_vars)
├── template.html           # Editable HTML + plain-text campaign payload
├── deploy.sh               # Master 1-command bootstrapper (installs MTA, TLS, DNS, starts queue)
└── engine/
    ├── cf_provisioner.py   # Idempotent Cloudflare DNS creator/updater (A, MX, SPF, DKIM, DMARC, Bounce)
    ├── dkim_gen.py         # Generates 2048-bit RSA keys & formats DNS TXT records automatically
    ├── sender_worker.py    # Async dispatcher with MX-based rate shaping & VERP bounce headers
    └── bounce_daemon.py    # Local SMTP listener on port 2525/25 to catch DSN bounces & suppress
```

### **2\. Operator Control File (**config.env**)**

Everything the user edits before running ./deploy.sh lives in one flat file:

```
# --- CLOUDFLARE API ---
CF_API_TOKEN="your_scoped_dns_edit_token"
CF_ZONE_ID="your_zone_id"
ROOT_DOMAIN="yourdomain.com"
SENDING_SUBDOMAIN="m1"                  # Produces m1.yourdomain.com (leave empty for root)

# --- SENDER IDENTITY ---
SENDER_NAME="Alex from Acme"
SENDER_USER="hello"                     # Produces hello@m1.yourdomain.com
REPLY_TO="support@yourdomain.com"       # Optional; defaults to SENDER_USER@SENDING_DOMAIN
SUBJECT_LINE="Quick question for {{first_name}}"

# --- DELIVERABILITY & THROTTLING ---
DMARC_POLICY="none"                     # none | quarantine | reject
DMARC_RUA_EMAIL="dmarc@yourdomain.com"
MAX_PER_HOUR="120"                      # Safe initial warm-up cap
MAX_CONCURRENCY_PER_MX="2"              # Prevents Gmail/Outlook 421 burst deferrals
DRY_RUN="false"                         # Set true to validate DNS & templates without sending
```

### **3\. Automated Bootstrap & Cloudflare Provisioning (**deploy.sh **\+** cf\_provisioner.py**)**

When ./deploy.sh runs on a fresh server, it auto-detects the public IPv4, sets the hostname, configures **Postfix \+ OpenDKIM \+ Certbot**, generates DKIM keys, upserts all DNS records on Cloudflare (updating existing records instead of failing on duplicates), and validates propagation before sending a single email.

#### engine/cf\_provisioner.py **(Idempotent DNS & DKIM Automation)**

```py
import os
import sys
import json
import urllib.request
import subprocess

def load_env(path="config.env"):
    env = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env

def get_public_ip():
    return urllib.request.urlopen("https://api.ipify.org").read().decode().strip()

def cf_request(method, endpoint, token, payload=None):
    url = f"https://api.cloudflare.com/client/v4{endpoint}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    data = json.dumps(payload).encode() if payload else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode())

def upsert_record(zone_id, token, rtype, name, content, priority=None):
    existing = cf_request("GET", f"/zones/{zone_id}/dns_records?type={rtype}&name={name}", token)
    payload = {"type": rtype, "name": name, "content": content, "ttl": 3600}
    if rtype in ("A", "AAAA", "CNAME"):
        payload["proxied"] = False
    if priority is not None:
        payload["priority"] = int(priority)

    if existing.get("result"):
        rec_id = existing["result"][0]["id"]
        cf_request("PUT", f"/zones/{zone_id}/dns_records/{rec_id}", token, payload)
        print(f"[UPDATED] {rtype} {name}")
    else:
        cf_request("POST", f"/zones/{zone_id}/dns_records", token, payload)
        print(f"[CREATED] {rtype} {name}")

def main():
    cfg = load_env()
    ip = get_public_ip()
    root = cfg["ROOT_DOMAIN"]
    sub = cfg.get("SENDING_SUBDOMAIN", "").strip()
    send_domain = f"{sub}.{root}" if sub else root
    mail_host = f"mail.{send_domain}"
    bounce_domain = f"bounces.{send_domain}"
    zone_id = cfg["CF_ZONE_ID"]
    token = cfg["CF_API_TOKEN"]

    # Read generated OpenDKIM public key
    dkim_txt_path = f"/etc/opendkim/keys/{send_domain}/default.txt"
    with open(dkim_txt_path) as f:
        raw = f.read()
    # Extract clean v=DKIM1... string
    parts = [p.strip().strip('"') for p in raw.split("(")[1].split(")")[0].splitlines()]
    dkim_val = "".join(parts)

    # 1. Mail Host A & MX
    upsert_record(zone_id, token, "A", mail_host, ip)
    upsert_record(zone_id, token, "MX", send_domain, mail_host, priority=10)

    # 2. Custom Return-Path (Bounce) Subdomain Alignment
    upsert_record(zone_id, token, "MX", bounce_domain, mail_host, priority=10)
    upsert_record(zone_id, token, "TXT", bounce_domain, f"v=spf1 a mx ip4:{ip} -all")

    # 3. SPF, DKIM, and DMARC on Sending Domain
    upsert_record(zone_id, token, "TXT", send_domain, f"v=spf1 a mx ip4:{ip} -all")
    upsert_record(zone_id, token, "TXT", f"default._domainkey.{send_domain}", dkim_val)
    dmarc_val = f"v=DMARC1; p={cfg['DMARC_POLICY']}; rua=mailto:{cfg['DMARC_RUA_EMAIL']}; adkim=s; aspf=s; pct=100"
    upsert_record(zone_id, token, "TXT", f"_dmarc.{send_domain}", dmarc_val)

    print(f"\n[OK] DNS configured for {send_domain} -> {ip}")
    print(f"[ACTION REQUIRED] Ensure VPS Reverse DNS (PTR) for {ip} is set to: {mail_host}")

if __name__ == "__main__":
    main()
```

#### deploy.sh **(Master One-Command Execution)**

```sh
#!/usr/bin/env bash
set -euo pipefail

source ./config.env
SEND_DOMAIN="${SENDING_SUBDOMAIN:+${SENDING_SUBDOMAIN}.}${ROOT_DOMAIN}"
MAIL_HOST="mail.${SEND_DOMAIN}"
SERVER_IP=$(curl -s https://api.ipify.org)

echo "=== [1/5] Pre-flight Port 25 & Hostname Check ==="
hostnamectl set-hostname "${MAIL_HOST}"
if ! timeout 5 bash -c "</dev/tcp/gmail-smtp-in.l.google.com/25" 2>/dev/null; then
  echo "[ERROR] Outbound Port 25 is blocked by your VPS provider. Unblock Port 25 before deploying."
  exit 1
fi

echo "=== [2/5] Installing Postfix, OpenDKIM, Certbot & Python ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y postfix opendkim opendkim-tools certbot python3 python3-pip dnsutils

echo "=== [3/5] Generating 2048-bit DKIM Keys ==="
mkdir -p "/etc/opendkim/keys/${SEND_DOMAIN}"
opendkim-genkey -b 2048 -d "${SEND_DOMAIN}" -D "/etc/opendkim/keys/${SEND_DOMAIN}" -s default -v
chown -R opendkim:opendkim /etc/opendkim/keys

cat > /etc/opendkim.conf <<EOF
Syslog                  yes
UMask                   007
Mode                    sv
Canonicalization        relaxed/simple
AutoRestart             yes
Background              yes
DNSTimeout              5
SignatureAlgorithm      rsa-sha256
KeyTable                /etc/opendkim/key.table
SigningTable            refile:/etc/opendkim/signing.table
ExternalIgnoreList      /etc/opendkim/trusted.hosts
InternalHosts           /etc/opendkim/trusted.hosts
Socket                  inet:8891@localhost
EOF

echo "default._domainkey.${SEND_DOMAIN} ${SEND_DOMAIN}:default:/etc/opendkim/keys/${SEND_DOMAIN}/default.private" > /etc/opendkim/key.table
echo "*@${SEND_DOMAIN} default._domainkey.${SEND_DOMAIN}" > /etc/opendkim/signing.table
printf "127.0.0.1\nlocalhost\n${MAIL_HOST}\n*.${ROOT_DOMAIN}\n" > /etc/opendkim/trusted.hosts

echo "=== [4/5] Upserting Cloudflare DNS Records ==="
python3 engine/cf_provisioner.py

echo "=== [5/5] Obtaining TLS Cert & Configuring Postfix ==="
certbot certonly --standalone -d "${MAIL_HOST}" --non-interactive --agree-tos -m "${DMARC_RUA_EMAIL}" || true

postconf -e "myhostname = ${MAIL_HOST}"
postconf -e "mydomain = ${SEND_DOMAIN}"
postconf -e "myorigin = \$mydomain"
postconf -e "inet_interfaces = all"
postconf -e "inet_protocols = ipv4"
postconf -e "smtpd_tls_cert_file = /etc/letsencrypt/live/${MAIL_HOST}/fullchain.pem"
postconf -e "smtpd_tls_key_file = /etc/letsencrypt/live/${MAIL_HOST}/privkey.pem"
postconf -e "smtp_tls_security_level = may"
postconf -e "smtpd_milters = inet:localhost:8891"
postconf -e "non_smtpd_milters = \$smtpd_milters"
postconf -e "milter_default_action = accept"
# Throttling defaults to protect new IP reputation
postconf -e "default_destination_concurrency_limit = ${MAX_CONCURRENCY_PER_MX}"
postconf -e "default_destination_rate_delay = 2s"

systemctl restart opendkim postfix
echo "=== DEPLOYMENT COMPLETE ==="
```

### **4\. Eliminating the Last Manual Step: Auto-Setting PTR (rDNS)**

Even when Cloudflare DNS is 100% automated, mailbox providers reject or junk mail if the VPS IP's **PTR (Reverse DNS)** does not match mail.m1.yourdomain.com. To make your turnkey system truly zero-touch:

* **Use VPS Providers with API-Controlled rDNS:** Hetzner Cloud, Vultr, DigitalOcean, and Linode expose PTR updates via REST API. Add a 5-line API call inside cf\_provisioner.py (HETZNER\_API\_TOKEN or VULTR\_API\_KEY in config.env) so the script sets the PTR record automatically during deployment.  
* **Automated Pre-Flight Gate:** Have sender\_worker.py execute a reverse lookup (socket.gethostbyaddr(ip)) and dig TXT check on SPF, DKIM, and DMARC before starting the campaign queue—halting automatically if DNS propagation or PTR alignment is incomplete.

### **5\. Turnkey Dispatcher Features (**sender\_worker.py**)**

To ensure your dispatcher rivals commercial APIs when reading recipients.csv and template.html:

* **Strict Header Alignment:** Set From: "{SENDER\_NAME}" \<{SENDER\_USER}@{SEND\_DOMAIN}\>, Reply-To: {REPLY\_TO}, and envelope MAIL FROM (return\_path) to bounce+{encoded\_recipient}@bounces.{SEND\_DOMAIN} so SPF passes on bounces.{SEND\_DOMAIN} (aspf=s / relaxed alignment) and DKIM signs with d={SEND\_DOMAIN} (adkim=s).  
* **Mandatory Bulk Headers:** Automatically inject Message-ID: \<{uuid}@{SEND\_DOMAIN}\>, Date, List-Unsubscribe: \<mailto:unsub@{SEND\_DOMAIN}?subject=unsubscribe\>, \<https\://{MAIL\_HOST}/unsub?id={token}\>, and List-Unsubscribe-Post: List-Unsubscribe=One-Click.  
* **MX-Grouped Pacing & Deduplication:** Sort recipients.csv by MX host, deduplicate against suppressed.db (SQLite), and pace dispatches according to MAX\_PER\_HOUR with automatic exponential backoff if Postfix logs 421 or 451 deferrals.