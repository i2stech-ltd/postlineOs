# Email Authentication: SPF, DKIM & DMARC

**This is the most important document in this project for achieving high deliverability.**

To send 50,000-100,000 emails per day, you are no longer just sending email; you are operating as a small Email Service Provider (ESP). Mailbox providers like Gmail, Outlook, and Yahoo will not trust your mail at this volume without perfect, cryptographically-verified authentication. This is non-negotiable.

These three DNS records work together to build your sender reputation:

1.  **SPF (Sender Policy Framework):** A list of IPs and domains that are allowed to send email on your behalf.
2.  **DKIM (DomainKeys Identified Mail):** A digital signature that proves your email content has not been tampered with in transit.
3.  **DMARC (Domain-based Message Authentication, Reporting, and Conformance):** A policy that tells receivers what to do with emails that fail SPF or DKIM checks (reject them) and where to send reports.

---

## Step-by-Step Cloudflare Configuration

Follow these instructions for **every sending domain and subdomain** you use.

### Step 1: Configure SPF

1.  Navigate to your domain in your Cloudflare dashboard.
2.  Go to the **DNS** section.
3.  Create a **TXT** record with the following values:
    *   **Name:** `@` (for your root domain) or the name of your subdomain (e.g., `mail`).
    *   **Content:** `v=spf1 ip4:YOUR_SERVER_IP_HERE -all`
        *   Replace `YOUR_SERVER_IP_HERE` with the actual IPv4 address of your sending server.
        *   The `-all` means that any email from an IP not on this list should be rejected.

### Step 2: Configure DKIM

DKIM involves a public-private key pair. The private key stays on your server, and the public key is published in your DNS.

**1. Generate the Keys on Your Server:**

This project includes a helper script to make this easy. From your project directory on your server, run:

```bash
./utils/generate_dkim.sh yourdomain.com
```

This will create a `dkim_keys` directory and output two files:
*   `yourdomain.com.private`: Your private key. Keep this safe.
*   `yourdomain.com.txt`: The DNS record you need to publish.

**2. Create the DKIM DNS Record:**

1.  Open the `yourdomain.com.txt` file. The content will look something like this:
    `default._domainkey IN TXT "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC...DAQAB"`
2.  In Cloudflare DNS, create a new **TXT** record.
3.  From the file content, copy the first part (`default._domainkey`) and use it as the **Name**.
4.  Copy the entire quoted part (`"v=DKIM1; k=rsa; p=..."`) and use it as the **Content**.

### Step 3: Configure DMARC

DMARC is the final step that ties SPF and DKIM together.

1.  In Cloudflare DNS, create a new **TXT** record.
2.  **Name:** `_dmarc`
3.  **Content:** `v=DMARC1; p=reject; rua=mailto:dmarc-reports@yourdomain.com`
    *   `p=reject`: Tells receivers to reject any email that fails the checks.
    *   `rua=mailto:...`: Sets up an email address where you will receive daily aggregate reports from providers like Google and Microsoft. This is crucial for monitoring your deliverability.

---

**IMPORTANT:**

*   DNS changes can take time to propagate.
*   You must configure your mail server software (e.g., Postfix) to use the DKIM private key you generated. This project's deployment scripts will handle this for you if you use the recommended setup.
*   Start with `p=none` in your DMARC record for the first few days to monitor the reports and ensure your legitimate mail is passing before changing it to `p=reject`.