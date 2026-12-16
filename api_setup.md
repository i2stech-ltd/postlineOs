# Cloudflare API Token Setup

To enable the system to automatically manage your DNS records for SPF, DKIM, and DMARC, you must create a secure Cloudflare API token.

**Why an API Token?**

A token is more secure than using your global API key because you can grant it limited permissions, ensuring the script can only access the DNS settings of a specific domain.

---

## Step-by-Step Instructions

1.  **Log in to your Cloudflare dashboard.**

2.  **Navigate to "My Profile" -> "API Tokens".**
    *   You can find this by clicking on your user icon in the top right corner.

3.  **Click "Create Token".**

4.  **Use the "Edit zone DNS" Template.**
    *   Find the template named "Edit zone DNS" and click "Use template". This provides the perfect starting point.

5.  **Configure the Token.**

    *   **Token name:** Give it a descriptive name, such as `Email_Platform_DNS_Manager`.

    *   **Permissions:**
        *   The template will have pre-selected `Zone` - `DNS` - `Edit`. This is what we need.

    *   **Zone Resources:**
        *   Select `Include` -> `Specific zone` -> and choose the domain you will be sending email from (e.g., `yourdomain.com`).

6.  **Click "Continue to summary".**

7.  **Review and Create.**
    *   You will see a summary of the token's permissions. Click **"Create Token"**.

8.  **Copy Your New Token.**
    *   **IMPORTANT:** Cloudflare will only show you the token secret **ONCE**. Copy it immediately and store it securely.

---

## Update Your `config.env`

Once you have your token, open your `config.env` file and add the following lines:

```
# --- Cloudflare API Settings ---
CLOUDFLARE_API_TOKEN="YOUR_COPIED_TOKEN_HERE"
CLOUDFLARE_ZONE_NAME="yourdomain.com"
```

Replace `YOUR_COPIED_TOKEN_HERE` with the token you just created and `yourdomain.com` with the name of your zone.

The system will use these credentials to manage your DNS records automatically.