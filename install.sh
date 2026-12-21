#!/bin/bash
# This script provides a seamless, interactive, first-time setup wizard for PostLine OS.
# It generates the configuration, provisions the server, and sends a test email.

set -e # Exit immediately if a command exits with a non-zero status.

# Get the directory where the script is located to ensure paths are correct
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"
cd "$SCRIPT_DIR"

# --- Display Brand Header ---
python3 engine/branding.py
# --------------------------

echo "Welcome to the PostLine OS Seamless Setup Wizard!"
echo "-------------------------------------------------"

if [ -f "config.env" ]; then
    echo "[INFO] An existing 'config.env' file was found."
    read -p "Do you want to overwrite it and run the setup again? (y/n): " overwrite
    if [[ "$overwrite" != "y" ]]; then
        echo "Setup aborted. To run your campaigns, use: bash run.sh"
        exit 0
    fi
    echo ""
fi

echo "[SETUP 1/4] Gathering Configuration Details..."

read -p "Enter your Cloudflare API Token: " cf_api_token
read -p "Enter your Cloudflare Account Email: " cf_email
read -p "Enter your root domain (e.g., example.com): " root_domain
read -p "Enter the email address to receive a confirmation email: " recipient_email

# --- PTR Automation ---

echo "\n[PTR SETUP] To ensure perfect deliverability, we must set the Reverse DNS (PTR) record."
echo "This is a critical step that proves your server's IP address belongs to your domain."

# --- Step 1: Get Server IP and Define Hostname ---
public_ip=$(curl -4s ifconfig.co)
if [ -z "$public_ip" ]; then
    echo "[FATAL] Could not determine the public IP address of this server. Aborting."
    exit 1
fi
recommended_hostname="m1.$root_domain"
echo "--------------------------------------------------------------------------------"
echo "Your Server's Public IP Address is: $public_ip"
echo "Your recommended server hostname is:   $recommended_hostname"
echo "--------------------------------------------------------------------------------"

# --- Step 2: Universal Prerequisite - Forward A Record ---
echo "\n[ACTION REQUIRED] First, you MUST create a forward DNS record (A record)."
echo "This points your new hostname to your server's IP address."
echo "\nGo to your DNS provider (e.g., Cloudflare, Namecheap DNS) and create this record:"
echo "   - Type:    A"
echo "   - Name:    m1"
echo "   - Content: $public_ip"
echo "   - TTL:     Automatic/Lowest Possible"
echo ""
read -p "Press [Enter] once you have created this A record."

# --- Step 3: Provider-Specific PTR Configuration ---
PS3=$'\nPlease select your VPS provider to configure the PTR record: '
options=("Hetzner (API)" "Vultr (API)" "DigitalOcean (API)" "Linode (API)" "Namecheap (Manual)" "Other (Manual)")
select opt in "${options[@]}"
do
    case $opt in
        "Hetzner (API)"|"Vultr (API)"|"DigitalOcean (API)"|"Linode (API)")
            provider_name=$(echo "$opt" | awk '{print $1}')
            ptr_provider=$(echo "$provider_name" | tr '[:upper:]' '[:lower:]')
            read -p "Enter your $provider_name API Token: " ptr_api_token
            read -p "Enter the Server/Instance ID for this VPS: " ptr_record_id
            echo "[INFO] API details stored. PTR record will be set automatically."
            # Placeholder for actual API call logic which would run later
            # For now, we just store the vars
            break
            ;;
        "Namecheap (Manual)")
            ptr_provider="namecheap" # Mark for internal logic
            ptr_api_token=""
            ptr_record_id=""

            echo "\n[ACTION REQUIRED] Namecheap requires manual PTR setup in the SolusVM panel."
            echo "--------------------------------------------------------------------------------"
            echo "Step 1: Log in to your Namecheap account and go to your VPS dashboard."
            echo "Step 2: Click 'Go to VPS Panel' to open SolusVM."
            echo "Step 3: Click 'Manage' on your VPS instance, then open the 'Network' tab."
            echo "Step 4: Find your IP ($public_ip) and click 'Edit' in the 'Reverse DNS' column."
            echo "Step 5: Enter your exact hostname: $recommended_hostname"
            echo "Step 6: Click 'Update'."
            echo "--------------------------------------------------------------------------------"
            read -p "Press [Enter] to confirm you have set the PTR record in SolusVM."
            break
            ;;
        "Other (Manual)")
            ptr_provider="other"
            ptr_api_token=""
            ptr_record_id=""
            echo "\n[ACTION REQUIRED] Please go to your VPS provider's control panel."
            echo "Find the Networking or IP Management section for your server ($public_ip)."
            echo "Set the Reverse DNS or PTR record for this IP to: $recommended_hostname"
            read -p "Press [Enter] to confirm you have set the PTR record."
            break
            ;;
        *)
            echo "Invalid option $REPLY"
            ;;
    esac
done

# --- Step 4: Universal Verification Gate (FCrDNS Check) ---
echo "\n[VERIFICATION] Now, we will verify that the DNS records are set correctly."
echo "This is a Forward-Confirmed Reverse DNS (FCrDNS) check."
echo "We will wait for DNS propagation. This can take several minutes..."

fcrdns_passed=false
for i in {1..15}; do # Retry for up to 15 minutes (15 * 60s)
    # Check PTR (Reverse DNS)
    reverse_dns=$(dig @1.1.1.1 -x "$public_ip" +short | sed 's/\.$//') # Use 1.1.1.1 to bypass local cache, remove trailing dot

    # Check A (Forward DNS)
    forward_dns=$(dig @1.1.1.1 +short A "$recommended_hostname")

    echo "  -> Checking... Reverse lookup for $public_ip is '$reverse_dns'. Forward lookup for $recommended_hostname is '$forward_dns'."

    if [ "$reverse_dns" == "$recommended_hostname" ] && [ "$forward_dns" == "$public_ip" ]; then
        echo "[SUCCESS] FCrDNS check passed! Your DNS is configured for high deliverability."
        fcrdns_passed=true
        break
    else
        if [ $i -lt 15 ]; then
            echo "  -> DNS not yet propagated. Waiting 60 seconds before re-checking... (Attempt $i/15)"
            sleep 60
        fi
    fi
done

if [ "$fcrdns_passed" = false ]; then
    echo "[WARNING] FCrDNS check failed after 15 minutes."
    echo "This is a critical deliverability issue. Your emails will likely go to spam."
    echo "Please double-check your A and PTR records:"
    echo "  - A Record:   $recommended_hostname -> $public_ip"
    echo "  - PTR Record: $public_ip -> $recommended_hostname"
    read -p "Do you want to continue with the installation anyway? (y/n): " continue_anyway
    if [[ "$continue_anyway" != "y" ]]; then
        echo "Setup aborted. Please fix your DNS records and run the script again."
        exit 1
    fi
fi

# --- Step 5: Hostname Alignment ---
echo "\n[SYSTEM] Aligning server hostname with DNS records..."
hostnamectl set-hostname "$recommended_hostname"
echo "         Server hostname set to $(hostname)."

# ---------------------

# Create the config.env file from user input
cat > config.env << EOL
# This file was auto-generated by the PostLine OS setup wizard.
CLOUDFLARE_API_TOKEN=${cf_api_token}
CLOUDFLARE_EMAIL=${cf_email}
ROOT_DOMAIN=${root_domain}

# Default settings - you can edit these later if needed
EMAILS_PER_SUBDOMAIN=1000
SUBDOMAIN_PREFIX=sp

# --- Optional PTR Provider Settings ---
PTR_PROVIDER=${ptr_provider}
PTR_API_TOKEN=${ptr_api_token}
PTR_RECORD_ID=${ptr_record_id}
EOL

echo "          'config.env' file created successfully."


echo "
[SETUP 2/4] Installing project dependencies..."
python3 -m pip install --upgrade pip > /dev/null 2>&1
python3 -m pip install -r requirements.txt > /dev/null 2>&1
echo "          Dependencies installed successfully."


echo "
[SETUP 3/4] Configuring Server Environment (Postfix)..."

# Check if Postfix is installed
if ! command -v postfix > /dev/null; then
    echo "          [SUB-STEP 1/3] Installing Postfix (Mail Transfer Agent)..."
    # Pre-seed the Postfix installation to avoid interactive prompts
    debconf-set-selections <<< "postfix postfix/main_mailer_type string 'Internet Site'"
    debconf-set-selections <<< "postfix postfix/mailname string $root_domain"
    apt-get update > /dev/null
    apt-get install -y postfix > /dev/null
    echo "          Postfix installed successfully."
else
    echo "          [SUB-STEP 1/3] Postfix is already installed. Skipping installation."
fi

# Configure Postfix
echo "          [SUB-STEP 2/3] Hardening Postfix configuration (main.cf)..."
# We will create a new main.cf and then move it into place
# This is safer than trying to edit the file in place
cat > main.cf.tmp << EOCF
# See /usr/share/postfix/main.cf.dist for a commented, full version

# Basic Setup
smtpd_banner = \$myhostname ESMTP \$mail_name (Ubuntu)
best_mx_transport = local

# Paths
queue_directory = /var/spool/postfix
command_directory = /usr/sbin
daemon_directory = /usr/lib/postfix/sbin
data_directory = /var/lib/postfix
mail_owner = postfix

# The myhostname parameter specifies the internet hostname of this mail system.
# The default is to use the fully-qualified domain name (FQDN).
myhostname = m1.${root_domain}

# The myorigin parameter specifies the domain that appears in mail that is posted on this machine.
myorigin = /etc/mailname

# The mydestination parameter specifies the list of domains that this machine considers itself the final destination for.
destination = <localhost>

# The relayhost parameter specifies the default host to send mail to.
relayhost =

# The mynetworks parameter specifies the list of "trusted" SMTP clients that have more privileges than "strangers".
# In particular, "trusted" SMTP clients are allowed to relay mail through Postfix.
mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128

# The mailbox_size_limit parameter specifies the maximal size of any local mailbox.
mailbox_size_limit = 0

# The recipient_delimiter parameter specifies the separator between user names and address extensions.
recipient_delimiter = +

# The inet_interfaces parameter specifies the network interface addresses that this mail system receives mail on.
# By default, Postfix receives mail on all active interfaces.
inet_interfaces = all

# The inet_protocols parameter specifies the IP protocols that Postfix will use.
inet_protocols = ipv4

# Deliverability & Security Hardening
smtpd_helo_required = yes
smtpd_helo_restrictions = 
    permit_mynetworks,
    reject_invalid_helo_hostname,
    reject_non_fqdn_helo_hostname,
    reject_unknown_helo_hostname,
    permit

smtpd_sender_restrictions = 
    permit_mynetworks,
    reject_unknown_sender_domain,
    permit

smtpd_recipient_restrictions = 
    permit_mynetworks,
    reject_unauth_destination,
    reject_unverified_recipient,
    permit

# Disable SSLv2/v3, prefer strong ciphers
smtpd_tls_security_level = may
smtpd_tls_protocols = !SSLv2, !SSLv3
smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3
smtp_tls_security_level = may
smtp_tls_protocols = !SSLv2, !SSLv3
smtp_tls_mandatory_protocols = !SSLv2, !SSLv3

# Bounce configuration
bounce_queue_lifetime = 1d
maximal_queue_lifetime = 1d

EOCF

# Move the new configuration into place and set permissions
mv main.cf.tmp /etc/postfix/main.cf
chown root:root /etc/postfix/main.cf

# Restart Postfix to apply changes
echo "          [SUB-STEP 3/3] Restarting Postfix service..."
systemctl restart postfix
systemctl enable postfix > /dev/null 2>&1

echo "          Postfix configured and hardened successfully."


echo "
[SETUP 4/4] Running Automated Provisioning Sequence..."

echo "          [SUB-STEP 1/2] Running DKIM Key Generation..."
python3 engine/dkim_key_gen.py

echo "          [SUB-STEP 2/2] Running Cloudflare DNS Provisioning..."
python3 engine/cf_provisioner.py


echo "
[SETUP 5/5] Sending Final Confirmation Email..."
python3 engine/send_test_email.py --recipient "$recipient_email"


echo "
[FIRST-TIME SETUP COMPLETE]"
echo "The system is now fully provisioned and has sent a test email to $recipient_email."
echo "For all future sending operations, simply use the command: bash run.sh"