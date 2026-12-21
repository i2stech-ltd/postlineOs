#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

fail() { printf 'PostLine OS: %s\n' "$*" >&2; exit 1; }
[[ $# == 3 || $# == 5 ]] || fail 'Usage: bash setup-bounce.sh BOUNCE_DOMAIN MX_HOST LOCAL_IPV4 [FULLCHAIN_PEM KEY_PEM]'
[[ $EUID == 0 ]] || fail 'Run as root on the managed PostLine OS VPS.'
domain=$1 mx=$2 ip=$3
python3 -I - "$domain" "$mx" "$ip" <<'PY' || fail 'Use two distinct lowercase DNS names and one local IPv4 address.'
import ipaddress
import re
import sys

domain, mx, ip = sys.argv[1:]
label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
for name in (domain, mx):
    if len(name) > 253 or not re.fullmatch(rf"{label}(?:\.{label})+", name):
        raise SystemExit(1)
address = ipaddress.IPv4Address(ip)
if domain == mx or not address.is_global or address.is_multicast:
    raise SystemExit(1)
PY

base=/opt/postline
app_env=/etc/postline/app.env
config=/etc/postfix-postline-bounce
state=/var/lib/postline-bounce
unit=postline-bounce.service
unit_path=/etc/systemd/system/$unit
account=postline-bounce

exec 9>/run/lock/postline-bootstrap.lock
flock -n 9 || fail 'Another PostLine OS setup is running.'
[[ -f "$base/.installed" && -f "$base/.postfix-sandbox" && ! -L "$app_env" && $(stat -c '%u:%a' "$app_env") == 0:600 ]] \
    || fail 'A managed PostLine OS sandbox is required.'
[[ $(awk -F= '/^SAAS_LIVE_SENDING[[:space:]]*=/ {print $0}' "$app_env") == SAAS_LIVE_SENDING=false ]] \
    || fail 'Customer sending must remain disabled.'
for default_unit in postfix.service postfix@.service; do
    [[ $(systemctl is-enabled "$default_unit" 2>/dev/null || :) == masked ]] || fail 'Default Postfix must remain masked.'
done
if postfix status >/dev/null 2>&1; then fail 'Default Postfix is running.'; fi
if [[ -f "$config/.managed" && ! -L "$config/.managed" && $(< "$config/.managed") == "$domain $mx $ip" ]] \
    && systemctl is-active --quiet "$unit" && systemctl is-enabled --quiet "$unit"; then
    printf '%s\n' 'The bounce listener is already installed; configuration was left unchanged.'
    exit 0
fi
for path in "$config" "$state" "$unit_path"; do
    [[ ! -e "$path" && ! -L "$path" ]] || fail "Refusing to overwrite $path."
done
if getent passwd "$account" >/dev/null || getent group "$account" >/dev/null; then fail 'The bounce user or group already exists.'; fi
[[ -z $(ss -H -ltn 'sport = :25') ]] || fail 'TCP port 25 is already in use.'
ip -o -4 addr show | awk -v want="$ip" '{split($4, a, "/"); if (a[1] == want) found=1} END {exit !found}' \
    || fail 'That IPv4 address is not assigned to this host.'

work=$(mktemp -d)
activated=false
cleanup() {
    local result=$?
    if (( result != 0 )) && [[ $activated == true ]]; then
        systemctl disable --now "$unit" >/dev/null 2>&1 || true
    fi
    rm -r -- "$work"
    if (( result != 0 )); then
        printf '%s\n' 'PostLine OS: Setup failed. Inspect the service journal and preserve any spool data before retrying.' >&2
    fi
}
trap cleanup EXIT
if [[ $# == 5 ]]; then
    openssl x509 -in "$4" -noout -checkend 3600 >/dev/null || fail 'The TLS certificate is expired or expiring.'
    openssl verify -purpose sslserver -verify_hostname "$mx" -untrusted "$4" "$4" >/dev/null \
        || fail 'The supplied certificate chain does not validate for the MX hostname.'
    openssl x509 -in "$4" -pubkey -noout > "$work/cert.pub"
    openssl pkey -in "$5" -passin pass: -pubout > "$work/key.pub"
    cmp -s "$work/cert.pub" "$work/key.pub" || fail 'The TLS key does not match the certificate.'
    for path in "$4" "$5"; do
        [[ "$path" =~ ^/[A-Za-z0-9_./-]+$ && -f "$path" && $(stat -Lc %u "$path") == 0 ]] \
            || fail 'TLS files must be regular root-owned files at absolute paths without whitespace.'
    done
    [[ $(stat -Lc %a "$5") == 600 || $(stat -Lc %a "$5") == 400 ]] || fail 'The TLS private key must have mode 0600 or 0400.'
    cert=$4 key=$5
else
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=$mx" \
        -addext "subjectAltName=DNS:$mx" -keyout "$work/key.pem" -out "$work/cert.pem" >/dev/null 2>&1
    cert=$config/cert.pem key=$config/key.pem
fi

useradd --system --user-group --no-create-home --home-dir "$state/maildir" --shell /usr/sbin/nologin "$account"
install -d -m 0755 "$config" "$state" "$state/queue"
install -d -m 0700 -o postfix -g "$(id -gn postfix)" "$state/data"
install -d -m 0700 -o "$account" -g "$account" "$state/maildir" "$state/maildir/cur" "$state/maildir/new" "$state/maildir/tmp"
if [[ $# == 3 ]]; then
    install -m 0644 "$work/cert.pem" "$cert"
    install -m 0600 "$work/key.pem" "$key"
fi
escaped_domain=${domain//./[.]}
printf '/^(bounce|postmaster)@%s$/ maildir/\n' "$escaped_domain" > "$work/mailboxes"
printf '/^(bounce|postmaster)@%s$/ OK\n' "$escaped_domain" > "$work/recipients"
cat > "$work/main.cf" <<EOF
compatibility_level = 3.6
syslog_name = postfix-postline-bounce
queue_directory = $state/queue
data_directory = $state/data
multi_instance_directories =
inet_interfaces = $ip
inet_protocols = ipv4
myhostname = $mx
mydomain = $domain
myorigin = \$mydomain
mydestination =
mynetworks =
relay_domains =
relayhost =
alias_maps =
alias_database =
authorized_submit_users =
authorized_mailq_users = root
authorized_flush_users = root
virtual_alias_domains =
virtual_alias_maps =
virtual_mailbox_domains = $domain
virtual_mailbox_maps = regexp:$config/mailboxes
virtual_mailbox_base = $state
virtual_uid_maps = static:$(id -u "$account")
virtual_gid_maps = static:$(id -g "$account")
virtual_minimum_uid = 100
virtual_transport = virtual
local_transport = error:5.1.1 Mailbox unavailable
relay_transport = error:5.7.1 Relay disabled
default_transport = error:5.7.1 Relay disabled
smtpd_relay_restrictions = reject_unauth_destination
smtpd_recipient_restrictions = check_recipient_access regexp:$config/recipients, reject
smtpd_sasl_auth_enable = no
smtpd_tls_security_level = may
smtpd_tls_protocols = >=TLSv1.2
smtpd_tls_cert_file = $cert
smtpd_tls_key_file = $key
smtpd_client_connection_count_limit = 8
smtpd_client_connection_rate_limit = 30
smtpd_client_message_rate_limit = 30
smtpd_timeout = 60s
disable_vrfy_command = yes
smtpd_helo_required = yes
allow_percent_hack = no
swap_bangpath = no
recipient_delimiter =
notify_classes =
message_size_limit = 10485760
queue_minfree = 104857600
EOF
cat > "$work/master.cf" <<'EOF'
smtp     inet  n  -  n  -   16 smtpd
cleanup  unix  n  -  n  -   0  cleanup
qmgr     unix  n  -  n  300 1  qmgr
rewrite  unix  y  -  n  -   -  trivial-rewrite
virtual  unix  -  n  n  -   2  virtual
bounce   unix  y  -  n  -   0  bounce
defer    unix  y  -  n  -   0  bounce
trace    unix  y  -  n  -   0  bounce
error    unix  -  -  n  -   -  error
retry    unix  -  -  n  -   -  error
anvil    unix  -  -  n  -   1  anvil
proxymap unix  -  -  n  -   -  proxymap
proxywrite unix - -  n  -   1  proxymap
flush    unix  n  -  n  1000? 0 flush
tlsmgr   unix  -  -  n  1000? 1 tlsmgr
showq    unix  n  -  n  -   -  showq
EOF
for file in main.cf master.cf mailboxes recipients; do
    install -m 0644 "$work/$file" "$config/$file"
done
cat > "$work/$unit" <<EOF
[Unit]
Description=PostLine OS receive-only bounce SMTP
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
ExecStartPre=/usr/sbin/postfix -c $config check
ExecStart=/usr/sbin/postfix -c $config start-fg
ExecReload=/usr/sbin/postfix -c $config reload
ExecStop=/usr/sbin/postfix -c $config stop
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=multi-user.target
EOF
install -m 0644 "$work/$unit" "$unit_path"
systemctl daemon-reload
activated=true
systemctl start "$unit"
python3 -I - "$ip" "$domain" "$mx" "$cert" "$#" "$state/maildir/new" <<'PY'
import smtplib
import ssl
import sys
import time
from email.message import EmailMessage
from email.parser import BytesHeaderParser
from email.policy import SMTP
from email.utils import make_msgid
from pathlib import Path

ip, domain, mx, cert, arg_count, maildir_path = sys.argv[1:]
context = ssl.create_default_context(cafile=cert if arg_count == "3" else None)
for attempt in range(20):
    try:
        smtp = smtplib.SMTP(timeout=3, local_hostname=mx)
        smtp._host = mx
        code, reply = smtp.connect(ip, 25)
        if code != 220:
            raise smtplib.SMTPConnectError(code, reply)
        break
    except (OSError, smtplib.SMTPException):
        smtp.close()
        if attempt == 19:
            raise
        time.sleep(0.25)
with smtp:
    if smtp.ehlo()[0] != 250 or not smtp.has_extn("starttls") or smtp.has_extn("auth"):
        raise SystemExit("Expected ESMTP STARTTLS without SMTP AUTH")
    smtp.starttls(context=context)
    if smtp.ehlo()[0] != 250 or smtp.has_extn("auth"):
        raise SystemExit("Unexpected SMTP capabilities after STARTTLS")
    for recipient, expected in ((f"bounce@{domain}", 2), (f"postmaster@{domain}", 2),
                                ("postmaster", 2), (f"unknown@{domain}", 5),
                                (f"bounce+unknown@{domain}", 5), ("outside@example.net", 5)):
        if smtp.rset()[0] != 250 or smtp.mail("")[0] != 250:
            raise SystemExit("Failed to prepare a null-sender SMTP transaction")
        code, reply = smtp.rcpt(recipient)
        if code // 100 != expected:
            raise SystemExit(f"Unexpected SMTP response for {recipient}: {code} {reply!r}")
    maildir = Path(maildir_path)
    existing = set(maildir.iterdir())
    recipient = f"bounce@{domain}"
    message = EmailMessage(policy=SMTP)
    message_id = make_msgid(domain=domain)
    message["Message-ID"] = message_id
    message["From"] = f"postmaster@{domain}"
    message["To"] = recipient
    message["Subject"] = "PostLine OS local bounce listener check"
    message.set_content("Synthetic local mail; no external delivery.")
    if smtp.rset()[0] != 250 or smtp.mail("")[0] != 250 or smtp.rcpt(recipient)[0] != 250:
        raise SystemExit("Could not open the local Maildir test transaction")
    code, reply = smtp.data(message.as_bytes())
    if code != 250:
        raise SystemExit(f"Local Maildir test was not queued: {code} {reply!r}")
parser = BytesHeaderParser(policy=SMTP)
for attempt in range(40):
    for path in set(maildir.iterdir()) - existing:
        if path.is_symlink() or not path.is_file():
            continue
        with path.open("rb") as mail:
            headers = parser.parsebytes(mail.read(8192))
        if headers.get("Message-ID", "").strip() == message_id:
            path.unlink()
            print("Verified inbound STARTTLS, relay rejection, and local Maildir delivery.")
            raise SystemExit(0)
    time.sleep(0.25)
raise SystemExit("Postfix accepted the local test but did not deliver it to Maildir")
PY
systemctl enable "$unit"
printf '%s %s %s\n' "$domain" "$mx" "$ip" > "$config/.managed"
printf 'Receive-only SMTP is listening at %s:25. Mail is stored in %s/maildir.\n' "$ip" "$state"
if [[ $# == 3 ]]; then printf '%s\n' 'STARTTLS uses a self-signed certificate; it is not publicly trusted.'; fi
