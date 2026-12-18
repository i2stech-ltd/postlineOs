#!/usr/bin/env bash
set +x
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

fail() { printf 'postlineOs: %s\n' "$*" >&2; exit 1; }
info() { printf 'postlineOs: %s\n' "$*"; }

case ${1:-} in
    --help)
        printf '%s\n' 'Usage: sudo bash deploy-postline-os.sh [config.env]' \
            '       bash deploy-postline-os.sh --print-config' \
            '       bash deploy-postline-os.sh --check-config [config.env]' \
            'Use a clean Debian 12 or Ubuntu 24.04 systemd VPS (amd64 or arm64) with a bound public IPv4 and outbound TCP 25.' \
            'Set POSTLINE_DOMAIN or POSTLINE_SENDER. Blank source IPv4 and return MX reuse unambiguous existing settings.' \
            'Set POSTLINE_RECIPIENT or a list of 1–4 controlled inboxes in POSTLINE_TEST_RECIPIENTS.' \
            'The list checks SMTP connectivity only. The explicit recipient (if listed), otherwise the first, is the only live recipient.' \
            'Set provider PTR beforehand, or set both Hetzner fields to authorize automatic PTR on a Hetzner Cloud primary IPv4.'
        exit 0
        ;;
    --print-config)
        cat <<'EOF'
POSTLINE_CF_ZONE_ID=
POSTLINE_CF_TOKEN=
POSTLINE_DOMAIN=example.com
POSTLINE_RECIPIENT=
POSTLINE_TEST_RECIPIENTS=
POSTLINE_RETURN_MX=
POSTLINE_SOURCE_IPV4=
POSTLINE_HETZNER_SERVER_ID=
POSTLINE_HETZNER_TOKEN=
POSTLINE_ENABLE_SENDING=false
EOF
        exit 0
        ;;
esac

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
check_only=false
if [[ ${1:-} == --check-config ]]; then
    check_only=true
    shift
fi
(( $# <= 1 )) || fail 'Expected one config.env path.'
config_file=${1:-$source_dir/config.env}
[[ -f $config_file && ! -L $config_file ]] || fail 'Missing regular config.env; use --print-config to get the template.'
case $(stat -c '%a:%u' -- "$config_file") in
    "600:$EUID"|"400:$EUID"|"600:${SUDO_UID:-0}"|"400:${SUDO_UID:-0}") ;;
    *) fail 'config.env must be owned by the invoking user or root, with mode 0600 or 0400.' ;;
esac
(( $(stat -c '%s' -- "$config_file") <= 4096 )) || fail 'config.env is too large.'

declare -A config=()
while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}
    [[ $line =~ ^[[:blank:]]*(#.*)?$ ]] && continue
    [[ $line =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || fail 'Use one unquoted KEY=value setting per line.'
    name=${BASH_REMATCH[1]}
    value=${BASH_REMATCH[2]}
    case $name in
        POSTLINE_SOURCE_IPV4|POSTLINE_CF_ZONE_ID|POSTLINE_CF_TOKEN|POSTLINE_DOMAIN|POSTLINE_SENDER|\
        POSTLINE_RECIPIENT|POSTLINE_TEST_RECIPIENTS|POSTLINE_RETURN_MX|POSTLINE_HETZNER_SERVER_ID|\
        POSTLINE_HETZNER_TOKEN|POSTLINE_ENABLE_SENDING)
            [[ ! ${config[$name]+present} ]] || fail "Duplicate config setting: $name."
            [[ $name == POSTLINE_TEST_RECIPIENTS || $value =~ ^[!-~]*$ ]] \
                || fail "Use an unquoted, single-line value for $name."
            config[$name]=$value
            ;;
        *) fail 'Unexpected config setting; use the template from --print-config.' ;;
    esac
done < "$config_file"

for name in POSTLINE_{CF_ZONE_ID,CF_TOKEN}; do
    [[ -n ${config[$name]:-} ]] || fail "Missing config setting: $name."
done

source_ip=${config[POSTLINE_SOURCE_IPV4]:-}
zone_id=${config[POSTLINE_CF_ZONE_ID]}
base_domain=${config[POSTLINE_DOMAIN]:-}
sender=${config[POSTLINE_SENDER]:-}
recipient=${config[POSTLINE_RECIPIENT]:-}
recipient_list=${config[POSTLINE_TEST_RECIPIENTS]:-}
return_mx=${config[POSTLINE_RETURN_MX]:-}
hetzner_id=${config[POSTLINE_HETZNER_SERVER_ID]:-}
hetzner_token=${config[POSTLINE_HETZNER_TOKEN]:-}
live=${config[POSTLINE_ENABLE_SENDING]-false}

dns_label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
dns_name="^$dns_label(\\.$dns_label)+$"
if [[ -n $base_domain ]]; then
    [[ -z $sender && $base_domain =~ $dns_name ]] \
        || fail 'Set a plain POSTLINE_DOMAIN or an explicit POSTLINE_SENDER, not both.'
    sender=notifications@outbound.$base_domain
fi
domain=${sender##*@}
ehlo=mta.$domain
mailbox="^[A-Za-z0-9_+-]+(\\.[A-Za-z0-9_+-]+)*@$dns_label(\\.$dns_label)+$"
valid_mailbox() {
    local address=$1 local_part=${1%@*}
    [[ $address =~ $mailbox && ${#address} -le 254 && ${#local_part} -le 64 && ${address##*.} == *[a-z]* ]]
}
valid_mailbox "$sender" && (( ${#domain} <= 220 )) || fail 'Set one plain sender mailbox.'
if [[ -n $recipient ]]; then
    valid_mailbox "$recipient" && [[ ${recipient,,} != "${sender,,}" ]] \
        || fail 'POSTLINE_RECIPIENT must be a plain, controlled mailbox distinct from the sender.'
fi

test_recipients=()
if [[ -n $recipient_list ]]; then
    [[ $recipient_list != *, ]] || fail 'POSTLINE_TEST_RECIPIENTS must not contain empty entries.'
    IFS=, read -r -a test_recipients <<< "$recipient_list"
    (( ${#test_recipients[@]} >= 1 && ${#test_recipients[@]} <= 4 )) \
        || fail 'Set 1 to 4 controlled inboxes in POSTLINE_TEST_RECIPIENTS.'
    declare -A seen_recipients=()
    for index in "${!test_recipients[@]}"; do
        candidate=${test_recipients[$index]}
        candidate=${candidate#"${candidate%%[![:blank:]]*}"}
        candidate=${candidate%"${candidate##*[![:blank:]]}"}
        valid_mailbox "$candidate" && [[ ${candidate,,} != "${sender,,}" ]] \
            || fail 'POSTLINE_TEST_RECIPIENTS must contain plain, controlled mailboxes distinct from the sender.'
        [[ ! ${seen_recipients[${candidate,,}]+present} ]] \
            || fail 'POSTLINE_TEST_RECIPIENTS must not contain duplicate inboxes.'
        test_recipients[$index]=$candidate
        seen_recipients[${candidate,,}]=$candidate
    done
    recipient=${recipient:-${test_recipients[0]}}
    [[ ${seen_recipients[${recipient,,}]:-} == "$recipient" ]] \
        || fail 'POSTLINE_RECIPIENT must match one entry in POSTLINE_TEST_RECIPIENTS.'
else
    [[ -n $recipient ]] || fail 'Set POSTLINE_RECIPIENT or POSTLINE_TEST_RECIPIENTS.'
    test_recipients=("$recipient")
fi
if [[ -n $return_mx ]]; then
    [[ $return_mx =~ $dns_name && ${#return_mx} -le 253 && ${return_mx##*.} == *[a-z]* \
        && $return_mx != "$domain" && $return_mx != *."$domain" ]] || fail 'Set a return MX outside the dedicated sending subdomain.'
fi
[[ $zone_id =~ ^[0-9a-f]{32}$ && ${config[POSTLINE_CF_TOKEN]} =~ ^[A-Za-z0-9_-]{20,256}$ ]] \
    || fail 'Set a Cloudflare zone ID and a zone-scoped API token.'
if [[ -n $hetzner_id || -n $hetzner_token ]]; then
    [[ $hetzner_id =~ ^[1-9][0-9]{0,18}$ && $hetzner_token =~ ^[A-Za-z0-9_-]{20,256}$ ]] \
        || fail 'Provide both a Hetzner Cloud server ID and an API token for automatic PTR, or leave both blank.'
fi
[[ $live == true || $live == false ]] || fail 'POSTLINE_ENABLE_SENDING must be true or false.'
command -v python3 >/dev/null || fail 'Python 3.11 or newer is required.'
python3 -I - "$source_ip" <<'PY' || fail 'Use Python 3.11+ and leave POSTLINE_SOURCE_IPV4 blank or set it to a public IPv4.'
from ipaddress import IPv4Address, IPv4Network
import sys

if sys.version_info < (3, 11):
    sys.exit(1)
if not sys.argv[1]:
    sys.exit(0)
try:
    address = IPv4Address(sys.argv[1])
except ValueError:
    sys.exit(1)
reserved = ('192.0.0.0/24', '192.31.196.0/24', '192.52.193.0/24', '192.88.99.0/24', '192.175.48.0/24')
sys.exit(not (address.is_global and not address.is_multicast and not address.is_reserved
              and not any(address in IPv4Network(net) for net in reserved)))
PY
if [[ $check_only == true ]]; then
    info "Live recipient: $recipient; SMTP preflight inboxes: ${#test_recipients[@]}."
    info 'Configuration format validated. No network or service changes were made.'
    exit 0
fi

[[ $EUID == 0 ]] || fail 'Run this installer with sudo.'
[[ -r /etc/os-release && -d /run/systemd/system ]] || fail 'Linux with systemd is required.'
. /etc/os-release
case ${ID:-}:${VERSION_ID:-} in
    debian:12|ubuntu:24.04) ;;
    *) fail 'Use Debian 12 or Ubuntu 24.04 LTS.' ;;
esac
case $(dpkg --print-architecture) in
    amd64|arm64) ;;
    *) fail 'This installer supports amd64 and arm64 only.' ;;
esac

base=/opt/postline-os
app=$base/app
state=/var/lib/postline-os
etc=/etc/postline-os
venv=$app/.venv
owner=postline-os
cli=/usr/local/bin/postline-os
mta=kumomta.service
kumo_dir=/opt/kumomta/etc/policy
kumo_policy=$kumo_dir/init.lua
key_file=$etc/dkim.pem
files=(engine/{cloudflare_client,direct_smtp,pilot_dns,postline,smtp_submission}.py)
for file in "${files[@]}"; do
    [[ -f $source_dir/$file && ! -L $source_dir/$file ]] || fail "Missing release file: $file."
done

exec 9>/run/lock/postline-os-install.lock
flock -n 9 || fail 'Another postlineOs installation is in progress.'
if [[ -e $etc || -L $etc ]]; then
    [[ -d $etc && ! -L $etc && $(stat -c '%u:%a' -- "$etc") == 0:750 \
        && -f $etc/.managed-standalone && ! -L $etc/.managed-standalone ]] \
        || fail 'Existing postlineOs configuration; use a clean VPS rather than overwriting it.'
    [[ ! -e $etc/.installed ]] || fail 'postlineOs is already installed. This is not an upgrade command.'
else
    for path in "$base" "$state" "$cli" /opt/kumomta /etc/postfix \
        /etc/apt/sources.list.d/postline-kumomta.list; do
        [[ ! -e $path && ! -L $path ]] || fail "Existing configuration at $path; use a clean VPS."
    done
    for unit in "$mta" postline-os.service postline-os-worker.service postline-os-delivery.timer; do
        if systemctl cat "$unit" >/dev/null 2>&1; then
            fail "Existing service $unit; use a clean VPS."
        fi
    done
    if getent passwd "$owner" >/dev/null || getent group "$owner" >/dev/null; then
        fail 'The postlineOs service account already exists.'
    fi
    install -d -m 0750 "$etc"
    touch "$etc/.managed-standalone"
fi

stage=packages
starting=false
work=$(mktemp -d /tmp/postline-os.XXXXXXXX)
cleanup() {
    local result=$?
    if (( result != 0 )); then
        if [[ $starting == true ]]; then
            rm -f -- "$base/sending-enabled"
            systemctl disable --now "$mta" >/dev/null 2>&1 || true
        fi
        printf 'postlineOs: installation stopped during %s; no verification email was sent. Packages or DNS records already applied may remain.\n' "$stage" >&2
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT

info 'Installing KumoMTA and the standalone sender dependencies...'
export DEBIAN_FRONTEND=noninteractive
systemctl mask "$mta"
(umask 022; apt-get -o APT::Update::Error-Mode=any update && apt-get install -y --no-remove --no-install-recommends \
    ca-certificates curl gnupg iproute2 openssl python3-venv)
ports='( sport = :25 or sport = :465 or sport = :587 or sport = :2525 )'
[[ -z $(ss -H -ltn "$ports") ]] || fail 'An SMTP listener is already running; use a clean VPS.'
curl --proto '=https' --tlsv1.2 --fail --silent --show-error --max-time 30 \
    https://openrepo.kumomta.com/kumomta-ubuntu-22/public.gpg -o "$work/key.gpg"
gpg --batch --dearmor --output "$work/keyring.gpg" "$work/key.gpg"
install -m 0644 "$work/keyring.gpg" /usr/share/keyrings/postline-kumomta.gpg
printf '%s\n' \
    'deb [arch=any signed-by=/usr/share/keyrings/postline-kumomta.gpg] https://pkgs.kumomta.com/kumomta-ubuntu-22-stable/ stable main' \
    > "$work/kumomta.list"
install -m 0644 "$work/kumomta.list" /etc/apt/sources.list.d/postline-kumomta.list
printf '%s\n' 'Package: kumomta' 'Pin: origin pkgs.kumomta.com' 'Pin-Priority: 600' '' \
    'Package: *' 'Pin: origin pkgs.kumomta.com' 'Pin-Priority: -1' > "$work/kumomta.pref"
install -m 0644 "$work/kumomta.pref" /etc/apt/preferences.d/postline-kumomta
(umask 022; apt-get -o APT::Update::Error-Mode=any update && apt-get install -y --no-remove --no-install-recommends kumomta)
[[ -x /opt/kumomta/sbin/kumod ]] && getent passwd kumod >/dev/null || fail 'KumoMTA package did not install the expected service account and executable.'

stage='standalone sender and credentials'
if ! getent passwd "$owner" >/dev/null; then
    useradd --system --user-group --no-create-home --home-dir "$state" --shell /usr/sbin/nologin "$owner"
fi
install -d -m 0755 "$base" "$app" "$app/engine"
install -d -m 0700 -o "$owner" -g "$owner" "$state"
chgrp "$owner" "$etc"
for file in "${files[@]}"; do
    install -m 0644 "$source_dir/$file" "$app/$file"
done
(
    umask 022
    python3 -I -m venv "$venv"
    "$venv/bin/python" -I -m pip --isolated --disable-pip-version-check --no-input \
        --timeout 20 --retries 2 install 'dkimpy>=1.1.8,<2' dnspython cryptography
    "$venv/bin/python" -I -m pip check
)

stage='selecting the local sending IPv4'
if [[ -z $source_ip ]]; then
    source_ip=$(
        cd -- "$app"
        "$venv/bin/python" -E -s -B - <<'PY'
import sys

from engine.direct_smtp import DeliveryBlocked
from engine.postline import _detect_source_ipv4

try:
    print(_detect_source_ipv4())
except DeliveryBlocked as error:
    sys.exit(f'postlineOs: {error}')
PY
    )
    info "Detected sending IPv4: $source_ip."
fi

if [[ ! -e $etc/smtp.secret && ! -L $etc/smtp.secret ]]; then
    python3 -I -c 'import secrets; print(secrets.token_hex(32))' > "$work/smtp.secret"
    install -m 0640 -o root -g "$owner" "$work/smtp.secret" "$etc/smtp.secret"
fi
if [[ ! -e $key_file && ! -L $key_file ]]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/dkim.pem" 2> "$work/dkim.log" \
        || fail 'Could not generate the DKIM key.'
    install -m 0640 -o root -g "$owner" "$work/dkim.pem" "$key_file"
fi
for path in "$key_file" "$etc/smtp.secret"; do
    [[ -f $path && ! -L $path && $(stat -c '%u:%a:%G' -- "$path") == "0:640:$owner" ]] \
        || fail 'Invalid existing private key or local SMTP secret file.'
done
smtp_password=$(< "$etc/smtp.secret")
[[ $smtp_password =~ ^[0-9a-f]{64}$ ]] || fail 'Invalid local SMTP secret.'

stage='KumoMTA TLS and policy'
install -d -m 0750 -o kumod -g kumod /var/spool/kumomta /var/log/kumomta
openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 825 \
    -subj '/CN=postline-os-loopback' -addext 'subjectAltName=IP:127.0.0.1' \
    -addext 'extendedKeyUsage=serverAuth' -addext 'basicConstraints=critical,CA:FALSE' \
    -keyout "$work/loopback.key" -out "$work/loopback.crt" 2> "$work/tls.log" \
    || fail 'Could not generate the loopback STARTTLS certificate.'
openssl verify -purpose sslserver -verify_ip 127.0.0.1 -CAfile "$work/loopback.crt" "$work/loopback.crt"
install -m 0644 "$work/loopback.crt" "$etc/kumo-smtp.crt"
install -m 0644 "$work/loopback.crt" "$kumo_dir/postline-smtp.crt"
install -m 0640 -o root -g kumod "$work/loopback.key" "$kumo_dir/postline-smtp.key"
install -m 0640 -o root -g kumod "$etc/smtp.secret" "$kumo_dir/postline-secret"
cat > "$work/init.lua" <<EOF
local kumo = require 'kumo'
local secret_file = assert(io.open('$kumo_dir/postline-secret', 'r'))
local secret = secret_file:read('*l')
secret_file:close()

kumo.on('init', function()
  kumo.define_spool { name = 'data', path = '/var/spool/kumomta/data', kind = 'LocalDisk', flush = true }
  kumo.define_spool { name = 'meta', path = '/var/spool/kumomta/meta', kind = 'LocalDisk', flush = true }
  kumo.configure_local_logs { log_dir = '/var/log/kumomta', headers = { 'Message-ID' }, max_segment_duration = '30 seconds' }
  kumo.start_esmtp_listener {
    listen = '127.0.0.1:2525', hostname = '$ehlo', relay_hosts = {},
    tls_certificate = '$kumo_dir/postline-smtp.crt', tls_private_key = '$kumo_dir/postline-smtp.key',
    max_recipients_per_message = 1, max_message_size = 65536, max_connections = 8,
  }
end)

kumo.on('smtp_server_auth_plain', function(authz, authc, password)
  return authz == 'postline' and authc == 'postline' and password == secret
end)

kumo.on('get_listener_domain', function(domain, listener, conn_meta)
  if listener == '127.0.0.1:2525' and domain == '${recipient##*@}'
    and conn_meta:get_meta('authz_id') == 'postline'
    and conn_meta:get_meta('authn_id') == 'postline' then
    return kumo.make_listener_domain { relay_to = true }
  end
end)

kumo.on('smtp_server_mail_from', function(sender)
  if sender.email ~= '$sender' then
    kumo.reject(550, 'Sender is not approved')
  end
end)

kumo.on('smtp_server_rcpt_to', function(recipient)
  if recipient.email ~= '$recipient' then
    kumo.reject(550, 'Recipient is not approved')
  end
end)

kumo.on('smtp_server_message_received', function()
  local permit = io.open('$base/sending-enabled', 'r')
  if not permit then
    kumo.reject(550, 'Sending is disabled')
  end
  permit:close()
end)

kumo.on('get_egress_source', function(name)
  assert(name == 'postline-ipv4')
  return kumo.make_egress_source { name = name, source_address = '$source_ip', ehlo_domain = '$ehlo' }
end)

kumo.on('get_egress_pool', function(name)
  assert(name == 'postline')
  return kumo.make_egress_pool { name = name, entries = { { name = 'postline-ipv4' } } }
end)

kumo.on('get_queue_config', function()
  return kumo.make_queue_config { egress_pool = 'postline', max_age = '4 hours', max_message_rate = '3/m' }
end)

kumo.on('get_egress_path_config', function()
  return kumo.make_egress_path {
    ip_lookup_strategy = 'Ipv4Only', enable_tls = 'Required', connection_limit = 1,
    prohibited_hosts = { '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
      '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.168.0.0/16',
      '198.18.0.0/15', '224.0.0.0/3', '::/0', '$source_ip/32' },
  }
end)
EOF
install -m 0644 "$work/init.lua" "$kumo_policy"
runuser -u kumod -- /opt/kumomta/sbin/kumod --policy "$kumo_policy" --validate

stage='operator CLI and local handoff check'
rm -f -- "$base/sending-enabled"
printf '%s\n' "POSTLINE_SOURCE_IPV4=$source_ip" "POSTLINE_SENDER=$sender" \
    "POSTLINE_RECIPIENT=$recipient" > "$work/app.env"
install -m 0640 -o root -g "$owner" "$work/app.env" "$etc/postline-os.env"
cat > "$work/cli" <<EOF
#!/bin/sh
set -eu
umask 077
cd '$app'
exec '$venv/bin/python' -E -s -B -m engine.postline "\$@"
EOF
install -m 0755 "$work/cli" "$cli"
(
    cd -- "$app"
    runuser -u "$owner" -- "$venv/bin/python" -E -s -B -c 'from engine.postline import initialize_state; initialize_state()'
)
starting=true
systemctl unmask "$mta"
systemctl daemon-reload
systemctl start "$mta"
ready=false
for ((attempt = 0; attempt < 15; attempt++)); do
    listeners=$(ss -H -ltn "$ports" | awk '{print $4}')
    if [[ $listeners == 127.0.0.1:2525 ]]; then
        ready=true
        break
    fi
    [[ -z $listeners ]] || fail 'Unexpected SMTP listeners; expected only 127.0.0.1:2525.'
    sleep 1
done
[[ $ready == true ]] || fail 'KumoMTA did not become ready on loopback.'
runuser -u "$owner" -- "$cli" check-handoff
runuser -u "$owner" -- "$cli" status

stage='DNS, sender authentication and outbound SMTP preflight'
info "Checking provider PTR, sender DNS, and TCP 25/STARTTLS for ${#test_recipients[@]} controlled inbox(es). No mail will be sent."
(
    cd -- "$app"
    export POSTLINE_CF_TOKEN=${config[POSTLINE_CF_TOKEN]} POSTLINE_HETZNER_TOKEN=$hetzner_token
    "$venv/bin/python" -E -s -B - "$zone_id" "$return_mx" "$hetzner_id" "${test_recipients[@]}" <<'PY'
import os
import sys

from engine.direct_smtp import DeliveryBlocked, DeliveryRejected
from engine.pilot_dns import PilotDNSError
from engine.postline import Settings, _provision_delivery

try:
    mx = _provision_delivery(
        Settings.load(), zone_id=sys.argv[1], inbound_mx=sys.argv[2] or None,
        cf_token=os.environ['POSTLINE_CF_TOKEN'], hetzner_server_id=sys.argv[3],
        hetzner_token=os.environ['POSTLINE_HETZNER_TOKEN'],
        test_recipients=tuple(sys.argv[4:]),
    )
    print(f'postlineOs: Verified sender DNS and outbound STARTTLS; return MX: {mx}.')
except (DeliveryBlocked, DeliveryRejected, PilotDNSError) as error:
    sys.exit(f'postlineOs preflight: {error}')
except (OSError, ValueError):
    sys.exit('postlineOs preflight: installed configuration or local I/O is unavailable.')
PY
)

stage='enabling the verified local service'
systemctl enable "$mta"
if [[ $live == true ]]; then
    install -m 0644 /dev/null "$base/sending-enabled"
fi
touch "$etc/.installed"
starting=false

info "Installed private KumoMTA sender. Sending enabled: $live. No email was sent."
info 'Use sudo -u postline-os postline-os status, compose (interactive), or send --help (scripted).'
info 'A successful submission is queue acceptance, not confirmation of inbox delivery.'
