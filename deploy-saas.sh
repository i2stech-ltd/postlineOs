#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

fail() { printf 'SendPower: %s\n' "$*" >&2; exit 1; }

if [[ "${1:-}" == --help && $# == 1 ]]; then
    printf '%s\n' 'Usage on a Linux VPS: sudo -n bash deploy-saas.sh [--pilot /path/to/pilot.json | --pilot-example]' \
        'Supports Ubuntu 24.04 LTS and Debian 12/13 with systemd.' \
        'By default installs a private sandbox and sends no mail.' \
        '--pilot configures DNS with a scoped Cloudflare token or a Global API Key plus account email.' \
        'It installs the default sender only after verifying one message in the controlled inbox. Configuration must be root-owned and mode 0600.' \
        '--pilot-example prints the configuration shape after sandbox installation. Neither option enables customer mail.'
    exit 0
fi
pilot_args=()
case $# in
    0) ;;
    1) [[ "$1" == --pilot-example ]] || fail 'Unexpected argument. See --help.'
       pilot_args=(--example) ;;
    2) [[ "$1" == --pilot && "$2" == /* ]] || fail 'Use --pilot followed by an absolute JSON file path.'
       pilot_args=(-- "$2") ;;
    *) fail 'Unexpected arguments. See --help.' ;;
esac
[[ $EUID == 0 ]] || fail 'Run as root on the VPS (sudo -n).'
[[ -r /etc/os-release && -d /run/systemd/system ]] || fail 'A Linux host booted with systemd is required.'
. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
    ubuntu:24.04|debian:12|debian:13) ;;
    *) fail 'Unsupported OS. Use Ubuntu 24.04 LTS or Debian 12/13.' ;;
esac
exec </dev/null

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
base=/opt/sendpower
config=/etc/sendpower
state=/var/lib/sendpower
units=/etc/systemd/system
app=$base/app
owner=sendpower
api=sendpower-api.service
worker=sendpower-worker.service

run_pilot_if_requested() {
    if (( ${#pilot_args[@]} == 0 )); then
        return 0
    fi
    [[ -d "$app" && ! -L "$app" && $(stat -c '%u:%a' "$app") == 0:755 \
        && -f "$app/saas/pilot.py" && -x "$app/.venv/bin/python" ]] \
        || fail 'This installation does not include the mail pilot; use a fresh managed installation.'
    (cd -- "$app" && "$app/.venv/bin/python" -E -s -B -u -m saas.pilot "${pilot_args[@]}")
}

files=(requirements.txt saas/{__init__,ai,app,billing,config,dashboard,db,pilot,security,worker}.py
    saas/static/{index.html,dashboard.css,dashboard.js,logo.svg}
    engine/{cloudflare_client,direct_smtp,pilot_dns,pilot_receipt,smtp_submission}.py)
for file in "${files[@]}"; do
    [[ -f "$source_dir/$file" && ! -L "$source_dir/$file" ]] || fail "Missing regular runtime file: $file."
done

exec 9>/run/lock/sendpower-bootstrap.lock
flock -n 9 || fail 'Another SendPower installation is running.'
if [[ -e "$base" || -L "$base" ]]; then
    [[ -d "$base" && ! -L "$base" && -f "$base/.managed" && ! -L "$base/.managed" \
        && $(stat -c '%u:%a' "$base") == 0:755 ]] || fail 'Refusing to overwrite /opt/sendpower.'
    if [[ -f "$base/.installed" ]]; then
        printf '%s\n' 'SendPower is already installed; configuration and services were left unchanged.'
        run_pilot_if_requested
        exit 0
    fi
else
    for path in "$config" "$state" /etc/postfix /usr/sbin/sendmail "$units/$api" "$units/$worker"; do
        [[ ! -e "$path" && ! -L "$path" ]] || fail "Existing configuration at $path; use a clean VPS."
    done
    if getent passwd "$owner" >/dev/null || getent group "$owner" >/dev/null; then
        fail 'The sendpower user or group already exists.'
    fi
    for unit in "$api" "$worker" postfix.service postfix@.service; do
        if [[ -L "$units/$unit" ]] || systemctl cat "$unit" >/dev/null 2>&1; then
            fail "Existing service definition for $unit; use a clean VPS."
        fi
    done
    if command -v ss >/dev/null; then
        listeners=$(ss -H -ltn '( sport = :25 or sport = :8000 )')
        [[ -z "$listeners" ]] || fail 'TCP port 25 or 8000 is already in use.'
    fi
    install -d -m 0755 "$base"
    printf '%s\n' 'SendPower sandbox bootstrap' > "$base/.managed"
fi

stage='installing packages'
activating=false
cleanup() {
    local result=$?
    if (( result != 0 )); then
        if [[ "$activating" == true ]]; then
            printf 'SendPower: recent startup journal for %s:\n' "$starting_unit" >&2
            journalctl --quiet --no-pager --boot --since "@$startup_epoch" \
                --lines=25 --unit="$starting_unit" >&2 || true
            systemctl disable --now "$worker" "$api" >/dev/null 2>&1 || true
        fi
        printf 'SendPower: bootstrap stopped while %s (exit %d).\n' "$stage" "$result" >&2
    fi
}
trap cleanup EXIT

export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
if [[ ! -f "$base/.postfix-sandbox" ]]; then
    systemctl mask postfix.service postfix@.service
    printf '%s\n' 'postfix postfix/main_mailer_type select Local only' \
        | debconf-set-selections
    (
        umask 022
        apt-get -o Acquire::Retries=2 -o APT::Update::Error-Mode=any update
        apt-get -y --no-remove --no-install-recommends -o Acquire::Retries=2 \
            -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
            install ca-certificates curl iproute2 python3 python3-venv postfix
    )

    stage='configuring the disabled Postfix instance'
    postconf -e 'inet_interfaces = loopback-only' 'inet_protocols = ipv4' \
        'mynetworks = 127.0.0.1/32' 'relayhost =' \
        'smtpd_relay_restrictions = reject' 'smtpd_recipient_restrictions = reject' \
        'smtpd_sender_restrictions = reject' 'authorized_submit_users = root' \
        'default_transport = error:SendPower sandbox delivery disabled' \
        'relay_transport = error:SendPower sandbox delivery disabled' \
        'smtp_tls_security_level = verify' 'smtp_tls_CAfile = /etc/ssl/certs/ca-certificates.crt'
    postfix check
    touch "$base/.postfix-sandbox"
fi

stage='provisioning the application'
listeners=$(ss -H -ltn 'sport = :8000')
[[ -z "$listeners" ]] || fail 'TCP port 8000 is already in use.'
if ! getent passwd "$owner" >/dev/null; then
    useradd --system --user-group --no-create-home --home-dir "$state" \
        --shell /usr/sbin/nologin "$owner"
fi
install -d -m 0755 "$app" "$app/saas" "$app/saas/static" "$app/engine"
for file in "${files[@]}"; do
    install -m 0644 "$source_dir/$file" "$app/$file"
done

install -d -m 0700 "$config"
sandbox_env=$(cat <<EOF
SAAS_PUBLIC_ORIGIN=http://127.0.0.1:8000
SAAS_DB_PATH=$state/saas.sqlite3
SAAS_DELIVERY_TRANSPORT=postfix
SAAS_LIVE_SENDING=false
EOF
)
if [[ ! -e "$config/app.env" && ! -L "$config/app.env" ]]; then
    env_tmp=$(mktemp "$config/.app.env.XXXXXXXX")
    printf '%s\n' "$sandbox_env" > "$env_tmp"
    mv -T -- "$env_tmp" "$config/app.env"
fi
[[ -f "$config/app.env" && ! -L "$config/app.env" \
    && $(stat -c '%u:%a' "$config/app.env") == 0:600 ]] || fail 'Expected a root-owned 0600 environment file.'
[[ $(cat "$config/app.env") == "$sandbox_env" ]] || fail 'Environment changed before the sandbox install completed; it was left unchanged.'

stage='installing Python dependencies'
(
    umask 022
    python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 11))' || fail 'Python 3.11 or newer is required.'
    python3 -I -m venv "$app/.venv"
    "$app/.venv/bin/python" -I -m pip --isolated --disable-pip-version-check --no-input \
        --timeout 20 --retries 2 install -r "$app/requirements.txt"
    "$app/.venv/bin/python" -I -m pip check
)

write_unit() {
    local name=$1 entry_point=$2 after=$3 unit_tmp
    unit_tmp=$(mktemp "$units/.${name}.XXXXXXXX")
    cat > "$unit_tmp" <<EOF
[Unit]
Description=SendPower $name
After=$after

[Service]
Type=exec
User=$owner
Group=$owner
WorkingDirectory=$app
EnvironmentFile=$config/app.env
ExecStart=$app/.venv/bin/python -E -s -B -u -m $entry_point
StateDirectory=sendpower
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
Restart=on-failure
RestartSec=3s
TimeoutStopSec=15s

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "$unit_tmp"
    mv -T -- "$unit_tmp" "$units/$name"
}

stage='starting the private sandbox'
write_unit "$api" 'uvicorn saas.app:create_app --factory --host 127.0.0.1 --port 8000 --no-proxy-headers --no-access-log' network.target
write_unit "$worker" saas.worker "network.target $api"
systemctl daemon-reload
startup_epoch=$(date +%s)
starting_unit=$api
activating=true
systemctl start "$api"
ready=false
for (( attempt=1; attempt<=20; attempt++ )); do
    if systemctl is-active --quiet "$api" && curl --noproxy '*' --fail --silent --max-time 1 \
        --output /dev/null http://127.0.0.1:8000/; then
        ready=true
        break
    fi
    sleep 1
done
[[ "$ready" == true ]] || fail 'The loopback dashboard did not become ready.'
starting_unit=$worker
systemctl start "$worker"
sleep 2
systemctl is-active --quiet "$worker" || fail 'The worker did not stay active.'
systemctl enable "$api" "$worker"
touch "$base/.installed"
activating=false
printf '%s\n' 'SendPower sandbox is running at http://127.0.0.1:8000 (VPS loopback only).' \
    'The default Postfix instance is installed and masked. Customer sending is disabled.'
run_pilot_if_requested
