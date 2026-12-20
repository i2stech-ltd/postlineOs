#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

fail() { printf 'PostLineOs: %s\n' "$*" >&2; exit 1; }

owner_hint() {
    printf '%s\n' 'Fresh-install dashboard credentials: /etc/sendpower/owner-credentials (open only in a private root SSH session).'
    owner_recovery_hint
}

owner_recovery_hint() {
    printf '%s\n' 'To reset an existing owner password, run as root in an interactive SSH session on the VPS:' \
        '  cd /opt/sendpower/app && runuser -u sendpower -- /opt/sendpower/app/.venv/bin/python -E -s -B -m saas.security --db /var/lib/sendpower/saas.sqlite3 reset-password'
}

if [[ "${1:-}" == --help && $# == 1 ]]; then
    printf '%s\n' 'Usage: sudo -n bash postline-1click.sh [--upgrade] [--dashboard-host dashboard.example.com]' \
        '       sudo -n bash postline-1click.sh --pilot /path/to/pilot.json | --pilot-example' \
        'Supports Ubuntu 24.04 LTS and Debian 12/13 with systemd.' \
        'By default installs a private sandbox and sends no mail.' \
        '--dashboard-host publishes the authenticated dashboard with managed Caddy HTTPS.' \
        'First point the hostname at this VPS (DNS-only) and allow inbound TCP 80/443. Port 8000 stays private.' \
        'On an existing installation combine --upgrade with --dashboard-host; existing web servers are not replaced.' \
        '--upgrade replaces the runtime of an existing managed install only when live sending is verifiably off.' \
        'Run --pilot separately from --upgrade or --dashboard-host. It changes sender DNS and attempts one message to a consenting test recipient.' \
        'Pilot configuration must be root-owned and mode 0600.' \
        'By default the tester checks receipt manually; no recipient credentials are required and no sender identity is installed.' \
        'Existing pilot configurations with IMAP can still verify receipt automatically.' \
        '--pilot-example prints the manual configuration shape after sandbox installation. Neither option enables customer mail.'
    owner_hint
    exit 0
fi
pilot_args=()
upgrade=false
dashboard_host=''
if [[ $# == 1 && $1 == --pilot-example ]]; then
    pilot_args=(--example)
elif [[ $# == 2 && $1 == --pilot && $2 == /* ]]; then
    pilot_args=(-- "$2")
else
    while (( $# )); do
        case "$1" in
            --upgrade)
                [[ $upgrade == false ]] || fail 'Duplicate --upgrade argument.'
                upgrade=true
                shift ;;
            --dashboard-host)
                [[ -z $dashboard_host && $# -ge 2 ]] || fail 'Provide one public DNS hostname after --dashboard-host.'
                dashboard_host=${2,,}
                label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
                [[ ${#dashboard_host} -le 253 && $dashboard_host =~ ^($label\.)+$label$ && $dashboard_host =~ [a-z][a-z0-9-]*$ ]] \
                    || fail 'Use a DNS hostname without a URL, wildcard or port for --dashboard-host.'
                shift 2 ;;
            *) fail 'Unexpected argument. See --help.' ;;
        esac
    done
fi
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

files=(requirements.txt saas/{__init__,ai,app,autonomy,cli,config,dashboard,db,delivery,pilot,security,worker}.py
    saas/static/{index.html,dashboard.css,dashboard.js,logo.svg}
    engine/{cloudflare_client,direct_smtp,pilot_dns,pilot_receipt,smtp_submission}.py)
api_entry='uvicorn saas.app:create_app --factory --host 127.0.0.1 --port 8000 --no-proxy-headers --no-access-log'
worker_entry=saas.worker
env_file=$config/app.env
owner_credentials=$config/owner-credentials

prepare_owner_credentials() {
    python3 -I -B - "$owner_credentials" <<'PY' || fail 'Could not safely store the initial owner credentials.'
import os
import secrets
import sys
from pathlib import Path

path = Path(sys.argv[1])
pending = path.with_name(".owner-credentials.pending")
try:
    pending.unlink(missing_ok=True)
    if not os.path.lexists(path):
        try:
            fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write(f"Email: owner@postline.invalid\nPassword: {secrets.token_urlsafe(32)}\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.link(pending, path)
        finally:
            pending.unlink(missing_ok=True)
    for directory in (path.parent, path.parent.parent):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
except OSError:
    sys.exit(1)
PY
    [[ -f "$owner_credentials" && ! -L "$owner_credentials" \
        && $(stat -c '%u:%a:%h' "$owner_credentials") == 0:600:1 ]] \
        || fail 'Expected a root-owned 0600 initial owner credentials file, not a link.'
}

seed_owner() {
    local result
    if (cd -- "$app" && runuser -u "$owner" -- "$app/.venv/bin/python" -E -s -B -u \
        -m saas.security --db "$state/saas.sqlite3" seed-owner < "$owner_credentials") >/dev/null 2>&1; then
        owner_seeded=true
    else
        result=$?
        [[ $result == 3 ]] || fail 'Could not seed the managed dashboard owner; retry the installation.'
    fi
}

copy_runtime() {
    local target=$1 file
    install -d -m 0755 "$target" "$target/saas" "$target/saas/static" "$target/engine"
    for file in "${files[@]}"; do
        install -m 0644 "$source_dir/$file" "$target/$file"
    done
}

install_dependencies() (
    umask 022
    local runtime=$1 venv=$2
    python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 11))' || fail 'Python 3.11 or newer is required.'
    python3 -I -m venv "$venv"
    "$venv/bin/python" -I -m pip --isolated --disable-pip-version-check --no-input \
        --timeout 20 --retries 2 install -r "$runtime/requirements.txt"
    "$venv/bin/python" -I -m pip check
)

wait_for_api() {
    local attempt
    for (( attempt=1; attempt<=20; attempt++ )); do
        if systemctl is-active --quiet "$api" && curl --noproxy '*' --fail --silent --max-time 1 \
            --output /dev/null http://127.0.0.1:8000/v1/ready; then
            return 0
        fi
        sleep 1
    done
    return 1
}

wait_for_worker() {
    sleep 2
    systemctl is-active --quiet "$worker"
}

start_services() {
    systemctl start "$api"
    wait_for_api || fail 'The loopback API did not become ready; check the service journal.'
    if [[ "$upgrade" == true ]]; then
        require_upgrade_sandbox
    else
        stage='seeding the dashboard owner'
        seed_owner
        stage='starting the private sandbox'
    fi
    systemctl start "$worker"
    wait_for_worker || fail 'The worker did not stay active; check the service journal.'
}

verify_upgrade_sandbox() {
    [[ -d "$config" && ! -L "$config" && $(stat -c '%u:%a' "$config") == 0:700 \
        && -f "$env_file" && ! -L "$env_file" && $(stat -c '%u:%a' "$env_file") == 0:600 ]] || return 1
    python3 -I -B - "$env_file" "$app" "${old_runtime:-$app}" "${1:-}" "$dashboard_host" <<'PY' || return 1
from pathlib import Path
import re
import sys

try:
    text = Path(sys.argv[1]).read_bytes().decode("utf-8")
    if "\0" in text or "\\" in text or "\ufeff" in text:
        raise ValueError
    values = {}
    for line in text.split("\n"):
        line = line.strip(" \t\r")
        if not line or line.startswith(("#", ";")):
            continue
        key, sep, value = line.partition("=")
        key, value = key.rstrip(" \t"), value.strip(" \t")
        if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) or key in values:
            raise ValueError
        if value.startswith(("'", '"')):
            if len(value) < 2 or value[-1] != value[0] or value[0] in value[1:-1]:
                raise ValueError
            value = value[1:-1]
        values[key] = value
    if values.get("SAAS_LIVE_SENDING", "").lower() not in ("false", "no", "0"):
        raise ValueError
    paths = [values.get("SAAS_DB_PATH", "data/saas.sqlite3")]
    if key_file := values.get("SAAS_DIRECT_DKIM_KEY_FILE"):
        paths.append(key_file)
    for value in paths:
        path = Path(value)
        if not path.is_absolute():
            raise ValueError
        for part in (path, *path.parents):
            resolved = part.resolve()
            if any(part.is_relative_to(root) or resolved.is_relative_to(root) for root in sys.argv[2:4]):
                raise ValueError
    if sys.argv[4]:
        work = Path(sys.argv[4])
        origin = f"https://{sys.argv[5]}"
        previous = values.get("SAAS_PUBLIC_ORIGIN", "http://127.0.0.1:8000")
        trust = values.get("SAAS_TRUST_LOOPBACK_PROXY", "false").lower()
        if previous not in ("http://127.0.0.1:8000", origin) or trust not in ("false", "0", "no", "true", "1", "yes"):
            sys.exit("Existing dashboard settings were left unchanged; use the configured HTTPS proxy or restore the defaults.")
        (work / "previous.env").write_bytes(text.encode())
        if previous == origin and trust in ("true", "1", "yes"):
            (work / "next.env").write_bytes(text.encode())
        else:
            lines = [line for line in text.split("\n") if line.partition("=")[0].strip(" \t\r")
                     not in ("SAAS_PUBLIC_ORIGIN", "SAAS_TRUST_LOOPBACK_PROXY")]
            (work / "next.env").write_text("\n".join(lines).rstrip("\n")
                + f"\nSAAS_PUBLIC_ORIGIN={origin}\nSAAS_TRUST_LOOPBACK_PROXY=true\n")
except (OSError, RuntimeError, ValueError):
    sys.exit(1)
PY
    verify_service_definitions
}

verify_service_definitions() {
    local unit entry exe="$app/.venv/bin/python" properties
    for unit in "$api" "$worker"; do
        [[ -f "$units/$unit" && ! -L "$units/$unit" \
            && $(stat -c '%u:%a' "$units/$unit") == 0:644 ]] || return 1
        entry=$api_entry
        [[ "$unit" != "$worker" ]] || entry=$worker_entry
        properties=$(systemctl show -p FragmentPath -p NeedDaemonReload -p EnvironmentFiles \
            -p UnsetEnvironment -p WorkingDirectory -p ExecStart "$unit") || return 1
        properties=$'\n'$properties$'\n'
        [[ "$properties" == *$'\n'"FragmentPath=$units/$unit"$'\n'* \
            && "$properties" == *$'\nNeedDaemonReload=no\n'* \
            && "$properties" == *$'\n'"EnvironmentFiles=$env_file (ignore_errors=no)"$'\n'* \
            && "$properties" == *$'\nUnsetEnvironment=\n'* \
            && "$properties" == *$'\n'"WorkingDirectory=$app"$'\n'* \
            && "$properties" == *$'\n'"ExecStart={ path=$exe ; argv[]=$exe -E -s -B -u -m $entry ; ignore_errors=no ; "* ]] || return 1
    done
}

require_upgrade_sandbox() {
    verify_upgrade_sandbox || fail 'Cannot verify that live sending is off with the existing managed configuration and services; upgrade refused.'
}

restore_services() {
    local unit
    verify_upgrade_sandbox || return 1
    for unit in "${previously_active[@]}"; do
        systemctl reset-failed "$unit" || return 1
        systemctl start "$unit" || return 1
        case "$unit" in
            "$api") wait_for_api || return 1 ;;
            "$worker") wait_for_worker || return 1 ;;
        esac
    done
}

restore_app() {
    [[ -d "$work/previous" ]] || return 0
    if [[ -e "$app" || -L "$app" ]]; then
        mv -T -- "$app" "$work/rejected" || return 1
    fi
    mv -T -- "$work/previous" "$app"
}

upgrade_cleanup() {
    local result=$?
    trap '' HUP INT TERM
    if (( result != 0 )); then
        printf 'PostLineOs: upgrade stopped while %s (exit %d).\n' "$stage" "$result" >&2
        if [[ "$stopping" == true ]]; then
            if ! systemctl stop "$worker" "$api" || ! restore_app; then
                printf 'PostLineOs: could not restore the previous runtime safely; inspect %s.\n' "$work" >&2
                return
            fi
            if restore_services; then
                printf '%s\n' 'PostLineOs: previous runtime restored.' >&2
            else
                systemctl stop "$worker" "$api" || true
                printf '%s\n' 'PostLineOs: previous app is in place, but its services could not be restored safely.' >&2
            fi
        fi
        [[ -z "$work" ]] || rm -rf --one-file-system -- "$work" || true
    fi
}

upgrade_runtime() (
    stage='staging the new runtime'
    work=''
    stopping=false
    old_runtime=''
    previously_active=()
    [[ -d "$app" && ! -L "$app" && $(stat -c '%u:%a' "$app") == 0:755 \
        && -x "$app/.venv/bin/python" ]] || fail 'Expected an existing managed application and virtual environment.'
    if [[ -L "$app/.venv" ]]; then
        target=$(readlink -- "$app/.venv")
        generation=${target%/venv}
        [[ "$target" == "$generation/venv" && "$generation" == "$base/"* \
            && ${generation#"$base/"} =~ ^\.runtime\.[[:alnum:]]{8}$ \
            && -d "$generation" && ! -L "$generation" && $(stat -c '%u:%a' "$generation") == 0:755 ]] \
            || fail 'Expected a managed virtual environment.'
        old_runtime=$generation
    fi
    require_upgrade_sandbox
    trap upgrade_cleanup EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    work=$(mktemp -d "$base/.runtime.XXXXXXXX")
    copy_runtime "$work/next"
    install_dependencies "$work/next" "$work/venv"
    ln -s -- "$work/venv" "$work/next/.venv"
    chmod 0755 "$work"

    stage='stopping the managed services'
    require_upgrade_sandbox
    for unit in "$api" "$worker"; do
        active=$(systemctl show -p ActiveState --value "$unit")
        case "$active" in
            active) previously_active+=("$unit") ;;
            inactive|failed) ;;
            *) fail "Cannot upgrade while $unit is changing state." ;;
        esac
    done
    stopping=true
    systemctl stop "$worker" "$api"
    require_upgrade_sandbox
    stage='activating the staged runtime'
    mv -T -- "$app" "$work/previous"
    mv -T -- "$work/next" "$app"
    start_services
    wait_for_api || fail 'The loopback API did not stay ready after the worker started.'
    trap - EXIT HUP INT TERM
    if ! rm -rf --one-file-system -- "$work/previous" || { [[ -n "$old_runtime" ]] && ! rm -rf --one-file-system -- "$old_runtime"; }; then
        printf '%s\n' 'PostLineOs: upgraded, but could not remove all of the previous runtime.' >&2
    fi
    printf '%s\n' 'PostLineOs managed runtime upgraded. Configuration, state, and service definitions were left in place. Live sending remains off.'
)

publish_dashboard() (
    local_work=$(mktemp -d "$config/.dashboard.XXXXXXXX")
    dashboard_unit=postline-dashboard.service
    caddyfile=$config/dashboard.Caddyfile
    new_proxy=false
    proxy_start_attempted=false
    started_existing_proxy=false
    masked_packages=()
    env_changed=false
    abandon_publication() {
        local result=$?
        trap '' HUP INT TERM
        if (( result != 0 )); then
            if [[ $new_proxy == true ]]; then
                if [[ $proxy_start_attempted == false ]] || systemctl disable --now "$dashboard_unit"; then
                    rm -f -- "$units/$dashboard_unit" "$caddyfile"
                    systemctl daemon-reload || true
                else
                    printf 'PostLineOs: could not disable %s; inspect the service before retrying.\n' "$dashboard_unit" >&2
                fi
            elif [[ $started_existing_proxy == true ]]; then
                systemctl stop "$dashboard_unit" || printf 'PostLineOs: could not stop %s.\n' "$dashboard_unit" >&2
            fi
            if (( ${#masked_packages[@]} )); then
                if ! systemctl disable "${masked_packages[@]}" || ! systemctl unmask "${masked_packages[@]}"; then
                    printf '%s\n' 'PostLineOs: could not restore the packaged Caddy unit settings; inspect systemctl status before retrying.' >&2
                fi
            fi
            if [[ $env_changed == true ]]; then
                if cmp -s "$env_file" "$local_work/next.env"; then
                    if ! mv -T -- "$local_work/previous.env" "$env_file"; then
                        printf 'PostLineOs: could not restore the environment; backup kept at %s.\n' "$local_work/previous.env" >&2
                        return
                    fi
                    if ! systemctl restart "$api" || ! wait_for_api; then
                        printf '%s\n' 'PostLineOs: restored the previous settings, but the API needs attention.' >&2
                    fi
                else
                    printf 'PostLineOs: environment changed during publication; backup kept at %s.\n' "$local_work/previous.env" >&2
                    return
                fi
            fi
        fi
        rm -rf -- "$local_work"
    }
    trap abandon_publication EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    verify_upgrade_sandbox "$local_work" || fail 'Cannot safely apply public dashboard settings to this managed sandbox.'
    getent ahosts "$dashboard_host" >/dev/null || fail "Publish a DNS-only A or AAAA record for $dashboard_host first."

    cat > "$local_work/Caddyfile" <<EOF
{
    admin off
}
$dashboard_host {
    header Strict-Transport-Security "max-age=31536000"
    reverse_proxy 127.0.0.1:8000 {
        header_up X-Forwarded-For {remote_host}
        header_up X-Forwarded-Proto https
        header_up X-Forwarded-Host $dashboard_host
        header_up -Forwarded
    }
}
EOF
    cat > "$local_work/unit" <<EOF
[Unit]
Description=PostLineOs public HTTPS dashboard
After=network-online.target $api
Wants=network-online.target

[Service]
Type=exec
User=caddy
Group=caddy
LoadCredential=Caddyfile:$caddyfile
Environment=HOME=/var/lib/postline-dashboard
StateDirectory=postline-dashboard
StateDirectoryMode=0700
ExecStart=/usr/bin/caddy run --config %d/Caddyfile --adapter caddyfile
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
UMask=0077
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
    if [[ -e "$units/$dashboard_unit" || -L "$units/$dashboard_unit" || -e "$caddyfile" || -L "$caddyfile" ]]; then
        [[ -f "$units/$dashboard_unit" && ! -L "$units/$dashboard_unit" && -f "$caddyfile" && ! -L "$caddyfile" ]] \
            && cmp -s "$units/$dashboard_unit" "$local_work/unit" && cmp -s "$caddyfile" "$local_work/Caddyfile" \
            || fail 'An existing dashboard configuration differs; it was left unchanged.'
    else
        if systemctl cat "$dashboard_unit" >/dev/null 2>&1 || systemctl is-enabled --quiet caddy.service caddy-api.service; then
            fail 'An existing web service needs to be configured separately; no proxy was changed.'
        fi
        listeners=$(ss -H -ltn '( sport = :80 or sport = :443 )') || fail 'Could not check TCP ports 80 and 443.'
        [[ -z $listeners ]] || fail 'TCP port 80 or 443 is already in use; no proxy was changed.'
        if ! command -v caddy >/dev/null; then
            for packaged in caddy.service caddy-api.service; do
                if [[ -L "$units/$packaged" && "$units/$packaged" -ef /dev/null ]]; then
                    continue
                fi
                [[ ! -e "$units/$packaged" && ! -L "$units/$packaged" ]] \
                    || fail "Existing unit definition for $packaged was left unchanged."
                masked_packages+=("$packaged")
            done
            if (( ${#masked_packages[@]} )); then
                systemctl mask "${masked_packages[@]}"
            fi
            (
                umask 022
                export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
                apt-get -o Acquire::Retries=2 -o APT::Update::Error-Mode=any update
                apt-get -y --no-remove --no-install-recommends -o Acquire::Retries=2 install caddy
            )
        fi
        caddy adapt --validate --adapter caddyfile --config "$local_work/Caddyfile" >/dev/null
        new_proxy=true
        install -m 0600 "$local_work/Caddyfile" "$caddyfile"
        install -m 0644 "$local_work/unit" "$units/$dashboard_unit"
        systemctl daemon-reload
    fi

    cmp -s "$local_work/previous.env" "$env_file" || fail 'Application settings changed; no dashboard settings were applied.'
    if ! cmp -s "$local_work/previous.env" "$local_work/next.env"; then
        cp -- "$local_work/next.env" "$local_work/activate.env"
        mv -T -- "$local_work/activate.env" "$env_file"
        env_changed=true
        systemctl restart "$api"
        wait_for_api || fail 'The loopback API did not become ready with the HTTPS origin.'
    fi
    if [[ $new_proxy == false ]] && ! systemctl is-active --quiet "$dashboard_unit"; then
        started_existing_proxy=true
    fi
    proxy_start_attempted=true
    systemctl start "$dashboard_unit"
    for (( attempt=0; attempt<30; attempt++ )); do
        if response=$(curl --noproxy '*' --fail --silent --max-time 3 \
            --resolve "$dashboard_host:443:127.0.0.1" "https://$dashboard_host/v1/ready") \
            && [[ $response == '{"status":"ok"}' ]]; then
            systemctl enable "$dashboard_unit"
            printf 'PostLineOs dashboard: https://%s (HTTPS verified from the VPS; check it from your browser).\n' "$dashboard_host"
            return 0
        fi
        sleep 3
    done
    fail "Could not verify dashboard HTTPS. Check the DNS-only record, inbound TCP 80/443 and journalctl -u $dashboard_unit."
)

for file in "${files[@]}"; do
    [[ -f "$source_dir/$file" && ! -L "$source_dir/$file" ]] || fail "Missing regular runtime file: $file."
done

exec 9>/run/lock/sendpower-bootstrap.lock
flock -n 9 || fail 'Another PostLineOs installation is running.'
if [[ -e "$base" || -L "$base" ]]; then
    [[ -d "$base" && ! -L "$base" && -f "$base/.managed" && ! -L "$base/.managed" \
        && $(stat -c '%u:%a' "$base") == 0:755 ]] || fail 'Refusing to overwrite /opt/sendpower.'
    if [[ -e "$base/.installed" || -L "$base/.installed" ]]; then
        [[ -f "$base/.installed" && ! -L "$base/.installed" ]] || fail 'Invalid managed installation marker.'
        if [[ "$upgrade" == true ]]; then
            upgrade_runtime
            if [[ -n $dashboard_host ]]; then
                publish_dashboard
            fi
        else
            [[ -z $dashboard_host ]] || fail 'Use --upgrade with --dashboard-host on the existing installation.'
            printf '%s\n' 'PostLineOs is already installed; configuration and services were left unchanged. Use --upgrade to replace the runtime.'
            run_pilot_if_requested
        fi
        exit 0
    fi
    [[ "$upgrade" == false ]] || fail '--upgrade requires a completed managed installation.'
else
    [[ "$upgrade" == false ]] || fail '--upgrade requires a completed managed installation.'
    for path in /opt/postline-os /etc/postline-os /var/lib/postline-os "$units/postline-os.service"; do
        [[ ! -e "$path" && ! -L "$path" ]] || fail "Legacy PostLine OS installation found at $path; it was not changed. Use a clean VPS or migrate it separately."
    done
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
    printf '%s\n' 'PostLineOs sandbox bootstrap' > "$base/.managed"
fi

stage='installing packages'
activating=false
owner_seeded=false
cleanup() {
    local result=$?
    trap '' HUP INT TERM
    if (( result != 0 )); then
        if [[ "$activating" == true ]]; then
            systemctl disable --now "$worker" "$api" >/dev/null 2>&1 || true
        fi
        printf 'PostLineOs: bootstrap stopped while %s (exit %d).\n' "$stage" "$result" >&2
    fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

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
        'default_transport = error:PostLineOs sandbox delivery disabled' \
        'relay_transport = error:PostLineOs sandbox delivery disabled' \
        'enable_long_queue_ids = yes' \
        'smtp_tls_security_level = verify' 'smtp_tls_CAfile = /etc/ssl/certs/ca-certificates.crt'
    postfix check
    touch "$base/.postfix-sandbox"
fi

stage='provisioning the application'
if ! getent passwd "$owner" >/dev/null; then
    useradd --system --user-group --no-create-home --home-dir "$state" \
        --shell /usr/sbin/nologin "$owner"
fi
if [[ ! -e "$config" && ! -L "$config" ]]; then
    install -d -m 0700 "$config"
fi
[[ -d "$config" && ! -L "$config" && $(stat -c '%u:%a' "$config") == 0:700 ]] \
    || fail 'Expected a root-owned 0700 configuration directory, not a link.'
sandbox_env=$(cat <<EOF
SAAS_PUBLIC_ORIGIN=http://127.0.0.1:8000
SAAS_DB_PATH=$state/saas.sqlite3
SAAS_DELIVERY_TRANSPORT=postfix
SAAS_LIVE_SENDING=false
EOF
)
if [[ ! -e "$env_file" && ! -L "$env_file" ]]; then
    env_tmp=$(mktemp "$config/.app.env.XXXXXXXX")
    printf '%s\n' "$sandbox_env" > "$env_tmp"
    mv -T -- "$env_tmp" "$env_file"
fi
[[ -f "$env_file" && ! -L "$env_file" \
    && $(stat -c '%u:%a' "$env_file") == 0:600 ]] || fail 'Expected a root-owned 0600 environment file.'
[[ $(cat "$env_file") == "$sandbox_env" ]] || fail 'Environment changed before the sandbox install completed; it was left unchanged.'

if [[ -f "$units/$api" && -f "$units/$worker" ]] \
    && { systemctl is-active --quiet "$api" || systemctl is-active --quiet "$worker"; }; then
    verify_service_definitions || fail 'Cannot safely resume the managed sandbox while its services are active.'
    activating=true
    systemctl stop "$worker" "$api"
fi
listeners=$(ss -H -ltn 'sport = :8000')
[[ -z "$listeners" ]] || fail 'TCP port 8000 is already in use.'

[[ ! -L "$app" && ! -L "$app/saas" ]] || fail 'Expected a managed application directory.'
copy_runtime "$app"
rm -f -- "$app/saas/billing.py" "$app/saas/billing.pyc"
if [[ ! -L "$app/saas/__pycache__" && -d "$app/saas/__pycache__" ]]; then
    rm -f -- "$app/saas/__pycache__"/billing.*.pyc
fi
stage='installing Python dependencies'
install_dependencies "$app" "$app/.venv"

write_unit() {
    local name=$1 entry_point=$2 after=$3 unit_tmp
    unit_tmp=$(mktemp "$units/.${name}.XXXXXXXX")
    cat > "$unit_tmp" <<EOF
[Unit]
Description=PostLineOs $name
After=$after

[Service]
Type=exec
User=$owner
Group=$owner
WorkingDirectory=$app
EnvironmentFile=$env_file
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

stage='preparing initial owner credentials'
prepare_owner_credentials
stage='starting the private sandbox'
write_unit "$api" "$api_entry" network.target
write_unit "$worker" "$worker_entry" "network.target $api"
systemctl daemon-reload
activating=true
start_services
systemctl enable "$api" "$worker"
touch "$base/.installed"
activating=false
printf '%s\n' 'PostLineOs sandbox is running at http://127.0.0.1:8000 (VPS loopback only).' \
    'The default Postfix instance is installed and masked. Customer sending is disabled.'
if [[ $owner_seeded == true ]]; then
    owner_hint
else
    printf '%s\n' 'The existing dashboard owner was left unchanged.'
    owner_recovery_hint
fi
if [[ -n $dashboard_host ]]; then
    publish_dashboard
fi
run_pilot_if_requested
