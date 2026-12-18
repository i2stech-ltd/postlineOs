#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

setup() {
    export MOCK_ROOT="$tmp/$1"
    mkdir -p "$MOCK_ROOT"/{bin,checkout,etc/systemd/system,opt,run/lock,run/systemd/system,var/lib,usr/sbin}
    printf '%s\n' 'ID=debian' 'VERSION_ID=13' > "$MOCK_ROOT/etc/os-release"
    cp -R "$repo/saas" "$MOCK_ROOT/checkout/"
    mkdir "$MOCK_ROOT/checkout/engine"
    cp "$repo"/engine/{cloudflare_client,direct_smtp,pilot_dns,pilot_receipt,smtp_submission}.py "$MOCK_ROOT/checkout/engine/"
    cp "$repo/requirements.txt" "$MOCK_ROOT/checkout/"
    printf '%s\n' 'not part of the deployment' > "$MOCK_ROOT/checkout/config.env"
    sed -e "s|^export PATH=|export PATH=$MOCK_ROOT/bin:|" \
        -e 's/\$EUID == 0/1 == 1/' -e "s/== 0:/== $(id -u):/g" \
        -e "s|/etc/os-release|$MOCK_ROOT/etc/os-release|g" \
        -e "s|/run/systemd/system|$MOCK_ROOT/run/systemd/system|g" \
        -e "s|/run/lock/sendpower|$MOCK_ROOT/run/lock/sendpower|g" \
        -e "s|/etc/postfix|$MOCK_ROOT/etc/postfix|g" \
        -e "s|/usr/sbin/sendmail|$MOCK_ROOT/usr/sbin/sendmail|g" \
        -e "s|^base=/opt/sendpower|base=$MOCK_ROOT/opt/sendpower|" \
        -e "s|^config=/etc/sendpower|config=$MOCK_ROOT/etc/sendpower|" \
        -e "s|^state=/var/lib/sendpower|state=$MOCK_ROOT/var/lib/sendpower|" \
        -e "s|^units=/etc/systemd/system|units=$MOCK_ROOT/etc/systemd/system|" \
        "$repo/deploy-saas.sh" > "$MOCK_ROOT/checkout/deploy-saas.sh"
    cat > "$MOCK_ROOT/bin/mock" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
command_name=${0##*/}
printf '%s %s\n' "$command_name" "$*" >> "$MOCK_ROOT/commands"
case "$command_name" in
    apt-get)
        [[ $DEBIAN_FRONTEND == noninteractive ]]
        [[ ${MOCK_APT_FAIL:-false} == false ]]
        ;;
    debconf-set-selections)
        read -r selection
        [[ "$selection" == 'postfix postfix/main_mailer_type select Local only' ]]
        ;;
    getent)
        [[ -f "$MOCK_ROOT/account" ]]
        ;;
    useradd)
        touch "$MOCK_ROOT/account"
        ;;
    ss)
        [[ ${MOCK_PORT_BUSY:-false} != true ]] || printf '%s\n' 'LISTEN 0 64 127.0.0.1:8000'
        ;;
    python3)
        if [[ "${2:-}" == -m ]]; then
            [[ $(umask) == 0022 ]]
            mkdir -p "$4/bin"
            ln -sf "$MOCK_ROOT/bin/mock" "$4/bin/python"
        fi
        ;;
    python)
        if [[ ${6:-} == saas.pilot ]]; then
            [[ -f "$MOCK_ROOT/opt/sendpower/.installed" ]]
            [[ -f "$MOCK_ROOT/run/sendpower-worker.service" ]]
            [[ ${MOCK_PILOT_FAIL:-false} == false ]]
        fi
        ;;
    systemctl)
        case "$1" in
            cat) exit 1 ;;
            start) touch "$MOCK_ROOT/run/$2" ;;
            is-active)
                [[ -f "$MOCK_ROOT/run/$3" ]]
                [[ $3 != sendpower-worker.service || ${MOCK_WORKER_FAIL:-false} == false ]]
                ;;
            disable) rm -f "$MOCK_ROOT/run/$3" "$MOCK_ROOT/run/$4" ;;
        esac
        ;;
    curl)
        [[ ${MOCK_HEALTH_FAIL:-false} == false ]]
        ;;
    journalctl)
        [[ $* == *'--boot --since @'*'--lines=25 --unit='* ]]
        printf 'Mock startup journal for %s\n' "${!#}"
        ;;
esac
EOF
    chmod 0755 "$MOCK_ROOT/bin/mock"
    for command in apt-get debconf-set-selections getent useradd ss python3 systemctl curl postconf postfix sleep journalctl; do
        ln -s mock "$MOCK_ROOT/bin/$command"
    done
    : > "$MOCK_ROOT/commands"
}

run_installer() {
    bash "$MOCK_ROOT/checkout/deploy-saas.sh" "$@" > "$MOCK_ROOT/output" 2>&1
}

expect_failure() {
    if run_installer; then
        printf '%s\n' 'Expected installer failure' >&2
        exit 1
    fi
    [[ $(< "$MOCK_ROOT/output") == *"$1"* ]]
}

setup success
run_installer || { cat "$MOCK_ROOT/output"; exit 1; }
base="$MOCK_ROOT/opt/sendpower"
config="$MOCK_ROOT/etc/sendpower"
units="$MOCK_ROOT/etc/systemd/system"
commands=$(< "$MOCK_ROOT/commands")
[[ "$commands" == *'systemctl mask postfix.service postfix@.service'*'apt-get '* ]]
[[ "$commands" == *'install ca-certificates curl iproute2 python3 python3-venv postfix'* ]]
[[ "$commands" == *'inet_interfaces = loopback-only'*'relayhost ='*'smtpd_relay_restrictions = reject'*'default_transport = error:'* ]]
[[ "$commands" != *'systemctl start postfix'* && "$commands" != *'systemctl unmask'* ]]
[[ "$commands" == *'pip --isolated --disable-pip-version-check --no-input'*'pip check'* ]]
[[ "$commands" == *'systemctl start sendpower-api.service'*'http://127.0.0.1:8000/'*'systemctl start sendpower-worker.service'*'systemctl enable sendpower-api.service sendpower-worker.service'* ]]
[[ $(< "$config/app.env") == *"SAAS_DB_PATH=$MOCK_ROOT/var/lib/sendpower/saas.sqlite3"*'SAAS_DELIVERY_TRANSPORT=postfix'*'SAAS_LIVE_SENDING=false' ]]
[[ $(stat -c %a "$config/app.env") == 600 && ! -e "$base/app/config.env" && ! -e "$base/app/data" ]]
[[ $(< "$units/sendpower-api.service") == *'--host 127.0.0.1 --port 8000'* ]]
for unit in "$units"/*.service; do
    [[ $(< "$unit") == *'Type=exec'*'User=sendpower'*'StateDirectoryMode=0700'*'ProtectSystem=strict'* ]]
done
if [[ ${VERIFY_SYSTEMD_UNITS:-false} == true ]]; then
    systemd-analyze --man=no --generators=no verify "$units"/*.service
fi
if [[ ${VERIFY_STAGED_RUNTIME:-false} == true ]]; then
    (
        cd -- "$base/app"
        mapfile -t sandbox_env < "$config/app.env"
        env -i PATH="$PATH" "${sandbox_env[@]}" "${STAGED_PYTHON:-python3}" -E -s -B - <<'PY'
from fastapi.testclient import TestClient

from saas.app import create_app
from saas.worker import process_once

app = create_app()
assert not app.state.settings.live_sending
assert not process_once(app.state.db, app.state.settings)
with TestClient(app, base_url="http://127.0.0.1:8000") as client:
    for path in ("/", "/v1/health", "/assets/saas/dashboard.css",
                 "/assets/saas/dashboard.js", "/assets/saas/logo.svg"):
        response = client.get(path)
        assert response.status_code == 200, (path, response.status_code)
        assert response.content, path
print("Staged sandbox runtime and HTTP smoke test passed.")
PY
    )
fi

printf '%s\n' 'SAAS_SANDBOX_MONTHLY_LIMIT=123' >> "$config/app.env"
run_installer
[[ $(< "$MOCK_ROOT/output") == *'already installed'* && $(< "$config/app.env") == *'MONTHLY_LIMIT=123' ]]
[[ $(< "$MOCK_ROOT/commands") == "$commands" ]]

setup unsupported
printf '%s\n' 'ID=ubuntu' 'VERSION_ID=22.04' > "$MOCK_ROOT/etc/os-release"
expect_failure 'Unsupported OS'
[[ ! -s "$MOCK_ROOT/commands" ]]

setup existing_mta
mkdir "$MOCK_ROOT/etc/postfix"
expect_failure 'Existing configuration'
[[ ! -s "$MOCK_ROOT/commands" ]]

setup port_busy
export MOCK_PORT_BUSY=true
expect_failure 'already in use'
unset MOCK_PORT_BUSY
[[ $(< "$MOCK_ROOT/commands") != *'apt-get'* ]]

setup package_failure
export MOCK_APT_FAIL=true
expect_failure 'stopped while installing packages'
unset MOCK_APT_FAIL
[[ $(< "$MOCK_ROOT/commands") != *'systemctl start'* ]]
run_installer
[[ -f "$MOCK_ROOT/opt/sendpower/.installed" ]]

setup failed_health
export MOCK_HEALTH_FAIL=true
expect_failure 'dashboard did not become ready'
unset MOCK_HEALTH_FAIL
[[ $(< "$MOCK_ROOT/output") == *'Mock startup journal for --unit=sendpower-api.service'* ]]
[[ $(< "$MOCK_ROOT/commands") == *'--unit=sendpower-api.service'*'systemctl disable --now sendpower-worker.service sendpower-api.service'* ]]
[[ ! -e "$MOCK_ROOT/opt/sendpower/.installed" && ! -e "$MOCK_ROOT/run/sendpower-api.service" ]]
: > "$MOCK_ROOT/commands"
run_installer
[[ -f "$MOCK_ROOT/opt/sendpower/.installed" ]]
[[ $(< "$MOCK_ROOT/etc/sendpower/app.env") == *'SAAS_LIVE_SENDING=false' ]]
[[ $(< "$MOCK_ROOT/commands") != *'apt-get '* ]]

setup failed_worker
export MOCK_WORKER_FAIL=true
expect_failure 'worker did not stay active'
unset MOCK_WORKER_FAIL
[[ $(< "$MOCK_ROOT/output") == *'Mock startup journal for --unit=sendpower-worker.service'* ]]
[[ $(< "$MOCK_ROOT/commands") == *'--unit=sendpower-worker.service'*'systemctl disable --now sendpower-worker.service sendpower-api.service'* ]]
[[ ! -e "$MOCK_ROOT/opt/sendpower/.installed" && ! -e "$MOCK_ROOT/run/sendpower-worker.service" ]]

setup modified_env
export MOCK_HEALTH_FAIL=true
expect_failure 'dashboard did not become ready'
unset MOCK_HEALTH_FAIL
printf '%s\n' 'SAAS_LIVE_SENDING=true' >> "$MOCK_ROOT/etc/sendpower/app.env"
: > "$MOCK_ROOT/commands"
expect_failure 'Environment changed before the sandbox install completed'
[[ $(< "$MOCK_ROOT/etc/sendpower/app.env") == *'SAAS_LIVE_SENDING=true' ]]
[[ $(< "$MOCK_ROOT/commands") != *'systemctl start'* ]]

setup pilot
run_installer --pilot /root/pilot.json
commands=$(< "$MOCK_ROOT/commands")
[[ "$commands" == *'systemctl enable sendpower-api.service sendpower-worker.service'*'python -E -s -B -u -m saas.pilot -- /root/pilot.json'* ]]
[[ $(< "$MOCK_ROOT/etc/sendpower/app.env") == *'SAAS_LIVE_SENDING=false' ]]
: > "$MOCK_ROOT/commands"
run_installer --pilot-example
[[ $(< "$MOCK_ROOT/commands") == 'python -E -s -B -u -m saas.pilot --example' ]]

setup pilot_failure
export MOCK_PILOT_FAIL=true
if run_installer --pilot /root/pilot.json; then
    printf '%s\n' 'Expected pilot failure' >&2
    exit 1
fi
unset MOCK_PILOT_FAIL
[[ -f "$MOCK_ROOT/opt/sendpower/.installed" && -f "$MOCK_ROOT/run/sendpower-worker.service" ]]
[[ $(< "$MOCK_ROOT/etc/sendpower/app.env") == *'SAAS_LIVE_SENDING=false' ]]
[[ $(< "$MOCK_ROOT/commands") != *'systemctl disable --now'* ]]

setup invalid_pilot_arguments
if run_installer --pilot relative.json; then
    printf '%s\n' 'Expected a relative config path to be rejected' >&2
    exit 1
fi
[[ ! -s "$MOCK_ROOT/commands" ]]

printf '%s\n' 'All 11 unattended bootstrap scenarios passed.'
