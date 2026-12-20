#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
REAL_PYTHON3=$(command -v python3)
export REAL_PYTHON3
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

setup() {
    export MOCK_ROOT="$tmp/$1"
    mkdir -p "$MOCK_ROOT"/{bin,checkout,etc/systemd/system,opt,run/lock,run/systemd/system,var/lib,usr/sbin}
    printf '%s\n' 'ID=debian' 'VERSION_ID=13' > "$MOCK_ROOT/etc/os-release"
    cp -R "$repo/saas" "$MOCK_ROOT/checkout/"
    mkdir "$MOCK_ROOT/checkout/engine"
    cp "$repo"/engine/{cloudflare_client,direct_smtp,pilot_dns,pilot_receipt,smtp_submission}.py "$MOCK_ROOT/checkout/engine/"
    cp "$repo"/{requirements.txt,deploy-postline-os.sh,postline-1click.sh} "$MOCK_ROOT/checkout/"
    printf '%s\n' 'not part of the deployment' > "$MOCK_ROOT/checkout/config.env"
    sed -e "s|^export PATH=|export PATH=$MOCK_ROOT/bin:|" \
        -e 's/\$EUID == 0/1 == 1/' -e "s/== 0:/== $(id -u):/g" \
        -e "s|/etc/os-release|$MOCK_ROOT/etc/os-release|g" \
        -e "s|/run/systemd/system|$MOCK_ROOT/run/systemd/system|g" \
        -e "s|/run/lock/sendpower|$MOCK_ROOT/run/lock/sendpower|g" \
        -e "s|/etc/postfix|$MOCK_ROOT/etc/postfix|g" \
        -e "s|/opt/postline-os|$MOCK_ROOT/opt/postline-os|g" \
        -e "s|/etc/postline-os|$MOCK_ROOT/etc/postline-os|g" \
        -e "s|/var/lib/postline-os|$MOCK_ROOT/var/lib/postline-os|g" \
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
app="$MOCK_ROOT/opt/sendpower/app"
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
        if [[ $1 == ahosts ]]; then
            [[ $2 == dashboard.example.com && ${MOCK_DASHBOARD_DNS_FAIL:-false} == false ]]
        else
            [[ -f "$MOCK_ROOT/account" ]]
        fi
        ;;
    caddy)
        [[ $* == 'adapt --validate --adapter caddyfile --config '* ]]
        [[ $(< "${@: -1}") == *'dashboard.example.com {'*'reverse_proxy 127.0.0.1:8000'* ]]
        ;;
    useradd)
        touch "$MOCK_ROOT/account"
        ;;
    ss)
        if [[ $* == *':443'* ]]; then
            [[ ${MOCK_WEB_PORT_BUSY:-false} != true ]] || printf '%s\n' 'LISTEN 0 64 0.0.0.0:443'
        else
            if [[ ${MOCK_PORT_BUSY:-false} == true || -f "$MOCK_ROOT/run/sendpower-api.service" ]]; then
                printf '%s\n' 'LISTEN 0 64 127.0.0.1:8000'
            fi
        fi
        ;;
    python3)
        if [[ "${2:-}" == -m ]]; then
            [[ $(umask) == 0022 ]]
            mkdir -p "$4/bin"
            ln -sf "$MOCK_ROOT/bin/mock" "$4/bin/python"
        elif [[ ${3:-} == - ]]; then
            exec "$REAL_PYTHON3" "$@"
        fi
        ;;
    python)
        if [[ ${3:-} == pip ]]; then
            [[ ${MOCK_PIP_FAIL:-false} == false ]]
            if [[ ! -t 0 ]] && IFS= read -r input; then
                exit 1
            fi
        elif [[ ${6:-} == saas.pilot ]]; then
            if IFS= read -r input; then
                exit 1
            fi
            [[ -f "$MOCK_ROOT/opt/sendpower/.installed" ]]
            [[ -f "$MOCK_ROOT/run/sendpower-worker.service" ]]
            [[ ${MOCK_PILOT_FAIL:-false} == false ]]
        fi
        ;;
    runuser)
        credentials="$MOCK_ROOT/etc/sendpower/owner-credentials"
        db="$MOCK_ROOT/var/lib/sendpower/saas.sqlite3"
        [[ $* == "-u sendpower -- $app/.venv/bin/python -E -s -B -u -m saas.security --db $db seed-owner" ]]
        [[ $PWD == "$app" && -f "$MOCK_ROOT/run/sendpower-api.service" && ! -e "$MOCK_ROOT/run/sendpower-worker.service" ]]
        [[ /proc/$$/fd/0 -ef "$credentials" && $(stat -c '%u:%a:%h' "$credentials") == "$(id -u):600:1" ]]
        "$REAL_PYTHON3" -I -B -c 'import os; password = os.pread(0, 128, 0).splitlines()[1].split()[1]; assert not any(password in value for value in os.environb.values())'
        [[ ${MOCK_SEED_FAIL:-false} == false ]]
        exec "$REAL_PYTHON3" "${@:5}"
        ;;
    systemctl)
        case "$1" in
            cat|is-enabled) exit 1 ;;
            start|restart)
                [[ -x "$app/.venv/bin/python" ]]
                if [[ $2 == sendpower-api.service ]]; then
                    install -d -m 0700 "$MOCK_ROOT/var/lib/sendpower"
                fi
                touch "$MOCK_ROOT/run/$2"
                ;;
            show)
                unit=${@: -1}
                if [[ "$*" == 'show -p ActiveState --value '* ]]; then
                    if [[ -f "$MOCK_ROOT/run/$unit" ]]; then printf 'active\n'; else printf 'inactive\n'; fi
                else
                    unit_file="$MOCK_ROOT/etc/systemd/system/$unit"
                    exec_start=$(sed -n 's/^ExecStart=//p' "$unit_file")
                    env_file=$(sed -n 's/^EnvironmentFile=//p' "$unit_file")
                    working_dir=$(sed -n 's/^WorkingDirectory=//p' "$unit_file")
                    printf '%s\n' "FragmentPath=$unit_file" 'NeedDaemonReload=no' "WorkingDirectory=$working_dir" \
                        "EnvironmentFiles=$env_file (ignore_errors=no)${MOCK_EXTRA_ENV_FILE:-}" 'UnsetEnvironment=' \
                        "ExecStart={ path=${exec_start%% *} ; argv[]=$exec_start ; ignore_errors=no ; pid=0 }"
                fi
                ;;
            is-active)
                [[ -f "$MOCK_ROOT/run/$3" ]]
                if [[ $3 == sendpower-worker.service ]]; then
                    [[ ${MOCK_WORKER_FAIL:-false} == false ]]
                    [[ ! -L "$app/.venv" || ${MOCK_NEW_WORKER_FAIL:-false} == false ]]
                fi
                ;;
            stop)
                rm -f "$MOCK_ROOT/run/$2" "$MOCK_ROOT/run/${3:-$2}"
                if [[ ${MOCK_ENABLE_LIVE_ON_STOP:-false} == true ]]; then
                    sed -i 's/^SAAS_LIVE_SENDING=.*/SAAS_LIVE_SENDING=true/' "$MOCK_ROOT/etc/sendpower/app.env"
                fi
                ;;
            disable) rm -f "$MOCK_ROOT/run/${3:-$2}" "$MOCK_ROOT/run/${4:-$2}" ;;
        esac
        ;;
    curl)
        if [[ ${@: -1} == https://dashboard.example.com/v1/ready ]]; then
            [[ $* == *'--resolve dashboard.example.com:443:127.0.0.1'* && $* != *--insecure* ]]
            [[ -f "$MOCK_ROOT/run/postline-dashboard.service" ]]
            [[ $(< "$MOCK_ROOT/etc/sendpower/app.env") == *'SAAS_TRUST_LOOPBACK_PROXY=true'* ]]
            [[ ${MOCK_TLS_FAIL:-false} == false ]] || exit 60
            printf '%s\n' '{"status":"ok"}'
        else
            [[ ${@: -1} == http://127.0.0.1:8000/v1/ready && ${MOCK_HEALTH_FAIL:-false} == false ]]
            [[ ! -L "$app/.venv" || ${MOCK_NEW_HEALTH_FAIL:-false} == false ]]
        fi
        ;;
esac
EOF
    chmod 0755 "$MOCK_ROOT/bin/mock"
    for command in apt-get caddy debconf-set-selections getent useradd ss python3 runuser systemctl curl postconf postfix sleep; do
        ln -s mock "$MOCK_ROOT/bin/$command"
    done
    : > "$MOCK_ROOT/commands"
}

run_installer() {
    bash "$MOCK_ROOT/checkout/deploy-saas.sh" "$@" <<< 'Installer stdin must not reach commands' > "$MOCK_ROOT/output" 2>&1
}

expect_failure() {
    local message=$1
    shift
    if run_installer "$@"; then
        printf '%s\n' 'Expected installer failure' >&2
        exit 1
    fi
    [[ $(< "$MOCK_ROOT/output") == *"$message"* ]] || { cat "$MOCK_ROOT/output" >&2; exit 1; }
}

verify_seeded_owner() {
    local config="$MOCK_ROOT/etc/sendpower" state="$MOCK_ROOT/var/lib/sendpower"
    [[ $(stat -c '%u:%a' "$config") == "$(id -u):700" ]]
    [[ ! -L "$config/owner-credentials" && $(stat -c '%u:%a:%h' "$config/owner-credentials") == "$(id -u):600:1" ]]
    [[ ! -e "$config/.owner-credentials.pending" && ! -L "$config/.owner-credentials.pending" ]]
    [[ $(stat -c %a "$state") == 700 && $(stat -c %a "$state/saas.sqlite3") == 600 ]]
    python3 -I -B - "$MOCK_ROOT" <<'PY'
from contextlib import closing
from pathlib import Path
import re
import sqlite3
import sys

root = Path(sys.argv[1])
config = root / "etc/sendpower"
match = re.fullmatch(rb"Email: (owner@postline\.invalid)\nPassword: ([A-Za-z0-9_-]{43})\n",
                     (config / "owner-credentials").read_bytes())
assert match is not None, "Unexpected initial credentials format"
email, password = match.groups()
for path in (root / "output", root / "commands", config / "app.env",
             *(root / "etc/systemd/system").glob("*.service")):
    data = path.read_bytes()
    assert password not in data and email not in data, f"Initial credentials leaked into {path.name}"
db = root / "var/lib/sendpower/saas.sqlite3"
assert password not in db.read_bytes(), "Plaintext password stored in SQLite"
with closing(sqlite3.connect(db)) as conn:
    assert conn.execute("SELECT email FROM tenants").fetchall() == [(email.decode(),)]
    assert conn.execute("SELECT length(salt), length(password_hash) FROM owner_credentials").fetchall() == [(16, 32)]
    assert conn.execute("SELECT count(*) FROM audit_logs WHERE action = 'owner.created'").fetchone() == (1,)
PY
}

owner_cli='runuser -u sendpower -- /opt/sendpower/app/.venv/bin/python -E -s -B -m saas.security --db /var/lib/sendpower/saas.sqlite3 reset-password'
owner_path=/etc/sendpower/owner-credentials
help=$(bash "$repo/deploy-saas.sh" --help)
[[ "$help" == *'--upgrade'* && "$help" == *"$owner_path"* && "$help" == *"$owner_cli"* && "$help" == *'interactive SSH'* ]]

setup success
run_installer || { cat "$MOCK_ROOT/output"; exit 1; }
base="$MOCK_ROOT/opt/sendpower"
config="$MOCK_ROOT/etc/sendpower"
units="$MOCK_ROOT/etc/systemd/system"
commands=$(< "$MOCK_ROOT/commands")
[[ "$commands" == *'systemctl mask postfix.service postfix@.service'*'apt-get '* ]]
[[ "$commands" == *'install ca-certificates curl iproute2 python3 python3-venv postfix'* ]]
[[ "$commands" == *'inet_interfaces = loopback-only'*'relayhost ='*'smtpd_relay_restrictions = reject'*'default_transport = error:'*'enable_long_queue_ids = yes'* ]]
[[ -f "$base/app/saas/delivery.py" && ! -e "$base/app/saas/billing.py" ]]
[[ -f "$base/app/saas/cli.py" && -f "$base/app/saas/autonomy.py" ]]
[[ $(< "$MOCK_ROOT/output") == *"$owner_path"*"$owner_cli"* ]]
[[ "$commands" != *'systemctl start postfix'* && "$commands" != *'systemctl unmask'* ]]
[[ "$commands" == *'pip --isolated --disable-pip-version-check --no-input'*'pip check'* ]]
[[ "$commands" == *'systemctl start sendpower-api.service'*'http://127.0.0.1:8000/v1/ready'*'runuser -u sendpower -- '*'-m saas.security'*'seed-owner'*'systemctl start sendpower-worker.service'*'systemctl enable sendpower-api.service sendpower-worker.service'* ]]
verify_seeded_owner
[[ $(< "$config/app.env") == *"SAAS_DB_PATH=$MOCK_ROOT/var/lib/sendpower/saas.sqlite3"*'SAAS_DELIVERY_TRANSPORT=postfix'*'SAAS_LIVE_SENDING=false' ]]
[[ $(stat -c %a "$config/app.env") == 600 && ! -e "$base/app/config.env" && ! -e "$base/app/data" ]]
[[ $(< "$units/sendpower-api.service") == *'--host 127.0.0.1 --port 8000'* ]]
for unit in "$units"/*.service; do
    [[ $(< "$unit") == *'Type=exec'*'User=sendpower'*'StateDirectoryMode=0700'*'ProtectSystem=strict'* ]]
done
if [[ ${VERIFY_SYSTEMD_UNITS:-false} == true ]]; then
    systemd-analyze --man=no --generators=no verify "$units"/*.service
fi

verify_packed_runtime() (
    local root=$tmp/success
    cd -- "$root/opt/sendpower/app"
    python3 -I -B - "$root/etc/sendpower/app.env" "$root/etc/systemd/system/sendpower-api.service" "$repo/scripts/post_deploy_smoke.py" <<'PY'
from contextlib import closing
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from time import monotonic, sleep

config, unit, smoke = map(Path, sys.argv[1:])
sandbox = dict(line.split("=", 1) for line in config.read_text().splitlines())
loader_env = {key: os.environ[key] for key in ("LD_LIBRARY_PATH",) if key in os.environ}
exec_start = next(line for line in unit.read_text().splitlines() if line.startswith("ExecStart="))
command = shlex.split(exec_start.removeprefix("ExecStart="))
command[0] = sys.executable
command[command.index("--port") + 1] = "0"
log_path = config.parent / "api-test.log"
with log_path.open("wb") as log, subprocess.Popen(
    command, env=loader_env | sandbox, stdout=log, stderr=subprocess.STDOUT
) as api:
    try:
        deadline = monotonic() + 10
        while api.poll() is None and monotonic() < deadline:
            output = log_path.read_text(errors="replace")
            if match := re.search(r"Uvicorn running on http://127\.0\.0\.1:(\d+)", output):
                port = int(match[1])
                break
            sleep(0.1)
        else:
            raise AssertionError(f"Installed API failed to start:\n{log_path.read_text(errors='replace')}")

        owner_cli = subprocess.run(
            [sys.executable, "-E", "-s", "-B", "-m", "saas.security", "--db", sandbox["SAAS_DB_PATH"], "create-owner", "--help"],
            env=loader_env, capture_output=True, text=True, timeout=10,
        )
        assert owner_cli.returncode == 0, owner_cli.stderr
        assert "--name" in owner_cli.stdout and "--email" in owner_cli.stdout, owner_cli.stdout

        credentials = dict(line.split(": ", 1) for line in (config.parent / "owner-credentials").read_text().splitlines())
        with closing(HTTPConnection("127.0.0.1", port, timeout=2)) as http:
            http.request("POST", "/v1/auth/login", json.dumps({key.lower(): value for key, value in credentials.items()}),
                         {"Content-Type": "application/json", "X-SaaS-Request": "1"})
            login = http.getresponse()
            assert login.status == 200, login.status
            assert json.loads(login.read())["email"] == credentials["Email"]
            assert credentials["Password"] not in log_path.read_text(), "Password leaked into the API log"
            http.request("GET", "/")
            page = http.getresponse()
            assert page.status == 200
            html = page.read()
            for asset in ("dashboard.css", "dashboard.js", "logo.svg"):
                url = f"/assets/saas/{asset}"
                assert url.encode() in html, url
                http.request("GET", url)
                response = http.getresponse()
                assert response.status == 200 and response.read(), url

        for expected_exit, status, body in ((0, 200, "ok"), (1, 503, "unavailable")):
            if status == 503:
                Path(sandbox["SAAS_DB_PATH"]).unlink()
            result = subprocess.run(
                [sys.executable, "-I", "-B", str(smoke)],
                env=loader_env | {"POSTLINE_ORIGIN": f"http://127.0.0.1:{port}"},
                capture_output=True, text=True, timeout=10,
            )
            assert result.returncode == expected_exit, (result.stdout, result.stderr)
            report = json.loads(result.stdout)
            assert report["health_status"] == status and report["health"] == {"status": body}, report
            assert report["mode"] == "sandbox" and report["send_enabled"] is False, report
            if status == 200:
                assert report["send_results"] == [], report
    finally:
        api.terminate()
        try:
            api.wait(timeout=5)
        except subprocess.TimeoutExpired:
            api.kill()
PY
)

printf '%s\n' 'SAAS_SANDBOX_MONTHLY_LIMIT=123' >> "$config/app.env"
run_installer
[[ $(< "$MOCK_ROOT/output") == *'already installed'* && $(< "$config/app.env") == *'MONTHLY_LIMIT=123' ]]
[[ $(< "$MOCK_ROOT/commands") == "$commands" ]]
for entry in deploy-postline-os.sh postline-1click.sh; do
    [[ $(bash "$MOCK_ROOT/checkout/$entry" --help) == "$help" ]]
    bash "$MOCK_ROOT/checkout/$entry" > "$MOCK_ROOT/output" 2>&1
    [[ $(< "$MOCK_ROOT/output") == *'already installed'* ]]
    [[ $(< "$MOCK_ROOT/commands") == "$commands" ]]
done

setup legacy_postline
mkdir "$MOCK_ROOT/opt/postline-os"
printf '%s\n' 'existing instance' > "$MOCK_ROOT/opt/postline-os/marker"
expect_failure 'Legacy PostLine OS installation found'
[[ ! -s "$MOCK_ROOT/commands" && ! -e "$MOCK_ROOT/opt/sendpower" ]]
[[ $(< "$MOCK_ROOT/opt/postline-os/marker") == 'existing instance' ]]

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
expect_failure 'API did not become ready'
unset MOCK_HEALTH_FAIL
[[ $(< "$MOCK_ROOT/commands") == *'systemctl disable --now sendpower-worker.service sendpower-api.service'* ]]
[[ ! -e "$MOCK_ROOT/opt/sendpower/.installed" && ! -e "$MOCK_ROOT/run/sendpower-api.service" ]]

setup interrupted_seed
config="$MOCK_ROOT/etc/sendpower"
state="$MOCK_ROOT/var/lib/sendpower"
base="$MOCK_ROOT/opt/sendpower"
MOCK_SEED_FAIL=true expect_failure 'Could not seed the managed dashboard owner'
[[ ! -e "$state/saas.sqlite3" && ! -e "$base/.installed" && ! -e "$MOCK_ROOT/run/sendpower-api.service" ]]
cp -p -- "$config/owner-credentials" "$MOCK_ROOT/original-credentials"
ln -- "$config/owner-credentials" "$config/.owner-credentials.pending"
run_installer
cmp -s -- "$config/owner-credentials" "$MOCK_ROOT/original-credentials"
verify_seeded_owner
cp -p -- "$state/saas.sqlite3" "$MOCK_ROOT/original.sqlite3"
rm -- "$base/.installed"
: > "$MOCK_ROOT/commands"
run_installer
[[ $(< "$MOCK_ROOT/commands") == *'systemctl stop sendpower-worker.service sendpower-api.service'*'seed-owner'* ]]
[[ $(< "$MOCK_ROOT/output") == *"$owner_path"* ]]
cmp -s -- "$config/owner-credentials" "$MOCK_ROOT/original-credentials"
cmp -s -- "$state/saas.sqlite3" "$MOCK_ROOT/original.sqlite3"
verify_seeded_owner
rm -- "$base/.installed"
(
    cd -- "$base/app"
    python3 -B - "$state/saas.sqlite3" <<'PY'
import sys
from saas.db import Database
from saas.security import reset_local_owner_password

reset_local_owner_password(Database(sys.argv[1]), "Fixture-only replacement password")
PY
)
cp -p -- "$state/saas.sqlite3" "$MOCK_ROOT/reset.sqlite3"
run_installer
[[ $(< "$MOCK_ROOT/output") == *'existing dashboard owner was left unchanged'* && $(< "$MOCK_ROOT/output") != *"$owner_path"* ]]
cmp -s -- "$state/saas.sqlite3" "$MOCK_ROOT/reset.sqlite3"
verify_seeded_owner

setup unsafe_owner_credentials
config="$MOCK_ROOT/etc/sendpower"
MOCK_PIP_FAIL=true expect_failure 'stopped while installing Python dependencies'
ln -s -- "$MOCK_ROOT/missing-target" "$config/owner-credentials"
expect_failure 'Expected a root-owned 0600 initial owner credentials file'
[[ -L "$config/owner-credentials" && ! -e "$MOCK_ROOT/missing-target" ]]
rm -- "$config/owner-credentials"
install -m 0644 /dev/null "$config/owner-credentials"
expect_failure 'Expected a root-owned 0600 initial owner credentials file'
[[ $(stat -c %a "$config/owner-credentials") == 644 && ! -s "$config/owner-credentials" ]]
mv -T -- "$config" "$MOCK_ROOT/real-config"
ln -s -- "$MOCK_ROOT/real-config" "$config"
expect_failure 'Expected a root-owned 0700 configuration directory'
[[ -L "$config" && $(< "$MOCK_ROOT/commands") != *'systemctl start'* ]]

setup failed_worker
export MOCK_WORKER_FAIL=true
expect_failure 'worker did not stay active'
unset MOCK_WORKER_FAIL
[[ $(< "$MOCK_ROOT/commands") == *'systemctl disable --now sendpower-worker.service sendpower-api.service'* ]]
[[ ! -e "$MOCK_ROOT/opt/sendpower/.installed" && ! -e "$MOCK_ROOT/run/sendpower-worker.service" ]]

setup modified_env
export MOCK_HEALTH_FAIL=true
expect_failure 'API did not become ready'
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

setup upgrade_without_install
expect_failure 'requires a completed managed installation' --upgrade
[[ ! -s "$MOCK_ROOT/commands" && ! -e "$MOCK_ROOT/opt/sendpower" ]]
mkdir "$MOCK_ROOT/opt/sendpower"
expect_failure 'Refusing to overwrite' --upgrade
chmod 0755 "$MOCK_ROOT/opt/sendpower"
touch "$MOCK_ROOT/opt/sendpower/.managed"
expect_failure 'requires a completed managed installation' --upgrade
expect_failure 'Unexpected argument' --upgrade --pilot /root/pilot.json
[[ ! -s "$MOCK_ROOT/commands" ]]

setup_upgrade() {
    setup "$1"
    run_installer
    base="$MOCK_ROOT/opt/sendpower"
    config="$MOCK_ROOT/etc/sendpower"
    units="$MOCK_ROOT/etc/systemd/system"
    printf '%s\n' 'original runtime' > "$base/app/previous-runtime"
    : > "$MOCK_ROOT/commands"
}

upgrade_has_no_side_effects() {
    local log
    log=$(< "$MOCK_ROOT/commands")
    [[ "$log" != *apt-get* && "$log" != *postconf* && "$log" != *'systemctl enable'* \
        && "$log" != *'systemctl disable'* && "$log" != *'systemctl daemon-reload'* \
        && "$log" != *postfix* && "$log" != *'-m saas.pilot'* && "$log" != *seed-owner* ]]
}

setup_upgrade upgrade_success
printf '%s\n' 'old billing runtime' > "$base/app/saas/billing.py"
printf '%s\n' 'new runtime' >> "$MOCK_ROOT/checkout/saas/static/dashboard.js"
printf '%s\n' 'DKIM fixture' > "$base/sender.dkim.pem"
chmod 0640 "$base/sender.dkim.pem"
state="$MOCK_ROOT/var/lib/sendpower"
sed -i 's/^SAAS_LIVE_SENDING=.*/  SAAS_LIVE_SENDING = "No"/' "$config/app.env"
printf '%s\n' "SAAS_DIRECT_DKIM_KEY_FILE=$base/sender.dkim.pem" 'SAAS_SANDBOX_MONTHLY_LIMIT=123' >> "$config/app.env"
sed -i 's/^Description=.*/Description=Local SendPower API/' "$units/sendpower-api.service"
mkdir "$MOCK_ROOT/before"
for path in "$config/app.env" "$config/owner-credentials" "$state/saas.sqlite3" "$base/sender.dkim.pem" "$units"/*.service; do
    cp -p -- "$path" "$MOCK_ROOT/before/"
done
for _ in from-legacy from-one-owner; do
    : > "$MOCK_ROOT/commands"
    old_venv=$(readlink -f -- "$base/app/.venv")
    run_installer --upgrade || { cat "$MOCK_ROOT/output"; exit 1; }
    [[ $(< "$MOCK_ROOT/output") == *'managed runtime upgraded'* ]]
    commands=$(< "$MOCK_ROOT/commands")
    [[ "$commands" == *'pip check'*'systemctl stop sendpower-worker.service sendpower-api.service'*'systemctl start sendpower-api.service'*'/v1/ready'*'systemctl start sendpower-worker.service'* ]]
    upgrade_has_no_side_effects
    [[ -L "$base/app/.venv" && -x "$base/app/.venv/bin/python" && ! -e "$base/app/previous-runtime" ]]
    if [[ "$old_venv" != "$base/app/.venv" ]]; then
        [[ ! -e "$old_venv" ]]
    fi
    [[ ! -e "$base/app/saas/billing.py" && $(< "$base/app/saas/static/dashboard.js") == *'new runtime' ]]
    [[ -f "$base/.installed" && -f "$MOCK_ROOT/run/sendpower-worker.service" ]]
    for path in "$config/app.env" "$config/owner-credentials" "$state/saas.sqlite3" "$base/sender.dkim.pem" "$units"/*.service; do
        saved="$MOCK_ROOT/before/${path##*/}"
        cmp -- "$path" "$saved"
        [[ $(stat -c '%u:%g:%a' "$path") == "$(stat -c '%u:%g:%a' "$saved")" ]]
    done
done
: > "$MOCK_ROOT/commands"
run_installer --pilot-example
[[ $(< "$MOCK_ROOT/commands") == 'python -E -s -B -u -m saas.pilot --example' ]]

setup_upgrade unsafe_upgrade
cp -p -- "$config/app.env" "$MOCK_ROOT/original.env"
for gate in 'SAAS_LIVE_SENDING=yes' 'SAAS_LIVE_SENDING=maybe' '# no explicit gate' \
    $'SAAS_LIVE_SENDING=false\n  SAAS_LIVE_SENDING = true' \
    $'# comment ending in a backslash\\\nSAAS_LIVE_SENDING=false' \
    $'SAAS_NOTE="open quote\nSAAS_LIVE_SENDING=false'; do
    sed '/^SAAS_LIVE_SENDING=/d' "$MOCK_ROOT/original.env" > "$config/app.env"
    printf '%s\n' "$gate" >> "$config/app.env"
    expect_failure 'Cannot verify that live sending is off' --upgrade
    [[ $(< "$config/app.env") == *"$gate" ]]
done
cp -p -- "$MOCK_ROOT/original.env" "$config/app.env"
chmod 0644 "$config/app.env"
expect_failure 'Cannot verify that live sending is off' --upgrade
rm -- "$config/app.env"
ln -s -- "$MOCK_ROOT/original.env" "$config/app.env"
expect_failure 'Cannot verify that live sending is off' --upgrade
rm -- "$config/app.env"
cp -p -- "$MOCK_ROOT/original.env" "$config/app.env"
export MOCK_EXTRA_ENV_FILE=' /etc/other.env (ignore_errors=no)'
expect_failure 'Cannot verify that live sending is off' --upgrade
unset MOCK_EXTRA_ENV_FILE
printf '%s\n' 'DKIM fixture' > "$base/sender.dkim.pem"
ln -s -- "$base/sender.dkim.pem" "$base/app/sender.dkim.pem"
printf '%s\n' "SAAS_DIRECT_DKIM_KEY_FILE=$base/app/sender.dkim.pem" >> "$config/app.env"
expect_failure 'Cannot verify that live sending is off' --upgrade
[[ $(< "$base/app/sender.dkim.pem") == 'DKIM fixture' ]]
commands=$(< "$MOCK_ROOT/commands")
[[ "$commands" != *' -m venv '* && "$commands" != *'systemctl stop'* && "$commands" != *'systemctl start'* ]]
[[ -f "$base/app/previous-runtime" && -f "$MOCK_ROOT/run/sendpower-worker.service" ]]

setup_upgrade failed_upgrade_staging
export MOCK_PIP_FAIL=true
expect_failure 'stopped while staging the new runtime' --upgrade
unset MOCK_PIP_FAIL
[[ $(< "$MOCK_ROOT/commands") != *'systemctl stop'* ]]
[[ -f "$base/app/previous-runtime" && -f "$MOCK_ROOT/run/sendpower-worker.service" ]]
[[ -z $(find "$base" -maxdepth 1 -name '.runtime.*' -print -quit) ]]

for service in api worker; do
    setup_upgrade "failed_upgrade_$service"
    if [[ "$service" == api ]]; then
        export MOCK_NEW_HEALTH_FAIL=true
        expect_failure 'API did not become ready' --upgrade
        unset MOCK_NEW_HEALTH_FAIL
    else
        export MOCK_NEW_WORKER_FAIL=true
        expect_failure 'worker did not stay active' --upgrade
        unset MOCK_NEW_WORKER_FAIL
    fi
    [[ $(< "$MOCK_ROOT/output") == *'previous runtime restored'* ]]
    [[ -f "$base/app/previous-runtime" && ! -L "$base/app/.venv" ]]
    [[ -f "$MOCK_ROOT/run/sendpower-api.service" && -f "$MOCK_ROOT/run/sendpower-worker.service" ]]
    [[ -z $(find "$base" -maxdepth 1 -name '.runtime.*' -print -quit) ]]
    upgrade_has_no_side_effects
done

setup_upgrade live_change_during_upgrade
export MOCK_ENABLE_LIVE_ON_STOP=true
expect_failure 'could not be restored safely' --upgrade
unset MOCK_ENABLE_LIVE_ON_STOP
[[ $(< "$config/app.env") == *'SAAS_LIVE_SENDING=true'* && -f "$base/app/previous-runtime" ]]
[[ $(< "$MOCK_ROOT/commands") != *'systemctl start'* ]]
[[ ! -e "$MOCK_ROOT/run/sendpower-api.service" && ! -e "$MOCK_ROOT/run/sendpower-worker.service" ]]

setup public_install
bash "$MOCK_ROOT/checkout/postline-1click.sh" --dashboard-host dashboard.example.com > "$MOCK_ROOT/output" 2>&1
base="$MOCK_ROOT/opt/sendpower"
config="$MOCK_ROOT/etc/sendpower"
units="$MOCK_ROOT/etc/systemd/system"
commands=$(< "$MOCK_ROOT/commands")
[[ $(< "$MOCK_ROOT/output") == *'PostLineOs dashboard: https://dashboard.example.com'* ]]
[[ $(< "$config/app.env") == *$'SAAS_LIVE_SENDING=false\nSAAS_PUBLIC_ORIGIN=https://dashboard.example.com\nSAAS_TRUST_LOOPBACK_PROXY=true' ]]
[[ $(stat -c %a "$config/app.env") == 600 && $(stat -c %a "$config/dashboard.Caddyfile") == 600 ]]
[[ $(< "$units/sendpower-api.service") == *'--host 127.0.0.1 --port 8000 --no-proxy-headers'* ]]
[[ $(< "$config/dashboard.Caddyfile") == *'reverse_proxy 127.0.0.1:8000'*'header_up X-Forwarded-For {remote_host}'*'header_up -Forwarded'* ]]
[[ $(< "$units/postline-dashboard.service") == *'User=caddy'*'LoadCredential=Caddyfile:'*'NoNewPrivileges=yes'* ]]
[[ "$commands" == *'seed-owner'*'systemctl restart sendpower-api.service'*'systemctl start postline-dashboard.service'*'https://dashboard.example.com/v1/ready'*'systemctl enable postline-dashboard.service'* ]]
[[ "$commands" != *'-m saas.pilot'* ]]
verify_seeded_owner
! cmp -s -- "$config/owner-credentials" "$tmp/success/etc/sendpower/owner-credentials" || exit 1
cp -p -- "$config/app.env" "$MOCK_ROOT/public.env"
: > "$MOCK_ROOT/commands"
run_installer --upgrade --dashboard-host dashboard.example.com || { cat "$MOCK_ROOT/output"; exit 1; }
cmp -- "$config/app.env" "$MOCK_ROOT/public.env"
commands=$(< "$MOCK_ROOT/commands")
[[ "$commands" != *'systemctl restart sendpower-api.service'* && "$commands" != *'caddy adapt'* ]]

setup_upgrade public_upgrade
state="$MOCK_ROOT/var/lib/sendpower"
rm -- "$config/owner-credentials"
cp -p -- "$state/saas.sqlite3" "$MOCK_ROOT/original.sqlite3"
printf '%s\n' 'SAAS_SANDBOX_MONTHLY_LIMIT=123' >> "$config/app.env"
run_installer --upgrade --dashboard-host dashboard.example.com || { cat "$MOCK_ROOT/output"; exit 1; }
[[ $(< "$config/app.env") == *'MONTHLY_LIMIT=123'*'https://dashboard.example.com'* ]]
[[ -f "$MOCK_ROOT/run/postline-dashboard.service" && ! -e "$base/app/previous-runtime" ]]
[[ ! -e "$config/owner-credentials" && $(< "$MOCK_ROOT/commands") != *seed-owner* ]]
cmp -s -- "$state/saas.sqlite3" "$MOCK_ROOT/original.sqlite3"

for blocker in dns port tls; do
    setup_upgrade "public_blocked_$blocker"
    cp -p -- "$config/app.env" "$MOCK_ROOT/private.env"
    case "$blocker" in
        dns) MOCK_DASHBOARD_DNS_FAIL=true expect_failure 'Publish a DNS-only A or AAAA record' --upgrade --dashboard-host dashboard.example.com ;;
        port) MOCK_WEB_PORT_BUSY=true expect_failure 'TCP port 80 or 443 is already in use' --upgrade --dashboard-host dashboard.example.com ;;
        tls) MOCK_TLS_FAIL=true expect_failure 'Could not verify dashboard HTTPS' --upgrade --dashboard-host dashboard.example.com ;;
    esac
    cmp -- "$config/app.env" "$MOCK_ROOT/private.env"
    [[ $(stat -c %a "$config/app.env") == 600 ]]
    [[ ! -e "$config/dashboard.Caddyfile" && ! -e "$units/postline-dashboard.service" && ! -e "$MOCK_ROOT/run/postline-dashboard.service" ]]
    [[ -f "$MOCK_ROOT/run/sendpower-api.service" && -f "$MOCK_ROOT/run/sendpower-worker.service" ]]
    [[ $(< "$MOCK_ROOT/commands") != *'-m saas.pilot'* ]]
done

setup bad_dashboard_host
expect_failure 'Use a DNS hostname' --dashboard-host 'https://dashboard.example.com/'
[[ ! -s "$MOCK_ROOT/commands" ]]

printf '%s\n' 'All mocked unattended bootstrap, managed upgrade and HTTPS dashboard scenarios passed.'
verify_packed_runtime
printf '%s\n' 'Packed runtime smoke test passed.'
