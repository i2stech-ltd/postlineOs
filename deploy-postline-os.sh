#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

fail() { printf 'POSTLINE OS: %s\n' "$*" >&2; exit 1; }
info() { printf 'POSTLINE OS: %s\n' "$*"; }

[[ "${1:-}" != "--help" ]] || {
  cat <<'EOF'
Usage: sudo bash deploy-postline-os.sh
Turnkey POSTLINE OS control-plane install (Ubuntu 24.04 / Debian 12/13, systemd).

Optional env vars:
  POSTLINE_PUBLIC_ORIGIN=https://your-host   (default: http://<server-ip>:8000)
  POSTLINE_HOST=0.0.0.0                      (default: 0.0.0.0)
  POSTLINE_PORT=8000                         (default: 8000)
  POSTLINE_ADMIN_EMAIL=you@example.com       (optional; creates workspace if POSTLINE_ADMIN_PASSWORD set)
  POSTLINE_ADMIN_PASSWORD=...                (optional; creates workspace)
  POSTLINE_ADMIN_NAME="Operator"             (optional)

Optional Cloudflare DNS bootstrap (automates DNS/DKIM/ownership; PTR only for Hetzner):
  CF_API_TOKEN=... CF_ZONE_ID=... CF_DOMAIN=mail.example.com CF_SOURCE_IP=1.2.3.4 CF_INBOUND_MX=mx.example.net
  # OR global key:
  CF_API_KEY=... CF_EMAIL=you@example.com CF_ZONE_ID=... CF_DOMAIN=... CF_SOURCE_IP=... CF_INBOUND_MX=...
  CF_SELECTOR=postline CF_EHLO=mta.mail.example.com
  HETZNER_SERVER_ID=... HETZNER_TOKEN=...

Notes:
- This installs the POSTLINE OS control plane/UI/API/workflows. It does NOT magically open provider-blocked port 25.
- Live email delivery still requires VPS/provider PTR/FCrDNS, open TCP/25, and running MTA config (script generates bootstrap artifacts).
EOF
  exit 0
}

[[ $EUID == 0 ]] || fail 'Run as root (sudo bash deploy-postline-os.sh).'
[[ -r /etc/os-release && -d /run/systemd/system ]] || fail 'Linux with systemd required.'
. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
  ubuntu:24.04|debian:12|debian:13) ;;
  *) fail 'Unsupported OS. Use Ubuntu 24.04 LTS or Debian 12/13.' ;;
esac

SOURCE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
BASE=/opt/postline-os
APP=$BASE/app
ENV_FILE=/etc/postline-os/postline-os.env
STATE=/var/lib/postline-os
VENV=$APP/.venv
SERVICE=/etc/systemd/system/postline-os.service
AUTONOMY_SERVICE=/etc/systemd/system/postline-os-autonomy.service
AUTONOMY_TIMER=/etc/systemd/system/postline-os-autonomy.timer
PORT="${POSTLINE_PORT:-8000}"
HOST="${POSTLINE_HOST:-0.0.0.0}"
APP_USER="${APP_USER:-root}"
APP_DIR="${APP_DIR:-$APP}"

command -v python3 >/dev/null || fail 'python3 is required.'
python3 -c 'import venv' >/dev/null 2>&1 || true

files=(
  requirements.txt
  saas/__init__.py saas/ai.py saas/app.py saas/autonomy.py saas/billing.py saas/cli.py saas/config.py saas/dashboard.py saas/db.py saas/security.py saas/worker.py
  saas/static/index.html saas/static/dashboard.css saas/static/dashboard.js
  engine/cloudflare_client.py engine/direct_smtp.py engine/pilot_dns.py engine/pilot_receipt.py engine/smtp_submission.py
)
for file in "${files[@]}"; do
  [[ -f "$SOURCE_DIR/$file" ]] || fail "Missing runtime file: $file"
done

info 'Installing packages...'
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends python3 python3-venv python3-pip ca-certificates curl

info 'Installing application...'
mkdir -p "$BASE" "$APP" "$STATE" /etc/postline-os
if id -u postline-os >/dev/null 2>&1; then :; else useradd --system --home "$STATE" --shell /usr/sbin/nologin postline-os; fi
chown -R postline-os:postline-os "$STATE"
chmod 750 "$STATE" /etc/postline-os

# copy app
rm -rf "$APP/saas" "$APP/engine"
mkdir -p "$APP/saas/static" "$APP/engine"
cp "$SOURCE_DIR/requirements.txt" "$APP/"
cp "$SOURCE_DIR"/saas/*.py "$APP/saas/"
cp "$SOURCE_DIR"/saas/static/* "$APP/saas/static/"
cp "$SOURCE_DIR"/engine/cloudflare_client.py "$SOURCE_DIR"/engine/direct_smtp.py "$SOURCE_DIR"/engine/pilot_dns.py "$SOURCE_DIR"/engine/pilot_receipt.py "$SOURCE_DIR"/engine/smtp_submission.py "$APP/engine/"
touch "$APP/engine/__init__.py"

python3 -m venv "$VENV"
"$VENV/bin/pip" install --upgrade pip >/dev/null
"$VENV/bin/pip" install -r "$APP/requirements.txt" >/dev/null

PUBLIC_ORIGIN="${POSTLINE_PUBLIC_ORIGIN:-}"
if [[ -z "$PUBLIC_ORIGIN" ]]; then
  IP=$(hostname -I 2>/dev/null | awk '{print $1}')
  [[ -n "$IP" ]] || IP=127.0.0.1
  PUBLIC_ORIGIN="http://$IP:$PORT"
fi

if [[ ! -f "$ENV_FILE" ]]; then
  cat > "$ENV_FILE" <<EOF
SAAS_PUBLIC_ORIGIN=$PUBLIC_ORIGIN
SAAS_DB_PATH=$STATE/saas.sqlite3
SAAS_AI_PROVIDER=local
SAAS_AI_DAILY_LIMIT=100
SAAS_SANDBOX_MONTHLY_LIMIT=10000
SAAS_LIVE_MONTHLY_LIMIT=0
SAAS_SEND_RATE_LIMIT=60
EOF
  chmod 600 "$ENV_FILE"
fi

cat > "$SERVICE" <<EOF
[Unit]
Description=POSTLINE OS Control Plane
After=network.target

[Service]
Type=simple
User=postline-os
Group=postline-os
WorkingDirectory=$APP
EnvironmentFile=$ENV_FILE
ExecStart=$VENV/bin/python -m uvicorn saas.app:create_app --factory --host $HOST --port $PORT
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat > "$AUTONOMY_SERVICE" <<EOF
[Unit]
Description=POSTLINE OS Autonomous Workflows

[Service]
Type=oneshot
User=postline-os
Group=postline-os
WorkingDirectory=$APP
EnvironmentFile=$ENV_FILE
ExecStart=$VENV/bin/python -m saas.autonomy
EOF

cat > "$AUTONOMY_TIMER" <<EOF
[Unit]
Description=Run POSTLINE OS autonomous workflows

[Timer]
OnBootSec=2min
OnUnitActiveSec=60sec
Persistent=true

[Install]
WantedBy=timers.target
EOF

cat >/etc/systemd/system/postline-os-delivery.service <<EOF
[Unit]
Description=POSTLINE OS queued live delivery worker (operator-gated)
After=network-online.target postline-os.service
Wants=network-online.target

[Service]
Type=oneshot
User=$APP_USER
Group=$APP_USER
WorkingDirectory=$APP_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$VENV/bin/python -m saas.delivery
EOF

cat >/etc/systemd/system/postline-os-delivery.timer <<EOF
[Unit]
Description=Process queued POSTLINE OS live messages

[Timer]
OnBootSec=2min
OnUnitActiveSec=30s
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now postline-os.service
systemctl enable --now postline-os-autonomy.timer
systemctl enable --now postline-os-delivery.timer

set -a; . "$ENV_FILE"; set +a
# Optional admin bootstrap
if [[ -n "${POSTLINE_ADMIN_EMAIL:-}" && -n "${POSTLINE_ADMIN_PASSWORD:-}" ]]; then
  info 'Creating admin workspace (if missing)...'
  POSTLINE_ADMIN_EMAIL="$POSTLINE_ADMIN_EMAIL" POSTLINE_ADMIN_PASSWORD="$POSTLINE_ADMIN_PASSWORD" POSTLINE_ADMIN_NAME="${POSTLINE_ADMIN_NAME:-Operator}" "$VENV/bin/python" - <<'PY'
from saas.config import Settings
from saas.db import Database
from saas.security import new_password
from uuid import uuid4
import os
s=Settings.from_env()
db=Database(s.db_path); db.initialize()
email=os.environ['POSTLINE_ADMIN_EMAIL'].lower().strip()
name=os.environ.get('POSTLINE_ADMIN_NAME','Operator')
pw=os.environ['POSTLINE_ADMIN_PASSWORD']
with db.transaction() as c:
    row=c.execute('SELECT id FROM tenants WHERE email=?', (email,)).fetchone()
    if row is None:
        tid=str(uuid4())
        salt,pw_hash=new_password(pw)
        c.execute('INSERT INTO tenants (id,name,email) VALUES (?,?,?)',(tid,name,email))
        c.execute('INSERT INTO owner_credentials (tenant_id,salt,password_hash) VALUES (?,?,?)',(tid,salt,pw_hash))
        print('created')
    else:
        print('exists')
PY
fi

# Optional Cloudflare/DNS bootstrap (API token OR global API key+email)
if { [[ -n "${CF_API_TOKEN:-}" ]] || { [[ -n "${CF_API_KEY:-}" ]] && [[ -n "${CF_EMAIL:-}" ]]; }; } && [[ -n "${CF_ZONE_ID:-}" && -n "${CF_DOMAIN:-}" && -n "${CF_SOURCE_IP:-}" && -n "${CF_INBOUND_MX:-}" ]]; then
  info 'Running Cloudflare DNS bootstrap...'
  "$VENV/bin/python" - <<'PY'
import json, os
from saas.config import Settings
from saas.db import Database
from saas.app import _ensure_dkim_keypair, _vps_bootstrap_script
from engine.pilot_dns import provision_dns, ensure_ptr
from saas.config import normalize_domain
s=Settings.from_env(); db=Database(s.db_path); db.initialize()
domain=normalize_domain(os.environ['CF_DOMAIN'])
zone=os.environ['CF_ZONE_ID']
token=os.environ.get('CF_API_TOKEN','') or None
api_key=os.environ.get('CF_API_KEY','') or None
email=os.environ.get('CF_EMAIL','') or None
source_ip=os.environ['CF_SOURCE_IP']
mx=normalize_domain(os.environ['CF_INBOUND_MX'])
selector=os.environ.get('CF_SELECTOR','postline')
ehlo=os.environ.get('CF_EHLO', f'mta.{domain}')
key_path=s.db_path.parent/'dkim'/'bootstrap'/domain/f'{selector}.pem'
dkim=_ensure_dkim_keypair(key_path)
provision_dns(zone_id=zone,sender_domain=domain,ehlo=ehlo,source_ip=source_ip,selector=selector,dkim_txt=dkim,inbound_mx=mx,cf_token=token,cf_global_key=api_key,cf_email=email)
ptr='not_requested'
if os.environ.get('HETZNER_SERVER_ID') and os.environ.get('HETZNER_TOKEN'):
    ensure_ptr(source_ip=source_ip, ehlo=ehlo, hetzner_server_id=os.environ['HETZNER_SERVER_ID'], hetzner_token=os.environ['HETZNER_TOKEN'])
    ptr='set'
script=_vps_bootstrap_script(domain=domain,ehlo=ehlo,source_ip=source_ip,selector=selector,dkim_private_key_path=str(key_path))
script_path=s.db_path.parent/'bootstrap'/domain/'vps-bootstrap.sh'
script_path.parent.mkdir(parents=True, exist_ok=True); script_path.write_text(script)
print(json.dumps({'ok':True,'domain':domain,'ptr':ptr,'dkim_key':str(key_path),'vps_script':str(script_path)}, indent=2))
PY
fi

info "Installed. Console: $PUBLIC_ORIGIN/"
info "Setup page (after sign-in): $PUBLIC_ORIGIN/#setup"
info "Service: systemctl status postline-os.service"
info "Autonomy timer: systemctl status postline-os-autonomy.timer"
info "Delivery timer: systemctl status postline-os-delivery.timer (operator-gated; sends only when live is configured)"
info "Terminal setup check: $VENV/bin/python -m saas.cli --origin $PUBLIC_ORIGIN --key <API_KEY> setup"
info "Terminal sandbox send: $VENV/bin/python -m saas.cli --origin $PUBLIC_ORIGIN --key <API_KEY> send --sender you@verified-domain --recipient test@example.test --subject 'Hello' --text 'Test' --mode sandbox --idempotency-key $(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen)"
info "If port 25/PTR are not ready at provider, control plane still works; live sending remains gated."
