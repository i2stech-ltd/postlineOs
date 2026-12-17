#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

fail() { printf 'POSTLINE OS: %s\n' "$*" >&2; exit 1; }
info() { printf 'POSTLINE OS: %s\n' "$*"; }
ask() {
  local prompt="$1" default="${2:-}" secret="${3:-no}" val=""
  if [[ "$secret" == "yes" ]]; then
    read -r -s -p "$prompt: " val; echo >&2
  else
    if [[ -n "$default" ]]; then read -r -p "$prompt [$default]: " val; else read -r -p "$prompt: " val; fi
  fi
  printf '%s' "${val:-$default}"
}

[[ $EUID == 0 ]] || fail 'Run as root: sudo bash postline-1click.sh'
[[ -t 0 ]] || fail 'Run interactively (this script asks for credentials).'

SOURCE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cd "$SOURCE_DIR"
ENV_FILE=/etc/postline-os/postline-os.env

info '=== POSTLINE OS 1-Click Setup + Live Test ==='
echo
info 'Step 1/6: Deployment settings'
POSTLINE_PUBLIC_ORIGIN="${POSTLINE_PUBLIC_ORIGIN:-$(ask "Public origin (e.g. https://mail.example.com or http://IP:8000)" "http://$(hostname -I 2>/dev/null | awk '{print $1}'):8000")}"
POSTLINE_ADMIN_EMAIL="${POSTLINE_ADMIN_EMAIL:-$(ask "Admin email" "")}" 
POSTLINE_ADMIN_NAME="${POSTLINE_ADMIN_NAME:-$(ask "Admin name" "Operator")}" 
if [[ -z "${POSTLINE_ADMIN_PASSWORD:-}" ]]; then POSTLINE_ADMIN_PASSWORD="$(ask "Admin password (hidden)" "" yes)"; fi

echo
info 'Step 2/6: Cloudflare DNS bootstrap (recommended - automates DNS/DKIM/MX)'
DO_CF="$(ask "Configure Cloudflare DNS bootstrap now? (yes/no)" "yes")"
if [[ "$DO_CF" == "yes" ]]; then
  CF_DOMAIN="${CF_DOMAIN:-$(ask "Sending domain (e.g. mail.example.com)" "")}"
  CF_SOURCE_IP="${CF_SOURCE_IP:-$(ask "VPS public IP" "$(curl -fsS https://ifconfig.me 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}')")}" 
  CF_INBOUND_MX="${CF_INBOUND_MX:-$(ask "Inbound MX hostname" "$CF_DOMAIN")}" 
  CF_ZONE_ID="${CF_ZONE_ID:-$(ask "Cloudflare Zone ID" "")}" 
  CF_EMAIL="${CF_EMAIL:-$(ask "Cloudflare email" "")}" 
  if [[ -z "${CF_API_TOKEN:-}" ]]; then CF_API_TOKEN="$(ask "Cloudflare API Token (hidden, recommended; leave blank to use Global API Key)" "" yes)"; fi
  if [[ -z "$CF_API_TOKEN" && -z "${CF_API_KEY:-}" ]]; then CF_API_KEY="$(ask "Cloudflare Global API Key (hidden)" "" yes)"; fi
  CF_SELECTOR="${CF_SELECTOR:-postline}"
  CF_EHLO="${CF_EHLO:-mta.$CF_DOMAIN}"
  export CF_DOMAIN CF_SOURCE_IP CF_INBOUND_MX CF_ZONE_ID CF_EMAIL CF_API_TOKEN CF_API_KEY CF_SELECTOR CF_EHLO
fi

export POSTLINE_PUBLIC_ORIGIN POSTLINE_ADMIN_EMAIL POSTLINE_ADMIN_NAME POSTLINE_ADMIN_PASSWORD
echo
info 'Step 3/6: Deploying POSTLINE OS...'
bash "$SOURCE_DIR/deploy-postline-os.sh"

# wait for health
VENV=/opt/postline-os/app/.venv
ORIGIN="${POSTLINE_PUBLIC_ORIGIN%/}"
for i in $(seq 1 30); do
  if curl -fsS "$ORIGIN/v1/health" >/dev/null 2>&1; then break; fi
  sleep 1
done
curl -fsS "$ORIGIN/v1/health" >/dev/null || fail "Control plane not healthy at $ORIGIN/v1/health"

echo
info 'Step 4/6: Create/login admin and get API key (for tests)'
# Ensure admin exists (deploy may have created); create an API key locally for testing
API_KEY=$("$VENV/bin/python" - <<PY
from saas.config import Settings
from saas.db import Database
from saas.security import generate_key, hash_key, key_prefix
from uuid import uuid4
import os
s=Settings.from_env(); db=Database(s.db_path); db.initialize()
email=os.environ['POSTLINE_ADMIN_EMAIL'].lower().strip()
with db.transaction() as c:
    t=c.execute('SELECT id FROM tenants WHERE email=?',(email,)).fetchone()
    if not t:
        raise SystemExit('admin tenant not found (check admin email/password)')
    tid=t['id']
    raw=generate_key(); kid=str(uuid4())
    c.execute("INSERT INTO api_keys (id,tenant_id,name,prefix,key_hash,last_four) VALUES (?,?,?,?,?,?)",(kid,tid,'1click-test',key_prefix(raw),hash_key(raw),raw[-4:]))
print(raw)
PY
)
info "API key created for testing: ${API_KEY:0:12}...${API_KEY: -4}"

echo
info 'Step 5/6: Sandbox deliverability test (safe)'
TEST_RECIPIENT="$(ask "Test recipient email (your real inbox)" "")"
TEST_SENDER="${TEST_SENDER:-test@${CF_DOMAIN:-example.test}}"
if [[ -n "$TEST_RECIPIENT" ]]; then
  curl -fsS -X POST "$ORIGIN/v1/messages" \
    -H "Authorization: Bearer $API_KEY" \
    -H "Content-Type: application/json" \
    -H "Idempotency-Key: 1click-sandbox-$(cat /proc/sys/kernel/random/uuid 2>/dev/null || echo $RANDOM)" \
    -d "{\"sender\":\"$TEST_SENDER\",\"recipient\":\"$TEST_RECIPIENT\",\"subject\":\"POSTLINE OS sandbox test\",\"text\":\"This is a POSTLINE OS sandbox test. Sandbox path works if this is accepted.\",\"mode\":\"sandbox\"}" | "$VENV/bin/python" -m json.tool || true
  info 'Sandbox send attempted. Check UI: #messages'
fi

echo
info 'Step 6/6: Live deliverability test (REAL email)'
LIVE_OK="$(ask "Attempt LIVE send now? Requires verified domain, port 25 open, PTR recommended, IP not blacklisted (yes/no)" "no")"
if [[ "$LIVE_OK" == "yes" ]]; then
  LIVE_LIMIT="${SAAS_LIVE_MONTHLY_LIMIT:-$(ask "Set live monthly limit (e.g. 100)" "100")}"
  if [[ -f "$ENV_FILE" ]]; then
    if grep -q '^SAAS_LIVE_MONTHLY_LIMIT=' "$ENV_FILE"; then sed -i "s/^SAAS_LIVE_MONTHLY_LIMIT=.*/SAAS_LIVE_MONTHLY_LIMIT=$LIVE_LIMIT/" "$ENV_FILE"; else echo "SAAS_LIVE_MONTHLY_LIMIT=$LIVE_LIMIT" >> "$ENV_FILE"; fi
    if grep -q '^SAAS_LIVE_SENDING=' "$ENV_FILE"; then sed -i "s/^SAAS_LIVE_SENDING=.*/SAAS_LIVE_SENDING=true/" "$ENV_FILE"; else echo "SAAS_LIVE_SENDING=true" >> "$ENV_FILE"; fi
    if [[ -n "${CF_DOMAIN:-}" ]]; then
      if grep -q '^SAAS_LIVE_DOMAINS=' "$ENV_FILE"; then sed -i "s/^SAAS_LIVE_DOMAINS=.*/SAAS_LIVE_DOMAINS=${CF_DOMAIN}/" "$ENV_FILE"; else echo "SAAS_LIVE_DOMAINS=${CF_DOMAIN}" >> "$ENV_FILE"; fi
    fi
  fi
  systemctl restart postline-os.service || true
  systemctl restart postline-os-delivery.timer 2>/dev/null || true
  sleep 2

  # ensure domain exists and try verify
  if [[ -n "${CF_DOMAIN:-}" ]]; then
    info "Ensuring domain exists and verifying $CF_DOMAIN..."
    curl -fsS -X POST "$ORIGIN/v1/domains" -H "Authorization: Bearer $API_KEY" -H 'Content-Type: application/json' -d "{\"domain\":\"$CF_DOMAIN\"}" >/dev/null 2>&1 || true
    curl -fsS -X POST "$ORIGIN/v1/domains/$CF_DOMAIN/verify" -H "Authorization: Bearer $API_KEY" >/dev/null 2>&1 || true
  fi

  LIVE_SENDER="$(ask "Live sender (must be on verified domain)" "postmaster@${CF_DOMAIN:-example.com}")"
  LIVE_RECIPIENT="$(ask "Live recipient (your real inbox)" "$TEST_RECIPIENT")"
  info "Sending LIVE test..."
  HTTP=$(curl -sS -o /tmp/postline-live.json -w '%{http_code}' -X POST "$ORIGIN/v1/messages" \
    -H "Authorization: Bearer $API_KEY" \
    -H "Content-Type: application/json" \
    -H "Idempotency-Key: 1click-live-$(cat /proc/sys/kernel/random/uuid 2>/dev/null || echo $RANDOM)" \
    -d "{\"sender\":\"$LIVE_SENDER\",\"recipient\":\"$LIVE_RECIPIENT\",\"subject\":\"POSTLINE OS LIVE deliverability test\",\"text\":\"This is a POSTLINE OS LIVE test. If received, live delivery is working.\",\"mode\":\"live\"}" || true)
  echo "HTTP $HTTP"
  cat /tmp/postline-live.json 2>/dev/null || true
  echo
  if [[ "$HTTP" == "200" || "$HTTP" == "201" || "$HTTP" == "202" ]]; then
    info 'LIVE send accepted by POSTLINE OS. Check recipient inbox/spam and #messages.'
  else
    info 'LIVE send was blocked/failed (this can be expected if provider/network prerequisites are not met).'
    info "Checks: domain verified (#domains), monthly limit set, port 25 open, PTR set, blacklist: https://multi.rodev.com/blacklist-check?ip=${CF_SOURCE_IP:-$CF_SOURCE_IP}"
  fi
fi

echo
info '=== DONE ==='
info "UI:      $ORIGIN/"
info "Setup:   $ORIGIN/#setup"
info "Send:    $ORIGIN/#send"
info "Messages:$ORIGIN/#messages"
info "API key (save this): $API_KEY"
