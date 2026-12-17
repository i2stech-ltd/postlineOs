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
POSTLINE_PUBLIC_ORIGIN="${POSTLINE_PUBLIC_ORIGIN:-$(ask "Public origin (e.g. https://mail.YOUR_DOMAIN or http://YOUR_VPS_IP:8000)" "http://$(hostname -I 2>/dev/null | awk '{print $1}'):8000")}"
POSTLINE_ADMIN_EMAIL="${POSTLINE_ADMIN_EMAIL:-$(ask "Admin email" "")}" 
POSTLINE_ADMIN_NAME="${POSTLINE_ADMIN_NAME:-$(ask "Admin name" "Operator")}" 
if [[ -z "${POSTLINE_ADMIN_PASSWORD:-}" ]]; then POSTLINE_ADMIN_PASSWORD="$(ask "Admin password (hidden)" "" yes)"; fi

echo
info 'Step 2/6: Cloudflare DNS bootstrap (recommended - automates DNS/DKIM/MX)'
DO_CF="$(ask "Configure Cloudflare DNS bootstrap now? (yes/no)" "yes")"
if [[ "$DO_CF" == "yes" ]]; then
  CF_DOMAIN="${CF_DOMAIN:-$(ask "Sending domain (e.g. mail.YOUR_DOMAIN)" "")}"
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
TEST_SENDER="${TEST_SENDER:-test@${CF_DOMAIN:-YOUR_DOMAIN}}"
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
  LIVE_SENDER_DEFAULT="postmaster@${CF_DOMAIN:-YOUR_DOMAIN}}"
  LIVE_SENDER="$(ask "Live sender (must be on verified domain)" "$LIVE_SENDER_DEFAULT")"
  LIVE_RECIPIENT="$(ask "Live recipient (your real inbox)" "$TEST_RECIPIENT")"
  LIVE_SELECTOR="${CF_SELECTOR:-postline}"
  LIVE_EHLO="${CF_EHLO:-mta.${CF_DOMAIN:-YOUR_DOMAIN}}"
  LIVE_SOURCE_IP="${CF_SOURCE_IP:-$(curl -fsS https://ifconfig.me 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}')}"
  DKIM_KEY_FILE="/var/lib/postline-os/dkim/bootstrap/${CF_DOMAIN:-YOUR_DOMAIN}/${LIVE_SELECTOR}.pem"

  # Ensure DKIM key exists for direct pilot
  if [[ -n "${CF_DOMAIN:-}" ]]; then
    CF_DOMAIN="$CF_DOMAIN" CF_SELECTOR="$LIVE_SELECTOR" DKIM_KEY_FILE="$DKIM_KEY_FILE" "$VENV/bin/python" - <<'PY'
from pathlib import Path
from saas.config import Settings
from saas.db import Database
from saas.app import _ensure_dkim_keypair
import os
s=Settings.from_env(); db=Database(s.db_path); db.initialize()
domain=os.environ.get('CF_DOMAIN','').strip().lower()
selector=os.environ.get('CF_SELECTOR','postline')
key=Path(os.environ['DKIM_KEY_FILE'])
key.parent.mkdir(parents=True, exist_ok=True)
_ensure_dkim_keypair(key)
print('dkim_ready', key)
PY
  fi

  # Mark admin subscription active locally (self-hosted owner test) and ensure domain is verified
  POSTLINE_ADMIN_EMAIL="$POSTLINE_ADMIN_EMAIL" CF_DOMAIN="${CF_DOMAIN:-}" CF_SELECTOR="$LIVE_SELECTOR" "$VENV/bin/python" - <<'PY'
from saas.config import Settings
from saas.db import Database
import os, time
s=Settings.from_env(); db=Database(s.db_path); db.initialize()
email=os.environ['POSTLINE_ADMIN_EMAIL'].lower().strip()
domain=os.environ.get('CF_DOMAIN','').strip().lower()
now=int(time.time())
with db.transaction() as c:
    t=c.execute('SELECT id FROM tenants WHERE email=?',(email,)).fetchone()
    if not t:
        raise SystemExit('admin tenant not found')
    tid=t['id']
    c.execute("""INSERT INTO billing_subscriptions (tenant_id,stripe_customer_id,stripe_subscription_id,status,current_period_end,updated_at)
                 VALUES (?,?,?,?,?,?)
                 ON CONFLICT(tenant_id) DO UPDATE SET status=excluded.status, current_period_end=excluded.current_period_end, updated_at=excluded.updated_at""",
              (tid, f'cus_local_{tid[:8]}', f'sub_local_{tid[:8]}', 'active', now+365*24*3600, now))
    if domain:
        c.execute("""INSERT INTO sending_domains (tenant_id,domain,selector,created_at,verified_at)
                     VALUES (?,?,?,?,?)
                     ON CONFLICT(tenant_id,domain) DO UPDATE SET verified_at=COALESCE(sending_domains.verified_at, excluded.verified_at)""",
                  (tid, domain, os.environ.get('CF_SELECTOR','postline'), now, now))
print('billing_active_and_domain_ready')
PY

  if [[ -f "$ENV_FILE" ]]; then
    upsert_env() { local k="$1" v="$2"; if grep -q "^${k}=" "$ENV_FILE"; then sed -i "s|^${k}=.*|${k}=${v}|" "$ENV_FILE"; else echo "${k}=${v}" >> "$ENV_FILE"; fi; }
    upsert_env SAAS_LIVE_MONTHLY_LIMIT "$LIVE_LIMIT"
    upsert_env SAAS_LIVE_SENDING "true"
    upsert_env SAAS_SEND_RATE_LIMIT "60"
    upsert_env SAAS_DELIVERY_TRANSPORT "direct"
    [[ -n "${CF_DOMAIN:-}" ]] && upsert_env SAAS_LIVE_DOMAINS "${CF_DOMAIN}"
    upsert_env SAAS_DIRECT_EHLO "$LIVE_EHLO"
    upsert_env SAAS_DIRECT_SOURCE_IP "$LIVE_SOURCE_IP"
    upsert_env SAAS_DIRECT_SENDER "$LIVE_SENDER"
    upsert_env SAAS_DIRECT_DKIM_SELECTOR "$LIVE_SELECTOR"
    upsert_env SAAS_DIRECT_DKIM_KEY_FILE "$DKIM_KEY_FILE"
    upsert_env SAAS_DIRECT_RECIPIENTS "$LIVE_RECIPIENT"
  fi
  systemctl restart postline-os.service || true
  systemctl restart postline-os-delivery.timer 2>/dev/null || true
  sleep 2

  # ensure domain exists and try verify via API too
  if [[ -n "${CF_DOMAIN:-}" ]]; then
    info "Ensuring domain exists and verifying $CF_DOMAIN..."
    curl -fsS -X POST "$ORIGIN/v1/domains" -H "Authorization: Bearer $API_KEY" -H 'Content-Type: application/json' -d "{\"domain\":\"$CF_DOMAIN\"}" >/dev/null 2>&1 || true
    curl -fsS -X POST "$ORIGIN/v1/domains/$CF_DOMAIN/verify" -H "Authorization: Bearer $API_KEY" >/dev/null 2>&1 || true
  fi

  info "Sending LIVE test to $LIVE_RECIPIENT ..."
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

cat <<NEXT

========== NEXT ACTIONS (after successful deploy) ==========
1) Open Admin UI:         $ORIGIN/
2) Login:                 $POSTLINE_ADMIN_EMAIL
3) Check setup/readiness: $ORIGIN/#setup
4) Verify domain/DNS:     $ORIGIN/#domains  (must show verified)
5) Confirm API key:       $ORIGIN/#keys      (save key shown above)
6) Send test from UI:     $ORIGIN/#send      (sandbox first, then live)
7) Check delivery/logs:   $ORIGIN/#messages
8) If LIVE fails, fix VPS/provider prerequisites:
   - Outbound port 25 open
   - PTR/rDNS set for VPS IP -> ${LIVE_EHLO:-mta.YOUR_DOMAIN} 
   - Domain DKIM/SPF/DMARC/MX propagated
   - IP not blacklisted: https://multi.rodev.com/blacklist-check?ip=${CF_SOURCE_IP:-YOUR_VPS_IP}
9) Re-test LIVE from terminal:
   source /opt/postline-os/app/.venv/bin/activate
   python -m saas.cli --origin $ORIGIN --key '$API_KEY' send --sender '${LIVE_SENDER:-postmaster@YOUR_DOMAIN}' --recipient '${LIVE_RECIPIENT:-you@YOUR_REAL_EMAIL}' --subject 'POSTLINE OS LIVE Test' --text 'Live test' --mode live --idempotency-key \$(uuidgen)
============================================================
NEXT

