# POSTLINE OS control plane (v2) — self-hosted ESP / outgoing email infrastructure

This document describes the multi-tenant SaaS layer that sits on top of the
existing mail engine. The console is intentionally **sandbox-first**: the UI
never submits live mail, and live delivery remains gated by operator
configuration, a paid subscription, a verified sending domain, suppression
checks, and the delivery worker.

## What is included

- **Tenant isolation** — every account, API key, domain, message, suppression,
  webhook, audit entry, and usage counter is scoped to a tenant.
- **Owner authentication** — scrypt password hashing, signed-out sessions,
  rotating session tokens, cookie hardening, CSRF header/origin checks, and
  login/signup throttling.
- **API keys** — tenant-scoped bearer keys, one-time secret display, prefix
  listing, expiry, and revocation.
- **Domains** — per-tenant ownership TXT proof, manual DNS instructions,
  optional Cloudflare publication, and DNS verification.
- **Sandbox dispatch** — idempotent `/v1/messages` submissions with quota,
  rate, and suppression checks. Accepted requests are recorded, not delivered.
- **Compliance controls** — per-tenant suppression list that is enforced before
  a message is accepted.
- **Webhooks** — tenant-scoped HTTPS endpoints with signed sample events,
  delivery history, and public-endpoint validation.
- **Observability** — health checks, workspace counters, and a bounded audit
  trail for account, key, domain, suppression, webhook, message, event, and AI
  actions.
- **AI Studio** — bounded template drafting, content preflight, DNS diagnosis,
  analytics interpretation, and reply drafting with per-tenant budgets, saved
  runs, and explicit human review.
- **Telemetry events** — API-key-only ingest of delivery/open/click events with
  local human-vs-machine classification, separated from vendor metrics.
- **Data export** — CSV export of the current tenant's message log.
- **Billing** — Stripe checkout/portal hooks and subscription state, when
  configured by the operator.

## Web interface

`/` serves a single-page console with these sections:

| Section | Purpose |
| --- | --- |
| Overview | Quota, subscription, billing entry points, refresh |
| API keys | Provision, copy once, revoke |
| Domains | Add domain, publish/verify ownership TXT |
| Sandbox | Submit a test request with a bearer key |
| History | Message log and CSV export |
| Suppressions | Add/remove blocked recipients |
| Webhooks | Register endpoints, select events, test, inspect deliveries |
| AI Studio | Draft/preflight/DNS/analytics/reply assistants, run review, inspector |
| Observability | Health badges, counters, recent audit events |

All API traffic from the page is same-origin, uses `fetch` with
`credentials: "same-origin"`, and sends `X-SaaS-Request: 1` for mutations.
Static assets are served with `Cache-Control: no-store`, `nosniff`, a strict
Content-Security-Policy, and `Referrer-Policy: no-referrer`. No inline scripts
or styles are used.

## Key API routes

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| POST | `/v1/auth/register` | CSRF | Create workspace and owner session |
| POST | `/v1/auth/login` | CSRF | Start owner session |
| POST | `/v1/auth/logout` | Session | End owner session |
| GET | `/v1/account` | Session | Identity, quotas, subscription |
| GET/POST/DELETE | `/v1/keys` | Session | Manage API keys |
| GET/POST | `/v1/domains` | Session | Manage sending domains |
| POST | `/v1/domains/{domain}/cloudflare` | Session | Publish ownership TXT |
| POST | `/v1/domains/{domain}/verify` | Session | Verify ownership TXT |
| POST | `/v1/bootstrap/cloudflare` | Session + confirm | Turnkey DNS bootstrap: generate/store DKIM key, provision Cloudflare mail DNS, publish/verify ownership TXT; returns remaining VPS/provider blockers |
| GET/POST/DELETE | `/v1/suppressions` | Session | Manage suppression list |
| GET | `/v1/messages` | Session | Message log |
| POST | `/v1/messages` | Bearer key + idempotency key | Submit a sandbox or live request |
| POST | `/v1/events` | Bearer key | Record delivery/open/click events with human/machine classification |
| GET | `/v1/exports/messages` | Session | CSV export |
| GET/POST/DELETE | `/v1/webhooks` | Session | Manage webhooks |
| POST | `/v1/webhooks/{id}/test` | Session | Send a signed sample event |
| GET | `/v1/webhooks/{id}/deliveries` | Session | Delivery history |
| POST | `/v1/webhooks/{id}/deliveries/{delivery_id}/replay` | Session | Replay a stored webhook delivery |
| GET/POST | `/v1/templates` | Session | Manage draft/published message templates |
| GET/PUT | `/v1/templates/{id}` | Session | Read/update a template (published edits return to draft) |
| POST | `/v1/templates/{id}/preflight` | Session | Run AI preflight against a template |
| POST | `/v1/templates/{id}/publish` | Session | Publish only when preflight is ready |
| GET | `/v1/analytics/summary` | Session | Bot-purified/human event summary and 14-day message series |
| GET/POST | `/v1/workflows` | Session | Create/list autonomous workflows (safe allowlisted actions) |
| POST | `/v1/workflows/{id}/run` | Session | Run a workflow now |
| POST | `/v1/workflows/{id}/toggle` | Session | Enable/disable workflow scheduling |
| GET | `/v1/workflows/runs` | Session | Workflow run history |
| GET | `/v1/ai` | Session or bearer key | AI provider status and daily budget |
| POST | `/v1/ai/draft` | Session or bearer key | Generate a bounded template draft |
| POST | `/v1/ai/preflight` | Session or bearer key | Run content/stream preflight checks |
| POST | `/v1/ai/dns` | Session or bearer key | Explain common DNS record conflicts |
| POST | `/v1/ai/analytics` | Session or bearer key | Interpret a question and run a bounded tenant query |
| POST | `/v1/ai/inbox` | Session or bearer key | Draft a human-review reply |
| GET | `/v1/ai/runs` | Session | Recent AI runs for the workspace |
| GET | `/v1/ai/runs/{id}` | Session | Inspect a stored AI run |
| POST | `/v1/ai/runs/{id}/approve` | Session | Mark an AI run as reviewed (no send side effect) |
| GET | `/v1/stats` | Session | Workspace counters |
| GET | `/v1/audit` | Session | Recent tenant audit events |
| GET | `/v1/health` | Public | Service health and transport |

## AI guardrails

- AI is **assistive only**. It never sends mail, never modifies suppression/live
  guardrails, and never bypasses verification, quotas, or review.
- Every AI run is stored per tenant with actor, provider/model, bounded input,
  output, and audit records (`ai.*`, `event.ingested`).
- Default provider is deterministic/local (`postline-rules-v1`) so the feature
  works without external credentials.
- Optional remote provider is configured by operator env vars:
  - `SAAS_AI_PROVIDER=http`
  - `SAAS_AI_BASE_URL=https://api.openai.com/v1` (HTTPS origin/path only)
  - `SAAS_AI_API_KEY=...`
  - `SAAS_AI_MODEL=...`
  - `SAAS_AI_DAILY_LIMIT=50`
- Remote output is treated as untrusted text. Safety decisions (stream rules,
  unsubscribe/tracking checks, DNS collision findings, analytics query shape)
  are recomputed locally before a result is returned or stored.
- The console marks runs as reviewed explicitly; review does not dispatch mail.

## Webhook verification

Each webhook is created with a one-time `whsec_...` secret. Deliveries include:

- `X-Postline-Event` — event name
- `X-Postline-Signature` — hex HMAC-SHA256 of the raw JSON body

Verify with a constant-time comparison:

```python
import hashlib
import hmac

expected = hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
if not hmac.compare_digest(expected, header_signature):
    raise ValueError("invalid signature")
```

Endpoints are restricted to public HTTPS destinations on port 443 with no
embedded credentials. Test deliveries connect to a validated public address
with SNI preserved and do not follow redirects.

## Engine integration

- Sandbox submissions use the same `/v1/messages` contract as live submissions;
  only the mode and guardrails differ.
- Live requests are queued for `saas.worker`, which builds RFC-compliant
  messages and hands them to `engine.direct_smtp` when the operator enables the
  pilot.
- Domain ownership uses `engine.cloudflare_client` and DNS TXT verification.
- Suppression checks are shared with the delivery worker.
- No obfuscation, spoofing, or filter-evasion behavior is enabled by the SaaS
  layer. The UI cannot enable it.

## Autonomous workflows

- Workflows are tenant-scoped, audited, allowlisted actions (`analytics.summary`, `ai.draft`, `ai.preflight`, `ai.dns`).
- They can run on demand or on a schedule (`schedule_seconds`); due workflows are executed by `python -m saas.autonomy`.
- Workflows **cannot** send live mail, bypass suppression/verification/quota/CSRF controls, or perform unsafe actions.

## Headless CLI

```powershell
$env:POSTLINE_ORIGIN = 'http://127.0.0.1:8000'
$env:POSTLINE_API_KEY = 'sk_saas_...'
python -m saas.cli health
python -m saas.cli stats
python -m saas.cli templates
python -m saas.cli ai-draft --purpose transactional --goal "confirm an order"
python -m saas.cli send --sender you@verified.test --recipient user@example.test --subject Hi --text Hello --idempotency-key demo-1
```

## Run locally

```powershell
$env:SAAS_PUBLIC_ORIGIN = 'http://127.0.0.1:8000'
$env:SAAS_DB_PATH = 'data/saas-preview.sqlite3'
python -m uvicorn saas.app:create_app --factory --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/`, register a workspace, and use the Sandbox
section. Real delivery additionally requires a Linux mail host, DNS/PTR/FCrDNS,
DKIM, outbound port 25, and a valid operator configuration.

## Tests

```powershell
python -m pytest -q
node --check saas/static/dashboard.js
```

The suite covers tenant isolation, authentication/CSRF, domain proof, live
pilot admission, billing webhooks, the customer journey, the dashboard assets,
and the enterprise console endpoints.
