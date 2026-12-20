import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import secrets
import socket
import sqlite3
import ssl
import time
import unicodedata
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import SplitResult, urlencode, urlsplit
from uuid import uuid4

import dns.exception
import dns.rdata
import dns.resolver
from dns.rdtypes.ANY.TXT import TXT
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from engine.cloudflare_client import CFError, cf_request
from engine.pilot_dns import PilotDNSError, ensure_ptr, provision_dns

from .ai import AIEngine, AIError, classify_actor
from .config import (
    DOMAIN_PROOF_PREFIX,
    _DNS_LABEL,
    Settings,
    normalize_domain,
    normalize_mailbox,
)
from .db import (
    Database,
    has_verified_domain,
    is_suppressed,
    recipient_block_status,
    record_audit,
)
from .security import (
    KEY_PREFIX,
    KEY_TTL,
    auth_source,
    check_password,
    consume_request_limits,
    enforce_owner_request,
    issue_session,
    require_api_key,
    require_owner,
    session_hash,
    set_session_cookie,
    token_hash,
)

Mode = Literal["sandbox", "live"]


def require_workspace(request: Request) -> tuple[str, str]:
    """Accept a bearer API key or an owner session (CSRF checked)."""
    if "authorization" in request.headers:
        with closing(_db(request).connect()) as connection:
            tenant_id = require_api_key(request, connection)
        return tenant_id, "api_key"
    digest = session_hash(request)
    if digest:
        enforce_owner_request(request)
        with closing(_db(request).connect()) as connection:
            row = connection.execute(
                "SELECT tenant_id FROM owner_sessions WHERE token_hash = ? AND expires_at > ?",
                (digest, int(time.time())),
            ).fetchone()
        if row is not None:
            return str(row["tenant_id"]), "owner"
    with closing(_db(request).connect()) as connection:
        tenant_id = require_api_key(request, connection)
    return tenant_id, "api_key"


Owner = Annotated[str, Depends(require_owner)]
Workspace = Annotated[tuple[str, str], Depends(require_workspace)]
router = APIRouter(prefix="/v1")
_LIVE_DAILY_LIMIT = 20
_DAY_SECONDS = 86400
_IDEMPOTENCY_KEY = re.compile(r"[!-~]{1,128}")
_CLOUDFLARE_PATH = re.compile(r"/v1/domains/[^/]+/cloudflare")
_MESSAGE_SUMMARY = "id, sender, recipient, subject, status, created_at"
_MESSAGE_WITH_DELIVERY = (
    _MESSAGE_SUMMARY + ", (SELECT status FROM postfix_deliveries WHERE message_id = messages.id) AS delivery_status"
)
_BODY_LIMITS = {
    "/v1/auth/login": 4096,
    "/v1/keys": 2048,
    "/v1/domains": 2048,
    "/v1/suppressions": 2048,
    "/v1/complaints": 2048,
    "/v1/messages": 128 * 1024,
    "/v1/dashboard/messages": 128 * 1024,
    "/v1/webhooks": 4096,
    "/v1/events": 8192,
    "/v1/ai/draft": 8192,
    "/v1/ai/preflight": 32768,
    "/v1/ai/dns": 8192,
    "/v1/ai/analytics": 2048,
    "/v1/ai/inbox": 16384,
    "/v1/templates": 65536,
    "/v1/bootstrap/cloudflare": 4096,
    "/v1/workflows": 8192,
    "/v1/contacts": 4096,
    "/v1/contacts/import": 2_100_000,
    "/v1/audiences": 4096,
    "/v1/campaigns": 131072,
}
_WEBHOOK_EVENTS = frozenset(
    {
        "message.sandboxed",
        "message.queued",
        "message.submitted",
        "message.failed",
        "message.blocked",
        "domain.verified",
        "key.created",
    }
)


class ApiProtection:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope["path"].startswith("/v1/"):
            await self.app(scope, receive, send)
            return

        async def send_private(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Cache-Control"] = "no-store"
                headers["X-Content-Type-Options"] = "nosniff"
            await send(message)

        limit = None
        if scope["method"] in {"POST", "PUT", "PATCH"}:
            path = scope["path"]
            if _CLOUDFLARE_PATH.fullmatch(path):
                limit = 2048
            else:
                limit = _BODY_LIMITS.get(path)
                if limit is None and path.startswith("/v1/templates/"):
                    limit = _BODY_LIMITS["/v1/templates"]
                if limit is None and path.startswith("/v1/audiences/"):
                    limit = _BODY_LIMITS["/v1/audiences"]
                if limit is None and path.startswith("/v1/campaigns/"):
                    limit = 4096
        if limit is None:
            await self.app(scope, receive, send_private)
            return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > limit:
                await JSONResponse(
                    {"detail": "Request body too large"}, status_code=413
                )(scope, receive, send_private)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        replayed = False

        async def buffered_receive() -> Message:
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, buffered_receive, send_private)


def _plain_field(value: str) -> str:
    if not value.strip() or any(
        unicodedata.category(char) in {"Cc", "Cs", "Zl", "Zp"} for char in value
    ):
        raise ValueError(
            "Expected nonempty text without control characters or line breaks"
        )
    return value


def _text_field(value: str, limit: int, *, required: bool = True) -> str:
    if len(value.encode("utf-8")) > limit or any(
        unicodedata.category(char) == "Cc" and char not in "\t\r\n" for char in value
    ):
        raise ValueError("Invalid text field")
    if required and not value.strip():
        raise ValueError("Text is required")
    return value


class JsonInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class NamedInput(JsonInput):
    name: str = Field(min_length=1, max_length=80)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _plain_field(value).strip()


class EmailInput(JsonInput):
    email: str = Field(min_length=3, max_length=254)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return normalize_mailbox(value).lower()


class WarmupScheduleInput(JsonInput):
    daily_volumes: list[int] = Field(default=None, description="Custom daily send volumes. If not provided, a default 30-day ramp is generated.")

    @field_validator("daily_volumes")
    @classmethod
    def validate_volumes(cls, value: list[int] | None) -> list[int] | None:
        if value is not None and len(value) == 0:
            raise ValueError("daily_volumes must have at least one day")
        if value is not None:
            for v in value:
                if not isinstance(v, int) or v < 0:
                    raise ValueError("daily_volumes must contain non-negative integers")
        return value


class ComplaintReport(JsonInput):
    recipient: str = Field(min_length=3, max_length=254)
    complainant_domain: str = Field(default="", max_length=254)
    complainant_email: str = Field(default="", max_length=254)
    timestamp: int | None = None
    signal_type: Literal["postmaster", "feedback_loop"] = "postmaster"
    user_ip: str = Field(default="", max_length=64, repr=False)

    @field_validator("recipient")
    @classmethod
    def validate_recipient(cls, value: str) -> str:
        return normalize_mailbox(value).lower()


class LoginInput(EmailInput):
    password: str = Field(min_length=1, max_length=128, repr=False)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        value.encode("utf-8")
        return value


class DomainInput(JsonInput):
    domain: str = Field(max_length=254)

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        return normalize_domain(value)


class CloudflareInput(JsonInput):
    zone_id: str = Field(
        min_length=32, max_length=32, pattern=r"^[0-9A-Fa-f]{32}$", repr=False
    )
    api_token: str = Field(default="", max_length=256, repr=False)
    api_key: str = Field(default="", max_length=256, repr=False)
    email: str = Field(default="", max_length=254)

    @field_validator("api_token", "api_key")
    @classmethod
    def validate_secret(cls, value: str) -> str:
        if value and not re.fullmatch(r"[A-Za-z0-9_.-]+", value):
            raise ValueError("Invalid Cloudflare credential")
        return value

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return value.strip().lower()

    @model_validator(mode="after")
    def validate_auth(self):
        token = bool(self.api_token)
        global_key = bool(self.api_key or self.email)
        if token == global_key:
            # must provide token OR (api_key+email), not both/neither/partial
            if not (self.api_key and self.email) and not token:
                raise ValueError("Provide api_token or api_key+email")
            if token and global_key:
                raise ValueError("Provide only one Cloudflare auth method")
            if global_key and not (self.api_key and self.email):
                raise ValueError("Provide api_token or api_key+email")
        if self.email and ("@" not in self.email or "." not in self.email.rsplit("@",1)[-1] or " " in self.email):
            raise ValueError("Invalid Cloudflare account email")
        return self

    def auth(self):
        from engine.cloudflare_client import CloudflareAuth
        if self.api_token:
            return CloudflareAuth(token=self.api_token)
        return CloudflareAuth(global_key=self.api_key, email=self.email)


class WorkflowInput(JsonInput):
    name: str = Field(min_length=1, max_length=120)
    action: Literal["analytics.summary", "ai.draft", "ai.preflight", "ai.dns"]
    payload: dict[str, object] = Field(default_factory=dict)
    schedule_seconds: int = Field(default=0, ge=0, le=86400 * 30)
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _plain_field(value).strip()


class BootstrapInput(CloudflareInput):
    domain: str = Field(max_length=253)
    source_ip: str = Field(max_length=64)
    inbound_mx: str = Field(max_length=253)
    selector: str = Field(default="postline", min_length=1, max_length=63)
    ehlo: str = Field(default="", max_length=253)
    confirm: bool = False
    hetzner_server_id: str = Field(default="", max_length=32)
    hetzner_token: str = Field(default="", max_length=256, repr=False)

    @field_validator("domain", "inbound_mx")
    @classmethod
    def validate_host(cls, value: str) -> str:
        return normalize_domain(value)

    @field_validator("selector")
    @classmethod
    def validate_selector(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", value):
            raise ValueError("Invalid DKIM selector")
        return value.lower()

    @field_validator("ehlo")
    @classmethod
    def validate_ehlo(cls, value: str) -> str:
        return normalize_domain(value) if value else ""

    @field_validator("source_ip")
    @classmethod
    def validate_source_ip(cls, value: str) -> str:
        address = ipaddress.ip_address(value)
        if address.version != 4 or not address.is_global:
            raise ValueError("Source IP must be a public IPv4 address")
        return str(address)


def _vps_bootstrap_script(*, domain: str, ehlo: str, source_ip: str, selector: str, dkim_private_key_path: str) -> str:
    from pathlib import Path as _Path
    key_text = ""
    try:
        key_text = _Path(dkim_private_key_path).read_text(encoding="utf-8")
    except OSError:
        key_text = ""
    key_block = key_text.replace("\\", "\\\\").replace("$", "\\$").replace("`", "\\`")
    return f"""#!/usr/bin/env bash
set -euo pipefail
# PostLineOs VPS bootstrap (review before running)
DOMAIN={domain!s}
EHLO={ehlo!s}
SOURCE_IP={source_ip!s}
SELECTOR={selector!s}
DKIM_KEY_PATH={dkim_private_key_path!s}

if [ "$(id -u)" -ne 0 ]; then echo "Run as root"; exit 1; fi
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y postfix opendkim opendkim-tools

postconf -e "myhostname=$EHLO"
postconf -e "mydomain=$DOMAIN"
postconf -e "myorigin=$DOMAIN"
postconf -e "inet_interfaces=all"
postconf -e "inet_protocols=ipv4"
postconf -e "smtp_tls_security_level=may"
postconf -e "smtpd_tls_security_level=may"
postconf -e "milter_default_action=accept"
postconf -e "smtpd_milters=inet:127.0.0.1:8891"
postconf -e "non_smtpd_milters=inet:127.0.0.1:8891"

mkdir -p /etc/opendkim/keys/$DOMAIN
if [ -f "$DKIM_KEY_PATH" ]; then
  cp "$DKIM_KEY_PATH" "/etc/opendkim/keys/$DOMAIN/$SELECTOR.private"
else
  cat > "/etc/opendkim/keys/$DOMAIN/$SELECTOR.private" <<'KEY'
{key_block}KEY
fi
chown -R opendkim:opendkim /etc/opendkim/keys/$DOMAIN
chmod 600 /etc/opendkim/keys/$DOMAIN/$SELECTOR.private

cat >/etc/opendkim.conf <<CONF
Syslog yes
UMask 002
Mode sv
Socket inet:8891@127.0.0.1
UserID opendkim:opendkim
KeyTable /etc/opendkim/key.table
SigningTable refile:/etc/opendkim/signing.table
ExternalIgnoreList refile:/etc/opendkim/trusted.hosts
InternalHosts refile:/etc/opendkim/trusted.hosts
CONF

cat >/etc/opendkim/key.table <<CONF
$SELECTOR._domainkey.$DOMAIN $DOMAIN:$SELECTOR:/etc/opendkim/keys/$DOMAIN/$SELECTOR.private
CONF
cat >/etc/opendkim/signing.table <<CONF
*@${{DOMAIN}} $SELECTOR._domainkey.$DOMAIN
CONF
cat >/etc/opendkim/trusted.hosts <<CONF
127.0.0.1
localhost
$EHLO
$DOMAIN
CONF

systemctl enable --now opendkim
systemctl restart postfix
echo "PostLineOs VPS bootstrap complete. Still required: PTR/FCrDNS at provider and outbound TCP/25 open."
"""


def _ensure_dkim_keypair(path: Path) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key_path = Path(path)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        private = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    else:
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key_path.write_bytes(
            private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    public = private.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    import base64
    return "v=DKIM1; k=rsa; p=" + base64.b64encode(public).decode("ascii")


def _webhook_parts(value: str) -> tuple[SplitResult, str, int]:
    parts = urlsplit(value.strip())
    host = parts.hostname
    if (
        parts.scheme != "https"
        or not host
        or parts.username
        or parts.password
        or parts.port not in (None, 443)
        or "%" in host
    ):
        raise ValueError("Webhook URL must be HTTPS on port 443 without credentials")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if host == "localhost" or any(
            not _DNS_LABEL.fullmatch(label) for label in host.split(".")
        ):
            raise ValueError("Webhook host must be a public DNS name or IP") from None
    else:
        if not ipaddress.ip_address(host).is_global:
            raise ValueError("Webhook host must be a public IP address")
    return parts, host, 443


def _webhook_ip(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        try:
            answers = socket.getaddrinfo(
                hostname, 443, type=socket.SOCK_STREAM
            )
        except socket.gaierror:
            raise HTTPException(422, "Webhook host could not be resolved") from None
        candidates = {answer[4][0].split("%")[0] for answer in answers}
        if not candidates:
            raise HTTPException(422, "Webhook host could not be resolved")
        try:
            addresses = [ipaddress.ip_address(candidate) for candidate in candidates]
        except ValueError:
            raise HTTPException(422, "Webhook host resolved to an invalid address")
    else:
        addresses = [literal]
    if not all(address.is_global for address in addresses):
        raise HTTPException(422, "Webhook target is not an allowed public endpoint")
    return addresses[0]


class WebhookInput(JsonInput):
    name: str = Field(min_length=1, max_length=80)
    url: str = Field(max_length=500)
    events: list[str] = Field(min_length=1, max_length=20)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _plain_field(value).strip()

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        _webhook_parts(value)
        return value.strip()

    @field_validator("events")
    @classmethod
    def validate_events(cls, value: list[str]) -> list[str]:
        if (
            not value
            or any(event not in _WEBHOOK_EVENTS for event in value)
            or len(set(value)) != len(value)
        ):
            raise ValueError("Unsupported webhook event")
        return value


class AIVariableInput(JsonInput):
    name: str = Field(min_length=1, max_length=64)
    fallback: str = Field(default="", max_length=200)
    required: bool = False

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
            raise ValueError("Invalid variable name")
        return value


class AIDraftInput(JsonInput):
    purpose: Literal["transactional", "marketing"]
    goal: str = Field(min_length=3, max_length=120)
    audience: str = Field(default="", max_length=120)
    details: str = Field(default="", max_length=4000)
    brand: str = Field(default="", max_length=500)
    tone: Literal["concise", "friendly", "formal", "technical"] = "concise"

    @field_validator("goal", "audience", "brand")
    @classmethod
    def validate_short(cls, value: str) -> str:
        return _plain_field(value) if value else ""

    @field_validator("details")
    @classmethod
    def validate_details(cls, value: str) -> str:
        return _text_field(value, 4000, required=False)


class TemplateInput(JsonInput):
    name: str = Field(min_length=1, max_length=120)
    purpose: Literal["transactional", "marketing"]
    subject: str = Field(default="", max_length=200)
    preview_text: str = Field(default="", max_length=200)
    html: str = Field(default="", max_length=20000)
    text: str = Field(default="", max_length=20000)
    variables: list[AIVariableInput] = Field(default_factory=list, max_length=20)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _plain_field(value).strip()

    @field_validator("subject", "preview_text")
    @classmethod
    def validate_short(cls, value: str) -> str:
        return _text_field(value, 200, required=False)

    @field_validator("html", "text")
    @classmethod
    def validate_body(cls, value: str) -> str:
        return _text_field(value, 20000, required=False)

class ContactInput(JsonInput):
    email: str = Field(min_length=3, max_length=254)
    name: str = Field(default="", max_length=120)
    status: Literal["subscribed", "unsubscribed", "bounced", "complained"] = "subscribed"
    attributes: dict[str, object] = Field(default_factory=dict)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return normalize_mailbox(value).lower()

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _plain_field(value) if value else ""


class ContactImportInput(JsonInput):
    csv_text: str = Field(min_length=1, max_length=2_000_000)
    audience_id: str | None = Field(default=None, max_length=64)
    default_status: Literal["subscribed", "unsubscribed"] = "subscribed"


class AudienceInput(JsonInput):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)

    @field_validator("name", "description")
    @classmethod
    def validate_text(cls, value: str) -> str:
        return _plain_field(value) if value else ""


class AudienceMemberInput(JsonInput):
    contact_id: str = Field(default="", max_length=64)
    email: str = Field(default="", max_length=254)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return normalize_mailbox(value).lower() if value else ""


class CampaignInput(JsonInput):
    name: str = Field(min_length=1, max_length=120)
    subject: str = Field(min_length=1, max_length=200)
    from_email: str = Field(min_length=3, max_length=254)
    reply_to: str = Field(default="", max_length=254)
    text_body: str = Field(default="", max_length=20000)
    html_body: str = Field(default="", max_length=20000)
    audience_id: str | None = Field(default=None, max_length=64)
    template_id: str | None = Field(default=None, max_length=64)
    mode: Literal["sandbox", "live"] = "sandbox"

    @field_validator("name", "subject")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _plain_field(value).strip()

    @field_validator("from_email")
    @classmethod
    def validate_from(cls, value: str) -> str:
        return normalize_mailbox(value).lower()

    @field_validator("reply_to")
    @classmethod
    def validate_reply(cls, value: str) -> str:
        return normalize_mailbox(value).lower() if value else ""

    @field_validator("text_body", "html_body")
    @classmethod
    def validate_body(cls, value: str) -> str:
        return _text_field(value, 20000, required=False)


class CampaignSendInput(JsonInput):
    mode: Literal["sandbox", "live"] = "sandbox"
    limit: int = Field(default=500, ge=1, le=5000)


class AIPreflightInput(JsonInput):
    subject: str = Field(min_length=1, max_length=200)
    html: str = Field(default="", max_length=20000)
    text: str = Field(default="", max_length=20000)
    stream: Literal["transactional", "marketing"] = "transactional"
    variables: list[AIVariableInput] = Field(default_factory=list, max_length=20)

    @field_validator("subject")
    @classmethod
    def validate_subject(cls, value: str) -> str:
        return _plain_field(value)

    @field_validator("html", "text")
    @classmethod
    def validate_body(cls, value: str) -> str:
        return _text_field(value, 20000, required=False)


class DNSRecordInput(JsonInput):
    type: Literal["A", "AAAA", "CNAME", "MX", "NS", "TXT"]
    name: str = Field(min_length=1, max_length=253)
    value: str = Field(min_length=1, max_length=1000)
    proxied: bool = False

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.lower().rstrip(".")
        if (
            not value
            or len(value) > 253
            or any(
                not re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", label)
                for label in value.split(".")
            )
        ):
            raise ValueError("Invalid DNS record name")
        return value

    @field_validator("value")
    @classmethod
    def validate_value(cls, value: str) -> str:
        return _text_field(value, 1000)


class AIDnsInput(JsonInput):
    domain: str = Field(max_length=253)
    records: list[DNSRecordInput] = Field(default_factory=list, max_length=40)

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        return normalize_domain(value)


class AIAnalyticsInput(JsonInput):
    question: str = Field(min_length=3, max_length=400)

    @field_validator("question")
    @classmethod
    def validate_question(cls, value: str) -> str:
        return _plain_field(value)


class AIInboxInput(JsonInput):
    thread_text: str = Field(min_length=1, max_length=8000)
    intent: str = Field(min_length=3, max_length=200)
    tone: Literal["concise", "friendly", "formal", "technical"] = "concise"

    @field_validator("thread_text")
    @classmethod
    def validate_thread(cls, value: str) -> str:
        return _text_field(value, 8000)

    @field_validator("intent")
    @classmethod
    def validate_intent(cls, value: str) -> str:
        return _plain_field(value)


class EventInput(JsonInput):
    message_id: str = Field(min_length=1, max_length=64)
    type: Literal["delivered", "bounced", "complained", "opened", "clicked", "suppressed"]
    stream: Literal["transactional", "marketing"] = "transactional"
    user_agent: str = Field(default="", max_length=500)

    @field_validator("message_id")
    @classmethod
    def validate_message_id(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
            raise ValueError("Invalid message ID")
        return value


class SendInput(JsonInput):
    sender: str = Field(max_length=254)
    recipient: str = Field(max_length=254)
    subject: str = Field(min_length=1, max_length=200)
    text: str = Field(min_length=1, max_length=16384, repr=False)
    mode: Mode

    @field_validator("sender", "recipient")
    @classmethod
    def validate_address(cls, value: str) -> str:
        return normalize_mailbox(value)

    @field_validator("subject")
    @classmethod
    def validate_subject(cls, value: str) -> str:
        return _plain_field(value)

    @field_validator("text")
    @classmethod
    def validate_text(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 16384 or any(
            unicodedata.category(char) == "Cc" and char not in "\t\r\n"
            for char in value
        ):
            raise ValueError("Invalid message body")
        return value


def _db(request: Request) -> Database:
    db: Database = request.app.state.db
    return db


def _settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def _ai_engine(request: Request) -> AIEngine:
    return AIEngine(_settings(request))


def _ai_budget(connection: sqlite3.Connection, tenant_id: str, settings: Settings, now: int) -> None:
    used = connection.execute(
        "SELECT COUNT(*) FROM ai_runs WHERE tenant_id = ? AND created_at > ?",
        (tenant_id, now - _DAY_SECONDS),
    ).fetchone()[0]
    if used >= settings.ai_daily_limit:
        raise HTTPException(429, "AI daily limit reached")


def _save_ai_run(
    connection: sqlite3.Connection,
    tenant_id: str,
    actor: str,
    task: str,
    result: object,
    payload: dict[str, object],
    now: int,
) -> str:
    run_id = str(uuid4())
    connection.execute(
        "INSERT INTO ai_runs (id, tenant_id, actor, task, provider, model, fallback, input, output, approved, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
        (
            run_id,
            tenant_id,
            actor,
            task,
            result.provider,
            result.model,
            int(result.fallback),
            json.dumps(payload, separators=(",", ":"), ensure_ascii=False),
            json.dumps(result.data, separators=(",", ":"), ensure_ascii=False),
            now,
        ),
    )
    record_audit(
        connection,
        tenant_id,
        actor,
        f"ai.{task}",
        "ai_run",
        run_id,
        {"provider": result.provider, "model": result.model, "fallback": result.fallback},
        now,
    )
    return run_id


def _login_limit(request: Request, email: str) -> None:
    source = token_hash(auth_source(request))
    limits = (
        ("login:global", 600),
        (f"login:source:{source}", 30),
        (f"login:email:{token_hash(email)}", 10),
    )
    with _db(request).transaction() as connection:
        consume_request_limits(connection, limits, 300, int(time.time()))


@router.post("/auth/login")
def login(request: Request, response: Response, data: LoginInput) -> dict[str, str]:
    enforce_owner_request(request)
    _login_limit(request, data.email)
    with closing(_db(request).connect()) as connection:
        row = connection.execute(
            "SELECT t.id, t.name, t.email, c.salt, c.password_hash "
            "FROM tenants t JOIN owner_credentials c ON c.tenant_id = t.id WHERE t.email = ?",
            (data.email,),
        ).fetchone()
    if not check_password(data.password, row) or row is None:
        raise HTTPException(401, "Invalid email or password")
    digest = session_hash(request)
    now = int(time.time())
    with _db(request).transaction() as connection:
        if digest:
            connection.execute(
                "DELETE FROM owner_sessions WHERE token_hash = ?", (digest,)
            )
        token = issue_session(connection, row["id"], now)
        record_audit(
            connection, row["id"], data.email, "auth.login", "session", None, {}, now
        )
    set_session_cookie(request, response, token)
    return {key: row[key] for key in ("id", "name", "email")}


@router.post("/auth/logout", status_code=204)
def logout(request: Request, tenant_id: Owner) -> Response:
    now = int(time.time())
    with _db(request).transaction() as connection:
        connection.execute(
            "DELETE FROM owner_sessions WHERE token_hash = ? AND tenant_id = ?",
            (session_hash(request), tenant_id),
        )
        record_audit(
            connection, tenant_id, "owner", "auth.logout", "session", None, {}, now
        )
    response = Response(status_code=204)
    set_session_cookie(request, response, None)
    return response


def _month(now: int) -> str:
    return datetime.fromtimestamp(now, UTC).strftime("%Y-%m")


@router.get("/account")
def account(request: Request, tenant_id: Owner) -> dict[str, object]:
    settings = _settings(request)
    now = int(time.time())
    with closing(_db(request).connect()) as connection:
        tenant = connection.execute(
            "SELECT id, name, email FROM tenants WHERE id = ?", (tenant_id,)
        ).fetchone()
        if tenant is None:
            raise HTTPException(401, "Owner session required")
        usage = {
            row["mode"]: row["used"]
            for row in connection.execute(
                "SELECT mode, used FROM monthly_usage WHERE tenant_id = ? AND month = ?",
                (tenant_id, _month(now)),
            )
        }
        pilot = settings.live_pilot
        live_enabled = (
            pilot is not None
            and has_verified_domain(
                connection, tenant_id, pilot.sender.rpartition("@")[2]
            )
        )
    return {
        **dict(tenant),
        "sandbox": {
            "used": usage.get("sandbox", 0),
            "limit": settings.sandbox_monthly_limit,
        },
        "live": {
            "used": usage.get("live", 0),
            "limit": settings.live_monthly_limit,
            "enabled": live_enabled,
        },
    }


@router.get("/keys")
def list_keys(request: Request, tenant_id: Owner) -> list[dict[str, str]]:
    with closing(_db(request).connect()) as connection:
        return [
            dict(row)
            for row in connection.execute(
                "SELECT id, name, prefix FROM api_keys WHERE tenant_id = ? AND expires_at > ? ORDER BY rowid DESC",
                (tenant_id, int(time.time())),
            )
        ]


@router.post("/keys", status_code=201)
def create_key(request: Request, tenant_id: Owner, data: NamedInput) -> dict[str, str]:
    now = int(time.time())
    key_id = str(uuid4())
    secret = KEY_PREFIX + secrets.token_urlsafe(32)
    prefix = secret[: len(KEY_PREFIX) + 8]
    with _db(request).transaction() as connection:
        connection.execute(
            "DELETE FROM api_keys WHERE tenant_id = ? AND expires_at <= ?",
            (tenant_id, now),
        )
        if (
            connection.execute(
                "SELECT COUNT(*) FROM api_keys WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()[0]
            >= 20
        ):
            raise HTTPException(409, "API key limit reached")
        connection.execute(
            "INSERT INTO api_keys (id, tenant_id, name, prefix, token_hash, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
            (key_id, tenant_id, data.name, prefix, token_hash(secret), now + KEY_TTL),
        )
        record_audit(
            connection,
            tenant_id,
            "owner",
            "key.created",
            "api_key",
            key_id,
            {"name": data.name, "prefix": prefix},
            now,
        )
    return {"id": key_id, "name": data.name, "prefix": prefix, "secret": secret}


@router.delete("/keys/{key_id}", status_code=204)
def revoke_key(request: Request, tenant_id: Owner, key_id: str) -> Response:
    now = int(time.time())
    with _db(request).transaction() as connection:
        if not connection.execute(
            "DELETE FROM api_keys WHERE tenant_id = ? AND id = ?", (tenant_id, key_id)
        ).rowcount:
            raise HTTPException(404, "API key not found")
        record_audit(
            connection, tenant_id, "owner", "key.revoked", "api_key", key_id, {}, now
        )
    return Response(status_code=204)


def _domain_proof(domain: str, token: str, verified: bool) -> dict[str, str | bool]:
    return {
        "domain": domain,
        "record_name": DOMAIN_PROOF_PREFIX + domain,
        "record_value": f"saas-verification={token}",
        "verified": verified,
    }


def _dns_txt_verified(record_name: str, record_value: str) -> bool:
    try:
        answers = dns.resolver.resolve(
            record_name + ".", "TXT", lifetime=3.0, search=False
        )
        expected = record_value.encode("ascii")
        return any(
            hmac.compare_digest(b"".join(record.strings), expected)
            for record in answers
        )
    except (dns.exception.DNSException, OSError):
        return False


@router.get("/domains")
def list_domains(request: Request, tenant_id: Owner) -> list[dict[str, str | bool]]:
    with closing(_db(request).connect()) as connection:
        return [
            _domain_proof(row["domain"], row["token"], row["verified_at"] is not None)
            for row in connection.execute(
                "SELECT domain, token, verified_at FROM sending_domains WHERE tenant_id = ? ORDER BY domain",
                (tenant_id,),
            )
        ]


@router.post("/domains", status_code=201)
def add_domain(
    request: Request, tenant_id: Owner, data: DomainInput
) -> dict[str, str | bool]:
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    with _db(request).transaction() as connection:
        existing = connection.execute(
            "SELECT token, verified_at FROM sending_domains WHERE tenant_id = ? AND domain = ?",
            (tenant_id, data.domain),
        ).fetchone()
        if existing is not None:
            return _domain_proof(
                data.domain, existing["token"], existing["verified_at"] is not None
            )
        if (
            connection.execute(
                "SELECT COUNT(*) FROM sending_domains WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()[0]
            >= 20
        ):
            raise HTTPException(409, "Sending domain limit reached")
        connection.execute(
            "INSERT INTO sending_domains (tenant_id, domain, token) VALUES (?, ?, ?)",
            (tenant_id, data.domain, token),
        )
        record_audit(
            connection,
            tenant_id,
            "owner",
            "domain.added",
            "sending_domain",
            data.domain,
            {},
            now,
        )
    return _domain_proof(data.domain, token, False)


def _matches_cloudflare_txt(record: dict, record_name: str, record_value: str) -> bool:
    if not isinstance(record, dict) or not isinstance(record.get("name"), str):
        raise CFError("Invalid Cloudflare record")
    if (
        record.get("type") != "TXT"
        or record["name"].lower().removesuffix(".") != record_name
    ):
        return False
    content = record.get("content")
    if not isinstance(content, str):
        raise CFError("Invalid Cloudflare TXT content")
    if content == record_value:
        return True
    if not content.lstrip().startswith('"'):
        return False
    try:
        txt = dns.rdata.from_text("IN", "TXT", content)
        return isinstance(txt, TXT) and b"".join(txt.strings) == record_value.encode(
            "ascii"
        )
    except dns.exception.DNSException:
        return False


def _publish_cloudflare_proof(
    data: CloudflareInput, domain: str, record_name: str, record_value: str
) -> Literal["created", "already_present"]:
    zone_id = data.zone_id.lower()
    zone_path = f"/zones/{zone_id}"
    zone = cf_request("GET", zone_path, data.auth(), tenant_safe=True).get("result")
    if not isinstance(zone, dict) or not isinstance(zone.get("name"), str):
        raise CFError("Invalid Cloudflare zone")
    try:
        zone_name = normalize_domain(zone["name"])
    except ValueError:
        raise CFError("Invalid Cloudflare zone name") from None
    if zone.get("id") != zone_id or (
        domain != zone_name and not domain.endswith("." + zone_name)
    ):
        raise HTTPException(
            409, "Choose the Cloudflare zone for this domain or its parent"
        )

    records_path = zone_path + "/dns_records"
    for page in range(1, 4):
        query = urlencode(
            {"type": "TXT", "name": record_name, "page": page, "per_page": 50}
        )
        result = cf_request(
            "GET", f"{records_path}?{query}", data.auth(), tenant_safe=True
        )
        records = result.get("result")
        if not isinstance(records, list):
            raise CFError("Invalid Cloudflare record list")
        if any(
            _matches_cloudflare_txt(record, record_name, record_value)
            for record in records
        ):
            return "already_present"
        info = result.get("result_info")
        pages = info.get("total_pages") if isinstance(info, dict) else None
        if type(pages) is not int or pages < 0 or page > max(1, pages):
            raise CFError("Invalid Cloudflare pagination")
        if page >= pages:
            break
    else:
        raise CFError("Cloudflare record scan limit reached")

    cf_request(
        "POST",
        records_path,
        data.auth(),
        {
            "type": "TXT",
            "name": record_name,
            "content": f'"{record_value}"',
            "ttl": 300,
        },
        tenant_safe=True,
    )
    return "created"


@router.post("/domains/{domain}/cloudflare")
def publish_domain_cloudflare(
    request: Request, tenant_id: Owner, domain: str, data: CloudflareInput
) -> dict[str, str]:
    try:
        domain = normalize_domain(domain)
    except ValueError:
        raise HTTPException(422, "Invalid sending domain") from None
    with _db(request).transaction() as connection:
        row = connection.execute(
            "SELECT token FROM sending_domains WHERE tenant_id = ? AND domain = ?",
            (tenant_id, domain),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Sending domain not found")
        consume_request_limits(
            connection,
            ((f"cloudflare:{tenant_id}", 5), ("cloudflare:global", 30)),
            60,
            int(time.time()),
        )
    try:
        status = _publish_cloudflare_proof(
            data,
            domain,
            DOMAIN_PROOF_PREFIX + domain,
            f"saas-verification={row['token']}",
        )
    except CFError:
        raise HTTPException(
            502,
            "Could not publish the Cloudflare TXT record; check the token and zone or use manual DNS",
        ) from None
    return {"status": status}


@router.post("/bootstrap/cloudflare")
def bootstrap_cloudflare(request: Request, tenant_id: Owner, data: BootstrapInput) -> dict[str, object]:
    if not data.confirm:
        raise HTTPException(400, "Set confirm=true to provision DNS records via Cloudflare")
    domain = data.domain
    ehlo = data.ehlo or f"mta.{domain}"
    source_ip = data.source_ip
    settings = _settings(request)
    key_path = settings.db_path.parent / "dkim" / tenant_id / domain / f"{data.selector}.pem"
    dkim_txt = _ensure_dkim_keypair(key_path)

    now = int(time.time())
    with _db(request).transaction() as connection:
        row = connection.execute(
            "SELECT token FROM sending_domains WHERE tenant_id = ? AND domain = ?",
            (tenant_id, domain),
        ).fetchone()
        if row is None:
            token = secrets.token_hex(16)
            connection.execute(
                "INSERT INTO sending_domains (tenant_id, domain, token, verified_at) VALUES (?, ?, ?, NULL)",
                (tenant_id, domain, token),
            )
            row = {"token": token}
        consume_request_limits(
            connection,
            ((f"cloudflare:{tenant_id}", 5), ("cloudflare:global", 30)),
            60,
            now,
        )

    ptr_status = "not_requested"
    try:
        provision_dns(
            zone_id=data.zone_id,
            sender_domain=domain,
            ehlo=ehlo,
            source_ip=source_ip,
            selector=data.selector,
            dkim_txt=dkim_txt,
            inbound_mx=data.inbound_mx,
            cf_token=data.api_token,
            cf_global_key=data.api_key,
            cf_email=data.email,
        )
        ownership = _publish_cloudflare_proof(
            CloudflareInput(zone_id=data.zone_id, api_token=data.api_token, api_key=data.api_key, email=data.email),
            domain,
            DOMAIN_PROOF_PREFIX + domain,
            f"saas-verification={row['token']}",
        )
        if data.hetzner_server_id or data.hetzner_token:
            ensure_ptr(source_ip=source_ip, ehlo=ehlo, hetzner_server_id=data.hetzner_server_id, hetzner_token=data.hetzner_token)
            ptr_status = "set"
    except (PilotDNSError, CFError, ValueError) as exc:
        raise HTTPException(422, f"Bootstrap failed: {str(exc)[:300]}") from None

    proof = _domain_proof(domain, row["token"], False)
    verified = _dns_txt_verified(str(proof["record_name"]), str(proof["record_value"]))
    with _db(request).transaction() as connection:
        if verified:
            connection.execute(
                "UPDATE sending_domains SET verified_at = ? WHERE tenant_id = ? AND domain = ? AND token = ? AND verified_at IS NULL",
                (now, tenant_id, domain, row["token"]),
            )
        record_audit(
            connection,
            tenant_id,
            "owner",
            "domain.bootstrap_cloudflare",
            "domain",
            domain,
            {"ehlo": ehlo, "source_ip": source_ip, "inbound_mx": data.inbound_mx, "selector": data.selector, "ownership": ownership},
            now,
        )

    vps_script = _vps_bootstrap_script(domain=domain, ehlo=ehlo, source_ip=source_ip, selector=data.selector, dkim_private_key_path=str(key_path))
    script_path = settings.db_path.parent / "bootstrap" / tenant_id / domain / "vps-bootstrap.sh"
    script_path.parent.mkdir(parents=True, exist_ok=True)
    script_path.write_text(vps_script, encoding="utf-8")

    remaining = []
    if ptr_status != "set":
        remaining.append("Set reverse DNS (PTR) for the source IP to the EHLO hostname at your VPS/provider (or pass Hetzner server id + token to bootstrap).")
    remaining.append("Ensure outbound TCP/25 is open at the VPS/provider/network.")
    remaining.append("Copy the generated DKIM key and VPS bootstrap script to the VPS, then run the script as root to install/configure Postfix + DKIM.")
    remaining.append("Configure PostLineOs/engine env with the DKIM key path, EHLO, source IP, sender mailbox, then run preflight and enable live sending explicitly.")

    return {
        "status": "provisioned",
        "domain": domain,
        "ownership_txt": ownership,
        "verified": verified,
        "ptr_status": ptr_status,
        "dns": {
            "a": {"name": ehlo, "value": source_ip},
            "mx": {"name": domain, "value": data.inbound_mx, "priority": 10},
            "spf": {"name": domain, "value": f"v=spf1 ip4:{source_ip} -all"},
            "dkim": {"name": f"{data.selector}._domainkey.{domain}", "value": dkim_txt},
            "dmarc": {"name": f"_dmarc.{domain}", "value": "v=DMARC1; p=reject; adkim=s; aspf=s"},
        },
        "dkim_private_key_path": str(key_path),
        "vps_bootstrap_script_path": str(script_path),
        "vps_bootstrap_command": f"sudo bash {script_path}",
        "remaining_operator_steps": remaining,
        "note": "Cloudflare DNS/ownership were provisioned. PTR can be automated only with supported provider API credentials (Hetzner supported). Port 25 and VPS command execution cannot be performed by Cloudflare; run the generated VPS script on the VPS.",
    }


@router.post("/domains/{domain}/verify")
def verify_domain(
    request: Request, tenant_id: Owner, domain: str
) -> dict[str, str | bool]:
    try:
        domain = normalize_domain(domain)
    except ValueError:
        raise HTTPException(422, "Invalid sending domain") from None
    with _db(request).transaction() as connection:
        row = connection.execute(
            "SELECT token, verified_at FROM sending_domains WHERE tenant_id = ? AND domain = ?",
            (tenant_id, domain),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Sending domain not found")
        if row["verified_at"] is not None:
            return _domain_proof(domain, row["token"], True)
        consume_request_limits(
            connection, ((f"verify:{tenant_id}", 8),), 60, int(time.time())
        )
    proof = _domain_proof(domain, row["token"], False)
    if not _dns_txt_verified(str(proof["record_name"]), str(proof["record_value"])):
        raise HTTPException(409, "DNS TXT proof not found; check the record and retry")
    now = int(time.time())
    with _db(request).transaction() as connection:
        connection.execute(
            "UPDATE sending_domains SET verified_at = ? WHERE tenant_id = ? AND domain = ? AND token = ?",
            (now, tenant_id, domain, row["token"]),
        )
        record_audit(
            connection,
            tenant_id,
            "owner",
            "domain.verified",
            "sending_domain",
            domain,
            {},
            now,
        )
    return _domain_proof(domain, row["token"], True)


@router.get("/suppressions")
def list_suppressions(request: Request, tenant_id: Owner) -> list[dict[str, str]]:
    with closing(_db(request).connect()) as connection:
        return [
            dict(row)
            for row in connection.execute(
                "SELECT email FROM effective_suppressions WHERE tenant_id = ? ORDER BY email LIMIT 1000",
                (tenant_id,),
            )
        ]


@router.post("/suppressions", status_code=201)
def suppress_recipient(
    request: Request, tenant_id: Owner, data: EmailInput
) -> dict[str, str]:
    now = int(time.time())
    with _db(request).transaction() as connection:
        inserted = connection.execute(
            "INSERT INTO suppressions (tenant_id, email) VALUES (?, ?) ON CONFLICT(tenant_id, email) DO NOTHING",
            (tenant_id, data.email),
        )
        if inserted.rowcount:
            record_audit(
                connection,
                tenant_id,
                "owner",
                "suppression.added",
                "suppression",
                data.email,
                {},
                now,
            )
    return {"email": data.email}


@router.delete("/suppressions/{email:path}", status_code=204)
def unsuppress_recipient(request: Request, tenant_id: Owner, email: str) -> Response:
    try:
        email = normalize_mailbox(email).lower()
    except ValueError:
        email = ""
    if not email:
        raise HTTPException(422, "Invalid email address")
    now = int(time.time())
    with _db(request).transaction() as connection:
        if recipient_block_status(connection, tenant_id, email) is not None:
            raise HTTPException(409, "Recorded opt-outs, bounces and complaints cannot be removed here")
        if not connection.execute(
            "DELETE FROM suppressions WHERE tenant_id = ? AND email = ?",
            (tenant_id, email),
        ).rowcount:
            raise HTTPException(404, "Suppression not found")
        record_audit(
            connection,
            tenant_id,
            "owner",
            "suppression.removed",
            "suppression",
            email,
            {},
            now,
        )
    return Response(status_code=204)


@router.get("/messages")
def list_messages(request: Request, tenant_id: Owner) -> list[dict[str, object]]:
    with closing(_db(request).connect()) as connection:
        return [
            dict(row)
            for row in connection.execute(
                f"SELECT {_MESSAGE_WITH_DELIVERY} FROM messages WHERE tenant_id = ? ORDER BY created_at DESC, id DESC LIMIT 100",
                (tenant_id,),
            )
        ]


@router.get("/messages/{message_id}")
def get_message(request: Request, message_id: str) -> dict[str, object]:
    with closing(_db(request).connect()) as connection:
        tenant_id = (
            require_api_key(request, connection)
            if "authorization" in request.headers
            else require_owner(request)
        )
        row = connection.execute(
            f"SELECT {_MESSAGE_WITH_DELIVERY} FROM messages WHERE tenant_id = ? AND id = ?",
            (tenant_id, message_id),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "Message not found")
    return dict(row)


def _check_live(
    connection: sqlite3.Connection,
    settings: Settings,
    tenant_id: str,
    sender: str,
    recipient: str | None = None,
) -> None:
    pilot = settings.live_pilot
    if (
        pilot is None
        or sender != pilot.sender
        or (recipient is not None and recipient not in pilot.recipients)
    ):
        raise HTTPException(403, "Live sending is not enabled for this envelope")
    if not has_verified_domain(connection, tenant_id, pilot.sender.rpartition("@")[2]):
        raise HTTPException(
            403, "Verify the sender domain before sending live messages"
        )


@router.post("/messages", status_code=202)
def submit_message(request: Request, data: SendInput) -> dict[str, str]:
    return _submit_message(request, data)


@router.post("/dashboard/messages", status_code=202, include_in_schema=False)
def submit_dashboard_message(request: Request, data: SendInput, tenant_id: Owner) -> dict[str, str]:
    return _submit_message(request, data, owner_id=tenant_id)


def _submit_message(
    request: Request, data: SendInput, *, owner_id: str | None = None
) -> dict[str, str]:
    body_hash = hashlib.sha256(data.model_dump_json().encode("utf-8")).hexdigest()
    status = "sandboxed" if data.mode == "sandbox" else "queued"
    settings = _settings(request)
    with _db(request).transaction() as connection:
        tenant_id = require_api_key(request, connection) if owner_id is None else owner_id
        actor = "api_key" if owner_id is None else "owner"
        values = request.headers.getlist("idempotency-key")
        if len(values) != 1 or not _IDEMPOTENCY_KEY.fullmatch(values[0]):
            raise HTTPException(400, "A valid Idempotency-Key header is required")
        key = values[0]
        existing = connection.execute(
            "SELECT body_hash, message_id FROM message_idempotency WHERE tenant_id = ? AND idempotency_key = ?",
            (tenant_id, key),
        ).fetchone()
        if existing is not None:
            if not hmac.compare_digest(existing["body_hash"], body_hash):
                raise HTTPException(
                    409, "Idempotency-Key was already used for a different message"
                )
            return {"id": existing["message_id"], "status": status}

        message_id, status = _admit_message(
            connection, settings, tenant_id, data, int(time.time()), actor=actor
        )
        connection.execute(
            "INSERT INTO message_idempotency (tenant_id, idempotency_key, body_hash, message_id) VALUES (?, ?, ?, ?)",
            (tenant_id, key, body_hash, message_id),
        )
    return {"id": message_id, "status": status}


def _admit_message(
    connection: sqlite3.Connection,
    settings: Settings,
    tenant_id: str,
    data: SendInput,
    now: int,
    *,
    actor: str,
) -> tuple[str, str]:
    status = "sandboxed" if data.mode == "sandbox" else "queued"
    if data.mode == "live":
        _check_live(connection, settings, tenant_id, data.sender, data.recipient)
    if is_suppressed(connection, tenant_id, data.recipient):
        raise HTTPException(409, "Recipient is suppressed")
    if data.mode == "live":
        limit_row = connection.execute(
            "SELECT created_at FROM messages WHERE status != 'sandboxed' AND created_at > ? "
            "ORDER BY created_at DESC LIMIT 1 OFFSET ?",
            (now - _DAY_SECONDS, _LIVE_DAILY_LIMIT - 1),
        ).fetchone()
        if limit_row is not None:
            raise HTTPException(
                429,
                "Live pilot daily limit reached",
                headers={"Retry-After": str(limit_row["created_at"] + _DAY_SECONDS - now)},
            )
    recent_count, oldest = connection.execute(
        "SELECT COUNT(*), MIN(created_at) FROM messages WHERE tenant_id = ? AND created_at > ?",
        (tenant_id, now - 60),
    ).fetchone()
    if recent_count >= settings.send_rate_limit:
        delay = 60 if oldest is None else max(1, oldest + 60 - now)
        raise HTTPException(
            429, "Send rate limit reached", headers={"Retry-After": str(delay)}
        )
    limit = (
        settings.sandbox_monthly_limit
        if data.mode == "sandbox"
        else settings.live_monthly_limit
    )
    if (
        limit == 0
        or not connection.execute(
            "INSERT INTO monthly_usage (tenant_id, month, mode, used) VALUES (?, ?, ?, 1) "
            "ON CONFLICT(tenant_id, month, mode) DO UPDATE SET used = used + 1 WHERE used < ?",
            (tenant_id, _month(now), data.mode, limit),
        ).rowcount
    ):
        raise HTTPException(429, "Monthly send quota reached")
    message_id = str(uuid4())
    connection.execute(
        "INSERT INTO messages (id, tenant_id, sender, recipient, subject, text, status, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (message_id, tenant_id, data.sender, data.recipient, data.subject, data.text, status, now, now),
    )
    record_audit(
        connection, tenant_id, actor, "message.submitted", "message", message_id,
        {"mode": data.mode, "status": status}, now,
    )
    return message_id, status


@router.get("/setup/status")
def setup_status(request: Request, principal: Workspace) -> dict[str, object]:
    settings = _settings(request)
    db = _db(request)
    tenant_id = principal[0]
    with closing(db.connect()) as connection:
        verified = connection.execute(
            "SELECT domain FROM sending_domains WHERE tenant_id = ? AND verified_at IS NOT NULL ORDER BY domain ASC LIMIT 1",
            (tenant_id,),
        ).fetchone()
        key = connection.execute(
            "SELECT 1 FROM api_keys WHERE tenant_id = ? AND expires_at > ? LIMIT 1",
            (tenant_id, int(time.time())),
        ).fetchone()
        domain = connection.execute("SELECT domain FROM sending_domains WHERE tenant_id = ? ORDER BY domain ASC LIMIT 1", (tenant_id,)).fetchone()
        last_audit = connection.execute("SELECT created_at FROM audit_logs WHERE tenant_id = ? ORDER BY created_at DESC, id DESC LIMIT 1", (tenant_id,)).fetchone()
    bootstrap_path = "/v1/bootstrap/cloudflare"
    missing = []
    if not domain:
        missing.append("Add and verify a sender domain")
    elif not verified:
        missing.append("Verify sender domain DNS ownership")
    if not settings.live_sending:
        missing.append("Operator must enable live sending (SAAS_LIVE_SENDING=true) after infra checks")
    if not settings.live_pilot:
        missing.append("Configure live pilot/DKIM/transport env and confirm PTR+port25+MTA")
    checks = [
        {"id": "domain", "label": "Sender domain added", "ok": bool(domain), "detail": "Add the domain you will send from."},
        {"id": "domain_verified", "label": "Domain ownership verified", "ok": bool(verified), "detail": "Verify DNS ownership proof before live use."},
        {"id": "live_gate", "label": "Live sending explicitly enabled", "ok": settings.live_sending, "detail": "Live send stays off until operator enables after checks."},
        {"id": "ptr_mta", "label": "Live sender configured (operator)", "ok": bool(settings.live_pilot), "detail": "Confirm PTR, port 25, verified STARTTLS and the sender signing setup on the VPS."},
    ]
    passed = sum(1 for c in checks if c["ok"])
    readiness = round((passed / len(checks)) * 100)
    next_action = "Review setup status."
    for c in checks:
        if not c["ok"]:
            next_action = c["detail"]
            break
    return {
        "public_origin": settings.public_origin,
        "delivery_transport": settings.delivery_transport,
        "live_sending": settings.live_sending,
        "live_pilot_ready": bool(settings.live_pilot),
        "ai_provider": settings.ai_provider,
        "ai_ready": settings.ai_provider == "local" or bool(settings.ai_api_key),
        "has_api_key": bool(key),
        "has_domain": bool(domain),
        "has_verified_domain": bool(verified),
        "verified_domain": str(verified["domain"]) if verified else None,
        "readiness_score": readiness,
        "readiness_label": "live-ready" if readiness == 100 else "sandbox-ready",
        "next_action": next_action,
        "last_activity_at": last_audit["created_at"] if last_audit else None,
        "mission": checks,
        "dns_automation": {
            "cloudflare": ["api_token or api_key+email", "zone_id"],
            "hetzner_ptr_optional": ["hetzner_server_id", "hetzner_token"],
            "bootstrap_endpoint": bootstrap_path,
        },
        "setup_links": {
            "console": settings.public_origin + "/",
            "setup_status_api": settings.public_origin + "/v1/setup/status",
            "bootstrap_api": settings.public_origin + bootstrap_path,
            "docs_enterprise": "See ENTERPRISE.md in your deployment",
        },
        "operator_commands": {
            "run_workflow": "python -m saas.cli --origin " + settings.public_origin + " --key $POSTLINE_API_KEY run-workflow --id <WORKFLOW_ID>",
            "send_sandbox": "python -m saas.cli --origin " + settings.public_origin + " --key $POSTLINE_API_KEY send --sender you@verified-domain --recipient test@example.test --subject 'Hello' --text 'Test' --mode sandbox --idempotency-key $(uuidgen)",
            "autonomy_runner": "python -m saas.autonomy",
            "check_setup": "python -m saas.cli --origin " + settings.public_origin + " --key $POSTLINE_API_KEY setup",
        },
        "env_template": "\n".join([
            f"SAAS_PUBLIC_ORIGIN={settings.public_origin}",
            f"SAAS_DB_PATH={settings.db_path}",
            "SAAS_AI_PROVIDER=local",
            "SAAS_DELIVERY_TRANSPORT=direct",
            "SAAS_LIVE_SENDING=false  # set true only after DNS/PTR/port25/MTA are verified",
            "SAAS_LIVE_DOMAINS=mail.example.com",
            "SAAS_DIRECT_EHLO=mta.mail.example.com",
            "SAAS_DIRECT_SOURCE_IP=<VPS_PUBLIC_IP>",
            "SAAS_DIRECT_SENDER=no-reply@mail.example.com",
            "SAAS_DIRECT_DKIM_SELECTOR=postline",
            "SAAS_DIRECT_DKIM_KEY_FILE=/var/lib/postline-os/dkim/<domain>/postline.pem",
            "SAAS_DIRECT_RECIPIENTS=",
        ]),
        "missing": missing,
        "notes": [
            "DNS records are automatable via Cloudflare API.",
            "PTR is automatable via Hetzner API when credentials are provided.",
            "Port 25 and VPS MTA execution depend on VPS/provider access; live send stays operator-gated.",
        ],
    }


@router.post("/warmup/schedule")
def warmup_schedule(request: Request, data: WarmupScheduleInput) -> dict[str, object]:
    """Schedule a warmup plan with daily send volumes."""
    now = int(time.time())
    tenant_id, _ = workspace
    with _db(request).transaction() as connection:
        # Parse the requested daily volumes (start small, ramp up)
        daily_volumes = data.daily_volumes or []
        if not daily_volumes:
            # Default warmup: start at 10 emails/day, ramp 10% each day for 30 days
            daily_volumes = [10 * (int(1.1 ** i)) for i in range(30)]

        # Store the warmup schedule
        connection.execute(
            "INSERT INTO warmup_schedule (id, tenant_id, daily_volumes, created_at) VALUES (?, ?, ?, ?)",
            (str(uuid4()), tenant_id, json.dumps(daily_volumes), now),
        )
        record_audit(
            connection,
            tenant_id,
            "api_key",
            "warmup.schedule",
            "warmup",
            str(uuid4()),
            {"num_days": len(daily_volumes), "total_emails": sum(daily_volumes)},
            now,
        )

    return {
        "scheduled": True,
        "num_days": len(daily_volumes),
        "total_emails": sum(daily_volumes),
        "plan": daily_volumes[:7],  # First 7 days visible
    }


@router.get("/warmup/status")
def warmup_status(request: Request) -> dict[str, object]:
    """Return current warmup progress."""
    tenant_id, _ = workspace
    now = int(time.time())
    with _db(request).connect() as connection:
        row = connection.execute(
            "SELECT daily_volumes, created_at FROM warmup_schedule WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 1",
            (tenant_id,),
        ).fetchone()
        if not row:
            return {"warmup_active": False, "phase": "not_started", "current_day": 0, "total_days": 0}

        daily_volumes = json.loads(row["daily_volumes"])
        created_at = row["created_at"]
        days_elapsed = max(0, now - created_at) // 86400  # days since creation
        current_day = min(days_elapsed, len(daily_volumes) - 1)
        today_volume = daily_volumes[current_day] if current_day < len(daily_volumes) else 0

        # Count total sends for today (from messages table)
        total_sent_today = connection.execute(
            "SELECT COUNT(*) FROM messages WHERE tenant_id = ? AND created_at > ? AND created_at < ?",
            (tenant_id, now - 86400, now),
        ).fetchone()[0]

    return {
        "warmup_active": True,
        "phase": "ramping",
        "current_day": current_day + 1,
        "total_days": len(daily_volumes),
        "today_recommended": today_volume,
        "today_sent": total_sent_today,
        "plan_first_7": daily_volumes[:7],
    }


@router.get("/ready", include_in_schema=False)
def readiness(request: Request, response: Response) -> dict[str, str]:
    if not _db(request).is_ready():
        response.status_code = 503
        return {"status": "unavailable"}
    return {"status": "ok"}


@router.get("/health")
def health(request: Request, tenant_id: Owner) -> dict[str, object]:
    """Service health summary for the monitoring dashboard."""
    return _health_check(request)


def _health_check(request: Request) -> dict[str, object]:
    settings = _settings(request)
    now = int(time.time())
    with closing(_db(request).connect()) as connection:
        checks = {
            "database": bool(connection.execute("SELECT 1").fetchone()),
            "live_sending": bool(settings.live_pilot),
            "ai": settings.ai_provider == "local" or bool(settings.ai_api_key),
        }
    return {
        "status": "ok" if checks["database"] else "degraded",
        "checks": checks,
        "transport": settings.delivery_transport,
        "version": "2.1-ai",
        "time": now,
    }


@router.get("/analytics/summary")
def analytics_summary(request: Request, tenant_id: Owner) -> dict[str, object]:
    now = int(time.time())
    since = now - 7 * _DAY_SECONDS
    with closing(_db(request).connect()) as connection:
        totals = {
            row["status"]: row["count"]
            for row in connection.execute(
                "SELECT status, COUNT(*) AS count FROM messages WHERE tenant_id = ? GROUP BY status",
                (tenant_id,),
            )
        }
        human = {
            row["type"]: row["count"]
            for row in connection.execute(
                "SELECT type, COUNT(*) AS count FROM events WHERE tenant_id = ? AND actor = 'human' AND created_at > ? GROUP BY type",
                (tenant_id, since),
            )
        }
        machine = connection.execute(
            "SELECT COUNT(*) FROM events WHERE tenant_id = ? AND actor = 'machine' AND created_at > ?",
            (tenant_id, since),
        ).fetchone()[0]
        series = [
            {"day": row["day"], "count": row["count"]}
            for row in connection.execute(
                "SELECT date(created_at, 'unixepoch') AS day, COUNT(*) AS count FROM messages WHERE tenant_id = ? AND created_at > ? GROUP BY day ORDER BY day DESC LIMIT 14",
                (tenant_id, now - 14 * _DAY_SECONDS),
            )
        ]
        engagement = {
            "opens": {"human": 0, "machine": 0, "unknown": 0},
            "clicks": {"human": 0, "machine": 0, "unknown": 0},
            "feedback": {"delivered": 0, "bounced": 0, "complained": 0},
        }
        for event, actor, count in connection.execute(
            "SELECT e.type, CASE WHEN trim(e.user_agent) = '' THEN 'unknown' ELSE e.actor END, COUNT(*) "
            "FROM events AS e JOIN messages AS m ON m.tenant_id = e.tenant_id AND m.id = e.message_id "
            "WHERE e.tenant_id = ? AND e.created_at > ? AND m.status != 'sandboxed' "
            "AND e.type IN ('opened', 'clicked', 'delivered', 'bounced', 'complained') GROUP BY 1, 2",
            (tenant_id, since),
        ):
            if event in ("opened", "clicked"):
                engagement["opens" if event == "opened" else "clicks"][actor] = count
            else:
                engagement["feedback"][event] += count
    return {
        "window_days": 7,
        "messages_by_status": totals,
        "human_events": human,
        "machine_events": int(machine),
        "message_series_14d": list(reversed(series)),
        "engagement": engagement,
    }


@router.get("/stats")
def stats(request: Request, tenant_id: Owner) -> dict[str, object]:
    now = int(time.time())
    with closing(_db(request).connect()) as connection:
        by_status = {
            row["status"]: row["count"]
            for row in connection.execute(
                "SELECT status, COUNT(*) AS count FROM messages WHERE tenant_id = ? GROUP BY status",
                (tenant_id,),
            )
        }
        sent_24h = connection.execute(
            "SELECT COUNT(*) FROM messages WHERE tenant_id = ? AND status != 'sandboxed' AND created_at >= ?",
            (tenant_id, now - _DAY_SECONDS),
        ).fetchone()[0]
        verified_domains = connection.execute(
            "SELECT COUNT(*) FROM sending_domains WHERE tenant_id = ? AND verified_at IS NOT NULL",
            (tenant_id,),
        ).fetchone()[0]
        suppressed = connection.execute(
            "SELECT COUNT(*) FROM effective_suppressions WHERE tenant_id = ?", (tenant_id,)
        ).fetchone()[0]
    return {
        "messages": by_status,
        "total_messages": sum(by_status.values()),
        "sent_24h": sent_24h,
        "verified_domains": verified_domains,
        "suppressed": suppressed,
    }


@router.get("/exports/messages")
def export_messages(request: Request, tenant_id: Owner) -> Response:
    import csv
    import io

    with closing(_db(request).connect()) as connection:
        rows = [
            dict(row)
            for row in connection.execute(
                f"SELECT {_MESSAGE_SUMMARY}, text FROM messages WHERE tenant_id = ? ORDER BY created_at DESC, id DESC LIMIT 1000",
                (tenant_id,),
            )
        ]
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=["id", "sender", "recipient", "subject", "status", "created_at", "text"])
    writer.writeheader()
    for row in rows:
        writer.writerow({key: row[key] for key in writer.fieldnames})
    return Response(
        content=output.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="postline-os-messages.csv"'},
    )


def _timeline_item(kind: str, created_at: int, title: str, detail: str, status: str = "info", ref: str | None = None) -> dict[str, object]:
    return {
        "id": f"{kind}:{ref or created_at}:{title[:24]}",
        "kind": kind,
        "created_at": created_at,
        "title": title,
        "detail": detail,
        "status": status,
        "ref": ref,
    }


@router.get("/timeline")
def timeline(request: Request, tenant_id: Owner) -> list[dict[str, object]]:
    with closing(_db(request).connect()) as connection:
        audits = [dict(row) for row in connection.execute(
            "SELECT id, actor, action, resource_type, resource_id, detail, created_at FROM audit_logs WHERE tenant_id=? ORDER BY created_at DESC, id DESC LIMIT 40", (tenant_id,))]
        messages = [dict(row) for row in connection.execute(
            f"SELECT {_MESSAGE_SUMMARY} FROM messages WHERE tenant_id=? ORDER BY created_at DESC, id DESC LIMIT 20", (tenant_id,))]
        runs = [dict(row) for row in connection.execute(
            "SELECT id, workflow_id, status, created_at FROM workflow_runs WHERE tenant_id=? ORDER BY created_at DESC, id DESC LIMIT 20", (tenant_id,))]
        ai = [dict(row) for row in connection.execute(
            "SELECT id, task, provider, model, approved, created_at FROM ai_runs WHERE tenant_id=? ORDER BY created_at DESC, id DESC LIMIT 20", (tenant_id,))]
        deliveries = [dict(row) for row in connection.execute(
            "SELECT id, event_type, ok, status_code, error, created_at FROM webhook_deliveries WHERE tenant_id=? ORDER BY created_at DESC, id DESC LIMIT 20", (tenant_id,))]
    items: list[dict[str, object]] = []
    for row in audits:
        detail = row.get("detail") or "{}"
        items.append(_timeline_item("audit", int(row["created_at"]), str(row["action"]), f"{row['actor']} · {row.get('resource_type') or 'resource'} {row.get('resource_id') or ''}".strip(), "info", str(row["id"])))
    for row in messages:
        items.append(_timeline_item("message", int(row["created_at"]), f"Message {row['status']}", f"{row['sender']} → {row['recipient']} · {row['subject']}", str(row["status"]), str(row["id"])))
    for row in runs:
        items.append(_timeline_item("workflow_run", int(row["created_at"]), f"Workflow run {row['status']}", f"workflow {row['workflow_id']}", str(row["status"]), str(row["id"])))
    for row in ai:
        items.append(_timeline_item("ai_run", int(row["created_at"]), f"AI {row['task']}", f"{row['provider']}/{row['model']} · {'reviewed' if row['approved'] else 'needs review'}", "ok" if row["approved"] else "warn", str(row["id"])))
    for row in deliveries:
        ok = bool(row["ok"])
        items.append(_timeline_item("webhook", int(row["created_at"]), f"Webhook {row['event_type']}", f"status {row.get('status_code') or 'n/a'}{(' · '+str(row['error'])) if row.get('error') else ''}", "ok" if ok else "error", str(row["id"])))
    items.sort(key=lambda x: int(x["created_at"]), reverse=True)
    return items[:60]


@router.get("/audit")
def list_audit(request: Request, tenant_id: Owner) -> list[dict[str, object]]:
    with closing(_db(request).connect()) as connection:
        return [
            dict(row)
            for row in connection.execute(
                "SELECT id, actor, action, resource_type, resource_id, detail, created_at FROM audit_logs WHERE tenant_id = ? ORDER BY created_at DESC, id DESC LIMIT 100",
                (tenant_id,),
            )
        ]


@router.get("/webhooks")
def list_webhooks(request: Request, tenant_id: Owner) -> list[dict[str, object]]:
    with closing(_db(request).connect()) as connection:
        return [
            {
                "id": row["id"],
                "name": row["name"],
                "url": row["url"],
                "events": json.loads(row["events"]),
                "enabled": bool(row["enabled"]),
                "created_at": row["created_at"],
            }
            for row in connection.execute(
                "SELECT id, name, url, events, enabled, created_at FROM webhooks WHERE tenant_id = ? ORDER BY created_at DESC, id DESC",
                (tenant_id,),
            )
        ]


@router.post("/webhooks", status_code=201)
def create_webhook(request: Request, tenant_id: Owner, data: WebhookInput) -> dict[str, object]:
    now = int(time.time())
    hook_id = str(uuid4())
    secret = "whsec_" + secrets.token_urlsafe(24)
    with _db(request).transaction() as connection:
        connection.execute(
            "INSERT INTO webhooks (id, tenant_id, name, url, secret, events, enabled, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
            (hook_id, tenant_id, data.name, data.url, secret, json.dumps(data.events), now),
        )
        record_audit(
            connection,
            tenant_id,
            "owner",
            "webhook.created",
            "webhook",
            hook_id,
            {"name": data.name, "url": data.url, "events": data.events},
            now,
        )
    return {
        "id": hook_id,
        "name": data.name,
        "url": data.url,
        "secret": secret,
        "events": data.events,
        "enabled": True,
        "created_at": now,
    }


@router.delete("/webhooks/{hook_id}", status_code=204)
def delete_webhook(request: Request, tenant_id: Owner, hook_id: str) -> Response:
    with _db(request).transaction() as connection:
        if not connection.execute("DELETE FROM webhooks WHERE tenant_id = ? AND id = ?", (tenant_id, hook_id)).rowcount:
            raise HTTPException(404, "Webhook not found")
        record_audit(connection, tenant_id, "owner", "webhook.deleted", "webhook", hook_id, {}, int(time.time()))
    return Response(status_code=204)


def _deliver_webhook(url: str, secret: str, event: str, payload: bytes) -> dict[str, object]:
    parts, host, port = _webhook_parts(url)
    address = _webhook_ip(host)
    signature = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    connection = http.client.HTTPSConnection(
        str(address), port, timeout=5, context=ssl.create_default_context()
    )
    status_code = None
    error = None
    ok = False
    try:
        connection.request(
            "POST",
            path,
            body=payload,
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(payload)),
                "Host": parts.netloc,
                "X-Postline-Event": event,
                "X-Postline-Signature": signature,
                "User-Agent": "POSTLINE-OS-Webhook/1.0",
            },
        )
        response = connection.getresponse()
        status_code = response.status
        response.read(1024)
        ok = 200 <= status_code < 300
        if not ok:
            error = str(response.reason)[:500]
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        error = str(exc)[:500]
    finally:
        connection.close()
    return {"ok": ok, "status_code": status_code, "error": error}


def _record_webhook_delivery(
    connection: sqlite3.Connection,
    tenant_id: str,
    hook_id: str,
    event: str,
    payload: str,
    result: dict[str, object],
    action: str,
    now: int,
) -> None:
    connection.execute(
        "INSERT INTO webhook_deliveries (id, webhook_id, tenant_id, event_type, payload, "
        "status_code, ok, error, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            str(uuid4()),
            hook_id,
            tenant_id,
            event,
            payload,
            result["status_code"],
            int(bool(result["ok"])),
            result["error"],
            now,
        ),
    )
    record_audit(
        connection,
        tenant_id,
        "owner",
        action,
        "webhook",
        hook_id,
        {"event": event, "ok": bool(result["ok"]), "status_code": result["status_code"]},
        now,
    )


@router.post("/webhooks/{hook_id}/test")
def test_webhook(request: Request, tenant_id: Owner, hook_id: str) -> dict[str, object]:
    with closing(_db(request).connect()) as connection:
        row = connection.execute(
            "SELECT id, url, secret, events FROM webhooks WHERE tenant_id = ? AND id = ?",
            (tenant_id, hook_id),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "Webhook not found")
    event = json.loads(row["events"])[0]
    payload = json.dumps(
        {"type": event, "test": True, "tenant_id": tenant_id},
        separators=(",", ":"),
    ).encode("utf-8")
    try:
        result = _deliver_webhook(row["url"], row["secret"], event, payload)
    except ValueError:
        raise HTTPException(422, "Stored webhook target is not allowed") from None
    now = int(time.time())
    with _db(request).transaction() as connection:
        _record_webhook_delivery(
            connection, tenant_id, hook_id, event, payload.decode("utf-8"), result, "webhook.tested", now
        )
    return result


@router.get("/webhooks/{hook_id}/deliveries")
def webhook_deliveries(request: Request, tenant_id: Owner, hook_id: str) -> list[dict[str, object]]:
    with closing(_db(request).connect()) as connection:
        return [
            dict(row)
            for row in connection.execute(
                "SELECT id, event_type, status_code, ok, error, created_at FROM webhook_deliveries WHERE tenant_id = ? AND webhook_id = ? ORDER BY created_at DESC, id DESC LIMIT 50",
                (tenant_id, hook_id),
            )
        ]


@router.post("/webhooks/{hook_id}/deliveries/{delivery_id}/replay")
def replay_webhook_delivery(
    request: Request, tenant_id: Owner, hook_id: str, delivery_id: str
) -> dict[str, object]:
    with closing(_db(request).connect()) as connection:
        row = connection.execute(
            "SELECT w.url, w.secret, d.event_type, d.payload FROM webhook_deliveries d "
            "JOIN webhooks w ON w.id = d.webhook_id AND w.tenant_id = d.tenant_id "
            "WHERE d.tenant_id = ? AND d.webhook_id = ? AND d.id = ?",
            (tenant_id, hook_id, delivery_id),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "Webhook delivery not found")
    payload = row["payload"].encode("utf-8")
    try:
        result = _deliver_webhook(row["url"], row["secret"], row["event_type"], payload)
    except ValueError:
        raise HTTPException(422, "Stored webhook target is not allowed") from None
    now = int(time.time())
    with _db(request).transaction() as connection:
        _record_webhook_delivery(
            connection,
            tenant_id,
            hook_id,
            row["event_type"],
            row["payload"],
            result,
            "webhook.replayed",
            now,
        )
    return result


@router.post("/events", status_code=202)
def ingest_event(request: Request, data: EventInput) -> dict[str, str]:
    now = int(time.time())
    actor = classify_actor(data.user_agent)
    event_id = str(uuid4())
    with _db(request).transaction() as connection:
        tenant_id = require_api_key(request, connection)
        if connection.execute(
            "SELECT 1 FROM messages WHERE tenant_id = ? AND id = ?",
            (tenant_id, data.message_id),
        ).fetchone() is None:
            raise HTTPException(404, "Message not found")
        connection.execute(
            "INSERT INTO events (id, tenant_id, message_id, type, stream, actor, user_agent, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event_id,
                tenant_id,
                data.message_id,
                data.type,
                data.stream,
                actor,
                data.user_agent,
                now,
            ),
        )
        record_audit(
            connection,
            tenant_id,
            "api_key",
            "event.ingested",
            "event",
            event_id,
            {"type": data.type, "stream": data.stream, "actor": actor},
            now,
        )
    return {"id": event_id, "actor": actor, "status": "recorded"}


def _analytics_answer(
    connection: sqlite3.Connection,
    tenant_id: str,
    query: dict[str, object],
    now: int,
) -> dict[str, object]:
    metric = str(query.get("metric", "messages"))
    range_days = min(max(int(query.get("range_days", 30)), 1), 90)
    group_by = query.get("group_by")
    stream = query.get("stream")
    since = now - range_days * _DAY_SECONDS
    note = ""

    if metric in {"human_clicks", "human_opens", "machine_events", "delivered", "bounced", "complained"}:
        clauses = ["tenant_id = ?", "created_at > ?"]
        params: list[object] = [tenant_id, since]
        if metric == "human_clicks":
            clauses += ["type = 'clicked'", "actor = 'human'"]
        elif metric == "human_opens":
            clauses += ["type = 'opened'", "actor = 'human'"]
        elif metric == "machine_events":
            clauses.append("actor = 'machine'")
        elif metric in {"delivered", "bounced", "complained"}:
            clauses.append("type = ?")
            params.append(metric)
        if stream:
            clauses.append("stream = ?")
            params.append(stream)
        where = " AND ".join(clauses)
        count = connection.execute(
            f"SELECT COUNT(*) FROM events WHERE {where}", params
        ).fetchone()[0]
        breakdown = None
        if group_by in {"status", "recipient", "sender"}:
            column = {
                "status": "type",
                "recipient": "message_id",
                "sender": "stream",
            }[str(group_by)]
            breakdown = [
                {str(group_by): row[0], "count": row[1]}
                for row in connection.execute(
                    f"SELECT {column}, COUNT(*) FROM events WHERE {where} GROUP BY {column} ORDER BY COUNT(*) DESC, {column} LIMIT 10",
                    params,
                )
            ]
    elif metric == "verified_domains":
        count = connection.execute(
            "SELECT COUNT(*) FROM sending_domains WHERE tenant_id = ? AND verified_at IS NOT NULL",
            (tenant_id,),
        ).fetchone()[0]
        breakdown = None
        note = "Domain verification has no time window or stream dimension."
    elif metric == "suppressed":
        count = connection.execute(
            "SELECT COUNT(*) FROM effective_suppressions WHERE tenant_id = ?", (tenant_id,)
        ).fetchone()[0]
        breakdown = None
        note = "Suppressions are current-state, not time-windowed."
    else:
        clauses = ["tenant_id = ?", "created_at > ?"]
        params = [tenant_id, since]
        if metric == "non_sandbox":
            clauses.append("status != 'sandboxed'")
        where = " AND ".join(clauses)
        count = connection.execute(
            f"SELECT COUNT(*) FROM messages WHERE {where}", params
        ).fetchone()[0]
        breakdown = None
        if group_by in {"status", "recipient", "sender"}:
            column = str(group_by)
            breakdown = [
                {column: row[0], "count": row[1]}
                for row in connection.execute(
                    f"SELECT {column}, COUNT(*) FROM messages WHERE {where} GROUP BY {column} ORDER BY COUNT(*) DESC, {column} LIMIT 10",
                    params,
                )
            ]
        if stream:
            note = "Message records do not carry a stream dimension; use event metrics for stream-scoped counts."

    return {
        "metric": metric,
        "range_days": range_days,
        "count": int(count),
        "breakdown": breakdown,
        "note": note,
    }


def _ai_generate(
    request: Request,
    workspace: tuple[str, str],
    task: str,
    payload: dict[str, object],
    stored: dict[str, object],
) -> dict[str, object]:
    tenant_id, actor = workspace
    settings = _settings(request)
    now = int(time.time())
    with closing(_db(request).connect()) as connection:
        _ai_budget(connection, tenant_id, settings, now)
    try:
        result = _ai_engine(request).generate(task, payload)  # type: ignore[arg-type]
    except AIError as exc:
        raise HTTPException(422, str(exc)) from None
    with _db(request).transaction() as connection:
        _ai_budget(connection, tenant_id, settings, now)
        run_id = _save_ai_run(connection, tenant_id, actor, task, result, stored, now)
    return {
        "run_id": run_id,
        "provider": result.provider,
        "model": result.model,
        "fallback": result.fallback,
        **result.data,
    }


@router.get("/ai")
def ai_status(request: Request, workspace: Workspace) -> dict[str, object]:
    tenant_id, _ = workspace
    settings = _settings(request)
    engine = _ai_engine(request)
    now = int(time.time())
    with closing(_db(request).connect()) as connection:
        used = connection.execute(
            "SELECT COUNT(*) FROM ai_runs WHERE tenant_id = ? AND created_at > ?",
            (tenant_id, now - _DAY_SECONDS),
        ).fetchone()[0]
    return {
        **engine.status,
        "used": int(used),
        "limit": settings.ai_daily_limit,
        "remaining": max(0, settings.ai_daily_limit - int(used)),
    }


@router.post("/ai/draft")
def ai_draft(request: Request, workspace: Workspace, data: AIDraftInput) -> dict[str, object]:
    return _ai_generate(
        request,
        workspace,
        "draft",
        data.model_dump(),
        {
            "purpose": data.purpose,
            "goal": data.goal,
            "audience": data.audience,
            "tone": data.tone,
        },
    )


@router.post("/ai/preflight")
def ai_preflight(
    request: Request, workspace: Workspace, data: AIPreflightInput
) -> dict[str, object]:
    return _ai_generate(
        request,
        workspace,
        "preflight",
        data.model_dump(),
        {
            "stream": data.stream,
            "subject": data.subject,
            "html_bytes": len(data.html.encode("utf-8")),
            "text_bytes": len(data.text.encode("utf-8")),
            "variables": len(data.variables),
        },
    )


@router.post("/ai/dns")
def ai_dns(request: Request, workspace: Workspace, data: AIDnsInput) -> dict[str, object]:
    return _ai_generate(
        request,
        workspace,
        "dns",
        data.model_dump(),
        {"domain": data.domain, "records": len(data.records)},
    )


@router.post("/ai/analytics")
def ai_analytics(
    request: Request, workspace: Workspace, data: AIAnalyticsInput
) -> dict[str, object]:
    tenant_id, _ = workspace
    result = _ai_generate(
        request, workspace, "analytics", data.model_dump(), {"question": data.question}
    )
    query = result.get("query")
    if not isinstance(query, dict):
        raise HTTPException(422, "AI analytics result was invalid")
    with closing(_db(request).connect()) as connection:
        result["result"] = _analytics_answer(
            connection, tenant_id, query, int(time.time())
        )
    with _db(request).transaction() as connection:
        connection.execute(
            "UPDATE ai_runs SET output = ? WHERE tenant_id = ? AND id = ?",
            (json.dumps(result, separators=(",", ":"), ensure_ascii=False), tenant_id, result["run_id"]),
        )
    return result


@router.post("/ai/inbox")
def ai_inbox(request: Request, workspace: Workspace, data: AIInboxInput) -> dict[str, object]:
    return _ai_generate(
        request,
        workspace,
        "inbox",
        data.model_dump(),
        {"intent": data.intent, "thread_bytes": len(data.thread_text.encode("utf-8"))},
    )


@router.post("/ai/spam-score")
def ai_spam_score(request: Request, workspace: Workspace, data: SendInput) -> dict[str, object]:
    """Analyze message content for spam indicators and return a score 0-100."""
    tenant_id, _ = workspace
    now = int(time.time())
    with closing(_db(request).connect()) as connection:
        # Simple spam scoring based on content patterns
        subject = data.subject or ""
        text = data.text or ""

        score = 0
        flags: list[str] = []

        # Check subject for common spam patterns
        subject_upper = subject.upper()

        # ALL CAPS words (4+ chars)
        all_caps = re.findall(r'\b[A-Z]{4,}\b', subject_upper)
        if all_caps:
            score += len(all_caps) * 8
            flags.append(f"ALL CAPS words: {', '.join(all_caps[:5])}")

        # Spam trigger phrases
        spam_phrases = [
            "FREE", "WIN", "CLICK HERE", "RISK FREE", "100% FREE",
            "GUARANTEED", "RISK-FREE", "LIMITED TIME", "ACT NOW",
        ]
        for phrase in spam_phrases:
            if phrase in subject_upper:
                score += 15
                if phrase not in flags:
                    flags.append(phrase)

        # Excessive exclamation marks
        excl_count = subject_upper.count('!')
        if excl_count >= 3:
            score += 10
            flags.append(f"{excl_count} exclamation marks")

        # Title case or ALL CAPS subject
        if subject_upper == subject.strip().upper() and len(subject) > 5:
            score += 5
            flags.append("ALL CAPS subject")

        # Check body text for patterns
        text_lower = text.lower()

        # CAPS lock words in body (all-caps phrases 5+ chars)
        body_all_caps = re.findall(r'[A-Z]{5,}', text[:500])
        if body_all_caps:
            score += min(len(body_all_caps) * 3, 15)
            flags.append(f"ALL CAPS phrases in body")

        # Urgency/pressure language
        urgency_phrases = ["urgent", "important", "expires", "deadline", "today"]
        for phrase in urgency_phrases:
            if phrase in text_lower:
                score += 3

        # Cap the score at 100
        score = min(score, 100)

        # Determine risk level
        if score >= 70:
            risk = "high"
        elif score >= 40:
            risk = "medium"
        else:
            risk = "low"

        # Suggestions
        suggestions: list[str] = []
        if score >= 40:
            suggestions.append("Consider revising subject to reduce spam indicators")
            if all_caps:
                suggestions.append("Use title case or mixed case in subject")
            if any(phrase in subject_upper for phrase in ["FREE", "WIN", "CLICK HERE"]):
                suggestions.append("Avoid spam-trigger phrases like FREE, WIN, CLICK HERE")
            if excl_count >= 3:
                suggestions.append("Limit exclamation marks to 1-2 per subject")
            if risk == "high":
                suggestions.append("Consider A/B testing with a cleaner subject line")

        with _db(request).transaction() as connection:
            connection.execute(
                "INSERT INTO ai_runs (id, tenant_id, actor, task, provider, model, fallback, input, output, approved, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
                (
                    str(uuid4()),
                    tenant_id,
                    "api_user",
                    "spam-score",
                    "built-in",
                    "built-in",
                    False,
                    json.dumps({"subject": subject, "text": text}, separators=(",", ":"), ensure_ascii=False),
                    json.dumps(
                        {
                            "score": score,
                            "risk": risk,
                            "flags": flags,
                            "suggestions": suggestions,
                        },
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ),
                    now,
                ),
            )
        record_audit(
            connection,
            tenant_id,
            "api_key",
            "ai.spam-score",
            "ai_run",
            str(uuid4()),
            {"score": score, "risk": risk, "num_flags": len(flags)},
            now,
        )

    return {
        "score": score,
        "risk": risk,
        "flags": flags,
        "suggestions": suggestions,
    }


@router.post("/complaints")
def receive_complaint(request: Request, workspace: Workspace, data: ComplaintReport) -> dict[str, object]:
    tenant_id, actor = workspace
    with _db(request).transaction() as connection:
        inserted = connection.execute(
            """INSERT INTO recipient_blocks (tenant_id, email, status) VALUES (?, ?, 'complained')
               ON CONFLICT (tenant_id, email) DO NOTHING""",
            (tenant_id, data.recipient),
        )
        if inserted.rowcount:
            record_audit(
                connection, tenant_id, actor, "complaint.received", "suppression", data.recipient
            )
    return {"acknowledged": True, "complained_emails": [data.recipient] if inserted.rowcount else []}


def _ai_preview(output: str) -> str:
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return ""
    for key in ("subjects", "summary", "draft", "interpretation", "text"):
        value = data.get(key)
        if isinstance(value, list) and value:
            return str(value[0])[:160]
        if isinstance(value, str) and value:
            return value.replace("\n", " ")[:160]
    findings = data.get("findings")
    if isinstance(findings, list) and findings:
        return str(findings[0].get("message", ""))[:160]
    return ""


@router.get("/ai/runs")
def ai_runs(request: Request, tenant_id: Owner) -> list[dict[str, object]]:
    with closing(_db(request).connect()) as connection:
        return [
            {
                "id": row["id"],
                "task": row["task"],
                "provider": row["provider"],
                "model": row["model"],
                "fallback": bool(row["fallback"]),
                "approved": bool(row["approved"]),
                "preview": _ai_preview(row["output"]),
                "created_at": row["created_at"],
            }
            for row in connection.execute(
                "SELECT id, task, provider, model, fallback, approved, output, created_at "
                "FROM ai_runs WHERE tenant_id = ? ORDER BY created_at DESC, id DESC LIMIT 50",
                (tenant_id,),
            )
        ]


@router.get("/ai/runs/{run_id}")
def get_ai_run(request: Request, tenant_id: Owner, run_id: str) -> dict[str, object]:
    with closing(_db(request).connect()) as connection:
        row = connection.execute(
            "SELECT id, task, provider, model, fallback, approved, input, output, created_at "
            "FROM ai_runs WHERE tenant_id = ? AND id = ?",
            (tenant_id, run_id),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "AI run not found")
    try:
        input_data = json.loads(row["input"])
        output_data = json.loads(row["output"])
    except json.JSONDecodeError as exc:
        raise HTTPException(422, "Stored AI run was invalid") from exc
    return {
        "id": row["id"],
        "task": row["task"],
        "provider": row["provider"],
        "model": row["model"],
        "fallback": bool(row["fallback"]),
        "approved": bool(row["approved"]),
        "input": input_data,
        "output": output_data,
        "created_at": row["created_at"],
    }


@router.post("/ai/runs/{run_id}/approve")
def approve_ai_run(request: Request, tenant_id: Owner, run_id: str) -> dict[str, object]:
    now = int(time.time())
    with _db(request).transaction() as connection:
        if not connection.execute(
            "UPDATE ai_runs SET approved = 1 WHERE tenant_id = ? AND id = ? AND approved = 0",
            (tenant_id, run_id),
        ).rowcount:
            raise HTTPException(404, "AI run not found or already approved")
        record_audit(
            connection, tenant_id, "owner", "ai.approved", "ai_run", run_id, {}, now
        )
    return {"id": run_id, "approved": True}


def _template_row(row: sqlite3.Row) -> dict[str, object]:
    return {
        "id": row["id"],
        "name": row["name"],
        "purpose": row["purpose"],
        "status": row["status"],
        "subject": row["subject"],
        "preview_text": row["preview_text"],
        "html": row["html"],
        "text": row["text"],
        "variables": json.loads(row["variables"]),
        "published_at": row["published_at"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


@router.get("/templates")
def list_templates(request: Request, tenant_id: Owner) -> list[dict[str, object]]:
    with closing(_db(request).connect()) as connection:
        return [
            _template_row(row)
            for row in connection.execute(
                "SELECT * FROM templates WHERE tenant_id = ? ORDER BY updated_at DESC, id DESC LIMIT 100",
                (tenant_id,),
            )
        ]


@router.post("/templates", status_code=201)
def create_template(request: Request, tenant_id: Owner, data: TemplateInput) -> dict[str, object]:
    now = int(time.time())
    template_id = str(uuid4())
    variables = [item.model_dump() for item in data.variables]
    with _db(request).transaction() as connection:
        connection.execute(
            "INSERT INTO templates (id, tenant_id, name, purpose, status, subject, preview_text, html, text, variables, published_at, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, 'draft', ?, ?, ?, ?, ?, NULL, ?, ?)",
            (
                template_id,
                tenant_id,
                data.name,
                data.purpose,
                data.subject,
                data.preview_text,
                data.html,
                data.text,
                json.dumps(variables, separators=(",", ":"), ensure_ascii=False),
                now,
                now,
            ),
        )
        record_audit(connection, tenant_id, "owner", "template.created", "template", template_id, {"name": data.name, "purpose": data.purpose}, now)
        row = connection.execute("SELECT * FROM templates WHERE tenant_id = ? AND id = ?", (tenant_id, template_id)).fetchone()
    return _template_row(row)


@router.get("/templates/{template_id}")
def get_template(request: Request, tenant_id: Owner, template_id: str) -> dict[str, object]:
    with closing(_db(request).connect()) as connection:
        row = connection.execute("SELECT * FROM templates WHERE tenant_id = ? AND id = ?", (tenant_id, template_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Template not found")
    return _template_row(row)


@router.put("/templates/{template_id}")
def update_template(request: Request, tenant_id: Owner, template_id: str, data: TemplateInput) -> dict[str, object]:
    now = int(time.time())
    variables = [item.model_dump() for item in data.variables]
    with _db(request).transaction() as connection:
        existing = connection.execute("SELECT status FROM templates WHERE tenant_id = ? AND id = ?", (tenant_id, template_id)).fetchone()
        if existing is None:
            raise HTTPException(404, "Template not found")
        status = "draft" if existing["status"] == "published" else existing["status"]
        published_at = None if status == "draft" else now
        connection.execute(
            "UPDATE templates SET name=?, purpose=?, status=?, subject=?, preview_text=?, html=?, text=?, variables=?, published_at=?, updated_at=? "
            "WHERE tenant_id=? AND id=?",
            (
                data.name,
                data.purpose,
                status,
                data.subject,
                data.preview_text,
                data.html,
                data.text,
                json.dumps(variables, separators=(",", ":"), ensure_ascii=False),
                published_at,
                now,
                tenant_id,
                template_id,
            ),
        )
        record_audit(connection, tenant_id, "owner", "template.updated", "template", template_id, {"status": status}, now)
        row = connection.execute("SELECT * FROM templates WHERE tenant_id = ? AND id = ?", (tenant_id, template_id)).fetchone()
    return _template_row(row)


@router.post("/templates/{template_id}/preflight")
def preflight_template(request: Request, tenant_id: Owner, template_id: str) -> dict[str, object]:
    with closing(_db(request).connect()) as connection:
        row = connection.execute("SELECT * FROM templates WHERE tenant_id = ? AND id = ?", (tenant_id, template_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Template not found")
    payload = {
        "subject": row["subject"],
        "html": row["html"],
        "text": row["text"],
        "stream": row["purpose"],
        "variables": json.loads(row["variables"]),
    }
    result = _ai_engine(request).generate("preflight", payload)
    return {"template_id": template_id, **result.data, "provider": result.provider, "model": result.model}


@router.post("/templates/{template_id}/publish")
def publish_template(request: Request, tenant_id: Owner, template_id: str) -> dict[str, object]:
    now = int(time.time())
    with closing(_db(request).connect()) as connection:
        row = connection.execute("SELECT * FROM templates WHERE tenant_id = ? AND id = ?", (tenant_id, template_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Template not found")
    payload = {
        "subject": row["subject"],
        "html": row["html"],
        "text": row["text"],
        "stream": row["purpose"],
        "variables": json.loads(row["variables"]),
    }
    preflight = _ai_engine(request).generate("preflight", payload).data
    if not preflight.get("ready"):
        raise HTTPException(409, "Template preflight failed; fix issues before publishing")
    with _db(request).transaction() as connection:
        connection.execute(
            "UPDATE templates SET status='published', published_at=?, updated_at=? WHERE tenant_id=? AND id=?",
            (now, now, tenant_id, template_id),
        )
        record_audit(connection, tenant_id, "owner", "template.published", "template", template_id, {"score": preflight.get("score")}, now)
        row = connection.execute("SELECT * FROM templates WHERE tenant_id = ? AND id = ?", (tenant_id, template_id)).fetchone()
    return {"template": _template_row(row), "preflight": preflight}


def _workflow_payload(action: str, payload: dict[str, object]) -> dict[str, object]:
    if action == "analytics.summary":
        return {}
    if action == "ai.draft":
        return AIDraftInput.model_validate(payload).model_dump()
    if action == "ai.preflight":
        return AIPreflightInput.model_validate(payload).model_dump()
    if action == "ai.dns":
        return AIDnsInput.model_validate(payload).model_dump()
    raise HTTPException(422, "Unsupported workflow action")


def _run_workflow_action(request: Request, tenant_id: str, action: str, payload: dict[str, object]) -> dict[str, object]:
    if action == "analytics.summary":
        # reuse analytics summary logic
        now = int(time.time())
        since = now - 7 * _DAY_SECONDS
        with closing(_db(request).connect()) as connection:
            totals = {row["status"]: row["count"] for row in connection.execute("SELECT status, COUNT(*) AS count FROM messages WHERE tenant_id = ? GROUP BY status", (tenant_id,))}
            human = {row["type"]: row["count"] for row in connection.execute("SELECT type, COUNT(*) AS count FROM events WHERE tenant_id = ? AND actor = 'human' AND created_at > ? GROUP BY type", (tenant_id, since))}
            machine = connection.execute("SELECT COUNT(*) FROM events WHERE tenant_id = ? AND actor = 'machine' AND created_at > ?", (tenant_id, since)).fetchone()[0]
        return {"messages_by_status": totals, "human_events": human, "machine_events": int(machine), "window_days": 7}
    if action == "ai.draft":
        return _ai_generate(request, (tenant_id, "workflow"), "draft", payload, {"goal": payload.get("goal"), "purpose": payload.get("purpose")})
    if action == "ai.preflight":
        return _ai_generate(request, (tenant_id, "workflow"), "preflight", payload, {"subject": payload.get("subject"), "stream": payload.get("stream")})
    if action == "ai.dns":
        return _ai_generate(request, (tenant_id, "workflow"), "dns", payload, {"domain": payload.get("domain")})
    raise HTTPException(422, "Unsupported workflow action")


def _execute_workflow(request: Request, tenant_id: str, workflow: sqlite3.Row) -> dict[str, object]:
    now = int(time.time())
    action = str(workflow["action"])
    payload = json.loads(workflow["payload"])
    status = "completed"
    try:
        result = _run_workflow_action(request, tenant_id, action, payload)
    except HTTPException as exc:
        status = "failed"
        result = {"error": exc.detail}
    run_id = str(uuid4())
    next_run = None
    schedule = int(workflow["schedule_seconds"] or 0)
    if schedule > 0 and int(workflow["enabled"]):
        next_run = now + schedule
    with _db(request).transaction() as connection:
        connection.execute(
            "INSERT INTO workflow_runs (id, workflow_id, tenant_id, status, result, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (run_id, workflow["id"], tenant_id, status, json.dumps(result, separators=(",", ":"), ensure_ascii=False), now),
        )
        connection.execute(
            "UPDATE workflows SET last_run_at=?, next_run_at=?, updated_at=? WHERE id=? AND tenant_id=?",
            (now, next_run, now, workflow["id"], tenant_id),
        )
        record_audit(connection, tenant_id, "workflow", "workflow.run", "workflow", str(workflow["id"]), {"status": status, "action": action}, now)
    return {"id": run_id, "workflow_id": workflow["id"], "status": status, "result": result, "next_run_at": next_run}


def _workflow_row(row: sqlite3.Row) -> dict[str, object]:
    item = dict(row)
    item["payload"] = json.loads(item["payload"])
    item["enabled"] = bool(item["enabled"])
    return item


@router.get("/workflows")
def list_workflows(request: Request, tenant_id: Owner) -> list[dict[str, object]]:
    with closing(_db(request).connect()) as connection:
        return [_workflow_row(row) for row in connection.execute("SELECT id, name, action, payload, schedule_seconds, enabled, next_run_at, last_run_at, created_at, updated_at FROM workflows WHERE tenant_id=? ORDER BY updated_at DESC, id DESC", (tenant_id,))]


@router.post("/workflows", status_code=201)
def create_workflow(request: Request, tenant_id: Owner, data: WorkflowInput) -> dict[str, object]:
    payload = _workflow_payload(data.action, data.payload)
    now = int(time.time())
    workflow_id = str(uuid4())
    next_run = now + data.schedule_seconds if (data.enabled and data.schedule_seconds > 0) else None
    with _db(request).transaction() as connection:
        connection.execute(
            "INSERT INTO workflows (id, tenant_id, name, action, payload, schedule_seconds, enabled, next_run_at, last_run_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)",
            (workflow_id, tenant_id, data.name, data.action, json.dumps(payload, separators=(",", ":"), ensure_ascii=False), data.schedule_seconds, int(data.enabled), next_run, now, now),
        )
        record_audit(connection, tenant_id, "owner", "workflow.created", "workflow", workflow_id, {"action": data.action, "schedule_seconds": data.schedule_seconds}, now)
        row = connection.execute("SELECT id, name, action, payload, schedule_seconds, enabled, next_run_at, last_run_at, created_at, updated_at FROM workflows WHERE tenant_id=? AND id=?", (tenant_id, workflow_id)).fetchone()
    return _workflow_row(row)


@router.post("/workflows/{workflow_id}/run")
def run_workflow(request: Request, tenant_id: Owner, workflow_id: str) -> dict[str, object]:
    with closing(_db(request).connect()) as connection:
        row = connection.execute("SELECT * FROM workflows WHERE tenant_id=? AND id=?", (tenant_id, workflow_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Workflow not found")
    return _execute_workflow(request, tenant_id, row)


@router.post("/workflows/{workflow_id}/toggle")
def toggle_workflow(request: Request, tenant_id: Owner, workflow_id: str) -> dict[str, object]:
    now = int(time.time())
    with _db(request).transaction() as connection:
        row = connection.execute("SELECT enabled, schedule_seconds FROM workflows WHERE tenant_id=? AND id=?", (tenant_id, workflow_id)).fetchone()
        if row is None:
            raise HTTPException(404, "Workflow not found")
        enabled = 0 if int(row["enabled"]) else 1
        next_run = now + int(row["schedule_seconds"]) if enabled and int(row["schedule_seconds"]) > 0 else None
        connection.execute("UPDATE workflows SET enabled=?, next_run_at=?, updated_at=? WHERE tenant_id=? AND id=?", (enabled, next_run, now, tenant_id, workflow_id))
        record_audit(connection, tenant_id, "owner", "workflow.toggled", "workflow", workflow_id, {"enabled": bool(enabled)}, now)
        out = connection.execute("SELECT id, name, action, payload, schedule_seconds, enabled, next_run_at, last_run_at, created_at, updated_at FROM workflows WHERE tenant_id=? AND id=?", (tenant_id, workflow_id)).fetchone()
    return _workflow_row(out)


@router.get("/workflows/runs")
def list_workflow_runs(request: Request, tenant_id: Owner) -> list[dict[str, object]]:
    with closing(_db(request).connect()) as connection:
        return [dict(row) for row in connection.execute("SELECT id, workflow_id, status, result, created_at FROM workflow_runs WHERE tenant_id=? ORDER BY created_at DESC, id DESC LIMIT 100", (tenant_id,))]


# -----------------------------------------------------------------------------
# Contacts / Audiences / Campaigns (ESP MVP)
# -----------------------------------------------------------------------------

def _contact_row(row: sqlite3.Row) -> dict[str, object]:
    d = dict(row)
    try:
        d["attributes"] = json.loads(d.get("attributes") or "{}")
    except Exception:
        d["attributes"] = {}
    return d


def _contact_status(
    connection: sqlite3.Connection, tenant_id: str, email: str, requested: str,
    existing: sqlite3.Row | None = None,
) -> str:
    if requested != "subscribed":
        return requested
    if existing is not None and existing["status"] != "subscribed":
        return str(existing["status"])
    return recipient_block_status(connection, tenant_id, email) or requested


@router.get("/contacts")
def list_contacts(request: Request, tenant_id: Owner) -> list[dict[str, object]]:
    with closing(_db(request).connect()) as connection:
        rows = connection.execute(
            "SELECT id, email, name, status, attributes, created_at, updated_at FROM contacts WHERE tenant_id=? ORDER BY updated_at DESC, id DESC LIMIT 500",
            (tenant_id,),
        ).fetchall()
    return [_contact_row(r) for r in rows]


@router.post("/contacts", status_code=201)
def create_contact(request: Request, tenant_id: Owner, data: ContactInput) -> dict[str, object]:
    now = int(time.time())
    contact_id = str(uuid4())
    attrs = json.dumps(data.attributes or {}, separators=(",", ":"), ensure_ascii=False)
    with _db(request).transaction() as connection:
        row = connection.execute("SELECT id, status FROM contacts WHERE tenant_id=? AND email=?", (tenant_id, data.email)).fetchone()
        status = _contact_status(connection, tenant_id, data.email, data.status, row)
        if row:
            connection.execute(
                "UPDATE contacts SET name=?, status=?, attributes=?, updated_at=? WHERE tenant_id=? AND email=?",
                (data.name, status, attrs, now, tenant_id, data.email),
            )
            contact_id = row["id"]
        else:
            connection.execute(
                "INSERT INTO contacts (id, tenant_id, email, name, status, attributes, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
                (contact_id, tenant_id, data.email, data.name, status, attrs, now, now),
            )
        record_audit(connection, tenant_id, "owner", "contact.upserted", "contact", contact_id, {"email": data.email, "status": status}, now)
        out = connection.execute("SELECT id, email, name, status, attributes, created_at, updated_at FROM contacts WHERE tenant_id=? AND id=?", (tenant_id, contact_id)).fetchone()
    return _contact_row(out)


@router.post("/contacts/import")
def import_contacts(request: Request, tenant_id: Owner, data: ContactImportInput) -> dict[str, object]:
    import csv, io
    now = int(time.time())
    created = updated = skipped = 0
    audience_id = data.audience_id
    with _db(request).transaction() as connection:
        if audience_id:
            aud = connection.execute("SELECT id FROM audiences WHERE tenant_id=? AND id=?", (tenant_id, audience_id)).fetchone()
            if not aud:
                raise HTTPException(404, "Audience not found")
        reader = csv.DictReader(io.StringIO(data.csv_text))
        for row in reader:
            email = (row.get("email") or row.get("Email") or "").strip().lower()
            if not email:
                skipped += 1
                continue
            try:
                email = normalize_mailbox(email).lower()
            except Exception:
                skipped += 1
                continue
            name = (row.get("name") or row.get("Name") or "").strip()[:120]
            status = (row.get("status") or data.default_status).strip().lower()
            if status not in ("subscribed", "unsubscribed", "bounced", "complained"):
                status = data.default_status
            existing = connection.execute("SELECT id, status FROM contacts WHERE tenant_id=? AND email=?", (tenant_id, email)).fetchone()
            status = _contact_status(connection, tenant_id, email, status, existing)
            if existing:
                connection.execute("UPDATE contacts SET name=COALESCE(NULLIF(?,''),name), status=?, updated_at=? WHERE tenant_id=? AND id=?",
                                   (name, status, now, tenant_id, existing["id"]))
                contact_id = existing["id"]
                updated += 1
            else:
                contact_id = str(uuid4())
                connection.execute(
                    "INSERT INTO contacts (id, tenant_id, email, name, status, attributes, created_at, updated_at) VALUES (?,?,?,?,?,'{}',?,?)",
                    (contact_id, tenant_id, email, name, status, now, now),
                )
                created += 1
            if audience_id:
                connection.execute(
                    "INSERT INTO audience_members (tenant_id, audience_id, contact_id, added_at) VALUES (?,?,?,?) ON CONFLICT(audience_id, contact_id) DO NOTHING",
                    (tenant_id, audience_id, contact_id, now),
                )
        record_audit(connection, tenant_id, "owner", "contacts.imported", "contact", audience_id, {"created": created, "updated": updated, "skipped": skipped}, now)
    return {"created": created, "updated": updated, "skipped": skipped, "audience_id": audience_id}


@router.get("/audiences")
def list_audiences(request: Request, tenant_id: Owner) -> list[dict[str, object]]:
    with closing(_db(request).connect()) as connection:
        rows = connection.execute(
            """
            SELECT a.id,a.name,a.description,a.created_at,a.updated_at,
                   COUNT(m.contact_id) AS member_count
            FROM audiences a
            LEFT JOIN audience_members m ON m.audience_id=a.id AND m.tenant_id=a.tenant_id
            WHERE a.tenant_id=?
            GROUP BY a.id
            ORDER BY a.updated_at DESC, a.id DESC
            LIMIT 200
            """,
            (tenant_id,),
        ).fetchall()
    return [dict(r) for r in rows]


@router.post("/audiences", status_code=201)
def create_audience(request: Request, tenant_id: Owner, data: AudienceInput) -> dict[str, object]:
    now = int(time.time())
    audience_id = str(uuid4())
    with _db(request).transaction() as connection:
        exists = connection.execute("SELECT id FROM audiences WHERE tenant_id=? AND name=?", (tenant_id, data.name)).fetchone()
        if exists:
            raise HTTPException(409, "Audience name already exists")
        connection.execute(
            "INSERT INTO audiences (id, tenant_id, name, description, created_at, updated_at) VALUES (?,?,?,?,?,?)",
            (audience_id, tenant_id, data.name, data.description, now, now),
        )
        record_audit(connection, tenant_id, "owner", "audience.created", "audience", audience_id, {"name": data.name}, now)
        row = connection.execute("SELECT id,name,description,created_at,updated_at FROM audiences WHERE tenant_id=? AND id=?", (tenant_id, audience_id)).fetchone()
    d = dict(row)
    d["member_count"] = 0
    return d


@router.post("/audiences/{audience_id}/members", status_code=201)
def add_audience_member(request: Request, tenant_id: Owner, audience_id: str, data: AudienceMemberInput) -> dict[str, object]:
    now = int(time.time())
    with _db(request).transaction() as connection:
        aud = connection.execute("SELECT id FROM audiences WHERE tenant_id=? AND id=?", (tenant_id, audience_id)).fetchone()
        if not aud:
            raise HTTPException(404, "Audience not found")
        contact = None
        if data.contact_id:
            contact = connection.execute("SELECT id,email,status FROM contacts WHERE tenant_id=? AND id=?", (tenant_id, data.contact_id)).fetchone()
        if contact is None and data.email:
            contact = connection.execute("SELECT id,email,status FROM contacts WHERE tenant_id=? AND email=?", (tenant_id, data.email)).fetchone()
        if contact is None and data.email:
            cid = str(uuid4())
            status = _contact_status(connection, tenant_id, data.email, "subscribed")
            connection.execute("INSERT INTO contacts (id,tenant_id,email,name,status,attributes,created_at,updated_at) VALUES (?,?,?,'',?,'{}',?,?)",
                               (cid, tenant_id, data.email, status, now, now))
            contact = connection.execute("SELECT id,email,status FROM contacts WHERE tenant_id=? AND id=?", (tenant_id, cid)).fetchone()
        if contact is None:
            raise HTTPException(404, "Contact not found")
        connection.execute("INSERT INTO audience_members (tenant_id,audience_id,contact_id,added_at) VALUES (?,?,?,?) ON CONFLICT(audience_id,contact_id) DO NOTHING",
                           (tenant_id, audience_id, contact["id"], now))
        record_audit(connection, tenant_id, "owner", "audience.member_added", "audience", audience_id, {"contact_id": contact["id"]}, now)
    return {"ok": True, "audience_id": audience_id, "contact_id": contact["id"]}


@router.get("/audiences/{audience_id}/members")
def list_audience_members(request: Request, tenant_id: Owner, audience_id: str) -> list[dict[str, object]]:
    with closing(_db(request).connect()) as connection:
        aud = connection.execute("SELECT id FROM audiences WHERE tenant_id=? AND id=?", (tenant_id, audience_id)).fetchone()
        if not aud:
            raise HTTPException(404, "Audience not found")
        rows = connection.execute(
            """SELECT c.id,c.email,c.name,c.status,m.added_at
               FROM audience_members m JOIN contacts c ON c.id=m.contact_id AND c.tenant_id=m.tenant_id
               WHERE m.tenant_id=? AND m.audience_id=?
               ORDER BY m.added_at DESC LIMIT 1000""",
            (tenant_id, audience_id),
        ).fetchall()
    return [dict(r) for r in rows]


def _campaign_stats(
    connection: sqlite3.Connection, tenant_id: str, campaign_ids: list[str]
) -> dict[str, dict[str, int]]:
    if not campaign_ids:
        return {}
    placeholders = ",".join("?" for _ in campaign_ids)
    rows = connection.execute(
        f"""SELECT cm.campaign_id,
                   CASE WHEN m.status = 'submitted' THEN COALESCE(p.status, 'accepted_by_mx')
                        ELSE COALESCE(m.status, cm.status) END AS outcome,
                   COUNT(*) AS n
            FROM campaign_messages cm
            LEFT JOIN messages m ON m.id = cm.message_id AND m.tenant_id = cm.tenant_id
            LEFT JOIN postfix_deliveries p ON p.message_id = m.id
            WHERE cm.tenant_id = ? AND cm.campaign_id IN ({placeholders})
            GROUP BY cm.campaign_id, outcome""",
        (tenant_id, *campaign_ids),
    )
    stats: dict[str, dict[str, int]] = {}
    for row in rows:
        stats.setdefault(row["campaign_id"], {})[row["outcome"]] = row["n"]
    return stats


def _campaign_summary(row: sqlite3.Row, stats: dict[str, int]) -> dict[str, object]:
    return {**dict(row), "total_targets": sum(stats.values()), "stats": stats}


@router.get("/campaigns")
def list_campaigns(request: Request, tenant_id: Owner) -> list[dict[str, object]]:
    with closing(_db(request).connect()) as connection:
        rows = connection.execute(
            "SELECT * FROM campaigns WHERE tenant_id=? ORDER BY updated_at DESC, id DESC LIMIT 200",
            (tenant_id,),
        ).fetchall()
        stats = _campaign_stats(connection, tenant_id, [row["id"] for row in rows])
    return [_campaign_summary(row, stats.get(row["id"], {})) for row in rows]


@router.post("/campaigns", status_code=201)
def create_campaign(request: Request, tenant_id: Owner, data: CampaignInput) -> dict[str, object]:
    now = int(time.time())
    campaign_id = str(uuid4())
    with _db(request).transaction() as connection:
        if data.audience_id:
            aud = connection.execute("SELECT id FROM audiences WHERE tenant_id=? AND id=?", (tenant_id, data.audience_id)).fetchone()
            if not aud:
                raise HTTPException(404, "Audience not found")
        if data.template_id:
            tpl = connection.execute("SELECT id FROM templates WHERE tenant_id=? AND id=?", (tenant_id, data.template_id)).fetchone()
            if not tpl:
                raise HTTPException(404, "Template not found")
        connection.execute(
            """INSERT INTO campaigns (id,tenant_id,name,subject,from_email,reply_to,text_body,html_body,status,audience_id,template_id,scheduled_at,started_at,completed_at,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?, 'draft',?,?,NULL,NULL,NULL,?,?)""",
            (campaign_id, tenant_id, data.name, data.subject, data.from_email, data.reply_to, data.text_body, data.html_body, data.audience_id, data.template_id, now, now),
        )
        record_audit(connection, tenant_id, "owner", "campaign.created", "campaign", campaign_id, {"name": data.name}, now)
        row = connection.execute("SELECT * FROM campaigns WHERE tenant_id=? AND id=?", (tenant_id, campaign_id)).fetchone()
    return _campaign_summary(row, {})


def _enqueue_campaign_messages(connection: sqlite3.Connection, tenant_id: str, campaign: sqlite3.Row, now: int) -> None:
    audience_id = campaign["audience_id"]
    if not audience_id:
        return
    rows = connection.execute(
        """SELECT c.id as contact_id, c.email
           FROM audience_members m JOIN contacts c ON c.id=m.contact_id AND c.tenant_id=m.tenant_id
           WHERE m.tenant_id=? AND m.audience_id=? AND c.status='subscribed'""",
        (tenant_id, audience_id),
    ).fetchall()
    connection.executemany(
        """INSERT INTO campaign_messages (id,campaign_id,tenant_id,contact_id,message_id,recipient,status,error,created_at,updated_at)
           VALUES (?,?,?,?,NULL,?,'pending','',?,?)
           ON CONFLICT (campaign_id, recipient) DO NOTHING""",
        ((str(uuid4()), campaign["id"], tenant_id, row["contact_id"], row["email"], now, now) for row in rows),
    )


@router.post("/campaigns/{campaign_id}/send")
def send_campaign(request: Request, tenant_id: Owner, campaign_id: str, data: CampaignSendInput) -> dict[str, object]:
    settings = _settings(request)
    now = int(time.time())
    counts = {"queued": 0, "sandboxed": 0, "failed": 0, "skipped": 0}
    paused_reason = None
    with _db(request).transaction() as connection:
        campaign = connection.execute("SELECT * FROM campaigns WHERE tenant_id=? AND id=?", (tenant_id, campaign_id)).fetchone()
        if not campaign:
            raise HTTPException(404, "Campaign not found")
        if not campaign["audience_id"]:
            raise HTTPException(400, "Campaign has no audience")
        if data.mode == "live":
            _check_live(connection, settings, tenant_id, campaign["from_email"])
            if not campaign["text_body"].strip() or campaign["html_body"] or campaign["reply_to"]:
                raise HTTPException(422, "Live campaigns currently support plain text without a custom Reply-To")
        body = campaign["text_body"] or campaign["html_body"][:500] or "(campaign)"
        _enqueue_campaign_messages(connection, tenant_id, campaign, now)
        connection.execute("UPDATE campaigns SET status='sending', started_at=COALESCE(started_at,?), updated_at=? WHERE tenant_id=? AND id=?",
                           (now, now, tenant_id, campaign_id))
        counts["skipped"] = connection.execute(
            """UPDATE campaign_messages SET status='skipped', error='suppressed', updated_at=?
               WHERE tenant_id=? AND campaign_id=? AND status='pending'
               AND EXISTS (
                   SELECT 1 FROM effective_suppressions s
                   WHERE s.tenant_id=campaign_messages.tenant_id AND s.email=campaign_messages.recipient COLLATE NOCASE
               )""",
            (now, tenant_id, campaign_id),
        ).rowcount
        targets = connection.execute(
            """SELECT id, recipient FROM campaign_messages
               WHERE tenant_id=? AND campaign_id=? AND status='pending'
               ORDER BY created_at ASC, id ASC LIMIT ?""",
            (tenant_id, campaign_id, data.limit),
        ).fetchall()
        for target in targets:
            try:
                message = SendInput(
                    sender=campaign["from_email"], recipient=target["recipient"],
                    subject=campaign["subject"], text=body, mode=data.mode,
                )
            except ValueError:
                raise HTTPException(422, "Campaign message does not meet the send requirements") from None
            try:
                message_id, status = _admit_message(connection, settings, tenant_id, message, now, actor="owner")
            except HTTPException as exc:
                if exc.status_code == 429:
                    paused_reason = str(exc.detail)
                    break
                if exc.status_code not in (403, 409):
                    raise
                status = "skipped" if exc.status_code == 409 else "failed"
                connection.execute(
                    "UPDATE campaign_messages SET status=?, error=?, updated_at=? WHERE id=?",
                    (status, str(exc.detail), now, target["id"]),
                )
            else:
                connection.execute(
                    "UPDATE campaign_messages SET message_id=?, status=?, error='', updated_at=? WHERE id=?",
                    (message_id, status, now, target["id"]),
                )
            counts[status] += 1
        remaining = connection.execute("SELECT COUNT(*) FROM campaign_messages WHERE tenant_id=? AND campaign_id=? AND status='pending'", (tenant_id, campaign_id)).fetchone()[0]
        final_status = 'sent' if remaining == 0 else 'sending'
        connection.execute("UPDATE campaigns SET status=?, completed_at=?, updated_at=? WHERE tenant_id=? AND id=?",
                           (final_status, now if remaining == 0 else None, now, tenant_id, campaign_id))
        result = {"mode": data.mode, **counts, "remaining": remaining, "paused_reason": paused_reason}
        record_audit(connection, tenant_id, "owner", "campaign.batch_processed", "campaign", campaign_id, result, now)
    return {"campaign_id": campaign_id, **result}


@router.get("/campaigns/{campaign_id}")
def get_campaign(request: Request, tenant_id: Owner, campaign_id: str) -> dict[str, object]:
    with closing(_db(request).connect()) as connection:
        row = connection.execute("SELECT * FROM campaigns WHERE tenant_id=? AND id=?", (tenant_id, campaign_id)).fetchone()
        if not row:
            raise HTTPException(404, "Campaign not found")
        stats = _campaign_stats(connection, tenant_id, [campaign_id])
    return _campaign_summary(row, stats.get(campaign_id, {}))


async def validation_error(request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse(
        {"detail": "Invalid request fields or JSON body"}, status_code=422
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    from .dashboard import router as dashboard_router

    settings = settings if settings is not None else Settings.from_env()
    db = Database(settings.db_path)
    db.initialize()

    app = FastAPI(title="PostLineOs", redirect_slashes=False)
    app.state.db = db
    app.state.settings = settings
    app.add_middleware(ApiProtection)
    if settings.trust_loopback_proxy:
        app.add_middleware(ProxyHeadersMiddleware, trusted_hosts="127.0.0.1")
    app.add_exception_handler(RequestValidationError, validation_error)
    app.include_router(router)
    app.include_router(dashboard_router)
    return app
