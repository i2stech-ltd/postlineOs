from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from stat import S_ISREG
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from engine.direct_smtp import DirectSMTP

_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_ATOM = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
_LOCAL_PART = re.compile(rf"{_ATOM}(?:\.{_ATOM})*")
DOMAIN_PROOF_PREFIX = "_saas-verification."


def normalize_domain(value: str) -> str:
    domain = value.lower().removesuffix(".")
    labels = domain.split(".")
    if (
        not value.isascii()
        or len(DOMAIN_PROOF_PREFIX) + len(domain) > 253
        or len(labels) < 2
        or labels[-1].isdigit()
        or any(not _DNS_LABEL.fullmatch(label) for label in labels)
    ):
        raise ValueError(
            "Use an exact DNS domain in ASCII (Punycode for international domains)"
        )
    return domain


def normalize_mailbox(value: str) -> str:
    local, _, host = value.rpartition("@")
    if (
        len(value) > 254
        or len(local) > 64
        or not _LOCAL_PART.fullmatch(local)
        or host.endswith(".")
    ):
        raise ValueError("Expected one plain email address")
    return f"{local}@{normalize_domain(host)}"


def _canonical_origin(value: str) -> str:
    if (
        not value
        or any(not "!" <= char <= "~" for char in value)
        or any(char in value for char in "?#\\")
    ):
        raise ValueError("Invalid public origin")
    url = urlsplit(value)
    host = url.hostname
    if (
        url.scheme not in {"http", "https"}
        or not host
        or url.path not in {"", "/"}
        or "@" in url.netloc
        or url.netloc.endswith(":")
    ):
        raise ValueError(
            "Public origin must be an HTTP(S) origin without credentials or a path"
        )
    if "[" in url.netloc and not re.fullmatch(
        r"\[[0-9A-Fa-f:.]+\](?::[0-9]+)?", url.netloc
    ):
        raise ValueError("Invalid public origin host")
    port = url.port
    if port == 0:
        raise ValueError("Invalid public origin port")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or any(
            not _DNS_LABEL.fullmatch(label) for label in host.split(".")
        ):
            raise ValueError("Invalid public origin host") from None
        if "[" in url.netloc or host.split(".")[-1].isdigit():
            raise ValueError("Invalid public origin host") from None
        loopback = host == "localhost"
    else:
        if "%" in host:
            raise ValueError("Invalid public origin host")
        loopback = address.is_loopback
        host = f"[{address}]" if address.version == 6 else str(address)
    if not loopback and url.scheme != "https":
        raise ValueError("Non-loopback public origins require HTTPS")
    default_port = 443 if url.scheme == "https" else 80
    suffix = f":{port}" if port is not None and port != default_port else ""
    return f"{url.scheme}://{host}{suffix}"


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    if value.lower() in {"1", "true", "yes"}:
        return True
    if value.lower() in {"0", "false", "no"}:
        return False
    raise ValueError(f"{name} must be true or false")


@dataclass(frozen=True, slots=True)
class Settings:
    public_origin: str = "http://127.0.0.1:8000"
    db_path: str | Path = Path("data/saas.sqlite3")
    stripe_secret_key: str = field(default="", repr=False)
    stripe_webhook_secret: str = field(default="", repr=False)
    stripe_price_id: str = ""
    live_sending: bool = False
    live_domains: tuple[str, ...] = ()
    direct_ehlo: str = ""
    direct_source_ip: str = ""
    direct_sender: str = ""
    direct_dkim_selector: str = ""
    direct_dkim_key_file: str | Path = field(default="", repr=False)
    direct_recipients: tuple[str, ...] = ()
    sandbox_monthly_limit: int = 1000
    live_monthly_limit: int = 10000
    send_rate_limit: int = 60
    delivery_transport: str = "direct"
    ai_provider: str = "local"
    ai_base_url: str = "https://api.openai.com/v1"
    ai_api_key: str = field(default="", repr=False)
    ai_model: str = "gpt-4o-mini"
    ai_daily_limit: int = 50

    def __post_init__(self) -> None:
        if self.delivery_transport not in ("direct", "postfix"):
            raise ValueError("SAAS_DELIVERY_TRANSPORT must be direct or postfix")
        if self.ai_provider not in ("local", "http"):
            raise ValueError("SAAS_AI_PROVIDER must be local or http")
        if self.ai_daily_limit < 0:
            raise ValueError("SAAS_AI_DAILY_LIMIT must be non-negative")
        if self.ai_provider == "http":
            if not self.ai_api_key or not self.ai_model:
                raise ValueError("SAAS_AI_API_KEY and SAAS_AI_MODEL are required for HTTP AI")
            if not self.ai_base_url.startswith("https://") or any(
                char in self.ai_base_url for char in "?#@"
            ):
                raise ValueError("SAAS_AI_BASE_URL must be an HTTPS URL without credentials")
        object.__setattr__(self, "public_origin", _canonical_origin(self.public_origin))
        if (
            min(
                self.sandbox_monthly_limit,
                self.live_monthly_limit,
                self.send_rate_limit,
            )
            < 0
        ):
            raise ValueError("Send limits must be non-negative")
        domains = tuple(
            dict.fromkeys(normalize_domain(domain) for domain in self.live_domains)
        )
        object.__setattr__(self, "live_domains", domains)

    @property
    def direct_pilot(self) -> DirectSMTP | None:
        return self.live_pilot if self.delivery_transport == "direct" else None

    @property
    def live_pilot(self) -> DirectSMTP | None:
        if (
            not self.live_sending
            or not self.direct_dkim_key_file
            or not 1 <= len(self.direct_recipients) <= 10
            or str(self.direct_dkim_key_file).startswith(("\\\\", "//"))
        ):
            return None
        try:
            sender = normalize_mailbox(self.direct_sender)
            if sender.rpartition("@")[2] not in self.live_domains:
                return None
            recipients = tuple(map(normalize_mailbox, self.direct_recipients))
            key_path = Path(self.direct_dkim_key_file)
            info = key_path.stat()
            if not S_ISREG(info.st_mode) or info.st_size == 0:
                return None
            from engine.direct_smtp import DeliveryBlocked, DirectSMTP
        except (ImportError, OSError, ValueError):
            return None
        try:
            return DirectSMTP(
                ehlo=self.direct_ehlo,
                source_ip=self.direct_source_ip,
                sender=sender,
                selector=self.direct_dkim_selector,
                key_path=key_path,
                recipients=recipients,
                delivery_transport=self.delivery_transport,
            )
        except DeliveryBlocked:
            return None

    @classmethod
    def from_env(cls) -> Settings:
        env = os.environ
        recipients = env.get("SAAS_DIRECT_RECIPIENTS", "")
        return cls(
            public_origin=env.get("SAAS_PUBLIC_ORIGIN", "http://127.0.0.1:8000"),
            db_path=Path(env.get("SAAS_DB_PATH", "data/saas.sqlite3")),
            stripe_secret_key=env.get("STRIPE_SECRET_KEY", ""),
            stripe_webhook_secret=env.get("STRIPE_WEBHOOK_SECRET", ""),
            stripe_price_id=env.get("STRIPE_PRICE_ID", ""),
            live_sending=_env_bool("SAAS_LIVE_SENDING"),
            live_domains=tuple(
                part.strip()
                for part in env.get("SAAS_LIVE_DOMAINS", "").split(",")
                if part.strip()
            ),
            direct_ehlo=env.get("SAAS_DIRECT_EHLO", ""),
            direct_source_ip=env.get("SAAS_DIRECT_SOURCE_IP", ""),
            direct_sender=env.get("SAAS_DIRECT_SENDER", ""),
            direct_dkim_selector=env.get("SAAS_DIRECT_DKIM_SELECTOR", ""),
            direct_dkim_key_file=env.get("SAAS_DIRECT_DKIM_KEY_FILE", ""),
            direct_recipients=tuple(part.strip() for part in recipients.split(","))
            if recipients
            else (),
            sandbox_monthly_limit=int(env.get("SAAS_SANDBOX_MONTHLY_LIMIT", "1000")),
            live_monthly_limit=int(env.get("SAAS_LIVE_MONTHLY_LIMIT", "10000")),
            send_rate_limit=int(env.get("SAAS_SEND_RATE_LIMIT", "60")),
            delivery_transport=env.get("SAAS_DELIVERY_TRANSPORT", "direct"),
            ai_provider=env.get("SAAS_AI_PROVIDER", "local"),
            ai_base_url=env.get("SAAS_AI_BASE_URL", "https://api.openai.com/v1"),
            ai_api_key=env.get("SAAS_AI_API_KEY", ""),
            ai_model=env.get("SAAS_AI_MODEL", "gpt-4o-mini"),
            ai_daily_limit=int(env.get("SAAS_AI_DAILY_LIMIT", "50")),
        )
