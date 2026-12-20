from __future__ import annotations

import base64
import logging
import re
import ssl
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from email import policy
from email.errors import MessageError
from email.headerregistry import BaseHeader
from email.message import EmailMessage
from email.parser import BytesParser
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import cast

import dkim
import dns.exception
import dns.name
import dns.rdata
import dns.resolver
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from dns.rdtypes.ANY.MX import MX
from dns.rdtypes.ANY.PTR import PTR
from dns.rdtypes.ANY.TXT import TXT
from dns.rdtypes.IN.A import A

from .smtp_submission import (
    SMTP_TIMEOUT,
    DeliveryRejected,
    smtp_connection,
    submit_postfix,
)

__all__ = ["DeliveryBlocked", "DeliveryRejected", "DirectSMTP", "probe_smtp"]

_DNS_TIMEOUT = 3.0
_MAX_KEY_BYTES = 16_384
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII | re.IGNORECASE)
_ATOM = r"[a-zA-Z0-9!#$%&'*+\-/=?^_`{|}~]+"
_LOCAL = re.compile(rf"{_ATOM}(?:\.{_ATOM})*")
_SPECIAL_NETWORKS = tuple(
    IPv4Network(network)
    for network in (
        "192.0.0.0/24",
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.88.99.0/24",
        "192.175.48.0/24",
    )
)
_SPF_RECORD = re.compile(rb"v=spf1(?:[ \t\r\n]|$)", re.IGNORECASE)
_DMARC = re.compile(
    rb"v *= *DMARC1 *; *p *= *(?:none|quarantine|reject)"
    rb"(?: *; *adkim *= *s *; *aspf *= *s)? *(?:; *)?"
)
_KEY_TAG = re.compile(rb"([a-z]) *= *([a-zA-Z0-9+/=*]+)")
_HEADERS = (
    "from",
    "to",
    "subject",
    "date",
    "message-id",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
)
_WIRE_POLICY = policy.SMTP.clone(cte_type="7bit", raise_on_defect=True)
_DKIM_LOG = logging.getLogger(__name__ + ".signer")
_DKIM_LOG.disabled = True
_DKIM_LOG.propagate = False


class DeliveryBlocked(Exception):
    pass


def _hostname(value: object) -> str:
    if isinstance(value, str) and 0 < len(value) <= 254:
        name = value.removesuffix(".")
        labels = name.split(".")
        if (
            len(name) <= 253
            and len(labels) > 1
            and not labels[-1].isdigit()
            and all(_LABEL.fullmatch(label) for label in labels)
        ):
            return name.lower()
    raise ValueError


def _mailbox(value: object) -> str:
    if isinstance(value, str) and 0 < len(value) <= 254:
        local, sep, domain = value.rpartition("@")
        if (
            sep
            and len(local) <= 64
            and _LOCAL.fullmatch(local)
            and not domain.endswith(".")
        ):
            return f"{local}@{_hostname(domain)}"
    raise ValueError


def _public_ip(value: str) -> IPv4Address:
    address = IPv4Address(value)
    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or any(address in network for network in _SPECIAL_NETWORKS)
    ):
        raise ValueError
    return address


def _records(
    resolver: dns.resolver.Resolver,
    owner: str,
    kind: str,
    failure: DeliveryBlocked | DeliveryRejected,
) -> Sequence[dns.rdata.Rdata]:
    name = dns.name.from_text(owner)
    try:
        answer = resolver.resolve(name, kind, lifetime=_DNS_TIMEOUT, search=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        raise failure from None
    except (dns.exception.DNSException, OSError):
        raise DeliveryRejected("DNS lookup failed") from None
    if answer.canonical_name != name or not answer.rrset:
        raise failure
    return list(answer.rrset)


def _txt(records: Sequence[dns.rdata.Rdata]) -> list[bytes]:
    return [b"".join(cast(TXT, record).strings) for record in records]


def _key_tags(record: bytes) -> bytes:
    tags: dict[bytes, bytes] = {}
    for field_value in record.strip(b" ").removesuffix(b";").split(b";"):
        match = _KEY_TAG.fullmatch(field_value.strip(b" "))
        if match is None or match[1] in tags:
            raise ValueError
        tags[match[1]] = match[2]
    if (
        (b"v" in tags and (next(iter(tags)) != b"v" or tags[b"v"] != b"DKIM1"))
        or tags.get(b"k", b"rsa") != b"rsa"
        or tags.get(b"h", b"sha256") != b"sha256"
        or tags.get(b"s", b"*") not in (b"*", b"email")
        or tags.get(b"t", b"s") != b"s"
        or tags.keys() - {b"v", b"k", b"h", b"s", b"t", b"p"}
        or b"p" not in tags
    ):
        raise ValueError
    return base64.b64decode(tags[b"p"], validate=True)


def _validated_key(key_path: Path, records: list[bytes]) -> bytes:
    if len(records) != 1:
        raise DeliveryBlocked("Sender DKIM record must be unique")
    try:
        if not key_path.is_file():
            raise ValueError
        with key_path.open("rb") as key_file:
            pem = key_file.read(_MAX_KEY_BYTES + 1)
        if len(pem) > _MAX_KEY_BYTES:
            raise ValueError
        private = serialization.load_pem_private_key(pem, password=None)
        der = _key_tags(records[0])
        public = serialization.load_der_public_key(der)
        if (
            not isinstance(private, RSAPrivateKey)
            or private.key_size != 2048
            or not isinstance(public, RSAPublicKey)
            or public.public_numbers() != private.public_key().public_numbers()
            or der
            not in (
                public.public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                ),
                public.public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.PKCS1
                ),
            )
        ):
            raise ValueError
        return private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm):
        raise DeliveryBlocked(
            "Sender DKIM key is invalid or does not match DNS"
        ) from None


def _message_bytes(message: EmailMessage, sender: str, recipient: str) -> bytes:
    try:
        if not isinstance(message, EmailMessage):
            raise TypeError
        wire = message.as_bytes(policy=_WIRE_POLICY)
        if not wire.endswith(b"\r\n"):
            wire += b"\r\n"
        if not wire.isascii() or re.search(rb"\x00|(?<!\r)\n|\r(?!\n)", wire):
            raise ValueError
        if any(len(line) > 998 for line in wire.split(b"\r\n")):
            raise ValueError
        headers = BytesParser(policy=_WIRE_POLICY).parsebytes(wire, headersonly=True)
        names = [name.lower() for name, _ in headers.items()]
        if len(names) != len(set(names)) or set(names) - set(_HEADERS):
            raise ValueError
        if any(cast(BaseHeader, header).defects for header in headers.values()):
            raise ValueError
        for name, expected in (("From", sender), ("To", recipient)):
            header = headers[name]
            if (
                header is None
                or len(header.groups) != 1
                or header.groups[0].display_name is not None
                or len(header.addresses) != 1
                or header.addresses[0].display_name
                or _mailbox(header.addresses[0].addr_spec) != expected
            ):
                raise ValueError
        return wire
    except (ValueError, TypeError, MessageError, OSError):
        raise DeliveryBlocked(
            "Message headers or encoding are not allowed by the pilot"
        ) from None


def _route(resolver: dns.resolver.Resolver, domain: str) -> tuple[str, str]:
    failure = DeliveryRejected("Recipient has no eligible IPv4 MX route")
    try:
        exchanges = cast(Sequence[MX], _records(resolver, domain + ".", "MX", failure))
        _, mx = min(
            (record.preference, _hostname(record.exchange.to_text()))
            for record in exchanges
        )
        records = cast(Sequence[A], _records(resolver, mx + ".", "A", failure))
        return mx, str(min(_public_ip(record.address) for record in records))
    except ValueError:
        raise failure from None


def _deliver(
    mx: str,
    target: str,
    source: str,
    ehlo: str,
    *,
    envelope: tuple[str, str, bytes] | None = None,
    progress: Callable[[str], None] | None = None,
) -> None:
    def mark(stage: str) -> None:
        if progress is not None:
            progress(stage)

    mark("local_tls")
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_default_certs()
    except (OSError, ValueError):
        raise DeliveryBlocked("Local TLS trust configuration is unavailable") from None

    mark("socket")
    with smtp_connection() as client:
        mark("source_bind")
        client.sock.bind((source, 0))
        mark("tcp_connect")
        client.sock.connect((target, 25))
        mark("greeting_ehlo")
        greeting = b"EHLO " + ehlo.encode("ascii")
        extensions = client.greet(greeting)
        mark("starttls_capability")
        if not any(line.upper() == b"STARTTLS" for line in extensions[1:]):
            raise DeliveryRejected("SMTP peer does not offer STARTTLS")
        mark("starttls_command")
        client.command(b"STARTTLS", 220, "SMTP STARTTLS rejected")
        mark("tls_handshake")
        client.sock.settimeout(SMTP_TIMEOUT)
        try:
            client.sock = context.wrap_socket(client.sock, server_hostname=mx)
        except ssl.SSLCertVerificationError:
            mark("tls_certificate")
            raise
        mark("secure_ehlo")
        client.command(greeting, 250, "SMTP secure EHLO rejected")
        if envelope is not None:
            client.transfer(*envelope)


@dataclass(frozen=True)
class DirectSMTP:
    ehlo: str = field(repr=False)
    source_ip: str = field(repr=False)
    sender: str = field(repr=False)
    selector: str = field(repr=False)
    key_path: Path = field(repr=False)
    recipients: tuple[str, ...] = field(repr=False)
    delivery_transport: str = field(default="direct", repr=False)

    def __post_init__(self) -> None:
        try:
            if (
                self.delivery_transport not in ("direct", "postfix")
                or not isinstance(self.source_ip, str)
                or not isinstance(self.selector, str)
                or not _LABEL.fullmatch(self.selector)
                or not isinstance(self.key_path, Path)
                or not isinstance(self.recipients, tuple)
                or not 1 <= len(self.recipients) <= 10
            ):
                raise ValueError
            source = _public_ip(self.source_ip)
            ehlo = _hostname(self.ehlo)
            sender = _mailbox(self.sender)
            selector = self.selector.lower()
            domain = sender.rsplit("@", 1)[1]
            if len(f"{selector}._domainkey.{domain}") > 253:
                raise ValueError
            recipients = tuple(_mailbox(recipient) for recipient in self.recipients)
            if len(set(recipients)) != len(recipients):
                raise ValueError
        except ValueError:
            raise DeliveryBlocked("Invalid direct SMTP pilot configuration") from None
        object.__setattr__(self, "ehlo", ehlo)
        object.__setattr__(self, "sender", sender)
        object.__setattr__(self, "selector", selector)
        object.__setattr__(self, "recipients", recipients)
        object.__setattr__(self, "source_ip", str(source))

    def _envelope(self, sender: str, recipient: str) -> tuple[str, str]:
        try:
            sender, recipient = _mailbox(sender), _mailbox(recipient)
            if sender != self.sender or recipient not in self.recipients:
                raise ValueError
        except ValueError:
            raise DeliveryBlocked(
                "Envelope is outside the direct SMTP pilot allowlist"
            ) from None
        return sender, recipient

    @staticmethod
    def _resolver() -> dns.resolver.Resolver:
        try:
            return dns.resolver.Resolver()
        except (dns.exception.DNSException, OSError):
            raise DeliveryRejected("DNS resolver is unavailable") from None

    def _recipient_route(
        self, resolver: dns.resolver.Resolver, recipient: str
    ) -> tuple[str, str]:
        mx, target = _route(resolver, recipient.rsplit("@", 1)[1])
        if target == self.source_ip:
            raise DeliveryBlocked(
                "The controlled inbox MX must not be this sending VPS"
            )
        return mx, target

    def probe_recipient(
        self, recipient: str, *, tcp_only: bool = False
    ) -> tuple[str, str]:
        _, recipient = self._envelope(self.sender, recipient)
        mx, target = self._recipient_route(self._resolver(), recipient)
        if tcp_only:
            with smtp_connection() as client:
                client.sock.bind((self.source_ip, 0))
                client.sock.connect((target, 25))
        else:
            _deliver(mx, target, self.source_ip, self.ehlo)
        return mx, target

    def signed_message(
        self, message: EmailMessage, *, sender: str, recipient: str
    ) -> bytes:
        sender, recipient = self._envelope(sender, recipient)
        return self._sign(_message_bytes(message, sender, recipient), self._resolver())

    def _sign(self, wire: bytes, resolver: dns.resolver.Resolver) -> bytes:
        domain = self.sender.rsplit("@", 1)[1]
        key = self._sender_key(resolver, domain)
        try:
            signature = dkim.sign(
                wire,
                self.selector.encode("ascii"),
                domain.encode("ascii"),
                key,
                canonicalize=(b"relaxed", b"relaxed"),
                include_headers=[name.encode("ascii") for name in _HEADERS],
                logger=_DKIM_LOG,
            )
        except (dkim.DKIMException, ValueError, OSError):
            raise DeliveryBlocked("Could not sign the pilot message") from None
        return signature + wire

    def send(self, message: EmailMessage, *, sender: str, recipient: str) -> str | None:
        sender, recipient = self._envelope(sender, recipient)
        wire = _message_bytes(message, sender, recipient)
        resolver = self._resolver()
        signed = self._sign(wire, resolver)
        payload = re.sub(rb"(?m)^\.", b"..", signed) + b".\r\n"
        if self.delivery_transport == "postfix":
            return submit_postfix(payload, ehlo=self.ehlo, sender=sender, recipient=recipient)
        mx, ip = self._recipient_route(resolver, recipient)
        _deliver(mx, ip, self.source_ip, self.ehlo, envelope=(sender, recipient, payload))
        return None

    def _sender_key(self, resolver: dns.resolver.Resolver, domain: str) -> bytes:
        ptr_error = DeliveryBlocked("Source PTR must match the configured EHLO")
        reverse = IPv4Address(self.source_ip).reverse_pointer + "."
        ptr = cast(Sequence[PTR], _records(resolver, reverse, "PTR", ptr_error))
        if len(ptr) != 1 or ptr[0].target.to_text().lower() != self.ehlo + ".":
            raise ptr_error
        a_error = DeliveryBlocked(
            "EHLO must resolve to the configured source IPv4 address"
        )
        forward = cast(Sequence[A], _records(resolver, self.ehlo + ".", "A", a_error))
        if len(forward) != 1 or forward[0].address != self.source_ip:
            raise a_error

        spf_error = DeliveryBlocked("Sender SPF does not meet the pilot policy")
        spf = [
            record
            for record in _txt(_records(resolver, domain + ".", "TXT", spf_error))
            if _SPF_RECORD.match(record.lstrip())
        ]
        ip = re.escape(self.source_ip.encode("ascii"))
        if len(spf) != 1 or not re.fullmatch(
            rb"v=spf1 +ip4:" + ip + rb"(?:/32)? +-all", spf[0], re.IGNORECASE
        ):
            raise spf_error
        dmarc_error = DeliveryBlocked("Sender DMARC does not meet the pilot policy")
        dmarc = _txt(_records(resolver, f"_dmarc.{domain}.", "TXT", dmarc_error))
        if len(dmarc) != 1 or not _DMARC.fullmatch(dmarc[0]):
            raise dmarc_error
        dkim_error = DeliveryBlocked("Sender DKIM record is unavailable")
        records = _txt(
            _records(
                resolver, f"{self.selector}._domainkey.{domain}.", "TXT", dkim_error
            )
        )
        return _validated_key(self.key_path, records)


@dataclass(frozen=True)
class SMTPProbeResult:
    domain: str
    stage: str
    mx: str | None = None
    target: str | None = None
    error: str | None = None
    smtp_code: int | None = None


def probe_smtp(domain: str, *, source_ip: str, ehlo: str) -> SMTPProbeResult:
    try:
        domain = _hostname(domain)
        source_ip = str(_public_ip(source_ip))
        ehlo = _hostname(ehlo)
    except ValueError:
        raise ValueError("Use DNS hostnames and a static public source IPv4") from None

    stage = "dns"
    mx = target = None

    def mark(value: str) -> None:
        nonlocal stage
        stage = value

    try:
        mx, target = _route(DirectSMTP._resolver(), domain)
        if target == source_ip:
            raise DeliveryBlocked("The destination MX must not be this sending VPS")
        _deliver(mx, target, source_ip, ehlo, progress=mark)
    except (DeliveryBlocked, DeliveryRejected) as error:
        detail = str(error)
        if stage == "tls_certificate":
            detail = "The peer certificate could not be verified for the selected MX hostname"
        code = error.smtp_code if isinstance(error, DeliveryRejected) else None
        return SMTPProbeResult(domain, stage, mx, target, detail, code)
    return SMTPProbeResult(domain, "verified", mx, target)
