from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import smtplib
import sqlite3
import ssl
import stat
import subprocess
import sys
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import format_datetime
from pathlib import Path
from time import monotonic, sleep, time
from uuid import uuid4

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from .direct_smtp import (
    DeliveryBlocked,
    DeliveryRejected,
    DirectSMTP,
    _mailbox,
    _public_ip,
)
from .pilot_dns import PilotDNSError, ensure_ptr, provision_dns, verify_mx
from .smtp_submission import _KUMO_CERT, _KUMO_HOST

_CONFIG = Path("/etc/postline-os/postline-os.env")
_SECRET = _CONFIG.with_name("smtp.secret")
_DKIM_KEY = _CONFIG.with_name("dkim.pem")
_ENABLED = Path("/opt/postline-os/sending-enabled")
_STATE = Path("/var/lib/postline-os/submissions.sqlite3")
_MAX_BODY = 16_000
_MONTH = 30 * 24 * 60 * 60
_KEYS = {"POSTLINE_SOURCE_IPV4", "POSTLINE_SENDER", "POSTLINE_RECIPIENT"}


def _read_private(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        meta = os.fstat(handle.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o037:
            raise ValueError(
                "Invalid ownership or permissions on installed configuration"
            )
        data = handle.read(4097)
        if len(data) > 4096:
            raise ValueError("Installed configuration is too large")
        return data.decode("ascii")


def _read_config(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        name, sep, value = line.partition("=")
        if (
            not sep
            or name not in _KEYS
            or name in values
            or not re.fullmatch(r"[!-~]+", value)
        ):
            raise ValueError("Invalid installed configuration line")
        values[name] = value
    return values


@dataclass(frozen=True)
class Settings:
    transport: DirectSMTP
    enabled: bool

    @classmethod
    def load(cls) -> Settings:
        values = _read_config(_read_private(_CONFIG))
        try:
            sender = _mailbox(values["POSTLINE_SENDER"])
            recipient = _mailbox(values["POSTLINE_RECIPIENT"])
            source = values["POSTLINE_SOURCE_IPV4"]
        except (KeyError, ValueError):
            raise ValueError(
                "Invalid installed sender, recipient or source IP"
            ) from None
        if sender == recipient:
            raise ValueError("The installed sender and recipient must differ")
        return cls(
            DirectSMTP(
                f"mta.{sender.rsplit('@', 1)[1]}",
                source,
                sender,
                "postline",
                _DKIM_KEY,
                (recipient,),
                delivery_transport="kumo",
                kumo_smtp_password=_read_private(_SECRET).rstrip("\n"),
            ),
            _ENABLED.is_file(),
        )

    @property
    def recipient(self) -> str:
        return self.transport.recipients[0]


def initialize_state() -> None:
    with closing(sqlite3.connect(_STATE)) as conn, conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS submissions (
                request_key TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
                message_id TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('unknown', 'rejected', 'submitted'))
            );
            CREATE INDEX IF NOT EXISTS submissions_created ON submissions(created_at);
            CREATE TABLE IF NOT EXISTS suppressions (recipient TEXT PRIMARY KEY);
        """)


def _suppressed(conn: sqlite3.Connection, recipient: str) -> bool:
    return (
        conn.execute(
            "SELECT 1 FROM suppressions WHERE recipient = ?", (recipient,)
        ).fetchone()
        is not None
    )


def _attempts(conn: sqlite3.Connection, since: int) -> int:
    return conn.execute(
        "SELECT count(*) FROM submissions WHERE created_at > ?", (since,)
    ).fetchone()[0]


def _validate_submission(request_key: str, subject: str, text: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", request_key):
        raise ValueError(
            "Use 1–64 ASCII letters, digits, underscores or hyphens for the idempotency key"
        )
    if (
        not subject.strip()
        or len(subject) > 200
        or any(not c.isprintable() for c in subject)
    ):
        raise ValueError("Use a printable, nonempty subject of at most 200 characters")
    if not text.strip() or len(text.encode()) > _MAX_BODY or "\0" in text:
        raise ValueError("Use a nonempty UTF-8 plain-text body of at most 16000 bytes")


def _submit(
    conn: sqlite3.Connection,
    settings: Settings,
    request_key: str,
    subject: str,
    text: str,
) -> tuple[str, str, bool]:
    _validate_submission(request_key, subject, text)
    sender, recipient = settings.transport.sender, settings.recipient
    digest = hashlib.sha256(
        json.dumps([sender, recipient, subject, text]).encode()
    ).hexdigest()
    message_id = f"<{uuid4().hex}@{sender.rsplit('@', 1)[1]}>"
    message = EmailMessage()
    message["From"], message["To"] = sender, recipient
    message["Subject"] = subject
    message["Date"] = format_datetime(datetime.now(UTC))
    message["Message-ID"] = message_id
    message.set_content(text, cte="quoted-printable")

    with conn:
        conn.execute("BEGIN IMMEDIATE")
        prior = conn.execute(
            "SELECT fingerprint, message_id, status FROM submissions WHERE request_key = ?",
            (request_key,),
        ).fetchone()
        if prior is not None:
            if prior[0] != digest:
                raise ValueError("Idempotency key already used for a different message")
            return prior[1], prior[2], True
        if not settings.enabled:
            raise DeliveryBlocked("Sending is disabled. No message was submitted")
        if _suppressed(conn, recipient):
            raise DeliveryBlocked("The configured recipient is suppressed")
        now = int(time())
        if _attempts(conn, now - 60) >= 3 or _attempts(conn, now - _MONTH) >= 30:
            raise DeliveryBlocked(
                "Submission limit reached (3 per minute, 30 per rolling 30 days)"
            )
        conn.execute(
            "INSERT INTO submissions VALUES (?, ?, ?, ?, 'unknown')",
            (request_key, digest, message_id, now),
        )

    try:
        settings.transport.send(message, sender=sender, recipient=recipient)
    except (DeliveryBlocked, DeliveryRejected):
        outcome = "rejected"
    except OSError:
        return message_id, "unknown", False
    else:
        outcome = "submitted"
    with conn:
        conn.execute(
            "UPDATE submissions SET status = ? WHERE request_key = ?",
            (outcome, request_key),
        )
    return message_id, outcome, False


def _check_handoff(settings: Settings) -> None:
    transport = settings.transport
    sender, recipient = transport.sender, settings.recipient
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=_KUMO_CERT)

    def expect(code: int, success: bool, step: str) -> None:
        valid = code == 250 if success else 500 <= code < 600
        if not valid:
            raise DeliveryRejected(f"KumoMTA envelope check failed: {step}")

    def outside_allowlist(mailbox: str) -> str:
        local, domain = mailbox.split("@", 1)
        alternate = "unapproved2" if local.lower() == "unapproved" else "unapproved"
        return f"{alternate}@{domain}"

    @contextmanager
    def secure_session() -> Iterator[smtplib.SMTP]:
        with smtplib.SMTP(
            _KUMO_HOST, 2525, local_hostname=transport.ehlo, timeout=4
        ) as client:
            expect(client.ehlo()[0], True, "EHLO")
            if client.has_extn("auth"):
                raise DeliveryRejected(
                    "KumoMTA advertised authentication before STARTTLS"
                )
            client.starttls(context=context)
            expect(client.ehlo()[0], True, "secure EHLO")
            yield client

    with secure_session() as client:
        code, _ = client.mail(sender)
        if code == 250:
            expect(client.rcpt(recipient)[0], False, "unauthenticated recipient")
        else:
            expect(code, False, "unauthenticated sender")
        expect(client.rset()[0], True, "reset")

    with secure_session() as client:
        code, _ = client.auth(
            "PLAIN",
            lambda challenge=None: "\0postline\0" + transport.kumo_smtp_password,
        )
        if code != 235:
            raise DeliveryRejected("KumoMTA did not confirm authentication")
        expect(client.mail(outside_allowlist(sender))[0], False, "wrong sender")
        expect(client.rset()[0], True, "reset")
        expect(client.mail(sender)[0], True, "approved sender")
        expect(client.rcpt(outside_allowlist(recipient))[0], False, "wrong recipient")
        expect(client.rset()[0], True, "reset")
        expect(client.mail(sender)[0], True, "approved sender")
        expect(client.rcpt(recipient)[0], True, "approved recipient")
        expect(client.rset()[0], True, "reset")


def _detect_source_ipv4() -> str:
    try:
        interfaces = json.loads(
            subprocess.check_output(
                [
                    "/usr/sbin/ip",
                    "-j",
                    "-4",
                    "address",
                    "show",
                    "up",
                    "scope",
                    "global",
                ],
                timeout=5,
                stdin=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        if not isinstance(interfaces, list):
            raise TypeError
        candidates = set()
        for interface in interfaces:
            addresses = interface.get("addr_info", [])
            if not isinstance(addresses, list):
                raise TypeError
            for address in addresses:
                if address.get("family") != "inet":
                    continue
                try:
                    candidates.add(_public_ip(address["local"]))
                except ValueError:
                    continue
    except (
        OSError,
        subprocess.SubprocessError,
        AttributeError,
        KeyError,
        TypeError,
        ValueError,
    ):
        raise DeliveryBlocked(
            "Could not inspect the VPS interfaces; set POSTLINE_SOURCE_IPV4 explicitly"
        ) from None
    if len(candidates) != 1:
        raise DeliveryBlocked(
            "Expected exactly one locally assigned public IPv4. Set POSTLINE_SOURCE_IPV4 if more than one is present; NAT-only hosts are not supported."
        )
    return str(candidates.pop())


def _wait_for_dns(check: Callable[[], None]) -> None:
    deadline = monotonic() + 120
    while True:
        try:
            check()
        except (DeliveryBlocked, DeliveryRejected, PilotDNSError):
            if monotonic() >= deadline:
                raise
            sleep(5)
        else:
            return


def _provision_delivery(
    settings: Settings,
    *,
    zone_id: str,
    inbound_mx: str | None,
    cf_token: str,
    hetzner_server_id: str = "",
    hetzner_token: str = "",
    test_recipients: tuple[str, ...] = (),
) -> str:
    if bool(hetzner_server_id) != bool(hetzner_token):
        raise PilotDNSError("Provide both Hetzner Cloud settings or leave both blank")
    transport = settings.transport
    try:
        recipients = tuple(map(_mailbox, test_recipients or (settings.recipient,)))
        names = {recipient.lower() for recipient in recipients}
        if (
            not 1 <= len(recipients) <= 4
            or len(names) != len(recipients)
            or transport.sender.lower() in names
            or settings.recipient not in recipients
        ):
            raise ValueError
    except ValueError:
        raise PilotDNSError(
            "Configure 1 to 4 distinct controlled inboxes, including the live recipient"
        ) from None

    def probe_recipients(*, tcp_only: bool) -> None:
        stage = "TCP 25" if tcp_only else "SMTP STARTTLS"
        for recipient in recipients:
            try:
                replace(transport, recipients=(recipient,)).probe_recipient(
                    recipient, tcp_only=tcp_only
                )
            except (DeliveryBlocked, DeliveryRejected) as error:
                recipient_domain = recipient.rsplit("@", 1)[1]
                raise type(error)(
                    f"Outbound {stage} preflight failed for {recipient_domain}: {error}"
                ) from None

    domain = transport.sender.rsplit("@", 1)[1]
    if not hetzner_server_id:
        ensure_ptr(source_ip=transport.source_ip, ehlo=transport.ehlo)
    probe_recipients(tcp_only=True)

    try:
        private = serialization.load_pem_private_key(
            transport.key_path.read_bytes(), password=None
        )
        if not isinstance(private, RSAPrivateKey) or private.key_size != 2048:
            raise ValueError
    except (OSError, TypeError, UnsupportedAlgorithm, ValueError):
        raise DeliveryBlocked(
            "The installed 2048-bit RSA DKIM key is invalid"
        ) from None
    der = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return_mx = provision_dns(
        zone_id=zone_id,
        sender_domain=domain,
        ehlo=transport.ehlo,
        source_ip=transport.source_ip,
        selector=transport.selector,
        dkim_txt="v=DKIM1; k=rsa; p=" + base64.b64encode(der).decode("ascii"),
        inbound_mx=inbound_mx,
        cf_token=cf_token,
    )
    if hetzner_server_id:
        _wait_for_dns(lambda: transport._verify_forward(transport._resolver()))
        ensure_ptr(
            source_ip=transport.source_ip,
            ehlo=transport.ehlo,
            hetzner_server_id=hetzner_server_id,
            hetzner_token=hetzner_token,
        )

    def verify_sender_dns() -> None:
        transport._sender_key(transport._resolver(), domain)
        verify_mx(
            sender_domain=domain, inbound_mx=return_mx, source_ip=transport.source_ip
        )

    _wait_for_dns(verify_sender_dns)
    probe_recipients(tcp_only=False)
    return return_mx


def _prompt_line(prompt: str, limit: int) -> str:
    print(prompt, end="", flush=True)
    line = sys.stdin.readline(limit + 2)
    if len(line.removesuffix("\n")) > limit:
        raise ValueError(f"Input line exceeds {limit} characters")
    if not line.endswith("\n"):
        raise EOFError
    return line[:-1]


def _compose(settings: Settings, request_key: str) -> tuple[str, str] | None:
    if not sys.stdin.isatty():
        raise ValueError("compose requires a terminal; use send for piped input")
    print(f"From: {settings.transport.sender}\nTo:   {settings.recipient}")
    try:
        subject = _prompt_line("Subject: ", 200)
        print("Enter a plain-text message. End with a line containing only a period.")
        lines: list[str] = []
        remaining = _MAX_BODY
        while (line := _prompt_line("", _MAX_BODY)) != ".":
            remaining -= len(line.encode()) + 1
            if remaining < 0:
                raise ValueError("Message body exceeds 16000 UTF-8 bytes")
            lines.append(line + "\n")
        text = "".join(lines)
        _validate_submission(request_key, subject, text)
        if (
            _prompt_line("Type SEND to submit this message, or Enter to cancel: ", 4)
            != "SEND"
        ):
            return None
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    return subject, text


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="postline-os")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("status", "check-handoff", "suppress", "unsuppress"):
        commands.add_parser(command)
    send = commands.add_parser(
        "send", help="submit one message; read the UTF-8 body from stdin"
    )
    send.add_argument("--subject", required=True)
    send.add_argument("--idempotency-key", required=True)
    compose = commands.add_parser(
        "compose", help="write and confirm one message in your terminal"
    )
    compose.add_argument("--idempotency-key")
    args = parser.parse_args(argv)

    try:
        settings = Settings.load()
        if args.command == "check-handoff":
            _check_handoff(settings)
            print(
                "Verified KumoMTA STARTTLS and authenticated envelope policy; no DATA sent."
            )
            return 0
        with closing(sqlite3.connect(f"{_STATE.as_uri()}?mode=rw", uri=True)) as conn:
            if args.command == "status":
                print(
                    f"Sending: {'enabled' if settings.enabled else 'disabled'}; "
                    f"recipient suppressed: {'yes' if _suppressed(conn, settings.recipient) else 'no'}"
                )
                print(f"Envelope: {settings.transport.sender} -> {settings.recipient}")
                for message_id, when, status in conn.execute(
                    "SELECT message_id, created_at, status FROM submissions ORDER BY created_at DESC LIMIT 10"
                ):
                    print(
                        datetime.fromtimestamp(when, UTC).isoformat(),
                        status,
                        message_id,
                    )
                return 0
            if args.command in ("suppress", "unsuppress"):
                with conn:
                    if args.command == "suppress":
                        conn.execute(
                            "INSERT OR IGNORE INTO suppressions VALUES (?)",
                            (settings.recipient,),
                        )
                    else:
                        conn.execute(
                            "DELETE FROM suppressions WHERE recipient = ?",
                            (settings.recipient,),
                        )
                print("Recipient suppression updated for new submissions.")
                return 0
            request_key = args.idempotency_key
            if args.command == "compose":
                if not settings.enabled:
                    raise DeliveryBlocked(
                        "Sending is disabled. No message was submitted"
                    )
                if _suppressed(conn, settings.recipient):
                    raise DeliveryBlocked("The configured recipient is suppressed")
                if request_key is None:
                    request_key = uuid4().hex
                draft = _compose(settings, request_key)
                if draft is None:
                    print("Cancelled. No message was submitted.")
                    return 0
                if not _ENABLED.is_file():
                    raise DeliveryBlocked(
                        "Sending is disabled. No message was submitted"
                    )
                subject, text = draft
                print(f"Submission key: {request_key}", flush=True)
            else:
                subject = args.subject
                text = sys.stdin.buffer.read(_MAX_BODY + 1).decode("utf-8")
            message_id, status, duplicate = _submit(
                conn, settings, request_key, subject, text
            )
    except (OSError, smtplib.SMTPException, sqlite3.Error, UnicodeError):
        print(
            "postlineOs: local I/O, SMTP, state or UTF-8 error; check status before retrying",
            file=sys.stderr,
        )
        return 1
    except (ValueError, DeliveryBlocked, DeliveryRejected) as error:
        print(f"postlineOs: {error}", file=sys.stderr)
        return 1

    detail = {
        "submitted": "accepted by KumoMTA, not an inbox receipt",
        "rejected": "not accepted; check the sender DNS or local MTA",
        "unknown": "acceptance not confirmed; inspect KumoMTA logs before resubmitting",
    }[status]
    print(
        f"{message_id} {status} ({detail})"
        + ("; existing attempt, no resend" if duplicate else "")
    )
    return 0 if status == "submitted" else 1


if __name__ == "__main__":
    raise SystemExit(main())
