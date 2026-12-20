from __future__ import annotations

import re
import smtplib
import socket
import ssl
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from email.message import EmailMessage
from time import monotonic

_RELAY_TIMEOUT = 15
SMTP_TIMEOUT = 10.0
_REPLY = re.compile(rb"([2-5][0-9]{2})(?:([ -])([\t\x20-\x7e]*))?")
POSTFIX_LONG_QUEUE_ID = r"[0-9B-DF-HJ-NP-TV-Zb-df-hj-np-tv-z]{10,20}z[0-9B-DF-HJ-NP-TV-Zb-df-hj-np-tv-y]{1,13}"
_POSTFIX_QUEUED = re.compile(f"2\\.0\\.0 Ok: queued as ({POSTFIX_LONG_QUEUE_ID})".encode("ascii"))


class DeliveryRejected(Exception):
    def __init__(self, message: str, *, smtp_code: int | None = None) -> None:
        super().__init__(message)
        self.smtp_code = smtp_code


class _SMTPProtocolError(Exception):
    pass


class _SMTPConnection:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.buffer = b""
        self.data_started = False

    def send(self, data: bytes) -> None:
        self.sock.settimeout(SMTP_TIMEOUT)
        self.sock.sendall(data)

    def reply(self) -> tuple[int, list[bytes]]:
        deadline = monotonic() + SMTP_TIMEOUT
        code = None
        lines: list[bytes] = []
        while len(lines) < 64:
            line, sep, remainder = self.buffer.partition(b"\r\n")
            if len(line) > (510 if sep else 511):
                raise _SMTPProtocolError
            if not sep:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise TimeoutError
                self.sock.settimeout(remaining)
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise _SMTPProtocolError
                self.buffer += chunk
                continue
            self.buffer = remainder
            match = _REPLY.fullmatch(line)
            if match is None:
                raise _SMTPProtocolError
            next_code = int(match[1])
            if code is not None and code != next_code:
                raise _SMTPProtocolError
            code = next_code
            lines.append(match[3] or b"")
            if match[2] != b"-":
                if self.buffer:
                    raise _SMTPProtocolError
                return code, lines
        raise _SMTPProtocolError

    def command(self, line: bytes, expected: int, failure: str) -> list[bytes]:
        self.send(line + b"\r\n")
        code, lines = self.reply()
        if code != expected:
            raise DeliveryRejected(failure, smtp_code=code)
        return lines

    def greet(self, greeting: bytes) -> list[bytes]:
        code, _ = self.reply()
        if code != 220:
            raise DeliveryRejected("SMTP greeting rejected", smtp_code=code)
        return self.command(greeting, 250, "SMTP EHLO rejected")

    def transfer(self, sender: str, recipient: str, data: bytes) -> list[bytes]:
        self.command(
            f"MAIL FROM:<{sender}>".encode("ascii"), 250, "SMTP sender rejected"
        )
        self.command(
            f"RCPT TO:<{recipient}>".encode("ascii"), 250, "SMTP recipient rejected"
        )
        self.command(b"DATA", 354, "SMTP DATA command rejected")
        self.sock.settimeout(SMTP_TIMEOUT)
        self.data_started = True
        self.sock.sendall(data)
        code, lines = self.reply()
        if code // 100 in (4, 5):
            raise DeliveryRejected("SMTP message rejected", smtp_code=code)
        if code != 250:
            raise _SMTPProtocolError
        return lines


@contextmanager
def smtp_connection() -> Iterator[_SMTPConnection]:
    client = None
    try:
        client = _SMTPConnection(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        client.sock.settimeout(SMTP_TIMEOUT)
        yield client
    except (OSError, _SMTPProtocolError):
        if client is not None and client.data_started:
            raise OSError("SMTP acceptance is unknown after DATA") from None
        raise DeliveryRejected(
            "SMTP connection or protocol failed before message transfer"
        ) from None
    finally:
        if client is not None:
            with suppress(OSError):
                client.sock.close()


def submit_postfix(data: bytes, *, ehlo: str, sender: str, recipient: str) -> str | None:
    with smtp_connection() as client:
        client.sock.connect(("127.0.0.1", 25))
        client.greet(b"EHLO " + ehlo.encode("ascii"))
        lines = client.transfer(sender, recipient, data)
    match = _POSTFIX_QUEUED.fullmatch(lines[0]) if len(lines) == 1 else None
    return match[1].decode("ascii") if match else None


def _submit_one(
    client: smtplib.SMTP, message: EmailMessage, *, sender: str, recipient: str
) -> None:
    refused = client.send_message(message, from_addr=sender, to_addrs=[recipient])
    if refused:
        raise smtplib.SMTPRecipientsRefused(refused)


def submit_local(
    message: EmailMessage, *, host: str, port: int, sender: str, recipient: str
) -> None:
    with smtplib.SMTP(host, port, timeout=30) as client:
        _submit_one(client, message, sender=sender, recipient=recipient)


@dataclass(frozen=True)
class AuthenticatedRelay:
    host: str
    port: int
    username: str = field(repr=False)
    password: str = field(repr=False)
    mode: str

    def send(self, message: EmailMessage, *, sender: str, recipient: str) -> None:
        if self.mode not in {"starttls", "ssl"}:
            raise ValueError("Unsupported SMTP relay mode")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs()
        client: smtplib.SMTP
        if self.mode == "ssl":
            client = smtplib.SMTP_SSL(
                self.host, self.port, timeout=_RELAY_TIMEOUT, context=context
            )
        else:
            client = smtplib.SMTP(self.host, self.port, timeout=_RELAY_TIMEOUT)
        try:
            if self.mode == "starttls":
                client.starttls(context=context)
            client.login(self.username, self.password)
            _submit_one(client, message, sender=sender, recipient=recipient)
        finally:
            with suppress(OSError):
                client.close()
