from __future__ import annotations

import imaplib
import re
import socket
import ssl
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from email.headerregistry import AddressHeader, HeaderRegistry
from time import monotonic, sleep
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from _typeshed import ReadableBuffer

__all__ = ["PilotReceiptError", "check_mailbox", "check_receipt", "wait_for_receipt"]

_MAX_HEADERS = 32 * 1024
_MAX_LINE = 8 * 1024
_MAX_RESPONSE = 256 * 1024
_SOCKET_SECONDS = 10
_POLL_SECONDS = 2
_MAX_WAIT_SECONDS = 300
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_ATOM = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
_DOT_ATOM = re.compile(rf"{_ATOM}(?:\.{_ATOM})*")
_FIELD_NAME = re.compile(rb"[!-9;-~]+")
_CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
_HEADERS = (b"message-id", b"from", b"to", b"authentication-results")
_ADDRESS_HEADERS = HeaderRegistry()
_AUTH_QUOTED = r'"(?:\\[\t -~]|[^\x00-\x08\x0a-\x1f\x7f"\\])*"'
_AUTH_TOKEN = re.compile(rf'[;=]|{_AUTH_QUOTED}|[^\s();="]+')
_AUTH_VALUE_TOKEN = re.compile(rf';|{_AUTH_QUOTED}|[^\s();"]+')
_METHOD = re.compile(r"[a-z][a-z0-9_-]*(?:/[1-9][0-9]*)?")
_RESULT = re.compile(r"[a-z][a-z0-9_-]*")
_PROPERTY = re.compile(r"reason|[a-z][a-z0-9_-]*\.[a-z][a-z0-9_-]*")
_REQUIRED_METHODS = {"dmarc", "spf", "dkim"}
_FETCH_SECTION = "HEADER.FIELDS (MESSAGE-ID FROM TO AUTHENTICATION-RESULTS)"
_FETCH_QUERY = f"(UID BODY.PEEK[{_FETCH_SECTION}])"
_UID = rb"[1-9][0-9]{0,9}"
_FETCH_PREFIX = re.compile(
    rb"[1-9][0-9]{0,9} \((?:UID ("
    + _UID
    + rb") )?BODY\["
    + re.escape(_FETCH_SECTION.encode("ascii"))
    + rb"\] \{([0-9]{1,5})\}",
    re.ASCII | re.IGNORECASE,
)
_FETCH_SUFFIX = re.compile(rb"(?: UID (" + _UID + rb"))?\)", re.ASCII | re.IGNORECASE)


class PilotReceiptError(RuntimeError):
    pass


def _valid_name(value: str) -> bool:
    return (
        0 < len(value) <= 253
        and value.isascii()
        and all(_LABEL.fullmatch(label) for label in value.lower().split("."))
    )


def _mailbox(value: str) -> str | None:
    local, _, domain = value.rpartition("@")
    if (
        len(value) > 254
        or len(local) > 64
        or not _DOT_ATOM.fullmatch(local)
        or not _valid_name(domain)
    ):
        return None
    return f"{local}@{domain.lower()}"


@dataclass(frozen=True, slots=True)
class _Expected:
    message_id: str
    sender: str
    recipient: str
    domain: str
    selector: str
    authserv_id: str


def _expected(
    message_id: str, sender: str, recipient: str, selector: str, authserv_id: str
) -> _Expected:
    if not all(
        type(value) is str
        for value in (message_id, sender, recipient, selector, authserv_id)
    ):
        raise PilotReceiptError("Invalid pilot receipt settings")
    ident, _, ident_domain = message_id[1:-1].rpartition("@")
    sender_box, recipient_box = _mailbox(sender), _mailbox(recipient)
    if (
        len(message_id) > 254
        or not message_id.startswith("<")
        or not message_id.endswith(">")
        or not _DOT_ATOM.fullmatch(ident)
        or not _valid_name(ident_domain)
        or sender_box is None
        or recipient_box is None
        or not _valid_name(selector)
        or not _valid_name(authserv_id)
    ):
        raise PilotReceiptError("Invalid pilot receipt settings")
    return _Expected(
        message_id,
        sender_box,
        recipient_box,
        sender_box.rpartition("@")[2],
        selector.lower(),
        authserv_id.lower(),
    )


def _received_fields(raw_headers: bytes) -> dict[bytes, list[str]]:
    if type(raw_headers) is not bytes or not 0 < len(raw_headers) <= _MAX_HEADERS:
        raise PilotReceiptError("Invalid pilot receipt header block")
    fields: dict[bytes, list[str]] = {name: [] for name in _HEADERS}
    unfolded = raw_headers.replace(b"\r\n", b"\n").removesuffix(b"\n")
    name = b""
    for line in unfolded.removesuffix(b"\n").split(b"\n"):
        if not line or len(line) > _MAX_LINE or _CONTROL.search(line):
            raise PilotReceiptError("Invalid pilot receipt header block")
        if line.startswith((b" ", b"\t")):
            if not name:
                raise PilotReceiptError("Invalid pilot receipt header block")
            if name in fields:
                fields[name][-1] += " " + line.lstrip().decode(
                    "utf-8", "surrogateescape"
                )
        else:
            name, _, value = line.partition(b":")
            if not _ or not _FIELD_NAME.fullmatch(name):
                raise PilotReceiptError("Invalid pilot receipt header block")
            name = name.lower()
            if name in fields:
                fields[name].append(value.decode("utf-8", "surrogateescape"))
    return fields


def _matches_address(values: list[str], name: str, expected: str) -> bool:
    if len(values) != 1:
        return False
    try:
        header = _ADDRESS_HEADERS(name, values[0])
        return (
            isinstance(header, AddressHeader)
            and not header.defects
            and len(header.groups) == 1
            and header.groups[0].display_name is None
            and len(header.addresses) == 1
            and _mailbox(header.addresses[0].addr_spec) == expected
        )
    except (ValueError, TypeError, IndexError, RecursionError):
        return False


def _auth_tokens(value: str) -> Iterator[str]:
    index = depth = 0
    adjacent = expect_value = False
    while index < len(value):
        char = value[index]
        if depth:
            if char == "\\":
                index += 1
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
        elif char in " \t":
            adjacent = False
        elif char == "(":
            depth = 1
            adjacent = False
        else:
            pattern = _AUTH_VALUE_TOKEN if expect_value else _AUTH_TOKEN
            match = pattern.match(value, index)
            if match is None:
                break
            token = match[0]
            delimiter = token == ";" or (token == "=" and not expect_value)
            if not token.isascii() or (adjacent and not delimiter):
                break
            yield token
            index = match.end()
            adjacent = not delimiter
            expect_value = delimiter and token == "="
            continue
        index += 1
    if depth or index != len(value):
        raise PilotReceiptError("Malformed trusted Authentication-Results")


def _auth_value(token: str) -> str:
    if token.startswith('"'):
        return re.sub(r"\\(.)", r"\1", token[1:-1])
    return token


def _method_properties(clause: list[str], results: dict[str, dict[str, str]]) -> None:
    if (
        len(clause) < 3
        or not _METHOD.fullmatch(clause[0].lower())
        or clause[1] != "="
        or not _RESULT.fullmatch(clause[2].lower())
    ):
        raise PilotReceiptError("Malformed trusted Authentication-Results")
    method, _, version = clause[0].lower().partition("/")
    if method not in _REQUIRED_METHODS:
        return
    if method in results:
        raise PilotReceiptError("Duplicate trusted authentication method results")
    if version not in {"", "1"} or clause[2].lower() != "pass":
        raise PilotReceiptError("Trusted SPF, DKIM, or DMARC verification did not pass")
    properties: dict[str, str] = {}
    trailing = clause[3:]
    if len(trailing) % 3:
        raise PilotReceiptError("Malformed trusted Authentication-Results")
    for index in range(0, len(trailing), 3):
        key, equal, value = trailing[index : index + 3]
        key = key.lower()
        if not _PROPERTY.fullmatch(key) or equal != "=" or key in properties:
            raise PilotReceiptError(
                "Malformed or duplicate trusted authentication property"
            )
        properties[key] = _auth_value(value)
    results[method] = properties


def _trusted_results(values: list[str], authserv_id: str) -> dict[str, dict[str, str]]:
    results: dict[str, dict[str, str]] = {}
    found = False
    for value in values:
        tokens = _auth_tokens(value)
        try:
            first = next(tokens, "")
        except PilotReceiptError:
            continue
        if _auth_value(first).lower() != authserv_id:
            continue
        if found:
            raise PilotReceiptError("Duplicate trusted Authentication-Results headers")
        found = True
        separator = next(tokens, "")
        if separator == "1":
            separator = next(tokens, "")
        if separator != ";":
            raise PilotReceiptError("Malformed trusted Authentication-Results")
        clause: list[str] = []
        for token in tokens:
            if token == ";":
                _method_properties(clause, results)
                clause = []
            else:
                clause.append(token)
        if clause:
            _method_properties(clause, results)
    if results.keys() != _REQUIRED_METHODS:
        raise PilotReceiptError("Missing trusted SPF, DKIM, or DMARC results")
    return results


def _dkim_domain(identity: str) -> str:
    if identity.startswith("@"):
        domain = identity[1:]
    else:
        domain = (_mailbox(identity) or "").rpartition("@")[2]
    return domain.lower() if _valid_name(domain) else ""


def _check_receipt(raw_headers: bytes, expected: _Expected) -> None:
    fields = _received_fields(raw_headers)
    if [value.strip(" \t") for value in fields[b"message-id"]] != [expected.message_id]:
        raise PilotReceiptError("Pilot receipt Message-ID does not match uniquely")
    if not _matches_address(fields[b"from"], "From", expected.sender):
        raise PilotReceiptError("Pilot receipt From does not match uniquely")
    if not _matches_address(fields[b"to"], "To", expected.recipient):
        raise PilotReceiptError("Pilot receipt To does not match uniquely")
    results = _trusted_results(fields[b"authentication-results"], expected.authserv_id)
    if results["dmarc"].get("header.from", "").lower() != expected.domain:
        raise PilotReceiptError("Pilot receipt DMARC domain does not match")
    mailfrom = results["spf"].get("smtp.mailfrom", "")
    if mailfrom.lower() != expected.domain and _mailbox(mailfrom) != expected.sender:
        raise PilotReceiptError("Pilot receipt SPF identity does not match")
    dkim = results["dkim"]
    if (
        dkim.get("header.s", "").lower() != expected.selector
        or not {"header.d", "header.i"}.intersection(dkim)
        or ("header.d" in dkim and dkim["header.d"].lower() != expected.domain)
        or ("header.i" in dkim and _dkim_domain(dkim["header.i"]) != expected.domain)
    ):
        raise PilotReceiptError(
            "Pilot receipt DKIM identity or selector does not match"
        )


def check_receipt(
    raw_headers: bytes,
    *,
    message_id: str,
    sender: str,
    recipient: str,
    selector: str,
    authserv_id: str,
) -> None:
    _check_receipt(
        raw_headers, _expected(message_id, sender, recipient, selector, authserv_id)
    )


class _ReceiptTimeout(Exception):
    pass


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise _ReceiptTimeout
    return remaining


class _BoundedIMAP(imaplib.IMAP4_SSL):
    def __init__(self, host: str, context: ssl.SSLContext, deadline: float):
        self._deadline = deadline
        self._budget = _MAX_RESPONSE
        self._buffer = b""
        self.start_command()
        super().__init__(host, 993, ssl_context=context, timeout=self._timeout())

    def start_command(self) -> None:
        self._command_deadline = min(self._deadline, monotonic() + _SOCKET_SECONDS)

    def _timeout(self) -> float:
        return _remaining(self._command_deadline)

    def open(
        self, host: str = "", port: int | None = None, timeout: float | None = None
    ) -> None:
        self.debug = 0
        self.host, self.port = host, 993 if port is None else port
        addresses = socket.getaddrinfo(host, self.port, type=socket.SOCK_STREAM)
        for family, kind, proto, _, address in addresses[:8]:
            with socket.socket(family, kind, proto) as plain:
                plain.settimeout(self._timeout())
                try:
                    plain.connect(address)
                except OSError:
                    continue
                plain.settimeout(self._timeout())
                self.sock = self.ssl_context.wrap_socket(plain, server_hostname=host)
                return
        self._timeout()
        raise OSError("IMAP socket connect failed")

    def _log(self, line: str) -> None:
        pass

    def send(self, data: ReadableBuffer) -> None:
        self.sock.settimeout(self._timeout())
        try:
            self.sock.sendall(data)
        except TimeoutError:
            raise _ReceiptTimeout from None

    def shutdown(self) -> None:
        self.sock.close()

    def _receive(self) -> bytes:
        if self._budget <= 0:
            raise PilotReceiptError("IMAP response exceeds the pilot limit")
        self.sock.settimeout(self._timeout())
        chunk = self.sock.recv(min(4096, self._budget))
        if not chunk:
            raise OSError("IMAP socket closed")
        self._budget -= len(chunk)
        return chunk

    def readline(self) -> bytes:
        self._timeout()
        while True:
            index = self._buffer.find(b"\n")
            if 0 <= index < _MAX_LINE:
                line, self._buffer = (
                    self._buffer[: index + 1],
                    self._buffer[index + 1 :],
                )
                return line
            if len(self._buffer) >= _MAX_LINE:
                raise PilotReceiptError("IMAP response line exceeds the pilot limit")
            self._buffer += self._receive()

    def read(self, size: int) -> bytes:
        self._timeout()
        if not 0 <= size <= _MAX_HEADERS:
            raise PilotReceiptError("IMAP literal exceeds the pilot limit")
        parts: list[bytes] = []
        while len(self._buffer) < size:
            parts.append(self._buffer)
            size -= len(self._buffer)
            self._buffer = self._receive()
        parts.append(self._buffer[:size])
        self._buffer = self._buffer[size:]
        return b"".join(parts)


def _quoted(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _text_setting(value: str) -> bool:
    return (
        type(value) is str
        and 0 < len(value) <= 1024
        and re.fullmatch(r"[ -~]+", value) is not None
    )


def _fetched_headers(data: object, uid: bytes) -> bytes:
    if isinstance(data, list) and len(data) == 2:
        literal, trailer = data
        if (
            isinstance(literal, tuple)
            and len(literal) == 2
            and isinstance(trailer, bytes)
        ):
            prefix, headers = literal
            if isinstance(prefix, bytes) and isinstance(headers, bytes):
                start = _FETCH_PREFIX.fullmatch(prefix)
                end = _FETCH_SUFFIX.fullmatch(trailer)
                if (
                    start
                    and end
                    and (start[1], end[1]) in ((uid, None), (None, uid))
                    and 0 < len(headers) <= _MAX_HEADERS
                    and int(start[2]) == len(headers)
                ):
                    return headers
    raise PilotReceiptError("IMAP did not return one unambiguous pilot header block")


def _poll(client: _BoundedIMAP, expected: _Expected, deadline: float) -> None:
    while True:
        client.start_command()
        status, data = client.uid(
            "SEARCH", "HEADER", "Message-ID", _quoted(expected.message_id)
        )
        if status != "OK" or len(data) != 1 or not isinstance(data[0], bytes):
            raise PilotReceiptError("IMAP pilot receipt search failed")
        uid = data[0]
        if uid:
            if not re.fullmatch(_UID, uid) or int(uid) > 2**32 - 1:
                raise PilotReceiptError(
                    "IMAP search did not identify one unique pilot message"
                )
            client.start_command()
            status, fetched = client.uid("FETCH", uid.decode("ascii"), _FETCH_QUERY)
            if status != "OK":
                raise PilotReceiptError("IMAP pilot receipt header fetch failed")
            _check_receipt(_fetched_headers(fetched, uid), expected)
            _remaining(deadline)
            return
        sleep(min(_POLL_SECONDS, _remaining(deadline)))


@contextmanager
def _open_mailbox(
    host: str, user: str, password: str, mailbox: str, deadline: float
) -> Iterator[_BoundedIMAP]:
    if (
        type(host) is not str
        or not _valid_name(host)
        or not all(_text_setting(value) for value in (user, password, mailbox))
        or not user.strip()
        or not mailbox.strip()
    ):
        raise PilotReceiptError("Invalid pilot IMAP settings")
    client = None
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_default_certs()
        client = _BoundedIMAP(host, context, deadline)
        client.start_command()
        if client.login(_quoted(user), password)[0] != "OK":
            raise PilotReceiptError("IMAP pilot login failed")
        client.start_command()
        if client.select(_quoted(mailbox), readonly=True)[0] != "OK":
            raise PilotReceiptError("IMAP could not open the pilot mailbox read-only")
        _remaining(deadline)
        yield client
    except (_ReceiptTimeout, TimeoutError):
        raise PilotReceiptError("Timed out accessing the pilot mailbox") from None
    except (imaplib.IMAP4.error, OSError, TypeError, ValueError, OverflowError):
        raise PilotReceiptError("Pilot IMAP connection or protocol failed") from None
    finally:
        if client is not None:
            with suppress(OSError):
                client.shutdown()


def check_mailbox(*, host: str, user: str, password: str, mailbox: str) -> None:
    with _open_mailbox(host, user, password, mailbox, monotonic() + 30):
        pass


def wait_for_receipt(
    *,
    host: str,
    user: str,
    password: str,
    mailbox: str,
    message_id: str,
    sender: str,
    recipient: str,
    selector: str,
    authserv_id: str,
    wait_seconds: int,
) -> None:
    expected = _expected(message_id, sender, recipient, selector, authserv_id)
    if type(wait_seconds) is not int or not 1 <= wait_seconds <= _MAX_WAIT_SECONDS:
        raise PilotReceiptError("Invalid pilot IMAP settings")
    deadline = monotonic() + wait_seconds
    with _open_mailbox(host, user, password, mailbox, deadline) as client:
        _poll(client, expected, deadline)
