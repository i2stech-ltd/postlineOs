import imaplib
import io
import socket
import ssl
import unittest
from collections import deque
from contextlib import redirect_stderr
from typing import Any, cast
from unittest.mock import MagicMock, Mock, patch

from engine import pilot_receipt
from engine.pilot_receipt import (
    PilotReceiptError,
    check_mailbox,
    check_receipt,
    wait_for_receipt,
)

_MESSAGE_ID = "<single.42@sender.example>"
_SENDER = "Pilot+Tx@sender.example"
_RECIPIENT = "Inbox@destination.example"
_AUTHSERV = "mx.destination.example"
_SELECTOR = "pilot"
_EXPECTED = {
    "message_id": _MESSAGE_ID,
    "sender": _SENDER,
    "recipient": _RECIPIENT,
    "selector": _SELECTOR,
    "authserv_id": _AUTHSERV,
}
_DKIM = "dkim=pass header.d=sender.example header.s=pilot"
_SPF = f"spf=pass smtp.mailfrom={_SENDER}"
_DMARC = "dmarc=pass header.from=sender.example"
_GOOD_AUTH = f"{_AUTHSERV}; {_DKIM}; {_SPF}; {_DMARC}"
_USER = 'test "user"\\archive'
_PASSWORD = 'fixture "credential"\\only'
_MAILBOX = "Pilot receipts"
_HOST = "imap.destination.example"
_SECTION = b"HEADER.FIELDS (MESSAGE-ID FROM TO AUTHENTICATION-RESULTS)"


def _headers(auth: str = _GOOD_AUTH, *extra: str) -> bytes:
    lines = [
        f"Message-ID: {_MESSAGE_ID}",
        f"From: Pilot Operator <{_SENDER}>",
        f"To: Receiver <{_RECIPIENT}>",
        f"Authentication-Results: {auth}",
        *extra,
    ]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


class ReceiptHeadersTest(unittest.TestCase):
    def test_accepts_original_folded_headers_and_ignores_diagnostics(self) -> None:
        auth = (
            f'(transport (nested)) "{_AUTHSERV.upper()}" 1;\r\n'
            " DKIM/1 = PASS (discard ; dkim=fail (inner \\) still inner)) "
            'reason="not evidence; header.s=wrong" header.i="@SENDER.EXAMPLE" '
            "header.s=PILOT header.b=xyz=;\r\n"
            " spf=pass (smtp.mailfrom=wrong.example) smtp.mailfrom=SENDER.EXAMPLE;\r\n"
            ' dmarc=pass (p=reject) header.from="sender.example"; arc=fail'
        )
        check_receipt(
            _headers(
                auth,
                f"ARC-Authentication-Results: i=1; {_AUTHSERV}; dkim=fail",
                f"Authentication-Results: {_AUTHSERV}.other.example; dmarc=fail",
            ),
            **_EXPECTED,
        )

    def test_accepts_both_dkim_identities_and_exact_spf_mailbox(self) -> None:
        auth = _GOOD_AUTH.replace(_DKIM, _DKIM + ' header.i="signer@sender.example"')
        check_receipt(_headers(auth), **_EXPECTED)
        sender = "Pilot=Tx@sender.example"
        check_receipt(
            _headers().replace(_SENDER.encode(), sender.encode()),
            **{**_EXPECTED, "sender": sender},
        )

    def test_requires_exact_single_message_id_from_and_to(self) -> None:
        original = _headers()
        bad = (
            original.replace(_MESSAGE_ID.encode(), b"<wrong@sender.example>"),
            original.replace(_MESSAGE_ID.encode(), f"x{_MESSAGE_ID}".encode()),
            original.replace(_MESSAGE_ID.encode(), _MESSAGE_ID.upper().encode()),
            _headers(_GOOD_AUTH, f"Message-ID: {_MESSAGE_ID}"),
            _headers(_GOOD_AUTH, f"From: {_SENDER}"),
            _headers(_GOOD_AUTH, f"To: {_RECIPIENT}"),
            original.replace(_SENDER.encode(), _SENDER.lower().encode(), 1),
            original.replace(_RECIPIENT.encode(), b"Other@destination.example", 1),
            original.replace(
                b"To: Receiver", b"To: Extra <x@destination.example>, Receiver"
            ),
            original.replace(
                f"Receiver <{_RECIPIENT}>".encode(), f"Group: {_RECIPIENT};".encode()
            ),
        )
        for header in bad:
            with self.subTest(header=header), self.assertRaises(PilotReceiptError):
                check_receipt(header, **_EXPECTED)

    def test_requires_all_trusted_results_to_pass(self) -> None:
        for method in (_DMARC, _SPF, _DKIM):
            for code in ("fail", "softfail", "none", "temperror"):
                with (
                    self.subTest(method=method, code=code),
                    self.assertRaises(PilotReceiptError),
                ):
                    check_receipt(
                        _headers(
                            _GOOD_AUTH.replace(
                                method, method.replace("=pass", "=" + code)
                            )
                        ),
                        **_EXPECTED,
                    )
        failures = (
            _headers(_GOOD_AUTH.replace(_AUTHSERV, "untrusted.example")),
            _headers(_GOOD_AUTH).replace(
                b"Authentication-Results:", b"ARC-Authentication-Results:"
            ),
            _headers(
                f"{_AUTHSERV}; {_DKIM}; {_DMARC}",
                f"Authentication-Results: another.example; {_SPF}",
            ),
            _headers(f"{_AUTHSERV}; {_DKIM} ( ; {_DMARC}); {_SPF}"),
            _headers(f'{_AUTHSERV}; {_DKIM} reason="; {_DMARC}"; {_SPF}'),
            _headers(f"{_AUTHSERV}; (ignored {_DKIM};) {_SPF}; {_DMARC}"),
        )
        for raw in failures:
            with self.subTest(raw=raw), self.assertRaises(PilotReceiptError):
                check_receipt(raw, **_EXPECTED)

    def test_rejects_wrong_domains_selector_and_local_part(self) -> None:
        replacements = (
            (_DMARC, "dmarc=pass header.from=child.sender.example"),
            (_DMARC, "dmarc=pass policy.from=sender.example"),
            (_SPF, "spf=pass smtp.helo=sender.example"),
            (_SPF, _SPF.lower()),
            (_SPF, "spf=pass smtp.mailfrom=other@sender.example"),
            (_SPF, "spf=pass smtp.mailfrom=child.sender.example"),
            (_DKIM, "dkim=pass header.d=sender.example"),
            (_DKIM, "dkim=pass header.s=pilot"),
            (_DKIM, "dkim=pass header.i=@sender.example header.s=other"),
            (_DKIM, "dkim=pass header.d=child.sender.example header.s=pilot"),
            (_DKIM, "dkim=pass header.i=sender.example header.s=pilot"),
            (_DKIM, _DKIM + " header.i=@different.example"),
        )
        for before, after in replacements:
            with self.subTest(after=after), self.assertRaises(PilotReceiptError):
                check_receipt(_headers(_GOOD_AUTH.replace(before, after)), **_EXPECTED)

    def test_rejects_ambiguous_or_malformed_trusted_headers(self) -> None:
        failures = (
            _headers(_GOOD_AUTH, f"Authentication-Results: {_GOOD_AUTH}"),
            _headers(_GOOD_AUTH, f"Authentication-Results: {_AUTHSERV}; none"),
            _headers(_GOOD_AUTH + f"; {_DKIM}"),
            _headers(_GOOD_AUTH + f"; {_SPF.replace('pass', 'fail')}"),
            _headers(
                _GOOD_AUTH.replace(_DMARC, _DMARC + " HEADER.FROM=sender.example")
            ),
            _headers(_GOOD_AUTH.replace(_DKIM, _DKIM + " header.s=other")),
            _headers(_GOOD_AUTH.replace(_DKIM, _DKIM + " (unclosed")),
            _headers(_GOOD_AUTH.replace("; dkim", "; none; dkim")),
            _headers(_GOOD_AUTH.replace("; dkim", " 2; dkim")),
            _headers(_GOOD_AUTH.replace("dkim=pass", "dkim=pass dkim=fail")),
            _headers(
                _GOOD_AUTH.replace("header.s=pilot", 'header.s="pilot"header.x=other')
            ),
        )
        for raw in failures:
            with self.subTest(raw=raw), self.assertRaises(PilotReceiptError):
                check_receipt(raw, **_EXPECTED)

    def test_rejects_body_malformed_lines_and_oversized_input(self) -> None:
        for raw in (
            b"",
            _headers() + b"not headers",
            b"   orphan\r\n" + _headers(),
            b"broken\r\n" + _headers(),
            b"Bad : field\r\n" + _headers(),
            b"X-Foo: a\x00\r\n" + _headers(),
            b"X-Foo: " + b"x" * 8192 + b"\r\n" + _headers(),
            (b"X-Foo: " + b"x" * 4096 + b"\r\n") * 8 + _headers(),
        ):
            with self.subTest(length=len(raw)), self.assertRaises(PilotReceiptError):
                check_receipt(raw, **_EXPECTED)

    def test_wrong_runtime_types_and_invalid_configuration_fail_closed(self) -> None:
        with self.assertRaises(PilotReceiptError):
            check_receipt(cast(bytes, "not bytes"), **_EXPECTED)
        for field, value in (
            ("message_id", "no-angle-brackets@sender.example"),
            ("sender", "Pilot <Pilot+Tx@sender.example>"),
            ("recipient", "x@destination.example\r\n"),
            ("selector", "*"),
            ("authserv_id", "https://mx.destination.example"),
        ):
            with self.subTest(field=field), self.assertRaises(PilotReceiptError):
                check_receipt(_headers(), **{**_EXPECTED, field: value})
        for field in _EXPECTED:
            with self.subTest(field=field), self.assertRaises(PilotReceiptError):
                check_receipt(_headers(), **{**_EXPECTED, field: cast(str, None)})


class _Wire:
    def __init__(self) -> None:
        self.pending = b"* OK Fixture ready\r\n"
        self.commands: list[bytes] = []
        self.read_sizes: list[int] = []
        self.settimeout = Mock()
        self.close = Mock()
        self.search: deque[bytes] = deque([b"* SEARCH 17\r\n"])
        self.fetch = _fetch(_headers())
        self.login_status = b"OK"
        self.select_status = b"OK"
        self.search_status = b"OK"
        self.fetch_status = b"OK"
        self.fragment = 131

    def recv(self, size: int) -> bytes:
        self.read_sizes.append(size)
        size = min(size, self.fragment)
        result, self.pending = self.pending[:size], self.pending[size:]
        return result

    def sendall(self, data: bytes) -> None:
        tag, _, command = data.removesuffix(b"\r\n").partition(b" ")
        self.commands.append(command)
        status = b"OK"
        if command == b"CAPABILITY":
            self.pending += b"* CAPABILITY IMAP4rev1\r\n"
        elif command.startswith(b"LOGIN "):
            status = self.login_status
        elif command.startswith(b"EXAMINE "):
            status = self.select_status
            self.pending += b"* 2 EXISTS\r\n"
        elif command.startswith(b"UID SEARCH "):
            status = self.search_status
            self.pending += self.search.popleft() if self.search else b"* SEARCH\r\n"
        elif command.startswith(b"UID FETCH "):
            status = self.fetch_status
            self.pending += self.fetch
        else:
            raise AssertionError("Unexpected IMAP command")
        self.pending += tag + b" " + status + b" fixture-response\r\n"


def _fetch(raw: bytes, uid: bytes = b"17", *, uid_last: bool = False) -> bytes:
    head = b"* 1 FETCH ("
    uid_entry = b"UID " + uid
    body = b"BODY[" + _SECTION + b"] {%d}\r\n" % len(raw) + raw
    return (
        head + body + b" " + uid_entry if uid_last else head + uid_entry + b" " + body
    ) + b")\r\n"


class _Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, duration: float) -> None:
        self.now += duration


class ReceiptIMAPTest(unittest.TestCase):
    def setUp(self) -> None:
        self.wire = _Wire()
        self.plain = MagicMock()
        self.plain.__enter__.return_value = self.plain
        self.clock = _Clock()
        self.getaddrinfo = self.enterContext(
            patch.object(
                socket,
                "getaddrinfo",
                return_value=[
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 993))
                ],
            )
        )
        self.enterContext(patch.object(socket, "socket", return_value=self.plain))
        self.wrap = self.enterContext(
            patch.object(
                ssl.SSLContext, "wrap_socket", autospec=True, return_value=self.wire
            )
        )
        self.load_certs = self.enterContext(
            patch.object(ssl.SSLContext, "load_default_certs", autospec=True)
        )
        self.enterContext(
            patch.object(pilot_receipt, "monotonic", self.clock.monotonic)
        )
        self.sleep = self.enterContext(
            patch.object(pilot_receipt, "sleep", side_effect=self.clock.sleep)
        )

    def wait(self, wait_seconds: int = 10) -> None:
        wait_for_receipt(
            host=_HOST,
            user=_USER,
            password=_PASSWORD,
            mailbox=_MAILBOX,
            wait_seconds=wait_seconds,
            **_EXPECTED,
        )

    def test_mailbox_preflight_opens_readonly_without_reading_messages(self) -> None:
        check_mailbox(host=_HOST, user=_USER, password=_PASSWORD, mailbox=_MAILBOX)
        self.assertEqual(self.wire.commands[-1], b'EXAMINE "Pilot receipts"')
        self.assertEqual(
            {command.split()[0] for command in self.wire.commands},
            {b"CAPABILITY", b"LOGIN", b"EXAMINE"},
        )
        self.sleep.assert_not_called()
        self.wire.close.assert_called_once_with()

    def test_mailbox_preflight_fails_if_login_or_mailbox_is_unavailable(self) -> None:
        for status, error in (
            ("login_status", "Pilot IMAP connection or protocol failed"),
            ("select_status", "IMAP could not open the pilot mailbox read-only"),
        ):
            self.wire = _Wire()
            self.wrap.return_value = self.wire
            setattr(self.wire, status, b"NO")
            with self.subTest(status=status), self.assertRaisesRegex(
                PilotReceiptError, error
            ):
                check_mailbox(
                    host=_HOST, user=_USER, password=_PASSWORD, mailbox=_MAILBOX
                )
            self.wire.close.assert_called_once_with()

    def test_tls_verified_readonly_header_only_poll(self) -> None:
        self.wire.search.appendleft(b"* SEARCH\r\n")
        self.wire.fetch = _fetch(_headers(), uid_last=True)
        stderr = io.StringIO()
        with patch.object(imaplib, "Debug", 5), redirect_stderr(stderr):
            self.wait()
        self.assertEqual(stderr.getvalue(), "")
        self.getaddrinfo.assert_called_once_with(_HOST, 993, type=socket.SOCK_STREAM)
        self.plain.connect.assert_called_once_with(("192.0.2.1", 993))
        args, kwargs = self.wrap.call_args
        context, sock = args
        self.assertIs(sock, self.plain)
        self.assertEqual(kwargs, {"server_hostname": _HOST})
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.load_certs.assert_called_once_with(context)
        search = f'UID SEARCH HEADER Message-ID "{_MESSAGE_ID}"'.encode()
        self.assertEqual(
            self.wire.commands[:2],
            [
                b"CAPABILITY",
                b'LOGIN "test \\"user\\"\\\\archive" "fixture \\"credential\\"\\\\only"',
            ],
        )
        after_login = self.wire.commands[2:]
        if after_login[:1] == [b"CAPABILITY"]:
            after_login = after_login[1:]
        self.assertEqual(
            after_login,
            [
                b'EXAMINE "Pilot receipts"',
                search,
                search,
                b"UID FETCH 17 (UID BODY.PEEK[" + _SECTION + b"])",
            ],
        )
        self.sleep.assert_called_once_with(2)
        self.wire.close.assert_called_once_with()
        self.assertTrue(
            all(0 < item.args[0] <= 10 for item in self.wire.settimeout.call_args_list)
        )

    def test_accepts_literal_after_uid_without_sleeping(self) -> None:
        self.wait()
        self.sleep.assert_not_called()
        self.wire.close.assert_called_once_with()

    def test_certificate_failure_does_not_send_any_commands(self) -> None:
        self.wrap.side_effect = ssl.SSLCertVerificationError(
            "fixture certificate mismatch"
        )
        with self.assertRaisesRegex(
            PilotReceiptError, "^Pilot IMAP connection or protocol failed$"
        ):
            self.wait()
        self.assertEqual(self.wire.commands, [])

    def test_fails_on_empty_mailbox_at_deadline(self) -> None:
        self.wire.search.clear()
        with self.assertRaisesRegex(PilotReceiptError, "Timed out"):
            self.wait(3)
        self.assertEqual([item.args[0] for item in self.sleep.call_args_list], [2, 1])
        self.assertEqual(
            sum(cmd.startswith(b"UID SEARCH") for cmd in self.wire.commands), 2
        )
        self.assertFalse(
            any(cmd.startswith(b"UID FETCH") for cmd in self.wire.commands)
        )
        self.wire.close.assert_called_once_with()

    def test_multiple_or_malformed_uids_are_not_fetched(self) -> None:
        for reply in (b"17 18", b"17 17", b"4294967296", b"0", b"17\t18"):
            self.wire = _Wire()
            self.wrap.return_value = self.wire
            self.wire.search = deque([b"* SEARCH " + reply + b"\r\n"])
            with self.subTest(reply=reply), self.assertRaises(PilotReceiptError):
                self.wait()
            self.assertFalse(
                any(cmd.startswith(b"UID FETCH") for cmd in self.wire.commands)
            )

    def test_rejects_wrong_fetched_uid_wrong_message_id_and_extra_literal(self) -> None:
        for fetch in (
            _fetch(_headers(), uid=b"18"),
            _fetch(_headers().replace(_MESSAGE_ID.encode(), b"<other@sender.example>")),
            _fetch(_headers()) * 2,
            _fetch(_headers()).replace(b"HEADER.FIELDS", b"TEXT.FIELDS"),
            b"* 1 FETCH (UID 17 BODY[" + _SECTION + b"] {99999}\r\n",
        ):
            self.wire = _Wire()
            self.wrap.return_value = self.wire
            self.wire.fetch = fetch
            with self.subTest(fetch=fetch), self.assertRaises(PilotReceiptError):
                self.wait()
            self.wire.close.assert_called_once_with()

    def test_rejects_oversized_response_line_and_total_response(self) -> None:
        for search in (
            b"* SEARCH " + b"1" * 8192 + b"\r\n",
            b"* OK irrelevant\r\n" * 18000,
        ):
            self.wire = _Wire()
            self.wrap.return_value = self.wire
            self.wire.search = deque([search])
            with (
                self.subTest(length=len(search)),
                self.assertRaisesRegex(PilotReceiptError, "exceeds"),
            ):
                self.wait()
            self.wire.close.assert_called_once_with()
            self.assertLessEqual(max(self.wire.read_sizes), 4096)

    def test_slow_response_does_not_reset_socket_deadline(self) -> None:
        recv = self.wire.recv

        def drip(size: int) -> bytes:
            self.clock.now += 1
            return recv(size)

        self.wire.fragment = 1
        with (
            patch.object(self.wire, "recv", side_effect=drip),
            self.assertRaisesRegex(PilotReceiptError, "Timed out"),
        ):
            self.wait(40)
        self.assertEqual(self.clock.now, 110.0)
        self.wire.close.assert_called_once_with()

    def test_protocol_errors_do_not_expose_server_response_or_credentials(self) -> None:
        self.wire.login_status = b"BAD"
        stderr = io.StringIO()
        with (
            patch.object(imaplib, "Debug", 5),
            redirect_stderr(stderr),
            self.assertRaises(PilotReceiptError) as failure,
        ):
            self.wait()
        self.assertEqual(
            str(failure.exception), "Pilot IMAP connection or protocol failed"
        )
        self.assertTrue(failure.exception.__suppress_context__)
        self.assertEqual(stderr.getvalue(), "")
        self.wire.close.assert_called_once_with()

    def test_invalid_imap_settings_do_not_connect(self) -> None:
        settings: dict[str, object] = {
            "host": _HOST,
            "user": _USER,
            "password": _PASSWORD,
            "mailbox": _MAILBOX,
            "wait_seconds": 10,
            **_EXPECTED,
        }
        failures = (
            ("host", ["imap.destination.example"]),
            ("host", "imap.destination.example:993"),
            ("user", None),
            ("user", "x\r\n"),
            ("password", b"bytes"),
            ("password", ""),
            ("mailbox", ""),
            ("mailbox", "x\x00"),
            ("wait_seconds", True),
            ("wait_seconds", 0),
            ("wait_seconds", 301),
            ("wait_seconds", "10"),
        )
        for key, value in failures:
            with (
                self.subTest(key=key, value=value),
                self.assertRaises(PilotReceiptError),
            ):
                wait_for_receipt(**cast(dict[str, Any], {**settings, key: value}))
        self.getaddrinfo.assert_not_called()
