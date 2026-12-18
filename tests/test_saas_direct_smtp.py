import base64
import re
import socket
import ssl
import unittest
from collections import deque
from dataclasses import replace
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any, ClassVar
from unittest.mock import Mock, patch

import dkim
import dns.exception
import dns.name
import dns.resolver
import dns.rrset
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from engine import direct_smtp, smtp_submission
from engine.direct_smtp import DeliveryBlocked, DeliveryRejected, DirectSMTP

_SENDER = "Pilot@sender.example"
_RECIPIENT = "Test+inbox@dest.example"
_EHLO = "outbound.sender.example"
_SOURCE = "8.8.4.4"
_REVERSE = "4.4.8.8.in-addr.arpa."
_MX = "mx-a.dest.example"
_TARGET = "1.0.0.1"
_DKIM = "pilot._domainkey.sender.example."
_SECRET = "private fixture data"
_PLAIN = (b"220 greeting\r\n", b"250-peer\r\n250 STARTTLS\r\n", b"220 ready\r\n")
_SECURE = (
    b"250 peer\r\n",
    b"250 sender\r\n",
    b"250 recipient\r\n",
    b"354 data\r\n",
    b"250 accepted\r\n",
)
_POSTFIX = _PLAIN[:1] + _SECURE[:-1] + (b"250 2.0.0 Ok: queued as FIXTURE\r\n",)


class FakeSocket:
    def __init__(self, *replies: bytes | OSError):
        self.replies = deque(replies)
        self.sent: list[bytes] = []
        self.bind = Mock()
        self.connect = Mock()
        self.settimeout = Mock()
        self.close = Mock()
        self.send_failure: OSError | None = None

    def recv(self, size: int) -> bytes:
        if not self.replies:
            return b""
        reply = self.replies.popleft()
        if isinstance(reply, OSError):
            raise reply
        assert len(reply) <= size
        return reply

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)
        if self.send_failure is not None and data.startswith(b"DKIM-Signature:"):
            raise self.send_failure


class DirectSMTPTest(unittest.TestCase):
    key: ClassVar[rsa.RSAPrivateKey]
    other_key: ClassVar[rsa.RSAPrivateKey]
    weak_key: ClassVar[rsa.RSAPrivateKey]

    @classmethod
    def setUpClass(cls) -> None:
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)

    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.key_path = Path(directory) / "pilot.pem"
        self.write_key(self.key)
        self.transport = DirectSMTP(
            _EHLO, _SOURCE, _SENDER, "pilot", self.key_path, (_RECIPIENT,)
        )
        self.answers: dict[tuple[str, str], SimpleNamespace | Exception] = {}
        self.add(
            "sender.example.",
            "TXT",
            '"unrelated ownership token"',
            '"v=spf1 " "ip4:8.8.4.4/32 -all"',
        )
        self.add("_dmarc.sender.example.", "TXT", '"v=DMARC1; p=reject;"')
        self.add(_REVERSE, "PTR", _EHLO.upper() + ".")
        self.add(_EHLO + ".", "A", _SOURCE)
        self.add(
            "dest.example.",
            "MX",
            "20 backup.dest.example.",
            f"10 {_MX}.",
            "10 mx-z.dest.example.",
        )
        self.add(_MX + ".", "A", "1.1.1.1", _TARGET)
        self.dkim_record = self.publish(self.key)
        self.resolver = Mock()
        self.resolver.resolve.side_effect = self.resolve
        self.resolver_factory = self.enterContext(
            patch.object(
                direct_smtp.dns.resolver, "Resolver", return_value=self.resolver
            )
        )
        self.sock_factory = self.enterContext(
            patch.object(smtp_submission.socket, "socket")
        )
        self.enterContext(
            patch.object(
                smtp_submission.socket,
                "getaddrinfo",
                side_effect=AssertionError("Unexpected system DNS"),
            )
        )
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.load_certs = self.enterContext(
            patch.object(self.context, "load_default_certs")
        )
        self.wrap_socket = self.enterContext(patch.object(self.context, "wrap_socket"))
        self.tls_factory = Mock(return_value=self.context)
        self.enterContext(
            patch.object(
                direct_smtp,
                "ssl",
                SimpleNamespace(
                    SSLContext=self.tls_factory,
                    TLSVersion=ssl.TLSVersion,
                    PROTOCOL_TLS_CLIENT=ssl.PROTOCOL_TLS_CLIENT,
                ),
            )
        )
        self.setup_sockets()

    def write_key(self, key: rsa.RSAPrivateKey) -> None:
        self.key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )

    def publish(self, key: rsa.RSAPrivateKey) -> bytes:
        encoded = base64.b64encode(
            key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).decode("ascii")
        first = f"v=DKIM1; k=rsa; p={encoded[:190]}"
        rest = encoded[190:]
        self.add(_DKIM, "TXT", f'"{first}" "{rest}"')
        return (first + rest).encode("ascii")

    def add(self, name: str, kind: str, *records: str) -> None:
        rrset = dns.rrset.from_text(name, 60, "IN", kind, *records)
        self.answers[name, kind] = SimpleNamespace(
            canonical_name=rrset.name, rrset=rrset
        )

    def resolve(
        self, name: dns.name.Name, kind: str, *, lifetime: float, search: bool
    ) -> SimpleNamespace:
        self.assertTrue(name.is_absolute())
        self.assertFalse(search)
        self.assertGreater(lifetime, 0)
        self.assertLessEqual(lifetime, 3)
        answer = self.answers.get((name.to_text(), kind), dns.resolver.NXDOMAIN())
        if isinstance(answer, Exception):
            raise answer
        return answer

    def setup_sockets(self, *, plain: tuple = _PLAIN, secure: tuple = _SECURE) -> None:
        self.plain = FakeSocket(*plain)
        self.secure = FakeSocket(*secure)
        self.sock_factory.reset_mock()
        self.sock_factory.return_value = self.plain
        self.wrap_socket.reset_mock()
        self.wrap_socket.return_value = self.secure

    def message(self) -> EmailMessage:
        message = EmailMessage()
        message["From"] = _SENDER
        message["To"] = _RECIPIENT
        message["Subject"] = "Résumé reçu"
        message["Date"] = "Sat, 12 Dec 2026 14:00:00 +0000"
        message["Message-ID"] = "<pilot-message@sender.example>"
        message.set_content(
            "Bonjour, café.\n.\n.Leading dot\nBcc: body text", cte="quoted-printable"
        )
        return message

    def send(
        self,
        message: EmailMessage | None = None,
        *,
        sender: str = _SENDER,
        recipient: str = _RECIPIENT,
    ) -> None:
        self.transport.send(
            message if message is not None else self.message(),
            sender=sender,
            recipient=recipient,
        )

    def test_signed_tls_delivery_is_bound_pinned_and_has_one_envelope_recipient(
        self,
    ) -> None:
        self.setup_sockets(
            plain=(
                b"220 greet",
                b"ing\r\n",
                b"250-peer\r\n250 START",
                b"TLS\r\n",
                b"220 ready\r\n",
            )
        )
        self.send(sender="Pilot@SENDER.EXAMPLE", recipient="Test+inbox@DEST.EXAMPLE")
        self.sock_factory.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        self.plain.bind.assert_called_once_with((_SOURCE, 0))
        self.plain.connect.assert_called_once_with((_TARGET, 25))
        self.assertEqual(
            self.plain.sent, [b"EHLO outbound.sender.example\r\n", b"STARTTLS\r\n"]
        )
        self.tls_factory.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
        self.load_certs.assert_called_once_with()
        self.wrap_socket.assert_called_once_with(self.plain, server_hostname=_MX)
        self.assertTrue(self.context.check_hostname)
        self.assertEqual(self.context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(self.context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(
            self.secure.sent[:-1],
            [
                b"EHLO outbound.sender.example\r\n",
                b"MAIL FROM:<Pilot@sender.example>\r\n",
                b"RCPT TO:<Test+inbox@dest.example>\r\n",
                b"DATA\r\n",
            ],
        )
        self.secure.close.assert_called_once_with()
        data = self.secure.sent[-1]
        self.assertTrue(data.endswith(b"\r\n.\r\n"))
        self.assertIn(b"\r\n..\r\n..Leading dot\r\n", data)
        signed = re.sub(rb"(?m)^\.\.", b".", data[:-3])

        def dnsfunc(name: bytes, timeout: int = 5) -> bytes:
            self.assertEqual(name, _DKIM.encode("ascii"))
            return self.dkim_record

        self.assertTrue(dkim.verify(signed, dnsfunc=dnsfunc, minkey=2048))
        self.assertFalse(
            dkim.verify(
                signed.replace(b"Leading dot", b"Changed body"), dnsfunc=dnsfunc
            )
        )
        parsed = BytesParser(policy=policy.default).parsebytes(signed)
        self.assertEqual(parsed["Subject"], "Résumé reçu")
        body = parsed.get_payload(decode=True)
        assert isinstance(body, bytes)
        self.assertIn("Bonjour, café.", body.decode("utf-8"))
        self.assertIsNone(parsed["Bcc"])
        self.assertEqual(self.resolver.resolve.call_count, 7)

    def test_pilot_probes_do_not_submit_an_envelope(self) -> None:
        self.assertEqual(
            self.transport.probe_recipient(_RECIPIENT, tcp_only=True), (_MX, _TARGET)
        )
        self.plain.bind.assert_called_once_with((_SOURCE, 0))
        self.plain.connect.assert_called_once_with((_TARGET, 25))
        self.assertEqual(self.plain.sent, [])
        self.tls_factory.assert_not_called()

        self.setup_sockets()
        self.assertEqual(self.transport.probe_recipient(_RECIPIENT), (_MX, _TARGET))
        self.wrap_socket.assert_called_once_with(self.plain, server_hostname=_MX)
        self.assertEqual(self.secure.sent, [b"EHLO outbound.sender.example\r\n"])

    def test_constructor_rejects_nonpublic_sources_and_invalid_allowlists(self) -> None:
        cases: list[dict[str, Any]] = [
            {"source_ip": address}
            for address in (
                "::1",
                "::ffff:8.8.4.4",
                "8.8.4.4\n",
                "0.0.0.0",
                "10.0.0.1",
                "100.64.0.1",
                "127.0.0.1",
                "169.254.0.1",
                "192.0.0.9",
                "192.0.2.1",
                "198.18.1.1",
                "224.1.2.3",
                "240.1.2.3",
                "255.255.255.255",
            )
        ] + [
            {"sender": "Sender <pilot@sender.example>"},
            {"ehlo": "host\r\nMAIL"},
            {"ehlo": "8.8.4.4"},
            {"selector": "a.b"},
            {"selector": "σ"},
            {"recipients": ()},
            {"recipients": ("*@dest.example", _RECIPIENT, _RECIPIENT)},
            {"recipients": (_RECIPIENT, "Test+inbox@DEST.EXAMPLE")},
            {"recipients": tuple(f"test{i}@dest.example" for i in range(11))},
        ]
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaises(DeliveryBlocked):
                replace(self.transport, **changes)
        self.resolver_factory.assert_not_called()
        self.sock_factory.assert_not_called()

    def test_envelope_mismatches_and_header_overrides_never_reach_dns(self) -> None:
        for sender, recipient in (
            ("pilot@sender.example", _RECIPIENT),
            (_SENDER, "other@dest.example"),
            (_SENDER, _RECIPIENT + "\r\nDATA"),
        ):
            with self.assertRaises(DeliveryBlocked):
                self.send(sender=sender, recipient=recipient)
        for name, value in (
            ("From", "Other@sender.example"),
            ("From", f"Override <{_SENDER}>"),
            ("To", f"{_RECIPIENT}, other@dest.example"),
            ("To", f"group: {_RECIPIENT};"),
            ("Cc", _RECIPIENT),
            ("Bcc", _RECIPIENT),
            ("Reply-To", _RECIPIENT),
            ("Resent-From", _SENDER),
            ("Sender", _SENDER),
            ("Return-Path", _SENDER),
            ("DKIM-Signature", "fake"),
            ("Received", "fake"),
            ("Subject", "injected\r\nBcc: other@dest.example"),
        ):
            with self.subTest(name=name, value=value):
                msg = self.message()
                del msg[name]
                msg.set_raw(name, value)
                with self.assertRaises(DeliveryBlocked) as error:
                    self.send(msg)
                self.assertNotIn(value, str(error.exception))
        msg = self.message()
        msg.set_raw("To", _RECIPIENT)
        with self.assertRaises(DeliveryBlocked):
            self.send(msg)
        self.resolver_factory.assert_not_called()
        self.sock_factory.assert_not_called()

    def test_ptr_and_forward_dns_must_identify_only_the_bound_source(self) -> None:
        for name, kind, records in (
            (_REVERSE, "PTR", ("wrong.sender.example.",)),
            (_REVERSE, "PTR", (_EHLO + ".", "other.sender.example.")),
            (_EHLO + ".", "A", ("8.8.8.8",)),
            (_EHLO + ".", "A", (_SOURCE, "10.1.1.1")),
        ):
            with self.subTest(kind=kind, records=records), patch.dict(self.answers):
                self.add(name, kind, *records)
                with self.assertRaisesRegex(DeliveryBlocked, "PTR|EHLO"):
                    self.send()
        self.sock_factory.assert_not_called()

    def test_spf_requires_exact_one_source_and_dmarc_requires_one_policy(self) -> None:
        for name, records in (
            ("sender.example.", ('"v=spf1 include:other.example -all"',)),
            ("sender.example.", ('"v=spf1 ip4:8.8.4.0/24 -all"',)),
            ("sender.example.", ('"v=spf1 ip4:1.1.1.1 -all"',)),
            ("sender.example.", ('"v=spf1 ip4:8.8.4.4 ~all"',)),
            ("sender.example.", ('"v=spf1 ip4:8.8.4.4 -all"', '"v=spf1 -all"')),
            ("sender.example.", ('"v=spf1 ip4:8.8.4.4 -all " "v=spf1 -all"',)),
            ("_dmarc.sender.example.", ('"p=reject; v=DMARC1"',)),
            ("_dmarc.sender.example.", ('"v=DMARC1; p=invalid"',)),
            ("_dmarc.sender.example.", ('"v=DMARC1; p=reject; p=none"',)),
            ("_dmarc.sender.example.", ('"v=DMARC1; p=reject"', '"v=DMARC1; p=none"')),
        ):
            with self.subTest(name=name, records=records), patch.dict(self.answers):
                self.add(name, "TXT", *records)
                with self.assertRaisesRegex(DeliveryBlocked, "SPF|DMARC"):
                    self.send()
        self.sock_factory.assert_not_called()

    def test_dkim_refuses_mismatched_weak_missing_and_conflicting_keys(self) -> None:
        with patch.dict(self.answers):
            self.publish(self.other_key)
            with self.assertRaisesRegex(DeliveryBlocked, "DKIM"):
                self.send()
        with patch.dict(self.answers):
            self.write_key(self.weak_key)
            self.publish(self.weak_key)
            with self.assertRaisesRegex(DeliveryBlocked, "DKIM"):
                self.send()
        self.key_path.unlink()
        with self.assertRaisesRegex(DeliveryBlocked, "DKIM"):
            self.send()
        self.write_key(self.key)
        for values in (
            ('"v=DKIM1; k=rsa; p="',),
            ('"v=DKIM1; k=rsa; p=abc"', '"v=DKIM1; k=rsa; p=xyz"'),
            ('"v=DKIM1; k=rsa; p=abc;" "p=xyz"',),
            ('"v=DKIM1; k=rsa; p=abc;" "v=DKIM1; k=rsa; p=xyz"',),
        ):
            with self.subTest(values=values), patch.dict(self.answers):
                self.add(_DKIM, "TXT", *values)
                with self.assertRaisesRegex(DeliveryBlocked, "DKIM"):
                    self.send()
        self.sock_factory.assert_not_called()

    def test_destination_dns_requires_an_explicit_mx_and_only_public_ipv4(self) -> None:
        for owner, kind, records in (
            ("dest.example.", "MX", ("0 .",)),
            ("dest.example.", "MX", ("0 .", f"10 {_MX}.")),
            ("dest.example.", "MX", ()),
            (_MX + ".", "A", ()),
            (_MX + ".", "A", (_TARGET, "127.0.0.1")),
            (_MX + ".", "A", ("224.0.0.1",)),
            (_MX + ".", "A", ("192.88.99.2",)),
        ):
            with self.subTest(owner=owner, records=records), patch.dict(self.answers):
                if records:
                    self.add(owner, kind, *records)
                else:
                    del self.answers[owner, kind]
                self.resolver.resolve.reset_mock()
                with self.assertRaises(DeliveryRejected):
                    self.send()
                queries = {
                    call.args[0].to_text() for call in self.resolver.resolve.mock_calls
                }
                self.assertNotIn("backup.dest.example.", queries)
                self.assertNotIn("mx-z.dest.example.", queries)
                self.assertFalse(
                    any(
                        call.args[0].to_text() == "dest.example."
                        and call.args[1] != "MX"
                        for call in self.resolver.resolve.mock_calls
                    )
                )
        self.sock_factory.assert_not_called()

    def test_dns_alias_and_outage_fail_closed_without_exposing_remote_text(
        self,
    ) -> None:
        owner = _MX + "."
        with patch.dict(self.answers):
            address_answer = self.answers[owner, "A"]
            assert isinstance(address_answer, SimpleNamespace)
            self.answers[owner, "A"] = SimpleNamespace(
                canonical_name=dns.name.from_text("alias.dest.example."),
                rrset=address_answer.rrset,
            )
            with self.assertRaises(DeliveryRejected):
                self.send()
        for fault in (dns.exception.Timeout(_SECRET), OSError(_SECRET)):
            with self.subTest(fault=type(fault)), patch.dict(self.answers):
                self.answers[_REVERSE, "PTR"] = fault
                with self.assertRaisesRegex(DeliveryRejected, "^DNS lookup failed$"):
                    self.send()
        self.sock_factory.assert_not_called()

    def test_starttls_required_before_any_envelope_and_bad_certificate_is_rejected(
        self,
    ) -> None:
        for plain in (
            (b"220 greet\r\n", b"250 peer\r\n"),
            (b"220 greet\r\n", b"250 STARTTLS\r\n"),
            _PLAIN[:-1] + (b"454 unavailable\r\n",),
            _PLAIN[:-1] + (b"220 ready\r\n250 unsolicited plaintext\r\n",),
        ):
            with self.subTest(plain=plain):
                self.setup_sockets(plain=plain)
                with self.assertRaises(DeliveryRejected):
                    self.send()
                self.wrap_socket.assert_not_called()
                self.assertEqual(self.secure.sent, [])
                self.sock_factory.assert_called_once()
        self.setup_sockets()
        self.wrap_socket.side_effect = ssl.SSLCertVerificationError(_SECRET)
        with self.assertRaises(DeliveryRejected) as error:
            self.send()
        self.assertNotIn(_SECRET, str(error.exception))
        self.assertEqual(self.secure.sent, [])
        self.plain.close.assert_called_once_with()
        self.sock_factory.assert_called_once()

    def test_definite_failures_before_message_transfer_and_negative_final_reply(
        self,
    ) -> None:
        for stage, reply in (
            (0, b"550 post-TLS EHLO failed\r\n"),
            (1, b"550 sender denied\r\n"),
            (2, b"251 forwarding\r\n"),
            (2, TimeoutError(_SECRET)),
            (3, b"451 DATA denied\r\n"),
            (3, b""),
            (4, b"550 private fixture data\r\n"),
            (4, b"451 try later\r\n"),
        ):
            with self.subTest(stage=stage, reply=reply):
                self.setup_sockets(secure=_SECURE[:stage] + (reply,))
                with self.assertRaises(DeliveryRejected) as error:
                    self.send()
                self.assertNotIn(_SECRET, str(error.exception))
                self.assertNotIsInstance(error.exception, OSError)
                self.assertEqual(
                    any(
                        line.startswith(b"DKIM-Signature:") for line in self.secure.sent
                    ),
                    stage == 4,
                )
                self.sock_factory.assert_called_once()
        for operation in ("bind", "connect"):
            with self.subTest(operation=operation):
                self.setup_sockets()
                getattr(self.plain, operation).side_effect = OSError(_SECRET)
                with self.assertRaises(DeliveryRejected):
                    self.send()
                self.sock_factory.assert_called_once()
                self.assertEqual(self.plain.sent, [])

    def test_malformed_lost_or_timed_out_final_reply_is_ambiguous_without_retry(
        self,
    ) -> None:
        for reply in (
            b"",
            TimeoutError(_SECRET),
            b"unexpected\r\n",
            b"550 incomplete\n",
            b"550-unfinished\r\n",
            b"250-mixed\r\n550 rejected\r\n",
            b"251 unexpected success\r\n",
            b"550 " + 510 * b"a" + b"\r\n",
        ):
            with self.subTest(reply=reply):
                self.setup_sockets(secure=_SECURE[:-1] + (reply,))
                with self.assertRaisesRegex(
                    OSError, "^SMTP acceptance is unknown after DATA$"
                ):
                    self.send()
                self.sock_factory.assert_called_once()
                self.secure.close.assert_called_once_with()
        self.setup_sockets()
        self.secure.send_failure = OSError(_SECRET)
        with self.assertRaisesRegex(OSError, "^SMTP acceptance is unknown after DATA$"):
            self.send()
        self.sock_factory.assert_called_once()

    def test_close_failure_does_not_change_known_acceptance(self) -> None:
        self.secure.close.side_effect = OSError(_SECRET)
        self.send()
        self.sock_factory.assert_called_once()

    def test_kumo_authenticates_and_queues_one_signed_envelope_on_loopback(
        self,
    ) -> None:
        password = "abcdef01" * 8
        self.transport = replace(
            self.transport, delivery_transport="kumo", kumo_smtp_password=password
        )
        self.assertNotIn(password, repr(self.transport))
        self.enterContext(patch.object(smtp_submission, "ssl", direct_smtp.ssl))
        load_trust = self.enterContext(
            patch.object(self.context, "load_verify_locations")
        )
        self.setup_sockets(secure=_SECURE[:1] + (b"235 OK\r\n",) + _SECURE[1:])
        del self.answers["dest.example.", "MX"], self.answers[_MX + ".", "A"]
        self.send()

        self.sock_factory.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        self.plain.connect.assert_called_once_with(("127.0.0.1", 2525))
        self.plain.bind.assert_not_called()
        load_trust.assert_called_once_with(cafile="/etc/postline-os/kumo-smtp.crt")
        self.assertTrue(self.context.check_hostname)
        self.assertEqual(self.context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(self.context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.wrap_socket.assert_called_once_with(
            self.plain, server_hostname="127.0.0.1"
        )
        self.assertEqual(
            self.plain.sent, [b"EHLO outbound.sender.example\r\n", b"STARTTLS\r\n"]
        )
        self.secure.close.assert_called_once_with()
        ehlo, auth, sender, recipient, data, payload = self.secure.sent
        self.assertEqual(ehlo, b"EHLO outbound.sender.example\r\n")
        prefix, mechanism, response = auth.split()
        self.assertEqual((prefix, mechanism), (b"AUTH", b"PLAIN"))
        self.assertEqual(
            base64.b64decode(response), b"\0postline\0" + password.encode()
        )
        self.assertEqual(sender, b"MAIL FROM:<Pilot@sender.example>\r\n")
        self.assertEqual(recipient, b"RCPT TO:<Test+inbox@dest.example>\r\n")
        self.assertEqual(data, b"DATA\r\n")
        self.assertTrue(payload.endswith(b"\r\n.\r\n"))
        self.assertIn(b"\r\n..\r\n..Leading dot\r\n", payload)
        self.assertNotIn(password.encode(), payload)
        signed = re.sub(rb"(?m)^\.\.", b".", payload[:-3])
        self.assertTrue(
            dkim.verify(
                signed, dnsfunc=lambda name, timeout: self.dkim_record, minkey=2048
            )
        )
        self.assertEqual(self.resolver.resolve.call_count, 5)

    def test_kumo_fails_closed_on_auth_and_distinguishes_data_ambiguity(self) -> None:
        with self.assertRaises(DeliveryBlocked):
            replace(self.transport, delivery_transport="kumo")
        password = "1234abcd" * 8
        self.transport = replace(
            self.transport, delivery_transport="kumo", kumo_smtp_password=password
        )
        self.enterContext(patch.object(smtp_submission, "ssl", direct_smtp.ssl))
        self.enterContext(patch.object(self.context, "load_verify_locations"))
        self.setup_sockets(plain=_POSTFIX[:2])
        with self.assertRaisesRegex(DeliveryRejected, "STARTTLS is unavailable"):
            self.send()
        self.assertEqual(self.plain.sent, [b"EHLO outbound.sender.example\r\n"])
        self.wrap_socket.assert_not_called()

        self.setup_sockets()
        self.wrap_socket.side_effect = ssl.SSLCertVerificationError
        with self.assertRaisesRegex(DeliveryRejected, "before message transfer"):
            self.send()
        self.assertEqual(len(self.plain.sent), 2)
        self.assertFalse(self.secure.sent)
        self.wrap_socket.side_effect = None

        self.setup_sockets(secure=_SECURE[:1] + (f"535 {password}\r\n".encode(),))
        with self.assertRaisesRegex(
            DeliveryRejected, "^Kumo SMTP authentication rejected$"
        ):
            self.send()
        self.assertEqual(len(self.secure.sent), 2)
        self.sock_factory.assert_called_once()

        prefix = _SECURE[:1] + (b"235 OK\r\n",)
        for suffix, error, detail in (
            ((b"",), DeliveryRejected, "before message transfer"),
            (
                _SECURE[1:-1] + (b"550 denied\r\n",),
                DeliveryRejected,
                "message rejected",
            ),
            (_SECURE[1:-1] + (b"",), OSError, "acceptance is unknown after DATA"),
        ):
            with self.subTest(detail=detail):
                self.setup_sockets(secure=prefix + suffix)
                with self.assertRaisesRegex(error, detail):
                    self.send()
                self.sock_factory.assert_called_once()
                self.secure.close.assert_called_once_with()

    def test_postfix_queues_one_signed_envelope_on_numeric_loopback(self) -> None:
        self.transport = replace(self.transport, delivery_transport="postfix")
        self.setup_sockets(plain=_POSTFIX)
        self.plain.close.side_effect = OSError(_SECRET)
        del self.answers["dest.example.", "MX"], self.answers[_MX + ".", "A"]
        self.send()

        self.sock_factory.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        self.plain.connect.assert_called_once_with(("127.0.0.1", 25))
        self.plain.bind.assert_not_called()
        self.tls_factory.assert_not_called()
        self.plain.close.assert_called_once_with()
        self.assertEqual(
            self.plain.sent[:-1],
            [
                b"EHLO outbound.sender.example\r\n",
                b"MAIL FROM:<Pilot@sender.example>\r\n",
                b"RCPT TO:<Test+inbox@dest.example>\r\n",
                b"DATA\r\n",
            ],
        )
        data = self.plain.sent[-1]
        self.assertTrue(data.endswith(b"\r\n.\r\n"))
        self.assertIn(b"\r\n..\r\n..Leading dot\r\n", data)
        signed = re.sub(rb"(?m)^\.\.", b".", data[:-3])
        self.assertTrue(
            dkim.verify(
                signed, dnsfunc=lambda name, timeout: self.dkim_record, minkey=2048
            )
        )
        self.assertEqual(
            [
                (call.args[0].to_text(), call.args[1])
                for call in self.resolver.resolve.mock_calls
            ],
            [
                (_REVERSE, "PTR"),
                (_EHLO + ".", "A"),
                ("sender.example.", "TXT"),
                ("_dmarc.sender.example.", "TXT"),
                (_DKIM, "TXT"),
            ],
        )

    def test_postfix_requires_pilot_envelope_headers_and_sender_dns(self) -> None:
        with self.assertRaises(DeliveryBlocked):
            replace(self.transport, delivery_transport="relay")
        self.transport = replace(self.transport, delivery_transport="postfix")
        with self.assertRaises(DeliveryBlocked):
            self.send(recipient="other@dest.example")
        message = self.message()
        message["Bcc"] = "other@dest.example"
        with self.assertRaises(DeliveryBlocked):
            self.send(message)
        self.resolver_factory.assert_not_called()

        for query in (
            (_REVERSE, "PTR"),
            (_EHLO + ".", "A"),
            ("sender.example.", "TXT"),
            ("_dmarc.sender.example.", "TXT"),
            (_DKIM, "TXT"),
        ):
            with self.subTest(query=query), patch.dict(self.answers):
                del self.answers[query]
                with self.assertRaises(DeliveryBlocked):
                    self.send()
        self.sock_factory.assert_not_called()

    def test_postfix_classifies_definite_refusal_and_pre_data_disconnect(self) -> None:
        self.transport = replace(self.transport, delivery_transport="postfix")
        for stage, reply in (
            (0, b"421 private fixture data\r\n"),
            (3, b"550 recipient denied\r\n"),
            (4, b"451 DATA denied\r\n"),
            (4, b""),
            (5, b"451 private fixture data\r\n"),
            (5, b"550 private fixture data\r\n"),
        ):
            with self.subTest(stage=stage, reply=reply):
                self.setup_sockets(plain=_POSTFIX[:stage] + (reply,))
                self.plain.close.side_effect = OSError(_SECRET)
                with self.assertRaises(DeliveryRejected) as error:
                    self.send()
                self.assertNotIn(_SECRET, str(error.exception))
                self.assertEqual(
                    any(
                        line.startswith(b"DKIM-Signature:") for line in self.plain.sent
                    ),
                    stage == 5,
                )
                self.plain.close.assert_called_once_with()
                self.sock_factory.assert_called_once()

        self.setup_sockets(plain=_POSTFIX)
        self.plain.connect.side_effect = ConnectionRefusedError(_SECRET)
        with self.assertRaisesRegex(DeliveryRejected, "before message transfer"):
            self.send()
        self.assertEqual(self.plain.sent, [])
        self.plain.close.assert_called_once_with()
        self.sock_factory.assert_called_once()

    def test_postfix_data_loss_and_missing_acceptance_are_ambiguous(self) -> None:
        self.transport = replace(self.transport, delivery_transport="postfix")
        for reply in (
            b"",
            TimeoutError(_SECRET),
            b"250-unfinished\r\n",
            b"251 odd\r\n",
        ):
            with self.subTest(reply=reply):
                self.setup_sockets(plain=_POSTFIX[:-1] + (reply,))
                with self.assertRaisesRegex(
                    OSError, "^SMTP acceptance is unknown after DATA$"
                ):
                    self.send()
                self.sock_factory.assert_called_once()
                self.plain.close.assert_called_once_with()

        self.setup_sockets(plain=_POSTFIX)
        self.plain.send_failure = BrokenPipeError(_SECRET)
        with self.assertRaisesRegex(OSError, "^SMTP acceptance is unknown after DATA$"):
            self.send()
        self.sock_factory.assert_called_once()
        self.plain.close.assert_called_once_with()
