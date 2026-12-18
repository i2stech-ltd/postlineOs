import json
import sqlite3
import ssl
import subprocess
import sys
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from dataclasses import replace
from io import BytesIO, StringIO, TextIOWrapper
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import ANY, MagicMock, call, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from engine import postline
from engine.direct_smtp import DeliveryBlocked, DeliveryRejected, DirectSMTP

_SENDER = "transactional@outbound.example.com"
_RECIPIENT = "operator@inbox.example.com"
_PASSWORD = "abcd1234" * 8


class TerminalInput(StringIO):
    def isatty(self) -> bool:
        return True


@unittest.skipUnless(
    sys.platform == "linux", "installer requires GNU Bash and coreutils"
)
class InstallerConfigTest(unittest.TestCase):
    def check_config(self, recipients: str) -> subprocess.CompletedProcess[str]:
        directory = Path(self.enterContext(TemporaryDirectory()))
        config = directory / "config.env"
        config.write_text(
            f"POSTLINE_CF_ZONE_ID={'0' * 32}\nPOSTLINE_CF_TOKEN={'x' * 40}\n"
            f"POSTLINE_SENDER={_SENDER}\n{recipients}\n",
            encoding="ascii",
        )
        config.chmod(0o600)
        installer = Path(__file__).resolve().parents[1] / "deploy-postline-os.sh"
        return subprocess.run(
            ["bash", str(installer), "--check-config", str(config)],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_accepts_single_recipient_and_bounded_test_lists(self) -> None:
        extras = "one@first.example, two@second.example,\tthree@third.example"
        configs = (
            (f"POSTLINE_RECIPIENT={_RECIPIENT}", 1),
            (f"POSTLINE_TEST_RECIPIENTS= {_RECIPIENT}, {extras} ", 4),
            (
                f"POSTLINE_TEST_RECIPIENTS={extras},{_RECIPIENT}\nPOSTLINE_RECIPIENT={_RECIPIENT}",
                4,
            ),
        )
        for config, count in configs:
            with self.subTest(config=config):
                result = self.check_config(config)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(
                    f"Live recipient: {_RECIPIENT}; SMTP preflight inboxes: {count}.",
                    result.stdout,
                )
                self.assertIn("No network or service changes", result.stdout)

    def test_rejects_invalid_test_lists(self) -> None:
        prefix = "POSTLINE_TEST_RECIPIENTS="
        for config in (
            "",
            prefix + f"{_RECIPIENT},",
            prefix + f"{_RECIPIENT}, ,one@first.example",
            prefix + f"{_RECIPIENT},{_RECIPIENT.capitalize()}",
            prefix + f"{_RECIPIENT},{_SENDER.capitalize()}",
            prefix + f"{_RECIPIENT},User <u@example.com>",
            prefix + ",".join(f"{i}@example.com" for i in range(5)),
            prefix + f"{_RECIPIENT}\nPOSTLINE_RECIPIENT=other@example.com",
        ):
            with self.subTest(config=config):
                result = self.check_config(config)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("POSTLINE_TEST_RECIPIENTS", result.stderr)


class SourceIPv4Test(unittest.TestCase):
    def addresses(self, *values: str) -> bytes:
        return json.dumps(
            [{"addr_info": [{"family": "inet", "local": value} for value in values]}]
        ).encode()

    def test_detects_only_an_unambiguous_public_ipv4(self) -> None:
        with patch.object(
            postline.subprocess,
            "check_output",
            return_value=self.addresses(
                "10.0.0.5", "224.0.0.1", "192.0.2.5", "8.8.4.4"
            ),
        ):
            self.assertEqual(postline._detect_source_ipv4(), "8.8.4.4")

    def test_detection_rejects_nat_only_and_ambiguous_hosts(self) -> None:
        for values in (("10.0.0.5",), ("8.8.4.4", "1.1.1.1")):
            with (
                self.subTest(values=values),
                patch.object(
                    postline.subprocess,
                    "check_output",
                    return_value=self.addresses(*values),
                ),
                self.assertRaisesRegex(DeliveryBlocked, "POSTLINE_SOURCE_IPV4"),
            ):
                postline._detect_source_ipv4()


class PostlineTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.db = directory / "state.sqlite3"
        self.switch = directory / "sending-enabled"
        self.enterContext(patch.object(postline, "_STATE", self.db))
        self.enterContext(patch.object(postline, "_ENABLED", self.switch))
        postline.initialize_state()
        self.conn = self.enterContext(closing(sqlite3.connect(self.db)))
        transport = DirectSMTP(
            "mta.outbound.example.com",
            "8.8.4.4",
            _SENDER,
            "postline",
            directory / "dkim.pem",
            (_RECIPIENT,),
            delivery_transport="kumo",
            kumo_smtp_password=_PASSWORD,
        )
        self.settings = postline.Settings(transport, True)
        self.send = self.enterContext(patch.object(DirectSMTP, "send", autospec=True))

    def submit(self, key: str = "job-1", *, text: str = "Hello", enabled: bool = True):
        return postline._submit(
            self.conn, replace(self.settings, enabled=enabled), key, "Notice", text
        )

    def test_file_config_is_not_shell_or_environment_and_defaults_disabled(
        self,
    ) -> None:
        text = f"POSTLINE_SOURCE_IPV4=8.8.4.4\nPOSTLINE_SENDER={_SENDER}\nPOSTLINE_RECIPIENT={_RECIPIENT}\n"
        with patch.object(
            postline,
            "_read_private",
            side_effect=lambda path: (
                text if path == postline._CONFIG else _PASSWORD + "\n"
            ),
        ):
            settings = postline.Settings.load()
            self.assertFalse(settings.enabled)
            self.assertEqual(settings.transport.delivery_transport, "kumo")
            self.assertEqual(settings.recipient, _RECIPIENT)
            self.switch.touch()
            self.assertTrue(postline.Settings.load().enabled)
        for extra in (
            "POSTLINE_SENDER=user@example.com",
            "export POSTLINE_SENDER=someone",
            "STRIPE_SECRET_KEY=example",
        ):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                postline._read_config(text + extra)

    def run_command(
        self, args: list[str], stream: StringIO | TextIOWrapper, *, enabled: bool = True
    ) -> tuple[int, str]:
        output = StringIO()
        with (
            patch.object(
                postline.Settings,
                "load",
                return_value=replace(self.settings, enabled=enabled),
            ),
            patch.object(postline.sys, "stdin", stream),
            patch.object(postline.os, "umask"),
            redirect_stdout(output),
            redirect_stderr(output),
        ):
            result = postline.main(args)
        return result, output.getvalue()

    def test_compose_and_scripted_send_share_idempotency_and_envelope(self) -> None:
        self.switch.touch()
        result, output = self.run_command(
            ["compose", "--idempotency-key", "compose-1"],
            TerminalInput("Notice\nFirst line\n\nSecond line\n.\nSEND\n"),
        )
        self.assertEqual(result, 0, output)
        self.assertIn(_SENDER, output)
        self.assertIn(_RECIPIENT, output)
        self.assertIn("Submission key: compose-1", output)
        self.assertIn("accepted by KumoMTA, not an inbox receipt", output)
        self.assertEqual(
            self.send.call_args.kwargs, {"sender": _SENDER, "recipient": _RECIPIENT}
        )
        self.assertEqual(
            self.send.call_args.args[1].get_content(), "First line\n\nSecond line\n"
        )
        with TextIOWrapper(BytesIO(b"First line\n\nSecond line\n")) as body:
            result, output = self.run_command(
                ["send", "--subject", "Notice", "--idempotency-key", "compose-1"], body
            )
        self.assertEqual(result, 0, output)
        self.assertIn("existing attempt, no resend", output)
        self.send.assert_called_once()

    def test_compose_does_not_send_on_cancel_eof_or_non_terminal_input(self) -> None:
        self.switch.touch()
        for text in (
            "Notice\nHello\n.\n\n",
            "Notice\nHello\n.\nSEND",
            "Notice\nHello\n",
        ):
            with self.subTest(text=text):
                result, output = self.run_command(["compose"], TerminalInput(text))
                self.assertEqual(result, 0, output)
                self.assertIn("Cancelled", output)
        result, output = self.run_command(
            ["compose"], StringIO("Notice\nHello\n.\nSEND\n")
        )
        self.assertEqual(result, 1)
        self.assertIn("requires a terminal", output)
        self.assertEqual(postline._attempts(self.conn, 0), 0)
        self.send.assert_not_called()

    def test_compose_respects_disabled_suppressed_and_utf8_body_limits(self) -> None:
        draft = "Notice\nHello\n.\nSEND\n"
        result, output = self.run_command(
            ["compose"], TerminalInput(draft), enabled=False
        )
        self.assertEqual(result, 1)
        self.assertIn("disabled", output)
        result, output = self.run_command(["compose"], TerminalInput(draft))
        self.assertEqual(result, 1)
        self.assertIn("disabled", output)
        self.switch.touch()
        result, output = self.run_command(
            ["compose"], TerminalInput("Notice\n" + "é" * 8000 + "\n.\nSEND\n")
        )
        self.assertEqual(result, 1)
        self.assertIn("16000 UTF-8 bytes", output)
        with self.conn:
            self.conn.execute("INSERT INTO suppressions VALUES (?)", (_RECIPIENT,))
        result, output = self.run_command(["compose"], TerminalInput(draft))
        self.assertEqual(result, 1)
        self.assertIn("suppressed", output)
        self.assertEqual(postline._attempts(self.conn, 0), 0)
        self.send.assert_not_called()

    def test_disabled_suppressed_and_invalid_submission_never_call_transport(
        self,
    ) -> None:
        with self.assertRaisesRegex(DeliveryBlocked, "disabled"):
            self.submit(enabled=False)
        with self.conn:
            self.conn.execute("INSERT INTO suppressions VALUES (?)", (_RECIPIENT,))
        with self.assertRaisesRegex(DeliveryBlocked, "suppressed"):
            self.submit()
        with self.assertRaises(ValueError):
            self.submit(text="é" * 8001)
        self.assertEqual(postline._attempts(self.conn, 0), 0)
        self.send.assert_not_called()

    def test_submission_has_one_exact_envelope_and_idempotent_result(self) -> None:
        message_id, status, duplicate = self.submit()
        self.assertEqual((status, duplicate), ("submitted", False))
        self.assertEqual(self.submit(), (message_id, status, True))
        with self.assertRaisesRegex(ValueError, "different message"):
            self.submit(text="Other")
        self.send.assert_called_once()
        message = self.send.call_args.args[1]
        self.assertEqual(
            self.send.call_args.kwargs, {"sender": _SENDER, "recipient": _RECIPIENT}
        )
        self.assertEqual(message["Message-ID"], message_id)
        self.assertEqual(str(message["From"]), _SENDER)
        self.assertEqual(str(message["To"]), _RECIPIENT)
        self.assertEqual(message.get_content().strip(), "Hello")

    def test_send_outcomes_include_no_retry_and_count_towards_limits(self) -> None:
        self.send.side_effect = [OSError("uncertain"), DeliveryRejected("denied"), None]
        message_id, result, _ = self.submit()
        self.assertEqual(result, "unknown")
        self.assertEqual(self.submit(), (message_id, "unknown", True))
        self.assertEqual(self.submit("job-2")[1], "rejected")
        self.assertEqual(self.submit("job-3")[1], "submitted")
        with self.assertRaisesRegex(DeliveryBlocked, "limit"):
            self.submit("job-4")
        self.assertEqual(self.send.call_count, 3)

    def test_durable_monthly_cap_counts_attempts_even_outside_minute(self) -> None:
        with self.conn:
            self.conn.executemany(
                "INSERT INTO submissions VALUES (?, ?, ?, ?, 'unknown')",
                [(str(i), "fixture", str(i), 9000 + i) for i in range(30)],
            )
        with (
            patch.object(postline, "time", return_value=10_000),
            self.assertRaisesRegex(DeliveryBlocked, "limit"),
        ):
            self.submit()
        self.send.assert_not_called()

    def handoff_sessions(self) -> tuple[MagicMock, MagicMock, MagicMock, MagicMock]:
        unauthenticated, authenticated = MagicMock(), MagicMock()
        smtp = self.enterContext(
            patch.object(
                postline.smtplib, "SMTP", side_effect=[unauthenticated, authenticated]
            )
        )
        trust = self.enterContext(
            patch.object(postline.ssl.SSLContext, "load_verify_locations")
        )
        for session in (unauthenticated, authenticated):
            session.__enter__.return_value = session
            session.ehlo.return_value = (250, b"ok")
            session.rset.return_value = (250, b"ok")
            session.has_extn.return_value = False
        unauthenticated.mail.return_value = (250, b"")
        unauthenticated.rcpt.return_value = (550, b"")
        authenticated.auth.return_value = (235, b"")
        authenticated.mail.side_effect = [(550, b""), (250, b""), (250, b"")]
        authenticated.rcpt.side_effect = [(550, b""), (250, b"")]
        return smtp, trust, unauthenticated, authenticated

    def test_handoff_checks_distinct_sessions_and_never_sends_data(self) -> None:
        smtp, trust, unauthenticated, authenticated = self.handoff_sessions()
        postline._check_handoff(self.settings)
        self.assertEqual(
            smtp.call_args_list,
            [
                call(
                    "127.0.0.1",
                    2525,
                    local_hostname=self.settings.transport.ehlo,
                    timeout=4,
                )
            ]
            * 2,
        )
        trust.assert_called_once_with(cafile="/etc/postline-os/kumo-smtp.crt")
        unauthenticated.auth.assert_not_called()
        unauthenticated.mail.assert_called_once_with(_SENDER)
        unauthenticated.rcpt.assert_called_once_with(_RECIPIENT)
        self.assertEqual(
            authenticated.mail.call_args_list,
            [call("unapproved@outbound.example.com"), call(_SENDER), call(_SENDER)],
        )
        self.assertEqual(
            authenticated.rcpt.call_args_list,
            [call("unapproved@inbox.example.com"), call(_RECIPIENT)],
        )
        self.assertEqual(authenticated.auth.call_args.args[0], "PLAIN")
        self.assertEqual(
            authenticated.auth.call_args.args[1](), "\0postline\0" + _PASSWORD
        )
        for session in (unauthenticated, authenticated):
            context = session.starttls.call_args.kwargs["context"]
            self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(context.check_hostname)
            self.assertEqual(
                [item[0] for item in session.method_calls][:4],
                ["ehlo", "has_extn", "starttls", "ehlo"],
            )
            session.data.assert_not_called()
            session.sendmail.assert_not_called()
            session.__exit__.assert_called_once()
        self.assertEqual(authenticated.method_calls[4][0], "auth")
        self.send.assert_not_called()

    def test_handoff_fails_if_unauthenticated_recipient_is_accepted(self) -> None:
        smtp, _, unauthenticated, authenticated = self.handoff_sessions()
        unauthenticated.rcpt.return_value = (250, b"")
        with self.assertRaisesRegex(DeliveryRejected, "unauthenticated recipient"):
            postline._check_handoff(self.settings)
        smtp.assert_called_once()
        authenticated.auth.assert_not_called()
        self.send.assert_not_called()

    def test_handoff_requires_positive_authentication(self) -> None:
        _, _, _, authenticated = self.handoff_sessions()
        authenticated.auth.return_value = (503, b"")
        with self.assertRaisesRegex(DeliveryRejected, "did not confirm authentication"):
            postline._check_handoff(self.settings)
        authenticated.mail.assert_not_called()
        self.send.assert_not_called()

    def provisioning_checks(self) -> MagicMock:
        checks = MagicMock()
        for module, name in (
            (postline, "ensure_ptr"),
            (DirectSMTP, "probe_recipient"),
            (postline, "provision_dns"),
            (DirectSMTP, "_resolver"),
            (DirectSMTP, "_verify_forward"),
            (DirectSMTP, "_sender_key"),
            (postline, "verify_mx"),
        ):
            checks.attach_mock(self.enterContext(patch.object(module, name)), name)
        checks.provision_dns.return_value = "mx.example.com"
        return checks

    def provision(
        self,
        inbound_mx: str | None = "mx.example.com",
        *,
        test_recipients: tuple[str, ...] = (),
        **provider: str,
    ) -> str:
        return postline._provision_delivery(
            self.settings,
            zone_id="0" * 32,
            inbound_mx=inbound_mx,
            cf_token="token-fixture",
            test_recipients=test_recipients,
            **provider,
        )

    def write_dkim_key(self) -> None:
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.settings.transport.key_path.write_bytes(
            private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )

    def test_provisioning_checks_dns_and_tls_in_order_without_enabling_sends(
        self,
    ) -> None:
        self.write_dkim_key()
        checks = self.provisioning_checks()
        self.provision()
        self.assertEqual(
            checks.mock_calls,
            [
                call.ensure_ptr(source_ip="8.8.4.4", ehlo="mta.outbound.example.com"),
                call.probe_recipient(_RECIPIENT, tcp_only=True),
                call.provision_dns(
                    zone_id="0" * 32,
                    sender_domain="outbound.example.com",
                    ehlo="mta.outbound.example.com",
                    source_ip="8.8.4.4",
                    selector="postline",
                    dkim_txt=ANY,
                    inbound_mx="mx.example.com",
                    cf_token="token-fixture",
                ),
                call._resolver(),
                call._sender_key(checks._resolver.return_value, "outbound.example.com"),
                call.verify_mx(
                    sender_domain="outbound.example.com",
                    inbound_mx="mx.example.com",
                    source_ip="8.8.4.4",
                ),
                call.probe_recipient(_RECIPIENT, tcp_only=False),
            ],
        )
        self.assertTrue(
            checks.provision_dns.call_args.kwargs["dkim_txt"].startswith(
                "v=DKIM1; k=rsa; p="
            )
        )
        self.assertFalse(self.switch.exists())
        self.send.assert_not_called()

    def test_hetzner_ptr_runs_after_cloudflare_and_public_forward_dns(self) -> None:
        self.write_dkim_key()
        checks = self.provisioning_checks()
        self.assertEqual(
            self.provision(
                None, hetzner_server_id="123", hetzner_token="provider-fixture"
            ),
            "mx.example.com",
        )
        self.assertEqual(
            [invocation[0] for invocation in checks.mock_calls],
            [
                "probe_recipient",
                "provision_dns",
                "_resolver",
                "_verify_forward",
                "ensure_ptr",
                "_resolver",
                "_sender_key",
                "verify_mx",
                "probe_recipient",
            ],
        )
        checks.ensure_ptr.assert_called_once_with(
            source_ip="8.8.4.4",
            ehlo="mta.outbound.example.com",
            hetzner_server_id="123",
            hetzner_token="provider-fixture",
        )
        self.assertIsNone(checks.provision_dns.call_args.kwargs["inbound_mx"])
        checks.verify_mx.assert_called_once_with(
            sender_domain="outbound.example.com",
            inbound_mx="mx.example.com",
            source_ip="8.8.4.4",
        )
        self.assertFalse(self.switch.exists())
        self.send.assert_not_called()

    def test_unresolved_forward_dns_does_not_change_ptr(self) -> None:
        self.write_dkim_key()
        checks = self.provisioning_checks()
        checks._verify_forward.side_effect = DeliveryBlocked("Forward DNS not ready")
        with (
            patch.object(postline, "monotonic", side_effect=[0, 121]),
            self.assertRaisesRegex(DeliveryBlocked, "Forward DNS not ready"),
        ):
            self.provision(hetzner_server_id="123", hetzner_token="provider-fixture")
        checks.ensure_ptr.assert_not_called()
        self.send.assert_not_called()

    def test_incomplete_ptr_credentials_fail_before_network_activity(self) -> None:
        checks = self.provisioning_checks()
        with self.assertRaisesRegex(
            postline.PilotDNSError, "both Hetzner Cloud settings"
        ):
            self.provision(hetzner_server_id="123")
        self.assertEqual(checks.mock_calls, [])

    def test_bad_ptr_prevents_egress_probe_and_dns_changes(self) -> None:
        checks = self.provisioning_checks()
        checks.ensure_ptr.side_effect = postline.PilotDNSError("Set reverse DNS")
        with self.assertRaisesRegex(postline.PilotDNSError, "Set reverse DNS"):
            self.provision()
        checks.probe_recipient.assert_not_called()
        checks.provision_dns.assert_not_called()
        self.send.assert_not_called()

    def test_blocked_tcp_25_prevents_dns_changes(self) -> None:
        checks = self.provisioning_checks()
        checks.probe_recipient.side_effect = DeliveryRejected("connection failed")
        with self.assertRaisesRegex(
            DeliveryRejected, "Outbound TCP 25 preflight failed"
        ):
            self.provision()
        checks.probe_recipient.assert_called_once_with(_RECIPIENT, tcp_only=True)
        checks.provision_dns.assert_not_called()
        self.send.assert_not_called()

    def test_invalid_public_dns_prevents_the_final_tls_probe(self) -> None:
        self.write_dkim_key()
        checks = self.provisioning_checks()
        checks._sender_key.side_effect = DeliveryBlocked("DKIM record unavailable")
        with (
            patch.object(postline, "monotonic", side_effect=[0, 121]),
            self.assertRaisesRegex(DeliveryBlocked, "DKIM record unavailable"),
        ):
            self.provision()
        checks.probe_recipient.assert_called_once_with(_RECIPIENT, tcp_only=True)
        self.assertFalse(self.switch.exists())
        self.send.assert_not_called()

    def test_all_controlled_test_inboxes_are_probed_but_not_added_to_live_transport(
        self,
    ) -> None:
        self.write_dkim_key()
        checks = self.provisioning_checks()
        recipients = (_RECIPIENT, "operator@second.example", "operator@third.example")
        self.provision(test_recipients=recipients)
        self.assertEqual(
            checks.probe_recipient.call_args_list,
            [
                call(recipient, tcp_only=tcp_only)
                for tcp_only in (True, False)
                for recipient in recipients
            ],
        )
        self.assertEqual(self.settings.transport.recipients, (_RECIPIENT,))
        with self.assertRaises(DeliveryBlocked):
            self.settings.transport._envelope(_SENDER, recipients[1])
        self.assertFalse(self.switch.exists())
        self.send.assert_not_called()

    def test_invalid_test_inbox_list_prevents_network_activity(self) -> None:
        checks = self.provisioning_checks()
        for recipients in (
            ("other@example.com",),
            (_RECIPIENT, _RECIPIENT.capitalize()),
            (_RECIPIENT, _SENDER.capitalize()),
            (_RECIPIENT, ""),
            (_RECIPIENT, *(f"{i}@example.com" for i in range(4))),
        ):
            with (
                self.subTest(recipients=recipients),
                self.assertRaisesRegex(postline.PilotDNSError, "controlled inboxes"),
            ):
                self.provision(test_recipients=recipients)
        self.assertEqual(checks.mock_calls, [])
        self.send.assert_not_called()

    def test_failed_additional_mx_tls_blocks_readiness_after_tcp_25_connects(
        self,
    ) -> None:
        self.write_dkim_key()
        checks = self.provisioning_checks()
        checks.probe_recipient.side_effect = [
            *[("mx.example.com", "8.8.8.8")] * 3,
            DeliveryRejected("SMTP peer does not offer STARTTLS"),
        ]
        with self.assertRaisesRegex(
            DeliveryRejected,
            r"Outbound SMTP STARTTLS preflight failed for second\.example",
        ):
            self.provision(test_recipients=(_RECIPIENT, "user@second.example"))
        checks.verify_mx.assert_called_once()
        self.assertFalse(self.switch.exists())
        self.send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
