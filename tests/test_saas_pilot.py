from __future__ import annotations

import hashlib
import json
import os
import stat
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from dataclasses import replace
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, call, patch

import dkim
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from engine.direct_smtp import SMTPProbeResult
from saas import pilot

_MX = "mx.dest.example"
_TARGET = "1.1.1.1"
_MESSAGE_ID = "<123.456@notify.example.com>"
_PAYLOAD = b"signed payload\r\n"


def config() -> pilot.PilotConfig:
    return pilot.PilotConfig(
        cloudflare_zone_id="a" * 32,
        cloudflare_token="fixture-token",
        source_ip="8.8.4.4",
        sender="pilot@notify.example.com",
        inbound_mx="bounce.example.net",
        recipient="Test+inbox@dest.example",
        imap_host="imap.dest.example",
        imap_user="Test+inbox@dest.example",
        imap_password="fixture-password",
        authserv_id=_MX,
        dns_wait_seconds=1,
    )


class PilotConfigTest(unittest.TestCase):
    def test_manual_config_uses_no_inbound_or_recipient_credentials(self) -> None:
        payload = pilot._EXAMPLE | {
            "cloudflare_zone_id": "a" * 32,
            "cloudflare_token": "fixture-token",
            "source_ip": "8.8.4.4",
        }
        with patch.object(pilot, "_read_private", return_value=json.dumps(payload).encode()):
            settings = pilot._config(Path.cwd() / "pilot.json")
        self.assertTrue(settings.manual_receipt)
        self.assertEqual(settings.inbound_mx, "")
        self.assertEqual(settings.imap_password, "")
        self.assertEqual(settings.recipient, "consenting-tester@example.net")
        self.assertFalse(config().manual_receipt)
        for value in ("one@dest.example,two@dest.example", ["one@dest.example", "two@dest.example"]):
            with self.subTest(value=value), self.assertRaisesRegex(
                pilot.PilotError, "requires exactly one plain email address in recipient"
            ):
                replace(settings, recipient=value)

    def test_partial_imap_settings_do_not_silently_switch_to_manual(self) -> None:
        for key in ("imap_host", "imap_user", "imap_password", "authserv_id", "inbound_mx"):
            with self.subTest(key=key), self.assertRaisesRegex(
                pilot.PilotError, "Automatic receipt verification requires"
            ):
                replace(config(), **{key: ""})


class SMTPCheckCLITest(unittest.TestCase):
    args = [
        "pilot",
        "--check-smtp", "dest.example",
        "--source-ip", "8.8.4.4",
        "--ehlo", "mta.notify.example.com",
    ]

    def test_probe_reports_json_without_using_the_pilot_configuration(self) -> None:
        for stage, expected in (("verified", 0), ("starttls_capability", 1)):
            result = SMTPProbeResult("dest.example", stage, _MX, _TARGET)
            with (
                self.subTest(stage=stage),
                patch.object(pilot.sys, "argv", self.args),
                patch.object(pilot.sys, "platform", "win32"),
                patch.object(pilot, "probe_smtp", return_value=result) as probe,
                patch.object(pilot, "time", return_value=1_800_000_000),
                patch.object(pilot, "_config") as read_config,
                patch.object(pilot, "_sandbox") as sandbox,
                patch.object(pilot, "run_pilot") as send,
                redirect_stdout(StringIO()) as output,
            ):
                self.assertEqual(pilot.main(), expected)
                payload = json.loads(output.getvalue())
                self.assertEqual(
                    (payload["stage"], payload["mx"], payload["target"]),
                    (stage, _MX, _TARGET),
                )
                self.assertEqual(payload["source_ip"], "8.8.4.4")
                self.assertEqual(payload["ehlo"], "mta.notify.example.com")
                self.assertEqual(payload["checked_at"], 1_800_000_000)
                probe.assert_called_once_with(
                    "dest.example", source_ip="8.8.4.4", ehlo="mta.notify.example.com"
                )
                read_config.assert_not_called()
                sandbox.assert_not_called()
                send.assert_not_called()

    def test_probe_cannot_be_combined_with_a_send(self) -> None:
        with (
            patch.object(pilot.sys, "argv", [*self.args, "/root/pilot.json"]),
            patch.object(pilot, "probe_smtp") as probe,
            patch.object(pilot, "run_pilot") as send,
            redirect_stderr(StringIO()),
            self.assertRaises(SystemExit) as error,
        ):
            pilot.main()
        self.assertEqual(error.exception.code, 2)
        probe.assert_not_called()
        send.assert_not_called()


class TransportReportTest(unittest.TestCase):
    now = 1_800_000_000
    source_ip = "8.8.4.4"
    ehlo = "mta.notify.example.com"

    def setUp(self) -> None:
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.contacts = directory / "contacts.csv"
        self.probes = directory / "probes.jsonl"
        self.probes.write_text("", encoding="utf-8")
        self.enterContext(patch.object(pilot, "time", return_value=self.now))

    def test_cli_reports_only_fresh_observations_from_this_route_without_network(self) -> None:
        self.contacts.write_text(
            "Email,Name\nprivate1@Pass.example,A\nprivate2@pass.EXAMPLE,B\n"
            "private3@fail.example,C\nprivate4@stale.example,D\nprivate5@other.example,E\n"
            "private6@different-ehlo.example,F\nnot-an-address,G\nprivate7@extra.example,H,extra\n",
            encoding="utf-8-sig",
        )
        route = {"source_ip": self.source_ip, "ehlo": self.ehlo, "checked_at": self.now}
        verified = {"stage": "verified", "mx": _MX, "target": _TARGET}
        records = [
            route | verified | {"domain": "pass.example"},
            route | verified | {"domain": "fail.example", "stage": "starttls_capability"},
            route | verified | {"domain": "fail.example", "checked_at": self.now - 1},
            route | verified | {"domain": "stale.example", "checked_at": self.now - 86401},
            route | verified | {"domain": "other.example", "source_ip": "8.8.8.8"},
            route | verified | {"domain": "different-ehlo.example", "ehlo": "other.example"},
        ]
        self.probes.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")
        args = [
            "pilot", "--report-transport", str(self.contacts), "--probe-results", str(self.probes),
            "--source-ip", self.source_ip, "--ehlo", self.ehlo,
        ]
        with (
            patch.object(pilot.sys, "argv", args),
            patch.object(pilot, "probe_smtp") as probe,
            patch.object(pilot, "_config") as read_config,
            patch.object(pilot, "run_pilot") as send,
            redirect_stdout(StringIO()) as output,
        ):
            self.assertEqual(pilot.main(), 0)
        probe.assert_not_called()
        read_config.assert_not_called()
        send.assert_not_called()
        self.assertNotIn("private", output.getvalue())
        report = json.loads(output.getvalue())
        self.assertEqual(report["invalid_rows"], 2)
        self.assertEqual(
            [(entry["domain"], entry["rows"], entry["status"]) for entry in report["domains"]],
            [
                ("pass.example", 2, "tls_verified"),
                ("fail.example", 1, "not_verified"),
                ("different-ehlo.example", 1, "not_checked"),
                ("other.example", 1, "not_checked"),
                ("stale.example", 1, "not_checked"),
            ],
        )
        self.assertEqual(report["domains"][0]["mx"], _MX)
        self.assertEqual(report["domains"][0]["target"], _TARGET)
        self.assertEqual(report["domains"][1]["stage"], "starttls_capability")
        self.assertIsNone(report["domains"][2]["mx"])

    def test_caps_input_at_100000_contact_rows(self) -> None:
        self.contacts.write_text("email\n" + "recipient@dest.example\n" * 100_000, encoding="utf-8")
        scope = {"source_ip": self.source_ip, "ehlo": self.ehlo}
        report = pilot._transport_report(self.contacts, self.probes, **scope)
        self.assertEqual(report["domains"][0]["rows"], 100_000)
        with self.contacts.open("a", encoding="utf-8") as handle:
            handle.write("extra@dest.example\n")
        with self.assertRaisesRegex(ValueError, "exceeds 100,000 rows"):
            pilot._transport_report(self.contacts, self.probes, **scope)

    def test_rejects_ambiguous_email_columns(self) -> None:
        self.contacts.write_text("Email,email\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "exactly one email column"):
            pilot._transport_report(
                self.contacts, self.probes, source_ip=self.source_ip, ehlo=self.ehlo
            )


class MailPilotTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = config()
        self.state = Path(self.enterContext(TemporaryDirectory()))
        self.marker = self.state / "pilot-attempt.json"
        self.key = self.state / f"pilot-{self.config.selector}.{self.config.domain}.pem"
        self.key.write_bytes(b"fixture private key")
        self.key_digest = hashlib.sha256(self.key.read_bytes()).hexdigest()
        self.calls = Mock()
        self.patch_pilot("_CONFIG", self.state)
        self.patch_pilot("_sandbox", self.calls.sandbox)
        self.patch_pilot("check_mailbox", self.calls.check_mailbox)
        self.patch_pilot("_read_private", Path.read_bytes)
        self.patch_pilot("_install_identity", self.calls.install_identity)
        self.patch_pilot("_write_once", self.write_once)
        self.patch_pilot("_key", self.calls.key)
        self.calls.key.return_value = "fixture public key"
        self.patch_pilot("DirectSMTP", self.calls.engine)
        self.engine = self.calls.engine.return_value
        self.engine.source_ip = self.config.source_ip
        self.engine.selector = self.config.selector
        self.engine.probe_recipient.return_value = (_MX, _TARGET)
        self.engine.signed_message.return_value = _PAYLOAD
        self.patch_pilot("provision_dns", self.calls.dns)
        self.patch_pilot("ensure_ptr", self.calls.ptr)
        self.patch_pilot("verify_mx", self.calls.mx)
        self.patch_pilot("verify_send_only_domain", self.calls.sender_a)
        self.patch_pilot("_mta", self.calls.mta)
        self.calls.mta.return_value = nullcontext(self.state)
        self.patch_pilot("_command", self.calls.command)
        self.patch_pilot("_receipt", self.calls.receipt)
        self.patch_pilot("make_msgid", Mock(return_value=_MESSAGE_ID))
        self.patch_pilot("_sync_directory", Mock())
        self.output = self.enterContext(redirect_stdout(StringIO()))

    def patch_pilot(self, name: str, value: object) -> None:
        self.enterContext(patch.object(pilot, name, value))

    def write_once(self, path: Path, data: bytes) -> None:
        self.calls.write(path)
        with path.open("xb") as file:
            file.write(data)

    def test_target_is_probed_and_dns_validated_before_one_local_submission(
        self,
    ) -> None:
        pilot.run_pilot(self.config)
        self.assertEqual(
            [event[0] for event in self.calls.mock_calls],
            [
                "sandbox",
                "check_mailbox",
                "engine",
                "engine().probe_recipient",
                "key",
                "dns",
                "ptr",
                "mx",
                "engine().signed_message",
                "engine().probe_recipient",
                "mta",
                "write",
                "command",
                "receipt",
                "install_identity",
            ],
        )
        self.calls.check_mailbox.assert_called_once_with(
            host=self.config.imap_host,
            user=self.config.imap_user,
            password=self.config.imap_password,
            mailbox=self.config.mailbox,
        )
        self.assertEqual(
            self.engine.probe_recipient.call_args_list,
            [call(self.config.recipient, tcp_only=True), call(self.config.recipient)],
        )
        self.calls.command.assert_called_once_with(
            "/usr/sbin/sendmail",
            "-C",
            str(self.state),
            "-G",
            "-i",
            "-N",
            "never",
            "-f",
            self.config.sender,
            "--",
            self.config.recipient,
            data=_PAYLOAD,
        )
        self.calls.mta.assert_called_once_with(self.config, _MX, _TARGET)
        self.calls.receipt.assert_called_once_with(self.config, _MESSAGE_ID)
        self.assertEqual(
            json.loads(self.marker.read_bytes())["message_id"], _MESSAGE_ID
        )
        self.calls.install_identity.assert_called_once_with(
            self.config, self.key, self.key_digest
        )

    def test_global_key_and_email_are_passed_only_to_dns_provisioning(self) -> None:
        legacy = replace(
            self.config,
            cloudflare_token="",
            cloudflare_global_key="cfk_fixture",
            cloudflare_email="owner@example.com",
        )
        pilot.run_pilot(legacy)
        dns_args = self.calls.dns.call_args.kwargs
        self.assertEqual(dns_args["cf_token"], "")
        self.assertEqual(dns_args["cf_global_key"], "cfk_fixture")
        self.assertEqual(dns_args["cf_email"], "owner@example.com")
        self.assertEqual(dns_args["sender_domain"], "notify.example.com")
        with self.assertRaisesRegex(
            pilot.PilotError, "Use only a Cloudflare API token"
        ):
            replace(legacy, cloudflare_token="fixture-token")

    def test_unconfirmed_inbox_does_not_install_sender_defaults(self) -> None:
        self.calls.receipt.side_effect = pilot.PilotReceiptError("not authenticated")
        with self.assertRaisesRegex(pilot.PilotReceiptError, "not authenticated"):
            pilot.run_pilot(self.config)
        self.assertTrue(self.marker.is_file())
        self.calls.install_identity.assert_not_called()

    def test_unavailable_inbox_does_not_provision_or_consume_the_attempt(self) -> None:
        self.calls.check_mailbox.side_effect = pilot.PilotReceiptError("no access")
        with self.assertRaisesRegex(pilot.PilotReceiptError, "no access"):
            pilot.run_pilot(self.config)
        self.assertEqual(
            [event[0] for event in self.calls.mock_calls], ["sandbox", "check_mailbox"]
        )
        self.assertFalse(self.marker.exists())

    def test_blocked_egress_does_not_change_dns_or_create_an_attempt(self) -> None:
        self.engine.probe_recipient.side_effect = TimeoutError("socket timed out")
        with self.assertRaisesRegex(pilot.PilotError, "TCP 25 preflight failed"):
            pilot.run_pilot(self.config)
        self.calls.key.assert_not_called()
        self.calls.dns.assert_not_called()
        self.calls.command.assert_not_called()
        self.assertFalse(self.marker.exists())

    def test_missing_ptr_blocks_before_mta_start(self) -> None:
        self.engine.signed_message.side_effect = pilot.DeliveryBlocked("PTR mismatch")
        self.patch_pilot("monotonic", Mock(side_effect=(0, 1)))
        with self.assertRaisesRegex(
            pilot.PilotError, "DNS did not become ready: PTR mismatch"
        ):
            pilot.run_pilot(self.config)
        self.calls.mta.assert_not_called()
        self.calls.command.assert_not_called()
        self.assertFalse(self.marker.exists())

    def test_failed_handoff_can_only_resume_inbox_check(self) -> None:
        self.calls.command.side_effect = pilot.PilotError("handoff unconfirmed")
        with self.assertRaisesRegex(pilot.PilotError, "handoff unconfirmed"):
            pilot.run_pilot(self.config)
        self.calls.reset_mock()
        pilot.run_pilot(self.config)
        self.assertEqual(
            self.calls.mock_calls,
            [
                call.sandbox(self.config),
                call.receipt(self.config, _MESSAGE_ID),
                call.install_identity(self.config, self.key, self.key_digest),
            ],
        )

        new_config = replace(self.config, recipient="other@dest.example")
        self.calls.reset_mock()
        changed = self.marker.read_bytes()
        with self.assertRaisesRegex(pilot.PilotError, "does not match"):
            pilot.run_pilot(new_config)
        self.assertEqual(self.calls.mock_calls, [call.sandbox(new_config)])
        self.assertEqual(self.marker.read_bytes(), changed)

    def manual_config(self, *, inbound_mx: str = "") -> pilot.PilotConfig:
        return replace(
            self.config,
            inbound_mx=inbound_mx,
            imap_host="",
            imap_user="",
            imap_password="",
            authserv_id="",
        )

    def test_manual_mode_requires_tls_before_creating_a_key_or_touching_dns(self) -> None:
        settings = self.manual_config()
        for error, expected in (
            (pilot.DeliveryRejected("SMTP peer does not offer STARTTLS"), "does not offer STARTTLS"),
            (TimeoutError(), "check the VPS mail route"),
        ):
            with self.subTest(error=type(error).__name__):
                self.calls.reset_mock()
                self.engine.probe_recipient.side_effect = error
                with self.assertRaisesRegex(pilot.PilotError, "STARTTLS preflight failed:?.*" + expected):
                    pilot.run_pilot(settings)
                self.engine.probe_recipient.assert_called_once_with(settings.recipient)
                self.calls.key.assert_not_called()
                self.calls.dns.assert_not_called()
                self.calls.ptr.assert_not_called()
                self.engine.send.assert_not_called()
                self.assertFalse(self.marker.exists())

    def test_manual_mode_sends_once_and_replays_acceptance_without_network(self) -> None:
        settings = self.manual_config()

        def submit(message: EmailMessage, *, sender: str, recipient: str) -> None:
            state = json.loads(self.marker.read_bytes())
            self.assertEqual(state["smtp_outcome"], "unknown")
            self.assertEqual(str(message["Message-ID"]), _MESSAGE_ID)
            self.assertEqual(sender, settings.sender)
            self.assertEqual(recipient, settings.recipient)

        self.engine.send.side_effect = submit
        pilot.run_pilot(settings)
        self.assertEqual(self.calls.engine.call_args.args[-2:], ((settings.recipient,), "direct"))
        self.assertIsNone(self.calls.dns.call_args.kwargs["inbound_mx"])
        self.calls.mx.assert_not_called()
        self.calls.sender_a.assert_called_once_with(
            sender_domain=settings.domain, source_ip=settings.source_ip
        )
        self.calls.check_mailbox.assert_not_called()
        self.calls.receipt.assert_not_called()
        self.calls.mta.assert_not_called()
        self.calls.install_identity.assert_not_called()
        self.engine.send.assert_called_once()
        state = self.marker.read_bytes()
        self.assertEqual(json.loads(state)["smtp_outcome"], "accepted")
        self.assertIn("Receiving SMTP server accepted", self.output.getvalue())
        self.assertIn("Inbox delivery is unverified", self.output.getvalue())
        self.assertNotIn("fixture-token", state.decode())

        self.calls.reset_mock()
        pilot.run_pilot(settings)
        self.assertEqual(self.calls.mock_calls, [call.sandbox(settings)])
        self.assertEqual(self.marker.read_bytes(), state)
        for changed in (self.config, replace(settings, recipient="other@dest.example")):
            self.calls.reset_mock()
            with self.subTest(changed=changed.recipient), self.assertRaisesRegex(
                pilot.PilotError, "does not match"
            ):
                pilot.run_pilot(changed)
            self.assertEqual(self.calls.mock_calls, [call.sandbox(changed)])

    def test_manual_mode_verifies_an_explicit_reply_mx_without_imap(self) -> None:
        settings = self.manual_config(inbound_mx=self.config.inbound_mx)
        pilot.run_pilot(settings)
        self.assertEqual(self.calls.dns.call_args.kwargs["inbound_mx"], settings.inbound_mx)
        self.calls.mx.assert_called_once_with(
            sender_domain=settings.domain,
            inbound_mx=settings.inbound_mx,
            source_ip=settings.source_ip,
        )
        self.calls.check_mailbox.assert_not_called()
        self.calls.receipt.assert_not_called()

    def test_manual_timeout_or_negative_reply_does_not_resend(self) -> None:
        settings = self.manual_config()
        for error, outcome, feedback in (
            (TimeoutError("after DATA"), "unknown", "is unknown"),
            (pilot.DeliveryRejected("message rejected", smtp_code=451), "not_accepted", "temporarily refused"),
            (pilot.DeliveryRejected("message rejected", smtp_code=550), "not_accepted", "did not accept"),
        ):
            with self.subTest(feedback=feedback):
                self.calls.reset_mock()
                self.engine.send.side_effect = error
                with self.assertRaisesRegex(pilot.PilotError, feedback):
                    pilot.run_pilot(settings)
                saved = json.loads(self.marker.read_bytes())
                self.assertEqual(saved["smtp_outcome"], outcome)
                self.assertEqual(saved.get("smtp_code"), getattr(error, "smtp_code", None))
                self.engine.send.assert_called_once()
                self.calls.install_identity.assert_not_called()
                self.calls.reset_mock()
                with self.assertRaisesRegex(pilot.PilotError, feedback):
                    pilot.run_pilot(settings)
                self.assertEqual(self.calls.mock_calls, [call.sandbox(settings)])
                self.marker.unlink()

    def test_invalid_sandbox_never_contacts_providers(self) -> None:
        self.calls.sandbox.side_effect = pilot.PilotError("sandbox modified")
        with self.assertRaisesRegex(pilot.PilotError, "sandbox modified"):
            pilot.run_pilot(self.config)
        self.assertEqual(self.calls.mock_calls, [call.sandbox(self.config)])


class PilotMessageTest(unittest.TestCase):
    def test_signed_payload_has_expected_mime_and_signed_body(self) -> None:
        settings = config()
        directory = Path(self.enterContext(TemporaryDirectory()))
        path = directory / "pilot.pem"
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        path.write_bytes(pem)
        with patch.object(pilot, "_read_private", Path.read_bytes):
            record = pilot._key(path).encode("ascii")
        engine = pilot.DirectSMTP(
            settings.ehlo,
            settings.source_ip,
            settings.sender,
            settings.selector,
            path,
            (settings.recipient,),
        )
        with (
            patch.object(pilot.DirectSMTP, "_resolver"),
            patch.object(pilot.DirectSMTP, "_sender_key", return_value=pem),
        ):
            wire = engine.signed_message(
                pilot._message(settings, _MESSAGE_ID),
                sender=settings.sender,
                recipient=settings.recipient,
            )

        def dnsfunc(name: bytes, timeout: int = 5) -> bytes:
            self.assertEqual(name, b"pilot._domainkey.notify.example.com.")
            return record

        self.assertTrue(dkim.verify(wire, dnsfunc=dnsfunc, minkey=2048))
        self.assertFalse(
            dkim.verify(
                wire.replace(b"One setup message", b"Two setup messages"),
                dnsfunc=dnsfunc,
            )
        )
        self.assertNotIn(b"\n", wire.replace(b"\r\n", b""))
        parsed = BytesParser(policy=policy.default).parsebytes(wire)
        self.assertEqual(parsed["From"], settings.sender)
        self.assertEqual(parsed["To"], settings.recipient)
        self.assertEqual(parsed["Message-ID"], _MESSAGE_ID)
        self.assertEqual(parsed["Subject"], "PostLineOs setup: delivery verification")
        self.assertEqual(parsed.get_content_type(), "text/plain")
        self.assertEqual(parsed["Content-Transfer-Encoding"], "quoted-printable")
        self.assertEqual(
            parsed.get_content().rstrip("\r\n"),
            "One setup message to verify this VPS and its sender authentication.",
        )
        self.assertNotIn("Bcc", parsed)
        self.assertNotIn("Cc", parsed)


class InstallIdentityTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = config()
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.key = self.directory / "pilot.pem"
        self.key.write_bytes(b"fixture private key")
        self.digest = hashlib.sha256(self.key.read_bytes()).hexdigest()
        self.env = self.directory / "app.env"
        self.env.write_bytes(pilot._SANDBOX)
        self.installed_key = self.directory / "sender.dkim.pem"
        self.enterContext(
            patch.multiple(pilot, _BASE=self.directory, _CONFIG=self.directory)
        )
        self.enterContext(
            patch.object(
                pilot, "_read_private", side_effect=lambda path, **_: path.read_bytes()
            )
        )
        self.enterContext(patch.object(pilot, "_sync_directory"))
        self.enterContext(patch.object(pilot, "_service_gid", return_value=123))
        self.chown = self.enterContext(patch.object(os, "chown", create=True))
        self.command = self.enterContext(patch.object(pilot, "_command"))
        self.enterContext(redirect_stdout(StringIO()))

    def test_verified_identity_is_loaded_by_settings_without_switching_on_delivery(
        self,
    ) -> None:
        from saas.config import Settings

        pilot._install_identity(self.config, self.key, self.digest)
        self.assertEqual(self.installed_key.read_bytes(), self.key.read_bytes())
        self.chown.assert_called_once()
        self.assertEqual(self.chown.call_args.args[1:], (0, 123))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.installed_key.stat().st_mode), 0o640)
            self.assertEqual(stat.S_IMODE(self.env.stat().st_mode), 0o600)
        env = dict(
            line.split("=", 1)
            for line in self.env.read_text(encoding="ascii").splitlines()
        )
        with patch.dict(os.environ, env, clear=True):
            settings = Settings.from_env()
        self.assertEqual(settings.direct_sender, self.config.sender)
        self.assertEqual(settings.direct_ehlo, self.config.ehlo)
        self.assertEqual(settings.direct_source_ip, self.config.source_ip)
        self.assertEqual(settings.direct_dkim_selector, self.config.selector)
        self.assertEqual(Path(settings.direct_dkim_key_file), self.installed_key)
        self.assertEqual(settings.direct_recipients, (self.config.recipient,))
        self.assertEqual(settings.live_domains, (self.config.domain,))
        self.assertFalse(settings.live_sending)
        self.assertIsNone(settings.live_pilot)
        self.assertEqual(settings.delivery_transport, "postfix")
        self.assertFalse(any("CLOUDFLARE" in name or "IMAP" in name for name in env))
        self.command.assert_called_once_with(
            "/usr/bin/systemctl",
            "restart",
            "sendpower-api.service",
            "sendpower-worker.service",
            timeout=45,
        )
        pilot._install_identity(self.config, self.key, self.digest)
        self.chown.assert_called_once()

    def test_verified_identity_preserves_managed_dashboard_settings(self) -> None:
        from saas.config import Settings

        public_origin = "https://dashboard.example.com"
        dashboard = (
            f"SAAS_PUBLIC_ORIGIN={public_origin}\nSAAS_TRUST_LOOPBACK_PROXY=true\n"
        ).encode("ascii")
        self.env.write_bytes(pilot._SANDBOX.split(b"\n", 1)[1] + dashboard)
        pilot._install_identity(self.config, self.key, self.digest)

        current = self.env.read_bytes()
        self.assertIn(dashboard, current)
        self.assertEqual(pilot._sandbox_environment(current), pilot._identity_env(self.config))
        env = dict(line.split("=", 1) for line in current.decode("ascii").splitlines())
        with patch.dict(os.environ, env, clear=True):
            settings = Settings.from_env()
        self.assertEqual(settings.public_origin, public_origin)
        self.assertTrue(settings.trust_loopback_proxy)
        self.assertEqual(settings.direct_recipients, (self.config.recipient,))
        self.assertFalse(settings.live_sending)
        pilot._install_identity(self.config, self.key, self.digest)
        self.assertEqual(self.env.read_bytes(), current)

    def test_invalid_dashboard_settings_do_not_bypass_sandbox_gate(self) -> None:
        base = pilot._SANDBOX.split(b"\n", 1)[1]
        for settings in (
            b"SAAS_PUBLIC_ORIGIN=https://dashboard.example.com\n",
            b"SAAS_PUBLIC_ORIGIN=https://dashboard.example.com\nSAAS_TRUST_LOOPBACK_PROXY=false\n",
            b"SAAS_PUBLIC_ORIGIN=https://dashboard.example.com/\nSAAS_TRUST_LOOPBACK_PROXY=true\n",
            b"SAAS_PUBLIC_ORIGIN=https://dashboard.example.com\nSAAS_TRUST_LOOPBACK_PROXY=true\nSAAS_LIVE_SENDING=true\n",
        ):
            with self.subTest(settings=settings):
                self.env.write_bytes(base + settings)
                with self.assertRaisesRegex(pilot.PilotError, "modified"):
                    pilot._install_identity(self.config, self.key, self.digest)
        self.assertFalse(self.installed_key.exists())
        self.command.assert_not_called()

    def test_modified_environment_or_key_is_not_replaced(self) -> None:
        with self.assertRaisesRegex(pilot.PilotError, "no longer matches"):
            pilot._install_identity(self.config, self.key, "0" * 64)
        self.env.write_bytes(pilot._SANDBOX + b"CUSTOM_SETTING=value\n")
        with self.assertRaisesRegex(pilot.PilotError, "modified"):
            pilot._install_identity(self.config, self.key, self.digest)
        self.assertFalse(self.installed_key.exists())
        self.env.write_bytes(pilot._SANDBOX)
        self.installed_key.write_bytes(b"other DKIM key")
        with self.assertRaisesRegex(pilot.PilotError, "unrelated DKIM key"):
            pilot._install_identity(self.config, self.key, self.digest)
        self.assertEqual(self.installed_key.read_bytes(), b"other DKIM key")
        self.assertEqual(self.env.read_bytes(), pilot._SANDBOX)
        self.command.assert_not_called()


class IsolatedMtaTest(unittest.TestCase):
    def test_unix_pickup_and_cleanup_without_listener_and_stop_on_failure(self) -> None:
        directory = Path(self.enterContext(TemporaryDirectory()))
        pickup = directory / "queue" / "public" / "pickup"
        real_stat = Path.stat

        def path_stat(path: Path, **kwargs: bool) -> os.stat_result:
            if path == pickup:
                return os.stat_result((stat.S_IFSOCK,) + (0,) * 9)
            return real_stat(path, **kwargs)

        self.enterContext(patch.object(Path, "stat", path_stat))
        self.enterContext(
            patch.object(
                pilot, "TemporaryDirectory", return_value=nullcontext(str(directory))
            )
        )
        command = self.enterContext(patch.object(pilot, "_command"))
        command.return_value.returncode = 0

        def run_command(*args: str, **kwargs: object) -> Mock:
            if args == ("/usr/sbin/postfix", "-c", str(directory), "check"):
                self.assertTrue((directory / "queue").is_dir())
            return command.return_value

        command.side_effect = run_command
        with (
            self.assertRaisesRegex(pilot.PilotReceiptError, "unconfirmed"),
            pilot._mta(config(), _MX, _TARGET),
        ):
            main = (directory / "main.cf").read_text(encoding="ascii")
            for setting in (
                "relayhost =\n",
                "authorized_submit_users = root\n",
                "smtp_bind_address = 8.8.4.4\n",
                "smtp_bind_address_enforce = yes\n",
                "smtp_helo_name = mta.notify.example.com\n",
                "smtp_tls_security_level = verify\n",
                f"smtp_tls_verify_cert_match = {_MX}\n",
                "maximal_queue_lifetime = 0s\n",
                "default_transport = discard:",
            ):
                self.assertIn(setting, main)
            services = [
                line.split()
                for line in (directory / "master.cf")
                .read_text(encoding="ascii")
                .splitlines()
            ]
            self.assertTrue(all(service[1] == "unix" for service in services))
            self.assertIn(
                ["pickup", "unix", "n"], [service[:3] for service in services]
            )
            self.assertIn(
                ["cleanup", "unix", "n"], [service[:3] for service in services]
            )
            self.assertEqual(
                (directory / "transport").read_text(encoding="ascii"),
                r"/^Test\+inbox@dest\.example$/i smtp:[1.1.1.1]:25" + "\n",
            )
            raise pilot.PilotReceiptError("unconfirmed")
        start = command.call_args_list[1].args
        self.assertIn("--property=RuntimeMaxSec=90s", start)
        self.assertEqual(
            start[-4:], ("/usr/sbin/postfix", "-c", str(directory), "start-fg")
        )
        command.assert_called_with(
            "/usr/bin/systemctl", "stop", f"{directory.name}.service", check=False
        )
