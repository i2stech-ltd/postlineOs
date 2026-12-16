from __future__ import annotations

import hashlib
import json
import os
import stat
import unittest
from contextlib import nullcontext, redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, call, patch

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
        self.patch_pilot("_mta", self.calls.mta)
        self.calls.mta.return_value = nullcontext(self.state)
        self.patch_pilot("_command", self.calls.command)
        self.patch_pilot("_receipt", self.calls.receipt)
        self.patch_pilot("make_msgid", Mock(return_value=_MESSAGE_ID))
        self.enterContext(redirect_stdout(StringIO()))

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

    def test_invalid_sandbox_never_contacts_providers(self) -> None:
        self.calls.sandbox.side_effect = pilot.PilotError("sandbox modified")
        with self.assertRaisesRegex(pilot.PilotError, "sandbox modified"):
            pilot.run_pilot(self.config)
        self.assertEqual(self.calls.mock_calls, [call.sandbox(self.config)])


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
