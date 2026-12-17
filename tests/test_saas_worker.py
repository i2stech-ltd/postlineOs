import os
import smtplib
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from email.message import EmailMessage
from email.parser import BytesParser
from email.policy import SMTP
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, patch

from engine import direct_smtp
from saas import worker
from saas.config import Settings
from saas.db import Database


class WorkerTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = self.enterContext(TemporaryDirectory())
        self.db = Database(Path(folder) / "worker.sqlite3")
        self.db.initialize()
        self.now = 1_800_000_000
        self.clock = self.enterContext(
            patch.object(worker, "time", return_value=self.now)
        )
        self.key_file = Path(folder) / "pilot.key"
        self.key_file.write_bytes(b"mock key")
        self.settings = Settings(
            live_sending=True,
            live_domains=("sender.example",),
            direct_ehlo="outbound.sender.example",
            direct_source_ip="8.8.4.4",
            direct_sender="service@sender.example",
            direct_dkim_selector="pilot",
            direct_dkim_key_file=self.key_file,
            direct_recipients=(
                "person@destination.example",
                "second@destination.example",
            ),
        )
        with closing(self.db.connect()) as conn, conn:
            conn.execute("""CREATE TABLE billing_subscriptions (
                tenant_id TEXT PRIMARY KEY REFERENCES tenants(id),
                stripe_customer_id TEXT UNIQUE, stripe_subscription_id TEXT UNIQUE,
                status TEXT NOT NULL, current_period_end INTEGER NOT NULL
            )""")
            for tenant in ("a", "b"):
                conn.execute(
                    "INSERT INTO tenants (id, name, email) VALUES (?, ?, ?)",
                    (tenant, tenant, f"{tenant}@example.test"),
                )
                conn.execute(
                    "INSERT INTO sending_domains (tenant_id, domain, token, verified_at) VALUES (?, ?, ?, ?)",
                    (tenant, "sender.example", "proof-token", self.now - 1),
                )
                conn.execute(
                    "INSERT INTO billing_subscriptions VALUES (?, ?, ?, 'active', ?)",
                    (
                        tenant,
                        f"customer-{tenant}",
                        f"subscription-{tenant}",
                        self.now + 20,
                    ),
                )

    def enqueue(
        self,
        identifier: str,
        *,
        sender: str = "service@sender.example",
        recipient: str = "person@destination.example",
        subject: str = "Résumé reçu",
        status: str = "queued",
        updated_at: int | None = None,
    ) -> None:
        with closing(self.db.connect()) as conn, conn:
            conn.execute(
                """INSERT INTO messages (id, tenant_id, sender, recipient, subject, text, status, created_at, updated_at)
                   VALUES (?, 'a', ?, ?, ?, ?, ?, ?, ?)""",
                (
                    identifier,
                    sender,
                    recipient,
                    subject,
                    "Bonjour, café.\nBcc: plain body",
                    status,
                    self.now - 1,
                    self.now - 1 if updated_at is None else updated_at,
                ),
            )

    def state(self, identifier: str) -> tuple[str, int]:
        with closing(self.db.connect()) as conn:
            row = conn.execute(
                "SELECT status, updated_at FROM messages WHERE id = ?", (identifier,)
            ).fetchone()
        return row["status"], row["updated_at"]

    def test_default_worker_bypasses_sandbox_terminal_and_ineligible_rows(self) -> None:
        statuses = ("sandboxed", "submitted", "failed", "unknown", "blocked")
        for status in statuses:
            self.enqueue(status, status=status)
        self.enqueue("unapproved-domain", sender="service@unapproved.example")
        self.enqueue("unapproved-sender", sender="other@sender.example")
        self.enqueue("unapproved-recipient", recipient="Person@destination.example")
        with patch.object(direct_smtp.DirectSMTP, "send", autospec=True) as send:
            for _ in range(3):
                self.assertTrue(worker.process_once(self.db, self.settings))
            self.assertFalse(worker.process_once(self.db, self.settings))
        send.assert_not_called()
        for offset in ("domain", "sender", "recipient"):
            self.assertEqual(self.state(f"unapproved-{offset}"), ("blocked", self.now))
        for status in statuses:
            self.assertEqual(self.state(status), (status, self.now - 1))

    def test_live_configuration_and_exact_operator_allowlist_are_required(self) -> None:
        send = Mock()
        for i, settings in enumerate(
            (
                replace(self.settings, live_sending=False),
                replace(self.settings, live_domains=()),
                replace(self.settings, live_domains=("example.net",)),
                replace(self.settings, direct_ehlo=""),
                replace(self.settings, direct_ehlo="outbound.sender.example\r\n"),
                replace(self.settings, direct_source_ip=""),
                replace(self.settings, direct_source_ip="127.0.0.1"),
                replace(self.settings, direct_source_ip="224.0.0.1"),
                replace(self.settings, direct_sender=""),
                replace(self.settings, direct_sender="other@sender.example"),
                replace(self.settings, direct_dkim_selector=""),
                replace(self.settings, direct_dkim_selector="*"),
                replace(self.settings, direct_dkim_key_file=""),
                replace(
                    self.settings,
                    direct_dkim_key_file=self.key_file.with_suffix(".missing"),
                ),
                replace(self.settings, direct_recipients=()),
                replace(self.settings, direct_recipients=("@destination.example",)),
                replace(
                    self.settings, direct_recipients=("second@destination.example",)
                ),
                replace(
                    self.settings,
                    direct_recipients=tuple(
                        f"person{i}@destination.example" for i in range(11)
                    ),
                ),
            )
        ):
            with self.subTest(case=i):
                self.enqueue(str(i))
                self.assertTrue(worker.process_once(self.db, settings, send))
                self.assertEqual(self.state(str(i)), ("blocked", self.now))
        send.assert_not_called()

    def test_only_the_queued_tenants_verified_domain_counts(self) -> None:
        self.enqueue("unverified")
        with closing(self.db.connect()) as conn, conn:
            conn.execute(
                "UPDATE sending_domains SET verified_at = NULL WHERE tenant_id = 'a'"
            )
        send = Mock()
        self.assertTrue(worker.process_once(self.db, self.settings, send))
        send.assert_not_called()
        self.assertEqual(self.state("unverified"), ("blocked", self.now))

    def test_only_the_queued_tenants_active_unexpired_subscription_counts(self) -> None:
        send = Mock()
        for status, period_end in (
            ("canceled", self.now + 20),
            ("active", self.now - 1),
            ("active", self.now),
            ("active", "not-an-epoch"),
            (None, self.now + 20),
        ):
            with self.subTest(status=status, period_end=period_end):
                self.enqueue("subscription-check")
                with closing(self.db.connect()) as conn, conn:
                    if status is None:
                        conn.execute(
                            "DELETE FROM billing_subscriptions WHERE tenant_id = 'a'"
                        )
                    else:
                        conn.execute(
                            "UPDATE billing_subscriptions SET status = ?, current_period_end = ? WHERE tenant_id = 'a'",
                            (status, period_end),
                        )
                self.assertTrue(worker.process_once(self.db, self.settings, send))
                self.assertEqual(
                    self.state("subscription-check"), ("blocked", self.now)
                )
                with closing(self.db.connect()) as conn, conn:
                    conn.execute("DELETE FROM messages WHERE id = 'subscription-check'")
        send.assert_not_called()

    def test_suppression_is_tenant_scoped_and_case_insensitive(self) -> None:
        send = Mock()
        self.enqueue("other-tenant-suppression")
        with closing(self.db.connect()) as conn, conn:
            conn.execute(
                "INSERT INTO suppressions VALUES ('b', 'PERSON@DESTINATION.EXAMPLE')"
            )
        self.assertTrue(worker.process_once(self.db, self.settings, send))
        self.assertEqual(
            self.state("other-tenant-suppression"), ("submitted", self.now)
        )

        self.enqueue("own-tenant-suppression")
        with closing(self.db.connect()) as conn, conn:
            conn.execute(
                "INSERT INTO suppressions VALUES ('a', 'PERSON@DESTINATION.EXAMPLE')"
            )
        self.assertTrue(worker.process_once(self.db, self.settings, send))
        self.assertEqual(self.state("own-tenant-suppression"), ("blocked", self.now))
        send.assert_called_once()

    def test_corrupt_or_injected_addresses_and_headers_are_blocked(self) -> None:
        self.enqueue("sender", sender="Display <service@sender.example>")
        self.enqueue("recipient", recipient="one@dest.example,two@dest.example")
        self.enqueue("subject", subject="Receipt\r\nBcc: other@dest.example")
        send = Mock()
        for _ in range(3):
            self.assertTrue(worker.process_once(self.db, self.settings, send))
        send.assert_not_called()
        for field in ("sender", "recipient", "subject"):
            self.assertEqual(self.state(field), ("blocked", self.now))

    def test_claim_is_committed_and_competing_worker_does_not_send(self) -> None:
        self.enqueue("collision")
        started, release = Event(), Event()
        competitor_send = Mock()

        def send(message: EmailMessage) -> None:
            started.set()
            if not release.wait(5):
                raise AssertionError("Worker did not release delivery")

        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(worker.process_once, self.db, self.settings, send)
            try:
                self.assertTrue(started.wait(5))
                self.assertEqual(self.state("collision"), ("processing", self.now))
                competitor = executor.submit(
                    worker.process_once, self.db, self.settings, competitor_send
                )
                self.assertFalse(competitor.result(timeout=3))
            finally:
                release.set()
            self.assertTrue(first.result(timeout=3))
        competitor_send.assert_not_called()
        self.assertEqual(self.state("collision"), ("submitted", self.now))

    def test_recovers_stale_processing_without_retrying_or_overwriting_unknown(
        self,
    ) -> None:
        self.enqueue(
            "stale",
            status="processing",
            updated_at=self.now - worker.STALE_AFTER_SECONDS,
        )
        self.enqueue("recent", status="processing", updated_at=self.now)
        not_sent = Mock()
        self.assertTrue(worker.process_once(self.db, self.settings, not_sent))
        self.assertEqual(self.state("stale"), ("unknown", self.now))
        self.assertEqual(self.state("recent"), ("processing", self.now))
        self.assertFalse(worker.process_once(self.db, self.settings, not_sent))

        self.enqueue("late")
        later = self.now + worker.STALE_AFTER_SECONDS

        def finish_after_recovery(message: EmailMessage) -> None:
            self.clock.return_value = later
            self.assertTrue(worker.process_once(self.db, self.settings, not_sent))
            self.assertEqual(self.state("late"), ("unknown", later))

        self.assertTrue(
            worker.process_once(self.db, self.settings, finish_after_recovery)
        )
        self.assertEqual(self.state("late"), ("unknown", later))
        self.assertFalse(worker.process_once(self.db, self.settings, not_sent))
        not_sent.assert_not_called()

    def test_direct_outcomes_are_not_retried_or_logged(self) -> None:
        for error, expected in (
            (direct_smtp.DeliveryBlocked("private configuration details"), "blocked"),
            (direct_smtp.DeliveryRejected("private remote reply"), "failed"),
            (OSError("private connection details"), "unknown"),
        ):
            with (
                self.subTest(status=expected),
                patch.object(
                    direct_smtp.DirectSMTP, "send", autospec=True, side_effect=error
                ) as send,
                self.assertNoLogs("saas.worker"),
            ):
                self.enqueue(expected)
                self.assertTrue(worker.process_once(self.db, self.settings))
                self.assertEqual(self.state(expected), (expected, self.now))
                self.assertFalse(worker.process_once(self.db, self.settings))
                send.assert_called_once()

    def test_default_worker_hands_one_envelope_to_direct_engine(self) -> None:
        self.enqueue(
            "direct",
            sender="service@SENDER.EXAMPLE",
            recipient="second@DESTINATION.EXAMPLE",
        )
        with patch.object(direct_smtp.DirectSMTP, "send", autospec=True) as send:
            self.assertTrue(worker.process_once(self.db, self.settings))
            self.assertFalse(worker.process_once(self.db, self.settings))
        self.assertEqual(self.state("direct"), ("submitted", self.now))
        pilot, message = send.call_args.args
        self.assertEqual(pilot.ehlo, "outbound.sender.example")
        self.assertEqual(pilot.source_ip, "8.8.4.4")
        self.assertEqual(pilot.sender, "service@sender.example")
        self.assertEqual(pilot.selector, "pilot")
        self.assertEqual(pilot.key_path, self.key_file)
        self.assertEqual(
            pilot.recipients,
            ("person@destination.example", "second@destination.example"),
        )
        send.assert_called_once_with(
            pilot,
            message,
            sender="service@sender.example",
            recipient="second@destination.example",
        )
        parsed = BytesParser(policy=SMTP).parsebytes(message.as_bytes())
        self.assertEqual(parsed["From"], "service@sender.example")
        self.assertEqual(parsed["To"], "second@destination.example")
        self.assertEqual(parsed["Subject"], "Résumé reçu")
        self.assertIsNone(parsed["Bcc"])
        self.assertEqual(
            parsed.get_payload(decode=True),
            "Bonjour, café.\r\nBcc: plain body\r\n".encode(),
        )

    def test_postfix_worker_records_queue_acceptance_and_never_retries(self) -> None:
        settings = replace(self.settings, delivery_transport="postfix")
        for error, expected in (
            (None, "submitted"),
            (direct_smtp.DeliveryRejected("private reply"), "failed"),
            (OSError("private socket information"), "unknown"),
        ):
            with (
                self.subTest(status=expected),
                patch.object(direct_smtp.dns.resolver, "Resolver"),
                patch.object(
                    direct_smtp.DirectSMTP, "_sender_key", return_value=b"mock key"
                ),
                patch.object(
                    direct_smtp.dkim, "sign", return_value=b"DKIM-Signature: mock\r\n"
                ),
                patch.object(direct_smtp, "_deliver") as direct,
                patch.object(
                    direct_smtp, "submit_postfix", side_effect=error
                ) as postfix,
                self.assertNoLogs("saas.worker"),
            ):
                self.enqueue(expected)
                self.assertTrue(worker.process_once(self.db, settings))
                self.assertEqual(self.state(expected), (expected, self.now))
                self.assertFalse(worker.process_once(self.db, settings))
                direct.assert_not_called()
                postfix.assert_called_once()
                self.assertEqual(
                    postfix.call_args.kwargs,
                    {
                        "ehlo": "outbound.sender.example",
                        "sender": "service@sender.example",
                        "recipient": "person@destination.example",
                    },
                )

    def test_old_relay_settings_cannot_activate_any_transport(self) -> None:
        self.enqueue("old-relay")
        with (
            patch.dict(
                os.environ,
                {
                    "SAAS_LIVE_SENDING": "true",
                    "SAAS_LIVE_DOMAINS": "sender.example",
                    "SAAS_SMTP_HOST": "relay.example",
                    "SAAS_SMTP_PORT": "587",
                    "SAAS_SMTP_MODE": "starttls",
                    "SAAS_SMTP_USERNAME": "old-user",
                    "SAAS_SMTP_PASSWORD": "old-password",
                },
                clear=True,
            ),
            patch.object(direct_smtp, "DirectSMTP") as direct,
            patch.object(smtplib, "SMTP") as smtp,
            patch.object(smtplib, "SMTP_SSL") as smtp_ssl,
            patch("socket.create_connection") as connect,
            patch("dns.resolver.resolve") as resolve,
        ):
            configured = Settings.from_env()
            self.assertIsNone(configured.direct_pilot)
            self.assertTrue(worker.process_once(self.db, configured))
            self.assertFalse(worker.process_once(self.db, configured))
            for dependency in (direct, smtp, smtp_ssl, connect, resolve):
                dependency.assert_not_called()
        self.assertEqual(self.state("old-relay"), ("blocked", self.now))

    def test_polling_loop_logs_startup_mode_and_stops_on_keyboard_interrupt(
        self,
    ) -> None:
        postfix = replace(self.settings, delivery_transport="postfix")
        for settings, startup in (
            (self.settings, "polling for live messages (direct)"),
            (postfix, "polling for live messages (postfix)"),
            (replace(postfix, live_sending=False), "live sending is disabled"),
            (replace(postfix, direct_recipients=()), "live pilot is not configured"),
        ):
            app = SimpleNamespace(state=SimpleNamespace(db=self.db, settings=settings))
            create_app = Mock(return_value=app)
            with (
                self.subTest(startup=startup),
                patch.dict(
                    sys.modules, {"saas.app": SimpleNamespace(create_app=create_app)}
                ),
                patch.object(worker, "sleep", side_effect=KeyboardInterrupt) as sleep,
                self.assertLogs("saas.worker") as logs,
            ):
                self.assertEqual(worker.main(), 0)
                create_app.assert_called_once_with()
                sleep.assert_called_once()
                self.assertEqual(len(logs.output), 1)
                self.assertTrue(logs.output[0].endswith(startup), logs.output[0])
