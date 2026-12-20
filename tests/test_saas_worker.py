import json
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
from saas import delivery, worker
from saas.config import Settings
from saas.db import Database, recipient_block_status
from saas.security import create_local_owner

_QUEUE_ID = "3Pt2mN2VXxznjll"
_MX = "mx.destination.example[1.1.1.1]:25"
_MISSING_REPLY = "host mx.destination.example[1.1.1.1] said: 550 5.1.1 no such user (in reply to RCPT TO command)"


class WorkerTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = self.enterContext(TemporaryDirectory())
        self.db = Database(Path(folder) / "worker.sqlite3")
        self.db.initialize()
        self.tenant_id = create_local_owner(
            self.db, "Worker workspace", "owner@example.test", "test-only-owner-password"
        )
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
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO sending_domains (tenant_id, domain, token, verified_at) VALUES (?, ?, ?, ?)",
                (self.tenant_id, "sender.example", "proof-token", self.now - 1),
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
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    identifier,
                    self.tenant_id,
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

    def delivery_state(self, identifier: str) -> tuple[str | None, str] | None:
        with closing(self.db.connect()) as conn:
            row = conn.execute(
                "SELECT queue_id, status FROM postfix_deliveries WHERE message_id = ?",
                (identifier,),
            ).fetchone()
        return (row["queue_id"], row["status"]) if row is not None else None

    def journal_entry(
        self, *, queue_id: str = _QUEUE_ID, recipient: str = "person@destination.example",
        relay: str = _MX, status: str = "sent", dsn: str = "2.0.0",
        reply: str = "250 2.0.0 accepted", offset_us: int = 1, **fields: object,
    ) -> str:
        return json.dumps({
            "_EXE": "/usr/lib/postfix/sbin/smtp",
            "_TRANSPORT": "syslog",
            "SYSLOG_IDENTIFIER": "postfix/smtp",
            "__REALTIME_TIMESTAMP": str(self.now * 1_000_000 + offset_us),
            "MESSAGE": (
                f"{queue_id}: to=<{recipient}>, relay={relay}, delay=0.5, "
                f"delays=0.1/0/0.3/0.1, dsn={dsn}, status={status} ({reply})"
            ),
            **fields,
        })

    def record_queue(self, identifier: str, queue_id: str = _QUEUE_ID) -> None:
        self.enqueue(identifier, status="submitted")
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO postfix_deliveries VALUES (?, ?, 'queued_local', ?, NULL)",
                (identifier, queue_id, self.now),
            )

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

    def test_live_dispatch_requires_the_sender_domain_to_be_verified(self) -> None:
        self.enqueue("unverified")
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE sending_domains SET verified_at = NULL WHERE tenant_id = ? AND domain = ?",
                (self.tenant_id, "sender.example"),
            )
            conn.execute(
                "INSERT INTO sending_domains (tenant_id, domain, token, verified_at) VALUES (?, ?, ?, ?)",
                (self.tenant_id, "other.example", "other-proof-token", self.now - 1),
            )
        send = Mock()
        self.assertTrue(worker.process_once(self.db, self.settings, send))
        send.assert_not_called()
        self.assertEqual(self.state("unverified"), ("blocked", self.now))

    def test_suppression_is_recipient_scoped_and_case_insensitive(self) -> None:
        send = Mock()
        self.enqueue("other-recipient", recipient="second@destination.example")
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO suppressions VALUES (?, ?)",
                (self.tenant_id, "PERSON@DESTINATION.EXAMPLE"),
            )
        self.assertTrue(worker.process_once(self.db, self.settings, send))
        self.assertEqual(self.state("other-recipient"), ("submitted", self.now))

        self.enqueue("suppressed-recipient")
        self.assertTrue(worker.process_once(self.db, self.settings, send))
        self.assertEqual(self.state("suppressed-recipient"), ("blocked", self.now))
        send.assert_called_once()

    def test_worker_rechecks_contact_blocks_recorded_after_enqueue(self) -> None:
        send = Mock()
        self.enqueue("other-recipient-contact")
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO contacts (id, tenant_id, email, status, created_at, updated_at) "
                "VALUES ('other-contact', ?, 'SECOND@DESTINATION.EXAMPLE', 'unsubscribed', 1, 1)",
                (self.tenant_id,),
            )
        self.assertTrue(worker.process_once(self.db, self.settings, send))
        self.assertEqual(self.state("other-recipient-contact"), ("submitted", self.now))
        for status in ("unsubscribed", "bounced", "complained"):
            with self.subTest(status=status):
                self.enqueue(status)
                email = f"{status}@unused.example"
                with self.db.transaction() as conn:
                    conn.execute(
                        "INSERT INTO contacts (id, tenant_id, email, status, created_at, updated_at) "
                        "VALUES (?, ?, 'PERSON@DESTINATION.EXAMPLE', ?, 1, 1)",
                        (status, self.tenant_id, status),
                    )
                    conn.execute("UPDATE contacts SET email = ? WHERE id = ?", (email, status))
                    conn.execute("DELETE FROM contacts WHERE id = ?", (status,))
                self.assertTrue(worker.process_once(self.db, self.settings, send))
                self.assertEqual(self.state(status), ("blocked", self.now))
                with self.db.transaction() as conn:
                    conn.execute(
                        "DELETE FROM recipient_blocks WHERE tenant_id = ? AND email IN (?, ?)",
                        (self.tenant_id, "person@destination.example", email),
                    )
        send.assert_called_once()

    def test_worker_rechecks_if_suppression_is_committed_after_claim(self) -> None:
        self.enqueue("late-opt-out")
        send = Mock()
        guard = self.db.block_suppressed_claim

        def suppress_then_check(*args) -> bool:
            self.assertEqual(self.state("late-opt-out"), ("processing", self.now))
            with self.db.transaction() as conn:
                conn.execute(
                    "INSERT INTO suppressions VALUES (?, ?)",
                    (self.tenant_id, "PERSON@DESTINATION.EXAMPLE"),
                )
            return guard(*args)

        with patch.object(self.db, "block_suppressed_claim", side_effect=suppress_then_check):
            self.assertTrue(worker.process_once(self.db, self.settings, send))
        send.assert_not_called()
        self.assertEqual(self.state("late-opt-out"), ("blocked", self.now))

    def test_alternate_delivery_submits_eligible_message_without_billing(self) -> None:
        self.enqueue("delivery-eligible")
        settings = replace(self.settings, db_path=self.db.path)
        with patch.object(
            direct_smtp.DirectSMTP, "send", autospec=True, return_value=None
        ) as send:
            result = delivery.process_queued_messages(settings)
        send.assert_called_once()
        self.assertEqual(result, [{"id": "delivery-eligible", "status": "submitted"}])
        self.assertEqual(self.state("delivery-eligible"), ("submitted", self.now))

    def test_alternate_saas_delivery_consumer_never_calls_transport_for_blocked_recipient(self) -> None:
        self.enqueue("delivery-opt-out")
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO contacts (id, tenant_id, email, status, created_at, updated_at) "
                "VALUES ('contact', ?, 'PERSON@DESTINATION.EXAMPLE', 'complained', 1, 1)",
                (self.tenant_id,),
            )
        with patch.object(direct_smtp.DirectSMTP, "send", autospec=True) as send:
            result = delivery.process_queued_messages(replace(self.settings, db_path=self.db.path))
        send.assert_not_called()
        self.assertEqual(result, [{"id": "delivery-opt-out", "status": "blocked", "error": "Recipient is suppressed"}])
        self.assertEqual(self.state("delivery-opt-out"), ("blocked", self.now))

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
        for queue_id, error, expected in (
            (_QUEUE_ID, None, "submitted"),
            (None, None, "submitted"),
            (None, direct_smtp.DeliveryRejected("private reply"), "failed"),
            (None, OSError("private socket information"), "unknown"),
        ):
            with (
                self.subTest(status=expected, queue_id=queue_id),
                patch.object(direct_smtp.dns.resolver, "Resolver"),
                patch.object(
                    direct_smtp.DirectSMTP, "_sender_key", return_value=b"mock key"
                ),
                patch.object(
                    direct_smtp.dkim, "sign", return_value=b"DKIM-Signature: mock\r\n"
                ),
                patch.object(direct_smtp, "_deliver") as direct,
                patch.object(
                    direct_smtp, "submit_postfix", return_value=queue_id, side_effect=error
                ) as postfix,
                self.assertNoLogs("saas.worker"),
            ):
                identifier = f"{expected}-{queue_id}"
                self.enqueue(identifier)
                self.assertTrue(worker.process_once(self.db, settings))
                self.assertEqual(self.state(identifier), (expected, self.now))
                self.assertEqual(
                    self.delivery_state(identifier),
                    (queue_id, "queued_local") if expected == "submitted" else None,
                )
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

    def test_delivery_commands_record_ambiguous_handoff_without_retry(self) -> None:
        self.enqueue("ambiguous")
        settings = replace(self.settings, db_path=self.db.path, delivery_transport="postfix")
        with patch.object(direct_smtp.DirectSMTP, "send", side_effect=OSError("private reply")) as send:
            self.assertEqual(
                delivery.process_queued_messages(settings),
                [{"id": "ambiguous", "status": "unknown"}],
            )
            self.assertEqual(delivery.process_queued_messages(settings), [])
            send.assert_called_once()
        self.assertIsNone(self.delivery_state("ambiguous"))

    def test_postfix_journal_reconciles_deferral_and_mx_acceptance_once(self) -> None:
        self.record_queue("message")
        defer = self.journal_entry(status="deferred", dsn="4.4.1", relay="none", reply="connect timed out")
        sent = self.journal_entry(offset_us=2)
        self.assertEqual(delivery.reconcile_postfix_journal(self.db, [defer, defer]), 1)
        self.assertEqual(self.delivery_state("message"), (_QUEUE_ID, "deferred"))
        self.assertEqual(delivery.reconcile_postfix_journal(self.db, [sent, defer, sent]), 1)
        self.assertEqual(self.delivery_state("message"), (_QUEUE_ID, "accepted_by_mx"))
        self.assertEqual(self.state("message")[0], "submitted")
        with closing(self.db.connect()) as conn:
            self.assertIsNone(recipient_block_status(conn, self.tenant_id, "person@destination.example"))
            audit = conn.execute(
                "SELECT action FROM audit_logs "
                "WHERE tenant_id = ? AND resource_type = 'message' AND resource_id = ? ORDER BY action",
                (self.tenant_id, "message"),
            ).fetchall()
            self.assertEqual([row[0] for row in audit], ["postfix.accepted_by_mx", "postfix.deferred"])

    def test_postfix_journal_ignores_untrusted_unmatched_and_stale_results(self) -> None:
        self.record_queue("message")
        reports = [
            "not json", "[]",
            self.journal_entry(_EXE="/usr/bin/logger"),
            self.journal_entry(SYSLOG_IDENTIFIER="postfix/local"),
            self.journal_entry(_TRANSPORT="journal"),
            self.journal_entry(__REALTIME_TIMESTAMP="not a timestamp"),
            self.journal_entry(offset_us=-1),
            self.journal_entry(queue_id="3Pt2mN2VXxznjlm"),
            self.journal_entry(recipient="second@destination.example"),
            self.journal_entry(relay="relay.destination.example[1.1.1.1]:587"),
            self.journal_entry(relay="localhost[127.0.0.1]:25"),
            self.journal_entry(reply="forwarded"),
            self.journal_entry(dsn="5.7.1"),
        ]
        self.assertEqual(delivery.reconcile_postfix_journal(self.db, reports), 0)
        self.assertEqual(self.delivery_state("message"), (_QUEUE_ID, "queued_local"))
        self.record_queue("duplicate")
        self.assertEqual(delivery.reconcile_postfix_journal(self.db, [self.journal_entry()]), 0)
        self.assertEqual(self.delivery_state("duplicate"), (_QUEUE_ID, "queued_local"))

    def test_postfix_journal_suppresses_only_the_confirmed_missing_mailbox(self) -> None:
        self.record_queue("policy")
        unknown_mailbox_id = "3Pt2mN2VXxznjlm"
        self.record_queue("unknown-mailbox", unknown_mailbox_id)
        policy = self.journal_entry(status="bounced", dsn="5.7.1", reply="rejected by policy")
        missing = self.journal_entry(
            queue_id=unknown_mailbox_id, status="bounced", dsn="5.1.1", reply=_MISSING_REPLY,
        )
        self.assertEqual(delivery.reconcile_postfix_journal(self.db, [policy]), 1)
        self.assertEqual(self.delivery_state("policy"), (_QUEUE_ID, "bounced"))
        with closing(self.db.connect()) as conn:
            self.assertIsNone(
                recipient_block_status(conn, self.tenant_id, "person@destination.example")
            )
        self.assertEqual(delivery.reconcile_postfix_journal(self.db, [missing, missing]), 1)
        self.assertEqual(self.delivery_state("unknown-mailbox"), (unknown_mailbox_id, "bounced"))
        with closing(self.db.connect()) as conn:
            self.assertEqual(
                recipient_block_status(conn, self.tenant_id, "person@destination.example"),
                "bounced",
            )
            self.assertIsNone(
                recipient_block_status(conn, self.tenant_id, "second@destination.example")
            )
        self.enqueue("suppressed-by-postfix")
        send = Mock()
        self.assertTrue(worker.process_once(self.db, self.settings, send))
        send.assert_not_called()
        self.assertEqual(self.state("suppressed-by-postfix")[0], "blocked")

    def test_postfix_journal_command_does_not_process_the_send_queue(self) -> None:
        self.record_queue("postfix-message")
        with (
            patch.dict(os.environ, {"SAAS_DB_PATH": str(self.db.path)}, clear=True),
            patch.object(sys, "stdin", self.enterContext(__import__("io").StringIO(self.journal_entry()))),
            patch.object(delivery, "process_queued_messages") as send,
            patch("builtins.print") as print_summary,
        ):
            self.assertEqual(delivery.main(["--postfix-journal"]), 0)
        send.assert_not_called()
        print_summary.assert_called_once_with('{"reconciled": 1}')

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
