"""End-to-end tests for the contacts / audiences / campaigns ESP flows."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

from saas import worker
from saas.app import create_app
from saas.config import Settings
from saas.db import Database
from saas.security import create_local_owner

ORIGIN = "https://esp.example.test"
CSRF = {"X-SaaS-Request": "1", "Origin": ORIGIN}
PASSWORD = "esp test passphrase"


class EspJourneyTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.db_path = Path(directory) / "esp.sqlite3"
        self.settings = Settings(
            public_origin=ORIGIN,
            db_path=self.db_path,
            ai_provider="local",
        )
        self.app = create_app(self.settings)
        email = "ops@esp.example.test"
        create_local_owner(self.app.state.db, "Ops", email, PASSWORD)
        self.client = self.enterContext(TestClient(self.app, base_url=ORIGIN))
        self.expect(
            self.client.post(
                "/v1/auth/login",
                headers=CSRF,
                json={"email": email, "password": PASSWORD},
            ),
            200,
        )

    def expect(self, response, status: int):
        self.assertEqual(response.status_code, status, response.text)
        return response

    def test_contacts_crud_and_import(self) -> None:
        created = self.expect(
            self.client.post(
                "/v1/contacts",
                headers=CSRF,
                json={
                    "email": "a@esp.example.test",
                    "name": "A",
                    "status": "subscribed",
                    "attributes": {},
                },
            ),
            201,
        ).json()
        self.assertEqual(created["email"], "a@esp.example.test")
        self.assertEqual(created["attributes"], {})

        # Upsert by email keeps a single record.
        self.expect(
            self.client.post(
                "/v1/contacts",
                headers=CSRF,
                json={"email": "a@esp.example.test", "name": "A2"},
            ),
            201,
        )
        contacts = self.expect(self.client.get("/v1/contacts"), 200).json()
        self.assertEqual(len(contacts), 1)
        self.assertEqual(contacts[0]["name"], "A2")

        imported = self.expect(
            self.client.post(
                "/v1/contacts/import",
                headers=CSRF,
                json={
                    "csv_text": (
                        "email,name,status\n"
                        "b@esp.example.test,B,subscribed\n"
                        "not-an-email,C,subscribed\n"
                    ),
                    "default_status": "subscribed",
                },
            ),
            200,
        ).json()
        self.assertEqual(imported["created"], 1)
        self.assertEqual(imported["skipped"], 1)
        self.assertEqual(len(self.expect(self.client.get("/v1/contacts"), 200).json()), 2)

    def test_audiences_and_campaign_sandbox_send(self) -> None:
        self.expect(
            self.client.post(
                "/v1/contacts",
                headers=CSRF,
                json={"email": "a@esp.example.test", "status": "subscribed"},
            ),
            201,
        )
        audience = self.expect(
            self.client.post(
                "/v1/audiences",
                headers=CSRF,
                json={"name": "Default", "description": "All subscribers"},
            ),
            201,
        ).json()
        aid = audience["id"]
        self.expect(
            self.client.post(
                f"/v1/audiences/{aid}/members",
                headers=CSRF,
                json={"email": "a@esp.example.test", "contact_id": ""},
            ),
            201,
        )
        members = self.expect(
            self.client.get(f"/v1/audiences/{aid}/members"), 200
        ).json()
        self.assertEqual(len(members), 1)
        audiences = self.expect(self.client.get("/v1/audiences"), 200).json()
        self.assertEqual(audiences[0]["member_count"], 1)

        campaign = self.expect(
            self.client.post(
                "/v1/campaigns",
                headers=CSRF,
                json={
                    "name": "Welcome",
                    "from_email": "postmaster@esp.example.test",
                    "audience_id": aid,
                    "subject": "Welcome aboard",
                    "text_body": "Thanks for joining.",
                    "reply_to": "",
                    "html_body": "",
                    "mode": "sandbox",
                },
            ),
            201,
        ).json()
        cid = campaign["id"]

        result = self.expect(
            self.client.post(
                f"/v1/campaigns/{cid}/send",
                headers=CSRF,
                json={"mode": "sandbox", "limit": 100},
            ),
            200,
        ).json()
        self.assertEqual(result["sandboxed"], 1)
        self.assertEqual(result["failed"], 0)
        self.assertEqual(result["remaining"], 0)

        detail = self.expect(self.client.get(f"/v1/campaigns/{cid}"), 200).json()
        self.assertEqual(detail["status"], "sent")
        self.assertEqual(detail["stats"]["sandboxed"], 1)
        messages = self.expect(self.client.get("/v1/messages"), 200).json()
        self.assertEqual(messages[0]["recipient"], "a@esp.example.test")

    def test_campaign_skips_suppressed_recipient(self) -> None:
        self.expect(
            self.client.post(
                "/v1/contacts",
                headers=CSRF,
                json={"email": "blocked@esp.example.test", "status": "subscribed"},
            ),
            201,
        )
        self.expect(
            self.client.post(
                "/v1/suppressions",
                headers=CSRF,
                json={"email": "blocked@esp.example.test"},
            ),
            201,
        )
        audience = self.expect(
            self.client.post(
                "/v1/audiences", headers=CSRF, json={"name": "Blocked"}
            ),
            201,
        ).json()
        aid = audience["id"]
        self.expect(
            self.client.post(
                f"/v1/audiences/{aid}/members",
                headers=CSRF,
                json={"email": "blocked@esp.example.test"},
            ),
            201,
        )
        campaign = self.expect(
            self.client.post(
                "/v1/campaigns",
                headers=CSRF,
                json={
                    "name": "Blocked send",
                    "from_email": "postmaster@esp.example.test",
                    "audience_id": aid,
                    "subject": "Hello",
                    "text_body": "Body",
                },
            ),
            201,
        ).json()
        result = self.expect(
            self.client.post(
                f"/v1/campaigns/{campaign['id']}/send",
                headers=CSRF,
                json={"mode": "sandbox", "limit": 100},
            ),
            200,
        ).json()
        self.assertEqual(result["sandboxed"], 0)
        self.assertEqual(result["skipped"], 1)


    def test_contact_blocks_survive_upserts_imports_deletion_and_recreation(self) -> None:
        email = "persist@esp.example.test"
        first = self.expect(self.client.post(
            "/v1/contacts", headers=CSRF, json={"email": email, "status": "unsubscribed"}
        ), 201).json()
        updated = self.expect(self.client.post(
            "/v1/contacts", headers=CSRF, json={"email": email.upper(), "name": "Updated"}
        ), 201).json()
        self.assertEqual((updated["id"], updated["status"], updated["name"]), (first["id"], "unsubscribed", "Updated"))
        self.expect(self.client.post(
            "/v1/contacts/import", headers=CSRF,
            json={"csv_text": f"email,name,status\n{email},Imported,subscribed\n"},
        ), 200)
        imported = self.client.get("/v1/contacts").json()[0]
        self.assertEqual((imported["status"], imported["name"]), ("unsubscribed", "Imported"))
        with self.app.state.db.transaction() as connection:
            connection.execute("DELETE FROM contacts WHERE id = ?", (first["id"],))
        self.assertEqual(self.client.get("/v1/contacts").json(), [])
        self.assertEqual(self.client.get("/v1/suppressions").json(), [{"email": email}])
        audience = self.expect(self.client.post(
            "/v1/audiences", headers=CSRF, json={"name": "Recreated"}
        ), 201).json()["id"]
        self.expect(self.client.post(
            f"/v1/audiences/{audience}/members", headers=CSRF, json={"email": email.upper()}
        ), 201)
        recreated = self.client.get("/v1/contacts").json()[0]
        self.assertNotEqual(recreated["id"], first["id"])
        self.assertEqual(recreated["status"], "unsubscribed")

    def test_snapshot_rechecks_all_pending_recipients_before_batch_limit(self) -> None:
        audience = self.expect(self.client.post(
            "/v1/audiences", headers=CSRF, json={"name": "Snapshot"}
        ), 201).json()["id"]
        csv_text = "email\n" + "\n".join(f"person{i}@esp.example.test" for i in range(5))
        self.expect(self.client.post(
            "/v1/contacts/import", headers=CSRF, json={"csv_text": csv_text, "audience_id": audience}
        ), 200)
        cid = self.expect(self.client.post(
            "/v1/campaigns", headers=CSRF,
            json={"name": "Snapshot", "from_email": "postmaster@esp.example.test",
                  "audience_id": audience, "subject": "Hello", "text_body": "Body"},
        ), 201).json()["id"]
        path = f"/v1/campaigns/{cid}/send"
        batch = {"mode": "sandbox", "limit": 1}
        first = self.expect(self.client.post(path, headers=CSRF, json=batch), 200).json()
        self.assertEqual((first["sandboxed"], first["remaining"]), (1, 4))
        with self.app.state.db.transaction() as connection:
            pending = connection.execute(
                "SELECT recipient, contact_id FROM campaign_messages WHERE campaign_id=? AND status='pending' ORDER BY recipient",
                (cid,),
            ).fetchall()
        affected = dict(zip(("unsubscribed", "bounced", "complained"), pending, strict=False))
        for status, target in affected.items():
            self.expect(self.client.post(
                "/v1/contacts/import", headers=CSRF,
                json={"csv_text": f"email,status\n{target['recipient'].upper()},{status}\n"},
            ), 200)
        with self.app.state.db.transaction() as connection:
            connection.execute("DELETE FROM contacts WHERE id=?", (affected["unsubscribed"]["contact_id"],))
        second = self.expect(self.client.post(path, headers=CSRF, json=batch), 200).json()
        self.assertEqual((second["sandboxed"], second["skipped"], second["remaining"]), (1, 3, 0))
        detail = self.expect(self.client.get(f"/v1/campaigns/{cid}"), 200).json()
        self.assertEqual(detail["stats"], {"sandboxed": 2, "skipped": 3})
        recipients = {m["recipient"] for m in self.client.get("/v1/messages").json()}
        self.assertEqual(len(recipients), 2)
        self.assertTrue(recipients.isdisjoint(target["recipient"] for target in affected.values()))

    def live_campaign(self, *recipients: str, allowlist: tuple[str, ...] | None = None, **limits):
        sender = "postmaster@esp.example.test"
        aid = self.expect(self.client.post(
            "/v1/audiences", headers=CSRF, json={"name": "Pilot"}
        ), 201).json()["id"]
        self.expect(self.client.post(
            "/v1/contacts/import", headers=CSRF,
            json={"csv_text": "email\n" + "\n".join(recipients), "audience_id": aid},
        ), 200)
        cid = self.expect(self.client.post(
            "/v1/campaigns", headers=CSRF,
            json={"name": "Pilot", "from_email": sender, "audience_id": aid,
                  "subject": "Pilot", "text_body": "Sandbox fixture for the worker."},
        ), 201).json()["id"]
        key = self.db_path.with_suffix(".pem")
        key.write_bytes(b"test-only placeholder")
        settings = replace(
            self.settings, live_sending=True, live_domains=("esp.example.test",),
            direct_ehlo="outbound.esp.example.test", direct_source_ip="8.8.4.4",
            direct_sender=sender, direct_dkim_selector="pilot", direct_dkim_key_file=key,
            direct_recipients=recipients if allowlist is None else allowlist, **limits,
        )
        with self.app.state.db.transaction() as connection:
            connection.execute(
                "INSERT INTO sending_domains (tenant_id, domain, token, verified_at) "
                "SELECT id, 'esp.example.test', 'proof-token', 1 FROM tenants"
            )
        return cid, settings

    def test_campaign_keeps_sandbox_off_and_reports_actual_worker_outcomes(self) -> None:
        allowed, other = "allowed@esp.example.test", "other@esp.example.test"
        cid, settings = self.live_campaign(allowed, other, allowlist=(allowed,))
        path = f"/v1/campaigns/{cid}/send"
        batch = {"mode": "live", "limit": 2}
        self.expect(self.client.post(path, headers=CSRF, json=batch), 403)
        self.assertEqual(self.client.get(f"/v1/campaigns/{cid}").json()["stats"], {})
        self.app.state.settings = settings
        result = self.expect(self.client.post(path, headers=CSRF, json=batch), 200).json()
        self.assertEqual((result["queued"], result["failed"], result["remaining"]), (1, 1, 0))
        self.assertEqual(self.client.get("/v1/campaigns").json()[0]["stats"], {"queued": 1, "failed": 1})
        transport = Mock()
        self.assertTrue(worker.process_once(self.app.state.db, settings, transport))
        self.assertEqual(transport.call_args.args[0]["To"], allowed)
        self.assertEqual(self.client.get("/v1/campaigns").json()[0]["stats"], {"accepted_by_mx": 1, "failed": 1})
        with self.app.state.db.transaction() as connection:
            connection.execute(
                "INSERT INTO postfix_deliveries (message_id, queue_id, status, claimed_at) "
                "SELECT id, 'TestQueueId', 'queued_local', updated_at FROM messages WHERE status='submitted'"
            )
        self.assertEqual(self.client.get(f"/v1/campaigns/{cid}").json()["stats"], {"queued_local": 1, "failed": 1})
        replay = self.expect(self.client.post(path, headers=CSRF, json=batch), 200).json()
        self.assertEqual(replay["queued"], 0)
        self.assertFalse(worker.process_once(self.app.state.db, settings, transport))
        transport.assert_called_once()

    def test_campaign_shares_the_single_message_daily_limit(self) -> None:
        recipient = "one@esp.example.test"
        cid, settings = self.live_campaign(recipient, live_monthly_limit=10)
        self.app.state.settings = settings
        with patch("saas.app._LIVE_DAILY_LIMIT", 1):
            self.expect(self.client.post(
                "/v1/dashboard/messages", headers={**CSRF, "Idempotency-Key": "pilot-one"},
                json={"sender": settings.direct_sender, "recipient": recipient,
                      "subject": "Single message", "text": "Test only", "mode": "live"},
            ), 202)
            result = self.expect(self.client.post(
                f"/v1/campaigns/{cid}/send", headers=CSRF, json={"mode": "live"},
            ), 200).json()
        self.assertEqual((result["queued"], result["failed"], result["remaining"]), (0, 0, 1))
        self.assertEqual(result["paused_reason"], "Live pilot daily limit reached")
        self.assertEqual(self.client.get("/v1/campaigns").json()[0]["stats"], {"pending": 1})


class MigrationTests(unittest.TestCase):
    def legacy_database(self, *owners: tuple[str, str, str]) -> Database:
        directory = self.enterContext(tempfile.TemporaryDirectory())
        path = Path(directory) / "legacy.sqlite3"
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.execute(
                "CREATE TABLE tenants (id TEXT PRIMARY KEY NOT NULL, "
                "name TEXT NOT NULL, email TEXT NOT NULL COLLATE NOCASE UNIQUE)"
            )
            connection.executemany("INSERT INTO tenants VALUES (?, ?, ?)", owners)
        return Database(path)

    def test_existing_database_gains_esp_tables_and_keeps_its_owner(self) -> None:
        owner = ("legacy", "Legacy", "legacy@example.test")
        db = self.legacy_database(owner)
        db.initialize()
        with closing(db.connect()) as connection:
            self.assertEqual(
                [tuple(row) for row in connection.execute("SELECT id, name, email FROM tenants")],
                [owner],
            )
            tables = {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO tenants (id, name, email) VALUES (?, ?, ?)",
                    ("other", "Other", "other@example.test"),
                )
        for table in ("contacts", "audiences", "audience_members", "campaigns", "campaign_messages"):
            self.assertIn(table, tables)

    def test_legacy_database_with_multiple_owners_fails_closed(self) -> None:
        db = self.legacy_database(
            ("first", "First", "first@example.test"),
            ("second", "Second", "second@example.test"),
        )
        with self.assertRaises((sqlite3.DatabaseError, RuntimeError, ValueError)):
            db.initialize()

    def test_existing_contacts_and_events_are_backfilled_before_sources_are_deleted(self) -> None:
        folder = self.enterContext(tempfile.TemporaryDirectory())
        db = Database(Path(folder) / "upgrade.sqlite3")
        db.initialize()
        with db.transaction() as connection:
            connection.execute("DROP TRIGGER block_on_contact_insert")
            connection.execute("DROP TRIGGER block_on_contact_update")
            connection.execute("DROP TRIGGER block_on_negative_event")
            connection.execute("DROP VIEW effective_suppressions")
            connection.execute("DROP TABLE recipient_blocks")
            connection.execute("PRAGMA user_version = 0")
            connection.execute("INSERT INTO tenants (id, name, email) VALUES ('a', 'A', 'a@example.test')")
            connection.execute(
                "INSERT INTO contacts (id, tenant_id, email, status, created_at, updated_at) "
                "VALUES ('c', 'a', 'No@Example.test', 'unsubscribed', 1, 1)"
            )
            connection.execute(
                "INSERT INTO messages VALUES ('m', 'a', 's@example.test', 'Bounce@Example.test', 'q', 'b', 'submitted', 1, 1)"
            )
            connection.execute(
                "INSERT INTO events (id, tenant_id, message_id, type, actor, created_at) "
                "VALUES ('e', 'a', 'm', 'bounced', 'machine', 2)"
            )
        db.initialize()
        with db.transaction() as connection:
            connection.execute("DELETE FROM contacts WHERE id='c'")
            connection.execute("DELETE FROM messages WHERE id='m'")
        db.initialize()
        with closing(db.connect()) as connection:
            records = {row["email"].lower(): row["status"] for row in connection.execute(
                "SELECT email, status FROM recipient_blocks WHERE tenant_id='a'"
            )}
        self.assertEqual(records, {"no@example.test": "unsubscribed", "bounce@example.test": "bounced"})


if __name__ == "__main__":
    unittest.main()
