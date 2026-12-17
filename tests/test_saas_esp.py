"""End-to-end tests for the contacts / audiences / campaigns ESP flows."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from fastapi.testclient import TestClient

from saas.app import create_app
from saas.config import Settings
from saas.db import Database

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
        self.client = self.enterContext(TestClient(self.app, base_url=ORIGIN))
        self.register()

    def register(self) -> None:
        response = self.client.post(
            "/v1/auth/register",
            headers=CSRF,
            json={
                "name": "Ops",
                "email": "ops@esp.example.test",
                "password": PASSWORD,
            },
        )
        self.assertEqual(response.status_code, 201, response.text)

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
        self.assertEqual(result["sent"], 1)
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
        self.assertEqual(result["sent"], 0)
        self.assertEqual(result["skipped"], 1)


class MigrationTests(unittest.TestCase):
    def test_existing_database_gains_new_columns_and_tables(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.sqlite3"
            with closing(sqlite3.connect(path)) as connection:
                connection.executescript(
                    "CREATE TABLE tenants (id TEXT PRIMARY KEY NOT NULL, "
                    "name TEXT NOT NULL, email TEXT NOT NULL COLLATE NOCASE UNIQUE);"
                )
                connection.commit()
            Database(path).initialize()
            with closing(sqlite3.connect(path)) as connection:
                columns = {
                    row[1] for row in connection.execute("PRAGMA table_info(tenants)")
                }
                tables = {
                    row[0]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
            for column in (
                "email_verification_code",
                "email_verification_sent_at",
                "email_verified_at",
                "reset_token",
                "reset_token_expires",
            ):
                self.assertIn(column, columns)
            for table in (
                "contacts",
                "audiences",
                "audience_members",
                "campaigns",
                "campaign_messages",
            ):
                self.assertIn(table, tables)


if __name__ == "__main__":
    unittest.main()
