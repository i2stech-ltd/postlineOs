import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient

from saas.app import create_app
from saas.config import Settings
from saas.db import Database
from saas.security import create_local_owner, new_password, reset_local_owner_password

CSRF = {"X-SaaS-Request": "1"}
EMAIL = "owner@example.test"
PASSWORD = "an original owner password"
NEW_PASSWORD = "a replacement owner password"
ENVELOPE = {
    "sender": "sender@example.test",
    "recipient": "recipient@example.test",
    "subject": "Workspace history",
    "text": "Keep this message",
    "mode": "sandbox",
}


def login(client: TestClient, password: str = PASSWORD):
    return client.post(
        "/v1/auth/login", headers=CSRF, json={"email": EMAIL, "password": password}
    )


class LocalOwnerTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.settings = Settings(db_path=Path(directory) / "workspace.sqlite3")
        self.app = create_app(self.settings)
        self.db: Database = self.app.state.db

    def client(self) -> TestClient:
        return self.enterContext(TestClient(self.app, base_url=self.settings.public_origin))

    def key_headers(self, client: TestClient) -> dict[str, str]:
        response = client.post("/v1/keys", headers=CSRF, json={"name": "Workspace key"})
        self.assertEqual(response.status_code, 201, response.text)
        return {"Authorization": f"Bearer {response.json()['secret']}"}

    def test_owner_provisioning_rejects_invalid_input_and_a_second_owner(self) -> None:
        for name, email, password in (
            (" ", EMAIL, PASSWORD),
            ("Workspace", "not-an-email", PASSWORD),
            ("Workspace", EMAIL, ""),
        ):
            with self.subTest(name=name, email=email), self.assertRaises(ValueError):
                create_local_owner(self.db, name, email, password)
        with self.assertRaises(ValueError):
            reset_local_owner_password(self.db, NEW_PASSWORD)
        with closing(self.db.connect()) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM tenants").fetchone()[0], 0)
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM owner_credentials").fetchone()[0], 0
            )

        owner_id = create_local_owner(self.db, "Workspace", "Owner@EXAMPLE.TEST", PASSWORD)
        self.assertIsInstance(owner_id, str)
        self.assertTrue(owner_id)
        for email in (EMAIL, "another@example.test"):
            with self.subTest(email=email), self.assertRaises(ValueError):
                create_local_owner(self.db, "Replacement", email, NEW_PASSWORD)
        client = self.client()
        self.assertEqual(login(client, NEW_PASSWORD).status_code, 401)
        response = login(client)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(
            response.json(), {"id": owner_id, "name": "Workspace", "email": EMAIL}
        )

    def test_removed_http_routes_cannot_provision_or_change_the_owner(self) -> None:
        client = self.client()
        for path, payload in (
            ("/v1/auth/register", {"name": "Workspace", "email": EMAIL, "password": PASSWORD}),
            ("/v1/tenants", {"name": EMAIL}),
            ("/v1/auth/verify-email", {"code": "123456"}),
            ("/v1/auth/password-reset/request", {"email": EMAIL}),
            (
                "/v1/auth/password-reset/confirm",
                {"email": EMAIL, "reset_token": "fixture", "new_password": NEW_PASSWORD},
            ),
            ("/v1/billing/checkout", {}),
            ("/v1/billing/portal", {}),
            ("/v1/billing/webhook", {}),
        ):
            with self.subTest(path=path):
                response = client.post(path, headers=CSRF, json=payload)
                self.assertEqual(response.status_code, 404, response.text)
        with closing(self.db.connect()) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM tenants").fetchone()[0], 0)

    def test_reset_revokes_all_sessions_and_api_keys_but_preserves_workspace(self) -> None:
        owner_id = create_local_owner(self.db, "Workspace", EMAIL, PASSWORD)
        first, second, api = self.client(), self.client(), self.client()
        for client in (first, second):
            response = login(client)
            self.assertEqual(response.status_code, 200, response.text)

        keys = (self.key_headers(first), self.key_headers(second))
        for path, payload in (
            ("/v1/domains", {"domain": "example.test"}),
            ("/v1/contacts", {"email": "contact@example.test", "status": "subscribed"}),
            ("/v1/suppressions", {"email": "suppressed@example.test"}),
        ):
            response = first.post(path, headers=CSRF, json=payload)
            self.assertEqual(response.status_code, 201, response.text)
        idempotency = {"Idempotency-Key": "before-reset"}
        message = api.post("/v1/messages", headers={**keys[0], **idempotency}, json=ENVELOPE)
        self.assertEqual(message.status_code, 202, message.text)
        message_path = f"/v1/messages/{message.json()['id']}"
        workspace = {}
        for path in ("/v1/account", "/v1/domains", "/v1/contacts", "/v1/suppressions", "/v1/messages"):
            response = first.get(path)
            self.assertEqual(response.status_code, 200, response.text)
            workspace[path] = response.json()

        with self.assertRaises(ValueError):
            reset_local_owner_password(self.db, "")
        for client in (first, second):
            self.assertEqual(client.get("/v1/account").status_code, 200)
        for headers in keys:
            self.assertEqual(api.get(message_path, headers=headers).status_code, 200)

        self.assertIsNone(reset_local_owner_password(self.db, NEW_PASSWORD))
        for client in (first, second):
            self.assertEqual(client.get("/v1/account").status_code, 401)
        for headers in keys:
            self.assertEqual(api.get(message_path, headers=headers).status_code, 401)
            response = api.post(
                "/v1/messages", headers={**headers, **idempotency}, json=ENVELOPE
            )
            self.assertEqual(response.status_code, 401, response.text)

        self.assertEqual(login(first).status_code, 401)
        response = login(first, NEW_PASSWORD)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["id"], owner_id)
        self.assertEqual(first.get("/v1/keys").json(), [])
        for path, original in workspace.items():
            with self.subTest(path=path):
                response = first.get(path)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.json(), original)
        replacement_key = self.key_headers(first)
        replay = api.post(
            "/v1/messages", headers={**replacement_key, **idempotency}, json=ENVELOPE
        )
        self.assertEqual(replay.status_code, 202, replay.text)
        self.assertEqual(replay.json(), message.json())


class LegacyOwnerDatabaseTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.db = Database(Path(directory) / "legacy.sqlite3")

    def seed_legacy_db(self, *emails: str) -> None:
        salt, derived = new_password(PASSWORD)
        with closing(self.db.connect()) as connection, connection:
            connection.executescript("""
                CREATE TABLE tenants (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    email_verified_at INTEGER
                );
                CREATE TABLE owner_credentials (
                    tenant_id TEXT PRIMARY KEY NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL
                );
                CREATE TABLE suppressions (
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    email TEXT NOT NULL COLLATE NOCASE,
                    PRIMARY KEY (tenant_id, email)
                );
                """)
            for number, email in enumerate(emails, start=1):
                owner_id = f"legacy-owner-{number}"
                connection.execute(
                    "INSERT INTO tenants VALUES (?, ?, ?, ?)",
                    (owner_id, f"Legacy workspace {number}", email, number),
                )
                connection.execute(
                    "INSERT INTO owner_credentials VALUES (?, ?, ?)", (owner_id, salt, derived)
                )
                connection.execute(
                    "INSERT INTO suppressions VALUES (?, ?)",
                    (owner_id, f"suppressed-{number}@example.test"),
                )

    def test_initialize_preserves_a_legacy_owner_and_enforces_singleton_in_sqlite(self) -> None:
        self.seed_legacy_db(EMAIL)
        self.db.initialize()
        self.db.initialize()
        with self.assertRaises(sqlite3.IntegrityError), self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO tenants (id, name, email) VALUES (?, ?, ?)",
                ("second-owner", "Second workspace", "second@example.test"),
            )
        settings = Settings(db_path=self.db.path)
        client = self.enterContext(TestClient(create_app(settings), base_url=settings.public_origin))
        response = login(client)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(
            response.json(), {"id": "legacy-owner-1", "name": "Legacy workspace 1", "email": EMAIL}
        )
        self.assertEqual(
            client.get("/v1/suppressions").json(), [{"email": "suppressed-1@example.test"}]
        )

    def test_initialize_rejects_multiple_legacy_owners_without_deleting_data(self) -> None:
        self.seed_legacy_db(EMAIL, "another@example.test")
        queries = (
            "SELECT * FROM tenants ORDER BY id",
            "SELECT * FROM owner_credentials ORDER BY tenant_id",
            "SELECT * FROM suppressions ORDER BY tenant_id",
        )
        with closing(self.db.connect()) as connection:
            original = [connection.execute(query).fetchall() for query in queries]
        with self.assertRaises(ValueError):
            self.db.initialize()
        with closing(self.db.connect()) as connection:
            self.assertEqual([connection.execute(query).fetchall() for query in queries], original)


if __name__ == "__main__":
    unittest.main()
