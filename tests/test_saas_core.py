import hashlib
import os
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock, patch
from uuid import UUID

import dns.resolver
from fastapi.testclient import TestClient
from httpx import Response

from saas.app import create_app
from saas.config import Settings
from saas.db import Database
from saas.security import SESSION_COOKIE

CSRF = {"X-SaaS-Request": "1"}
PASSWORD = "a long test password"
ENVELOPE = {
    "sender": "Sender@approved.test",
    "recipient": "Recipient@destination.test",
    "subject": "Your receipt",
    "text": "Thanks for your purchase.\nOrder #42",
    "mode": "sandbox",
}


class SettingsTests(unittest.TestCase):
    def test_env_origin_and_exact_direct_settings(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        key_file = Path(directory) / "pilot.key"
        key_file.write_bytes(b"mock key")
        with patch.dict(
            os.environ,
            {
                "SAAS_PUBLIC_ORIGIN": "HTTPS://MAIL.EXAMPLE.TEST:443/",
                "SAAS_DB_PATH": "example.sqlite3",
                "SAAS_LIVE_SENDING": "true",
                "SAAS_LIVE_DOMAINS": "Approved.test.,Other.test, approved.test",
                "SAAS_DIRECT_EHLO": "MAIL.APPROVED.TEST.",
                "SAAS_DIRECT_SOURCE_IP": "8.8.4.4",
                "SAAS_DIRECT_SENDER": "Sender@APPROVED.test",
                "SAAS_DIRECT_DKIM_SELECTOR": "Pilot",
                "SAAS_DIRECT_DKIM_KEY_FILE": str(key_file),
                "SAAS_DIRECT_RECIPIENTS": "Recipient@DOM.test, second@dom.test",
                "STRIPE_SECRET_KEY": "test-not-a-real-key",
            },
            clear=True,
        ):
            settings = Settings.from_env()
            with patch.dict(os.environ, {"SAAS_DELIVERY_TRANSPORT": "postfix"}):
                postfix = Settings.from_env()
        self.assertEqual(settings.delivery_transport, "direct")
        self.assertEqual(postfix.delivery_transport, "postfix")
        self.assertIsNone(postfix.direct_pilot)
        self.assertIsNone(replace(postfix, live_sending=False).live_pilot)
        self.assertEqual(settings.public_origin, "https://mail.example.test")
        self.assertEqual(settings.db_path, Path("example.sqlite3"))
        self.assertTrue(settings.live_sending)
        self.assertEqual(settings.live_domains, ("approved.test", "other.test"))
        pilot = settings.direct_pilot
        assert pilot is not None
        self.assertEqual(
            postfix.live_pilot, replace(pilot, delivery_transport="postfix")
        )
        self.assertEqual(pilot.ehlo, "mail.approved.test")
        self.assertEqual(pilot.source_ip, "8.8.4.4")
        self.assertEqual(pilot.sender, "Sender@approved.test")
        self.assertEqual(pilot.selector, "pilot")
        self.assertEqual(pilot.key_path, key_file)
        self.assertEqual(pilot.recipients, ("Recipient@dom.test", "second@dom.test"))
        self.assertIsNone(replace(settings, live_sending=False).direct_pilot)
        self.assertNotIn(settings.stripe_secret_key, repr(settings))
        self.assertIsNone(Settings().direct_pilot)
        self.assertEqual(
            Settings(public_origin="http://[::1]:80/").public_origin, "http://[::1]"
        )

    def test_reject_unsafe_configuration(self) -> None:
        for origin in (
            "http://example.test",
            "http://127.0.0.1.example.test",
            "http://0.0.0.0",
            "https://user@example.test",
            "https://example.test/path",
            "https://example.test/?",
            "https://example.test:0",
            "https://example.test\r\n",
        ):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                Settings(public_origin=origin)
        with self.assertRaises(ValueError):
            Settings(live_domains=("*.approved.test",))
        with (
            patch.dict(os.environ, {"SAAS_LIVE_SENDING": "truthy"}, clear=True),
            self.assertRaises(ValueError),
        ):
            Settings.from_env()

    def test_unknown_delivery_transports_fail_closed(self) -> None:
        for mode in ("", "relay", "postfix.example", "POSTFIX"):
            with (
                self.subTest(mode=mode),
                patch.dict(os.environ, {"SAAS_DELIVERY_TRANSPORT": mode}, clear=True),
                self.assertRaisesRegex(ValueError, "SAAS_DELIVERY_TRANSPORT"),
            ):
                Settings.from_env()


class CoreTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.settings = Settings(db_path=Path(temporary.name) / "mail.sqlite3")
        self.app = create_app(self.settings)
        self.db: Database = self.app.state.db
        self.owner = self.client()

    def client(self, origin: str | None = None) -> TestClient:
        client = TestClient(self.app, base_url=origin or self.settings.public_origin)
        self.addCleanup(client.close)
        return client

    def register(self, client: TestClient, email: str = "owner@tenant.test") -> str:
        response = client.post(
            "/v1/auth/register",
            headers=CSRF,
            json={"name": " Test workspace ", "email": email, "password": PASSWORD},
        )
        self.assertEqual(response.status_code, 201, response.text)
        return str(UUID(response.json()["id"]))

    def key(self, client: TestClient) -> dict[str, str]:
        response = client.post("/v1/keys", headers=CSRF, json={"name": "Development"})
        self.assertEqual(response.status_code, 201, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        return dict(response.json())

    def send(self, secret: str, reference: str, **changes: str) -> Response:
        return self.owner.post(
            "/v1/messages",
            headers={"Authorization": f"Bearer {secret}", "Idempotency-Key": reference},
            json={**ENVELOPE, **changes},
        )

    def change_settings(self, **changes: Any) -> None:
        self.app.state.settings = replace(self.settings, **changes)

    def enable_pilot(self, **changes: Any) -> None:
        key_file = Path(self.settings.db_path).with_suffix(".key")
        key_file.write_bytes(b"mock key")
        direct = {
            "live_sending": True,
            "live_domains": ("approved.test",),
            "direct_ehlo": "outbound.approved.test",
            "direct_source_ip": "8.8.4.4",
            "direct_sender": ENVELOPE["sender"],
            "direct_dkim_selector": "pilot",
            "direct_dkim_key_file": key_file,
            "direct_recipients": (ENVELOPE["recipient"],),
        }
        self.change_settings(**(direct | changes))

    def verify(
        self, tenant: TestClient, domain: str = "approved.test"
    ) -> dict[str, str | bool]:
        added = tenant.post("/v1/domains", headers=CSRF, json={"domain": domain})
        self.assertEqual(added.status_code, 201, added.text)
        proof = str(added.json()["record_value"]).encode("ascii")
        with patch(
            "saas.app.dns.resolver.resolve",
            return_value=[SimpleNamespace(strings=(proof[:16], proof[16:]))],
        ):
            response = tenant.post(f"/v1/domains/{domain}/verify", headers=CSRF)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(response.json()["verified"])
        return dict(response.json())

    def subscription(
        self, tenant_id: str, state: str = "active", expires: int | str | None = None
    ) -> None:
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO billing_subscriptions "
                "(tenant_id, stripe_customer_id, stripe_subscription_id, status, current_period_end) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(tenant_id) DO UPDATE SET "
                "status = excluded.status, current_period_end = excluded.current_period_end",
                (
                    tenant_id,
                    f"cus_{tenant_id}",
                    f"sub_{tenant_id}",
                    state,
                    int(time()) + 3600 if expires is None else expires,
                ),
            )

    def test_factory_wal_foreign_keys_and_billing_owner_dependency(self) -> None:
        self.assertIs(self.app.state.settings, self.settings)
        with closing(self.db.connect()) as connection:
            self.assertIsInstance(
                connection.execute("SELECT 1").fetchone(), sqlite3.Row
            )
            self.assertEqual(
                connection.execute("PRAGMA journal_mode").fetchone()[0], "wal"
            )
            self.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        with (
            self.assertRaises(sqlite3.IntegrityError),
            self.db.transaction() as connection,
        ):
            connection.execute(
                "INSERT INTO suppressions VALUES ('not-a-tenant', 'example@tenant.test')"
            )
        self.assertEqual(
            self.owner.post("/v1/billing/checkout", headers=CSRF).status_code, 401
        )

    def test_owner_auth_csrf_sessions_and_logout(self) -> None:
        registration = {
            "name": "Tenant",
            "email": "Owner@Tenant.test",
            "password": PASSWORD,
        }
        self.assertEqual(
            self.owner.post("/v1/auth/register", json=registration).status_code, 403
        )
        bad_origin = {**CSRF, "Origin": "https://untrusted.test"}
        self.assertEqual(
            self.owner.post(
                "/v1/auth/register", headers=bad_origin, json=registration
            ).status_code,
            403,
        )
        trusted = {**CSRF, "Origin": self.settings.public_origin}
        response = self.owner.post(
            "/v1/auth/register", headers=trusted, json=registration
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["email"], "owner@tenant.test")
        cookie = response.headers["set-cookie"].lower()
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=lax", cookie)
        self.assertNotIn("domain=", cookie)
        self.assertNotIn("secure", cookie)
        self.assertEqual(
            self.owner.get("/v1/account").json()["id"], response.json()["id"]
        )
        self.assertEqual(
            self.owner.post("/v1/auth/logout", headers=bad_origin).status_code, 403
        )
        self.assertEqual(self.owner.post("/v1/auth/logout").status_code, 403)
        self.assertEqual(
            self.owner.post(
                "/v1/auth/register", headers=trusted, json=registration
            ).status_code,
            409,
        )
        login = {"email": registration["email"], "password": PASSWORD}
        self.assertEqual(
            self.owner.post(
                "/v1/auth/login", headers=bad_origin, json=login
            ).status_code,
            403,
        )
        failed = self.owner.post(
            "/v1/auth/login", headers=trusted, json={**login, "password": "wrong"}
        )
        self.assertEqual(failed.status_code, 401)
        old_token = self.owner.cookies.get(SESSION_COOKIE)
        old_session = self.client()
        old_session.cookies.set(SESSION_COOKIE, old_token)
        self.assertEqual(
            self.owner.post("/v1/auth/login", headers=trusted, json=login).status_code,
            200,
        )
        self.assertEqual(old_session.get("/v1/account").status_code, 401)
        token = self.owner.cookies.get(SESSION_COOKIE)
        self.assertIsNotNone(token)
        with closing(self.db.connect()) as connection:
            self.assertEqual(
                connection.execute("SELECT token_hash FROM owner_sessions").fetchone()[
                    0
                ],
                hashlib.sha256(str(token).encode("ascii")).hexdigest(),
            )
            self.assertNotEqual(
                connection.execute(
                    "SELECT password_hash FROM owner_credentials"
                ).fetchone()[0],
                PASSWORD.encode(),
            )
        logged_out = self.owner.post("/v1/auth/logout", headers=trusted)
        self.assertEqual(logged_out.status_code, 204)
        self.assertIn("Max-Age=0", logged_out.headers["set-cookie"])
        old_session.cookies.set(SESSION_COOKIE, token)
        self.assertEqual(old_session.get("/v1/account").status_code, 401)

    def test_secure_cookie_and_expired_session(self) -> None:
        origin = "https://mail.tenant.test"
        self.change_settings(public_origin=origin)
        browser = self.client(origin)
        response = browser.post(
            "/v1/auth/register",
            headers={**CSRF, "Origin": origin},
            json={"name": "Tenant", "email": "owner@tenant.test", "password": PASSWORD},
        )
        self.assertEqual(response.status_code, 201)
        self.assertIn("Secure", response.headers["set-cookie"])
        self.assertEqual(browser.get("/v1/account").status_code, 200)
        with self.db.transaction() as connection:
            connection.execute("UPDATE owner_sessions SET expires_at = 0")
        self.assertEqual(browser.get("/v1/account").status_code, 401)

    def test_login_throttle_bounds_attempts_per_email(self) -> None:
        with (
            patch("saas.app.time", SimpleNamespace(time=lambda: 1800000000)),
            patch("saas.app.check_password", return_value=False) as verify,
        ):
            for attempt in range(11):
                result = self.owner.post(
                    "/v1/auth/login",
                    headers=CSRF,
                    json={"email": "unknown@tenant.test", "password": "bad"},
                )
                self.assertEqual(result.status_code, 401 if attempt < 10 else 429)
                if attempt == 10:
                    self.assertIn("retry-after", result.headers)
            self.assertEqual(verify.call_count, 10)

    def test_signup_throttle_ignores_forwarded_headers(self) -> None:
        with (
            patch("saas.app.time", SimpleNamespace(time=lambda: 1800000000)),
            patch(
                "saas.app.new_password", return_value=(bytes(16), bytes(32))
            ) as derive,
        ):
            for attempt in range(9):
                result = self.owner.post(
                    "/v1/auth/register",
                    headers={**CSRF, "X-Forwarded-For": f"192.0.2.{attempt + 1}"},
                    json={
                        "name": "Workspace",
                        "email": f"owner-{attempt}@tenant.test",
                        "password": PASSWORD,
                    },
                )
                self.assertEqual(result.status_code, 201 if attempt < 8 else 429)
                if attempt == 8:
                    self.assertIn("retry-after", result.headers)
            self.assertEqual(derive.call_count, 8)

    def test_signup_cookie_and_key_authorization_are_tenant_scoped(self) -> None:
        first = self.register(self.owner)
        other = self.client()
        second = self.register(other, "second@tenant.test")
        self.assertNotEqual(first, second)
        first_key, other_key = self.key(self.owner), self.key(other)
        self.assertEqual(
            self.owner.get("/v1/keys").json(),
            [{key: first_key[key] for key in ("id", "name", "prefix")}],
        )
        self.assertEqual(
            other.delete(f"/v1/keys/{first_key['id']}", headers=CSRF).status_code, 404
        )
        with closing(self.db.connect()) as connection:
            row = connection.execute(
                "SELECT token_hash FROM api_keys WHERE id = ?", (first_key["id"],)
            ).fetchone()
            self.assertEqual(
                row[0], hashlib.sha256(first_key["secret"].encode("ascii")).hexdigest()
            )
        self.assertEqual(
            self.send(first_key["secret"], "shared-reference").status_code, 202
        )
        self.assertEqual(
            self.send(other_key["secret"], "shared-reference").status_code, 202
        )
        first_messages = self.owner.get("/v1/messages").json()
        self.assertEqual(len(first_messages), 1)
        message_path = f"/v1/messages/{first_messages[0]['id']}"
        self.assertEqual(other.get(message_path).status_code, 404)
        self.assertEqual(
            other.get(
                message_path, headers={"Authorization": f"Bearer {other_key['secret']}"}
            ).status_code,
            404,
        )
        api = self.client()
        bearer = {"Authorization": f"Bearer {first_key['secret']}"}
        self.assertEqual(
            api.get(message_path, headers=bearer).json(), first_messages[0]
        )
        self.assertEqual(api.get("/v1/messages", headers=bearer).status_code, 401)
        self.assertEqual(api.get("/v1/account", headers=bearer).status_code, 401)
        self.assertEqual(
            api.post("/v1/billing/checkout", headers={**CSRF, **bearer}).status_code,
            401,
        )
        self.assertEqual(
            self.owner.post(
                "/v1/messages",
                headers={**CSRF, "Idempotency-Key": "cookie-only"},
                json=ENVELOPE,
            ).status_code,
            401,
        )
        self.assertEqual(
            self.owner.delete(f"/v1/keys/{first_key['id']}", headers=CSRF).status_code,
            204,
        )
        self.assertEqual(
            self.send(first_key["secret"], "shared-reference").status_code, 401
        )
        with self.db.transaction() as connection:
            connection.execute(
                "UPDATE api_keys SET expires_at = 0 WHERE id = ?", (other_key["id"],)
            )
        self.assertEqual(self.send(other_key["secret"], "another").status_code, 401)
        self.assertEqual(other.get("/v1/keys").json(), [])

    def test_live_admission_requires_operator_policy_paid_and_tenant_proof(
        self,
    ) -> None:
        tenant = self.register(self.owner)
        api_key = self.key(self.owner)["secret"]
        other = self.client()
        self.register(other, "other@tenant.test")
        self.verify(other)
        self.enable_pilot()
        self.assertEqual(self.send(api_key, "live", mode="live").status_code, 403)
        self.subscription(tenant, "trialing")
        self.assertEqual(self.send(api_key, "live", mode="live").status_code, 403)
        self.subscription(tenant, expires=int(time()) - 1)
        self.assertEqual(
            self.owner.get("/v1/account").json()["subscription_status"], "expired"
        )
        self.assertEqual(self.send(api_key, "live", mode="live").status_code, 403)
        self.subscription(tenant, expires="not-an-epoch")
        self.assertEqual(self.send(api_key, "live", mode="live").status_code, 403)
        self.subscription(tenant)
        self.assertEqual(self.send(api_key, "live", mode="live").status_code, 403)
        self.assertFalse(self.owner.get("/v1/account").json()["live"]["enabled"])
        self.assertEqual(self.owner.get("/v1/domains").json(), [])
        self.verify(self.owner)
        self.verify(self.owner, "child.approved.test")
        self.assertEqual(
            self.send(
                api_key, "live", mode="live", sender="Sender@child.approved.test"
            ).status_code,
            403,
        )
        self.enable_pilot(live_sending=False)
        self.assertEqual(self.send(api_key, "live", mode="live").status_code, 403)
        self.enable_pilot(direct_recipients=())
        self.assertEqual(self.send(api_key, "live", mode="live").status_code, 403)
        self.assertFalse(self.owner.get("/v1/account").json()["live"]["enabled"])
        self.enable_pilot()
        for envelope in (
            {"sender": "Other@approved.test"},
            {"sender": "sender@approved.test"},
            {"recipient": "Other@destination.test"},
            {"recipient": "recipient@destination.test"},
        ):
            with self.subTest(envelope=envelope):
                self.assertEqual(
                    self.send(api_key, "live", mode="live", **envelope).status_code, 403
                )
        accepted = self.send(
            api_key, "live", mode="live", sender="Sender@APPROVED.TEST"
        )
        self.assertEqual(accepted.status_code, 202)
        self.assertEqual(accepted.json()["status"], "queued")
        account = self.owner.get("/v1/account").json()
        self.assertEqual(account["sandbox"]["used"], 0)
        self.assertEqual(account["live"], {"used": 1, "limit": 10000, "enabled": True})
        with self.db.transaction() as connection:
            connection.execute("DROP TABLE billing_subscriptions")
        self.assertEqual(self.send(api_key, "new-live", mode="live").status_code, 403)
        self.assertEqual(
            self.owner.get("/v1/account").json()["subscription_status"], "inactive"
        )
        self.assertEqual(self.send(api_key, "sandbox").json()["status"], "sandboxed")

    def test_postfix_live_admission_keeps_pilot_gates(self) -> None:
        tenant = self.register(self.owner)
        secret = self.key(self.owner)["secret"]
        self.enable_pilot(delivery_transport="postfix", live_monthly_limit=1)
        self.verify(self.owner)
        self.assertEqual(self.send(secret, "pilot", mode="live").status_code, 403)
        self.subscription(tenant)
        self.assertTrue(self.owner.get("/v1/account").json()["live"]["enabled"])
        self.assertEqual(
            self.send(
                secret, "pilot", mode="live", recipient="other@destination.test"
            ).status_code,
            403,
        )
        self.enable_pilot(delivery_transport="postfix", live_sending=False)
        self.assertFalse(self.owner.get("/v1/account").json()["live"]["enabled"])
        self.assertEqual(self.send(secret, "pilot", mode="live").status_code, 403)
        self.enable_pilot(delivery_transport="postfix", live_monthly_limit=1)
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO suppressions VALUES (?, ?)",
                (tenant, ENVELOPE["recipient"].lower()),
            )
        self.assertEqual(self.send(secret, "pilot", mode="live").status_code, 409)
        with self.db.transaction() as connection:
            connection.execute(
                "DELETE FROM suppressions WHERE tenant_id = ?", (tenant,)
            )
        queued = self.send(secret, "pilot", mode="live")
        self.assertEqual(queued.status_code, 202, queued.text)
        self.assertEqual(queued.json()["status"], "queued")
        self.assertEqual(self.send(secret, "cap", mode="live").status_code, 429)

    def test_dns_challenge_is_bounded_and_requires_an_exact_txt_record(self) -> None:
        self.register(self.owner)
        added = self.owner.post(
            "/v1/domains", headers=CSRF, json={"domain": "Approved.test."}
        ).json()
        record_name, record_value = added["record_name"], added["record_value"]
        self.assertEqual(added["domain"], "approved.test")
        self.assertFalse(added["verified"])
        endpoint = "/v1/domains/approved.test/verify"
        other = self.client()
        self.register(other, "second@tenant.test")
        with patch(
            "saas.app.dns.resolver.resolve", side_effect=dns.resolver.NXDOMAIN
        ) as resolve:
            self.assertEqual(other.post(endpoint, headers=CSRF).status_code, 404)
            resolve.assert_not_called()
            self.assertEqual(self.owner.post(endpoint, headers=CSRF).status_code, 409)
            resolve.assert_called_once_with(
                record_name + ".", "TXT", lifetime=3.0, search=False
            )
        proof = record_value.encode("ascii")
        bad_records = [
            SimpleNamespace(strings=(proof[:10],)),
            SimpleNamespace(strings=(proof[10:],)),
        ]
        with patch("saas.app.dns.resolver.resolve", return_value=bad_records):
            self.assertEqual(self.owner.post(endpoint, headers=CSRF).status_code, 409)
        self.assertFalse(self.owner.get("/v1/domains").json()[0]["verified"])
        verified = self.verify(self.owner)
        self.assertEqual(verified["record_value"], record_value)

    def test_suppression_is_case_insensitive_and_tenant_local(self) -> None:
        first = self.register(self.owner)
        a = self.key(self.owner)["secret"]
        other = self.client()
        self.register(other, "second@tenant.test")
        b = self.key(other)["secret"]
        self.enable_pilot()
        self.subscription(first)
        self.verify(self.owner)
        added = self.owner.post(
            "/v1/suppressions",
            headers=CSRF,
            json={"email": "RECIPIENT@DESTINATION.TEST"},
        )
        self.assertEqual(added.status_code, 201)
        self.assertEqual(
            self.owner.get("/v1/suppressions").json(),
            [{"email": "recipient@destination.test"}],
        )
        self.assertEqual(other.get("/v1/suppressions").json(), [])
        self.assertEqual(
            other.delete(
                "/v1/suppressions/recipient@destination.test", headers=CSRF
            ).status_code,
            404,
        )
        self.assertEqual(self.send(a, "suppressed").status_code, 409)
        self.assertEqual(self.send(a, "suppressed-live", mode="live").status_code, 409)
        self.assertEqual(self.send(b, "suppressed").status_code, 202)
        self.assertEqual(
            self.owner.delete(
                "/v1/suppressions/Recipient@destination.test", headers=CSRF
            ).status_code,
            204,
        )
        self.assertEqual(self.send(a, "suppressed").status_code, 202)
        self.assertEqual(self.owner.get("/v1/account").json()["sandbox"]["used"], 1)

    def test_message_quota_and_idempotency_hold_under_concurrent_admission(
        self,
    ) -> None:
        tenant = self.register(self.owner)
        secret = self.key(self.owner)["secret"]
        self.enable_pilot(sandbox_monthly_limit=2, live_monthly_limit=1)
        with ThreadPoolExecutor(max_workers=3) as pool:
            duplicates = list(pool.map(lambda _: self.send(secret, "same"), range(3)))
            self.assertEqual(
                [result.status_code for result in duplicates], [202, 202, 202]
            )
            self.assertEqual(len({result.json()["id"] for result in duplicates}), 1)
            results = list(pool.map(lambda i: self.send(secret, f"key-{i}"), range(3)))
        self.assertEqual(
            sorted(result.status_code for result in results), [202, 429, 429]
        )
        self.assertEqual(self.send(secret, "same", text="different").status_code, 409)
        self.assertEqual(self.send(secret, "same").json(), duplicates[0].json())
        self.subscription(tenant)
        self.verify(self.owner)
        self.assertEqual(self.send(secret, "live", mode="live").status_code, 202)
        self.assertEqual(self.send(secret, "live-2", mode="live").status_code, 429)
        with closing(self.db.connect()) as connection:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 3
            )
            self.assertEqual(
                sorted(
                    tuple(row)
                    for row in connection.execute(
                        "SELECT mode, used FROM monthly_usage"
                    )
                ),
                [("live", 1), ("sandbox", 2)],
            )

    def test_live_daily_cap_is_atomic_global_and_rolling(self) -> None:
        self.enable_pilot()
        other = self.client()
        tenants = (self.register(self.owner), self.register(other, "other@tenant.test"))
        secrets = (self.key(self.owner)["secret"], self.key(other)["secret"])
        now = int(time())
        for client, tenant in zip((self.owner, other), tenants, strict=True):
            self.subscription(tenant, expires=now + 2 * 86400)
            self.verify(client)
        clock = Mock(return_value=now)
        with patch("saas.app.time", SimpleNamespace(time=clock)):
            self.assertEqual(self.send(secrets[0], "sandbox").status_code, 202)
            first = self.send(secrets[0], "first", mode="live")
            self.assertEqual(first.status_code, 202, first.text)
            with self.db.transaction() as connection:
                connection.execute(
                    "UPDATE messages SET status = 'unknown', created_at = ? WHERE id = ?",
                    (now - 86400 + 1, first.json()["id"]),
                )
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(
                    pool.map(
                        lambda i: self.send(secrets[i % 2], f"live-{i}", mode="live"),
                        range(24),
                    )
                )
            self.assertEqual(
                sorted(result.status_code for result in results), [202] * 19 + [429] * 5
            )
            for result in results:
                if result.status_code == 429:
                    self.assertEqual(result.headers["Retry-After"], "1")
            self.assertEqual(
                self.send(secrets[0], "first", mode="live").json(), first.json()
            )
            self.assertEqual(self.send(secrets[1], "sandbox-at-cap").status_code, 202)
            with closing(self.db.connect()) as connection:
                self.assertEqual(
                    connection.execute(
                        "SELECT SUM(used) FROM monthly_usage WHERE mode = 'live'"
                    ).fetchone()[0],
                    20,
                )
            clock.return_value = now + 1
            self.assertEqual(
                self.send(secrets[1], "new-slot", mode="live").status_code, 202
            )
            self.assertEqual(
                self.send(secrets[0], "at-cap-again", mode="live").status_code, 429
            )

    def test_short_term_limit_per_tenant(self) -> None:
        self.register(self.owner)
        secret = self.key(self.owner)["secret"]
        other = self.client()
        self.register(other, "second@tenant.test")
        other_secret = self.key(other)["secret"]
        self.change_settings(send_rate_limit=1)
        self.assertEqual(self.send(secret, "first").status_code, 202)
        limited = self.send(secret, "second")
        self.assertEqual(limited.status_code, 429)
        self.assertGreater(int(limited.headers["retry-after"]), 0)
        self.assertEqual(self.send(other_secret, "second").status_code, 202)
        with self.db.transaction() as connection:
            connection.execute("UPDATE messages SET created_at = created_at - 60")
        self.assertEqual(self.send(secret, "second").status_code, 202)

    def test_reject_header_injection_bad_payloads_and_missing_idempotency(self) -> None:
        self.register(self.owner)
        secret = self.key(self.owner)["secret"]
        bearer = {"Authorization": f"Bearer {secret}"}
        self.assertEqual(
            self.owner.post("/v1/messages", headers=bearer, json=ENVELOPE).status_code,
            400,
        )
        self.assertEqual(self.send(secret, "contains space").status_code, 400)
        for field, value in (
            ("sender", "Display Name <sender@approved.test>"),
            ("recipient", "one@test.test, two@test.test"),
            ("recipient", "a..b@test.test"),
            ("sender", "sender@approved.test\n"),
            ("subject", "good\r\nBcc: hidden@destination.test"),
            ("text", "nul\x00byte"),
            ("text", "é" * 8193),
            ("mode", "invalid"),
        ):
            with self.subTest(field=field):
                result = self.send(secret, "valid", **{field: value})
                self.assertEqual(result.status_code, 422)
                self.assertEqual(
                    result.json(), {"detail": "Invalid request fields or JSON body"}
                )
        body_chunks = (b"x" * 32768 for _ in range(5))
        oversized = self.owner.post("/v1/messages", headers=bearer, content=body_chunks)
        self.assertEqual(oversized.status_code, 413)
        self.assertEqual(self.owner.get("/v1/messages").json(), [])
        cors = self.owner.options(
            "/v1/messages",
            headers={
                "Origin": "https://untrusted.test",
                "Access-Control-Request-Method": "POST",
            },
        )
        self.assertNotIn("access-control-allow-origin", cors.headers)


if __name__ == "__main__":
    unittest.main()
