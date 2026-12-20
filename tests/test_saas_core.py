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

import dns.resolver
from fastapi.testclient import TestClient
from httpx import Response

from saas.app import create_app
from saas.config import Settings
from saas.db import Database
from saas.security import SESSION_COOKIE, create_local_owner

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
        self.assertFalse(any(name.startswith("stripe_") for name in dir(settings)))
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

    def test_loopback_proxy_requires_explicit_opt_in_and_https(self) -> None:
        with patch.dict(
            os.environ, {"SAAS_PUBLIC_ORIGIN": "https://postline.test"}, clear=True
        ):
            self.assertFalse(Settings.from_env().trust_loopback_proxy)
            with patch.dict(os.environ, {"SAAS_TRUST_LOOPBACK_PROXY": "true"}):
                self.assertTrue(Settings.from_env().trust_loopback_proxy)
            with (
                patch.dict(os.environ, {"SAAS_TRUST_LOOPBACK_PROXY": "maybe"}),
                self.assertRaisesRegex(ValueError, "SAAS_TRUST_LOOPBACK_PROXY"),
            ):
                Settings.from_env()
        with self.assertRaisesRegex(ValueError, "requires an HTTPS public origin"):
            Settings(trust_loopback_proxy=True)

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

    def provision_owner(self) -> str:
        email = "owner@tenant.test"
        owner_id = create_local_owner(self.db, "Test workspace", email, PASSWORD)
        response = self.owner.post(
            "/v1/auth/login", headers=CSRF, json={"email": email, "password": PASSWORD}
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["id"], owner_id)
        return owner_id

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

    def test_factory_wal_and_foreign_keys(self) -> None:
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

    def test_readiness_is_public_but_health_requires_an_owner(self) -> None:
        response = self.owner.get("/v1/ready")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(self.owner.get("/v1/health").status_code, 401)

        self.provision_owner()
        key = self.key(self.owner)["secret"]
        api_client = self.client()
        response = api_client.get("/v1/health", headers={"Authorization": f"Bearer {key}"})
        self.assertEqual(response.status_code, 401)
        health = self.owner.get("/v1/health")
        self.assertEqual(health.status_code, 200)
        self.assertTrue(health.json()["checks"]["database"])

    def test_readiness_fails_when_database_is_missing_or_uninitialized(self) -> None:
        self.settings.db_path.unlink()
        response = self.owner.get("/v1/ready")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"status": "unavailable"})
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertFalse(self.settings.db_path.exists())

        self.settings.db_path.touch()
        response = self.owner.get("/v1/ready")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"status": "unavailable"})

    def test_account_omits_hosted_fields_and_defaults_to_disabled_live(self) -> None:
        self.assertEqual(self.owner.get("/v1/account").status_code, 401)
        owner_id = self.provision_owner()
        response = self.owner.get("/v1/account")
        self.assertEqual(response.status_code, 200)
        account = response.json()
        self.assertEqual(account["id"], owner_id)
        self.assertTrue(
            {"subscription_status", "email_verified_at", "private_sandbox"}.isdisjoint(account)
        )
        self.assertIs(account["live"]["enabled"], False)
        self.change_settings(live_sending=True)
        self.assertIs(self.owner.get("/v1/account").json()["live"]["enabled"], False)

    def test_owner_auth_csrf_sessions_and_logout(self) -> None:
        owner_id = create_local_owner(self.db, "Tenant", "Owner@Tenant.test", PASSWORD)
        login = {"email": "OWNER@TENANT.TEST", "password": PASSWORD}
        self.assertEqual(self.owner.get("/v1/account").status_code, 401)
        self.assertEqual(
            self.owner.post("/v1/auth/login", json=login).status_code, 403
        )
        bad_origin = {**CSRF, "Origin": "https://untrusted.test"}
        self.assertEqual(
            self.owner.post("/v1/auth/login", headers=bad_origin, json=login).status_code,
            403,
        )
        trusted = {**CSRF, "Origin": self.settings.public_origin}
        response = self.owner.post("/v1/auth/login", headers=trusted, json=login)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["id"], owner_id)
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
        email = "owner@tenant.test"
        create_local_owner(self.db, "Tenant", email, PASSWORD)
        response = browser.post(
            "/v1/auth/login",
            headers={**CSRF, "Origin": origin},
            json={"email": email, "password": PASSWORD},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("Secure", response.headers["set-cookie"])
        self.assertEqual(browser.get("/v1/account").status_code, 200)
        with self.db.transaction() as connection:
            connection.execute("UPDATE owner_sessions SET expires_at = 0")
        self.assertEqual(browser.get("/v1/account").status_code, 401)

    def test_https_dashboard_through_loopback_proxy(self) -> None:
        origin = "https://postline.tenant.test"
        settings = replace(self.settings, public_origin=origin, trust_loopback_proxy=True)
        app = create_app(settings)
        browser = self.enterContext(
            TestClient(app, base_url=origin, client=("127.0.0.1", 5000))
        )
        direct = self.enterContext(
            TestClient(app, base_url=origin, client=("192.0.2.20", 5000))
        )
        private = self.enterContext(TestClient(self.app, client=("127.0.0.1", 5000)))
        email = "owner@tenant.test"
        create_local_owner(self.db, "Tenant", email, PASSWORD)
        login = {"email": email, "password": PASSWORD}
        forwarded = {
            **CSRF,
            "Origin": origin,
            "X-Forwarded-For": "192.0.2.10",
            "X-Forwarded-Proto": "https",
        }

        self.assertEqual(browser.get("/").status_code, 200)
        self.assertEqual(browser.get("/v1/account").status_code, 401)
        response = browser.post("/v1/auth/login", headers=forwarded, json=login)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Secure", response.headers["set-cookie"])
        self.assertEqual(browser.get("/v1/account").json()["email"], email)
        foreign_origin = {**forwarded, "Origin": "https://untrusted.test"}
        self.assertEqual(
            browser.post("/v1/auth/logout", headers=foreign_origin).status_code, 403
        )

        wrong = {**login, "password": "wrong"}
        forged = {**forwarded, "X-Forwarded-For": "192.0.2.30"}
        self.assertEqual(
            direct.post("/v1/auth/login", headers=forged, json=wrong).status_code, 401
        )
        self.assertEqual(
            private.post(
                "/v1/auth/login",
                headers={**CSRF, "X-Forwarded-For": "192.0.2.40"},
                json=wrong,
            ).status_code,
            401,
        )
        with closing(self.db.connect()) as connection:
            buckets = connection.execute(
                "SELECT bucket FROM request_limits WHERE bucket LIKE 'login:source:%'"
            )
            self.assertCountEqual(
                [row["bucket"] for row in buckets],
                [
                    "login:source:" + hashlib.sha256(ip).hexdigest()
                    for ip in (b"192.0.2.10", b"192.0.2.20", b"127.0.0.1")
                ],
            )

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

    def test_login_throttle_ignores_forwarded_headers(self) -> None:
        with (
            patch("saas.app.time", SimpleNamespace(time=lambda: 1800000000)),
            patch("saas.app.check_password", return_value=False) as verify,
        ):
            for attempt in range(31):
                result = self.owner.post(
                    "/v1/auth/login",
                    headers={**CSRF, "X-Forwarded-For": f"192.0.2.{attempt + 1}"},
                    json={"email": f"unknown-{attempt}@tenant.test", "password": "bad"},
                )
                self.assertEqual(result.status_code, 401 if attempt < 30 else 429)
                if attempt == 30:
                    self.assertIn("retry-after", result.headers)
            self.assertEqual(verify.call_count, 30)

    def test_owner_sessions_and_api_keys_have_distinct_permissions(self) -> None:
        self.provision_owner()
        first_key, second_key = self.key(self.owner), self.key(self.owner)
        self.assertCountEqual(
            self.owner.get("/v1/keys").json(),
            [
                {field: key[field] for field in ("id", "name", "prefix")}
                for key in (first_key, second_key)
            ],
        )
        with closing(self.db.connect()) as connection:
            row = connection.execute(
                "SELECT token_hash FROM api_keys WHERE id = ?", (first_key["id"],)
            ).fetchone()
            self.assertEqual(
                row[0], hashlib.sha256(first_key["secret"].encode("ascii")).hexdigest()
            )
        sent = self.send(first_key["secret"], "message")
        self.assertEqual(sent.status_code, 202, sent.text)
        messages = self.owner.get("/v1/messages").json()
        self.assertEqual(len(messages), 1)
        message_path = f"/v1/messages/{sent.json()['id']}"
        key_path = f"/v1/keys/{first_key['id']}"
        api = self.client()
        bearer = {"Authorization": f"Bearer {first_key['secret']}"}
        self.assertEqual(api.get(message_path).status_code, 401)
        self.assertEqual(api.get(message_path, headers=bearer).json(), messages[0])
        for endpoint in ("/v1/messages", "/v1/account", "/v1/keys"):
            with self.subTest(endpoint=endpoint):
                self.assertEqual(api.get(endpoint, headers=bearer).status_code, 401)
        self.assertEqual(api.delete(key_path, headers={**CSRF, **bearer}).status_code, 401)
        self.assertEqual(
            self.owner.post(
                "/v1/messages",
                headers={**CSRF, "Idempotency-Key": "cookie-only"},
                json=ENVELOPE,
            ).status_code,
            401,
        )
        self.assertEqual(self.owner.delete(key_path, headers=CSRF).status_code, 204)
        self.assertEqual(self.send(first_key["secret"], "message").status_code, 401)
        self.assertEqual(api.get(message_path, headers=bearer).status_code, 401)
        second_bearer = {"Authorization": f"Bearer {second_key['secret']}"}
        self.assertEqual(api.get(message_path, headers=second_bearer).status_code, 200)
        with self.db.transaction() as connection:
            connection.execute(
                "UPDATE api_keys SET expires_at = 0 WHERE id = ?", (second_key["id"],)
            )
        self.assertEqual(self.send(second_key["secret"], "another").status_code, 401)
        self.assertEqual(self.owner.get("/v1/keys").json(), [])

    def test_live_admission_requires_operator_policy_and_exact_domain_proof(self) -> None:
        self.provision_owner()
        api_key = self.key(self.owner)["secret"]
        self.enable_pilot()
        self.assertEqual(self.owner.get("/v1/domains").json(), [])
        self.assertEqual(self.send(api_key, "live", mode="live").status_code, 403)
        self.verify(self.owner, "child.approved.test")
        added = self.owner.post("/v1/domains", headers=CSRF, json={"domain": "approved.test"})
        self.assertEqual(added.status_code, 201, added.text)
        self.assertEqual(self.send(api_key, "live", mode="live").status_code, 403)
        self.assertFalse(self.owner.get("/v1/account").json()["live"]["enabled"])
        self.verify(self.owner)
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
        with closing(self.db.connect()) as connection:
            self.assertIsNone(
                connection.execute(
                    "SELECT name FROM sqlite_master WHERE name = 'billing_subscriptions'"
                ).fetchone()
            )
        accepted = self.send(
            api_key, "live", mode="live", sender="Sender@APPROVED.TEST"
        )
        self.assertEqual(accepted.status_code, 202)
        self.assertEqual(accepted.json()["status"], "queued")
        account = self.owner.get("/v1/account").json()
        self.assertEqual(account["sandbox"]["used"], 0)
        self.assertEqual(account["live"], {"used": 1, "limit": 10000, "enabled": True})
        self.assertEqual(self.send(api_key, "sandbox").json()["status"], "sandboxed")

    def test_postfix_live_admission_keeps_pilot_gates(self) -> None:
        tenant = self.provision_owner()
        secret = self.key(self.owner)["secret"]
        self.enable_pilot(delivery_transport="postfix", live_monthly_limit=1)
        self.assertEqual(self.send(secret, "pilot", mode="live").status_code, 403)
        self.verify(self.owner)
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
        self.provision_owner()
        added = self.owner.post(
            "/v1/domains", headers=CSRF, json={"domain": "Approved.test."}
        ).json()
        record_name, record_value = added["record_name"], added["record_value"]
        self.assertEqual(added["domain"], "approved.test")
        self.assertFalse(added["verified"])
        endpoint = "/v1/domains/approved.test/verify"
        api = self.client()
        headers = {**CSRF, "Authorization": f"Bearer {self.key(self.owner)['secret']}"}
        with patch(
            "saas.app.dns.resolver.resolve", side_effect=dns.resolver.NXDOMAIN
        ) as resolve:
            self.assertEqual(api.post(endpoint, headers=headers).status_code, 401)
            self.assertEqual(
                self.owner.post("/v1/domains/unknown.test/verify", headers=CSRF).status_code,
                404,
            )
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

    def test_suppression_is_case_insensitive_and_requires_owner_to_remove(self) -> None:
        self.provision_owner()
        secret = self.key(self.owner)["secret"]
        api = self.client()
        headers = {**CSRF, "Authorization": f"Bearer {secret}"}
        self.enable_pilot()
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
        self.assertEqual(api.get("/v1/suppressions", headers=headers).status_code, 401)
        endpoint = "/v1/suppressions/Recipient@destination.test"
        self.assertEqual(api.delete(endpoint, headers=headers).status_code, 401)
        self.assertEqual(self.send(secret, "suppressed").status_code, 409)
        self.assertEqual(self.send(secret, "suppressed-live", mode="live").status_code, 409)
        self.assertEqual(
            self.send(secret, "other", recipient="other@destination.test").status_code,
            202,
        )
        self.assertEqual(self.owner.delete(endpoint, headers=CSRF).status_code, 204)
        self.assertEqual(self.send(secret, "suppressed").status_code, 202)
        self.assertEqual(self.owner.get("/v1/account").json()["sandbox"]["used"], 2)

    def test_recorded_opt_out_blocks_sandbox_and_live_without_consuming_quota(self) -> None:
        self.provision_owner()
        secret = self.key(self.owner)["secret"]
        self.enable_pilot()
        self.verify(self.owner)
        email = ENVELOPE["recipient"].lower()
        response = self.owner.post(
            "/v1/contacts", headers=CSRF, json={"email": email, "status": "unsubscribed"}
        )
        self.assertEqual(response.status_code, 201, response.text)
        for mode in ("sandbox", "live"):
            blocked = self.send(secret, f"blocked-{mode}", mode=mode)
            self.assertEqual(blocked.status_code, 409, blocked.text)
            self.assertEqual(blocked.json()["detail"], "Recipient is suppressed")
        self.assertEqual(self.owner.get("/v1/messages").json(), [])
        account = self.owner.get("/v1/account").json()
        self.assertEqual((account["sandbox"]["used"], account["live"]["used"]), (0, 0))
        self.assertEqual(self.owner.get("/v1/suppressions").json(), [{"email": email}])
        self.assertEqual(self.owner.delete(f"/v1/suppressions/{email}", headers=CSRF).status_code, 409)

    def test_authenticated_negative_events_suppress_the_messages_recipient(self) -> None:
        self.provision_owner()
        secret = self.key(self.owner)["secret"]
        api = self.client()
        auth = {"Authorization": f"Bearer {secret}"}
        for event_type in ("bounced", "complained", "suppressed"):
            with self.subTest(event_type=event_type):
                email = f"{event_type}@destination.test"
                first = self.send(secret, event_type, recipient=email)
                self.assertEqual(first.status_code, 202, first.text)
                payload = {"message_id": first.json()["id"], "type": event_type}
                self.assertEqual(api.post("/v1/events", json=payload).status_code, 401)
                unknown = api.post(
                    "/v1/events",
                    headers=auth,
                    json={**payload, "message_id": "00000000-0000-0000-0000-000000000000"},
                )
                self.assertEqual(unknown.status_code, 404)
                event = api.post("/v1/events", headers=auth, json=payload)
                self.assertEqual(event.status_code, 202, event.text)
                replay = self.send(secret, event_type, recipient=email)
                self.assertEqual(replay.json()["id"], first.json()["id"])
                blocked = self.send(secret, f"retry-{event_type}", recipient=email.upper())
                self.assertEqual(blocked.status_code, 409, blocked.text)
        self.assertEqual(len(self.owner.get("/v1/messages").json()), 3)
        self.assertEqual(
            self.send(secret, "unaffected", recipient="other@destination.test").status_code,
            202,
        )

    def test_complaints_require_workspace_authentication_and_block_only_recipient(self) -> None:
        self.provision_owner()
        secret = self.key(self.owner)["secret"]
        no_session = self.client()
        report = {"recipient": ENVELOPE["recipient"].upper(), "signal_type": "feedback_loop"}
        self.assertEqual(no_session.post("/v1/complaints", json=report).status_code, 401)
        self.assertEqual(self.owner.post("/v1/complaints", json=report).status_code, 403)
        self.assertEqual(self.owner.get("/v1/suppressions").json(), [])
        auth = {"Authorization": f"Bearer {secret}"}
        for invalid in ({"recipient": "not-an-email"}, {**report, "tenant_id": "other"}):
            self.assertEqual(no_session.post("/v1/complaints", json=invalid, headers=auth).status_code, 422)
        complaint = no_session.post("/v1/complaints", json=report, headers=auth)
        self.assertEqual(complaint.status_code, 200, complaint.text)
        self.assertEqual(complaint.json()["complained_emails"], [ENVELOPE["recipient"].lower()])
        duplicate = self.owner.post("/v1/complaints", json=report, headers=CSRF)
        self.assertEqual(duplicate.status_code, 200, duplicate.text)
        self.assertEqual(duplicate.json()["complained_emails"], [])
        self.assertEqual(self.send(secret, "complaint").status_code, 409)
        self.assertEqual(
            self.send(secret, "unaffected", recipient="other@destination.test").status_code,
            202,
        )

    def test_message_quota_and_idempotency_hold_under_concurrent_admission(
        self,
    ) -> None:
        self.provision_owner()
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

    def test_live_daily_cap_is_atomic_across_keys_and_rolling(self) -> None:
        self.enable_pilot()
        self.provision_owner()
        secrets = (self.key(self.owner)["secret"], self.key(self.owner)["secret"])
        self.verify(self.owner)
        now = int(time())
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

    def test_short_term_limit_is_shared_by_workspace_keys(self) -> None:
        self.provision_owner()
        first_key, second_key = self.key(self.owner), self.key(self.owner)
        self.change_settings(send_rate_limit=1)
        self.assertEqual(self.send(first_key["secret"], "first").status_code, 202)
        limited = self.send(second_key["secret"], "second")
        self.assertEqual(limited.status_code, 429)
        self.assertGreater(int(limited.headers["retry-after"]), 0)
        with self.db.transaction() as connection:
            connection.execute("UPDATE messages SET created_at = created_at - 60")
        self.assertEqual(self.send(second_key["secret"], "second").status_code, 202)

    def test_reject_header_injection_bad_payloads_and_missing_idempotency(self) -> None:
        self.provision_owner()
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
