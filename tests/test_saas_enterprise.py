import json
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient
from httpx import Response

from saas.app import create_app
from saas.config import Settings
from saas.security import create_local_owner

ORIGIN = "https://enterprise.example.test"
CSRF = {"X-SaaS-Request": "1"}
PASSWORD = "enterprise test passphrase"
ENVELOPE = {
    "sender": "Receipts@approved.test",
    "recipient": "buyer@example.test",
    "subject": "Your enterprise receipt",
    "text": "Thanks for your order.",
    "mode": "sandbox",
}


class EnterpriseConsoleTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.settings = Settings(
            public_origin=ORIGIN,
            db_path=Path(directory) / "enterprise.sqlite3",
            sandbox_monthly_limit=100,
            live_monthly_limit=0,
            send_rate_limit=10,
        )
        self.owner = self.local_owner(
            self.settings, "Enterprise workspace", "owner@enterprise.test"
        )
        self.other = self.local_owner(
            replace(self.settings, db_path=Path(directory) / "other-enterprise.sqlite3"),
            "Other workspace",
            "other@enterprise.test",
        )
        self.key = self.expect(
            self.owner.post("/v1/keys", headers=CSRF, json={"name": "Console"}), 201
        ).json()

    def local_owner(self, settings: Settings, name: str, email: str) -> TestClient:
        app = create_app(settings)
        create_local_owner(app.state.db, name, email, PASSWORD)
        client = self.enterContext(TestClient(app, base_url=ORIGIN))
        self.expect(
            client.post(
                "/v1/auth/login",
                headers=CSRF,
                json={"email": email, "password": PASSWORD},
            ),
            200,
        )
        return client

    def expect(self, response: Response, status: int) -> Response:
        self.assertEqual(response.status_code, status, response.text)
        return response

    def send(self, reference: str, **changes: str) -> Response:
        return self.expect(
            self.owner.post(
                "/v1/messages",
                headers={
                    "Authorization": f"Bearer {self.key['secret']}",
                    "Idempotency-Key": reference,
                },
                json={**ENVELOPE, **changes},
            ),
            202,
        )

    def test_health_stats_export_and_suppressions(self) -> None:
        health = self.expect(self.owner.get("/v1/health"), 200)
        self.assertEqual(health.json()["status"], "ok")
        self.assertEqual(health.json()["version"], "2.1-ai")
        self.assertTrue(health.json()["checks"]["database"])
        self.assertNotIn("billing", health.json()["checks"])
        self.assertEqual(health.headers["cache-control"], "no-store")

        self.assertEqual(
            self.expect(self.owner.get("/v1/stats"), 200).json()["total_messages"], 0
        )
        message = self.send("enterprise-1")
        self.assertEqual(message.json()["status"], "sandboxed")
        stats = self.expect(self.owner.get("/v1/stats"), 200).json()
        self.assertEqual(stats["total_messages"], 1)
        self.assertEqual(stats["sent_24h"], 0)
        self.assertEqual(stats["suppressed"], 0)

        exported = self.expect(self.owner.get("/v1/exports/messages"), 200)
        self.assertIn("text/csv", exported.headers["content-type"])
        self.assertIn("attachment", exported.headers["content-disposition"])
        self.assertIn(ENVELOPE["subject"], exported.text)
        self.assertIn(ENVELOPE["recipient"], exported.text)
        self.assertEqual(exported.headers["cache-control"], "no-store")
        self.assertEqual(self.expect(self.other.get("/v1/stats"), 200).json()["total_messages"], 0)

        suppressed = self.expect(
            self.owner.post(
                "/v1/suppressions", headers=CSRF, json={"email": ENVELOPE["recipient"]}
            ),
            201,
        )
        self.assertEqual(suppressed.json()["email"], ENVELOPE["recipient"])
        blocked = self.owner.post(
            "/v1/messages",
            headers={
                "Authorization": f"Bearer {self.key['secret']}",
                "Idempotency-Key": "enterprise-blocked",
            },
            json=ENVELOPE,
        )
        self.assertEqual(blocked.status_code, 409)
        self.assertEqual(self.expect(self.owner.get("/v1/stats"), 200).json()["suppressed"], 1)
        self.expect(
            self.owner.delete(
                f"/v1/suppressions/{ENVELOPE['recipient']}", headers=CSRF
            ),
            204,
        )
        self.send("enterprise-2")

    def test_audit_trail_covers_account_key_and_webhook_actions(self) -> None:
        webhook = self.expect(
            self.owner.post(
                "/v1/webhooks",
                headers=CSRF,
                json={
                    "name": "Ops events",
                    "url": "https://hooks.example.test/sendpower",
                    "events": ["key.created", "domain.verified"],
                },
            ),
            201,
        ).json()
        self.assertTrue(webhook["secret"].startswith("whsec_"))
        listed = self.expect(self.owner.get("/v1/webhooks"), 200).json()
        self.assertEqual(len(listed), 1)
        self.assertNotIn("secret", listed[0])
        self.assertEqual(listed[0]["events"], ["key.created", "domain.verified"])

        self.send("enterprise-audit")
        actions = [
            item["action"]
            for item in self.expect(self.owner.get("/v1/audit"), 200).json()
        ]
        for action in (
            "auth.login",
            "key.created",
            "webhook.created",
            "message.submitted",
        ):
            self.assertIn(action, actions)
        other_actions = [
            item["action"]
            for item in self.expect(self.other.get("/v1/audit"), 200).json()
        ]
        self.assertIn("auth.login", other_actions)
        self.assertTrue({"key.created", "webhook.created", "message.submitted"}.isdisjoint(other_actions))

        self.expect(
            self.owner.delete(f"/v1/webhooks/{webhook['id']}", headers=CSRF), 204
        )
        self.expect(
            self.owner.delete(f"/v1/keys/{self.key['id']}", headers=CSRF), 204
        )
        actions = [
            item["action"]
            for item in self.expect(self.owner.get("/v1/audit"), 200).json()
        ]
        self.assertIn("webhook.deleted", actions)
        self.assertIn("key.revoked", actions)
        for item in self.expect(self.owner.get("/v1/audit"), 200).json():
            self.assertIsInstance(json.loads(item["detail"]), dict)

    def test_webhook_targets_are_restricted_to_public_https(self) -> None:
        for url in (
            "http://hooks.example.test/events",
            "https://127.0.0.1/events",
            "https://localhost/events",
            "https://user:pass@hooks.example.test/events",
            "https://hooks.example.test:8443/events",
        ):
            with self.subTest(url=url):
                self.assertEqual(
                    self.owner.post(
                        "/v1/webhooks",
                        headers=CSRF,
                        json={"name": "Bad", "url": url, "events": ["key.created"]},
                    ).status_code,
                    422,
                )
        self.assertEqual(
            self.owner.post(
                "/v1/webhooks",
                headers=CSRF,
                json={
                    "name": "Bad events",
                    "url": "https://hooks.example.test/events",
                    "events": ["unknown.event"],
                },
            ).status_code,
            422,
        )
        created = self.expect(
            self.owner.post(
                "/v1/webhooks",
                headers=CSRF,
                json={
                    "name": "Good",
                    "url": "https://hooks.example.test/events",
                    "events": ["key.created"],
                },
            ),
            201,
        ).json()
        self.assertEqual(created["url"], "https://hooks.example.test/events")
        self.assertEqual(
            self.expect(
                self.owner.get(f"/v1/webhooks/{created['id']}/deliveries"), 200
            ).json(),
            [],
        )

    def test_dashboard_wires_enterprise_sections_to_api(self) -> None:
        page = self.expect(self.owner.get("/"), 200)
        for marker in (
            'href="#suppressions"',
            'href="#webhooks"',
            'href="#observability"',
            'id="suppression-form"',
            'id="webhook-form"',
            'id="audit-list"',
            'id="export-messages"',
            'href="/v1/exports/messages"',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, page.text)
        self.assertNotIn("'unsafe-inline'", page.headers["content-security-policy"])

        script = self.expect(
            self.owner.get("/assets/saas/dashboard.js"), 200
        ).text
        self.assertIn("`/v1/${scope}`", script)
        for scope in ("suppressions", "webhooks", "audit", "stats", "health"):
            with self.subTest(scope=scope):
                self.assertIn(f"{scope}:", script)
                self.assertIn(f"'{scope}'", script)
        self.assertIn("operational-metrics", self.expect(
            self.owner.get("/assets/saas/dashboard.css"), 200
        ).text)
