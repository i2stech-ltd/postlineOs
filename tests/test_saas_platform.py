import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient

from saas.app import create_app
from saas.config import Settings

ORIGIN = "https://platform.example.test"
CSRF = {"X-SaaS-Request": "1"}
PASSWORD = "platform test passphrase"


class PlatformTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.settings = Settings(
            public_origin=ORIGIN,
            db_path=Path(directory) / "platform.sqlite3",
            sandbox_monthly_limit=100,
            live_monthly_limit=0,
            send_rate_limit=10,
        )
        self.app = create_app(self.settings)
        self.client = self.enterContext(TestClient(self.app, base_url=ORIGIN))
        response = self.client.post(
            "/v1/auth/register",
            headers=CSRF,
            json={"name": "Platform workspace", "email": "owner@platform.test", "password": PASSWORD},
        )
        self.assertEqual(response.status_code, 201)
        key = self.client.post("/v1/keys", headers=CSRF, json={"name": "CLI"})
        self.assertEqual(key.status_code, 201)
        self.api_key = key.json()["secret"]

    def test_template_lifecycle_and_publish_gate(self) -> None:
        created = self.client.post(
            "/v1/templates",
            headers=CSRF,
            json={
                "name": "Receipt",
                "purpose": "transactional",
                "subject": "Your order {{order_id}}",
                "preview_text": "Order update",
                "text": "Hello {{first_name}}",
                "html": "<p>Hello {{first_name}}</p>",
                "variables": [{"name": "first_name", "fallback": "there", "required": False}],
            },
        )
        self.assertEqual(created.status_code, 201)
        template = created.json()
        self.assertEqual(template["status"], "draft")

        base = {
            "name": template["name"],
            "purpose": template["purpose"],
            "subject": template["subject"],
            "preview_text": template["preview_text"],
            "text": template["text"],
            "html": template["html"],
            "variables": template["variables"],
        }
        bad = self.client.put(
            f"/v1/templates/{template['id']}",
            headers=CSRF,
            json={**base, "html": '<a href="http://insecure.test">x</a>'},
        )
        self.assertEqual(bad.status_code, 200)
        publish = self.client.post(f"/v1/templates/{template['id']}/publish", headers=CSRF)
        self.assertEqual(publish.status_code, 409)

        good = self.client.put(
            f"/v1/templates/{template['id']}",
            headers=CSRF,
            json={**base, "html": "<p>Hello {{first_name}}</p>"},
        )
        self.assertEqual(good.status_code, 200)
        published = self.client.post(f"/v1/templates/{template['id']}/publish", headers=CSRF)
        self.assertEqual(published.status_code, 200)
        self.assertEqual(published.json()["template"]["status"], "published")

        listed = self.client.get("/v1/templates")
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.json()[0]["id"], template["id"])

    def test_analytics_summary(self) -> None:
        message = self.client.post(
            "/v1/messages",
            headers={"Authorization": f"Bearer {self.api_key}", "Idempotency-Key": "cli-msg-1"},
            json={
                "sender": "Receipts@approved.test",
                "recipient": "buyer@example.test",
                "subject": "Hello",
                "text": "Hi",
                "mode": "sandbox",
            },
        )
        self.assertEqual(message.status_code, 202)
        event = self.client.post(
            "/v1/events",
            headers={"Authorization": f"Bearer {self.api_key}"},
            json={"message_id": message.json()["id"], "type": "opened", "user_agent": "Mozilla/5.0"},
        )
        self.assertEqual(event.status_code, 202)

        summary = self.client.get("/v1/analytics/summary")
        self.assertEqual(summary.status_code, 200)
        body = summary.json()
        self.assertEqual(body["human_events"]["opened"], 1)
        self.assertEqual(body["messages_by_status"]["sandboxed"], 1)

    def test_webhook_replay_requires_existing_delivery(self) -> None:
        response = self.client.post("/v1/webhooks/missing/deliveries/missing/replay", headers=CSRF)
        self.assertEqual(response.status_code, 404)

    def test_workflow_run_now(self) -> None:
        created = self.client.post(
            "/v1/workflows",
            headers=CSRF,
            json={"name": "Summary", "action": "analytics.summary", "schedule_seconds": 0},
        )
        self.assertEqual(created.status_code, 201)
        workflow_id = created.json()["id"]
        run = self.client.post(f"/v1/workflows/{workflow_id}/run", headers=CSRF)
        self.assertEqual(run.status_code, 200)
        self.assertEqual(run.json()["status"], "completed")
        runs = self.client.get("/v1/workflows/runs")
        self.assertEqual(runs.status_code, 200)
        self.assertEqual(len(runs.json()), 1)

    def test_bootstrap_requires_explicit_confirm(self) -> None:
        response = self.client.post(
            "/v1/bootstrap/cloudflare",
            headers=CSRF,
            json={
                "domain": "mail.example.test",
                "zone_id": "0123456789abcdef0123456789abcdef",
                "api_token": "token_test_123",
                "source_ip": "8.8.8.8",
                "inbound_mx": "mx.example.net",
                "selector": "postline",
                "confirm": False,
            },
        )
        self.assertEqual(response.status_code, 400)
