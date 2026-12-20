import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient
from httpx import Response

from saas.app import create_app
from saas.config import Settings
from saas.security import create_local_owner

ORIGIN = "https://ai.example.test"
CSRF = {"X-SaaS-Request": "1"}
PASSWORD = "bounded ai test passphrase"
ENVELOPE = {
    "sender": "Receipts@approved.test",
    "recipient": "buyer@example.test",
    "subject": "Your receipt",
    "text": "Thanks for your order.",
    "mode": "sandbox",
}


class AIWorkspaceTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.settings = Settings(
            public_origin=ORIGIN,
            db_path=Path(directory) / "ai.sqlite3",
            sandbox_monthly_limit=100,
            live_monthly_limit=0,
            send_rate_limit=10,
            ai_daily_limit=20,
        )
        self.owner = self.local_owner(self.settings, "AI workspace", "owner@ai.test")
        self.other = self.local_owner(
            replace(self.settings, db_path=Path(directory) / "other-ai.sqlite3"),
            "Other workspace",
            "other@ai.test",
        )
        self.key = self.expect(
            self.owner.post("/v1/keys", headers=CSRF, json={"name": "AI tests"}), 201
        ).json()

    def expect(self, response: Response, status: int) -> Response:
        self.assertEqual(response.status_code, status, response.text)
        return response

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

    def post_ai(self, client: TestClient, task: str, body: dict) -> Response:
        return client.post(f"/v1/ai/{task}", headers=CSRF, json=body)

    def test_draft_is_audited_budgeted_reviewable_and_instance_scoped(self) -> None:
        status = self.expect(self.owner.get("/v1/ai"), 200).json()
        self.assertEqual(status["provider"], "local")
        self.assertEqual(status["model"], "postline-rules-v1")
        self.assertEqual(status["limit"], 20)
        self.assertEqual(status["remaining"], 20)
        self.assertEqual(status["capabilities"], ["draft", "preflight", "dns", "analytics", "inbox"])

        draft = self.expect(
            self.post_ai(self.owner, "draft", {
                "purpose": "transactional",
                "goal": "confirm an order",
                "audience": "new customers",
                "details": "Your order is ready.",
                "tone": "concise",
            }),
            200,
        ).json()
        self.assertEqual(draft["provider"], "local")
        self.assertFalse(draft["fallback"])
        self.assertTrue(draft["approval_required"])
        self.assertTrue(draft["subjects"])
        self.assertIn("{{first_name}}", draft["text"])
        self.assertTrue(draft["checks"]["ready"])

        run_id = draft["run_id"]
        runs = self.expect(self.owner.get("/v1/ai/runs"), 200).json()
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["task"], "draft")
        self.assertFalse(runs[0]["approved"])
        self.assertEqual(runs[0]["preview"], draft["subjects"][0])

        run = self.expect(self.owner.get(f"/v1/ai/runs/{run_id}"), 200).json()
        self.assertEqual(run["output"]["subjects"], draft["subjects"])
        self.assertEqual(run["input"]["goal"], "confirm an order")

        self.expect(
            self.owner.post(f"/v1/ai/runs/{run_id}/approve", headers=CSRF), 200
        )
        self.assertTrue(
            self.expect(self.owner.get("/v1/ai/runs"), 200).json()[0]["approved"]
        )
        self.assertEqual(self.expect(self.owner.get("/v1/ai"), 200).json()["remaining"], 19)

        actions = [
            item["action"]
            for item in self.expect(self.owner.get("/v1/audit"), 200).json()
        ]
        self.assertIn("ai.draft", actions)
        self.assertIn("ai.approved", actions)

        self.assertEqual(self.expect(self.other.get("/v1/ai/runs"), 200).json(), [])
        self.assertEqual(
            self.other.get(f"/v1/ai/runs/{run_id}").status_code, 404
        )
        self.assertEqual(
            self.other.post(f"/v1/ai/runs/{run_id}/approve", headers=CSRF).status_code,
            404,
        )

    def test_preflight_dns_analytics_and_inbox_actions(self) -> None:
        preflight = self.expect(
            self.post_ai(self.owner, "preflight", {
                "stream": "marketing",
                "subject": "A short marketing note",
                "text": "Read more at http://insecure.test.",
                "html": '<a href="http://insecure.test">Read</a><img src="pixel.png">',
            }),
            200,
        ).json()
        codes = {item["code"] for item in preflight["findings"]}
        self.assertIn("insecure_link", codes)
        self.assertIn("image_alt", codes)
        self.assertIn("missing_unsubscribe", codes)
        self.assertFalse(preflight["ready"])

        dns = self.expect(
            self.post_ai(self.owner, "dns", {
                "domain": "mail.example.test",
                "records": [
                    {"type": "TXT", "name": "mail.example.test", "value": "v=spf1 include:a.test ~all"},
                    {"type": "TXT", "name": "mail.example.test", "value": "v=spf1 include:b.test ~all"},
                    {"type": "TXT", "name": "_dmarc.mail.example.test", "value": "v=DMARC1; p=none"},
                    {"type": "CNAME", "name": "_dmarc.mail.example.test", "value": "dmarc.provider.test"},
                    {"type": "CNAME", "name": "mail.example.test", "value": "cdn.provider.test", "proxied": True},
                ],
            }),
            200,
        ).json()
        dns_codes = {item["code"] for item in dns["checks"]}
        self.assertIn("duplicate_spf", dns_codes)
        self.assertIn("dmarc_conflict", dns_codes)
        self.assertIn("root_cname", dns_codes)
        self.assertIn("proxied_cname", dns_codes)
        self.assertEqual(dns["domain"], "mail.example.test")

        message = self.expect(
            self.owner.post(
                "/v1/messages",
                headers={
                    "Authorization": f"Bearer {self.key['secret']}",
                    "Idempotency-Key": "ai-analytics-message",
                },
                json=ENVELOPE,
            ),
            202,
        ).json()
        event = self.expect(
            self.owner.post(
                "/v1/events",
                headers={"Authorization": f"Bearer {self.key['secret']}"},
                json={
                    "message_id": message["id"],
                    "type": "clicked",
                    "stream": "marketing",
                    "user_agent": "Mozilla/5.0",
                },
            ),
            202,
        ).json()
        self.assertEqual(event["actor"], "human")

        analytics = self.expect(
            self.post_ai(self.owner, "analytics", {
                "question": "How many human clicks in the last 7 days for marketing?"
            }),
            200,
        ).json()
        self.assertEqual(analytics["query"]["metric"], "human_clicks")
        self.assertEqual(analytics["query"]["range_days"], 7)
        self.assertEqual(analytics["query"]["stream"], "marketing")
        self.assertEqual(analytics["result"]["count"], 1)

        other_analytics = self.expect(
            self.post_ai(self.other, "analytics", {
                "question": "How many human clicks in the last 7 days for marketing?"
            }),
            200,
        ).json()
        self.assertEqual(other_analytics["result"]["count"], 0)

        inbox = self.expect(
            self.post_ai(self.owner, "inbox", {
                "thread_text": "Customer: Please confirm the timeline.\nSupport: Checking now.",
                "intent": "confirm the timeline",
                "tone": "friendly",
            }),
            200,
        ).json()
        self.assertIn("Thanks for the note", inbox["draft"])
        self.assertTrue(inbox["approval_required"])

        actions = [
            item["action"]
            for item in self.expect(self.owner.get("/v1/audit"), 200).json()
        ]
        for action in ("ai.preflight", "ai.dns", "ai.analytics", "ai.inbox", "event.ingested"):
            self.assertIn(action, actions)

    def test_ai_inputs_are_bounded_csrf_checked_and_key_accessible(self) -> None:
        self.assertEqual(
            self.owner.post(
                "/v1/ai/draft",
                json={"purpose": "transactional", "goal": "confirm an order"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.owner.post(
                "/v1/ai/analytics",
                headers=CSRF,
                json={"question": "a" * 4000},
            ).status_code,
            413,
        )
        self.assertEqual(
            self.post_ai(self.owner, "analytics", {"question": "first line\nsecond line"}).status_code,
            422,
        )
        self.assertEqual(
            self.post_ai(self.owner, "preflight", {
                "subject": "Subject",
                "variables": [{"name": "bad-name", "fallback": "x"}],
            }).status_code,
            422,
        )
        self.assertEqual(
            self.owner.post(
                "/v1/ai/draft",
                json={"purpose": "transactional", "goal": "confirm an order"},
                headers={"Authorization": f"Bearer {self.key['secret']}"},
            ).status_code,
            200,
        )

    def test_dashboard_wires_ai_studio_and_shell(self) -> None:
        page = self.expect(self.owner.get("/"), 200)
        for marker in (
            'href="#ai"',
            'id="ai"',
            'id="ai-draft-form"',
            'id="ai-preflight-form"',
            'id="ai-dns-form"',
            'id="ai-analytics-form"',
            'id="ai-inbox-form"',
            'id="ai-run-list"',
            'data-ai-task="preflight"',
            'id="theme-toggle"',
            'id="command-palette"',
            'id="inspector"',
            'id="toasts"',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, page.text)
        self.assertNotIn("'unsafe-inline'", page.headers["content-security-policy"])

        script = self.expect(self.owner.get("/assets/saas/dashboard.js"), 200).text
        for marker in (
            "/v1/ai/${task}",
            "/v1/ai/runs",
            "aiTaskLabels",
            "renderAiResult",
            "openCommandPalette",
            "applyTheme",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, script)

        css = self.expect(self.owner.get("/assets/saas/dashboard.css"), 200).text
        for marker in ("data-theme='dark'", ".ai-task", ".command-overlay", ".inspector", ".toasts"):
            with self.subTest(marker=marker):
                self.assertIn(marker, css)


class AIBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.settings = Settings(
            public_origin=ORIGIN,
            db_path=Path(directory) / "budget.sqlite3",
            ai_daily_limit=2,
        )
        self.app = create_app(self.settings)
        email = "budget@ai.test"
        create_local_owner(self.app.state.db, "Budget workspace", email, PASSWORD)
        self.owner = self.enterContext(TestClient(self.app, base_url=ORIGIN))
        self.expect(
            self.owner.post(
                "/v1/auth/login",
                headers=CSRF,
                json={"email": email, "password": PASSWORD},
            ),
            200,
        )

    def expect(self, response: Response, status: int) -> Response:
        self.assertEqual(response.status_code, status, response.text)
        return response

    def test_daily_ai_limit_is_enforced(self) -> None:
        body = {"purpose": "transactional", "goal": "confirm an order"}
        for index in range(2):
            self.expect(
                self.owner.post(
                    "/v1/ai/draft",
                    headers={**CSRF, "Idempotency-Key": f"ai-budget-{index}"},
                    json={**body, "goal": f"confirm order {index}"},
                ),
                200,
            )
        limited = self.owner.post("/v1/ai/draft", headers=CSRF, json=body)
        self.assertEqual(limited.status_code, 429)
        status = self.expect(self.owner.get("/v1/ai"), 200).json()
        self.assertEqual(status["remaining"], 0)
        self.assertEqual(status["limit"], 2)
