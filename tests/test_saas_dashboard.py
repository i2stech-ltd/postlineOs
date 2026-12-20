import unittest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from saas.dashboard import router


def make_dashboard_app() -> FastAPI:
    app = FastAPI()
    app.include_router(router)
    return app


class DashboardRoutesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(make_dashboard_app())
        self.addCleanup(self.client.close)

    def test_root_serves_local_assets_under_restrictive_policy(self) -> None:
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.headers["content-type"].split(";")[0], "text/html")
        self.assertIn("<title>PostLineOs | Control Plane</title>", page.text)
        self.assertEqual(page.headers["cache-control"], "no-store")
        self.assertEqual(page.headers["referrer-policy"], "no-referrer")
        policy = page.headers["content-security-policy"]
        self.assertIn("connect-src 'self'", policy)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertNotIn("'unsafe-inline'", policy)
        for path, media_type in (
            ("/assets/saas/dashboard.css", "text/css"),
            ("/assets/saas/dashboard.js", "text/javascript"),
        ):
            with self.subTest(path=path):
                self.assertIn(f'"{path}"', page.text)
                asset = self.client.get(path)
                self.assertEqual(asset.status_code, 200)
                self.assertEqual(
                    asset.headers["content-type"].split(";")[0], media_type
                )
                self.assertEqual(asset.headers["x-content-type-options"], "nosniff")
                self.assertTrue(asset.text.strip())

    def test_owner_sign_in_has_distinct_views(self) -> None:
        html = self.client.get("/").text
        for view in ("wait", "auth", "console"):
            with self.subTest(view=view):
                self.assertEqual(html.count(f'id="{view}-view"'), 1)
        self.assertRegex(html, r'(?s)id="auth-view"(?:(?!</main>).)*id="auth-form"')
        self.assertIn('id="auth-email"', html)
        self.assertIn('id="auth-password"', html)
        self.assertIn('id="logout"', html)
        self.assertNotRegex(
            html,
            r'(?i)id="(?:auth-switch|auth-name[^" ]*|verify-[^" ]*|subscription-status|'
            r'billing-status|checkout|portal|health-billing)"'
            r'|create account|sign up|forgot password|reset password|one-time-code',
        )

    def test_dashboard_retains_sending_and_health_controls(self) -> None:
        html = self.client.get("/").text
        for field in (
            "key-form",
            "domain-form",
            "domain-list",
            "sandbox-form",
            "sandbox-used",
            "sandbox-limit",
            "live-used",
            "live-limit",
            "live-enabled",
            "health-version",
            "health-database",
            "health-live",
            "health-ai",
        ):
            with self.subTest(field=field):
                self.assertIn(f'id="{field}"', html)
        self.assertRegex(
            html,
            r'(?s)id="send-mode"[^>]*>\s*<option value="sandbox" selected>.*?'
            r'<option value="live" disabled>',
        )

    def test_send_test_uses_owner_session_and_keeps_keys_optional(self) -> None:
        html = self.client.get("/").text
        form = html.split('id="sandbox-form"', 1)[1].split("</form>", 1)[0]
        self.assertNotRegex(form, r'(?i)api key|type="password"|sandbox-key')
        for field in ("mode", "sender", "recipient", "subject", "text"):
            with self.subTest(field=field):
                self.assertIn(f'name="{field}"', form)
        quick_steps = html.split('class="quick-steps"', 1)[1].split("</ol>", 1)[0]
        self.assertNotRegex(quick_steps, r'(?i)api key|data-goto="keys"')
        self.assertIn("Optional integrations", html)

        script = self.client.get("/assets/saas/dashboard.js").text
        handler = script.split("onSubmit('sandbox-form'", 1)[1].split("\n});", 1)[0]
        self.assertIn("'Idempotency-Key'", handler)
        self.assertRegex(handler, r"request\('/v1/dashboard/messages',\s*signal,\s*\{\s*method: 'POST'")
        self.assertNotRegex(handler, r"(?i)bearer|authorization|sandbox-key")
        self.assertIn("onSubmit('key-form'", script)
        self.assertIn("function revokeKey(", script)

    def test_observability_labels_engagement_and_feedback(self) -> None:
        html = self.client.get("/").text
        observability = html.split('id="observability"', 1)[1].split("</main>", 1)[0]
        self.assertIn('id="analytics-status" class="notice" role="status"', observability)
        self.assertIn("Last 7 days · Sandbox excluded", observability)
        self.assertIn("does not add open or click tracking to outgoing mail", observability)
        self.assertIn("integrations that report events", observability)
        for group in ("opens", "clicks"):
            for key, label in (("human", "Likely human"), ("machine", "Automated"), ("unknown", "Unclassified")):
                with self.subTest(group=group, key=key):
                    self.assertIn(f'<dt>{label}</dt><dd data-analytics-count="{group}.{key}">—</dd>', observability)
        for key in ("delivered", "bounced", "complained"):
            with self.subTest(key=key):
                self.assertIn(f'data-analytics-count="feedback.{key}">—</dd>', observability)

    def test_history_does_not_equate_transport_status_with_delivery(self) -> None:
        html = self.client.get("/").text
        self.assertIn("SMTP acceptance does not confirm inbox delivery", html)
        script = self.client.get("/assets/saas/dashboard.js").text
        self.assertIn("delivery_status", script)
        self.assertIn("Queued locally (Postfix)", script)
        self.assertIn("SMTP accepted by recipient mail server", script)
        self.assertIn("Submitted — delivery unconfirmed", script)

    def test_dashboard_script_targets_single_owner_contract(self) -> None:
        script = self.client.get("/assets/saas/dashboard.js").text
        for path in ("/v1/auth/login", "/v1/auth/logout", "/v1/account", "/v1/health", "/v1/analytics/summary"):
            with self.subTest(path=path):
                self.assertIn(path, script)
        self.assertNotIn("/v1/system/health", script)
        self.assertNotRegex(
            script,
            r'email_verified_at|private_sandbox|subscription_status|verify-email'
            r'|\b(?:register|billing|checkout|portal|forgot-password|reset-password)\b',
        )

    def test_return_query_does_not_change_dashboard_html(self) -> None:
        original = self.client.get("/").content
        for path in ("/?billing=return", "/?billing=cancel", "/?checkout=success"):
            with self.subTest(path=path):
                landing = self.client.get(path)
                self.assertEqual(landing.status_code, 200)
                self.assertEqual(landing.content, original)

    def test_other_files_are_not_public_assets(self) -> None:
        for path in (
            "/assets/saas/index.html",
            "/assets/saas/dashboard.py",
            "/assets/saas/unknown",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 404)
