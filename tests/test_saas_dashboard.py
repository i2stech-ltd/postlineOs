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
