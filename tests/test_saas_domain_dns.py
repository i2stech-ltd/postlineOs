import json
import os
import unittest
import urllib.request
from contextlib import closing
from dataclasses import replace
from email.message import Message
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from urllib.response import addinfourl

from fastapi.testclient import TestClient

from saas.app import create_app
from saas.config import Settings
from saas.security import create_local_owner

CSRF = {"X-SaaS-Request": "1"}
PASSWORD = "local test password"
DOMAIN = "mail.notexample.test"
ZONE_ID = "abcdef0123456789abcdef0123456789"
TOKEN = "synthetic_one_time_cloudflare_token_321"
BODY = {"zone_id": ZONE_ID, "api_token": TOKEN}


class _ProviderResponse(addinfourl):
    msg = "Cloudflare fixture"


class DomainDnsTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        key_file = Path(temporary.name) / "pilot.key"
        key_file.write_bytes(b"mock key")
        self.settings = Settings(
            db_path=Path(temporary.name) / "dns.sqlite3",
            live_sending=True,
            live_domains=(DOMAIN,),
            direct_ehlo=f"outbound.{DOMAIN}",
            direct_source_ip="8.8.4.4",
            direct_sender=f"from@{DOMAIN}",
            direct_dkim_selector="pilot",
            direct_dkim_key_file=key_file,
            direct_recipients=("to@example.test",),
        )
        self.app = create_app(self.settings)
        email = "primary@example.test"
        create_local_owner(self.app.state.db, "Workspace", email, PASSWORD)
        self.owner = self.make_client()
        self.login(self.owner, email)
        self.proof = self.add_domain(self.owner, DOMAIN)
        self.zone = {"id": ZONE_ID, "name": DOMAIN}
        self.records: list[dict] = []
        self.pages: dict[int, list[dict]] = {}
        self.writes: list[dict] = []
        self.https = self.enterContext(
            patch.object(
                urllib.request.HTTPSHandler,
                "https_open",
                side_effect=self.fake_cloudflare,
            )
        )
        self.enterContext(
            patch.object(
                urllib.request.HTTPHandler,
                "http_open",
                side_effect=AssertionError("Unexpected HTTP request"),
            )
        )
        self.enterContext(
            patch.object(
                urllib.request,
                "urlopen",
                side_effect=AssertionError("Unexpected legacy request"),
            )
        )
        self.resolver = self.enterContext(
            patch("saas.app.dns.resolver.resolve", return_value=[])
        )

    def make_client(self) -> TestClient:
        return self.enterContext(
            TestClient(self.app, base_url=self.settings.public_origin)
        )

    def login(self, client: TestClient, email: str) -> None:
        response = client.post(
            "/v1/auth/login",
            headers=CSRF,
            json={"email": email, "password": PASSWORD},
        )
        self.assertEqual(response.status_code, 200, response.text)

    def add_domain(self, client: TestClient, domain: str) -> dict:
        response = client.post("/v1/domains", headers=CSRF, json={"domain": domain})
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    @staticmethod
    def provider_response(request, body: bytes, status: int = 200, **headers):
        response_headers = Message()
        for name, value in headers.items():
            response_headers[name] = value
        return _ProviderResponse(
            BytesIO(body), response_headers, request.full_url, code=status
        )

    def fake_cloudflare(self, request):
        url = urlsplit(request.full_url)
        self.assertEqual((url.scheme, url.netloc), ("https", "api.cloudflare.com"))
        self.assertEqual(request.get_header("Authorization"), f"Bearer {TOKEN}")
        self.assertNotIn(TOKEN, request.full_url)
        self.assertLessEqual(request.timeout, 5)
        zone_path = "/client/v4/zones/" + ZONE_ID
        method = request.get_method()
        if method == "GET" and url.path == zone_path:
            body = {"result": self.zone}
        elif method == "GET" and url.path == zone_path + "/dns_records":
            query = parse_qs(url.query)
            page = int(query["page"][0])
            self.assertEqual(
                query,
                {
                    "type": ["TXT"],
                    "name": [self.proof["record_name"]],
                    "page": [str(page)],
                    "per_page": ["50"],
                },
            )
            body = {
                "result": self.pages.get(page, self.records),
                "result_info": {
                    "page": page,
                    "total_pages": max(self.pages, default=1),
                },
            }
        elif method == "POST" and url.path == zone_path + "/dns_records":
            record = json.loads(request.data)
            self.writes.append(record)
            self.records.append(record)
            body = {"result": record}
        else:
            self.fail(f"Unexpected Cloudflare operation: {method} {url.path}")
        return self.provider_response(
            request, json.dumps({"success": True, **body}).encode()
        )

    def publish(self, client: TestClient | None = None, domain: str = DOMAIN, **body):
        return (client or self.owner).post(
            f"/v1/domains/{domain}/cloudflare", headers=CSRF, json={**BODY, **body}
        )

    def test_creates_only_its_exact_txt_and_repeats_are_noops(self) -> None:
        name, value = self.proof["record_name"], self.proof["record_value"]
        original = [
            {"type": "MX", "name": name, "content": value},
            {"type": "TXT", "name": f"other.{name}", "content": value},
            {"type": "TXT", "name": name, "content": value + "extra"},
            {"type": "TXT", "name": name, "content": value.upper()},
        ]
        self.records = original.copy()
        self.zone["name"] = DOMAIN.upper() + "."
        response = self.publish(domain=DOMAIN.upper() + ".", zone_id=ZONE_ID.upper())
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {"status": "created"})
        self.assertEqual(response.headers["cache-control"], "no-store")
        created = {"type": "TXT", "name": name, "content": f'"{value}"', "ttl": 300}
        self.assertEqual(self.records, original + [created])
        for content in (value, f'"{value}"', f'"{value[:20]}" "{value[20:]}"'):
            with self.subTest(content=content):
                self.records[-1] = {
                    **created,
                    "name": name.upper() + ".",
                    "content": content,
                }
                self.assertEqual(self.publish().json(), {"status": "already_present"})
        self.assertEqual(self.writes, [created])
        self.resolver.assert_not_called()

    def test_bootstrap_verifies_only_after_exact_ownership_proof_is_visible(self) -> None:
        payload = {
            **BODY,
            "domain": DOMAIN,
            "source_ip": "8.8.4.4",
            "inbound_mx": "mx.example.test",
            "confirm": True,
        }
        for records, expected in (
            ([], False),
            ([SimpleNamespace(strings=(self.proof["record_value"].encode("ascii"),))], True),
        ):
            with self.subTest(verified=expected), patch("saas.app.provision_dns") as provision:
                self.resolver.return_value = records
                response = self.owner.post("/v1/bootstrap/cloudflare", headers=CSRF, json=payload)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.json()["verified"], expected)
                self.assertEqual(self.owner.get("/v1/domains").json()[0]["verified"], expected)
                provision.assert_called_once()

    def test_accepts_dot_bound_parent_and_rejects_unrelated_zones(self) -> None:
        for name, zone_id in (
            ("example.test", ZONE_ID),
            (f"child.{DOMAIN}", ZONE_ID),
            ("notexample.test", "a" * 32),
        ):
            with self.subTest(name=name, zone_id=zone_id):
                self.https.reset_mock()
                self.zone = {"name": name, "id": zone_id}
                self.assertEqual(self.publish().status_code, 409)
                self.assertEqual(self.https.call_count, 1)
        self.assertEqual(self.writes, [])
        self.zone = {"name": "notexample.test", "id": ZONE_ID}
        self.assertEqual(self.publish().json(), {"status": "created"})
        self.assertEqual(self.writes[0]["name"], self.proof["record_name"])

    def test_only_owner_with_csrf_and_exact_instance_claim_can_publish(self) -> None:
        path = f"/v1/domains/{DOMAIN}/cloudflare"
        anonymous = self.make_client()
        key = self.owner.post("/v1/keys", headers=CSRF, json={"name": "Mail"}).json()[
            "secret"
        ]
        self.assertEqual(
            anonymous.post(
                path, headers={**CSRF, "Authorization": f"Bearer {key}"}, json=BODY
            ).status_code,
            401,
        )
        self.assertEqual(self.owner.post(path, json=BODY).status_code, 403)
        self.assertEqual(
            self.owner.post(
                path, headers={**CSRF, "Origin": "https://unrelated.test"}, json=BODY
            ).status_code,
            403,
        )
        other_settings = replace(
            self.settings, db_path=self.settings.db_path.with_name("other-dns.sqlite3")
        )
        other_app = create_app(other_settings)
        email = "other@example.test"
        create_local_owner(other_app.state.db, "Other workspace", email, PASSWORD)
        other = self.enterContext(TestClient(other_app, base_url=other_settings.public_origin))
        self.login(other, email)
        self.add_domain(other, "notexample.test")
        self.assertEqual(self.publish(other).status_code, 404)
        self.https.assert_not_called()

        other_proof = self.add_domain(other, DOMAIN)
        self.records = [
            {
                "type": "TXT",
                "name": other_proof["record_name"],
                "content": self.proof["record_value"],
            }
        ]
        self.assertEqual(self.publish(other).json(), {"status": "created"})
        self.assertEqual(
            [record["content"] for record in self.records],
            [self.proof["record_value"], f'"{other_proof["record_value"]}"'],
        )
        self.assertEqual(self.owner.get("/v1/domains").json(), [self.proof])
        self.assertFalse(other.get("/v1/domains").json()[-1]["verified"])

    def test_publish_does_not_verify_or_bypass_live_sending_guards(self) -> None:
        key = self.owner.post("/v1/keys", headers=CSRF, json={"name": "Mail"}).json()[
            "secret"
        ]
        payload = {
            "sender": f"from@{DOMAIN}",
            "recipient": "to@example.test",
            "subject": "Test",
            "text": "Test",
            "mode": "live",
        }
        headers = {
            "Authorization": f"Bearer {key}",
            "Idempotency-Key": "dns-ownership-test",
        }
        self.assertEqual(self.publish().json(), {"status": "created"})
        self.resolver.assert_not_called()
        self.assertEqual(self.owner.get("/v1/domains").json(), [self.proof])
        response = self.owner.post("/v1/messages", json=payload, headers=headers)
        self.assertEqual(response.status_code, 403, response.text)
        self.assertEqual(
            response.json()["detail"],
            "Verify the sender domain before sending live messages",
        )
        verify_path = f"/v1/domains/{DOMAIN}/verify"
        self.assertEqual(self.owner.post(verify_path, headers=CSRF).status_code, 409)
        self.resolver.return_value = [
            SimpleNamespace(strings=(self.proof["record_value"].encode(),))
        ]
        self.assertTrue(self.owner.post(verify_path, headers=CSRF).json()["verified"])
        self.assertEqual(self.publish().json(), {"status": "already_present"})
        self.assertTrue(self.owner.get("/v1/domains").json()[0]["verified"])
        self.app.state.settings = replace(self.settings, live_domains=("another.test",))
        self.assertEqual(
            self.owner.post("/v1/messages", json=payload, headers=headers).status_code,
            403,
        )
        self.app.state.settings = self.settings
        response = self.owner.post("/v1/messages", json=payload, headers=headers)
        self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(response.json()["status"], "queued")

    def test_invalid_credentials_are_redacted_and_never_fall_back(self) -> None:
        path = f"/v1/domains/{DOMAIN}/cloudflare"
        with patch.dict(
            os.environ,
            {"CF_API_TOKEN": "do-not-use-server-token", "CF_ZONE_ID": ZONE_ID},
        ):
            for body in (
                {"zone_id": ZONE_ID},
                {**BODY, "zone_id": "../../" + TOKEN},
                {**BODY, "api_token": TOKEN + "\r\n"},
            ):
                response = self.owner.post(path, headers=CSRF, json=body)
                self.assertEqual(response.status_code, 422)
                self.assertNotIn(TOKEN, response.text)
            response = self.publish(api_token=TOKEN * 200)
            self.assertEqual(response.status_code, 413)
            self.assertNotIn(TOKEN, response.text)
            self.https.assert_not_called()
            for status in (401, 200):
                self.https.side_effect = lambda req, status=status: (
                    self.provider_response(
                        req,
                        json.dumps(
                            {"success": False, "errors": [{"message": TOKEN + ZONE_ID}]}
                        ).encode(),
                        status,
                    )
                )
                with self.assertNoLogs(level="WARNING"):
                    response = self.publish()
                self.assertEqual(response.status_code, 502, response.text)
                self.assertNotIn(TOKEN, response.text)
                self.assertNotIn(ZONE_ID, response.text)
                self.assertEqual(
                    self.https.call_args.args[0].get_header("Authorization"),
                    f"Bearer {TOKEN}",
                )
        with closing(self.app.state.db.connect()) as connection:
            serialized = "\n".join(connection.iterdump())
        self.assertNotIn(TOKEN, serialized)
        self.assertNotIn(ZONE_ID, serialized)

    def test_cloudflare_redirect_is_not_followed(self) -> None:
        self.https.side_effect = lambda req: self.provider_response(
            req, TOKEN.encode(), 302, Location="https://elsewhere.test/collect"
        )
        response = self.publish()
        self.assertEqual(response.status_code, 502)
        self.assertNotIn(TOKEN, response.text)
        self.https.assert_called_once()

    def test_record_scan_is_paginated_and_fails_closed_at_its_bound(self) -> None:
        self.pages = {
            1: [],
            2: [
                {
                    "type": "TXT",
                    "name": self.proof["record_name"],
                    "content": self.proof["record_value"],
                }
            ],
        }
        self.assertEqual(self.publish().json(), {"status": "already_present"})
        self.assertEqual(self.https.call_count, 3)
        self.https.reset_mock()
        self.pages = {page: [] for page in range(1, 7)}
        self.assertEqual(self.publish().status_code, 502)
        self.assertEqual(self.https.call_count, 4)
        self.assertEqual(self.writes, [])

    def test_provider_errors_count_toward_rate_limit(self) -> None:
        self.https.side_effect = TimeoutError(TOKEN)
        with patch("saas.app.time", SimpleNamespace(time=lambda: 1_900_000_000)):
            for _ in range(5):
                self.assertEqual(self.publish().status_code, 502)
            response = self.publish()
        self.assertEqual(response.status_code, 429)
        self.assertIn("retry-after", response.headers)
        self.assertEqual(self.https.call_count, 5)


if __name__ == "__main__":
    unittest.main()
