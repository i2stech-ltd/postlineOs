import tempfile
import unittest
from dataclasses import replace
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient
from httpx import Response

from saas.app import create_app
from saas.config import Settings
from saas.security import create_local_owner
from saas.worker import process_once

ORIGIN = "https://journey.example.test"
CSRF = {"X-SaaS-Request": "1", "Origin": ORIGIN}
DOMAIN = "approved.example.test"
EMAIL = "operator@example.test"
PASSWORD = "journey test passphrase"
RECEIPT = {
    "sender": f"receipts@{DOMAIN}",
    "recipient": "buyer@example.test",
    "subject": "Receipt for order #42",
    "text": "Thank you for your order.",
}


class OwnerJourneyTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(tempfile.TemporaryDirectory())
        key_file = Path(directory) / "pilot.key"
        key_file.write_bytes(b"mock key")
        self.settings = Settings(
            public_origin=ORIGIN,
            db_path=Path(directory) / "journey.sqlite3",
            live_sending=True,
            live_domains=(DOMAIN,),
            delivery_transport="direct",
            direct_ehlo=f"outbound.{DOMAIN}",
            direct_source_ip="8.8.4.4",
            direct_sender=RECEIPT["sender"],
            direct_dkim_selector="pilot",
            direct_dkim_key_file=key_file,
            direct_recipients=(RECEIPT["recipient"],),
        )
        self.app = create_app(self.settings)
        self.owner_id = create_local_owner(self.app.state.db, "PostLine OS", EMAIL, PASSWORD)
        self.owner = self.client()
        self.api = self.client()
        self.txt = self.enterContext(
            patch("saas.app.dns.resolver.resolve", return_value=[])
        )
        for client in ("SMTP", "SMTP_SSL"):
            self.enterContext(
                patch(
                    f"smtplib.{client}",
                    side_effect=AssertionError("Unexpected real SMTP connection"),
                )
            )
        self.direct_messages: list[EmailMessage] = []

    def client(self) -> TestClient:
        return self.enterContext(TestClient(self.app, base_url=ORIGIN))

    def expect(self, response: Response, status: int) -> Response:
        self.assertEqual(response.status_code, status, response.text)
        return response

    def login(self) -> None:
        response = self.expect(
            self.owner.post(
                "/v1/auth/login",
                headers=CSRF,
                json={"email": EMAIL, "password": PASSWORD},
            ),
            200,
        )
        cookie = response.headers["set-cookie"].lower()
        for flag in ("httponly", "samesite=lax", "secure"):
            self.assertIn(flag, cookie)
        self.assertNotIn("domain=", cookie)
        self.assertEqual(response.json()["id"], self.owner_id)

    def key(self) -> dict[str, str]:
        response = self.expect(
            self.owner.post("/v1/keys", headers=CSRF, json={"name": "Receipts"}), 201
        )
        self.assertEqual(response.headers["cache-control"], "no-store")
        key = dict(response.json())
        listed = self.expect(self.owner.get("/v1/keys"), 200).json()
        self.assertEqual(
            listed, [{field: key[field] for field in ("id", "name", "prefix")}]
        )
        return key

    def send(self, secret: str, reference: str, mode: str, **changes: str) -> Response:
        return self.api.post(
            "/v1/messages",
            headers={"Authorization": f"Bearer {secret}", "Idempotency-Key": reference},
            json={**RECEIPT, "mode": mode, **changes},
        )

    def message(self, message_id: str, secret: str) -> Response:
        return self.api.get(
            f"/v1/messages/{message_id}", headers={"Authorization": f"Bearer {secret}"}
        )

    def account(self) -> dict[str, Any]:
        return dict(self.expect(self.owner.get("/v1/account"), 200).json())

    def add_domain(self, domain: str) -> str:
        proof = self.expect(
            self.owner.post("/v1/domains", headers=CSRF, json={"domain": domain}), 201
        ).json()
        self.assertFalse(proof["verified"])
        self.assertEqual(proof["record_name"], f"_saas-verification.{domain}")
        return str(proof["record_value"])

    def verify_domain(self, domain: str, published: str) -> Response:
        value = published.encode("ascii")
        self.txt.return_value = [SimpleNamespace(strings=(value[:16], value[16:]))]
        response = self.owner.post(f"/v1/domains/{domain}/verify", headers=CSRF)
        self.txt.assert_called_with(
            f"_saas-verification.{domain}.", "TXT", lifetime=3.0, search=False
        )
        return response

    def work(self) -> bool:
        return process_once(
            self.app.state.db, self.app.state.settings, self.direct_messages.append
        )

    def test_owner_sandbox_and_verified_live_delivery(self) -> None:
        self.expect(self.owner.get("/v1/account"), 401)
        self.login()
        self.expect(self.owner.post("/v1/keys", json={"name": "No CSRF"}), 403)
        self.expect(
            self.owner.post(
                "/v1/keys",
                headers={**CSRF, "Origin": "https://other.example.test"},
                json={"name": "Wrong origin"},
            ),
            403,
        )
        key = self.key()
        secret = key["secret"]
        self.expect(
            self.owner.post(
                "/v1/messages",
                headers={**CSRF, "Idempotency-Key": "cookie-only"},
                json={**RECEIPT, "mode": "sandbox"},
            ),
            401,
        )
        sandbox = self.expect(self.send(secret, "receipt", "sandbox"), 202).json()
        self.assertEqual(sandbox["status"], "sandboxed")
        self.assertEqual(self.expect(self.send(secret, "receipt", "sandbox"), 202).json(), sandbox)
        self.assertFalse(self.work())
        self.assertEqual(self.direct_messages, [])
        account = self.account()
        self.assertEqual(account["sandbox"]["used"], 1)
        self.assertFalse(account["live"]["enabled"])
        self.assertTrue(
            {"email_verified_at", "private_sandbox", "subscription_status"}.isdisjoint(account)
        )
        self.expect(self.send(secret, "before-proof", "live"), 403)

        proof = self.add_domain(DOMAIN)
        self.expect(self.verify_domain(DOMAIN, "wrong TXT content"), 409)
        self.expect(self.send(secret, "wrong-proof", "live"), 403)
        unapproved = "unapproved.example.test"
        other_proof = self.add_domain(unapproved)
        self.assertTrue(
            self.expect(self.verify_domain(unapproved, other_proof), 200).json()["verified"]
        )
        self.expect(
            self.send(secret, "unapproved-domain", "live", sender=f"receipts@{unapproved}"),
            403,
        )
        self.assertTrue(self.expect(self.verify_domain(DOMAIN, proof), 200).json()["verified"])
        self.assertTrue(self.account()["live"]["enabled"])
        self.expect(
            self.send(secret, "unapproved-recipient", "live", recipient="other@example.test"),
            403,
        )

        queued = self.expect(self.send(secret, "live-receipt", "live"), 202).json()
        message_id = queued["id"]
        self.assertEqual(queued["status"], "queued")
        self.assertEqual(
            self.expect(self.message(message_id, secret), 200).json()["status"], "queued"
        )
        self.assertTrue(self.work())
        self.assertFalse(self.work())
        self.assertEqual(len(self.direct_messages), 1)
        mail = self.direct_messages[0]
        self.assertEqual(str(mail["From"]), RECEIPT["sender"])
        self.assertEqual(str(mail["To"]), RECEIPT["recipient"])
        self.assertEqual(str(mail["Subject"]), RECEIPT["subject"])
        self.assertEqual(mail.get_content().rstrip(), RECEIPT["text"])
        self.assertEqual(
            self.expect(self.message(message_id, secret), 200).json()["status"], "submitted"
        )
        listed = self.expect(self.owner.get("/v1/messages"), 200).json()
        self.assertEqual(
            {row["id"]: row["status"] for row in listed},
            {sandbox["id"]: "sandboxed", message_id: "submitted"},
        )

        for path in ("/v1/keys", "/v1/domains", "/v1/messages", f"/v1/messages/{message_id}"):
            self.expect(self.api.get(path), 401)
        self.expect(self.api.delete(f"/v1/keys/{key['id']}", headers=CSRF), 401)
        self.expect(self.owner.delete(f"/v1/keys/{key['id']}", headers=CSRF), 204)
        self.expect(self.message(message_id, secret), 401)
        self.expect(self.send(secret, "revoked", "sandbox"), 401)

    def test_dashboard_send_uses_only_owner_session_and_preserves_delivery_gates(self) -> None:
        path = "/v1/dashboard/messages"
        headers = {**CSRF, "Idempotency-Key": "dashboard-sandbox"}
        sandbox = {**RECEIPT, "mode": "sandbox"}
        self.expect(self.api.post(path, headers=headers, json=sandbox), 401)
        self.login()
        self.expect(self.owner.post(path, headers={"Idempotency-Key": "no-csrf"}, json=sandbox), 403)
        self.expect(
            self.owner.post(path, headers={**headers, "Origin": "https://other.example.test"}, json=sandbox),
            403,
        )
        self.expect(self.owner.post(path, headers=CSRF, json=sandbox), 400)
        setup = self.expect(self.owner.get("/v1/setup/status"), 200).json()
        self.assertFalse(setup["has_api_key"])
        self.assertEqual(setup["readiness_label"], "sandbox-ready")
        self.assertNotIn("api_key", {check["id"] for check in setup["mission"]})
        result = self.expect(self.owner.post(path, headers=headers, json=sandbox), 202).json()
        self.assertEqual(result["status"], "sandboxed")
        self.assertEqual(self.expect(self.owner.post(path, headers=headers, json=sandbox), 202).json(), result)
        self.expect(self.owner.post(path, headers=headers, json={**sandbox, "text": "Other text"}), 409)
        self.assertEqual(self.account()["sandbox"]["used"], 1)
        self.assertFalse(self.work())

        live = {**RECEIPT, "mode": "live"}
        live_headers = {**CSRF, "Idempotency-Key": "dashboard-live"}
        self.expect(self.owner.post(path, headers=live_headers, json=live), 403)
        proof = self.add_domain(DOMAIN)
        self.expect(self.verify_domain(DOMAIN, proof), 200)
        self.expect(
            self.owner.post(path, headers=live_headers, json={**live, "recipient": "other@example.test"}),
            403,
        )
        queued = self.expect(self.owner.post(path, headers=live_headers, json=live), 202).json()
        self.assertEqual(queued["status"], "queued")
        self.assertTrue(self.work())
        self.assertEqual(len(self.direct_messages), 1)
        listed = self.expect(self.owner.get("/v1/messages"), 200).json()
        self.assertEqual({row["id"]: row["status"] for row in listed}, {
            result["id"]: "sandboxed", queued["id"]: "submitted",
        })

        secret = self.key()["secret"]
        bearer = {**headers, "Authorization": f"Bearer {secret}"}
        self.expect(self.api.post(path, headers=bearer, json=sandbox), 401)

    def test_disabling_live_sending_blocks_new_and_queued_messages(self) -> None:
        self.login()
        secret = self.key()["secret"]
        proof = self.add_domain(DOMAIN)
        self.expect(self.verify_domain(DOMAIN, proof), 200)
        self.assertTrue(self.account()["live"]["enabled"])
        pending = self.expect(self.send(secret, "before-disable", "live"), 202).json()

        self.app.state.settings = replace(self.settings, live_sending=False)
        self.assertFalse(self.account()["live"]["enabled"])
        self.expect(self.send(secret, "after-disable", "live"), 403)
        self.assertTrue(self.work())
        self.assertEqual(
            self.expect(self.message(pending["id"], secret), 200).json()["status"],
            "blocked",
        )
        self.assertEqual(self.direct_messages, [])
        self.expect(self.send(secret, "sandbox-still-available", "sandbox"), 202)
