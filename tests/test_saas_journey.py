import hashlib
import hmac
import json
import tempfile
import time
import unittest
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient
from httpx import Response

from saas import billing
from saas.app import create_app
from saas.config import Settings
from saas.worker import process_once

ORIGIN = "https://journey.example.test"
CSRF = {"X-SaaS-Request": "1", "Origin": ORIGIN}
DOMAIN = "approved.example.test"
WEBHOOK_SECRET = "whsec_local_journey_fixture"
PRICE = "price_journey"
CHECKOUT_URL = "https://checkout.stripe.com/pay/cs_journey"
SUBSCRIPTION = "sub_journey"
RECEIPT = {
    "sender": f"receipts@{DOMAIN}",
    "recipient": "buyer@example.test",
    "subject": "Receipt for order #42",
    "text": "Thank you for your order.",
}


class CustomerJourneyTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(tempfile.TemporaryDirectory())
        key_file = Path(directory) / "pilot.key"
        key_file.write_bytes(b"mock key")
        self.settings = Settings(
            public_origin=ORIGIN,
            db_path=Path(directory) / "journey.sqlite3",
            stripe_secret_key="sk_test_journey_fixture",
            stripe_webhook_secret=WEBHOOK_SECRET,
            stripe_price_id=PRICE,
            live_sending=True,
            live_domains=(DOMAIN,),
            direct_ehlo=f"outbound.{DOMAIN}",
            direct_source_ip="8.8.4.4",
            direct_sender=RECEIPT["sender"],
            direct_dkim_selector="pilot",
            direct_dkim_key_file=key_file,
            direct_recipients=(RECEIPT["recipient"],),
        )
        self.app = create_app(self.settings)
        self.owner = self.client()
        self.api = self.client()
        self.provider = Mock(spec=billing.StripeProvider)
        self.provider.create_customer.return_value = "cus_journey"
        self.provider.create_checkout.return_value = ("cs_journey", CHECKOUT_URL)
        self.enterContext(
            patch.object(billing, "get_provider", return_value=self.provider)
        )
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

    def register(self, client: TestClient, slug: str) -> str:
        response = self.expect(
            client.post(
                "/v1/auth/register",
                headers=CSRF,
                json={
                    "name": slug,
                    "email": f"{slug}@example.test",
                    "password": "journey test passphrase",
                },
            ),
            201,
        )
        cookie = response.headers["set-cookie"].lower()
        for flag in ("httponly", "samesite=lax", "secure"):
            self.assertIn(flag, cookie)
        self.assertNotIn("domain=", cookie)
        return str(response.json()["id"])

    def key(self, owner: TestClient) -> dict[str, str]:
        response = self.expect(
            owner.post("/v1/keys", headers=CSRF, json={"name": "Receipts"}), 201
        )
        self.assertEqual(response.headers["cache-control"], "no-store")
        key = dict(response.json())
        listed = self.expect(owner.get("/v1/keys"), 200).json()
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

    def account(self, owner: TestClient) -> dict[str, Any]:
        return dict(self.expect(owner.get("/v1/account"), 200).json())

    def add_domain(self, owner: TestClient, domain: str) -> str:
        proof = self.expect(
            owner.post("/v1/domains", headers=CSRF, json={"domain": domain}), 201
        ).json()
        self.assertFalse(proof["verified"])
        self.assertEqual(proof["record_name"], f"_saas-verification.{domain}")
        return str(proof["record_value"])

    def verify_domain(self, owner: TestClient, domain: str, published: str) -> Response:
        value = published.encode("ascii")
        self.txt.return_value = [SimpleNamespace(strings=(value[:16], value[16:]))]
        response = owner.post(f"/v1/domains/{domain}/verify", headers=CSRF)
        self.txt.assert_called_with(
            f"_saas-verification.{domain}.", "TXT", lifetime=3.0, search=False
        )
        return response

    def checkout(self, tenant_id: str, period_end: int) -> dict[str, Any]:
        response = self.expect(
            self.owner.post("/v1/billing/checkout", headers=CSRF), 200
        )
        self.assertEqual(response.json(), {"url": CHECKOUT_URL})
        attempt = self.provider.create_checkout.call_args.kwargs
        self.assertEqual(attempt["tenant_id"], tenant_id)
        self.assertEqual(attempt["price_id"], PRICE)
        return {
            "object": "subscription",
            "id": SUBSCRIPTION,
            "customer": attempt["customer_id"],
            "metadata": {
                "tenant_id": tenant_id,
                "checkout_token": attempt["checkout_token"],
            },
            "status": "active",
            "collection_method": "charge_automatically",
            "items": {
                "has_more": False,
                "data": [
                    {
                        "price": {"id": PRICE},
                        "quantity": 1,
                        "current_period_end": period_end,
                    }
                ],
            },
            "latest_invoice": {"status": "paid"},
        }

    def webhook(
        self, snapshot: dict[str, Any], action: str, *, secret: str = WEBHOOK_SECRET
    ) -> Response:
        self.provider.retrieve_subscription.return_value = snapshot
        timestamp = int(time.time())
        body = json.dumps(
            {
                "id": f"evt_journey_{action}",
                "object": "event",
                "type": f"customer.subscription.{action}",
                "created": timestamp,
                "livemode": False,
                "data": {
                    "object": {
                        "object": "subscription",
                        "id": SUBSCRIPTION,
                        "customer": snapshot["customer"],
                        "metadata": {"workspace": "Café"},
                    }
                },
            },
            ensure_ascii=False,
        ).encode("utf-8")
        digest = hmac.new(
            secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256
        ).hexdigest()
        return self.api.post(
            "/v1/billing/webhook",
            content=body,
            headers={"Stripe-Signature": f"t={timestamp},v1={digest}"},
        )

    def work(self) -> bool:
        return process_once(
            self.app.state.db, self.settings, self.direct_messages.append
        )

    def test_paid_activation_delivery_isolation_and_cancellation(self) -> None:
        tenant = self.register(self.owner, "buyer-workspace")
        self.expect(self.owner.post("/v1/keys", json={"name": "No CSRF"}), 403)
        self.expect(
            self.owner.post(
                "/v1/billing/checkout",
                headers={**CSRF, "Origin": "https://other.example.test"},
            ),
            403,
        )
        self.provider.create_customer.assert_not_called()
        key = self.key(self.owner)
        self.expect(
            self.owner.post(
                "/v1/messages",
                headers={**CSRF, "Idempotency-Key": "cookie-only"},
                json={**RECEIPT, "mode": "sandbox"},
            ),
            401,
        )
        sandbox = self.expect(
            self.send(key["secret"], "receipt", "sandbox"), 202
        ).json()
        self.assertEqual(sandbox["status"], "sandboxed")
        self.assertFalse(self.work())
        self.assertEqual(self.direct_messages, [])
        self.assertEqual(self.account(self.owner)["sandbox"]["used"], 1)
        self.expect(self.send(key["secret"], "before-payment", "live"), 403)

        snapshot = self.checkout(tenant, int(time.time()) + 3600)
        self.expect(self.owner.get("/?billing=return"), 200)
        self.expect(
            self.webhook(snapshot, "created", secret="wrong_fixture_secret"), 400
        )
        self.provider.retrieve_subscription.assert_not_called()
        self.assertEqual(self.account(self.owner)["subscription_status"], "inactive")
        self.expect(self.send(key["secret"], "before-payment", "live"), 403)
        self.expect(self.webhook(snapshot, "created"), 200)
        self.assertEqual(self.account(self.owner)["subscription_status"], "active")

        proof = self.add_domain(self.owner, DOMAIN)
        self.expect(self.verify_domain(self.owner, DOMAIN, "wrong TXT content"), 409)
        self.expect(self.send(key["secret"], "paid-without-proof", "live"), 403)
        unapproved = "unapproved.example.test"
        other_proof = self.add_domain(self.owner, unapproved)
        self.assertTrue(
            self.expect(
                self.verify_domain(self.owner, unapproved, other_proof), 200
            ).json()["verified"]
        )
        self.expect(
            self.send(
                key["secret"],
                "verified-without-approval",
                "live",
                sender=f"receipts@{unapproved}",
            ),
            403,
        )
        self.assertTrue(
            self.expect(self.verify_domain(self.owner, DOMAIN, proof), 200).json()[
                "verified"
            ]
        )

        queued = self.expect(
            self.send(key["secret"], "live-receipt", "live"), 202
        ).json()
        message_id = queued["id"]
        self.assertEqual(queued["status"], "queued")
        self.assertEqual(
            self.expect(self.message(message_id, key["secret"]), 200).json()["status"],
            "queued",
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
            self.expect(self.message(message_id, key["secret"]), 200).json()["status"],
            "submitted",
        )
        listed = self.expect(self.owner.get("/v1/messages"), 200).json()
        self.assertEqual(
            {row["id"]: row["status"] for row in listed},
            {sandbox["id"]: "sandboxed", message_id: "submitted"},
        )

        other = self.client()
        self.assertNotEqual(self.register(other, "other-workspace"), tenant)
        self.assertEqual(self.account(other)["subscription_status"], "inactive")
        self.assertEqual(self.expect(other.get("/v1/keys"), 200).json(), [])
        self.expect(other.delete(f"/v1/keys/{key['id']}", headers=CSRF), 404)
        other_key = self.key(other)
        self.assertEqual(self.expect(other.get("/v1/domains"), 200).json(), [])
        self.assertNotEqual(self.add_domain(other, DOMAIN), proof)
        self.expect(self.verify_domain(other, DOMAIN, proof), 409)
        self.assertEqual(self.expect(other.get("/v1/messages"), 200).json(), [])
        self.expect(other.get(f"/v1/messages/{message_id}"), 404)
        self.expect(self.message(message_id, other_key["secret"]), 404)
        self.expect(self.send(other_key["secret"], "borrowed-entitlement", "live"), 403)
        other_sandbox = self.expect(
            self.send(other_key["secret"], "receipt", "sandbox"), 202
        ).json()
        self.assertNotEqual(other_sandbox["id"], sandbox["id"])
        self.expect(self.message(other_sandbox["id"], key["secret"]), 404)

        pending = self.expect(
            self.send(key["secret"], "before-cancellation", "live"), 202
        ).json()
        self.expect(self.webhook({**snapshot, "status": "canceled"}, "deleted"), 200)
        self.assertEqual(self.account(self.owner)["subscription_status"], "canceled")
        self.assertFalse(self.account(self.owner)["live"]["enabled"])
        self.expect(self.send(key["secret"], "after-cancellation", "live"), 403)
        self.assertTrue(self.work())
        self.assertEqual(
            self.expect(self.message(pending["id"], key["secret"]), 200).json()[
                "status"
            ],
            "blocked",
        )
        self.assertEqual(len(self.direct_messages), 1)

    def test_paid_period_expiry_blocks_api_and_queue_without_new_webhook(self) -> None:
        tenant = self.register(self.owner, "expiring-workspace")
        key = self.key(self.owner)
        proof = self.add_domain(self.owner, DOMAIN)
        self.expect(self.verify_domain(self.owner, DOMAIN, proof), 200)
        period_end = int(time.time()) + 3600
        snapshot = self.checkout(tenant, period_end)
        self.expect(self.webhook(snapshot, "created"), 200)
        self.assertTrue(self.account(self.owner)["live"]["enabled"])
        pending = self.expect(
            self.send(key["secret"], "before-expiry", "live"), 202
        ).json()

        with (
            patch("saas.app.time", SimpleNamespace(time=lambda: period_end)),
            patch("saas.worker.time", return_value=period_end),
        ):
            self.assertEqual(self.account(self.owner)["subscription_status"], "expired")
            self.assertFalse(self.account(self.owner)["live"]["enabled"])
            self.expect(self.send(key["secret"], "after-expiry", "live"), 403)
            self.assertTrue(self.work())
        self.assertEqual(
            self.expect(self.message(pending["id"], key["secret"]), 200).json()[
                "status"
            ],
            "blocked",
        )
        self.assertEqual(self.direct_messages, [])
        self.provider.retrieve_subscription.assert_called_once_with(SUBSCRIPTION)
