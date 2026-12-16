import hashlib
import hmac
import json
import tempfile
import time
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch
from uuid import uuid4

import stripe
from fastapi import FastAPI
from fastapi.testclient import TestClient

from saas import billing
from saas.config import Settings
from saas.db import Database
from saas.security import SESSION_COOKIE, issue_session

ORIGIN = "https://billing-test.example"
WEBHOOK_SECRET = "whsec_local_fixture"
PRICE = "price_transactional"
BILLING = "/v1/billing"
NOW = int(time.time())


def _signature(
    body: bytes, *, timestamp: int | None = None, secret: str = WEBHOOK_SECRET
) -> str:
    timestamp = int(time.time()) if timestamp is None else timestamp
    digest = hmac.new(
        secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256
    ).hexdigest()
    return f"t={timestamp},v1={digest}"


def _event(event_type: str, event_id: str, resource: dict, **extra) -> dict:
    return {
        "id": f"evt_{event_id}",
        "type": event_type,
        "object": "event",
        "created": NOW,
        "livemode": False,
        "data": {"object": resource},
        **extra,
    }


def _subscription_event(
    event_id: str, snapshot: dict, action: str = "updated", **extra
) -> dict:
    return _event(f"customer.subscription.{action}", event_id, snapshot, **extra)


def _invoice_event(event_id: str, snapshot: dict, action: str = "paid") -> dict:
    return _event(
        f"invoice.{action}",
        event_id,
        {
            "object": "invoice",
            "customer": snapshot["customer"],
            "parent": {
                "type": "subscription_details",
                "subscription_details": {
                    "subscription": snapshot["id"],
                },
            },
        },
    )


class FakeProvider:
    def __init__(self):
        self.customer_calls = []
        self.checkout_calls = []
        self.portal_calls = []
        self.sessions = {}
        self.subscriptions = {}
        self.subscription_reads = []

    def create_customer(self, tenant_id, *, email, name):
        self.customer_calls.append((tenant_id, email, name))
        return f"cus_{tenant_id.replace('-', '')}"

    def create_checkout(self, **args):
        self.checkout_calls.append(args)
        session_id = f"cs_{args['checkout_token']}"
        url = f"https://checkout.stripe.com/pay/{session_id}"
        self.sessions[session_id] = ("open", url)
        return session_id, url

    def retrieve_checkout(self, session_id):
        return self.sessions[session_id]

    def create_portal(self, **args):
        self.portal_calls.append(args)
        return "https://billing.stripe.com/p/session_local"

    def retrieve_subscription(self, subscription_id):
        self.subscription_reads.append(subscription_id)
        return self.subscriptions[subscription_id]


class BillingTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        db_path = Path(folder) / "billing.sqlite3"
        self.settings = Settings(
            db_path=db_path,
            public_origin=ORIGIN,
            stripe_secret_key="sk_test_local_fixture",
            stripe_webhook_secret=WEBHOOK_SECRET,
            stripe_price_id=PRICE,
        )
        self.db = Database(db_path)
        self.db.initialize()
        billing.init_billing(self.db)
        self.app = FastAPI()
        self.app.state.settings = self.settings
        self.app.state.db = self.db
        self.app.include_router(billing.router)
        self.client = self.enterContext(TestClient(self.app, base_url=ORIGIN))
        self.provider = FakeProvider()
        self.get_provider = self.enterContext(
            patch.object(billing, "get_provider", return_value=self.provider)
        )
        self.alice, self.bob = str(uuid4()), str(uuid4())
        self.cookies = {}
        with closing(self.db.connect()) as connection, connection:
            for name, tenant in [("Alice", self.alice), ("Bob", self.bob)]:
                connection.execute(
                    "INSERT INTO tenants (id, name, email) VALUES (?, ?, ?)",
                    (tenant, name, f"{name.lower()}@example.test"),
                )
                token = issue_session(connection, tenant, NOW)
                self.cookies[tenant] = f"{SESSION_COOKIE}={token}"

    def _owner(self, tenant: str):
        return {"X-SaaS-Request": "1", "Origin": ORIGIN, "Cookie": self.cookies[tenant]}

    def _checkout(self, tenant: str):
        return self.client.post(f"{BILLING}/checkout", headers=self._owner(tenant))

    def _bill(self, tenant: str):
        with closing(self.db.connect()) as connection:
            return connection.execute(
                "SELECT * FROM billing_subscriptions WHERE tenant_id = ?", (tenant,)
            ).fetchone()

    def _ledger(self):
        with closing(self.db.connect()) as connection:
            return {
                row[0]
                for row in connection.execute(
                    "SELECT event_id FROM billing_webhook_events"
                )
            }

    def _webhook(self, event: dict):
        body = json.dumps(event, indent=1).encode()
        return self.client.post(
            f"{BILLING}/webhook",
            content=body,
            headers={"Stripe-Signature": _signature(body)},
        )

    def _snapshot(self, tenant: str, subscription_id: str, *, end=None, **changes):
        row = self._bill(tenant)
        checkout_token = row["checkout_token"]
        if checkout_token is None:
            checkout_token = self.provider.subscriptions[row["stripe_subscription_id"]][
                "metadata"
            ]["checkout_token"]
        resource = {
            "object": "subscription",
            "id": subscription_id,
            "customer": row["stripe_customer_id"],
            "status": "active",
            "collection_method": "charge_automatically",
            "metadata": {"tenant_id": tenant, "checkout_token": checkout_token},
            "items": {
                "has_more": False,
                "data": [
                    {
                        "price": {"id": PRICE},
                        "quantity": 1,
                        "current_period_end": end
                        if end is not None
                        else int(time.time()) + 3600,
                    }
                ],
            },
            "latest_invoice": {"status": "paid"},
            **changes,
        }
        self.provider.subscriptions[subscription_id] = resource
        return resource

    def _assert_state(self, tenant: str, status: str, end: int):
        row = self._bill(tenant)
        self.assertEqual((row["status"], row["current_period_end"]), (status, end))

    def test_owner_csrf_tenant_scope_and_server_controlled_checkout(self):
        headers = self._owner(self.alice)
        self.assertEqual(
            self.client.post(
                f"{BILLING}/checkout", headers={"X-SaaS-Request": "1"}
            ).status_code,
            401,
        )
        self.assertEqual(
            self.client.post(
                f"{BILLING}/checkout", headers={"Cookie": headers["Cookie"]}
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"{BILLING}/portal",
                headers={**headers, "Origin": "https://elsewhere.test"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(f"{BILLING}/portal", headers=headers).status_code, 409
        )
        self.get_provider.assert_not_called()

        response = self.client.post(
            f"{BILLING}/checkout",
            headers={**headers, "X-Forwarded-Host": "elsewhere.test"},
            json={
                "tenant_id": self.bob,
                "price_id": "price_wrong",
                "return_url": "https://elsewhere.test",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(
            self.provider.customer_calls, [(self.alice, "alice@example.test", "Alice")]
        )
        args = self.provider.checkout_calls[0]
        self.assertEqual(
            (args["tenant_id"], args["price_id"], args["return_url"]),
            (self.alice, PRICE, f"{ORIGIN}/"),
        )
        self.assertEqual(self._checkout(self.alice).json(), response.json())
        self.assertEqual(len(self.provider.checkout_calls), 1)
        self.assertEqual(
            self.client.post(
                f"{BILLING}/portal",
                headers=self._owner(self.bob),
                json={"customer": args["customer_id"]},
            ).status_code,
            409,
        )
        self.assertEqual(
            self.client.post(f"{BILLING}/portal", headers=headers).status_code, 200
        )
        self.assertEqual(
            self.provider.portal_calls,
            [{"customer_id": args["customer_id"], "return_url": f"{ORIGIN}/"}],
        )
        self.assertEqual(self.client.get("/?billing=return").status_code, 404)
        self._assert_state(self.alice, "inactive", 0)
        self.assertIsNone(self._bill(self.bob))

    def test_incomplete_stripe_configuration_fails_closed(self):
        for field in ("stripe_secret_key", "stripe_webhook_secret", "stripe_price_id"):
            with self.subTest(field=field):
                self.app.state.settings = replace(self.settings, **{field: ""})
                for endpoint in ("checkout", "portal", "webhook"):
                    self.assertEqual(
                        self.client.post(
                            f"{BILLING}/{endpoint}", headers=self._owner(self.alice)
                        ).status_code,
                        503,
                    )
        self.get_provider.assert_not_called()
        self.assertIsNone(self._bill(self.alice))

    def test_checkout_reopens_only_after_stripe_expires_old_session(self):
        self.assertEqual(self._checkout(self.alice).status_code, 200)
        row = self._bill(self.alice)
        session_id = row["checkout_session_id"]
        self.provider.sessions[session_id] = ("complete", None)
        self.assertEqual(self._checkout(self.alice).status_code, 409)
        self.assertEqual(len(self.provider.checkout_calls), 1)
        self.provider.sessions[session_id] = ("expired", None)
        self.assertEqual(self._checkout(self.alice).status_code, 200)
        updated = self._bill(self.alice)
        self.assertNotEqual(updated["checkout_token"], row["checkout_token"])
        self.assertNotEqual(updated["checkout_session_id"], session_id)

    def test_signed_checkout_needs_payment_and_event_retries_are_idempotent(self):
        self.assertEqual(self._checkout(self.alice).status_code, 200)
        current = self._snapshot(
            self.alice, "sub_Alice", latest_invoice={"status": "open"}
        )
        checkout_event = _event(
            "checkout.session.completed",
            "complete",
            {
                "object": "checkout.session",
                "mode": "subscription",
                "customer": current["customer"],
                "subscription": current["id"],
                "payment_status": "paid",
            },
        )
        self.assertEqual(self._webhook(checkout_event).status_code, 200)
        self._assert_state(self.alice, "payment_pending", 0)

        current["latest_invoice"]["status"] = "paid"
        invoice_event = _invoice_event("initial_paid", current)
        self.assertEqual(self._webhook(invoice_event).status_code, 200)
        self.assertEqual(self._webhook(invoice_event).status_code, 200)
        self._assert_state(
            self.alice, "active", current["items"]["data"][0]["current_period_end"]
        )
        self.assertEqual(self.provider.subscription_reads, ["sub_Alice", "sub_Alice"])
        self.assertEqual(self._ledger(), {"evt_complete", "evt_initial_paid"})
        self.assertEqual(self._checkout(self.alice).status_code, 409)

    def test_wrong_customer_price_tenant_token_or_subscription_cannot_grant_access(
        self,
    ):
        self.assertEqual(self._checkout(self.alice).status_code, 200)
        self.assertEqual(self._checkout(self.bob).status_code, 200)
        current = self._snapshot(self.alice, "sub_Alice")
        self.assertEqual(
            self._webhook(
                _subscription_event("unknown", {**current, "customer": "cus_other"})
            ).status_code,
            200,
        )
        self.assertEqual(self.provider.subscription_reads, [])
        wrong_customer = {
            **current,
            "customer": self._bill(self.bob)["stripe_customer_id"],
        }
        self.assertEqual(
            self._webhook(
                _subscription_event("wrong_customer", wrong_customer)
            ).status_code,
            502,
        )
        self.assertNotIn("evt_wrong_customer", self._ledger())
        for event_id, changes in [
            (
                "wrong_tenant",
                {"metadata": {**current["metadata"], "tenant_id": self.bob}},
            ),
            (
                "wrong_token",
                {"metadata": {**current["metadata"], "checkout_token": "not-issued"}},
            ),
            (
                "wrong_price",
                {
                    "items": {
                        "has_more": False,
                        "data": [{"price": "price_wrong", "quantity": 1}],
                    }
                },
            ),
        ]:
            with self.subTest(event=event_id):
                mismatched = self._snapshot(self.alice, "sub_Alice", **changes)
                self.assertEqual(
                    self._webhook(
                        _subscription_event(event_id, mismatched)
                    ).status_code,
                    200,
                )
                self.assertIsNone(self._bill(self.alice)["stripe_subscription_id"])
        self.provider.subscriptions["sub_Alice"] = current
        self.assertEqual(
            self._webhook(_subscription_event("valid", current)).status_code, 200
        )
        wrong_sub = {**current, "id": "sub_Another", "status": "canceled"}
        self.assertEqual(
            self._webhook(
                _subscription_event("wrong_sub", wrong_sub, "deleted")
            ).status_code,
            200,
        )
        self.assertEqual(self._bill(self.alice)["stripe_subscription_id"], "sub_Alice")
        self._assert_state(
            self.alice, "active", current["items"]["data"][0]["current_period_end"]
        )
        self._assert_state(self.bob, "inactive", 0)

    def test_cancellation_is_final_for_that_subscription_and_allows_resubscribe(self):
        self.assertEqual(self._checkout(self.alice).status_code, 200)
        active = self._snapshot(self.alice, "sub_First")
        self.assertEqual(
            self._webhook(_subscription_event("first", active, "created")).status_code,
            200,
        )
        canceled = self._snapshot(
            self.alice, "sub_First", status="canceled", metadata={}
        )
        self.assertEqual(
            self._webhook(
                _subscription_event("canceled", canceled, "deleted")
            ).status_code,
            200,
        )
        self._assert_state(self.alice, "canceled", 0)
        self.provider.subscriptions["sub_First"] = active
        self.assertEqual(
            self._webhook(_subscription_event("old_active", active)).status_code, 200
        )
        self._assert_state(self.alice, "canceled", 0)
        self.assertEqual(self._checkout(self.alice).status_code, 200)
        replacement = self._snapshot(self.alice, "sub_Replacement")
        self.assertEqual(
            self._webhook(_subscription_event("old_active_again", active)).status_code,
            200,
        )
        self.assertEqual(
            self._webhook(
                _subscription_event("replacement", replacement, "created")
            ).status_code,
            200,
        )
        self.assertEqual(
            self._webhook(
                _subscription_event("old_canceled", canceled, "deleted")
            ).status_code,
            200,
        )
        self.assertEqual(
            self._bill(self.alice)["stripe_subscription_id"], "sub_Replacement"
        )
        self._assert_state(
            self.alice, "active", replacement["items"]["data"][0]["current_period_end"]
        )

    def test_renewal_never_extends_unpaid_period_and_non_active_states_revoke(self):
        self.assertEqual(self._checkout(self.alice).status_code, 200)
        initial = NOW + 3600
        current = self._snapshot(self.alice, "sub_Renew", end=initial)
        self.assertEqual(
            self._webhook(_subscription_event("initial", current)).status_code, 200
        )
        renewal = self._snapshot(
            self.alice,
            "sub_Renew",
            end=initial + 3600,
            latest_invoice={"status": "open"},
        )
        self.assertEqual(
            self._webhook(
                _invoice_event("failed", renewal, "payment_failed")
            ).status_code,
            200,
        )
        self._assert_state(self.alice, "active", initial)
        for status in ("past_due", "unpaid", "paused", "trialing", "incomplete"):
            with self.subTest(status=status):
                current["status"] = status
                self.provider.subscriptions["sub_Renew"] = current
                self.assertEqual(
                    self._webhook(_subscription_event(status, renewal)).status_code, 200
                )
                self._assert_state(self.alice, status, 0)
        renewal["latest_invoice"]["status"] = "paid"
        renewal["cancel_at"] = initial + 1200
        self.provider.subscriptions["sub_Renew"] = renewal
        self.assertEqual(
            self._webhook(_invoice_event("renewal_paid", renewal)).status_code, 200
        )
        self._assert_state(self.alice, "active", initial + 1200)
        expired = self._snapshot(self.alice, "sub_Renew", end=NOW - 1)
        self.assertEqual(
            self._webhook(_subscription_event("expired", expired)).status_code, 200
        )
        self._assert_state(self.alice, "expired", NOW - 1)

    def test_raw_signatures_mode_and_stream_size_are_checked_before_side_effects(self):
        self.assertEqual(self._checkout(self.alice).status_code, 200)
        current = self._snapshot(self.alice, "sub_Alice")
        body = json.dumps(_subscription_event("signed", current)).encode()
        for payload, sig in [
            (body, ""),
            (body, _signature(body, secret="incorrect")),
            (body + b" ", _signature(body)),
            (body, _signature(body, timestamp=NOW - 600)),
            (body, _signature(body, timestamp=NOW + 600)),
            (b"not json", _signature(b"not json")),
        ]:
            response = self.client.post(
                f"{BILLING}/webhook", content=payload, headers={"Stripe-Signature": sig}
            )
            self.assertEqual(response.status_code, 400)
        over_limit = [b"a" * billing.WEBHOOK_MAX_BYTES, b"b"]
        response = self.client.post(
            f"{BILLING}/webhook",
            content=iter(over_limit),
            headers={"Stripe-Signature": _signature(b"".join(over_limit))},
        )
        self.assertEqual(response.status_code, 413)
        self.assertEqual(
            self._webhook(
                _subscription_event("live", current, livemode=True)
            ).status_code,
            200,
        )
        self.assertEqual(
            self._webhook(
                _subscription_event("connected", current, account="acct_connected")
            ).status_code,
            200,
        )
        self.assertEqual(self.provider.subscription_reads, [])
        self.assertFalse(self._ledger())
        self._assert_state(self.alice, "inactive", 0)

    def test_provider_failure_does_not_consume_event(self):
        self.assertEqual(self._checkout(self.alice).status_code, 200)
        current = self._snapshot(self.alice, "sub_Alice")
        event = _subscription_event("retry", current)
        with patch.object(
            self.provider,
            "retrieve_subscription",
            side_effect=stripe.APIConnectionError("private failure"),
        ):
            response = self._webhook(event)
        self.assertEqual(response.status_code, 502)
        self.assertNotIn("private failure", response.text)
        self.assertFalse(self._ledger())
        self.assertEqual(self._webhook(event).status_code, 200)
        self.assertEqual(self._ledger(), {"evt_retry"})

    def test_overlapping_snapshots_retry_after_row_revision_changes(self):
        self.assertEqual(self._checkout(self.alice).status_code, 200)
        old_snapshot = self._snapshot(self.alice, "sub_Overlap")
        self.assertEqual(
            self._webhook(_subscription_event("initial", old_snapshot)).status_code, 200
        )
        new_snapshot = self._snapshot(self.alice, "sub_Overlap", status="past_due")
        original_retrieve = self.provider.retrieve_subscription
        first_read = True

        def concurrent_retrieve(subscription_id):
            nonlocal first_read
            if first_read:
                first_read = False
                newer = self._webhook(_subscription_event("newer", new_snapshot))
                self.assertEqual(newer.status_code, 200)
                return old_snapshot
            return original_retrieve(subscription_id)

        with patch.object(
            self.provider, "retrieve_subscription", side_effect=concurrent_retrieve
        ) as reads:
            self.assertEqual(
                self._webhook(_subscription_event("older", old_snapshot)).status_code,
                200,
            )
            self.assertEqual(reads.call_count, 3)
        self._assert_state(self.alice, "past_due", 0)
        self.assertEqual(self._ledger(), {"evt_initial", "evt_newer", "evt_older"})

    def test_stripe_adapter_pins_checkout_parameters_and_uses_sdk(self):
        client = Mock(spec=stripe.StripeClient("sk_test_local_fixture"))
        with patch.object(stripe, "StripeClient", return_value=client):
            provider = billing.StripeProvider("sk_test_local_fixture")
        customer_api = client.v1.customers
        customer_api.create.return_value.id = "cus_fixture"
        self.assertEqual(
            provider.create_customer(
                self.alice, email="alice@example.test", name="Alice"
            ),
            "cus_fixture",
        )
        self.assertEqual(
            customer_api.create.call_args.kwargs["options"]["idempotency_key"],
            f"saas-customer-{self.alice}",
        )
        checkout_api = client.v1.checkout.sessions
        checkout_api.create.return_value.id = "cs_fixture"
        checkout_api.create.return_value.url = (
            "https://checkout.stripe.com/pay/cs_fixture"
        )
        provider.create_checkout(
            customer_id="cus_fixture",
            tenant_id=self.alice,
            checkout_token="abc",
            price_id=PRICE,
            return_url=f"{ORIGIN}/",
            expires_at=NOW + 3600,
        )
        params = checkout_api.create.call_args.args[0]
        self.assertEqual(params["mode"], "subscription")
        self.assertEqual(params["line_items"], [{"price": PRICE, "quantity": 1}])
        self.assertEqual(
            params["subscription_data"]["metadata"],
            {"tenant_id": self.alice, "checkout_token": "abc"},
        )
        self.assertEqual(params["success_url"], f"{ORIGIN}/?billing=return")
        self.assertEqual(params["cancel_url"], f"{ORIGIN}/?billing=cancel")
        self.assertEqual(
            checkout_api.create.call_args.kwargs["options"],
            {"idempotency_key": "saas-checkout-abc"},
        )
        provider.retrieve_subscription("sub_fixture")
        client.v1.subscriptions.retrieve.assert_called_once_with(
            "sub_fixture", {"expand": ["latest_invoice"]}
        )


if __name__ == "__main__":
    unittest.main()
