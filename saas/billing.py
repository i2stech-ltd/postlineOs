import json
import re
import sqlite3
import time
from collections.abc import Iterator, Mapping
from contextlib import closing, contextmanager
from typing import Annotated, Any
from urllib.parse import urlsplit
from uuid import uuid4

import stripe
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool

from .config import Settings
from .db import Database
from .security import require_owner

router = APIRouter(prefix="/v1/billing", tags=["billing"])
WEBHOOK_MAX_BYTES = 256 * 1024
_SIGNATURE_TOLERANCE = 300
_CHECKOUT_LIFETIME = 3600
_TERMINAL = {"canceled", "incomplete_expired"}
_STATUSES = _TERMINAL | {
    "active",
    "incomplete",
    "past_due",
    "paused",
    "trialing",
    "unpaid",
}
_SUBSCRIPTION_EVENTS = {
    "customer.subscription.created",
    "customer.subscription.updated",
    "customer.subscription.deleted",
    "customer.subscription.paused",
    "customer.subscription.resumed",
}
_INVOICE_EVENTS = {
    "invoice.paid",
    "invoice.payment_failed",
    "invoice.voided",
    "invoice.marked_uncollectible",
}
_SCHEMA = """
CREATE TABLE IF NOT EXISTS billing_subscriptions (
    tenant_id TEXT PRIMARY KEY NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    stripe_customer_id TEXT UNIQUE NOT NULL,
    stripe_subscription_id TEXT UNIQUE,
    status TEXT NOT NULL,
    current_period_end INTEGER NOT NULL CHECK (current_period_end >= 0),
    checkout_token TEXT,
    checkout_expires_at INTEGER NOT NULL DEFAULT 0,
    checkout_session_id TEXT UNIQUE,
    revision INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS billing_webhook_events (
    event_id TEXT PRIMARY KEY NOT NULL,
    processed_at INTEGER NOT NULL
);
"""


def init_billing(db: Database) -> None:
    with closing(db.connect()) as connection:
        connection.executescript(f"BEGIN IMMEDIATE;\n{_SCHEMA}\nCOMMIT;")


@contextmanager
def _write(db: Database) -> Iterator[sqlite3.Connection]:
    with closing(db.connect()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        yield connection


class StripeProvider:
    def __init__(self, secret_key: str) -> None:
        self.client = stripe.StripeClient(
            secret_key,
            http_client=stripe.RequestsClient(timeout=(3, 8)),
            max_network_retries=0,
        )

    def create_customer(self, tenant_id: str, *, email: str, name: str) -> str:
        customer = self.client.v1.customers.create(
            {"email": email, "name": name, "metadata": {"tenant_id": tenant_id}},
            options={"idempotency_key": f"saas-customer-{tenant_id}"},
        )
        return customer.id

    def create_checkout(
        self,
        *,
        customer_id: str,
        tenant_id: str,
        checkout_token: str,
        price_id: str,
        return_url: str,
        expires_at: int,
    ) -> tuple[str, str | None]:
        session = self.client.v1.checkout.sessions.create(
            {
                "mode": "subscription",
                "customer": customer_id,
                "client_reference_id": tenant_id,
                "line_items": [{"price": price_id, "quantity": 1}],
                "subscription_data": {
                    "metadata": {
                        "tenant_id": tenant_id,
                        "checkout_token": checkout_token,
                    }
                },
                "success_url": f"{return_url}?billing=return",
                "cancel_url": f"{return_url}?billing=cancel",
                "expires_at": expires_at,
            },
            options={"idempotency_key": f"saas-checkout-{checkout_token}"},
        )
        return session.id, session.url

    def retrieve_checkout(self, session_id: str) -> tuple[str | None, str | None]:
        session = self.client.v1.checkout.sessions.retrieve(session_id)
        return session.status, session.url

    def create_portal(self, *, customer_id: str, return_url: str) -> str:
        return self.client.v1.billing_portal.sessions.create(
            {"customer": customer_id, "return_url": return_url}
        ).url

    def retrieve_subscription(self, subscription_id: str) -> Mapping[str, Any]:
        subscription = self.client.v1.subscriptions.retrieve(
            subscription_id, {"expand": ["latest_invoice"]}
        )
        return subscription.to_dict()


def get_provider(settings: Settings) -> StripeProvider:
    return StripeProvider(settings.stripe_secret_key)


def _settings(request: Request) -> Settings:
    settings = request.app.state.settings
    if not all(
        value.strip()
        for value in (
            settings.stripe_secret_key,
            settings.stripe_webhook_secret,
            settings.stripe_price_id,
        )
    ):
        raise HTTPException(503, "Billing is not configured")
    return settings


def _provider_error() -> HTTPException:
    return HTTPException(
        502, "Stripe is temporarily unavailable or returned an unexpected response"
    )


def _object(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _stripe_id(value: object, prefix: str) -> str | None:
    if not isinstance(value, str):
        value = _object(value).get("id")
    if (
        isinstance(value, str)
        and len(value) <= 255
        and re.fullmatch(f"{prefix}_[a-zA-Z0-9_]+", value)
    ):
        return value
    return None


def _hosted_url(value: str | None) -> str:
    if not isinstance(value, str):
        raise _provider_error()
    try:
        url = urlsplit(value)
    except ValueError:
        raise _provider_error() from None
    if url.scheme != "https" or not url.hostname or url.username is not None:
        raise _provider_error()
    return value


def _tenant_row(connection: sqlite3.Connection, tenant_id: str) -> sqlite3.Row | None:
    return connection.execute(
        "SELECT * FROM billing_subscriptions WHERE tenant_id = ?", (tenant_id,)
    ).fetchone()


def _ensure_customer(db: Database, provider: StripeProvider, tenant_id: str) -> None:
    with closing(db.connect()) as connection:
        if _tenant_row(connection, tenant_id) is not None:
            return
        tenant = connection.execute(
            "SELECT email, name FROM tenants WHERE id = ?", (tenant_id,)
        ).fetchone()
    if tenant is None:
        raise HTTPException(404, "Tenant not found")
    customer = provider.create_customer(
        tenant_id, email=tenant["email"], name=tenant["name"]
    )
    if not _stripe_id(customer, "cus"):
        raise _provider_error()
    try:
        with _write(db) as connection:
            connection.execute(
                """INSERT INTO billing_subscriptions
                   (tenant_id, stripe_customer_id, status, current_period_end)
                   VALUES (?, ?, 'inactive', 0) ON CONFLICT(tenant_id) DO NOTHING""",
                (tenant_id, customer),
            )
            stored = _tenant_row(connection, tenant_id)
            if stored is None or stored["stripe_customer_id"] != customer:
                raise _provider_error()
    except sqlite3.IntegrityError:
        raise _provider_error() from None


def _checkout_attempt(
    db: Database, tenant_id: str, *, expired_session: str | None = None
) -> sqlite3.Row:
    with _write(db) as connection:
        row = _tenant_row(connection, tenant_id)
        if row is None:
            raise HTTPException(404, "Tenant not found")
        if row["stripe_subscription_id"] and row["status"] not in _TERMINAL:
            raise HTTPException(
                409, "Manage the existing subscription in the billing portal"
            )
        now = int(time.time())
        session_id = row["checkout_session_id"]
        if (session_id and session_id != expired_session) or (
            not session_id
            and row["checkout_token"]
            and row["checkout_expires_at"] > now
        ):
            return row
        updated = connection.execute(
            """UPDATE billing_subscriptions
               SET checkout_token = ?, checkout_expires_at = ?, checkout_session_id = NULL,
                   revision = revision + 1
               WHERE tenant_id = ? RETURNING *""",
            (uuid4().hex, now + _CHECKOUT_LIFETIME, tenant_id),
        ).fetchone()
        return updated


def _checkout_url(
    db: Database, settings: Settings, provider: StripeProvider, tenant_id: str
) -> str:
    _ensure_customer(db, provider, tenant_id)
    attempt = _checkout_attempt(db, tenant_id)
    if session_id := attempt["checkout_session_id"]:
        status, url = provider.retrieve_checkout(session_id)
        if status == "open":
            return _hosted_url(url)
        if status == "complete":
            raise HTTPException(
                409, "Checkout completed; waiting for Stripe to confirm billing"
            )
        if status != "expired":
            raise _provider_error()
        attempt = _checkout_attempt(db, tenant_id, expired_session=session_id)
        if attempt["checkout_session_id"]:
            raise HTTPException(409, "Checkout changed; retry the request")

    session_id, url = provider.create_checkout(
        customer_id=attempt["stripe_customer_id"],
        tenant_id=tenant_id,
        checkout_token=attempt["checkout_token"],
        price_id=settings.stripe_price_id,
        return_url=f"{settings.public_origin}/",
        expires_at=attempt["checkout_expires_at"],
    )
    if not _stripe_id(session_id, "cs"):
        raise _provider_error()
    url = _hosted_url(url)
    try:
        with _write(db) as connection:
            stored = connection.execute(
                """UPDATE billing_subscriptions SET checkout_session_id = ?, revision = revision + 1
                   WHERE tenant_id = ? AND checkout_token = ? AND checkout_expires_at > ?
                       AND (checkout_session_id IS NULL OR checkout_session_id = ?)""",
                (
                    session_id,
                    tenant_id,
                    attempt["checkout_token"],
                    int(time.time()),
                    session_id,
                ),
            )
            if not stored.rowcount:
                raise HTTPException(409, "Checkout changed; retry the request")
    except sqlite3.IntegrityError:
        raise _provider_error() from None
    return url


@router.post("/checkout")
def checkout(
    request: Request,
    response: Response,
    tenant_id: Annotated[str, Depends(require_owner)],
) -> dict[str, str]:
    settings = _settings(request)
    response.headers["Cache-Control"] = "no-store"
    try:
        return {
            "url": _checkout_url(
                request.app.state.db, settings, get_provider(settings), tenant_id
            )
        }
    except stripe.StripeError:
        raise _provider_error() from None


@router.post("/portal")
def portal(
    request: Request,
    response: Response,
    tenant_id: Annotated[str, Depends(require_owner)],
) -> dict[str, str]:
    settings = _settings(request)
    response.headers["Cache-Control"] = "no-store"
    with closing(request.app.state.db.connect()) as connection:
        row = _tenant_row(connection, tenant_id)
    if row is None:
        raise HTTPException(409, "Start checkout before opening the billing portal")
    try:
        url = get_provider(settings).create_portal(
            customer_id=row["stripe_customer_id"],
            return_url=f"{settings.public_origin}/",
        )
        return {"url": _hosted_url(url)}
    except stripe.StripeError:
        raise _provider_error() from None


def _target(event: Mapping[str, Any]) -> tuple[str, str] | None:
    event_type = event.get("type")
    value = _object(_object(event.get("data")).get("object"))
    if event_type in _SUBSCRIPTION_EVENTS and value.get("object") == "subscription":
        subscription_id = _stripe_id(value.get("id"), "sub")
    elif event_type in _INVOICE_EVENTS and value.get("object") == "invoice":
        parent = _object(value.get("parent"))
        details = _object(parent.get("subscription_details"))
        subscription_id = _stripe_id(
            details.get("subscription") or value.get("subscription"), "sub"
        )
    elif (
        event_type == "checkout.session.completed"
        and value.get("object") == "checkout.session"
        and value.get("mode") == "subscription"
    ):
        subscription_id = _stripe_id(value.get("subscription"), "sub")
    else:
        return None
    customer_id = _stripe_id(value.get("customer"), "cus")
    if customer_id and subscription_id:
        return customer_id, subscription_id
    return None


def _seen(connection: sqlite3.Connection, event_id: str) -> bool:
    return (
        connection.execute(
            "SELECT 1 FROM billing_webhook_events WHERE event_id = ?", (event_id,)
        ).fetchone()
        is not None
    )


def _period(value: object) -> int:
    return (
        value
        if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 2**63
        else 0
    )


def _subscription_state(
    snapshot: Mapping[str, Any],
    row: sqlite3.Row,
    subscription_id: str,
    price_id: str,
) -> tuple[str, int] | None:
    linked = row["stripe_subscription_id"] == subscription_id
    metadata = _object(snapshot.get("metadata"))
    raw_status = snapshot.get("status")
    status = (
        raw_status
        if isinstance(raw_status, str) and raw_status in _STATUSES
        else "inactive"
    )
    if linked and row["status"] in _TERMINAL:
        return None
    if linked and status in _TERMINAL:
        return status, 0
    if metadata.get("tenant_id") != row["tenant_id"]:
        return ("inactive", 0) if linked else None
    if not linked and metadata.get("checkout_token") != row["checkout_token"]:
        return None

    items = _object(snapshot.get("items"))
    lines = items.get("data")
    item = _object(lines[0]) if isinstance(lines, list) and len(lines) == 1 else {}
    correct_price = (
        items.get("has_more") is False
        and _stripe_id(item.get("price"), "price") == price_id
        and item.get("quantity") == 1
    )
    if not correct_price:
        return ("plan_mismatch", 0) if linked else None
    if not linked and status == "incomplete":
        return None
    if status != "active":
        return status, 0
    if snapshot.get("collection_method") != "charge_automatically" or snapshot.get(
        "pause_collection"
    ):
        return "inactive", 0

    period_end = _period(item.get("current_period_end")) or _period(
        snapshot.get("current_period_end")
    )
    if not period_end:
        return "inactive", 0
    invoice = _object(snapshot.get("latest_invoice"))
    if invoice.get("status") != "paid":
        period_end = min(period_end, row["current_period_end"] if linked else 0)
    if cancel_at := _period(snapshot.get("cancel_at")):
        period_end = min(period_end, cancel_at)
    return (
        "active"
        if period_end > int(time.time())
        else "expired"
        if period_end
        else "payment_pending",
        period_end,
    )


def _reconcile(
    db: Database,
    settings: Settings,
    event_id: str,
    customer_id: str,
    subscription_id: str,
) -> None:
    provider = None
    for _ in range(4):
        with closing(db.connect()) as connection:
            if _seen(connection, event_id):
                return
            row = connection.execute(
                "SELECT * FROM billing_subscriptions WHERE stripe_customer_id = ?",
                (customer_id,),
            ).fetchone()
        if row is None:
            return
        if row["stripe_subscription_id"] != subscription_id and (
            not row["checkout_session_id"]
            or not row["checkout_token"]
            or (row["stripe_subscription_id"] and row["status"] not in _TERMINAL)
        ):
            return
        if provider is None:
            provider = get_provider(settings)
        snapshot = provider.retrieve_subscription(subscription_id)
        if (
            _stripe_id(snapshot.get("id"), "sub") != subscription_id
            or _stripe_id(snapshot.get("customer"), "cus") != customer_id
        ):
            raise _provider_error()
        state = _subscription_state(
            snapshot, row, subscription_id, settings.stripe_price_id
        )
        with _write(db) as connection:
            if _seen(connection, event_id):
                return
            current = _tenant_row(connection, row["tenant_id"])
            if current is None:
                return
            if current["revision"] != row["revision"]:
                continue
            if state is not None:
                connection.execute(
                    """UPDATE billing_subscriptions
                       SET stripe_subscription_id = ?, status = ?, current_period_end = ?,
                           checkout_token = NULL, checkout_session_id = NULL, checkout_expires_at = 0,
                           revision = revision + 1
                       WHERE tenant_id = ?""",
                    (subscription_id, *state, row["tenant_id"]),
                )
            connection.execute(
                "INSERT INTO billing_webhook_events (event_id, processed_at) VALUES (?, ?)",
                (event_id, int(time.time())),
            )
            return
    raise HTTPException(503, "Billing changed concurrently; retry the webhook")


@router.post("/webhook")
async def webhook(request: Request) -> dict[str, bool]:
    settings = _settings(request)
    signature = request.headers.get("Stripe-Signature", "")
    if not signature or len(signature) > 4096:
        raise HTTPException(400, "Invalid Stripe webhook signature")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > WEBHOOK_MAX_BYTES:
            raise HTTPException(413, "Stripe webhook is too large")
        body.extend(chunk)
    try:
        payload = body.decode("utf-8")
        stripe.WebhookSignature.verify_header(
            payload,
            signature,
            settings.stripe_webhook_secret,
            tolerance=_SIGNATURE_TOLERANCE,
        )
        timestamp = int(
            next(part[2:] for part in signature.split(",") if part.startswith("t="))
        )
        if timestamp > time.time() + _SIGNATURE_TOLERANCE:
            raise ValueError
        event = _object(json.loads(payload))
    except (
        stripe.SignatureVerificationError,
        ValueError,
        StopIteration,
        RecursionError,
    ):
        raise HTTPException(400, "Invalid Stripe webhook") from None
    event_id = _stripe_id(event.get("id"), "evt")
    if (
        event.get("object") != "event"
        or event_id is None
        or not isinstance(event.get("type"), str)
    ):
        raise HTTPException(400, "Invalid Stripe webhook event")
    if event.get("account") or event.get("context"):
        return {"received": True}
    mode = settings.stripe_secret_key.split("_", 2)[1:2]
    if mode in (["test"], ["live"]) and event.get("livemode") is not (mode == ["live"]):
        return {"received": True}
    if target := _target(event):
        try:
            await run_in_threadpool(
                _reconcile, request.app.state.db, settings, event_id, *target
            )
        except stripe.StripeError:
            raise _provider_error() from None
    return {"received": True}
