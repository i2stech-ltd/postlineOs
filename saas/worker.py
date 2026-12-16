from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable
from email.headerregistry import Address
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import formatdate, make_msgid
from time import sleep, time
from typing import TYPE_CHECKING

from .config import Settings, normalize_mailbox
from .db import Database, has_verified_domain, is_suppressed, subscription_state

if TYPE_CHECKING:
    from engine.direct_smtp import DirectSMTP

Transport = Callable[[EmailMessage], None]
STALE_AFTER_SECONDS = 300
_POLL_SECONDS = 1
_LOG = logging.getLogger(__name__)


def _eligible_message(
    conn: sqlite3.Connection, pilot: DirectSMTP, row: sqlite3.Row, now: int
) -> tuple[EmailMessage, str] | None:
    raw_sender, raw_recipient = row["sender"], row["recipient"]
    if not isinstance(raw_sender, str) or not isinstance(raw_recipient, str):
        return None
    try:
        sender, recipient = (
            normalize_mailbox(raw_sender),
            normalize_mailbox(raw_recipient),
        )
    except ValueError:
        return None
    tenant_id = row["tenant_id"]
    domain = sender.rpartition("@")[2]
    if (
        sender != pilot.sender
        or recipient not in pilot.recipients
        or not has_verified_domain(conn, tenant_id, domain)
        or subscription_state(conn, tenant_id, now) != "active"
        or is_suppressed(conn, tenant_id, recipient)
    ):
        return None
    subject = row["subject"]
    if not isinstance(subject, str) or any(
        ord(char) < 32 or ord(char) == 127 for char in subject
    ):
        return None
    message = EmailMessage(policy=SMTP)
    try:
        message["From"] = Address(addr_spec=sender)
        message["To"] = Address(addr_spec=recipient)
        message["Subject"] = subject
        message["Date"] = formatdate(now, usegmt=True)
        message["Message-ID"] = make_msgid(domain=domain)
        message.set_content(row["text"], cte="quoted-printable")
    except (TypeError, ValueError):
        return None
    return message, recipient


def process_once(
    db: Database, settings: Settings, transport: Transport | None = None
) -> bool:
    with db.transaction() as conn:
        now = int(time())
        recovered = conn.execute(
            """UPDATE messages SET status = 'unknown', updated_at = ?
               WHERE status = 'processing' AND updated_at <= ?""",
            (now, now - STALE_AFTER_SECONDS),
        ).rowcount
        row = conn.execute(
            """SELECT id, tenant_id, sender, recipient, subject, text FROM messages
               WHERE status = 'queued' ORDER BY created_at, id LIMIT 1"""
        ).fetchone()
        if row is None:
            return recovered > 0
        pilot = settings.live_pilot
        delivery = (
            _eligible_message(conn, pilot, row, now) if pilot is not None else None
        )
        conn.execute(
            "UPDATE messages SET status = ?, updated_at = ? WHERE id = ? AND tenant_id = ?",
            (
                "processing" if delivery is not None else "blocked",
                now,
                row["id"],
                row["tenant_id"],
            ),
        )

    if pilot is None or delivery is None:
        return True

    from engine.direct_smtp import DeliveryBlocked, DeliveryRejected

    message, recipient = delivery
    try:
        if transport is None:
            pilot.send(message, sender=pilot.sender, recipient=recipient)
        else:
            transport(message)
    except DeliveryBlocked:
        status = "blocked"
    except DeliveryRejected:
        status = "failed"
    except OSError:
        status = "unknown"
    else:
        status = "submitted"

    with db.transaction() as conn:
        conn.execute(
            """UPDATE messages SET status = ?, updated_at = ?
               WHERE id = ? AND tenant_id = ? AND status = 'processing' AND updated_at = ?""",
            (status, int(time()), row["id"], row["tenant_id"], now),
        )
    return True


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    try:
        from .app import create_app

        app = create_app()
    except (ImportError, OSError, ValueError, sqlite3.Error):
        _LOG.error("Delivery worker could not initialize its application")
        return 1

    settings: Settings = app.state.settings
    if not settings.live_sending:
        _LOG.info("Delivery worker started; live sending is disabled")
    elif settings.live_pilot is None:
        _LOG.warning("Delivery worker started; live pilot is not configured")
    else:
        _LOG.info(
            "Delivery worker started; polling for live messages (%s)",
            settings.delivery_transport,
        )

    try:
        while True:
            try:
                if process_once(app.state.db, settings):
                    continue
            except sqlite3.Error:
                _LOG.error("Delivery worker could not access its queue")
            sleep(_POLL_SECONDS)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
