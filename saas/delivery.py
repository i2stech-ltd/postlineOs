from __future__ import annotations

import json
import time
from contextlib import closing
from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from uuid import uuid4

from engine.direct_smtp import DeliveryBlocked, DeliveryRejected, submit_postfix

from .config import Settings
from .db import Database, record_audit


class _RequestShim:
    def __init__(self, settings: Settings, db: Database):
        self.app = type("App", (), {"state": type("State", (), {"settings": settings, "db": db})()})()


def _now() -> int:
    return int(time.time())


def _build_message(*, sender: str, recipient: str, subject: str, text: str) -> EmailMessage:
    """Build a minimal, standards-compliant RFC5322/MIME message.

    DirectSMTP signs/validates a strict header allowlist (From, To, Subject, Date,
    Message-ID, MIME-Version, Content-Type, Content-Transfer-Encoding), so we only
    emit those headers.
    """
    msg = EmailMessage()
    domain = sender.rsplit("@", 1)[1]
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = format_datetime(datetime.now(UTC))
    msg["Message-ID"] = make_msgid(domain=domain)
    # Explicit MIME/plain text body (7bit-safe as validated by DirectSMTP).
    msg.set_content(text or "", subtype="plain", charset="utf-8", cte="7bit")
    # Ensure MIME-Version is present (EmailMessage sets it, but keep explicit).
    if "MIME-Version" not in msg:
        msg["MIME-Version"] = "1.0"
    return msg


def _emit_event(connection, tenant_id: str, message_id: str, event_type: str, detail: dict) -> None:
    connection.execute(
        "INSERT INTO events (id, tenant_id, message_id, type, data, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (str(uuid4()), tenant_id, message_id, event_type, json.dumps(detail, separators=(",", ":")), _now()),
    )


def process_queued_messages(settings: Settings | None = None, *, limit: int = 10) -> list[dict[str, object]]:
    settings = settings or Settings.from_env()
    db = Database(settings.db_path)
    db.initialize()
    pilot = settings.live_pilot
    results: list[dict[str, object]] = []

    with closing(db.connect()) as connection:
        rows = connection.execute(
            "SELECT id, tenant_id, sender, recipient, subject, text, status FROM messages "
            "WHERE status='queued' ORDER BY created_at ASC, id ASC LIMIT ?",
            (limit,),
        ).fetchall()

    for row in rows:
        msg_id = str(row["id"])
        tenant_id = str(row["tenant_id"])
        sender = str(row["sender"])
        recipient = str(row["recipient"])
        subject = str(row["subject"])
        text = str(row["text"] or "")

        # claim
        with db.transaction() as connection:
            claimed = connection.execute(
                "UPDATE messages SET status='processing', updated_at=? WHERE id=? AND tenant_id=? AND status='queued'",
                (_now(), msg_id, tenant_id),
            ).rowcount
            if not claimed:
                continue
            record_audit(connection, tenant_id, "system", "message.processing", "message", msg_id, {}, _now())

        status = "submitted"
        detail: dict[str, object] = {"transport": settings.delivery_transport}
        try:
            if pilot is None:
                raise DeliveryBlocked("Live sending is not configured/enabled for this server")
            if sender != pilot.sender or recipient not in pilot.recipients:
                raise DeliveryBlocked("Message envelope is not allowed by live pilot configuration")
            message = _build_message(sender=sender, recipient=recipient, subject=subject, text=text)
            pilot.send(message, sender=sender, recipient=recipient)
        except DeliveryBlocked as exc:
            status = "blocked"
            detail["error"] = str(exc)[:500]
        except DeliveryRejected as exc:
            status = "failed"
            detail["error"] = str(exc)[:500]
        except Exception as exc:  # noqa: BLE001
            status = "failed"
            detail["error"] = f"unexpected: {str(exc)[:400]}"

        with db.transaction() as connection:
            connection.execute(
                "UPDATE messages SET status=?, updated_at=? WHERE id=? AND tenant_id=?",
                (status, _now(), msg_id, tenant_id),
            )
            event_type = {
                "submitted": "message.submitted",
                "failed": "message.failed",
                "blocked": "message.blocked",
            }[status]
            _emit_event(connection, tenant_id, msg_id, event_type, detail)
            record_audit(connection, tenant_id, "system", event_type, "message", msg_id, detail, _now())
        results.append({"id": msg_id, "status": status, **({"error": detail["error"]} if "error" in detail else {})})

    return results


def main() -> int:
    results = process_queued_messages()
    print(json.dumps({"processed": len(results), "results": results}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
