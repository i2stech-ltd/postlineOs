from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterable
from ipaddress import ip_address

from engine.smtp_submission import POSTFIX_LONG_QUEUE_ID

from .config import Settings, normalize_mailbox
from .db import Database, record_audit
from .worker import process_next

_POSTFIX_SMTP_EXE = "/usr/lib/postfix/sbin/smtp"
_SMTP_OUTCOME = re.compile(
    rf"(?P<queue_id>{POSTFIX_LONG_QUEUE_ID}): to=<(?P<recipient>[^<>]+)>, "
    r"(?:orig_to=<[^<>]+>, )?relay=(?P<relay>[^,\s]+), delay=[\d.]+, "
    r"delays=[\d./]+, dsn=(?P<dsn>[245]\.[0-9]{1,3}\.[0-9]{1,3}), "
    r"status=(?P<status>sent|deferred|bounced) \((?P<detail>[^\r\n]*)\)", re.ASCII
)
_MX_RELAY = re.compile(r"[^\s\[\]]*\[([0-9a-fA-F:.]+)\]:25")
_MAILBOX_MISSING = re.compile(
    r"host [^\s]+ said: 550 5\.1\.1 [^\r\n]+ \(in reply to RCPT TO command\)"
)
_DSN = {"sent": ("2", "accepted_by_mx"), "deferred": ("4", "deferred"), "bounced": ("5", "bounced")}


def process_queued_messages(
    settings: Settings | None = None, *, limit: int = 10
) -> list[dict[str, object]]:
    settings = settings or Settings.from_env()
    db = Database(settings.db_path)
    db.initialize()
    results: list[dict[str, object]] = []
    for _ in range(limit):
        progressed, result = process_next(db, settings)
        if not progressed:
            break
        if result is not None:
            results.append(result)
    return results


def _is_public_port_25(relay: str) -> bool:
    match = _MX_RELAY.fullmatch(relay)
    if match is None:
        return False
    try:
        address = ip_address(match[1])
    except ValueError:
        return False
    return address.is_global and not address.is_multicast


def reconcile_postfix_journal(
    db: Database, entries: Iterable[str], *, smtp_exe: str = _POSTFIX_SMTP_EXE
) -> int:
    reconciled = 0
    for entry in entries:
        if len(entry) > 32768:
            continue
        try:
            record = json.loads(entry)
        except (ValueError, RecursionError):
            continue
        if not isinstance(record, dict) or (
            record.get("_EXE") != smtp_exe
            or record.get("_TRANSPORT") != "syslog"
            or record.get("SYSLOG_IDENTIFIER") != "postfix/smtp"
        ):
            continue
        stamp, payload = record.get("__REALTIME_TIMESTAMP"), record.get("MESSAGE")
        if not isinstance(stamp, str) or not re.fullmatch(r"[0-9]{1,18}", stamp):
            continue
        match = _SMTP_OUTCOME.fullmatch(payload) if isinstance(payload, str) else None
        if match is None:
            continue
        event_us = int(stamp)
        try:
            recipient = normalize_mailbox(match["recipient"])
        except ValueError:
            continue
        category, status = _DSN[match["status"]]
        remote_mx = _is_public_port_25(match["relay"])
        if match["dsn"][0] != category or (
            status == "accepted_by_mx"
            and (not remote_mx or not re.match(r"250(?:[ -]|$)", match["detail"]))
        ):
            continue
        with db.transaction() as conn:
            rows = conn.execute(
                """SELECT m.id, m.tenant_id, m.recipient, p.status, p.claimed_at, p.last_event_us
                   FROM postfix_deliveries p JOIN messages m ON m.id = p.message_id
                   WHERE p.queue_id = ? LIMIT 2""",
                (match["queue_id"],),
            ).fetchall()
            if len(rows) != 1:
                continue
            row = rows[0]
            if (
                row["status"] not in ("queued_local", "deferred")
                or event_us < row["claimed_at"] * 1_000_000
                or (row["last_event_us"] is not None and event_us <= row["last_event_us"])
                or normalize_mailbox(row["recipient"]) != recipient
            ):
                continue
            conn.execute(
                "UPDATE postfix_deliveries SET status = ?, last_event_us = ? WHERE message_id = ?",
                (status, event_us, row["id"]),
            )
            if (
                status == "bounced" and remote_mx and match["dsn"] == "5.1.1"
                and _MAILBOX_MISSING.fullmatch(match["detail"])
            ):
                conn.execute(
                    """INSERT INTO recipient_blocks (tenant_id, email, status)
                       VALUES (?, ?, 'bounced') ON CONFLICT (tenant_id, email) DO NOTHING""",
                    (row["tenant_id"], recipient),
                )
            if status != row["status"]:
                record_audit(
                    conn, row["tenant_id"], "system", f"postfix.{status}", "message",
                    row["id"], {"dsn": match["dsn"]}, event_us // 1_000_000,
                )
        reconciled += 1
    return reconciled


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--postfix-journal", action="store_true",
        help="Import trusted journalctl -o json records from the local direct-to-MX Postfix instance on stdin; never send",
    )
    parser.add_argument("--postfix-smtp-exe", default=_POSTFIX_SMTP_EXE)
    args = parser.parse_args(argv)
    if args.postfix_journal:
        if sys.stdin.isatty():
            parser.error("--postfix-journal requires local journal JSON on stdin")
        db = Database(Settings.from_env().db_path)
        db.initialize()
        print(json.dumps({"reconciled": reconcile_postfix_journal(
            db, sys.stdin, smtp_exe=args.postfix_smtp_exe
        )}))
        return 0
    results = process_queued_messages()
    print(json.dumps({"processed": len(results), "results": results}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
