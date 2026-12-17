#!/usr/bin/env python3
"""Handle bounce/DSN messages piped from Postfix stdin.

Postfix alias/transport can pipe messages addressed to bounce+*@bounces.domain to this script.
It parses recipient/token hints and records suppressions in SQLite.

Usage (Postfix pipe):
  bounce-handler unix - n n - - pipe
    flags=Rq user=mailer argv=/opt/turnkey-mailer/.venv/bin/python3 /opt/turnkey-mailer/engine/bounce_handler.py
"""
from __future__ import annotations

import email
import os
import re
import sys
from pathlib import Path

_ENGINE_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _ENGINE_DIR.parent
for _p in (str(_ROOT_DIR), str(_ENGINE_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from engine.common import ROOT, db_connect, load_env, log_line, suppress, ensure_dirs
except ImportError:
    from common import ROOT, db_connect, load_env, log_line, suppress, ensure_dirs


def extract_emails(text: str) -> list[str]:
    return [m.group(0).lower() for m in re.finditer(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", text or "")]


def main():
    env_path = os.environ.get("TURNKEY_CONFIG", str(ROOT / "config.env"))
    env = load_env(env_path)
    _, log_dir = ensure_dirs(env)
    log_path = log_dir / "bounces.log"

    raw = sys.stdin.buffer.read()
    msg = email.message_from_bytes(raw)

    subject = (msg.get("Subject") or "")
    to_header = (msg.get("To") or "") + " " + (msg.get("Delivered-To") or "") + " " + (msg.get("X-Original-To") or "")
    from_header = (msg.get("From") or "")

    # Collect text parts for diagnostics
    body_chunks = []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype in ("text/plain", "message/delivery-status", "text/rfc822-headers"):
                try:
                    body_chunks.append(part.get_payload(decode=True).decode(part.get_content_charset() or "utf-8", errors="replace"))
                except Exception:
                    pass
    else:
        try:
            body_chunks.append(msg.get_payload(decode=True).decode(msg.get_content_charset() or "utf-8", errors="replace"))
        except Exception:
            pass
    body = "\n".join(body_chunks)

    combined = "\n".join([subject, to_header, from_header, body])
    emails = extract_emails(combined)

    # Find VERP token recipient bounce+<token>@bounces.domain
    token = None
    m = re.search(r"bounce\+([A-Za-z0-9_\-]+)@", combined)
    if m:
        token = m.group(1)

    # Heuristic: classify hard vs soft
    lower = combined.lower()
    hard_signals = ["5.1.1", "5.1.0", "user unknown", "no such user", "mailbox unavailable", "permanent failure", "status: 5.", "550", "554"]
    soft_signals = ["4.2.2", "mailbox full", "temporary", "status: 4.", "451", "452", "421"]
    is_hard = any(s in lower for s in hard_signals)
    is_soft = (not is_hard) and any(s in lower for s in soft_signals)

    conn = db_connect(env)

    # Resolve token -> original email if present
    target = None
    if token:
        row = conn.execute("SELECT email FROM unsub_tokens WHERE token=?", (token,)).fetchone()
        if row:
            target = row[0]

    # If no token mapping, try to find original recipient in DSN body (Final-Recipient / Original-Recipient)
    if not target:
        m2 = re.search(r"(?:Final-Recipient|Original-Recipient)\s*;\s*rfc822\s*;\s*([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})", combined, re.I)
        if m2:
            target = m2.group(1).lower()

    reason = "hard_bounce" if is_hard else ("soft_bounce" if is_soft else "bounce")
    if target:
        # only suppress hard bounces by default; record soft bounces as detail
        if is_hard or not is_soft:
            suppress(conn, target, reason, source="dsn", detail=subject[:500])
            log_line(log_path, f"SUPPRESSED {target} reason={reason} token={token or ''}")
        else:
            log_line(log_path, f"SOFT_BOUNCE {target} token={token or ''} subject={subject[:200]}")
    else:
        log_line(log_path, f"BOUNCE_UNMAPPED token={token or ''} emails_found={emails[:5]} subject={subject[:200]}")

    conn.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        # never fail hard; Postfix pipe should not bounce-loop
        try:
            env = load_env(str(ROOT / "config.env"))
            _, log_dir = ensure_dirs(env)
            log_line(log_dir / "bounces.log", f"BOUNCE_HANDLER_ERROR {e}")
        except Exception:
            pass
        sys.exit(0)
