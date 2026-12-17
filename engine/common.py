#!/usr/bin/env python3
"""Shared helpers for turnkey-mailer engine scripts (stdlib only)."""
from __future__ import annotations

import csv
import json
import os
import random
import re
import sqlite3
import ssl
import subprocess
import time
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent


def load_env(path: str | Path = ROOT / "config.env") -> Dict[str, str]:
    env: Dict[str, str] = {}
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"config file not found: {p}")
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        # Handle quoted values, then strip inline comments for unquoted/simple cases.
        if len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
            v = v[1:-1]
        else:
            # remove inline comment (KEY=value # comment)
            if " #" in v:
                v = v.split(" #", 1)[0].rstrip()
            if "\t#" in v:
                v = v.split("\t#", 1)[0].rstrip()
            v = v.strip().strip('"').strip("'")
        env[k] = v
    # also allow real environment to override
    for k in list(env.keys()):
        if os.environ.get(k):
            env[k] = os.environ[k]
    return env


def env_bool(env: Dict[str, str], key: str, default: bool = False) -> bool:
    val = env.get(key)
    if val is None:
        return default
    return str(val).strip().lower() in {"1", "true", "yes", "y", "on"}


def env_int(env: Dict[str, str], key: str, default: int) -> int:
    try:
        return int(str(env.get(key, default)).strip())
    except Exception:
        return default


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def ensure_dirs(env: Dict[str, str]) -> Tuple[Path, Path]:
    data_dir = (ROOT / env.get("DATA_DIR", "./data")).resolve()
    log_dir = (ROOT / env.get("LOG_DIR", "./logs")).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    return data_dir, log_dir


def sending_domain(env: Dict[str, str]) -> str:
    root = env["ROOT_DOMAIN"].strip()
    sub = env.get("SENDING_SUBDOMAIN", "").strip().strip(".")
    return f"{sub}.{root}" if sub else root


def mail_host(env: Dict[str, str]) -> str:
    return f"mail.{sending_domain(env)}"


def bounce_domain(env: Dict[str, str]) -> str:
    return f"bounces.{sending_domain(env)}"


def from_address(env: Dict[str, str]) -> str:
    user = env.get("SENDER_USER", "hello").strip()
    return f"{user}@{sending_domain(env)}"


def reply_to_address(env: Dict[str, str]) -> str:
    rt = env.get("REPLY_TO", "").strip()
    return rt or from_address(env)


def get_public_ip() -> str:
    # stdlib-only public IP lookup with fallbacks
    urls = [
        "https://api.ipify.org",
        "https://ifconfig.me/ip",
        "https://icanhazip.com",
    ]
    last_err = None
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "turnkey-mailer/1.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                ip = resp.read().decode().strip()
                if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
                    return ip
        except Exception as e:
            last_err = e
    # fallback: local route source
    try:
        out = subprocess.check_output(["hostname", "-I"], text=True, timeout=5).strip()
        ip = out.split()[0]
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
            return ip
    except Exception:
        pass
    raise RuntimeError(f"Unable to determine public IPv4: {last_err}")


def db_connect(env: Dict[str, str]) -> sqlite3.Connection:
    data_dir, _ = ensure_dirs(env)
    db_path = data_dir / "mailer.db"
    conn = sqlite3.connect(str(db_path), timeout=30, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS suppressions (
            email TEXT PRIMARY KEY,
            reason TEXT NOT NULL,
            source TEXT,
            detail TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS deliveries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipient TEXT NOT NULL,
            status TEXT NOT NULL,
            detail TEXT,
            message_id TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS unsub_tokens (
            token TEXT PRIMARY KEY,
            email TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    return conn


def is_suppressed(conn: sqlite3.Connection, email: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM suppressions WHERE lower(email)=lower(?) LIMIT 1", (email.strip(),)
    ).fetchone()
    return bool(row)


def suppress(conn: sqlite3.Connection, email: str, reason: str, source: str = "", detail: str = "") -> None:
    conn.execute(
        """
        INSERT INTO suppressions(email, reason, source, detail, created_at)
        VALUES(?, ?, ?, ?, ?)
        ON CONFLICT(email) DO UPDATE SET reason=excluded.reason, source=excluded.source,
            detail=excluded.detail, created_at=excluded.created_at
        """,
        (email.strip().lower(), reason, source, detail[:1000], now_iso()),
    )


def record_delivery(conn: sqlite3.Connection, recipient: str, status: str, detail: str = "", message_id: str = "") -> None:
    conn.execute(
        "INSERT INTO deliveries(recipient,status,detail,message_id,created_at) VALUES(?,?,?,?,?)",
        (recipient.strip().lower(), status, detail[:1000], message_id, now_iso()),
    )


def make_unsub_token(conn: sqlite3.Connection, email: str) -> str:
    import secrets

    email_norm = email.strip().lower()
    row = conn.execute(
        "SELECT token FROM unsub_tokens WHERE lower(email)=lower(?) ORDER BY created_at DESC LIMIT 1",
        (email_norm,),
    ).fetchone()
    if row and row[0]:
        return str(row[0])

    token = secrets.token_urlsafe(24)
    conn.execute(
        "INSERT INTO unsub_tokens(token,email,created_at) VALUES(?,?,?)",
        (token, email_norm, now_iso()),
    )
    return token


def get_unsub_email(conn: sqlite3.Connection, token: str) -> Optional[str]:
    row = conn.execute("SELECT email FROM unsub_tokens WHERE token=?", (token,)).fetchone()
    return row[0] if row else None


def log_line(log_path: Path, msg: str) -> None:
    line = f"{now_iso()} {msg}"
    print(line, flush=True)
    try:
        with log_path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def spintax(text: str) -> str:
    """Process spintax format recursively.

    Example: {Hello|Hi} {{.FirstName}}, {how are you|hope you are well}?
    """
    pattern = re.compile(r'(\{[^{}]*\})')
    while True:
        match = pattern.search(text)
        if not match:
            break
        # It's a spintax block, so we'll spin it
        parts = match.group(1)[1:-1].split('|')
        text = text.replace(match.group(1), random.choice(parts), 1)
    return text


def render_template(template_str: str, data: dict) -> str:
    """Renders a template string with placeholder substitution (e.g., {{key}})."""
    # First, apply spintax to the raw template
    spun_template = spintax(template_str)

    # Then, replace the placeholders
    for key, value in data.items():
        spun_template = spun_template.replace(f"{{{{{key}}}}}", str(value))
    return spun_template


def html_to_text(html: str) -> str:
    # conservative stdlib-only conversion
    text = html
    text = re.sub(r"(?is)<(script|style).*?>.*?</\\1>", "", text)
    text = re.sub(r"(?i)<br\\s*/?>", "\n", text)
    text = re.sub(r"(?i)</p>", "\n\n", text)
    text = re.sub(r"(?i)</tr>", "\n", text)
    text = re.sub(r"(?i)</li>", "\n", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = text.replace("&nbsp;", " ").replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip() + "\n"


def read_recipients(path: str | Path) -> List[Dict[str, str]]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"recipients file not found: {p}")
    with p.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        rows: List[Dict[str, str]] = []
        for row in reader:
            clean = { (k or "").strip(): (v or "").strip() for k, v in row.items() }
            email = (clean.get("email") or "").strip()
            if not email or email.startswith("#"):
                continue
            rows.append(clean)
    # dedupe preserving first occurrence
    seen = set()
    out = []
    for r in rows:
        e = r["email"].lower()
        if e in seen:
            continue
        seen.add(e)
        out.append(r)
    return out


def build_message(env: dict, recipient: dict, html_template: str, conn) -> tuple[EmailMessage, str, str]:
    sd = sending_domain(env)
    mh = mail_host(env)
    bd = bounce_domain(env)
    to_email = recipient["email"].strip()
    token = make_unsub_token(conn, to_email)
    unsub_url = f"https://{mh}/unsub?token={token}"
    unsub_mailto = f"mailto:unsub@{sd}?subject=unsubscribe"

    vars_map = {
        "first_name": recipient.get("first_name", "").strip() or "there",
        "company": recipient.get("company", "").strip() or "your team",
        "email": to_email,
        "sender_name": env.get("SENDER_NAME", "").strip() or env.get("SENDER_USER", "hello"),
        "unsubscribe_url": unsub_url,
        "unsubscribe_mailto": unsub_mailto,
        "sending_domain": sd,
    }

    subject = render_template(env.get("SUBJECT_LINE", "Hello {{first_name}}"), vars_map)
    html_body = render_template(html_template, vars_map)

    obfuscation_engine = None
    # Adaptive Deliverability Engine integration
    if env_bool(env, "ENABLE_OBFUSCATION", False):
        try:
            from engine.obfuscation_engine import ObfuscationEngine
        except Exception:
            try:
                from obfuscation_engine import ObfuscationEngine
            except Exception:
                ObfuscationEngine = None
        if ObfuscationEngine is not None:
            obfuscation_engine = ObfuscationEngine()
            subject = obfuscation_engine.spin(subject)
            html_body = obfuscation_engine.cloak_links(html_body, sd)
            html_body = obfuscation_engine.randomize_html(html_body)

    text_body = html_to_text(html_body)

    msg = EmailMessage()
    msg["From"] = formataddr((env.get("SENDER_NAME", "").strip() or from_address(env), from_address(env)))
    msg["To"] = to_email
    msg["Reply-To"] = reply_to_address(env)
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=False)

    if obfuscation_engine:
        msg["Message-ID"] = obfuscation_engine.forge_message_id(sd)
        for h, v in obfuscation_engine.forge_headers(subject).items():
            msg[h] = v
    else:
        msg["Message-ID"] = make_msgid(domain=sd)
    msg["List-Unsubscribe"] = f"<{unsub_mailto}>, <{unsub_url}>"
    msg["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
    list_id = (env.get("LIST_ID") or sd).strip()
    msg["List-Id"] = list_id
    msg["Auto-Submitted"] = "no"
    msg["X-Auto-Response-Suppress"] = "OOF, AutoReply"
    msg["X-Mailer"] = "turnkey-mailer/1.0"
    msg["Precedence"] = "bulk"
    msg["MIME-Version"] = "1.0"
    msg.set_content(text_body, subtype="plain", charset="utf-8")
    msg.add_alternative(html_body, subtype="html", charset="utf-8")

    # VERP return-path: bounce+<token>@bounces.domain
    return_path = f"bounce+{token}@{bd}"
    return msg, return_path, msg["Message-ID"]