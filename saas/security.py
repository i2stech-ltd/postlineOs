import hashlib
import hmac
import ipaddress
import re
import secrets
import sqlite3
import time
from contextlib import closing
from threading import BoundedSemaphore
from uuid import uuid4

from fastapi import HTTPException, Request, Response

from .config import normalize_mailbox
from .db import Database, record_audit

SESSION_COOKIE = "saas_session"
SESSION_TTL = 7 * 24 * 60 * 60
KEY_TTL = 90 * 24 * 60 * 60
KEY_PREFIX = "sk_saas_"
_SESSION_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
_KEY_PATTERN = re.compile(
    r"Bearer (sk_saas_[A-Za-z0-9_-]{43})", re.IGNORECASE | re.ASCII
)
_PASSWORD_SLOTS = BoundedSemaphore(2)
_DUMMY_SALT = bytes(16)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _derive_password(password: str, salt: bytes) -> bytes:
    if not _PASSWORD_SLOTS.acquire(blocking=False):
        raise HTTPException(
            429, "Too many authentication requests", headers={"Retry-After": "1"}
        )
    try:
        return hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=2**15,
            r=8,
            p=3,
            maxmem=64 << 20,
            dklen=32,
        )
    finally:
        _PASSWORD_SLOTS.release()


def new_password(password: str) -> tuple[bytes, bytes]:
    salt = secrets.token_bytes(16)
    return salt, _derive_password(password, salt)


def _validated_owner_password(password: str) -> tuple[bytes, bytes]:
    if not 12 <= len(password) <= 128 or not password.strip():
        raise ValueError("The owner password must contain 12–128 characters")
    return new_password(password)


def _insert_local_owner(
    connection: sqlite3.Connection, name: str, email: str, salt: bytes, derived: bytes
) -> str:
    owner = str(uuid4())
    connection.execute(
        "INSERT INTO tenants (id, name, email) VALUES (?, ?, ?)", (owner, name, email)
    )
    connection.execute(
        "INSERT INTO owner_credentials (tenant_id, salt, password_hash) VALUES (?, ?, ?)",
        (owner, salt, derived),
    )
    record_audit(connection, owner, "local", "owner.created", "tenant", owner)
    return owner


def create_local_owner(db: Database, name: str, email: str, password: str) -> str:
    if not 1 <= len(name.strip()) <= 80 or not name.isprintable():
        raise ValueError("Enter an owner name of 1–80 printable characters")
    email = normalize_mailbox(email).lower()
    salt, derived = _validated_owner_password(password)
    with db.transaction() as connection:
        if connection.execute("SELECT 1 FROM tenants LIMIT 1").fetchone():
            raise ValueError("An owner already exists; use reset-password to recover access")
        return _insert_local_owner(connection, name.strip(), email, salt, derived)


def _seed_local_owner(db: Database, email: str, password: str) -> bool:
    email = normalize_mailbox(email)
    with db.transaction() as connection:
        current = connection.execute(
            "SELECT t.email, c.salt, c.password_hash FROM tenants t "
            "LEFT JOIN owner_credentials c ON c.tenant_id = t.id LIMIT 1"
        ).fetchone()
        if current is not None:
            return current["email"] == email and current["salt"] is not None and check_password(password, current)
        salt, derived = _validated_owner_password(password)
        _insert_local_owner(connection, "Owner", email, salt, derived)
    return True


def reset_local_owner_password(db: Database, password: str) -> None:
    salt, derived = _validated_owner_password(password)
    with db.transaction() as connection:
        owners = connection.execute("SELECT id FROM tenants LIMIT 2").fetchall()
        if len(owners) != 1:
            raise ValueError("Password reset requires exactly one existing owner")
        owner = owners[0]["id"]
        connection.execute(
            "INSERT INTO owner_credentials (tenant_id, salt, password_hash) VALUES (?, ?, ?) "
            "ON CONFLICT(tenant_id) DO UPDATE SET salt = excluded.salt, password_hash = excluded.password_hash",
            (owner, salt, derived),
        )
        connection.execute("DELETE FROM owner_sessions WHERE tenant_id = ?", (owner,))
        connection.execute("DELETE FROM api_keys WHERE tenant_id = ?", (owner,))
        record_audit(connection, owner, "local", "owner.password_reset", "tenant", owner)


def check_password(password: str, credential: sqlite3.Row | None) -> bool:
    salt = _DUMMY_SALT if credential is None else bytes(credential["salt"])
    expected = bytes(32) if credential is None else bytes(credential["password_hash"])
    matches = hmac.compare_digest(_derive_password(password, salt), expected)
    return credential is not None and matches


def enforce_owner_request(request: Request) -> None:
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return
    headers = request.headers
    if headers.getlist("x-saas-request") != ["1"]:
        raise HTTPException(403, "Missing or invalid X-SaaS-Request header")
    origins = headers.getlist("origin")
    if origins and origins != [request.app.state.settings.public_origin]:
        raise HTTPException(403, "Invalid request origin")


def session_hash(request: Request) -> str | None:
    token = request.cookies.get(SESSION_COOKIE, "")
    return token_hash(token) if _SESSION_PATTERN.fullmatch(token) else None


def require_owner(request: Request) -> str:
    enforce_owner_request(request)
    digest = session_hash(request)
    if digest:
        with closing(request.app.state.db.connect()) as connection:
            row = connection.execute(
                "SELECT tenant_id FROM owner_sessions WHERE token_hash = ? AND expires_at > ?",
                (digest, int(time.time())),
            ).fetchone()
        if row is not None:
            return str(row["tenant_id"])
    raise HTTPException(401, "Owner session required")


def issue_session(connection: sqlite3.Connection, tenant_id: str, now: int) -> str:
    token = secrets.token_urlsafe(32)
    connection.execute("DELETE FROM owner_sessions WHERE expires_at <= ?", (now,))
    connection.execute(
        "DELETE FROM owner_sessions WHERE token_hash IN ("
        "SELECT token_hash FROM owner_sessions WHERE tenant_id = ? "
        "ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET 19)",
        (tenant_id,),
    )
    connection.execute(
        "INSERT INTO owner_sessions (token_hash, tenant_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (token_hash(token), tenant_id, now, now + SESSION_TTL),
    )
    return token


def set_session_cookie(request: Request, response: Response, token: str | None) -> None:
    secure = request.app.state.settings.public_origin.startswith("https://")
    response.set_cookie(
        SESSION_COOKIE,
        token or "",
        max_age=SESSION_TTL if token is not None else 0,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )


def require_api_key(request: Request, connection: sqlite3.Connection) -> str:
    values = request.headers.getlist("authorization")
    match = _KEY_PATTERN.fullmatch(values[0]) if len(values) == 1 else None
    if match:
        row = connection.execute(
            "SELECT tenant_id FROM api_keys WHERE token_hash = ? AND expires_at > ?",
            (token_hash(match[1]), int(time.time())),
        ).fetchone()
        if row is not None:
            return str(row["tenant_id"])
    raise HTTPException(
        401, "Valid Bearer key required", headers={"WWW-Authenticate": "Bearer"}
    )


def auth_source(request: Request) -> str:
    host = request.client.host if request.client else "unknown"
    try:
        source = ipaddress.ip_address(host)
    except ValueError:
        return "unknown"
    if isinstance(source, ipaddress.IPv6Address):
        if source.ipv4_mapped:
            return str(source.ipv4_mapped)
        return str(ipaddress.ip_network((source, 64), strict=False))
    return str(source)


def consume_request_limits(
    connection: sqlite3.Connection,
    limits: tuple[tuple[str, int], ...],
    seconds: int,
    now: int,
) -> None:
    expires_at = (now // seconds + 1) * seconds
    connection.execute("DELETE FROM request_limits WHERE expires_at <= ?", (now,))
    for bucket, limit in limits:
        result = connection.execute(
            "INSERT INTO request_limits(bucket, expires_at, used) VALUES (?, ?, 1) "
            "ON CONFLICT(bucket, expires_at) DO UPDATE SET used = used + 1 WHERE used < ?",
            (bucket, expires_at, limit),
        )
        if result.rowcount != 1:
            raise HTTPException(
                429, "Too many requests", headers={"Retry-After": str(expires_at - now)}
            )


def main() -> int:
    import argparse
    import os
    import sys
    import warnings
    from getpass import GetPassWarning, getpass

    parser = argparse.ArgumentParser(description="Manage the local PostLineOs owner over SSH.")
    parser.add_argument("--db", default=os.environ.get("SAAS_DB_PATH", "data/saas.sqlite3"))
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create-owner", help="Create the first and only owner")
    create.add_argument("--name", required=True)
    create.add_argument("--email", required=True)
    commands.add_parser("reset-password", help="Reset the owner password and revoke sessions and API keys")
    commands.add_parser("seed-owner", help="Seed the first managed owner from installer input")
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == "seed-owner":
        try:
            if sys.stdin.isatty():
                raise ValueError
            credentials = re.fullmatch(
                rb"Email: (owner@postline\.invalid)\nPassword: ([A-Za-z0-9_-]{43})\n",
                sys.stdin.buffer.read(128),
            )
            if credentials is None:
                raise ValueError
            email, password = (field.decode("ascii") for field in credentials.groups())
            db = Database(args.db)
            db.initialize()
            return 0 if _seed_local_owner(db, email, password) else 3
        except (OSError, ValueError, sqlite3.Error, RuntimeError, KeyboardInterrupt):
            parser.exit(1, "Could not seed the managed dashboard owner.\n")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            password = getpass("Owner password: ")
            if password != getpass("Confirm password: "):
                parser.exit(1, "Passwords did not match.\n")
        db = Database(args.db)
        db.initialize()
        if args.command == "create-owner":
            create_local_owner(db, args.name, args.email, password)
            print("Owner created. Sign in with the configured email and password.")
        else:
            reset_local_owner_password(db, password)
            print("Password reset. Existing sessions and API keys have been revoked.")
    except (GetPassWarning, EOFError, KeyboardInterrupt):
        parser.exit(1, "Owner setup requires an interactive terminal for hidden password input.\n")
    except ValueError as error:
        parser.exit(1, f"{error}\n")
    except (OSError, sqlite3.Error, RuntimeError):
        parser.exit(1, "Could not update the local database; check its path and permissions.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
