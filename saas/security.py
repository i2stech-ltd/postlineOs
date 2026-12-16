import hashlib
import hmac
import ipaddress
import re
import secrets
import sqlite3
import time
from contextlib import closing
from threading import BoundedSemaphore

from fastapi import HTTPException, Request, Response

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
