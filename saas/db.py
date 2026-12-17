import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
    email_verification_code TEXT,
    email_verification_sent_at INTEGER,
    email_verified_at INTEGER,
    reset_token TEXT,
    reset_token_expires INTEGER
);
CREATE TABLE IF NOT EXISTS owner_credentials (
    tenant_id TEXT PRIMARY KEY NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    salt BLOB NOT NULL,
    password_hash BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS owner_sessions (
    token_hash TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS owner_sessions_expires ON owner_sessions(expires_at);
CREATE INDEX IF NOT EXISTS owner_sessions_tenant ON owner_sessions(tenant_id, created_at);
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS api_keys_tenant ON api_keys(tenant_id);
CREATE TABLE IF NOT EXISTS sending_domains (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    token TEXT NOT NULL,
    verified_at INTEGER,
    PRIMARY KEY (tenant_id, domain)
);
CREATE TABLE IF NOT EXISTS suppressions (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email TEXT NOT NULL COLLATE NOCASE,
    PRIMARY KEY (tenant_id, email)
);
CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    subject TEXT NOT NULL,
    text TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN (
        'sandboxed', 'queued', 'processing', 'submitted', 'failed', 'unknown', 'blocked'
    )),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS messages_tenant_created ON messages(tenant_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS messages_queued ON messages(created_at, id) WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS messages_processing ON messages(updated_at) WHERE status = 'processing';
CREATE INDEX IF NOT EXISTS messages_live_created ON messages(created_at) WHERE status != 'sandboxed';
CREATE TABLE IF NOT EXISTS message_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    body_hash TEXT NOT NULL,
    message_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key),
    FOREIGN KEY (tenant_id, message_id) REFERENCES messages(tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS monthly_usage (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    month TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('sandbox', 'live')),
    used INTEGER NOT NULL CHECK (used >= 0),
    PRIMARY KEY (tenant_id, month, mode)
);
CREATE TABLE IF NOT EXISTS request_limits (
    bucket TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL,
    PRIMARY KEY (bucket, expires_at)
);
CREATE INDEX IF NOT EXISTS request_limits_expires ON request_limits(expires_at);
CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    detail TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_logs_tenant_created ON audit_logs(tenant_id, created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS webhooks (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    secret TEXT NOT NULL,
    events TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS webhooks_tenant ON webhooks(tenant_id, created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id TEXT PRIMARY KEY NOT NULL,
    webhook_id TEXT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    status_code INTEGER,
    ok INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS webhook_deliveries_tenant ON webhook_deliveries(tenant_id, created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    message_id TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN (
        'delivered', 'bounced', 'complained', 'opened', 'clicked', 'suppressed'
    )),
    stream TEXT NOT NULL DEFAULT 'transactional' CHECK (stream IN ('transactional', 'marketing')),
    actor TEXT NOT NULL CHECK (actor IN ('human', 'machine')),
    user_agent TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    FOREIGN KEY (tenant_id, message_id) REFERENCES messages(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS events_tenant_type ON events(tenant_id, type, actor, created_at DESC);
CREATE TABLE IF NOT EXISTS ai_runs (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor TEXT NOT NULL,
    task TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    fallback INTEGER NOT NULL DEFAULT 0,
    input TEXT NOT NULL,
    output TEXT NOT NULL,
    approved INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ai_runs_tenant ON ai_runs(tenant_id, created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS templates (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('transactional', 'marketing')),
    status TEXT NOT NULL CHECK (status IN ('draft', 'published')),
    subject TEXT NOT NULL DEFAULT '',
    preview_text TEXT NOT NULL DEFAULT '',
    html TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL DEFAULT '',
    variables TEXT NOT NULL DEFAULT '[]',
    published_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS templates_tenant ON templates(tenant_id, updated_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS workflows (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    action TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    schedule_seconds INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_at INTEGER,
    last_run_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS workflows_tenant ON workflows(tenant_id, updated_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS workflows_due ON workflows(enabled, next_run_at);
CREATE TABLE IF NOT EXISTS workflow_runs (
    id TEXT PRIMARY KEY NOT NULL,
    workflow_id TEXT NOT NULL REFERENCES workflows(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    result TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS workflow_runs_tenant ON workflow_runs(tenant_id, created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS contacts (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email TEXT NOT NULL COLLATE NOCASE,
    name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'subscribed' CHECK (status IN ('subscribed','unsubscribed','bounced','complained')),
    attributes TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (tenant_id, email)
);
CREATE INDEX IF NOT EXISTS contacts_tenant_updated ON contacts(tenant_id, updated_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS audiences (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS audiences_tenant_updated ON audiences(tenant_id, updated_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS audience_members (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    audience_id TEXT NOT NULL REFERENCES audiences(id) ON DELETE CASCADE,
    contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (audience_id, contact_id)
);
CREATE INDEX IF NOT EXISTS audience_members_tenant ON audience_members(tenant_id, audience_id);
CREATE TABLE IF NOT EXISTS campaigns (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    subject TEXT NOT NULL,
    from_email TEXT NOT NULL,
    reply_to TEXT NOT NULL DEFAULT '',
    text_body TEXT NOT NULL DEFAULT '',
    html_body TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','scheduled','sending','sent','paused','cancelled','failed')),
    audience_id TEXT REFERENCES audiences(id) ON DELETE SET NULL,
    template_id TEXT REFERENCES templates(id) ON DELETE SET NULL,
    scheduled_at INTEGER,
    started_at INTEGER,
    completed_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS campaigns_tenant_updated ON campaigns(tenant_id, updated_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS campaign_messages (
    id TEXT PRIMARY KEY NOT NULL,
    campaign_id TEXT NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    contact_id TEXT REFERENCES contacts(id) ON DELETE SET NULL,
    message_id TEXT REFERENCES messages(id) ON DELETE SET NULL,
    recipient TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','queued','sandboxed','submitted','failed','skipped')),
    error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (campaign_id, recipient)
);
CREATE INDEX IF NOT EXISTS campaign_messages_campaign ON campaign_messages(campaign_id, created_at DESC, id DESC);
"""

# Additive column migrations for databases created before a column existed.
# CREATE TABLE IF NOT EXISTS does not alter existing tables, so apply these
# defensively on every initialize(). Names are hardcoded (no injection risk).
_MIGRATIONS: tuple[tuple[str, str, str], ...] = (
    ("tenants", "email_verification_code", "TEXT"),
    ("tenants", "email_verification_sent_at", "INTEGER"),
    ("tenants", "email_verified_at", "INTEGER"),
    ("tenants", "reset_token", "TEXT"),
    ("tenants", "reset_token_expires", "INTEGER"),
)


def subscription_state(connection: sqlite3.Connection, tenant_id: str, now: int) -> str:
    try:
        row = connection.execute(
            "SELECT status, current_period_end FROM billing_subscriptions WHERE tenant_id = ?",
            (tenant_id,),
        ).fetchone()
    except sqlite3.OperationalError as error:
        if str(error) != "no such table: billing_subscriptions":
            raise
        return "inactive"
    if row is None:
        return "inactive"
    if row["status"] == "active" and (
        not isinstance(row["current_period_end"], int)
        or row["current_period_end"] <= now
    ):
        return "expired"
    return str(row["status"])


def has_verified_domain(
    connection: sqlite3.Connection, tenant_id: str, domain: str
) -> bool:
    return (
        connection.execute(
            "SELECT 1 FROM sending_domains WHERE tenant_id = ? AND domain = ? AND verified_at IS NOT NULL",
            (tenant_id, domain),
        ).fetchone()
        is not None
    )


def is_suppressed(
    connection: sqlite3.Connection, tenant_id: str, recipient: str
) -> bool:
    return (
        connection.execute(
            "SELECT 1 FROM suppressions WHERE tenant_id = ? AND email = ?",
            (tenant_id, recipient),
        ).fetchone()
        is not None
    )


def record_audit(
    connection: sqlite3.Connection,
    tenant_id: str,
    actor: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    detail: dict | None = None,
    now: int | None = None,
) -> str:
    import json
    from time import time
    from uuid import uuid4

    event_id = str(uuid4())
    connection.execute(
        "INSERT INTO audit_logs (id, tenant_id, actor, action, resource_type, resource_id, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            event_id,
            tenant_id,
            actor,
            action,
            resource_type,
            resource_id,
            json.dumps(detail or {}, separators=(',', ':'), ensure_ascii=False),
            int(time()) if now is None else now,
        ),
    )
    return event_id


class Database:
    def __init__(self, path: str | Path) -> None:
        if not str(path) or str(path) == ":memory:":
            raise ValueError("A persistent SQLite file is required")
        self.path = Path(path)

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as connection:
            if connection.execute("PRAGMA journal_mode = WAL").fetchone()[0] != "wal":
                raise RuntimeError("Could not enable SQLite WAL")
            connection.executescript(f"BEGIN IMMEDIATE;\n{_SCHEMA}\nCOMMIT;")
            # Bring pre-existing databases up to date with additive columns.
            for table, column, definition in _MIGRATIONS:
                existing = {
                    row[1] for row in connection.execute(f"PRAGMA table_info({table})")
                }
                if column not in existing:
                    connection.execute(
                        f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
                    )
            connection.commit()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with closing(self.connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
