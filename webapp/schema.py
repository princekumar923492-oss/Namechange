"""Shared SQLite schema and idempotent migrations for XNF CRAFTS.

The web process and every worker process call :func:`ensure_schema`.  The
migration is safe to run concurrently from multiple processes and never
resets active jobs that already belong to the queue (only rows created by
pre-queue versions are closed once, on upgrade).
"""

from __future__ import annotations

import sqlite3
import time

SCHEMA_VERSION = 2
MIGRATION_LEGACY = "legacy_queue_v1"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL COLLATE NOCASE UNIQUE,
    email         TEXT COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user'
                  CHECK (role IN ('user', 'admin')),
    status        TEXT NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending', 'approved', 'rejected', 'banned')),
    status_reason TEXT,
    created_at    TEXT NOT NULL,
    last_login    TEXT,
    like_access   INTEGER NOT NULL DEFAULT 0,
    id_limit      INTEGER
);

CREATE TABLE IF NOT EXISTS submissions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    map_code    TEXT NOT NULL,
    code_type   TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'approved', 'running',
                                  'completed', 'rejected', 'cancelled')),
    user_note   TEXT,
    admin_note  TEXT,
    handled_by  INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS activity_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id   INTEGER,
    actor_name TEXT,
    action     TEXT NOT NULL,
    detail     TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bot_accounts (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    uid            TEXT NOT NULL,
    password       TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'idle'
                   CHECK (status IN ('idle', 'online', 'offline', 'banned')),
    fail_streak    INTEGER NOT NULL DEFAULT 0,
    matches_joined INTEGER NOT NULL DEFAULT 0,
    last_error     TEXT,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    UNIQUE(user_id, uid)
);

CREATE TABLE IF NOT EXISTS match_runs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    map_code         TEXT NOT NULL,
    code_type        TEXT NOT NULL,
    match_time       REAL NOT NULL,
    delay            REAL NOT NULL,
    rounds           INTEGER NOT NULL,
    concurrency      INTEGER NOT NULL,
    status           TEXT NOT NULL DEFAULT 'queued',
    total_bots       INTEGER NOT NULL DEFAULT 0,
    joined           INTEGER NOT NULL DEFAULT 0,
    started_at       TEXT NOT NULL,
    stopped_at       TEXT,
    job_id           TEXT,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    worker_id        TEXT,
    lease_expires_at REAL,
    heartbeat_at     REAL,
    attempts         INTEGER NOT NULL DEFAULT 0,
    max_attempts     INTEGER NOT NULL DEFAULT 3,
    enqueued_at      REAL,
    available_at     REAL,
    started_epoch    REAL,
    finished_epoch   REAL,
    error            TEXT,
    idempotency_key  TEXT,
    queue_backend    TEXT,
    likes_sent       INTEGER NOT NULL DEFAULT 0,
    queued_at        TEXT,
    points           INTEGER NOT NULL DEFAULT 0,
    points_target    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS bot_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    job_id     TEXT,
    level      TEXT NOT NULL DEFAULT 'info',
    message    TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS banned_ids (
    uid        TEXT PRIMARY KEY,
    user_id    INTEGER,
    reason     TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS job_payloads (
    job_id     TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL,
    payload    BLOB NOT NULL,
    sha256     TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS job_tasks (
    job_id     TEXT NOT NULL,
    user_id    INTEGER NOT NULL,
    account_id INTEGER NOT NULL,
    uid        TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'pending',
    attempts   INTEGER NOT NULL DEFAULT 0,
    joined     INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (job_id, account_id)
);

CREATE TABLE IF NOT EXISTS workers (
    worker_id      TEXT PRIMARY KEY,
    hostname       TEXT,
    pid            INTEGER,
    started_at     REAL NOT NULL,
    last_heartbeat REAL NOT NULL,
    status         TEXT NOT NULL DEFAULT 'online',
    capacity       INTEGER NOT NULL DEFAULT 1,
    active_jobs    INTEGER NOT NULL DEFAULT 0,
    jobs_processed INTEGER NOT NULL DEFAULT 0,
    jobs_failed    INTEGER NOT NULL DEFAULT 0,
    queue_backend  TEXT,
    version        TEXT,
    metadata       TEXT
);

CREATE TABLE IF NOT EXISTS job_failures (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id     TEXT NOT NULL,
    user_id    INTEGER,
    attempt    INTEGER NOT NULL DEFAULT 0,
    error      TEXT,
    traceback  TEXT,
    retryable  INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    resolved   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS circuit_state (
    name         TEXT PRIMARY KEY,
    state        TEXT NOT NULL,
    failures     INTEGER NOT NULL DEFAULT 0,
    opened_until REAL,
    updated_at   REAL
);

CREATE TABLE IF NOT EXISTS schema_migrations (
    name       TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

-- ── Plans, payments and the shared ID pool ──────────────────────────
CREATE TABLE IF NOT EXISTS orders (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    plan        TEXT NOT NULL,
    amount      REAL NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending',
    created_at  TEXT NOT NULL,
    expires_at  REAL,
    paid_at     TEXT,
    utr         TEXT,
    sender_name TEXT,
    paid_via    TEXT
);

CREATE TABLE IF NOT EXISTS order_sessions (
    gateway_order_id   TEXT PRIMARY KEY,
    order_id           INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    qr_url             TEXT,
    checkout_url       TEXT,
    upi_intent         TEXT,
    payable_amount     TEXT,
    gateway_expires_at TEXT,
    status             TEXT NOT NULL DEFAULT 'active',
    created_at         TEXT NOT NULL,
    created_epoch      REAL,
    qr_local           TEXT
);

CREATE TABLE IF NOT EXISTS entitlements (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    order_id        INTEGER,
    plan            TEXT NOT NULL,
    has_like        INTEGER NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'active',
    target_points   INTEGER NOT NULL DEFAULT 60000,
    baseline_joined INTEGER NOT NULL DEFAULT 0,
    carry_points    INTEGER NOT NULL DEFAULT 0,
    started_at      TEXT NOT NULL,
    completed_at    TEXT,
    ends_at         TEXT,
    tutorial_ack    INTEGER NOT NULL DEFAULT 0,
    tutorial_ack_at TEXT,
    rotation_enabled  INTEGER NOT NULL DEFAULT 0,
    rotation_group    INTEGER NOT NULL DEFAULT 0,
    rotation_started_at TEXT,
    current_map       TEXT
);

CREATE TABLE IF NOT EXISTS id_pool (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    uid              TEXT NOT NULL UNIQUE,
    password         TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'available',
    assigned_user_id INTEGER,
    assigned_at      TEXT,
    checked_at       TEXT,
    check_error      TEXT,
    created_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backups (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL DEFAULT 'manual',
    filename   TEXT,
    size       INTEGER NOT NULL DEFAULT 0,
    status     TEXT NOT NULL DEFAULT 'sent',
    detail     TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tickets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject     TEXT,
    utr         TEXT,
    order_id    INTEGER,
    message     TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open',
    admin_reply TEXT,
    handled_by  INTEGER,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

-- Cleanup job-owned tables when a user row is removed directly (including
-- admin "delete account" and raw SQL cleanup in tests).  Keeping this in the
-- schema guarantees a deleted user leaves zero records behind.
CREATE TRIGGER IF NOT EXISTS trg_users_delete_jobs AFTER DELETE ON users
BEGIN
    DELETE FROM job_payloads WHERE user_id = OLD.id;
    DELETE FROM job_tasks WHERE user_id = OLD.id;
    DELETE FROM job_failures WHERE user_id = OLD.id;
    DELETE FROM banned_ids WHERE user_id = OLD.id;
END;

-- Same guarantee for billing rows and pool assignments.
CREATE TRIGGER IF NOT EXISTS trg_users_delete_billing AFTER DELETE ON users
BEGIN
    DELETE FROM order_sessions WHERE order_id IN
        (SELECT id FROM orders WHERE user_id = OLD.id);
    DELETE FROM orders WHERE user_id = OLD.id;
    DELETE FROM entitlements WHERE user_id = OLD.id;
    UPDATE id_pool SET status = 'available', assigned_user_id = NULL,
        assigned_at = NULL WHERE assigned_user_id = OLD.id;
END;
"""

# Extra columns added to existing tables by migration.
_MATCH_RUN_COLUMNS = (
    ("job_id", "TEXT"),
    ("cancel_requested", "INTEGER NOT NULL DEFAULT 0"),
    ("worker_id", "TEXT"),
    ("lease_expires_at", "REAL"),
    ("heartbeat_at", "REAL"),
    ("attempts", "INTEGER NOT NULL DEFAULT 0"),
    ("max_attempts", "INTEGER NOT NULL DEFAULT 3"),
    ("enqueued_at", "REAL"),
    ("available_at", "REAL"),
    ("started_epoch", "REAL"),
    ("finished_epoch", "REAL"),
    ("error", "TEXT"),
    ("idempotency_key", "TEXT"),
    ("queue_backend", "TEXT"),
    ("likes_sent", "INTEGER NOT NULL DEFAULT 0"),
    ("queued_at", "TEXT"),
    ("points", "INTEGER NOT NULL DEFAULT 0"),
    ("points_target", "INTEGER NOT NULL DEFAULT 0"),
)

_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_submissions_user ON submissions(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_submissions_status ON submissions(status)",
    "CREATE INDEX IF NOT EXISTS idx_activity_created ON activity_log(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_activity_actor ON activity_log(actor_id)",
    "CREATE INDEX IF NOT EXISTS idx_bot_accounts_user ON bot_accounts(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_bot_accounts_user_status ON bot_accounts(user_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_match_runs_user ON match_runs(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_match_runs_user_id ON match_runs(user_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_match_runs_job_id ON match_runs(job_id)",
    "CREATE INDEX IF NOT EXISTS idx_match_runs_queue ON match_runs(status, available_at, enqueued_at)",
    "CREATE INDEX IF NOT EXISTS idx_match_runs_lease ON match_runs(status, lease_expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_match_runs_worker ON match_runs(worker_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_bot_logs_user ON bot_logs(user_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_banned_ids_user ON banned_ids(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_job_payloads_user ON job_payloads(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_job_tasks_user ON job_tasks(user_id, job_id)",
    "CREATE INDEX IF NOT EXISTS idx_job_failures_job ON job_failures(job_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_job_failures_user ON job_failures(user_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_workers_heartbeat ON workers(last_heartbeat)",
    "CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status)",
    "CREATE INDEX IF NOT EXISTS idx_order_sessions_order ON order_sessions(order_id)",
    "CREATE INDEX IF NOT EXISTS idx_entitlements_user ON entitlements(user_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_entitlements_order ON entitlements(order_id)",
    "CREATE INDEX IF NOT EXISTS idx_id_pool_status ON id_pool(status)",
    "CREATE INDEX IF NOT EXISTS idx_id_pool_user ON id_pool(assigned_user_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_tickets_user ON tickets(user_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_tickets_status ON tickets(status, id)",
)


def _columns(db: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in db.execute(f"PRAGMA table_info({table})").fetchall()}


def _add_column(db: sqlite3.Connection, table: str, name: str, ddl: str) -> None:
    if name in _columns(db, table):
        return
    for attempt in range(6):
        try:
            db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
            return
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if "duplicate column" in msg:
                return
            if ("locked" in msg or "busy" in msg) and attempt < 5:
                time.sleep(0.1 * (attempt + 1))
                continue
            raise


def _begin_immediate(db: sqlite3.Connection, attempts: int = 12) -> None:
    for attempt in range(attempts):
        try:
            db.execute("BEGIN IMMEDIATE")
            return
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if ("locked" in msg or "busy" in msg) and attempt < attempts - 1:
                time.sleep(0.05 * (attempt + 1))
                continue
            raise


def ensure_schema(db: sqlite3.Connection, stamp: str | None = None) -> None:
    """Create/upgrade all tables.  Never resets an active queued job."""
    stamp = stamp or time.strftime("%Y-%m-%d %H:%M:%S")
    # executescript commits any implicit transaction and takes the write lock.
    for attempt in range(10):
        try:
            db.executescript(SCHEMA)
            break
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if ("locked" in msg or "busy" in msg) and attempt < 9:
                time.sleep(0.1 * (attempt + 1))
                continue
            raise
    # Column migrations on pre-existing tables.
    for name, ddl in _MATCH_RUN_COLUMNS:
        _add_column(db, "match_runs", name, ddl)
    _add_column(db, "bot_logs", "job_id", "TEXT")
    _add_column(db, "entitlements", "tutorial_ack", "INTEGER NOT NULL DEFAULT 0")
    _add_column(db, "entitlements", "tutorial_ack_at", "TEXT")
    _add_column(db, "entitlements", "rotation_enabled", "INTEGER NOT NULL DEFAULT 0")
    _add_column(db, "entitlements", "rotation_group", "INTEGER NOT NULL DEFAULT 0")
    _add_column(db, "entitlements", "rotation_started_at", "TEXT")
    _add_column(db, "entitlements", "current_map", "TEXT")
    _add_column(db, "order_sessions", "qr_local", "TEXT")
    if "like_access" not in _columns(db, "users"):
        _add_column(db, "users", "like_access", "INTEGER NOT NULL DEFAULT 0")
    if "id_limit" not in _columns(db, "users"):
        _add_column(db, "users", "id_limit", "INTEGER")
    db.commit()

    # One-time legacy cleanup.  Rows without a job_id were created by the old
    # in-process runner and cannot be resumed.  Genuine queued jobs already
    # carry a job_id and are left untouched.
    _begin_immediate(db)
    try:
        done = db.execute(
            "SELECT 1 FROM schema_migrations WHERE name = ?",
            (MIGRATION_LEGACY,)).fetchone()
        if not done:
            db.execute(
                "UPDATE match_runs SET job_id = 'legacy-' || id"
                " WHERE job_id IS NULL OR job_id = ''")
            db.execute(
                "UPDATE match_runs SET status = 'stopped',"
                " stopped_at = COALESCE(stopped_at, ?),"
                " finished_epoch = COALESCE(finished_epoch, CAST(strftime('%s','now') AS REAL)),"
                " error = COALESCE(error, 'Legacy in-process run closed on queue upgrade')"
                " WHERE status IN ('starting', 'running', 'stopping', 'queued')"
                "   AND worker_id IS NULL AND (enqueued_at IS NULL OR job_id LIKE 'legacy-%')",
                (stamp,))
            db.execute(
                "UPDATE bot_accounts SET status = 'idle', updated_at = ?"
                " WHERE status = 'online'", (stamp,))
            db.execute(
                "INSERT INTO schema_migrations (name, applied_at) VALUES (?, ?)",
                (MIGRATION_LEGACY, stamp))
        db.execute(
            "INSERT OR IGNORE INTO schema_migrations (name, applied_at) VALUES (?, ?)",
            (f"schema_v{SCHEMA_VERSION}", stamp))
        db.commit()
    except Exception:
        db.rollback()
        raise

    # Indexes (including filtered unique indexes) after columns/cleanup exist.
    for stmt in _INDEXES:
        for attempt in range(6):
            try:
                db.execute(stmt)
                break
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and attempt < 5:
                    time.sleep(0.1 * (attempt + 1))
                    continue
                raise
    # One active queued/running job per user is enforced in code (members),
    # not by a unique index: admins may run several maps at once.  Drop the
    # old unique index once, keep a plain lookup index.
    for stmt in (
        "DROP INDEX IF EXISTS idx_match_runs_one_active",
        "CREATE INDEX IF NOT EXISTS idx_match_runs_active_user"
        " ON match_runs(user_id, status)",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_match_runs_idem"
        " ON match_runs(user_id, idempotency_key) WHERE idempotency_key IS NOT NULL",
    ):
        for attempt in range(6):
            try:
                db.execute(stmt)
                break
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and attempt < 5:
                    time.sleep(0.1 * (attempt + 1))
                    continue
                raise
    db.commit()
