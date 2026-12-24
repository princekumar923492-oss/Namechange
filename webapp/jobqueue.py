"""Durable, isolated job queue for XNF CRAFTS.

Design
------
* SQLite (``match_runs`` + ``job_payloads`` + ``job_tasks`` + ``workers`` +
  ``job_failures``) is the single source of truth.  Every job has a unique
  ``job_id`` (UUID4) **and** an owner ``user_id``; every read/write/cancel is
  scoped by both.  One active job per user is enforced by a filtered unique
  index, so a new job can never overwrite a running job.
* Redis (optional, ``XNF_REDIS_URL``) is the low-latency ready/active queue:
  ``<prefix>:queued`` (sorted set by availability time), ``<prefix>:active``
  (sorted set by lease deadline) and ``<prefix>:cancel`` (pub/sub).  If Redis is
  down, a circuit breaker skips it and the DB queue keeps working; when it
  comes back, workers resync queued jobs into Redis.
* Claims are fenced by ``(worker_id, attempts)``.  Expired leases are recovered
  by :func:`recover_orphaned_jobs` and retried with bounded exponential backoff
  until ``max_attempts``, after which the job is marked failed and recorded in
  ``job_failures``.
* Backpressure: a global active-job cap (queued + starting + running +
  stopping) rejects new work with :class:`QueueFull`; one active/queued job per
  user is also enforced.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import sqlite3
import threading
import time
import traceback as _traceback
import uuid
import zlib
from pathlib import Path
from typing import Any

from resilience import (CircuitBreaker, LOGIN_CIRCUIT, PROXY_SOURCE_CIRCUIT,
                        env_float, env_int, log_event)
import schema as schema_mod

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("XNF_DB_PATH") or (BASE_DIR / "instance" / "xnfcrafts.db"))

# Tunables (tests may monkeypatch module attributes).
MAX_QUEUED_JOBS = env_int("XNF_MAX_QUEUED_JOBS", 10000, 1, 2000000)
MAX_ACCOUNTS_PER_JOB = env_int("XNF_MAX_ACCOUNTS_PER_JOB", 200000, 1, 2000000)
WORKER_LEASE_SECONDS = env_float("XNF_WORKER_LEASE_SECONDS", 60.0, 5.0, 3600.0)
HEARTBEAT_INTERVAL = env_float("XNF_WORKER_HEARTBEAT_INTERVAL", 10.0, 1.0, 600.0)
CANCEL_POLL_INTERVAL = env_float("XNF_CANCEL_POLL_INTERVAL", 0.5, 0.1, 10.0)
REAPER_INTERVAL = env_float("XNF_REAPER_INTERVAL", 15.0, 1.0, 600.0)
POLL_INTERVAL = env_float("XNF_WORKER_POLL_INTERVAL", 0.25, 0.02, 5.0)
MAX_ATTEMPTS_DEFAULT = env_int("XNF_JOB_MAX_ATTEMPTS", 3, 1, 10)
RETRY_BASE = env_float("XNF_JOB_RETRY_BASE", 5.0, 0.05, 300.0)
RETRY_MAX = env_float("XNF_JOB_RETRY_MAX", 120.0, 0.1, 3600.0)
WORKER_VERSION = "2.0"

ACTIVE_STATUSES = ("queued", "starting", "running", "stopping")
RUNNING_STATUSES = ("starting", "running", "stopping")
TERMINAL_STATUSES = ("completed", "failed", "stopped", "cancelled")


class QueueError(Exception):
    pass


class QueueFull(QueueError):
    """Backpressure: global active-job capacity reached."""


class UserJobActive(QueueError):
    """This user already has a queued/running job."""


class PayloadError(QueueError):
    """The persisted account snapshot is missing/corrupt."""


# ── Redis adapter ────────────────────────────────────────────────────────

class RedisQueue:
    """Best-effort Redis queue/signal layer.  Never required for correctness."""

    def __init__(self, url: str | None = None, prefix: str | None = None):
        self.url = (url if url is not None
                    else os.environ.get("XNF_REDIS_URL", "")).strip()
        self.prefix = (prefix if prefix is not None
                       else os.environ.get("XNF_QUEUE_PREFIX", "xnf:q")).strip() or "xnf:q"
        self.breaker = CircuitBreaker("redis_queue", failure_threshold=3,
                                      base_timeout=5.0, max_timeout=60.0)
        self._lock = threading.Lock()
        self._client = None
        self._connected = False
        self._last_error = "not configured" if not self.url else ""
        self._last_ok = 0.0
        self._redis_mod = None
        self._import_error = ""
        if self.url:
            try:
                import redis as _redis  # type: ignore
                self._redis_mod = _redis
            except Exception as exc:  # pragma: no cover - optional dependency
                self._import_error = str(exc)
                self._last_error = "redis package is not installed"

    # Keys
    @property
    def k_queued(self) -> str:
        return f"{self.prefix}:queued"

    @property
    def k_active(self) -> str:
        return f"{self.prefix}:active"

    @property
    def k_channel(self) -> str:
        return f"{self.prefix}:cancel"

    def k_worker(self, worker_id: str) -> str:
        return f"{self.prefix}:worker:{worker_id}"

    # Connection / circuit breaker
    def _connect_locked(self):
        if not self.url or self._redis_mod is None:
            return None
        retry = self.breaker.retry_after()
        if retry > 0:
            return None
        client = None
        try:
            client = self._redis_mod.Redis.from_url(
                self.url, socket_timeout=0.6, socket_connect_timeout=0.6,
                decode_responses=True, health_check_interval=30)
            client.ping()
            self._client = client
            self._connected = True
            self._last_error = ""
            self._last_ok = time.time()
            self.breaker.record_success()
            log_event("redis.connected", prefix=self.prefix)
            return client
        except Exception as exc:
            self._client = None
            self._connected = False
            self._last_error = str(exc)[:240]
            self.breaker.record_failure(self._last_error)
            try:
                if client is not None:
                    client.close()
            except Exception:
                pass
            return None

    def client(self):
        with self._lock:
            if self._client is not None and self._connected:
                return self._client
            if not self.url or self._redis_mod is None:
                return None
            return self._connect_locked()

    def _fail(self, exc: Exception) -> None:
        with self._lock:
            self._connected = False
            try:
                if self._client is not None:
                    self._client.close()
            except Exception:
                pass
            self._client = None
            self._last_error = str(exc)[:240]
            self.breaker.record_failure(self._last_error)

    def _call(self, method: str, *args, **kwargs):
        client = self.client()
        if client is None:
            return None
        try:
            return getattr(client, method)(*args, **kwargs)
        except Exception as exc:
            self._fail(exc)
            return None

    def inject_client(self, client) -> None:
        """Test hook: use an existing Redis-compatible client."""
        with self._lock:
            self._client = client
            self._connected = client is not None
            self._last_error = "" if client is not None else "not configured"
            self.breaker.reset()

    def available(self) -> bool:
        return self.client() is not None

    def backend_name(self) -> str:
        return "redis" if self.available() else "sqlite"

    def cached_backend(self) -> str:
        """Backend name without any network I/O (safe inside a DB txn)."""
        return "redis" if self._connected else "sqlite"

    def enqueue(self, job_id: str, available_at: float) -> bool:
        if not self.url and self._client is None:
            return False
        result = self._call("zadd", self.k_queued, {str(job_id): float(available_at)})
        return result is not None

    def remove_queued(self, job_id: str) -> None:
        if not self.url and self._client is None:
            return
        self._call("zrem", self.k_queued, str(job_id))

    def mark_active(self, job_id: str, lease_deadline: float) -> None:
        if not self.url and self._client is None:
            return
        client = self.client()
        if client is None:
            return
        try:
            pipe = client.pipeline()
            pipe.zrem(self.k_queued, str(job_id))
            pipe.zadd(self.k_active, {str(job_id): float(lease_deadline)})
            pipe.execute()
        except Exception as exc:
            self._fail(exc)

    def remove_active(self, job_id: str) -> None:
        if not self.url and self._client is None:
            return
        self._call("zrem", self.k_active, str(job_id))

    def publish_cancel(self, job_id: str) -> None:
        if not self.url and self._client is None:
            return
        self._call("publish", self.k_channel, str(job_id))

    def queued_candidates(self, now: float, limit: int = 25) -> list[str]:
        if not self.url and self._client is None:
            return []
        client = self.client()
        if client is None:
            return []
        try:
            rows = client.zrangebyscore(self.k_queued, "-inf", float(now),
                                        start=0, num=int(limit))
            return [str(x) for x in (rows or [])]
        except Exception as exc:
            self._fail(exc)
            return []

    def resync_queued(self, rows: list[tuple[str, float]]) -> int:
        if not rows:
            return 0
        if not self.url and self._client is None:
            return 0
        mapping = {str(job_id): float(score) for job_id, score in rows}
        result = self._call("zadd", self.k_queued, mapping)
        return len(rows) if result is not None else 0

    def worker_seen(self, worker_id: str, info: dict, ttl: float) -> None:
        if not self.url and self._client is None:
            return
        self._call("set", self.k_worker(worker_id), json.dumps(info, default=str),
                   ex=max(2, int(ttl)))

    def worker_gone(self, worker_id: str) -> None:
        if not self.url and self._client is None:
            return
        self._call("delete", self.k_worker(worker_id))

    def snapshot(self) -> dict:
        snap = {
            "configured": bool(self.url),
            "package": self._redis_mod is not None,
            "connected": bool(self._connected),
            "backend": self.backend_name(),
            "prefix": self.prefix,
            "last_error": self._last_error,
            "last_ok": self._last_ok,
            "circuit": self.breaker.snapshot(),
            "queued": None,
            "active": None,
            "workers": None,
        }
        if self._connected:
            try:
                client = self._client
                pipe = client.pipeline()
                pipe.zcard(self.k_queued)
                pipe.zcard(self.k_active)
                pipe.keys(f"{self.prefix}:worker:*")
                vals = pipe.execute()
                snap["queued"] = int(vals[0] or 0)
                snap["active"] = int(vals[1] or 0)
                snap["workers"] = len(vals[2] or [])
            except Exception as exc:
                self._fail(exc)
                snap["last_error"] = self._last_error
        return snap


_REDIS = RedisQueue()
_WAKE_CALLBACK = None
_WAKE_LOCK = threading.Lock()


def get_redis() -> RedisQueue:
    return _REDIS


def set_wake_callback(callback) -> None:
    global _WAKE_CALLBACK
    _WAKE_CALLBACK = callback


def wake_workers() -> None:
    cb = _WAKE_CALLBACK
    if cb is not None:
        try:
            cb()
        except Exception:
            pass


def notify_enqueued(job_id: str, available_at: float | None = None) -> str:
    """Push a job into the Redis ready set (if configured) and wake a local worker."""
    score = float(available_at if available_at is not None else time.time())
    backend = "sqlite"
    if _REDIS.enqueue(job_id, score):
        backend = "redis"
    wake_workers()
    return backend


def resync_redis_queue(conn: sqlite3.Connection | None = None) -> int:
    """Rebuild the Redis ready set from queued DB rows (called on worker start).

    SQLite stays authoritative, so this only repairs a lost/expired Redis set
    after a Redis restart or outage.
    """
    if not _REDIS.url and _REDIS._client is None:
        return 0
    own = conn is None
    conn = conn or connect()
    try:
        rows = conn.execute(
            "SELECT job_id, COALESCE(available_at, enqueued_at, 0) AS score"
            " FROM match_runs WHERE status = 'queued' AND job_id IS NOT NULL"
            " AND job_id NOT LIKE 'legacy-%' LIMIT 50000").fetchall()
    finally:
        if own:
            conn.close()
    synced = _REDIS.resync_queued([(r["job_id"], float(r["score"] or 0))
                                  for r in rows])
    if synced:
        log_event("queue.redis_resynced", count=synced)
    return synced


# ── DB helpers ───────────────────────────────────────────────────────────

def set_db_path(path) -> None:
    global DB_PATH
    DB_PATH = Path(path)


def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def begin_immediate(conn: sqlite3.Connection, attempts: int = 12) -> None:
    for i in range(attempts):
        try:
            conn.execute("BEGIN IMMEDIATE")
            return
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if ("locked" in msg or "busy" in msg) and i < attempts - 1:
                time.sleep(0.03 * (i + 1))
                continue
            raise


def ensure_schema(conn: sqlite3.Connection | None = None) -> None:
    own = conn is None
    conn = conn or connect()
    try:
        try:
            conn.execute("PRAGMA journal_mode = WAL")
        except sqlite3.Error:
            pass
        schema_mod.ensure_schema(conn)
    finally:
        if own:
            conn.close()


def _now_str(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts or time.time()))


def _row_dict(row) -> dict | None:
    return dict(row) if row is not None else None


# ── Payload snapshot ─────────────────────────────────────────────────────

def encode_payload(accounts: list, like_api_url: str = "") -> tuple[bytes, str]:
    """Serialise an immutable account snapshot for a queued job.

    The snapshot is compressed and hashed so later uploads/deletes/edits can
    never change what a running or recovered job executes, and corruption is
    detected before credentials are used.
    """
    items = []
    for a in accounts:
        if isinstance(a, sqlite3.Row):
            a = dict(a)
        items.append({"id": int(a["id"]), "uid": str(a["uid"]),
                      "password": str(a["password"])})
    doc = {"v": 1, "accounts": items,
           "like_api_url": (like_api_url or "").strip()}
    raw = json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    packed = zlib.compress(raw, 6)
    return packed, hashlib.sha256(packed).hexdigest()


def load_payload(job_id: str, user_id: int,
                 conn: sqlite3.Connection | None = None) -> dict:
    own = conn is None
    conn = conn or connect()
    try:
        row = conn.execute(
            "SELECT job_id, user_id, payload, sha256 FROM job_payloads"
            " WHERE job_id = ? AND user_id = ?", (job_id, user_id)).fetchone()
        if row is None:
            raise PayloadError("Job payload is missing or already cleaned up")
        packed = bytes(row["payload"])
        if hashlib.sha256(packed).hexdigest() != row["sha256"]:
            raise PayloadError("Job payload failed integrity check")
        try:
            doc = json.loads(zlib.decompress(packed).decode("utf-8"))
        except Exception as exc:
            raise PayloadError(f"Job payload cannot be decoded: {exc}") from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("accounts"), list):
            raise PayloadError("Job payload has an invalid structure")
        return doc
    finally:
        if own:
            conn.close()


def payload_exists(conn: sqlite3.Connection, job_id: str, user_id: int) -> bool:
    return conn.execute(
        "SELECT 1 FROM job_payloads WHERE job_id = ? AND user_id = ?",
        (job_id, user_id)).fetchone() is not None


# ── Job creation ─────────────────────────────────────────────────────────

def active_job_for_user(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM match_runs WHERE user_id = ? AND status IN"
        " ('queued', 'starting', 'running', 'stopping') ORDER BY id DESC LIMIT 1",
        (user_id,)).fetchone()


def create_job_in_tx(conn: sqlite3.Connection, *, user_id: int, map_code: str,
                     code_type: str, match_time: float, delay: float,
                     rounds: int, concurrency: int, accounts: list,
                     like_api_url: str = "", idempotency_key: str | None = None,
                     max_attempts: int | None = None,
                     allow_multiple: bool = False,
                     points_target: int = 0) -> tuple[dict, bool]:
    """Insert a queued job + payload inside the caller's write transaction.

    Returns ``(job_row_dict, created)``.  ``created`` is False only when an
    identical idempotency key already exists for this owner.  Raises
    :class:`UserJobActive`, :class:`QueueFull` or ``ValueError``.
    """
    if conn.in_transaction is False:
        raise RuntimeError("create_job_in_tx requires an active transaction")
    idem = (idempotency_key or "").strip()[:80] or None
    if idem:
        existing = conn.execute(
            "SELECT * FROM match_runs WHERE user_id = ? AND idempotency_key = ?",
            (user_id, idem)).fetchone()
        if existing is not None:
            return dict(existing), False
    active = active_job_for_user(conn, user_id)
    if active is not None and not allow_multiple:
        raise UserJobActive(
            "A session is already queued/running for this account. Stop it first.")
    if not accounts:
        raise ValueError("Upload your ID list first.")
    if len(accounts) > MAX_ACCOUNTS_PER_JOB:
        raise ValueError(
            f"Too many accounts for one job (max {MAX_ACCOUNTS_PER_JOB}).")
    active_total = conn.execute(
        "SELECT COUNT(*) AS n FROM match_runs WHERE status IN"
        " ('queued', 'starting', 'running', 'stopping')").fetchone()["n"]
    if int(active_total) >= MAX_QUEUED_JOBS:
        raise QueueFull(
            "The match queue is at capacity. Please try again shortly.")
    job_id = uuid.uuid4().hex
    now = time.time()
    stamp = _now_str(now)
    attempts_cap = int(max_attempts or MAX_ATTEMPTS_DEFAULT)
    attempts_cap = max(1, min(10, attempts_cap))
    packed, digest = encode_payload(accounts, like_api_url)
    backend = _REDIS.cached_backend()
    cur = conn.execute(
        "INSERT INTO match_runs (user_id, map_code, code_type, match_time,"
        " delay, rounds, concurrency, status, total_bots, joined, started_at,"
        " job_id, cancel_requested, attempts, max_attempts, enqueued_at,"
        " available_at, queue_backend, idempotency_key, queued_at, likes_sent,"
        " points_target)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?, 0, ?, ?, 0, 0, ?, ?, ?, ?, ?, ?, 0, ?)",
        (user_id, map_code, code_type, float(match_time), float(delay),
         int(rounds), int(concurrency), len(accounts), stamp, job_id,
         attempts_cap, now, now, backend, idem, stamp, max(0, int(points_target or 0))))
    run_id = cur.lastrowid
    conn.execute(
        "INSERT INTO job_payloads (job_id, user_id, payload, sha256, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (job_id, user_id, sqlite3.Binary(packed), digest, stamp))

    def _task_rows():
        for a in accounts:
            yield (job_id, user_id, int(a["id"]), str(a["uid"]), stamp)

    conn.executemany(
        "INSERT INTO job_tasks (job_id, user_id, account_id, uid, status, updated_at)"
        " VALUES (?, ?, ?, ?, 'pending', ?)", _task_rows())
    row = conn.execute("SELECT * FROM match_runs WHERE id = ?", (run_id,)).fetchone()
    return dict(row), True


def after_enqueue(job: dict) -> str:
    """Call after committing a job created via create_job_in_tx."""
    backend = notify_enqueued(job["job_id"], job.get("available_at"))
    log_event("job.enqueued", job_id=job["job_id"], user_id=job["user_id"],
              round=job.get("id"), total=job.get("total_bots"),
              backend=backend)
    return backend


def enqueue_job(**kwargs) -> tuple[dict, bool]:
    """Standalone wrapper that opens its own write transaction."""
    conn = connect()
    try:
        begin_immediate(conn)
        try:
            row, created = create_job_in_tx(conn, **kwargs)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    finally:
        conn.close()
    if created:
        after_enqueue(row)
    return row, created


# ── Queue claiming ───────────────────────────────────────────────────────

def _try_claim_specific(conn: sqlite3.Connection, worker_id: str, job_id: str,
                        now: float, lease_seconds: float, backend: str) -> dict | None:
    begin_immediate(conn)
    try:
        row = conn.execute(
            "SELECT * FROM match_runs WHERE job_id = ? AND status = 'queued'"
            " AND (available_at IS NULL OR available_at <= ?)",
            (job_id, now)).fetchone()
        if row is None:
            conn.rollback()
            return None
        attempts = int(row["attempts"] or 0) + 1
        lease = now + lease_seconds
        cur = conn.execute(
            "UPDATE match_runs SET status = 'starting', worker_id = ?,"
            " lease_expires_at = ?, heartbeat_at = ?, attempts = ?,"
            " started_epoch = COALESCE(started_epoch, ?), queue_backend = ?,"
            " error = NULL"
            " WHERE job_id = ? AND status = 'queued' AND attempts = ?",
            (worker_id, lease, now, attempts, now, backend, job_id,
             int(row["attempts"] or 0)))
        if cur.rowcount != 1:
            conn.rollback()
            return None
        claimed = conn.execute(
            "SELECT * FROM match_runs WHERE job_id = ?", (job_id,)).fetchone()
        conn.commit()
        return dict(claimed)
    except Exception:
        conn.rollback()
        raise


def _claim_db_next(conn: sqlite3.Connection, worker_id: str, now: float,
                   lease_seconds: float, backend: str) -> dict | None:
    begin_immediate(conn)
    try:
        rows = conn.execute(
            "SELECT job_id, attempts FROM match_runs"
            " WHERE status = 'queued' AND (available_at IS NULL OR available_at <= ?)"
            " ORDER BY COALESCE(available_at, enqueued_at, 0), id LIMIT 20",
            (now,)).fetchall()
        for row in rows:
            attempts = int(row["attempts"] or 0) + 1
            lease = now + lease_seconds
            cur = conn.execute(
                "UPDATE match_runs SET status = 'starting', worker_id = ?,"
                " lease_expires_at = ?, heartbeat_at = ?, attempts = ?,"
                " started_epoch = COALESCE(started_epoch, ?), queue_backend = ?,"
                " error = NULL"
                " WHERE job_id = ? AND status = 'queued' AND attempts = ?",
                (worker_id, lease, now, attempts, now, backend,
                 row["job_id"], int(row["attempts"] or 0)))
            if cur.rowcount == 1:
                claimed = conn.execute(
                    "SELECT * FROM match_runs WHERE job_id = ?",
                    (row["job_id"],)).fetchone()
                conn.commit()
                return dict(claimed)
        conn.rollback()
        return None
    except Exception:
        conn.rollback()
        raise


def claim_next_job(worker_id: str, lease_seconds: float | None = None) -> dict | None:
    """Atomically claim the oldest ready job.

    Redis candidates are tried first when connected; the DB fallback keeps the
    queue fully functional during a Redis outage and also picks up jobs whose
    Redis notification was lost.
    """
    lease = float(lease_seconds or WORKER_LEASE_SECONDS)
    conn = connect()
    try:
        now = time.time()
        redis_ok = _REDIS.available()
        backend = "redis" if redis_ok else "sqlite"
        if redis_ok:
            for job_id in _REDIS.queued_candidates(now, 25):
                job = _try_claim_specific(conn, worker_id, job_id, now, lease, backend)
                if job is not None:
                    _REDIS.mark_active(job["job_id"], job["lease_expires_at"])
                    return job
                # Stale / unavailable / already-claimed entry: drop it from the
                # Redis ready set so it does not slow down future claims.
                _REDIS._call("zrem", _REDIS.k_queued, str(job_id))
        job = _claim_db_next(conn, worker_id, now, lease, backend)
        if job is not None:
            if redis_ok:
                _REDIS.mark_active(job["job_id"], job["lease_expires_at"])
            return job
        return None
    finally:
        conn.close()


# ── Lease / cancellation ─────────────────────────────────────────────────

def heartbeat_job(job_id: str, user_id: int, worker_id: str, attempt: int,
                  lease_seconds: float | None = None) -> dict:
    """Extend a job lease.  Fenced by (worker_id, attempt)."""
    lease = float(lease_seconds or WORKER_LEASE_SECONDS)
    now = time.time()
    conn = connect()
    try:
        cur = conn.execute(
            "UPDATE match_runs SET heartbeat_at = ?, lease_expires_at = ?"
            " WHERE job_id = ? AND user_id = ? AND worker_id = ? AND attempts = ?"
            " AND status IN ('starting', 'running', 'stopping')",
            (now, now + lease, job_id, user_id, worker_id, int(attempt)))
        if cur.rowcount != 1:
            conn.rollback()
            return {"ok": False, "cancel_requested": False, "status": "lost"}
        conn.commit()
        row = conn.execute(
            "SELECT status, cancel_requested, lease_expires_at FROM match_runs"
            " WHERE job_id = ? AND user_id = ?", (job_id, user_id)).fetchone()
        if row is not None:
            _REDIS.mark_active(job_id, row["lease_expires_at"] or now + lease)
        return {"ok": row is not None,
                "cancel_requested": bool(row and row["cancel_requested"]),
                "status": row["status"] if row else "lost"}
    finally:
        conn.close()


def poll_job_state(job_id: str, user_id: int, worker_id: str,
                   attempt: int) -> dict:
    """Cheap poll of cancellation / lease ownership (no writes)."""
    conn = connect()
    try:
        row = conn.execute(
            "SELECT status, cancel_requested, worker_id, attempts, lease_expires_at"
            " FROM match_runs WHERE job_id = ? AND user_id = ?",
            (job_id, user_id)).fetchone()
        if row is None:
            return {"ok": False, "terminal": True, "missing": True,
                    "cancel_requested": True, "status": "missing"}
        terminal = row["status"] in TERMINAL_STATUSES
        owned = (row["worker_id"] == worker_id
                 and int(row["attempts"] or 0) == int(attempt))
        return {
            "ok": bool(owned and not terminal),
            "terminal": bool(terminal),
            "missing": False,
            "owned": bool(owned),
            "cancel_requested": bool(row["cancel_requested"]) or row["status"] == "stopping",
            "status": row["status"],
        }
    finally:
        conn.close()


def request_cancel(job_id: str, user_id: int) -> dict:
    """Cancel a job only when both ``job_id`` AND ``user_id`` match.

    A queued job becomes terminal immediately; a running job gets
    ``cancel_requested=1`` + ``status='stopping'`` and its worker stops the
    runner on the next cancel poll (<= CANCEL_POLL_INTERVAL).
    """
    now = time.time()
    stamp = _now_str(now)
    conn = connect()
    queued_cancelled = False
    try:
        begin_immediate(conn)
        try:
            row = conn.execute(
                "SELECT * FROM match_runs WHERE job_id = ? AND user_id = ?",
                (job_id, user_id)).fetchone()
            if row is None:
                conn.rollback()
                return {"ok": False, "found": False, "reason": "not_found"}
            status = row["status"]
            if status in TERMINAL_STATUSES:
                conn.rollback()
                return {"ok": True, "found": True, "cancelled": False,
                        "terminal": True, "status": status}
            if status == "queued":
                cur = conn.execute(
                    "UPDATE match_runs SET status = 'stopped', cancel_requested = 1,"
                    " stopped_at = ?, finished_epoch = ?, available_at = NULL,"
                    " worker_id = NULL, lease_expires_at = NULL,"
                    " error = 'Cancelled before start'"
                    " WHERE job_id = ? AND user_id = ? AND status = 'queued'",
                    (stamp, now, job_id, user_id))
                if cur.rowcount == 1:
                    conn.execute("DELETE FROM job_payloads WHERE job_id = ? AND user_id = ?",
                                 (job_id, user_id))
                    conn.execute(
                        "UPDATE job_tasks SET status = 'cancelled', updated_at = ?"
                        " WHERE job_id = ? AND user_id = ? AND status IN ('pending', 'running')",
                        (stamp, job_id, user_id))
                    queued_cancelled = True
                conn.commit()
                status_after = "stopped"
                terminal = True
            else:
                conn.execute(
                    "UPDATE match_runs SET cancel_requested = 1, status = 'stopping'"
                    " WHERE job_id = ? AND user_id = ? AND status IN"
                    " ('starting', 'running', 'stopping')",
                    (job_id, user_id))
                conn.commit()
                status_after = "stopping"
                terminal = False
        except Exception:
            conn.rollback()
            raise
    finally:
        conn.close()
    if queued_cancelled:
        _REDIS.remove_queued(job_id)
        _REDIS.remove_active(job_id)
    _REDIS.publish_cancel(job_id)
    wake_workers()
    log_event("job.cancel_requested", job_id=job_id, user_id=user_id,
              queued=queued_cancelled, terminal=terminal)
    return {"ok": True, "found": True, "cancelled": True,
            "terminal": terminal, "status": status_after}


# ── Completion / retry / recovery ────────────────────────────────────────

def _delete_payload(conn: sqlite3.Connection, job_id: str, user_id: int) -> None:
    conn.execute("DELETE FROM job_payloads WHERE job_id = ? AND user_id = ?",
                 (job_id, user_id))


def _reset_online_accounts(conn: sqlite3.Connection, user_id: int,
                           stamp: str) -> None:
    conn.execute(
        "UPDATE bot_accounts SET status = 'idle', updated_at = ?"
        " WHERE user_id = ? AND status = 'online'", (stamp, user_id))


def _redis_cleanup(job_id: str) -> None:
    _REDIS.remove_queued(job_id)
    _REDIS.remove_active(job_id)


def _verify_fence(row, worker_id: str | None, attempt: int | None) -> bool:
    if row is None:
        return False
    if worker_id is None and attempt is None:
        return True
    return (row["worker_id"] == worker_id
            and int(row["attempts"] or 0) == int(attempt or 0))


def _finish_tasks(conn: sqlite3.Connection, job_id: str, user_id: int,
                  final_status: str, stamp: str,
                  joined_account_ids=None) -> None:
    if final_status == "completed":
        if joined_account_ids:
            conn.executemany(
                "UPDATE job_tasks SET joined = 1, status = 'completed',"
                " updated_at = ? WHERE job_id = ? AND user_id = ?"
                " AND account_id = ?",
                [(stamp, job_id, user_id, int(aid)) for aid in joined_account_ids])
        conn.execute(
            "UPDATE job_tasks SET status = 'completed', updated_at = ?"
            " WHERE job_id = ? AND user_id = ?"
            " AND status IN ('pending', 'running', 'retrying')",
            (stamp, job_id, user_id))
    else:
        task_status = {"stopped": "stopped", "failed": "failed",
                       "cancelled": "cancelled"}.get(final_status, final_status)
        conn.execute(
            "UPDATE job_tasks SET status = ?, updated_at = ?"
            " WHERE job_id = ? AND user_id = ?"
            " AND status IN ('pending', 'running', 'retrying')",
            (task_status, stamp, job_id, user_id))


def _finalize_terminal_row(conn: sqlite3.Connection, row, final_status: str,
                           now: float, stamp: str, final_error: str | None,
                           joined_account_ids=None, likes_sent=None) -> None:
    conn.execute(
        "UPDATE match_runs SET status = ?,"
        " stopped_at = COALESCE(stopped_at, ?),"
        " finished_epoch = COALESCE(finished_epoch, ?),"
        " error = COALESCE(?, error),"
        " lease_expires_at = NULL, available_at = NULL,"
        " likes_sent = COALESCE(?, likes_sent)"
        " WHERE job_id = ? AND user_id = ?",
        (final_status, stamp, now, final_error, likes_sent,
         row["job_id"], row["user_id"]))
    _delete_payload(conn, row["job_id"], row["user_id"])
    if final_status in ("stopped", "failed"):
        _reset_online_accounts(conn, row["user_id"], stamp)
    _finish_tasks(conn, row["job_id"], row["user_id"], final_status, stamp,
                  joined_account_ids)


def mark_terminal(job_id: str, user_id: int, status: str, *,
                  error: str | None = None, worker_id: str | None = None,
                  attempt: int | None = None,
                  final_error: str | None = None,
                  joined_account_ids=None,
                  likes_sent: int | None = None,
                  joined: int | None = None) -> dict:
    """Finish a job.  Respects cancellation (completed->stopped) and fences.

    Idempotent: if the row is already terminal (e.g. a duplicate callback) the
    cleanup steps still run and ``{"ok": False, "reason": "already_terminal"}``
    is returned with the existing status.
    """
    if status not in ("completed", "failed", "stopped"):
        raise ValueError("invalid terminal status")
    now = time.time()
    stamp = _now_str(now)
    conn = connect()
    already = False
    try:
        begin_immediate(conn)
        try:
            row = conn.execute(
                "SELECT * FROM match_runs WHERE job_id = ? AND user_id = ?",
                (job_id, user_id)).fetchone()
            if row is None or not _verify_fence(row, worker_id, attempt):
                conn.rollback()
                return {"ok": False, "reason": "fence_lost"}
            final_error = final_error or error
            if row["status"] in TERMINAL_STATUSES:
                already = True
                final_status = row["status"]
                if int(row["cancel_requested"] or 0) == 1 and final_status == "completed":
                    # A cancellation arrived before the completion was recorded.
                    final_status = "stopped"
                _finalize_terminal_row(conn, row, final_status, now, stamp,
                                       final_error, joined_account_ids,
                                       likes_sent)
                conn.commit()
            else:
                final_status = status
                if int(row["cancel_requested"] or 0) == 1 and status == "completed":
                    final_status = "stopped"
                if final_status == "stopped" and not final_error and int(row["cancel_requested"] or 0):
                    final_error = "Stopped by user"
                joined_val = int(row["joined"] or 0)
                if joined is not None:
                    joined_val = max(joined_val, int(joined))
                conn.execute(
                    "UPDATE match_runs SET status = ?, stopped_at = ?,"
                    " finished_epoch = ?, error = COALESCE(?, error),"
                    " joined = ?, lease_expires_at = NULL, available_at = NULL,"
                    " likes_sent = COALESCE(?, likes_sent)"
                    " WHERE job_id = ? AND user_id = ?",
                    (final_status, stamp, now, final_error, joined_val,
                     likes_sent, job_id, user_id))
                _delete_payload(conn, job_id, user_id)
                if final_status in ("stopped", "failed"):
                    _reset_online_accounts(conn, user_id, stamp)
                _finish_tasks(conn, job_id, user_id, final_status, stamp,
                              joined_account_ids)
                conn.commit()
        except Exception:
            conn.rollback()
            raise
    finally:
        conn.close()
    _redis_cleanup(job_id)
    log_event("job.terminal", job_id=job_id, user_id=user_id,
              status=final_status, worker_id=worker_id, attempt=attempt,
              error=(final_error or "")[:200], already_terminal=already)
    if already:
        return {"ok": False, "reason": "already_terminal",
                "status": final_status}
    return {"ok": True, "status": final_status}


def fail_job(job_id: str, user_id: int, worker_id: str, attempt: int,
             error: str, *, traceback: str = "", retryable: bool = True) -> dict:
    """Record a failure and either requeue with backoff or mark failed."""
    now = time.time()
    stamp = _now_str(now)
    message = (error or "Unknown job error")[:900]
    conn = connect()
    outcome = None
    retry_in = 0.0
    try:
        begin_immediate(conn)
        try:
            row = conn.execute(
                "SELECT * FROM match_runs WHERE job_id = ? AND user_id = ?",
                (job_id, user_id)).fetchone()
            if not _verify_fence(row, worker_id, attempt):
                conn.rollback()
                return {"ok": False, "reason": "fence_lost"}
            if row["status"] in TERMINAL_STATUSES:
                _delete_payload(conn, job_id, user_id)
                conn.commit()
                return {"ok": False, "status": row["status"],
                        "reason": "already_terminal"}
            attempts = int(row["attempts"] or 0)
            max_attempts = int(row["max_attempts"] or MAX_ATTEMPTS_DEFAULT)
            conn.execute(
                "INSERT INTO job_failures (job_id, user_id, attempt, error,"
                " traceback, retryable, created_at, resolved)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
                (job_id, user_id, attempts, message, (traceback or "")[-8000:],
                 1 if retryable else 0, stamp))
            if retryable and attempts < max_attempts and not int(row["cancel_requested"] or 0):
                retry_in = min(RETRY_MAX, RETRY_BASE * (2 ** max(0, attempts - 1)))
                available = now + retry_in
                conn.execute(
                    "UPDATE match_runs SET status = 'queued', worker_id = NULL,"
                    " lease_expires_at = NULL, heartbeat_at = NULL,"
                    " stopped_at = NULL, finished_epoch = NULL, available_at = ?,"
                    " error = ? WHERE job_id = ? AND user_id = ?",
                    (available, message, job_id, user_id))
                _reset_online_accounts(conn, user_id, stamp)
                conn.execute(
                    "UPDATE job_tasks SET status = 'retrying', last_error = ?,"
                    " updated_at = ? WHERE job_id = ? AND user_id = ?"
                    " AND status IN ('pending', 'running')",
                    (message, stamp, job_id, user_id))
                outcome = "queued"
            else:
                final_status = "stopped" if int(row["cancel_requested"] or 0) else "failed"
                conn.execute(
                    "UPDATE match_runs SET status = ?, stopped_at = ?,"
                    " finished_epoch = ?, available_at = NULL,"
                    " lease_expires_at = NULL, error = ?"
                    " WHERE job_id = ? AND user_id = ?",
                    (final_status, stamp, now, message, job_id, user_id))
                _reset_online_accounts(conn, user_id, stamp)
                conn.execute(
                    "UPDATE job_tasks SET status = ?, last_error = ?, updated_at = ?"
                    " WHERE job_id = ? AND user_id = ? AND status IN ('pending', 'running')",
                    ("stopped" if final_status == "stopped" else "failed",
                     message, stamp, job_id, user_id))
                _delete_payload(conn, job_id, user_id)
                outcome = final_status
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    finally:
        conn.close()
    if outcome == "queued":
        _REDIS.remove_active(job_id)
        _REDIS.enqueue(job_id, now + retry_in)
        wake_workers()
        log_event("job.retry_scheduled", level="warning", job_id=job_id,
                  user_id=user_id, attempt=attempt, retry_in=round(retry_in, 2),
                  error=message[:200])
        return {"ok": True, "status": "queued", "retry_in": retry_in}
    _redis_cleanup(job_id)
    log_event("job.failed", level="error", job_id=job_id, user_id=user_id,
              attempt=attempt, error=message[:240])
    return {"ok": True, "status": outcome}


def release_runner_stopped(job_id: str, user_id: int, worker_id: str,
                           attempt: int, reason: str = "Worker shutting down") -> dict:
    """Called after a runner exited because its worker is draining.

    If the job was not cancelled by its owner, a stopped runner caused by a
    graceful worker shutdown is requeued (bounded by ``max_attempts``) so the
    job survives a deploy/restart.
    """
    now = time.time()
    stamp = _now_str(now)
    conn = connect()
    requeued = False
    retry_in = 0.0
    outcome = "unchanged"
    try:
        begin_immediate(conn)
        try:
            row = conn.execute(
                "SELECT * FROM match_runs WHERE job_id = ? AND user_id = ?",
                (job_id, user_id)).fetchone()
            if row is None:
                conn.rollback()
                return {"ok": False, "reason": "not_found"}
            # Fence matches even if Runner wrote status='stopped'.
            if (row["worker_id"] != worker_id
                    or int(row["attempts"] or 0) != int(attempt)):
                conn.rollback()
                return {"ok": False, "reason": "fence_lost", "status": row["status"]}
            if row["status"] in ("completed", "failed"):
                _delete_payload(conn, job_id, user_id)
                conn.commit()
                return {"ok": False, "status": row["status"], "reason": "terminal"}
            if int(row["cancel_requested"] or 0) or row["status"] == "stopping":
                conn.execute(
                    "UPDATE match_runs SET status = 'stopped', cancel_requested = 1,"
                    " stopped_at = COALESCE(stopped_at, ?), finished_epoch = ?,"
                    " lease_expires_at = NULL, available_at = NULL,"
                    " error = COALESCE(error, 'Stopped by user')"
                    " WHERE job_id = ? AND user_id = ?",
                    (stamp, now, job_id, user_id))
                _delete_payload(conn, job_id, user_id)
                conn.commit()
                outcome = "stopped"
            else:
                attempts = int(row["attempts"] or 0)
                max_attempts = int(row["max_attempts"] or MAX_ATTEMPTS_DEFAULT)
                if attempts < max_attempts:
                    retry_in = min(RETRY_MAX, RETRY_BASE * (2 ** max(0, attempts - 1)))
                    available = now + retry_in
                    conn.execute(
                        "UPDATE match_runs SET status = 'queued', worker_id = NULL,"
                        " lease_expires_at = NULL, heartbeat_at = NULL,"
                        " stopped_at = NULL, finished_epoch = NULL,"
                        " available_at = ?, error = ?"
                        " WHERE job_id = ? AND user_id = ?",
                        (available, reason, job_id, user_id))
                    conn.execute(
                        "INSERT INTO job_failures (job_id, user_id, attempt, error,"
                        " traceback, retryable, created_at, resolved)"
                        " VALUES (?, ?, ?, ?, '', 1, ?, 0)",
                        (job_id, user_id, attempts, reason, stamp))
                    _reset_online_accounts(conn, user_id, stamp)
                    conn.execute(
                        "UPDATE job_tasks SET status = 'retrying', updated_at = ?"
                        " WHERE job_id = ? AND user_id = ?"
                        " AND status IN ('pending', 'running')",
                        (stamp, job_id, user_id))
                    conn.commit()
                    requeued = True
                    outcome = "queued"
                else:
                    conn.execute(
                        "UPDATE match_runs SET status = 'failed', stopped_at = ?,"
                        " finished_epoch = ?, available_at = NULL,"
                        " lease_expires_at = NULL, error = ?"
                        " WHERE job_id = ? AND user_id = ?",
                        ("Max attempts reached during worker shutdown",
                         stamp, now, job_id, user_id))
                    _delete_payload(conn, job_id, user_id)
                    conn.commit()
                    outcome = "failed"
        except Exception:
            conn.rollback()
            raise
    finally:
        conn.close()
    if requeued:
        _REDIS.remove_active(job_id)
        _REDIS.enqueue(job_id, now + retry_in)
        wake_workers()
    elif outcome == "stopped":
        _redis_cleanup(job_id)
    elif outcome == "failed":
        _redis_cleanup(job_id)
    return {"ok": True, "status": outcome}


def recover_orphaned_jobs(stale_after: float | None = None) -> dict:
    """Requeue or fail jobs whose worker lease expired; mark stale workers offline."""
    now = time.time()
    stamp = _now_str(now)
    rec = {"recovered": 0, "requeued": 0, "failed": 0, "cancelled": 0,
           "workers_offline": 0, "job_ids": []}
    conn = connect()
    try:
        candidates = conn.execute(
            "SELECT job_id, user_id, attempts, worker_id, lease_expires_at"
            " FROM match_runs WHERE status IN ('starting', 'running', 'stopping')"
            " AND lease_expires_at IS NOT NULL AND lease_expires_at < ?"
            " ORDER BY lease_expires_at LIMIT 200", (now,)).fetchall()
        for cand in candidates:
            job_id, user_id = cand["job_id"], cand["user_id"]
            begin_immediate(conn)
            try:
                row = conn.execute(
                    "SELECT * FROM match_runs WHERE job_id = ? AND user_id = ?",
                    (job_id, user_id)).fetchone()
                if (row is None or row["status"] not in RUNNING_STATUSES
                        or row["lease_expires_at"] is None
                        or float(row["lease_expires_at"]) >= now
                        or row["worker_id"] != cand["worker_id"]
                        or int(row["attempts"] or 0) != int(cand["attempts"] or 0)):
                    conn.rollback()
                    continue
                attempts = int(row["attempts"] or 0)
                max_attempts = int(row["max_attempts"] or MAX_ATTEMPTS_DEFAULT)
                reason = ("Recovered after worker lease expired"
                          f" (worker {row['worker_id'] or 'unknown'})")
                if int(row["cancel_requested"] or 0) == 1 or row["status"] == "stopping":
                    conn.execute(
                        "UPDATE match_runs SET status = 'stopped', cancel_requested = 1,"
                        " stopped_at = ?, finished_epoch = ?, available_at = NULL,"
                        " lease_expires_at = NULL, error = 'Cancelled while worker was offline'"
                        " WHERE job_id = ? AND user_id = ?",
                        (stamp, now, job_id, user_id))
                    conn.execute(
                        "INSERT INTO job_failures (job_id, user_id, attempt, error,"
                        " traceback, retryable, created_at, resolved)"
                        " VALUES (?, ?, ?, ?, '', 0, ?, 1)",
                        (job_id, user_id, attempts, "Cancelled while worker was offline",
                         stamp))
                    _delete_payload(conn, job_id, user_id)
                    _reset_online_accounts(conn, user_id, stamp)
                    conn.commit()
                    _redis_cleanup(job_id)
                    rec["cancelled"] += 1
                    rec["recovered"] += 1
                    rec["job_ids"].append(job_id)
                    log_event("job.recovered_cancelled", job_id=job_id,
                              user_id=user_id, attempt=attempts)
                elif attempts >= max_attempts:
                    conn.execute(
                        "UPDATE match_runs SET status = 'failed', stopped_at = ?,"
                        " finished_epoch = ?, available_at = NULL, lease_expires_at = NULL,"
                        " error = ? WHERE job_id = ? AND user_id = ?",
                        (stamp, now, f"{reason}; max attempts ({max_attempts}) reached",
                         job_id, user_id))
                    conn.execute(
                        "INSERT INTO job_failures (job_id, user_id, attempt, error,"
                        " traceback, retryable, created_at, resolved)"
                        " VALUES (?, ?, ?, ?, '', 0, ?, 0)",
                        (job_id, user_id, attempts,
                         f"{reason}; max attempts ({max_attempts}) reached", stamp))
                    _delete_payload(conn, job_id, user_id)
                    _reset_online_accounts(conn, user_id, stamp)
                    conn.commit()
                    _redis_cleanup(job_id)
                    rec["failed"] += 1
                    rec["recovered"] += 1
                    rec["job_ids"].append(job_id)
                    log_event("job.recovered_failed", level="error", job_id=job_id,
                              user_id=user_id, attempt=attempts)
                else:
                    retry_in = min(RETRY_MAX, RETRY_BASE * (2 ** max(0, attempts - 1)))
                    available = now + retry_in
                    conn.execute(
                        "UPDATE match_runs SET status = 'queued', worker_id = NULL,"
                        " lease_expires_at = NULL, heartbeat_at = NULL,"
                        " available_at = ?, error = ?"
                        " WHERE job_id = ? AND user_id = ?",
                        (available, reason, job_id, user_id))
                    conn.execute(
                        "INSERT INTO job_failures (job_id, user_id, attempt, error,"
                        " traceback, retryable, created_at, resolved)"
                        " VALUES (?, ?, ?, ?, '', 1, ?, 0)",
                        (job_id, user_id, attempts, reason, stamp))
                    _reset_online_accounts(conn, user_id, stamp)
                    conn.execute(
                        "UPDATE job_tasks SET status = 'retrying', last_error = ?,"
                        " updated_at = ? WHERE job_id = ? AND user_id = ?"
                        " AND status IN ('pending', 'running')",
                        (reason, stamp, job_id, user_id))
                    conn.commit()
                    _REDIS.remove_active(job_id)
                    _REDIS.enqueue(job_id, available)
                    rec["requeued"] += 1
                    rec["recovered"] += 1
                    rec["job_ids"].append(job_id)
                    log_event("job.recovered_requeued", level="warning",
                              job_id=job_id, user_id=user_id,
                              attempt=attempts, retry_in=round(retry_in, 2))
            except Exception:
                conn.rollback()
                raise
        stale = max(30.0, float(stale_after or WORKER_LEASE_SECONDS),
                    HEARTBEAT_INTERVAL * 3.0)
        cur = conn.execute(
            "UPDATE workers SET status = 'offline', active_jobs = 0"
            " WHERE status IN ('online', 'draining') AND last_heartbeat < ?",
            (now - stale,))
        rec["workers_offline"] = int(cur.rowcount or 0)
        conn.commit()
    finally:
        conn.close()
    if rec["recovered"]:
        log_event("queue.recovered", **{k: v for k, v in rec.items()
                                        if k != "job_ids"})
    return rec


# ── Worker registry ──────────────────────────────────────────────────────

def register_worker(worker_id: str, capacity: int, backend: str,
                    version: str = WORKER_VERSION) -> None:
    now = time.time()
    conn = connect()
    try:
        conn.execute(
            "INSERT INTO workers (worker_id, hostname, pid, started_at,"
            " last_heartbeat, status, capacity, active_jobs, jobs_processed,"
            " jobs_failed, queue_backend, version)"
            " VALUES (?, ?, ?, ?, ?, 'online', ?, 0, 0, 0, ?, ?)"
            " ON CONFLICT(worker_id) DO UPDATE SET"
            " hostname = excluded.hostname, pid = excluded.pid,"
            " started_at = excluded.started_at, last_heartbeat = excluded.last_heartbeat,"
            " status = 'online', capacity = excluded.capacity, active_jobs = 0,"
            " queue_backend = excluded.queue_backend, version = excluded.version",
            (worker_id, socket.gethostname(), os.getpid(), now, now,
             int(capacity), backend, version))
        conn.commit()
    finally:
        conn.close()
    _REDIS.worker_seen(worker_id, {"status": "online", "capacity": capacity,
                                   "backend": backend, "pid": os.getpid()},
                       max(10.0, HEARTBEAT_INTERVAL * 4))


def worker_heartbeat(worker_id: str, active_jobs: int = 0,
                     status: str = "online", jobs_processed_delta: int = 0,
                     jobs_failed_delta: int = 0, capacity: int | None = None,
                     backend: str = "sqlite") -> bool:
    now = time.time()
    conn = connect()
    try:
        cur = conn.execute(
            "UPDATE workers SET last_heartbeat = ?, active_jobs = ?, status = ?,"
            " jobs_processed = jobs_processed + ?, jobs_failed = jobs_failed + ?,"
            " capacity = COALESCE(?, capacity), queue_backend = ?"
            " WHERE worker_id = ?",
            (now, int(active_jobs), status, int(jobs_processed_delta),
             int(jobs_failed_delta), capacity, backend, worker_id))
        if cur.rowcount == 0:
            conn.rollback()
            conn.close()
            register_worker(worker_id, capacity or 1, backend)
            return False
        conn.commit()
    finally:
        try:
            conn.close()
        except Exception:
            pass
    _REDIS.worker_seen(worker_id, {"status": status, "active": active_jobs,
                                   "capacity": capacity, "backend": backend,
                                   "pid": os.getpid()},
                       max(10.0, HEARTBEAT_INTERVAL * 4))
    return True


def worker_mark_offline(worker_id: str) -> None:
    conn = connect()
    try:
        conn.execute(
            "UPDATE workers SET status = 'offline', active_jobs = 0,"
            " last_heartbeat = ? WHERE worker_id = ?",
            (time.time(), worker_id))
        conn.commit()
    finally:
        conn.close()
    _REDIS.worker_gone(worker_id)


def mark_workers_offline_for_test() -> int:  # pragma: no cover - helper
    return 0


# ── Read-side API (owner scoped) ─────────────────────────────────────────

_JOB_PUBLIC_FIELDS = (
    "id", "job_id", "user_id", "map_code", "code_type", "match_time", "delay",
    "rounds", "concurrency", "status", "total_bots", "joined", "started_at",
    "stopped_at", "cancel_requested", "attempts", "max_attempts", "error",
    "queue_backend", "likes_sent", "queued_at", "enqueued_at",
    "started_epoch", "finished_epoch", "heartbeat_at", "lease_expires_at",
)


def public_job(row) -> dict | None:
    if row is None:
        return None
    d = dict(row)
    return {key: d.get(key) for key in _JOB_PUBLIC_FIELDS if key in d}


def get_job(job_id: str, user_id: int | None = None) -> dict | None:
    conn = connect()
    try:
        if user_id is None:
            row = conn.execute("SELECT * FROM match_runs WHERE job_id = ?",
                               (job_id,)).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM match_runs WHERE job_id = ? AND user_id = ?",
                (job_id, user_id)).fetchone()
        return _row_dict(row)
    finally:
        conn.close()


def list_user_jobs(user_id: int, limit: int = 20) -> list[dict]:
    limit = max(1, min(100, int(limit)))
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT * FROM match_runs WHERE user_id = ? ORDER BY id DESC LIMIT ?",
            (user_id, limit)).fetchall()
        return [public_job(r) for r in rows]
    finally:
        conn.close()


def user_account_statuses(user_id: int, limit: int = 2000) -> dict:
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT id, status FROM bot_accounts WHERE user_id = ?"
            " ORDER BY id LIMIT ?", (user_id, int(limit))).fetchall()
        return {str(r["id"]): r["status"] for r in rows}
    finally:
        conn.close()


def purge_user_job_tables(conn: sqlite3.Connection, user_id: int) -> dict:
    """Delete all job/account data for a user inside the caller's transaction."""
    removed = {}
    for table in ("job_payloads", "job_tasks", "job_failures", "match_runs",
                  "bot_accounts", "bot_logs", "submissions"):
        cur = conn.execute(f"DELETE FROM {table} WHERE user_id = ?", (user_id,))
        removed[table] = cur.rowcount
    return removed


def active_jobs_for_user(user_id: int) -> list[dict]:
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT * FROM match_runs WHERE user_id = ? AND status IN"
            " ('queued', 'starting', 'running', 'stopping') ORDER BY id",
            (user_id,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ── Health / monitoring ──────────────────────────────────────────────────

def health_snapshot(include_workers: bool = True) -> dict:
    now = time.time()
    conn = connect()
    try:
        status_counts = {}
        for row in conn.execute(
                "SELECT status, COUNT(*) AS n FROM match_runs GROUP BY status"):
            status_counts[row["status"]] = int(row["n"])
        active = sum(status_counts.get(s, 0) for s in ACTIVE_STATUSES)
        oldest = conn.execute(
            "SELECT MIN(COALESCE(enqueued_at, 0)) AS ts FROM match_runs"
            " WHERE status = 'queued'").fetchone()["ts"]
        failed_24h = conn.execute(
            "SELECT COUNT(*) AS n FROM job_failures WHERE created_at >= ?",
            (_now_str(now - 86400),)).fetchone()["n"]
        workers = []
        online_workers = 0
        stale_threshold = max(30.0, HEARTBEAT_INTERVAL * 3.0)
        if include_workers:
            for row in conn.execute(
                    "SELECT * FROM workers ORDER BY last_heartbeat DESC LIMIT 50"):
                w = dict(row)
                fresh = (now - float(w.get("last_heartbeat") or 0)) < stale_threshold
                w["fresh"] = bool(fresh and w.get("status") != "offline")
                if w["fresh"] and w.get("status") in ("online", "draining"):
                    online_workers += 1
                workers.append(w)
        recent_failures = [dict(r) for r in conn.execute(
            "SELECT id, job_id, user_id, attempt, error, retryable, created_at,"
            " resolved FROM job_failures ORDER BY id DESC LIMIT 20").fetchall()]
        recent_jobs = [public_job(r) for r in conn.execute(
            "SELECT * FROM match_runs ORDER BY id DESC LIMIT 20").fetchall()]
    finally:
        conn.close()
    return {
        "ts": now,
        "status_counts": status_counts,
        "active_jobs": active,
        "queued": status_counts.get("queued", 0),
        "running": status_counts.get("running", 0) + status_counts.get("starting", 0),
        "stopping": status_counts.get("stopping", 0),
        "completed": status_counts.get("completed", 0),
        "failed": status_counts.get("failed", 0),
        "stopped": status_counts.get("stopped", 0),
        "oldest_queued_seconds": round(max(0.0, now - float(oldest)), 2) if oldest else 0.0,
        "failed_24h": int(failed_24h or 0),
        "online_workers": online_workers,
        "workers": workers,
        "recent_failures": recent_failures,
        "recent_jobs": recent_jobs,
        "queue_backend": _REDIS.backend_name(),
        "max_queued_jobs": MAX_QUEUED_JOBS,
        "max_accounts_per_job": MAX_ACCOUNTS_PER_JOB,
        "lease_seconds": WORKER_LEASE_SECONDS,
        "redis": _REDIS.snapshot(),
        "circuits": [LOGIN_CIRCUIT.snapshot(),
                     _REDIS.breaker.snapshot()],
    }


def worker_snapshot(worker_id: str) -> dict | None:
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM workers WHERE worker_id = ?",
                           (worker_id,)).fetchone()
        return _row_dict(row)
    finally:
        conn.close()
