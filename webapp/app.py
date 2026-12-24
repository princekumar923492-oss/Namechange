"""XNF CRAFTS - account approval and CRAFTLAND match runner web console.

Runs as a small Flask + SQLite application:

    python app.py                 # start the site on http://127.0.0.1:5000
    python app.py --port 8080     # custom port
    python app.py --reset-admin-password   # change an admin password (CLI)

The admin password is never stored in source code. It is either set on the
first-run setup page (/admin/setup) or via the XNF_ADMIN_USER /
XNF_ADMIN_PASSWORD environment variables, and it is kept only as a hash.
"""

import argparse
import gzip
import inspect
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

from flask import (Flask, Response, abort, flash, g, jsonify, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

# A hard-killed worker burns one job attempt when its lease is recovered.
# Allow a couple more than the default 3 so a server restart/crash does not
# fail an otherwise healthy session. An explicit env value still wins.
os.environ.setdefault("XNF_JOB_MAX_ATTEMPTS", "5")
# Admin multi-map runs need several concurrent job slots in one process.
# 50 jobs x 600 bots = up to 30,000 bots in one process (the engine was
# stress-tested at 10k; lower this if the VPS is small).
os.environ.setdefault("XNF_EMBEDDED_CAPACITY", "50")

# ─────────────────────────────────────────────────────────────────────
#  App configuration
# ─────────────────────────────────────────────────────────────────────

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
DB_PATH = INSTANCE_DIR / "xnfcrafts.db"


def _load_env_file() -> None:
    """Fallback loader when envloader.py is not on the path."""
    for candidate in (BASE_DIR / ".env", BASE_DIR.parent / ".env"):
        try:
            lines = candidate.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value


# The deploy root (main.py, envloader.py, .env) sits one level above webapp/.
_PARENT_DIR = str(BASE_DIR.parent)
if _PARENT_DIR not in sys.path:
    sys.path.insert(0, _PARENT_DIR)
try:
    from envloader import load_env
except Exception:  # pragma: no cover - fallback keeps old deploys working
    load_env = None
if load_env is not None:
    load_env(BASE_DIR / ".env", BASE_DIR.parent / ".env")
else:
    _load_env_file()


def _asset_version() -> str:
    """Cache-buster: changes whenever any static asset changes."""
    try:
        newest = max((p.stat().st_mtime for p in (BASE_DIR / "static").rglob("*")
                      if p.is_file()), default=0)
        return str(int(newest))
    except OSError:
        return "1"


ASSET_VERSION = _asset_version()


def _load_secret_key() -> str:
    """Persist a random session secret outside of source control."""
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    key_file = INSTANCE_DIR / "secret_key"
    if key_file.exists():
        value = key_file.read_text(encoding="utf-8").strip()
        if value:
            return value
    value = secrets.token_hex(32)
    key_file.write_text(value, encoding="utf-8")
    return value


app = Flask(__name__)
app.secret_key = _load_secret_key()
# Secure cookies are required on HTTPS production hosts. The local dev server
# runs plain HTTP, so they are opt-in via XNF_HTTPS=1 (or XNF_SECURE_COOKIES=1).
_secure_cookies = (os.environ.get("XNF_SECURE_COOKIES") == "1"
                   or os.environ.get("XNF_HTTPS") == "1")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_secure_cookies,
    SESSION_COOKIE_NAME="xnf_session",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    MAX_CONTENT_LENGTH=32 * 1024 * 1024,
    # Browser static files (CSS/JS/logo) ko cache kare - repeat loads fast.
    SEND_FILE_MAX_AGE_DEFAULT=3600,
)

DEFAULT_SETTINGS = {
    "site_name": "XNF CRAFTS",
    "registration_open": "1",
    "maintenance_mode": "0",
    "max_active_submissions": "1",
    "max_user_ids": "500",
    "like_api_url": os.environ.get(
        "LIKE_API_URL", "https://clientbp.freefireind.in/SendWorkshopLike"),
    # ── Plans, FamPay gateway and the shared ID pool ──
    "fampay_api_key": os.environ.get("FAMPAY_API_KEY", ""),
    "fampay_base_url": os.environ.get("FAMPAY_BASE_URL", "https://famgateway.in"),
    "public_base_url": os.environ.get("PUBLIC_BASE_URL", ""),
    "fampay_qr_minutes": os.environ.get("FAMPAY_QR_MINUTES", "10"),
    "id_check_api_url": "https://ff-jwt-api.lovable.app/api/public/token",
    "id_check_interval_hours": "12",
    "pool_batch_size": "600",
    "pool_refill_threshold": "500",
    "pool_user_total": "1800",
    "rotation_hours": "8",
    "points_target": "60000",
    "plan_normal_price": "500",
    "plan_like_price": "700",
    "plan_upgrade_price": "200",
    # ── Telegram backup bot & tutorial gate ──
    "tg_bot_token": "",
    "tg_admin_chat_id": "7136653276",
    "tg_extra_backup_chat_ids": "5764832630,-1005857271986",
    "backup_enabled": "1",
    "backup_interval_hours": "6",
    "tutorial_video_url": "https://youtu.be/Dcp3RIRsFGc?si=Y9w94xJeuLeppPmr",
}
DEFAULT_MAX_USER_IDS = 500
QUEUE_ACTIVE_STATUSES = ("queued", "starting", "running", "stopping")

ACTIVE_SUBMISSION_STATUSES = ("pending", "approved", "running")
STATUS_LABELS = {
    "pending": "Pending",
    "approved": "Approved",
    "rejected": "Rejected",
    "banned": "Banned",
    "queued": "Queued",
    "starting": "Starting",
    "running": "Running",
    "stopping": "Stopping",
    "stopped": "Stopped",
    "failed": "Failed",
    "completed": "Completed",
    "cancelled": "Cancelled",
}

# How bot IDs are shown in the UI: idle = online (connected, free),
# online = playing inside a match.
BOT_STATUS_LABELS = {
    "idle": "Online",
    "online": "Playing",
    "offline": "Offline",
    "banned": "Banned",
}

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,24}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD = 8


# ─────────────────────────────────────────────────────────────────────
#  Database
# ─────────────────────────────────────────────────────────────────────



def get_db() -> sqlite3.Connection:
    if "db" not in g:
        INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
        # timeout + busy_timeout keep the UI responsive while a runner thread
        # is writing logs / bot statuses in parallel.
        g.db = sqlite3.connect(DB_PATH, timeout=15)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA busy_timeout = 8000")
        g.db.execute("PRAGMA synchronous = NORMAL")
    return g.db


@app.teardown_appcontext
def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """Create/upgrade tables, line up the job queue and seed an admin if asked.

    The shared schema lives in schema.py and is idempotent: it never resets a
    queued/running job, so importing the app (or a worker) cannot wipe work
    that another process owns.
    """
    db = get_db()
    db.execute("PRAGMA journal_mode = WAL")
    import schema as schema_mod
    schema_mod.ensure_schema(db, stamp=now_str())
    for key, value in DEFAULT_SETTINGS.items():
        db.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                   (key, value))
    db.commit()

    # The durable queue and the runner must use this exact database file.
    try:
        import jobqueue
        jobqueue.set_db_path(DB_PATH)
    except Exception:
        pass

    # Optional: seed the first admin from environment variables so a
    # deployment can start without the setup page. Passwords are hashed.
    env_user = os.environ.get("XNF_ADMIN_USER", "").strip()
    env_pass = os.environ.get("XNF_ADMIN_PASSWORD", "")
    if env_user and env_pass:
        has_admin = db.execute(
            "SELECT 1 FROM users WHERE role = 'admin' LIMIT 1").fetchone()
        if not has_admin:
            db.execute(
                "INSERT INTO users (username, email, password_hash, role,"
                " status, created_at) VALUES (?, NULL, ?, 'admin',"
                " 'approved', ?)",
                (env_user, generate_password_hash(env_pass), now_str()))
            db.commit()


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


_SETTINGS_LOCK = threading.Lock()
_SETTINGS_CACHE = {"data": None}
# Admin nav badges: cheap 5-second cache instead of 2 COUNT queries on every
# rendered page.
_ADMIN_COUNTS = {"ts": 0.0, "data": None}


def load_settings() -> dict:
    with _SETTINGS_LOCK:
        cached = _SETTINGS_CACHE["data"]
    if cached is not None:
        return dict(cached)
    values = dict(DEFAULT_SETTINGS)
    try:
        for row in get_db().execute("SELECT key, value FROM settings"):
            key, value = row["key"], row["value"]
            # An empty DB value never hides a .env / built-in fallback.
            if (value is None or str(value).strip() == "") \
                    and str(DEFAULT_SETTINGS.get(key) or "").strip():
                continue
            values[key] = value
    except sqlite3.Error:
        pass
    with _SETTINGS_LOCK:
        _SETTINGS_CACHE["data"] = dict(values)
    return values


def save_setting(key: str, value: str) -> None:
    db = get_db()
    db.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value))
    db.commit()
    with _SETTINGS_LOCK:
        _SETTINGS_CACHE["data"] = None


def admin_count() -> int:
    row = get_db().execute(
        "SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").fetchone()
    return int(row["n"]) if row else 0


def log_activity(actor, action: str, detail: str = "") -> None:
    actor_id, actor_name = None, "system"
    if actor is not None:
        if isinstance(actor, str):
            actor_name = actor
        else:
            actor_id = actor["id"]
            actor_name = actor["username"]
    db = get_db()
    db.execute(
        "INSERT INTO activity_log (actor_id, actor_name, action, detail,"
        " created_at) VALUES (?, ?, ?, ?, ?)",
        (actor_id, actor_name, action, (detail or "")[:500], now_str()))
    db.commit()


def purge_user_records(db, user_id: int, username: str = "",
                       *, delete_user: bool = False) -> dict:
    """Stop a user's runner and erase every record owned by that user.

    Used by the admin reject / ban / delete actions: IDs, bot logs, match
    runs, job payloads/tasks/failures, map-code submissions and the user's own
    activity entries are all removed. The user row itself is kept for
    reject/ban (so the account can still be reviewed or unbanned) and removed
    for a full delete.
    """
    try:
        _load_runner().manager.stop(user_id, wait=5.0)
    except Exception:
        pass
    removed = {}
    try:
        import jobqueue
        removed.update(jobqueue.purge_user_job_tables(db, user_id))
    except Exception:
        for table in ("bot_accounts", "bot_logs", "match_runs", "submissions"):
            cur = db.execute(f"DELETE FROM {table} WHERE user_id = ?", (user_id,))
            removed[table] = cur.rowcount
    # Billing: orders/entitlements go, pool IDs return to the shared pool.
    try:
        b = _billing()
        removed["id_pool"] = b.purge_user_pool(db, user_id)
        removed["order_sessions"] = db.execute(
            "DELETE FROM order_sessions WHERE order_id IN"
            " (SELECT id FROM orders WHERE user_id = ?)", (user_id,)).rowcount
        removed["orders"] = db.execute(
            "DELETE FROM orders WHERE user_id = ?", (user_id,)).rowcount
        removed["entitlements"] = db.execute(
            "DELETE FROM entitlements WHERE user_id = ?", (user_id,)).rowcount
        db.commit()
    except Exception:
        pass
    if username:
        db.execute("DELETE FROM activity_log WHERE actor_id = ? OR actor_name = ?",
                   (user_id, username))
    else:
        db.execute("DELETE FROM activity_log WHERE actor_id = ?", (user_id,))
    if delete_user:
        db.execute("DELETE FROM banned_ids WHERE user_id = ?", (user_id,))
        db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    return removed


# ─────────────────────────────────────────────────────────────────────
#  Small helpers
# ─────────────────────────────────────────────────────────────────────

def format_dt(value: str) -> str:
    try:
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S") \
            .strftime("%d %b %Y · %H:%M")
    except (TypeError, ValueError):
        return value or "—"


app.jinja_env.filters["dt"] = format_dt
app.jinja_env.filters["statuslabel"] = \
    lambda v: STATUS_LABELS.get(str(v), str(v).title())
app.jinja_env.filters["botlabel"] = \
    lambda v: BOT_STATUS_LABELS.get(str(v), str(v).title())
app.jinja_env.filters["initials"] = \
    lambda name: (str(name or "?")[:2]).upper()


def validate_map_code(raw: str):
    """Normalise a map code. Mirrors the CRAFTLAND tool's parser.

    Returns (map_id, kind) where kind is 'BR' or 'CRAFTLAND'.
    Raises ValueError for invalid input.
    """
    code = (raw or "").strip()
    if code.startswith("#"):
        code = code[1:].strip()
    if not code:
        raise ValueError("Enter a map code.")

    upper = code.upper()
    if upper.startswith("FREEFIRE"):
        map_id = code[len("FREEFIRE"):]
        if "/" in map_id:
            map_id = map_id.split("/", 1)[0]
        if len(map_id) != 36:
            raise ValueError(
                "Craftland map ID must be 36 characters (got "
                f"{len(map_id)}).")
        return map_id, "CRAFTLAND"
    if len(code) == 36:
        return code, "CRAFTLAND"
    if len(code) == 6:
        return code.upper(), "BR"
    raise ValueError(
        "Unrecognised map code. Use a 6-char BR code (B01013), a 36-char "
        "Craftland ID, or #FREEFIRE<id>.")


def safe_next(target: str) -> str:
    target = (target or "").strip()
    if target.startswith("/") and not target.startswith("//"):
        return target
    return ""


def paginate(page: int, total: int, per_page: int = 20) -> dict:
    pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(page, pages))
    return {"page": page, "pages": pages, "per_page": per_page,
            "offset": (page - 1) * per_page, "total": total}


def clean_filters(filters: dict) -> dict:
    out = {}
    for key, value in filters.items():
        if value in (None, "", "all"):
            continue
        out[key] = value
    return out


# ─────────────────────────────────────────────────────────────────────
#  Auth guard + CSRF
# ─────────────────────────────────────────────────────────────────────

def csrf_token() -> str:
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token


def _csrf_ok() -> bool:
    expected = session.get("_csrf")
    sent = request.form.get("_csrf") or request.headers.get("X-CSRF-Token")
    return bool(expected and sent and secrets.compare_digest(expected, sent))


def load_user():
    user_id = session.get("uid")
    if not user_id:
        return None
    row = get_db().execute("SELECT * FROM users WHERE id = ?",
                           (user_id,)).fetchone()
    if row is None or row["status"] != "approved":
        # Pending / rejected / banned accounts never keep a live session:
        # an admin must approve the account before it can sign in.
        session.clear()
        return None
    return row


@app.before_request
def before_request():
    if request.endpoint == "static":
        # Static files never render templates - skip the DB work entirely.
        g.user = None
        g.settings = DEFAULT_SETTINGS
        return
    g.user = load_user()
    g.settings = load_settings()
    # The payment gateway posts here with an HMAC signature, not a CSRF token.
    if (request.method == "POST" and request.endpoint != "fampay_webhook"
            and not _csrf_ok()):
        abort(400, description="Security token expired. Reload the page and try again.")
    if g.settings.get("maintenance_mode") == "1":
        is_admin = g.user is not None and g.user["role"] == "admin"
        allowed = ("static", "login", "logout", "admin_setup", "fampay_webhook")
        if not is_admin and request.endpoint not in allowed:
            return render_template("maintenance.html"), 503


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please sign in to continue.", "info")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login", next=request.path))
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


# ─────────────────────────────────────────────────────────────────────
#  Login throttling (in-memory, per IP + username)
# ─────────────────────────────────────────────────────────────────────

_ATTEMPTS: dict = {}
_ATTEMPTS_LOCK = threading.Lock()
MAX_ATTEMPTS = 5
ATTEMPT_WINDOW = 300
LOCKOUT_SECONDS = 60


def _attempt_key() -> str:
    username = (request.form.get("username") or "").strip().lower()
    return f"{request.remote_addr}|{username}"


def _is_locked(key: str) -> bool:
    with _ATTEMPTS_LOCK:
        record = _ATTEMPTS.get(key)
        if not record:
            return False
        if record["locked_until"] and time.time() < record["locked_until"]:
            return True
        if time.time() - record["window_start"] > ATTEMPT_WINDOW:
            _ATTEMPTS.pop(key, None)
        return False


def _record_failure(key: str) -> None:
    with _ATTEMPTS_LOCK:
        now = time.time()
        record = _ATTEMPTS.setdefault(
            key, {"count": 0, "window_start": now, "locked_until": 0.0})
        if now - record["window_start"] > ATTEMPT_WINDOW:
            record.update(count=0, window_start=now, locked_until=0.0)
        record["count"] += 1
        if record["count"] >= MAX_ATTEMPTS:
            record.update(count=0, window_start=now,
                          locked_until=now + LOCKOUT_SECONDS)


def _clear_failures(key: str) -> None:
    with _ATTEMPTS_LOCK:
        _ATTEMPTS.pop(key, None)


# ─────────────────────────────────────────────────────────────────────
#  Public pages
# ─────────────────────────────────────────────────────────────────────

@app.route("/")
def home():
    if g.user is not None:
        return redirect(url_for("admin_overview")
                        if g.user["role"] == "admin" else url_for("dashboard"))
    return render_template("home.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user is not None:
        return redirect(url_for("home"))
    if g.settings.get("registration_open") != "1":
        flash("Registration is currently closed. Please check back later.", "info")
        return redirect(url_for("login"))

    if request.method == "POST":
        reg_key = f"register|{request.remote_addr}"
        if _is_locked(reg_key):
            flash("Too many sign-up attempts. Wait a minute and try again.",
                  "error")
            return render_template("auth.html", view="signup"), 429
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        error = None
        if not USERNAME_RE.match(username):
            error = ("Username must be 3-24 characters: letters, numbers, "
                     "dots, dashes or underscores.")
        elif email and not EMAIL_RE.match(email):
            error = "That email address does not look valid."
        elif len(password) < MIN_PASSWORD:
            error = f"Password must be at least {MIN_PASSWORD} characters."
        elif password != confirm:
            error = "Passwords do not match."

        db = get_db()
        if error is None:
            if db.execute("SELECT 1 FROM users WHERE username = ?",
                          (username,)).fetchone():
                error = "That username is already taken."
            elif email and db.execute("SELECT 1 FROM users WHERE email = ?",
                                      (email,)).fetchone():
                error = "That email is already registered."

        if error:
            _record_failure(reg_key)
            flash(error, "error")
        else:
            # No admin approval needed: the paid plan gates the features.
            db.execute(
                "INSERT INTO users (username, email, password_hash, role,"
                " status, created_at) VALUES (?, ?, ?, 'user', 'approved', ?)",
                (username, email or None,
                 generate_password_hash(password), now_str()))
            db.commit()
            log_activity(None, "register", f"@{username} created an account")
            flash("Account created! Buy a plan and start your bots.",
                  "success")
            return redirect(url_for("login"))

    return render_template("auth.html", view="signup")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("home"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        key = _attempt_key()

        if _is_locked(key):
            flash("Too many attempts. Wait a minute and try again.", "error")
        else:
            db = get_db()
            row = db.execute(
                "SELECT * FROM users WHERE username = ? OR email = ?",
                (username, username)).fetchone()
            if row is not None and check_password_hash(row["password_hash"],
                                                      password):
                if row["status"] == "pending":
                    flash("Account approval pending. An admin must approve "
                          "your account before you can sign in.", "error")
                elif row["status"] == "banned":
                    flash("This account has been banned. Contact an admin.",
                          "error")
                elif row["status"] == "rejected":
                    reason = row["status_reason"] or "No reason given."
                    flash(f"Your account request was rejected: {reason}",
                          "error")
                elif row["status"] != "approved":
                    flash("This account is not approved yet.", "error")
                else:
                    _clear_failures(key)
                    session.clear()
                    session["uid"] = row["id"]
                    session.permanent = True
                    db.execute("UPDATE users SET last_login = ? WHERE id = ?",
                               (now_str(), row["id"]))
                    db.commit()
                    log_activity(row, "login", f"@{row['username']} signed in")
                    target = safe_next(request.form.get("next", ""))
                    if row["role"] == "admin":
                        return redirect(target or url_for("admin_overview"))
                    return redirect(target or url_for("dashboard"))
            else:
                _record_failure(key)
                flash("Invalid username or password.", "error")

    return render_template("auth.html", view="login",
                           needs_setup=admin_count() == 0,
                           next=safe_next(request.args.get("next", "")))


@app.route("/logout", methods=["POST"])
def logout():
    if g.user is not None:
        log_activity(g.user, "logout", f"@{g.user['username']} signed out")
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("home"))


# ─────────────────────────────────────────────────────────────────────
#  User area
# ─────────────────────────────────────────────────────────────────────

@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    counts = bot_counts(g.user["id"])
    run = latest_run(g.user["id"])
    running = False
    stopping = False
    activity = {"likes": 0, "like_status": ""}
    try:
        mgr = _load_runner().manager
        running = mgr.is_running(g.user["id"])
        stopping = mgr.is_stopping(g.user["id"])
        if hasattr(mgr, "activity_counts"):
            activity = mgr.activity_counts(g.user["id"]) or activity
    except RuntimeError:
        pass
    job = _current_job(g.user["id"], run)
    if job is not None and job["status"] in QUEUE_ACTIVE_STATUSES:
        running = True
        stopping = (stopping or job["status"] == "stopping"
                    or bool(job.get("cancel_requested")))
    is_admin = g.user["role"] == "admin"
    limit = None if is_admin else user_id_limit()
    b = _billing()
    plan = None if is_admin else b.active_entitlement(db, g.user["id"])
    last_plan = None if is_admin else b.last_entitlement(db, g.user["id"])
    plan_points = b.entitlement_points(db, plan) if plan is not None else 0
    plan_live = b.user_pool_counts(db, g.user["id"])["live"] if plan is not None else 0
    if plan is not None and plan_live < b.user_total(db):
        # Top up right away, but at most once a minute per user so the page
        # never lags behind the pool scan on every load.
        _refill_throttled(b, db, g.user["id"])
        plan_live = b.user_pool_counts(db, g.user["id"])["live"]
    plan_group, plan_next = 0, ""
    if plan is not None:
        plan_group = b.current_rotation_group(db, plan)
        started = plan["rotation_started_at"]
        if started:
            try:
                t0 = time.mktime(time.strptime(started, "%Y-%m-%d %H:%M:%S"))
                hours = b.rotation_hours(db)
                slot = int(max(0.0, time.time() - t0) // (hours * 3600)) + 1
                plan_next = time.strftime(
                    "%d %b %H:%M", time.localtime(t0 + slot * hours * 3600))
            except ValueError:
                plan_next = ""
    active_runs = _active_job_rows(g.user["id"])
    return render_template("dashboard.html", bot=counts, run=run,
                           running=running, stopping=stopping,
                           max_accounts=limit,
                           is_admin=is_admin,
                           likes=activity.get("likes", 0),
                           like_status=activity.get("like_status", ""),
                           job=job, active_runs=active_runs,
                           multi_bots=MULTI_BOTS_PER_MAP,
                           multi_points=MULTI_POINTS_TARGET,
                           plan=plan, last_plan=last_plan,
                           plan_points=plan_points,
                           plan_target=b.points_target(db),
                           plan_live=plan_live,
                           plan_batch=b.pool_batch_size(db),
                           plan_total=b.user_total(db),
                           plan_group=plan_group,
                           plan_groups=b.group_count(db),
                           plan_next=plan_next,
                           rotation_hours=b.rotation_hours(db),
                           upgrade_price=b.plan_price(db, b.PLAN_UPGRADE),
                           like_api_url=(g.settings.get("like_api_url", "")
                                         if (is_admin or int(
                                             g.user["like_access"] or 0) == 1
                                         or (plan is not None
                                             and int(plan["has_like"] or 0) == 1))
                                         else ""))


# ─────────────────────────────────────────────────────────────────────
#  Match runner (user side)
# ─────────────────────────────────────────────────────────────────────


def user_id_limit() -> int:
    """ID cap for a normal (non-admin) member. Admins are unlimited."""
    user = g.get("user")
    if user is not None:
        try:
            own = int(user["id_limit"] or 0)
        except (TypeError, ValueError, KeyError, IndexError):
            own = 0
        if own > 0:
            return max(1, min(200000, own))
    try:
        value = int(g.settings.get("max_user_ids", DEFAULT_MAX_USER_IDS))
    except (TypeError, ValueError):
        value = DEFAULT_MAX_USER_IDS
    return max(1, min(200000, value))


def _load_runner():
    try:
        import runner
        return runner
    except Exception as exc:  # missing deps / protocol import error
        raise RuntimeError(f"Match runner unavailable: {exc}") from exc


def bot_counts(user_id: int) -> dict:
    rows = get_db().execute(
        "SELECT status, COUNT(*) AS n FROM bot_accounts WHERE user_id = ?"
        " GROUP BY status", (user_id,)).fetchall()
    counts = {"total": 0, "online": 0, "banned": 0, "offline": 0, "idle": 0}
    for row in rows:
        counts[row["status"]] = int(row["n"])
        counts["total"] += int(row["n"])
    # Banned IDs from old engine versions are kept here only as history so
    # the Banned stat can show them. They never block a Start or re-upload -
    # stale rows are cleared when the user starts or uploads again.
    hist = get_db().execute(
        "SELECT COUNT(*) AS n FROM banned_ids WHERE user_id = ?",
        (user_id,)).fetchone()
    counts["banned"] += int(hist["n"] or 0)
    return counts


def latest_run(user_id: int):
    return get_db().execute(
        "SELECT * FROM match_runs WHERE user_id = ? ORDER BY id DESC LIMIT 1",
        (user_id,)).fetchone()


def _split_account_line(line: str):
    """Split one text line into (uid, password) on the first separator."""
    for i, ch in enumerate(line):
        if ch.isspace() or ch in "|:,":
            return line[:i].strip(), line[i + 1:].strip()
    return None


def parse_accounts_upload(raw: str):
    """Parse an upload into ([(uid, password), ...], meta).

    Accepts JSON:
      - [{"uid": "...", "password": "..."}, ...]
      - {"accounts": [...]}  (also "data", "users", "ids", "list")
      - {"uid": "...", "password": "..."} for a single account
      - {"1234567890": "password", ...} (uid -> password map)
      - [["1234567890", "password"], ...] (pairs)
    or plain text, one account per line:
      - 8551621997 F64A35F4CFC806D7...
      - uid:password / uid|password / uid,password / tab-separated
      (lines starting with # and blank lines are ignored)
    Duplicate UIDs and invalid entries are skipped and counted in meta.
    """
    import json as _json
    text = (raw or "").lstrip("\ufeff").strip()
    if not text:
        raise ValueError("Upload a file or paste IDs (JSON or UID PASSWORD per line).")
    try:
        data = _json.loads(text)
    except _json.JSONDecodeError:
        data = None

    if data is None:
        accounts, seen, invalid, total = [], set(), 0, 0
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            total += 1
            pair = _split_account_line(line)
            if pair is None:
                invalid += 1
                continue
            uid, pwd = pair
            if not uid or not pwd or uid in seen:
                invalid += 1
                continue
            seen.add(uid)
            accounts.append((uid, pwd))
        if not accounts:
            raise ValueError(
                'No valid ID/password entries found. Use JSON '
                '[{"uid": "...", "password": "..."}] or one '
                '"UID PASSWORD" per line.')
        return accounts, {"total": total, "valid": len(accounts),
                          "invalid": invalid}
    if isinstance(data, dict):
        for key in ("accounts", "data", "users", "ids", "list"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            if data.get("uid") and data.get("password"):
                data = [data]
            elif data and all(isinstance(k, str) and isinstance(v, str)
                              for k, v in data.items()):
                data = [{"uid": k, "password": v} for k, v in data.items()]
            else:
                raise ValueError(
                    "JSON must be a list of {uid, password} objects.")
    if not isinstance(data, list):
        raise ValueError("JSON must be a list of {uid, password} objects.")

    accounts, seen, invalid = [], set(), 0
    for entry in data:
        if isinstance(entry, (list, tuple)) and len(entry) == 2:
            uid_raw, pwd_raw = entry[0], entry[1]
        elif isinstance(entry, dict):
            uid_raw = (entry.get("uid") or entry.get("user")
                       or entry.get("username") or entry.get("account") or "")
            pwd_raw = (entry.get("password") or entry.get("pass")
                       or entry.get("pwd") or "")
        else:
            invalid += 1
            continue
        uid = str(uid_raw).strip()
        pwd = str(pwd_raw).strip()
        if not uid or not pwd or uid in seen:
            invalid += 1
            continue
        seen.add(uid)
        accounts.append((uid, pwd))
    if not accounts:
        raise ValueError("No valid {uid, password} entries found.")
    meta = {"total": len(data), "valid": len(accounts), "invalid": invalid}
    return accounts, meta


def _store_accounts(user_id: int, raw: str, *, unlimited: bool):
    """Replace a user's bot_accounts list from raw JSON.

    Normal members are capped at user_id_limit(); any extra entries are
    skipped (first N kept). Admin uploads are unlimited. Old "banned" rows
    never block an upload - every valid ID is accepted and stale ban rows
    for those IDs are cleared.
    Returns a summary dict with saved / skipped / blocked counts.
    """
    accounts, meta = parse_accounts_upload(raw)
    db = get_db()
    blocked = 0
    limit = None if unlimited else user_id_limit()
    used = accounts if limit is None else accounts[:limit]
    skipped = len(accounts) - len(used)
    stamp = now_str()
    db.execute("DELETE FROM banned_ids WHERE user_id = ?", (user_id,))
    uids = [uid for uid, _ in used]
    for i in range(0, len(uids), 500):
        chunk = uids[i:i + 500]
        marks = ",".join("?" * len(chunk))
        db.execute(f"DELETE FROM banned_ids WHERE uid IN ({marks})", chunk)
    db.execute("DELETE FROM bot_accounts WHERE user_id = ?", (user_id,))
    db.executemany(
        "INSERT INTO bot_accounts (user_id, uid, password, status,"
        " created_at, updated_at) VALUES (?, ?, ?, 'idle', ?, ?)",
        [(user_id, uid, pwd, stamp, stamp) for uid, pwd in used])
    db.commit()
    return {"saved": len(used), "skipped": skipped, "limit": limit,
            "invalid": meta["invalid"], "total": meta["total"],
            "blocked": blocked}


def upload_summary_text(result: dict) -> str:
    parts = [f"{result['saved']} IDs saved"]
    if result.get("blocked"):
        parts.append(f"{result['blocked']} banned ID(s) skipped")
    if result["skipped"]:
        parts.append(f"{result['skipped']} extra skipped "
                     f"(limit {result['limit']} per user)")
    if result["invalid"]:
        parts.append(f"{result['invalid']} invalid/duplicate ignored")
    return " · ".join(parts) + "."


def _start_session(user_id: int, form):
    """Queue a runner session for any user. Raises ValueError/RuntimeError."""
    runner = _load_runner()
    # A runner that is still winding down after Stop must finish first so the
    # new session does not collide with it. Give it a few seconds instead of
    # failing on the first click.
    if runner.manager.is_running(user_id):
        deadline = time.monotonic() + 8.0
        while runner.manager.is_running(user_id) and time.monotonic() < deadline:
            runner.manager.stop(user_id, wait=0.5)
        if runner.manager.is_running(user_id):
            raise RuntimeError(
                "The previous session is still stopping. Try again in a moment.")
    db = get_db()
    is_admin = g.user["role"] == "admin"
    b = _billing()
    ent = None if is_admin else b.active_entitlement(db, user_id)
    remaining = 0
    if ent is not None:
        # Paid plan: IDs come from the shared pool (full plan total) and only
        # the current 600-group plays; every 8h the next group rotates in.
        b.assign_ids(db, user_id, b.user_total(db))
        db.execute(
            "UPDATE bot_accounts SET status = 'idle', fail_streak = 0,"
            " last_error = NULL WHERE user_id = ? AND status != 'banned'",
            (user_id,))
        db.commit()
        group = (b.current_rotation_group(db, ent)
                 if int(ent["rotation_enabled"] or 0)
                 else int(ent["rotation_group"] or 0))
        accounts = b.group_accounts(db, user_id, group)
        if not accounts:
            counts = b.pool_stats(db)
            raise ValueError(
                "No IDs available right now (pool: "
                f"{counts['available']} available, {counts['assigned']} in use, "
                f"{counts['banned']} banned). The admin has been notified by the "
                "pool monitor - new IDs appear within a minute.")
        remaining = b.entitlement_remaining(db, ent)
        if remaining <= 0:
            b.finish_entitlement(db, int(ent["id"]))
            raise ValueError("Plan completed - buy a new plan.")
    else:
        # Old engine versions marked IDs 'banned' after 10 login failures and
        # then skipped them forever, which is why only a small slice of a 10k
        # upload ever joined. The engine no longer bans accounts; reset old
        # statuses here so every uploaded ID gets a fresh chance on each Start.
        # Also drop stale self-bans so a re-upload of the same IDs is not blocked.
        db.execute(
            "UPDATE bot_accounts SET status = 'idle', fail_streak = 0,"
            " last_error = NULL WHERE user_id = ?", (user_id,))
        db.execute("DELETE FROM banned_ids WHERE user_id = ?", (user_id,))
        db.commit()
        accounts = db.execute(
            "SELECT * FROM bot_accounts WHERE user_id = ? ORDER BY id",
            (user_id,)).fetchall()
        if not accounts:
            raise ValueError("Upload your ID list first.")
    map_id, kind = validate_map_code(form.get("map_code", ""))
    try:
        match_time = float(form.get("match_time") or 150)
        delay = float(form.get("delay") or 3)
        rounds = int(float(form.get("rounds") or 1))
        concurrency = int(float(form.get("concurrency") or len(accounts)))
    except (TypeError, ValueError):
        raise ValueError(
            "Match time, delay, rounds and parallel bots must be numbers.")

    match_time = max(10.0, min(86400.0, match_time))
    delay = max(0.0, min(86400.0, delay))
    rounds = max(1, min(1000000, rounds))
    concurrency = max(1, min(100000, concurrency))

    if ent is not None:
        # Paid members run every assigned ID at once and only choose the map.
        # Every run is capped at 1000 rounds; rounds are further capped so the
        # run lands on the 60k points target (points persist across Start/Stop).
        concurrency = len(accounts)
        rounds = max(1, min(1000, -(-remaining // max(1, len(accounts)))))

    can_like = (is_admin or int(g.user["like_access"] or 0) == 1
                or (ent is not None and int(ent["has_like"] or 0) == 1))
    like_url = g.settings.get("like_api_url", "") if can_like else ""

    mgr = runner.manager
    manager_cls = _runner_manager_class()
    if manager_cls is not None and isinstance(mgr, manager_cls):
        return _enqueue_session(
            user_id, accounts, map_id, kind, match_time, delay, rounds,
            concurrency, like_url)

    # Legacy in-process path (runner module without the durable queue).
    stamp = now_str()
    cur = db.execute(
        "INSERT INTO match_runs (user_id, map_code, code_type, match_time,"
        " delay, rounds, concurrency, status, total_bots, started_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, 'starting', ?, ?)",
        (user_id, map_id, kind, match_time, delay, rounds, concurrency,
         len(accounts), stamp))
    db.commit()
    run_id = cur.lastrowid

    acc_list = [{"id": a["id"], "uid": a["uid"], "password": a["password"],
                 "status": a["status"], "fail_streak": a["fail_streak"],
                 "matches_joined": a["matches_joined"]} for a in accounts]
    try:
        start_kwargs = dict(
            run_id=run_id, user_id=user_id, accounts=acc_list,
            map_code=map_id, match_time=match_time, delay=delay,
            rounds=rounds, concurrency=concurrency)
        params = inspect.signature(mgr.start).parameters
        if "like_api_url" in params and can_like:
            start_kwargs["like_api_url"] = like_url
        mgr.start(**start_kwargs)
    except RuntimeError as exc:
        db.execute("UPDATE match_runs SET status = 'failed', stopped_at = ?"
                   " WHERE id = ?", (now_str(), run_id))
        db.commit()
        raise RuntimeError(str(exc)) from exc
    return {"run_id": run_id, "map_id": map_id, "kind": kind,
            "total": len(acc_list), "rounds": rounds,
            "match_time": match_time, "delay": delay,
            "concurrency": concurrency}


def _runner_manager_class():
    try:
        from runner import RunnerManager
        return RunnerManager
    except Exception:
        return None


def _enqueue_session(user_id, accounts, map_id, kind, match_time, delay,
                     rounds, concurrency, like_url, *, allow_multiple=False,
                     points_target=0):
    """Persist an isolated job (payload snapshot + tasks) and wake workers."""
    jq = _jobqueue()
    db = get_db()
    db.commit()  # never BEGIN IMMEDIATE inside an implicit transaction
    try:
        jq.begin_immediate(db)
        try:
            row, _created = jq.create_job_in_tx(
                db, user_id=user_id, map_code=map_id, code_type=kind,
                match_time=match_time, delay=delay, rounds=rounds,
                concurrency=concurrency, accounts=accounts,
                like_api_url=like_url, allow_multiple=allow_multiple,
                points_target=points_target)
            db.commit()
        except Exception:
            db.rollback()
            raise
    except jq.UserJobActive as exc:
        raise RuntimeError(str(exc)) from exc
    except jq.QueueFull as exc:
        raise RuntimeError(str(exc)) from exc
    backend = jq.after_enqueue(row)
    return {"run_id": row["id"], "job_id": row["job_id"],
            "map_id": map_id, "kind": kind, "total": row["total_bots"],
            "rounds": rounds, "match_time": match_time, "delay": delay,
            "concurrency": concurrency, "backend": backend, "queued": True,
            "points_target": points_target}


def _running_user_ids():
    try:
        return _load_runner().manager.running_ids()
    except Exception:
        return set()


def _runner_running(user_id: int) -> bool:
    try:
        return _load_runner().manager.is_running(user_id)
    except RuntimeError:
        return False


def _runner_stopping(user_id: int) -> bool:
    try:
        return _load_runner().manager.is_stopping(user_id)
    except Exception:
        return False


# ── Durable queue helpers ────────────────────────────────────────────────
def _jobqueue():
    import jobqueue
    return jobqueue


def _billing():
    """Lazy import so the app still boots if billing.py is mid-deploy."""
    import billing
    return billing


_REFILL_AT: dict = {}
_REFILL_LOCK = threading.Lock()


def _refill_throttled(b, db, user_id: int, cooldown: float = 60.0) -> None:
    """Run one pool refill per user at most every ``cooldown`` seconds."""
    now = time.monotonic()
    with _REFILL_LOCK:
        if now - _REFILL_AT.get(user_id, 0.0) < cooldown:
            return
        _REFILL_AT[user_id] = now
    try:
        b.refill_user(db, user_id)
    except Exception:
        pass


def _tgbackup():
    import tgbackup
    return tgbackup


def _active_job_rows(user_id: int) -> list[dict]:
    """All queued/running jobs of the user, scoped strictly by owner id."""
    try:
        return _jobqueue().active_jobs_for_user(user_id) or []
    except Exception:
        return []


def _active_job_row(user_id: int) -> dict | None:
    """The user's latest queued/running job (one member, many for admins)."""
    rows = _active_job_rows(user_id)
    return rows[0] if rows else None


def _current_job(user_id: int, run=None) -> dict | None:
    """Job to show in the UI: active first, else the one behind ``run``."""
    job = _active_job_row(user_id)
    if job is not None:
        return job
    if run is not None:
        try:
            job_id = run["job_id"]
        except (KeyError, IndexError, TypeError):
            job_id = None
        if job_id:
            try:
                row = _jobqueue().get_job(job_id, user_id)
                return dict(row) if row is not None else None
            except Exception:
                return None
    return None


def _session_active(user_id: int) -> bool:
    """True while a runner or a queued/starting job owns this user's session."""
    if _runner_running(user_id):
        return True
    return bool(_active_job_rows(user_id))


def _worker_status() -> dict:
    try:
        import worker
        return worker.embedded_worker_status()
    except Exception as exc:
        return {"running": False, "error": str(exc)[:200]}


@app.post("/bots/upload")
@login_required
def bots_upload():
    if g.user["status"] != "approved":
        flash("Your account must be approved before uploading IDs.", "error")
        return redirect(url_for("dashboard"))
    if g.user["role"] != "admin":
        flash("IDs now come from the admin pool - buy a plan, then press "
              "Start. Manual upload is admin-only.", "error")
        return redirect(url_for("dashboard"))
    if _session_active(g.user["id"]):
        flash("Stop the running session before uploading new IDs.", "error")
        return redirect(url_for("dashboard"))

    file = request.files.get("accounts_file")
    raw = ""
    if file is not None and file.filename:
        raw = file.read().decode("utf-8-sig", "ignore")
    if not raw.strip():
        raw = request.form.get("accounts_json", "")

    is_admin = g.user["role"] == "admin"
    try:
        result = _store_accounts(g.user["id"], raw, unlimited=is_admin)
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("dashboard"))

    log_activity(g.user, "bots.upload",
                 f"@{g.user['username']} uploaded {result['saved']} IDs"
                 + (f" ({result['skipped']} skipped, limit"
                    f" {result['limit']})" if result["skipped"] else ""))
    flash(upload_summary_text(result) + " You can start a match session now.",
          "success")
    return redirect(url_for("dashboard"))


@app.post("/bots/clear")
@login_required
def bots_clear():
    if g.user["role"] != "admin":
        flash("You cannot clear pool IDs - contact an admin.", "error")
        return redirect(url_for("dashboard"))
    if _session_active(g.user["id"]):
        flash("Stop the running session before deleting IDs.", "error")
        return redirect(url_for("dashboard"))
    db = get_db()
    db.execute("DELETE FROM bot_accounts WHERE user_id = ?", (g.user["id"],))
    db.execute("DELETE FROM banned_ids WHERE user_id = ?", (g.user["id"],))
    db.commit()
    log_activity(g.user, "bots.clear",
                 f"@{g.user['username']} cleared their ID list")
    flash("ID list cleared.", "info")
    return redirect(url_for("dashboard"))


@app.post("/bots/<int:account_id>/delete")
@login_required
def bots_delete_account(account_id: int):
    if g.user["role"] != "admin":
        flash("You cannot delete pool IDs - contact an admin.", "error")
        return redirect(url_for("dashboard"))
    if _session_active(g.user["id"]):
        flash("Stop the running session before deleting IDs.", "error")
        return redirect(url_for("dashboard"))
    db = get_db()
    row = db.execute(
        "SELECT id, uid FROM bot_accounts WHERE id = ? AND user_id = ?",
        (account_id, g.user["id"])).fetchone()
    if row is None:
        flash("That ID was not found in your list.", "error")
        return redirect(url_for("dashboard"))
    db.execute("DELETE FROM bot_accounts WHERE id = ? AND user_id = ?",
               (account_id, g.user["id"]))
    db.commit()
    log_activity(g.user, "bots.delete",
                 f"@{g.user['username']} deleted ID {row['uid']}")
    flash(f"ID {row['uid']} deleted.", "info")
    return redirect(url_for("dashboard"))


@app.post("/bots/start")
@login_required
def bots_start():
    if g.user["status"] != "approved":
        flash("Your account must be approved before starting matches.", "error")
        return redirect(url_for("dashboard"))
    if g.user["role"] != "admin":
        ent = _billing().active_entitlement(get_db(), g.user["id"])
        if ent is None:
            flash("Buy a plan before starting.", "error")
            return redirect(url_for("plans"))
        if not int(ent["tutorial_ack"] or 0):
            flash("Watch the guide video and build your map first - otherwise "
                  "you will not earn points.", "info")
            return redirect(url_for("tutorial"))
        db = get_db()
        b = _billing()
        group = b.current_rotation_group(db, ent)
        try:
            map_id, _kind = validate_map_code(request.form.get("map_code", ""))
        except ValueError:
            map_id = ""
        db.execute(
            "UPDATE entitlements SET rotation_enabled = 1, current_map = ?,"
            " rotation_group = ?, rotation_started_at = COALESCE(rotation_started_at, ?)"
            " WHERE id = ? AND status = 'active'",
            (map_id or ent["current_map"] or "", group, now_str(), int(ent["id"])))
        db.commit()
    if _session_active(g.user["id"]) and not _runner_stopping(g.user["id"]):
        flash("A session is already running. Stop it first.", "error")
        return redirect(url_for("dashboard"))
    try:
        info = _start_session(g.user["id"], request.form)
    except (ValueError, RuntimeError) as exc:
        flash(str(exc), "error")
        return redirect(url_for("dashboard"))

    log_activity(g.user, "bots.start",
                 f"@{g.user['username']} started {info['total']} bots on "
                 f"{info['map_id']} ({info['rounds']} rounds)")
    flash(f"Session started: {info['total']} IDs, map {info['map_id']}, "
          f"{info['rounds']} round(s).", "success")
    return redirect(url_for("dashboard"))


# One shared task per map: 600 bots and an independent 60k points target.
MULTI_BOTS_PER_MAP = 600
MULTI_POINTS_TARGET = 60000
MULTI_MAX_MAPS = 20


def _free_admin_accounts(user_id: int, limit: int) -> list:
    """Admin IDs not already used by an active job."""
    return get_db().execute(
        "SELECT * FROM bot_accounts WHERE user_id = ? AND id NOT IN ("
        " SELECT t.account_id FROM job_tasks t JOIN match_runs r"
        " ON r.job_id = t.job_id WHERE r.status IN"
        " ('queued', 'starting', 'running', 'stopping')) ORDER BY id LIMIT ?",
        (user_id, limit)).fetchall()


@app.post("/bots/start-multi")
@admin_required
def bots_start_multi():
    raw = request.form.get("map_ids", "")
    entries = [part.strip() for part in raw.replace(",", "\n").splitlines()]
    entries = [part for part in entries if part]
    maps, seen = [], set()
    for entry in entries:
        if entry in seen:
            continue
        seen.add(entry)
        maps.append(entry)
    if not maps:
        flash("Enter at least one Map ID (one per line).", "error")
        return redirect(url_for("dashboard"))
    if len(maps) > MULTI_MAX_MAPS:
        flash(f"Max {MULTI_MAX_MAPS} maps at a time.", "error")
        return redirect(url_for("dashboard"))
    try:
        parsed = [validate_map_code(line) for line in maps]
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("dashboard"))
    try:
        match_time = float(request.form.get("match_time") or 150)
        delay = float(request.form.get("delay") or 5)
    except (TypeError, ValueError):
        match_time, delay = 150.0, 5.0
    match_time = max(10.0, min(86400.0, match_time))
    delay = max(0.0, min(86400.0, delay))

    per_map = MULTI_BOTS_PER_MAP
    try:
        want_per_map = _billing().user_total(get_db())
    except Exception:
        want_per_map = 1800
    pool_rows = _free_admin_accounts(g.user["id"], want_per_map * len(parsed))
    have_per_map = len(pool_rows) // len(parsed)
    if have_per_map < per_map:
        flash(f"{per_map * len(parsed)} free IDs needed ({per_map} per map),"
              f" only {len(pool_rows)} are free - upload more IDs first.",
              "error")
        return redirect(url_for("dashboard"))
    per_map = min(want_per_map, have_per_map)
    send_likes = request.form.get("send_likes") == "on"
    like_url = g.settings.get("like_api_url", "") if send_likes else ""
    rounds = max(1, min(1000, -(-MULTI_POINTS_TARGET // per_map)))
    playing = min(MULTI_BOTS_PER_MAP, per_map)
    started = []
    for i, (map_id, kind) in enumerate(parsed):
        chunk = pool_rows[i * per_map:(i + 1) * per_map]
        try:
            info = _enqueue_session(
                g.user["id"], chunk, map_id, kind, match_time, delay, rounds,
                playing, like_url, allow_multiple=True,
                points_target=MULTI_POINTS_TARGET)
        except (ValueError, RuntimeError) as exc:
            flash(f"{len(started)} map(s) started, then error: {exc}", "error")
            return redirect(url_for("dashboard"))
        started.append(info)
    log_activity(g.user, "bots.start_multi",
                 f"@{g.user['username']} started {len(started)} maps "
                 f"({per_map} IDs each, {MULTI_POINTS_TARGET} points each,"
                 f" likes={send_likes})")
    flash(f"{len(started)} map(s) started - {per_map} IDs per map"
          f" ({playing} playing at once)"
          f" with a separate {MULTI_POINTS_TARGET:,} points task each"
          + (", likes on." if send_likes else ", likes off."), "success")
    return redirect(url_for("dashboard"))


# ── 8-hour ID rotation & auto-restart for paid plans ──────────────────
def _rotation_tick():
    """Switch the 600-group every N hours and keep the task playing until 60k."""
    db = get_db()
    b = _billing()
    stamp = now_str()
    for ent in db.execute("SELECT * FROM entitlements WHERE status = 'active'"
                          " AND rotation_enabled = 1").fetchall():
        user_id = int(ent["user_id"])
        if b.check_entitlement_progress(db, ent):
            try:
                _load_runner().manager.stop(user_id, wait=1.5)
            except Exception:
                pass
            for job in _active_job_rows(user_id):
                try:
                    _jobqueue().request_cancel(job["job_id"], user_id)
                except Exception:
                    pass
            continue
        group = b.current_rotation_group(db, ent)
        rotated = group != int(ent["rotation_group"] or 0)
        if rotated:
            db.execute("UPDATE entitlements SET rotation_group = ? WHERE id = ?",
                       (group, ent["id"]))
            db.execute("INSERT INTO bot_logs (user_id, level, message, created_at)"
                       " VALUES (?, 'info', ?, ?)",
                       (user_id, f"Rotation {group + 1}/{b.group_count(db)}: starting"
                        f" the next group of {b.pool_batch_size(db)} IDs", stamp))
            db.commit()
            for job in _active_job_rows(user_id):
                try:
                    _jobqueue().request_cancel(job["job_id"], user_id)
                except Exception:
                    pass
            try:
                _load_runner().manager.stop(user_id, wait=1.5)
            except Exception:
                pass
        if _active_job_rows(user_id) or not ent["current_map"]:
            continue
        if not rotated:
            last = db.execute(
                "SELECT finished_epoch FROM match_runs WHERE user_id = ?"
                " ORDER BY id DESC LIMIT 1", (user_id,)).fetchone()
            if last is not None and last["finished_epoch"] \
                    and time.time() - float(last["finished_epoch"]) < 30:
                continue
        try:
            map_id, kind = validate_map_code(ent["current_map"])
        except ValueError:
            continue
        accounts = b.group_accounts(db, user_id, group)
        remaining = b.entitlement_remaining(db, ent)
        if not accounts or remaining <= 0:
            continue
        db.execute("UPDATE bot_accounts SET status = 'idle', fail_streak = 0,"
                   " last_error = NULL WHERE user_id = ? AND status != 'banned'",
                   (user_id,))
        db.commit()
        rounds = max(1, min(1000, -(-remaining // max(1, len(accounts)))))
        like_url = ""
        if int(ent["has_like"] or 0):
            like_url = load_settings().get("like_api_url", "")
        try:
            _enqueue_session(user_id, accounts, map_id, kind, 150.0, 5.0,
                             rounds, len(accounts), like_url,
                             points_target=remaining)
        except Exception:
            continue


@app.post("/bots/stop")
@login_required
def bots_stop():
    user_id = g.user["id"]
    if g.user["role"] != "admin":
        db = get_db()
        db.execute("UPDATE entitlements SET rotation_enabled = 0"
                   " WHERE user_id = ? AND status = 'active'", (user_id,))
        db.commit()
    try:
        manager = _load_runner().manager
    except RuntimeError:
        manager = None
    job = _active_job_row(user_id)
    jobs = _active_job_rows(user_id)
    runner_running = bool(manager is not None and manager.is_running(user_id))
    if not runner_running and not jobs:
        flash("No running session found.", "info")
        return redirect(url_for("dashboard"))
    # Cancellation is owner-scoped: request_cancel only touches rows whose
    # job_id AND user_id both match, so one user can never stop another's job.
    for active in jobs:
        if active.get("job_id"):
            try:
                _jobqueue().request_cancel(active["job_id"], user_id)
            except Exception:
                pass
    if runner_running:
        manager.stop(user_id, wait=1.5)
    # Bounded wait for queued jobs (no runner yet) to become terminal.
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline and _active_job_rows(user_id):
        time.sleep(0.05)
    still_running = ((manager is not None and manager.is_running(user_id))
                     or bool(_active_job_rows(user_id)))
    log_activity(g.user, "bots.stop",
                 f"@{g.user['username']} stopped their session")
    if still_running:
        flash("Stopping the session - bots are shutting down...", "info")
    else:
        flash("Session stopped. All bots are idle.", "info")
    return redirect(url_for("dashboard"))


@app.get("/api/bots/status")
@login_required
def api_bots_status():
    user_id = g.user["id"]
    counts = bot_counts(user_id)
    run = latest_run(user_id)
    try:
        mgr = _load_runner().manager
    except Exception:
        mgr = None
    running = bool(mgr is not None and mgr.is_running(user_id))
    stopping = bool(mgr is not None and mgr.is_stopping(user_id))
    activity = {"likes": 0, "like_status": ""}
    if mgr is not None and hasattr(mgr, "activity_counts"):
        try:
            activity = mgr.activity_counts(user_id) or activity
        except Exception:
            pass
    job = _current_job(user_id, run)
    statuses = {}
    try:
        statuses = _jobqueue().user_account_statuses(user_id)
    except Exception:
        statuses = {}
    if job is not None and job["status"] in QUEUE_ACTIVE_STATUSES:
        running = True
        stopping = (stopping or job["status"] == "stopping"
                    or bool(job.get("cancel_requested")))
    active = get_db().execute(
        "SELECT map_code, COUNT(DISTINCT user_id) AS users, COUNT(*) AS sessions"
        " FROM match_runs WHERE status IN ('running', 'starting')"
        " GROUP BY map_code ORDER BY users DESC LIMIT 20").fetchall()
    return jsonify({
        "stats": counts,
        "running": running,
        "stopping": stopping,
        "likes": activity.get("likes", 0),
        "like_status": activity.get("like_status", ""),
        "run": dict(run) if run is not None else None,
        "job": _jobqueue().public_job(job) if job is not None else None,
        "account_statuses": statuses,
        "active_runs": [
            {"id": r["id"], "map_code": r["map_code"], "status": r["status"],
             "points": int(r.get("points") or 0),
             "points_target": int(r.get("points_target") or 0),
             "total_bots": int(r.get("total_bots") or 0),
             "joined": int(r.get("joined") or 0)}
            for r in _active_job_rows(user_id)],
        "active_maps": [dict(r) for r in active],
    })


@app.get("/api/bots/logs")
@login_required
def api_bots_logs():
    after = request.args.get("after", 0, type=int)
    rows = get_db().execute(
        "SELECT id, level, message, created_at FROM bot_logs"
        " WHERE user_id = ? AND id > ?"
        " AND (message LIKE '%Runner started%'"
        "      OR message LIKE '%logged in%'"
        "      OR message LIKE '%JOINED%'"
        "      OR message LIKE '%BANNED AND DELETED%')"
        " ORDER BY id LIMIT 300",
        (g.user["id"], after)).fetchall()
    last_id = rows[-1]["id"] if rows else after
    return jsonify({"logs": [dict(row) for row in rows],
                    "last_id": last_id})


@app.post("/bots/logs/clear")
@login_required
def bots_logs_clear():
    db = get_db()
    db.execute("DELETE FROM bot_logs WHERE user_id = ?", (g.user["id"],))
    db.commit()
    flash("Logs cleared.", "info")
    return redirect(url_for("dashboard"))


# ─────────────────────────────────────────────────────────────────────
#  Plans, FamPay payments & QR checkout
# ─────────────────────────────────────────────────────────────────────

def _qr_minutes() -> int:
    try:
        return max(1, min(120, int(g.settings.get("fampay_qr_minutes", "10"))))
    except (TypeError, ValueError):
        return 10


def _settings_now() -> dict:
    """Settings from the request when there is one, else straight from the DB."""
    return g.get("settings") or load_settings()


def _public_base(settings=None) -> str:
    values = settings or _settings_now()
    base = (values.get("public_base_url") or "").strip().rstrip("/")
    if base:
        return base
    try:
        return request.host_url.rstrip("/")
    except RuntimeError:  # background thread: no request
        return ""


def _webhook_url(settings=None) -> str:
    """Public webhook URL - empty when the operator has not set a public base."""
    base = _public_base(settings)
    if not base:
        return ""
    try:
        path = url_for("fampay_webhook")
    except RuntimeError:  # background thread: no request context
        path = "/webhook/famgateway"
    return base + path


def _gateway_api_key(settings=None) -> str:
    return ((settings or _settings_now()).get("fampay_api_key") or "").strip()


_QR_GW_DOWN_UNTIL = 0.0
_SESSION_LOCKS: dict = {}
_SESSION_LOCKS_LOCK = threading.Lock()


def _session_lock(order_id: int) -> threading.Lock:
    with _SESSION_LOCKS_LOCK:
        lock = _SESSION_LOCKS.get(order_id)
        if lock is None:
            lock = threading.Lock()
            _SESSION_LOCKS[order_id] = lock
        return lock


def _ensure_gateway_session(db, order, timeout: float = 8.0):
    """Latest QR session for the order, refreshed when the gateway one ages out."""
    b = _billing()
    settings = _settings_now()
    user_row = g.get("user")
    customer = (user_row["username"] if user_row is not None else
                ("customer" if "username" not in order.keys() else order["username"]))
    with _session_lock(int(order["id"])):
        session = b.latest_session(db, order["id"])
        fresh = False
        if session is not None:
            created = float(session["created_epoch"] or 0)
            # Refresh the gateway QR halfway through our window so the shown QR
            # is always the live one from the gateway page.
            fresh = created > 0 and (time.time() - created) < 5 * 60
        if fresh:
            _prefetch_qr_async(order["id"])
            return session
        try:
            redirect_url = url_for("pay", order_id=order["id"], _external=True)
        except Exception:
            redirect_url = ""
        gw = b.create_gateway_order(
            _gateway_api_key(settings),
            settings.get("fampay_base_url", b.DEFAULT_GATEWAY),
            float(order["amount"]), customer_name=customer,
            redirect_url=redirect_url, webhook_url=_webhook_url(settings),
            timeout=timeout)
        b.save_session(db, order["id"], gw)
    _prefetch_qr_async(order["id"])
    return b.latest_session(db, order["id"])


def _local_qr(db, session) -> str:
    """Generate the UPI QR ourselves when the gateway image is unavailable."""
    try:
        import segno
    except Exception:
        return ""
    try:
        payload = session["upi_intent"] or ""
    except (KeyError, IndexError):
        payload = ""
    if not payload:
        return ""
    qr_dir = INSTANCE_DIR / "qr"
    qr_dir.mkdir(parents=True, exist_ok=True)
    path = qr_dir / f"order-{session['order_id']}-{session['gateway_order_id']}.svg"
    try:
        segno.make(payload, error="m").save(str(path), kind="svg", scale=6, border=2)
        db.execute("UPDATE order_sessions SET qr_local = ?"
                   " WHERE gateway_order_id = ?",
                   (str(path), session["gateway_order_id"]))
        db.commit()
    except Exception:
        return ""
    return str(path)


def _cache_qr(db, session, timeout: float = 10.0, attempts: int = 2) -> str:
    """Download the gateway QR once and keep it on our server (best effort).

    Falls back to a locally generated QR from the UPI intent so the checkout
    still works while the gateway image endpoint is down.
    """
    global _QR_GW_DOWN_UNTIL
    import requests as _requests
    try:
        cached = session["qr_local"] if "qr_local" in session.keys() else ""
    except (KeyError, IndexError):
        cached = ""
    if cached and Path(cached).is_file():
        return cached
    # Skip the (slow) gateway image attempt for a while after it failed - the
    # local QR is instant and encodes the same UPI payment.
    if session["qr_url"] and time.time() >= _QR_GW_DOWN_UNTIL:
        for _attempt in range(max(1, attempts)):
            try:
                resp = _requests.get(session["qr_url"], timeout=timeout)
            except _requests.RequestException:
                continue
            if resp.status_code != 200 or not resp.content:
                continue
            qr_dir = INSTANCE_DIR / "qr"
            qr_dir.mkdir(parents=True, exist_ok=True)
            path = qr_dir / f"order-{session['order_id']}-{session['gateway_order_id']}.png"
            try:
                path.write_bytes(resp.content)
                db.execute("UPDATE order_sessions SET qr_local = ?"
                           " WHERE gateway_order_id = ?",
                           (str(path), session["gateway_order_id"]))
                db.commit()
            except OSError:
                return ""
            return str(path)
        _QR_GW_DOWN_UNTIL = time.time() + 300
    return _local_qr(db, session)


def _create_session_async(order_id: int) -> None:
    """Create the gateway order in the background so the page never waits."""
    def _job():
        with app.app_context():
            try:
                db = get_db()
                b = _billing()
                order = b.get_order(db, order_id)
                if order is None or order["status"] != "pending":
                    return
                if b.latest_session(db, order_id) is None:
                    _ensure_gateway_session(db, order, timeout=20.0)
                session = b.latest_session(db, order_id)
                if session is not None:
                    _cache_qr(db, session, timeout=8.0, attempts=1)
            except Exception:
                pass

    threading.Thread(target=_job, name=f"xnf-paysess-{order_id}",
                     daemon=True).start()


def _prefetch_qr_async(order_id: int) -> None:
    """Warm the QR cache in the background so the page opens instantly."""
    def _job():
        with app.app_context():
            try:
                db = get_db()
                session = _billing().latest_session(db, order_id)
                if session is not None:
                    _cache_qr(db, session)
            except Exception:
                pass

    threading.Thread(target=_job, name=f"xnf-qr-{order_id}", daemon=True).start()


def _expire_order_if_late(db, order):
    if order["status"] == "pending" and time.time() > float(order["expires_at"] or 0):
        db.execute("UPDATE orders SET status = 'expired' WHERE id = ?"
                   " AND status = 'pending'", (order["id"],))
        db.commit()
        return True
    return False


@app.route("/plans")
@login_required
def plans():
    db = get_db()
    b = _billing()
    ent = b.active_entitlement(db, g.user["id"])
    last = b.last_entitlement(db, g.user["id"])
    points = b.entitlement_points(db, ent) if ent is not None else 0
    return render_template(
        "plans.html", ent=ent, last=last, points=points, target=b.points_target(db),
        normal_price=b.plan_price(db, b.PLAN_NORMAL),
        like_price=b.plan_price(db, b.PLAN_LIKE),
        upgrade_price=b.plan_price(db, b.PLAN_UPGRADE),
        live=(b.user_pool_counts(db, g.user["id"])["live"] if ent else 0),
        has_like_access=(g.user["role"] == "admin"
                         or int(g.user["like_access"] or 0) == 1))


@app.post("/plans/buy")
@login_required
def plans_buy():
    plan = _billing().parse_plan(request.form.get("plan", ""))
    if not plan:
        abort(400)
    db = get_db()
    b = _billing()
    if b.active_entitlement(db, g.user["id"]) is not None:
        flash("Your plan is already active.", "info")
        return redirect(url_for("dashboard"))
    order = b.create_order(db, g.user["id"], plan, b.plan_price(db, plan),
                           _qr_minutes())
    log_activity(g.user, "plan.buy", f"@{g.user['username']} started payment"
                 f" for {b.PLAN_LABELS[plan]} ₹{order['amount']:.0f}")
    # Our own /pay page shows the QR immediately (gateway QR image is flaky);
    # the gateway page stays one click away from there.
    return redirect(url_for("pay", order_id=order["id"]))


@app.post("/plans/upgrade")
@login_required
def plans_upgrade():
    db = get_db()
    b = _billing()
    ent = b.active_entitlement(db, g.user["id"])
    if ent is None:
        flash("Buy a plan first.", "error")
        return redirect(url_for("plans"))
    if int(ent["has_like"] or 0):
        flash("Your plan already includes likes.", "info")
        return redirect(url_for("dashboard"))
    order = b.create_order(db, g.user["id"], b.PLAN_UPGRADE,
                           b.plan_price(db, b.PLAN_UPGRADE), _qr_minutes())
    log_activity(g.user, "plan.upgrade",
                 f"@{g.user['username']} started the likes upgrade")
    return redirect(url_for("pay", order_id=order["id"]))


@app.get("/pay/<int:order_id>")
@login_required
def pay(order_id: int):
    db = get_db()
    b = _billing()
    order = b.get_order(db, order_id)
    if order is None or int(order["user_id"]) != int(g.user["id"]):
        abort(404)
    if order["status"] == "paid":
        return redirect(url_for("dashboard"))
    _expire_order_if_late(db, order)
    order = b.get_order(db, order_id)
    session = None
    error = ""
    if order["status"] == "pending":
        # Never block the page on the gateway: the QR is created/polled by JS.
        session = b.latest_session(db, order_id)
        if session is not None:
            _prefetch_qr_async(order_id)
        else:
            _create_session_async(order_id)
    return render_template("pay.html", order=order, session=session,
                           error=error, qr_minutes=_qr_minutes(),
                           webhook_url=_webhook_url(), now=time.time())


@app.get("/pay/<int:order_id>/qr.png")
@login_required
def pay_qr(order_id: int):
    from flask import send_file
    db = get_db()
    b = _billing()
    order = b.get_order(db, order_id)
    if order is None or int(order["user_id"]) != int(g.user["id"]):
        abort(404)
    session = b.latest_session(db, order_id)
    if session is None or not session["qr_url"]:
        abort(404)
    path = _cache_qr(db, session, timeout=4.0, attempts=1)
    if path and Path(path).is_file():
        suffix = Path(path).suffix.lower()
        mimetype = "image/svg+xml" if suffix == ".svg" else "image/png"
        return send_file(path, mimetype=mimetype,
                         download_name=f"xnf-qr-{order_id}{suffix}")
    abort(502)


@app.get("/api/pay/<int:order_id>/status")
@login_required
def api_pay_status(order_id: int):
    db = get_db()
    b = _billing()
    order = b.get_order(db, order_id)
    if order is None or int(order["user_id"]) != int(g.user["id"]):
        abort(404)
    if order["status"] == "paid":
        return jsonify({"status": "paid"})
    if _expire_order_if_late(db, order) or order["status"] != "pending":
        return jsonify({"status": "expired"})

    session = b.latest_session(db, order_id)
    gateway_state = ""
    base_url = g.settings.get("fampay_base_url", b.DEFAULT_GATEWAY)
    if session is not None:
        try:
            info = b.verify_gateway_order(
                _gateway_api_key(), base_url, session["gateway_order_id"])
            details = info.get("data") if isinstance(info.get("data"), dict) else {}
            gateway_state = str(info.get("status") or details.get("status") or "").lower()
            if gateway_state == "success":
                b.mark_order_paid(
                    db, order, utr=str(details.get("utr") or info.get("utr") or ""),
                    sender_name=str(details.get("sender_name")
                                    or info.get("sender_name") or ""),
                    paid_via="poll")
                b.assign_ids(db, g.user["id"], b.pool_batch_size(db))
                log_activity(g.user, "plan.paid", f"@{g.user['username']} paid"
                             f" ₹{order['amount']:.0f} ({b.PLAN_LABELS.get(order['plan'], order['plan'])})")
                return jsonify({"status": "paid"})
        except b.BillingError as exc:
            gateway_state = ""
            error = str(exc)
        else:
            error = ""
    else:
        error = ""

    # Fallback: the gateway's public checkout-status endpoint (same state as
    # the QR page). Helps when the authoritative verify lags behind.
    if session is not None and gateway_state != "expired":
        public = b.checkout_status(base_url, session["gateway_order_id"])
        if str(public.get("status") or "").lower() == "success":
            b.mark_order_paid(db, order, utr=str(public.get("utr") or ""),
                              sender_name=str(public.get("sender_name") or ""),
                              paid_via="poll_public")
            b.assign_ids(db, g.user["id"], b.pool_batch_size(db))
            log_activity(g.user, "plan.paid", f"@{g.user['username']} paid"
                         f" ₹{order['amount']:.0f} ({b.PLAN_LABELS.get(order['plan'], order['plan'])})")
            return jsonify({"status": "paid"})

    try:
        session = _ensure_gateway_session(db, order)
    except b.BillingError as exc:
        return jsonify({"status": "pending", "error": str(exc)[:200],
                        "expires_in": int(max(0, order["expires_at"] - time.time()))})
    return jsonify({"status": "pending", "gateway": gateway_state,
                    "error": error[:200],
                    "qr": url_for("pay_qr", order_id=order_id),
                    "expires_in": int(max(0, order["expires_at"] - time.time()))})


@app.post("/webhook/famgateway")
def fampay_webhook():
    raw = request.get_data(cache=False) or b""
    signature = request.headers.get("X-FamGateway-Signature", "")
    api_key = (load_settings().get("fampay_api_key") or "").strip()
    b = _billing()
    if not b.webhook_valid(api_key, raw, signature):
        return jsonify({"status": "unauthorized"}), 401
    try:
        payload = json.loads(raw.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError):
        return jsonify({"status": "bad json"}), 400
    if not isinstance(payload, dict):
        return jsonify({"status": "bad payload"}), 400
    if (payload.get("event") or "") != "payment.success" \
            or str(payload.get("status") or "").lower() != "success":
        return jsonify({"status": "ignored"})
    gateway_order_id = str(payload.get("order_id") or "")
    if not gateway_order_id:
        return jsonify({"status": "ignored"})
    db = get_db()
    order = b.get_order_by_gateway(db, gateway_order_id)
    if order is None:
        return jsonify({"status": "unknown order"}), 404
    b.mark_order_paid(db, order, utr=str(payload.get("utr") or ""),
                      sender_name=str(payload.get("sender_name") or ""),
                      paid_via="webhook")
    try:
        b.assign_ids(db, int(order["user_id"]), b.pool_batch_size(db))
    except Exception:
        pass
    return jsonify({"status": "ok"})


# ── Guide video gate (before launching a paid session) ─────────────────

def _youtube_id(url: str) -> str:
    m = re.search(r"(?:youtu\.be/|v=|embed/|shorts/)([A-Za-z0-9_-]{6,})",
                  url or "")
    return m.group(1) if m else ""


@app.get("/tutorial")
@login_required
def tutorial():
    db = get_db()
    ent = _billing().active_entitlement(db, g.user["id"])
    url = g.settings.get("tutorial_video_url", "")
    return render_template("tutorial.html", ent=ent, video_url=url,
                           video_id=_youtube_id(url))


@app.post("/tutorial/ack")
@login_required
def tutorial_ack():
    db = get_db()
    ent = _billing().active_entitlement(db, g.user["id"])
    if ent is None:
        flash("Buy a plan first.", "error")
        return redirect(url_for("plans"))
    db.execute("UPDATE entitlements SET tutorial_ack = 1, tutorial_ack_at = ?"
               " WHERE id = ? AND status = 'active'", (now_str(), int(ent["id"])))
    db.commit()
    flash("Guide confirmed - now enter the Map ID and press Start match.", "success")
    return redirect(url_for("dashboard"))


# ── Support tickets (user) ─────────────────────────────────────────────

@app.route("/support", methods=["GET", "POST"])
@login_required
def support():
    db = get_db()
    if request.method == "POST":
        subject = request.form.get("subject", "").strip()[:120]
        utr = request.form.get("utr", "").strip()[:64]
        message = request.form.get("message", "").strip()[:2000]
        if not message:
            flash("Describe the problem - include the payment UTR.", "error")
            return redirect(url_for("support"))
        # 3 tickets per day; the day resets at 04:00 (not midnight).
        now_dt = datetime.now()
        cutoff = now_dt.replace(hour=4, minute=0, second=0, microsecond=0)
        if now_dt < cutoff:
            cutoff -= timedelta(days=1)
        used_today = db.execute(
            "SELECT COUNT(*) AS n FROM tickets WHERE user_id = ? AND created_at >= ?",
            (g.user["id"], cutoff.strftime("%Y-%m-%d %H:%M:%S"))).fetchone()["n"]
        if used_today >= 3:
            flash("You already sent 3 tickets today - try again after 4 AM "
                  "tomorrow.", "error")
            return redirect(url_for("support"))
        stamp = now_str()
        db.execute(
            "INSERT INTO tickets (user_id, subject, utr, message, status,"
            " created_at, updated_at) VALUES (?, ?, ?, ?, 'open', ?, ?)",
            (g.user["id"], subject, utr, message, stamp, stamp))
        db.commit()
        log_activity(g.user, "ticket.create",
                     f"@{g.user['username']} opened a support ticket")
        flash("Ticket submitted - an admin will review it soon.", "success")
        return redirect(url_for("support"))
    tickets = db.execute(
        "SELECT * FROM tickets WHERE user_id = ? ORDER BY id DESC LIMIT 30",
        (g.user["id"],)).fetchall()
    orders = db.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC LIMIT 5",
        (g.user["id"],)).fetchall()
    return render_template("support.html", tickets=tickets, orders=orders)


@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        if not check_password_hash(g.user["password_hash"], current):
            flash("Current password is incorrect.", "error")
        elif len(new) < MIN_PASSWORD:
            flash(f"New password must be at least {MIN_PASSWORD} characters.",
                  "error")
        elif new != confirm:
            flash("New passwords do not match.", "error")
        else:
            db = get_db()
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                       (generate_password_hash(new), g.user["id"]))
            db.commit()
            log_activity(g.user, "account.password",
                         f"@{g.user['username']} changed their password")
            flash("Password updated.", "success")
            return redirect(url_for("account"))
    return render_template("account.html")


# ─────────────────────────────────────────────────────────────────────
#  Admin: first-run setup
# ─────────────────────────────────────────────────────────────────────

@app.route("/admin/setup", methods=["GET", "POST"])
def admin_setup():
    if admin_count() > 0:
        return redirect(url_for("login"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        error = None
        if not USERNAME_RE.match(username):
            error = ("Admin username must be 3-24 characters: letters, "
                     "numbers, dots, dashes or underscores.")
        elif email and not EMAIL_RE.match(email):
            error = "That email address does not look valid."
        elif len(password) < MIN_PASSWORD:
            error = f"Password must be at least {MIN_PASSWORD} characters."
        elif password != confirm:
            error = "Passwords do not match."

        if error:
            flash(error, "error")
        else:
            db = get_db()
            db.execute(
                "INSERT INTO users (username, email, password_hash, role,"
                " status, created_at) VALUES (?, ?, ?, 'admin', 'approved', ?)",
                (username, email or None, generate_password_hash(password),
                 now_str()))
            db.commit()
            log_activity(username, "admin.setup",
                         f"first admin @{username} created")
            flash("Admin account created. Sign in to open the admin panel.",
                  "success")
            return redirect(url_for("login"))

    return render_template("admin/setup.html")


# ─────────────────────────────────────────────────────────────────────
#  Admin: overview
# ─────────────────────────────────────────────────────────────────────

@app.route("/admin")
@admin_required
def admin_overview():
    db = get_db()
    today = datetime.now().strftime("%Y-%m-%d")

    counts = {
        "users": db.execute(
            "SELECT COUNT(*) AS n FROM users WHERE role = 'user'"
        ).fetchone()["n"],
        "pending_users": db.execute(
            "SELECT COUNT(*) AS n FROM users WHERE status = 'pending'"
        ).fetchone()["n"],
        "bots": db.execute(
            "SELECT COUNT(*) AS n FROM bot_accounts"
        ).fetchone()["n"],
        "bots_online": db.execute(
            "SELECT COUNT(*) AS n FROM bot_accounts WHERE status = 'online'"
        ).fetchone()["n"],
        "bots_idle": db.execute(
            "SELECT COUNT(*) AS n FROM bot_accounts WHERE status = 'idle'"
        ).fetchone()["n"],
        "bots_banned": db.execute(
            "SELECT COUNT(*) AS n FROM bot_accounts WHERE status = 'banned'"
        ).fetchone()["n"],
        "runs": db.execute(
            "SELECT COUNT(*) AS n FROM match_runs"
        ).fetchone()["n"],
        "new_today": db.execute(
            "SELECT COUNT(*) AS n FROM users WHERE created_at LIKE ?",
            (today + "%",)).fetchone()["n"],
    }

    pending_users = db.execute(
        "SELECT * FROM users WHERE status = 'pending' ORDER BY id DESC LIMIT 6"
    ).fetchall()
    recent_runs = db.execute(
        "SELECT r.*, u.username FROM match_runs r JOIN users u ON u.id = r.user_id"
        " WHERE r.status = 'running' ORDER BY r.id DESC LIMIT 10").fetchall()
    recent_logs = db.execute(
        "SELECT * FROM activity_log ORDER BY id DESC LIMIT 8").fetchall()

    return render_template("admin/overview.html", counts=counts,
                           pending_users=pending_users, recent_runs=recent_runs,
                           recent_logs=recent_logs)


# ─────────────────────────────────────────────────────────────────────
#  Admin: users
# ─────────────────────────────────────────────────────────────────────

@app.route("/admin/users")
@admin_required
def admin_users():
    db = get_db()
    query = request.args.get("q", "").strip()
    status = request.args.get("status", "all")
    role = request.args.get("role", "all")
    page = request.args.get("page", 1, type=int)

    where, params = ["1 = 1"], []
    if query:
        where.append("(u.username LIKE ? OR u.email LIKE ?)")
        params += [f"%{query}%", f"%{query}%"]
    if status in ("pending", "approved", "rejected", "banned"):
        where.append("u.status = ?")
        params.append(status)
    if role in ("user", "admin"):
        where.append("u.role = ?")
        params.append(role)
    clause = " AND ".join(where)

    total = db.execute(f"SELECT COUNT(*) AS n FROM users u WHERE {clause}",
                       params).fetchone()["n"]
    pg = paginate(page, total)
    rows = db.execute(
        f"SELECT u.*,"
        " (SELECT 1 FROM entitlements e WHERE e.user_id = u.id AND e.status = 'active' LIMIT 1) AS plan_active,"
        " (SELECT COUNT(*) FROM entitlements e WHERE e.user_id = u.id) AS plan_count"
        f" FROM users u WHERE {clause}"
        " ORDER BY plan_active DESC, plan_count DESC,"
        " CASE status WHEN 'pending' THEN 0 ELSE 1 END, u.id DESC"
        " LIMIT ? OFFSET ?", params + [pg["per_page"], pg["offset"]]).fetchall()

    # Per-user bot stats in one grouped query (no N+1).
    bot_stats = {}
    ids = [row["id"] for row in rows]
    if ids:
        marks = ",".join("?" * len(ids))
        for stat in db.execute(
                "SELECT user_id, COUNT(*) AS total,"
                " SUM(CASE WHEN status = 'online' THEN 1 ELSE 0 END) AS playing,"
                " SUM(CASE WHEN status = 'idle' THEN 1 ELSE 0 END) AS online,"
                " SUM(CASE WHEN status = 'offline' THEN 1 ELSE 0 END) AS offline,"
                " SUM(CASE WHEN status = 'banned' THEN 1 ELSE 0 END) AS banned"
                f" FROM bot_accounts WHERE user_id IN ({marks})"
                " GROUP BY user_id", ids):
            bot_stats[stat["user_id"]] = {
                key: int(stat[key] or 0) for key in
                ("total", "playing", "online", "offline", "banned")}
        for stat in db.execute(
                "SELECT user_id, COUNT(*) AS n FROM banned_ids"
                f" WHERE user_id IN ({marks}) GROUP BY user_id", ids):
            entry = bot_stats.setdefault(
                stat["user_id"], {"total": 0, "playing": 0, "online": 0,
                                  "offline": 0, "banned": 0})
            entry["banned"] += int(stat["n"] or 0)

    chip_counts = {
        "all": db.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"],
    }
    for key in ("pending", "approved", "rejected", "banned"):
        chip_counts[key] = db.execute(
            "SELECT COUNT(*) AS n FROM users WHERE status = ?",
            (key,)).fetchone()["n"]

    filters = clean_filters({"q": query, "status": status, "role": role})
    plans_by_user = {}
    if ids:
        marks = ",".join("?" * len(ids))
        for row in db.execute(
                f"SELECT user_id, status, has_like FROM entitlements"
                f" WHERE user_id IN ({marks}) ORDER BY id DESC", ids):
            plans_by_user.setdefault(row["user_id"], row)
    return render_template("admin/users.html", users=rows, pg=pg,
                           filters=filters, chip_counts=chip_counts,
                           current_status=status, current_role=role,
                           query=query, bot_stats=bot_stats,
                           plans=plans_by_user)


@app.route("/admin/users/<int:user_id>")
@admin_required
def admin_user_detail(user_id: int):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?",
                      (user_id,)).fetchone()
    if user is None:
        abort(404)
    submissions = db.execute(
        "SELECT * FROM submissions WHERE user_id = ? ORDER BY id DESC",
        (user_id,)).fetchall()
    logs = db.execute(
        "SELECT * FROM activity_log WHERE actor_id = ? ORDER BY id DESC"
        " LIMIT 1", (user_id,)).fetchall()
    bot = bot_counts(user_id)
    bot_logs = db.execute(
        "SELECT * FROM bot_logs WHERE user_id = ? ORDER BY id DESC LIMIT 20",
        (user_id,)).fetchall()
    run = db.execute(
        "SELECT * FROM match_runs WHERE user_id = ? ORDER BY id DESC LIMIT 1",
        (user_id,)).fetchone()
    job = _current_job(user_id, run)
    running = _runner_running(user_id)
    stopping = _runner_stopping(user_id)
    if job is not None and job["status"] in QUEUE_ACTIVE_STATUSES:
        running = True
        stopping = (stopping or job["status"] == "stopping"
                    or bool(job.get("cancel_requested")))
    b = _billing()
    plan = b.active_entitlement(db, user_id) or b.last_entitlement(db, user_id)
    plan_points = b.entitlement_points(db, plan) if plan is not None else 0
    return render_template("admin/user_detail.html", user=user,
                           submissions=submissions, logs=logs, bot=bot,
                           bot_logs=bot_logs, run=run, running=running,
                           stopping=stopping, job=job,
                           plan=plan, plan_points=plan_points,
                           plan_target=b.points_target(db),
                           pool_counts=b.user_pool_counts(db, user_id),
                           pool_batch=b.pool_batch_size(db))


@app.post("/admin/users/<int:user_id>/bots/upload")
@admin_required
def admin_user_bots_upload(user_id: int):
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?",
                        (user_id,)).fetchone()
    if target is None:
        abort(404)
    if _session_active(user_id):
        flash(f"Stop @{target['username']}'s running session before uploading"
              " new IDs.", "error")
        return redirect(url_for("admin_user_detail", user_id=user_id))

    file = request.files.get("accounts_file")
    raw = ""
    if file is not None and file.filename:
        raw = file.read().decode("utf-8-sig", "ignore")
    if not raw.strip():
        raw = request.form.get("accounts_json", "")

    try:
        result = _store_accounts(user_id, raw, unlimited=True)
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("admin_user_detail", user_id=user_id))

    log_activity(g.user, "bots.upload",
                 f"Admin uploaded {result['saved']} IDs for"
                 f" @{target['username']}")
    flash(upload_summary_text(result), "success")
    return redirect(url_for("admin_user_detail", user_id=user_id))


@app.post("/admin/users/<int:user_id>/bots/clear")
@admin_required
def admin_user_bots_clear(user_id: int):
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?",
                        (user_id,)).fetchone()
    if target is None:
        abort(404)
    if _session_active(user_id):
        flash(f"Stop @{target['username']}'s running session before deleting"
              " IDs.", "error")
        return redirect(url_for("admin_user_detail", user_id=user_id))
    db.execute("DELETE FROM bot_accounts WHERE user_id = ?", (user_id,))
    db.execute("DELETE FROM banned_ids WHERE user_id = ?", (user_id,))
    # Pool IDs go back to the shared pool so another user can get them.
    db.execute("UPDATE id_pool SET status = 'available', assigned_user_id = NULL,"
               " assigned_at = NULL WHERE assigned_user_id = ? AND status = 'assigned'",
               (user_id,))
    db.commit()
    log_activity(g.user, "bots.clear",
                 f"Admin cleared all uploaded IDs for @{target['username']}")
    flash(f"Deleted all uploaded IDs for @{target['username']}.", "info")
    return redirect(url_for("admin_user_detail", user_id=user_id))


@app.post("/admin/users/<int:user_id>/bots/<int:account_id>/delete")
@admin_required
def admin_user_bots_delete(user_id: int, account_id: int):
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?",
                        (user_id,)).fetchone()
    if target is None:
        abort(404)
    if _session_active(user_id):
        flash(f"Stop @{target['username']}'s running session before deleting"
              " IDs.", "error")
        return redirect(url_for("admin_user_detail", user_id=user_id))
    row = db.execute(
        "SELECT id, uid FROM bot_accounts WHERE id = ? AND user_id = ?",
        (account_id, user_id)).fetchone()
    if row is None:
        flash("That ID was not found in this user's list.", "error")
        return redirect(url_for("admin_user_detail", user_id=user_id))
    db.execute("DELETE FROM bot_accounts WHERE id = ? AND user_id = ?",
               (account_id, user_id))
    db.commit()
    log_activity(g.user, "bots.delete",
                 f"Admin deleted ID {row['uid']} for @{target['username']}")
    flash(f"ID {row['uid']} deleted for @{target['username']}.", "info")
    return redirect(url_for("admin_user_detail", user_id=user_id))


@app.route("/admin/users/<int:user_id>/action", methods=["POST"])
@admin_required
def admin_user_action(user_id: int):
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?",
                        (user_id,)).fetchone()
    if target is None:
        abort(404)

    action = request.form.get("action", "")
    reason = request.form.get("reason", "").strip()[:300]
    next_url = safe_next(request.form.get("next", "")) \
        or url_for("admin_users")
    me = g.user
    label = f"@{target['username']}"

    if action == "approve":
        db.execute("UPDATE users SET status = 'approved', status_reason ="
                   " NULL WHERE id = ?", (user_id,))
        log_activity(me, "user.approve", f"Approved {label}")
        flash(f"{label} approved.", "success")
    elif action == "reject":
        db.execute("UPDATE users SET status = 'rejected', status_reason = ?"
                   " WHERE id = ?", (reason or "No reason given.", user_id))
        purge_user_records(db, user_id, target["username"])
        log_activity(me, "user.reject",
                     f"Rejected {label}: {reason or 'no reason'}")
        flash(f"{label} rejected and all their IDs, logs and records were "
              "deleted.", "success")
    elif action == "ban":
        if target["id"] == me["id"]:
            flash("You cannot ban yourself.", "error")
        elif target["role"] == "admin" and admin_count() <= 1:
            flash("You cannot ban the last admin.", "error")
        else:
            db.execute("UPDATE users SET status = 'banned', status_reason = ?"
                       " WHERE id = ?", (reason or None, user_id))
            purge_user_records(db, user_id, target["username"])
            log_activity(me, "user.ban",
                         f"Banned {label}: {reason or 'no reason'}")
            flash(f"{label} banned and all their IDs, logs and records were "
                  "deleted.", "success")
    elif action == "unban":
        db.execute("UPDATE users SET status = 'approved', status_reason ="
                   " NULL WHERE id = ?", (user_id,))
        log_activity(me, "user.unban", f"Unbanned {label}")
        flash(f"{label} unbanned.", "success")
    elif action == "allow_like":
        db.execute("UPDATE users SET like_access = 1 WHERE id = ?", (user_id,))
        log_activity(me, "user.like_access", f"Allowed workshop like for {label}")
        flash(f"Workshop like allowed for {label}.", "success")
    elif action == "revoke_like":
        db.execute("UPDATE users SET like_access = 0 WHERE id = ?", (user_id,))
        log_activity(me, "user.like_revoke", f"Revoked workshop like for {label}")
        flash(f"Workshop like revoked for {label}.", "info")
    elif action == "set_limit":
        raw = request.form.get("id_limit", "").strip()
        try:
            val = int(raw)
        except (TypeError, ValueError):
            val = 0
        val = max(0, min(200000, val))
        db.execute("UPDATE users SET id_limit = ? WHERE id = ?",
                   (val or None, user_id))
        log_activity(me, "user.id_limit",
                     f"ID limit for {label}: {val or 'global default'}")
        flash(f"ID limit for {label} set to {val or 'global default'}.",
              "success")
    elif action == "promote":
        db.execute("UPDATE users SET role = 'admin', status = 'approved',"
                   " status_reason = NULL WHERE id = ?", (user_id,))
        log_activity(me, "user.promote", f"Promoted {label} to admin")
        flash(f"{label} is now an admin.", "success")
    elif action == "demote":
        if target["id"] == me["id"]:
            flash("You cannot demote yourself.", "error")
        elif target["role"] == "admin" and admin_count() <= 1:
            flash("You cannot demote the last admin.", "error")
        else:
            db.execute("UPDATE users SET role = 'user' WHERE id = ?",
                       (user_id,))
            log_activity(me, "user.demote", f"Demoted {label} to user")
            flash(f"{label} is now a regular user.", "success")
    elif action == "delete":
        if target["id"] == me["id"]:
            flash("You cannot delete your own account.", "error")
        elif target["role"] == "admin" and admin_count() <= 1:
            flash("You cannot delete the last admin.", "error")
        else:
            purge_user_records(db, user_id, target["username"],
                               delete_user=True)
            log_activity(me, "user.delete", f"Deleted {label} and all records")
            flash(f"{label} deleted with all their IDs, logs and records.",
                  "success")
            next_url = url_for("admin_users")
    elif action == "reset_password":
        new_password = request.form.get("new_password", "")
        if len(new_password) < MIN_PASSWORD:
            flash(f"New password must be at least {MIN_PASSWORD} characters.",
                  "error")
        else:
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                       (generate_password_hash(new_password), user_id))
            log_activity(me, "user.reset_password",
                         f"Reset password for {label}")
            flash(f"Password updated for {label}.", "success")
    else:
        abort(400)

    db.commit()
    return redirect(next_url)


# ─────────────────────────────────────────────────────────────────────
#  Admin: map code submissions
# ─────────────────────────────────────────────────────────────────────

@app.route("/admin/submissions")
@admin_required
def admin_submissions():
    db = get_db()
    b = _billing()
    status = request.args.get("status", "running")
    if status not in ("pending", "running", "completed"):
        status = "running"
    runs = db.execute(
        "SELECT r.*, u.username FROM match_runs r JOIN users u ON u.id = r.user_id"
        " WHERE r.status IN ('queued','starting','running','stopping')"
        " ORDER BY r.id DESC LIMIT 200").fetchall()
    ent_sql = (
        "SELECT e.*, u.username, COALESCE(NULLIF(e.current_map, ''),"
        " (SELECT map_code FROM match_runs r WHERE r.user_id = e.user_id"
        "  ORDER BY r.id DESC LIMIT 1)) AS map_code"
        " FROM entitlements e JOIN users u ON u.id = e.user_id"
        " WHERE e.status = ? ORDER BY e.id DESC LIMIT 200")
    active = db.execute(ent_sql, ("active",)).fetchall()
    done = db.execute(ent_sql, ("completed",)).fetchall()
    running_ids = {int(r["user_id"]) for r in runs}
    pending = [e for e in active if int(e["user_id"]) not in running_ids]
    playing = [e for e in active if int(e["user_id"]) in running_ids]
    points = {int(e["id"]): b.entitlement_points(db, e) for e in active}
    return render_template(
        "admin/submissions.html", status=status, runs=runs, playing=playing,
        pending=pending, done=done, points=points,
        counts={"pending": len(pending), "running": len(runs),
                "completed": len(done)})


@app.route("/admin/submissions/<int:submission_id>/action",
           methods=["POST"])
@admin_required
def admin_submission_action(submission_id: int):
    db = get_db()
    row = db.execute(
        "SELECT s.*, u.username FROM submissions s JOIN users u ON u.id ="
        " s.user_id WHERE s.id = ?", (submission_id,)).fetchone()
    if row is None:
        abort(404)

    action = request.form.get("action", "")
    note = request.form.get("admin_note", "").strip()[:300]
    transitions = {
        "approve": "approved",
        "reject": "rejected",
        "running": "running",
        "complete": "completed",
        "reopen": "pending",
    }
    if action not in transitions:
        abort(400)
    new_status = transitions[action]
    if action == "reject" and not note:
        note = "Rejected by admin."

    db.execute(
        "UPDATE submissions SET status = ?, admin_note = COALESCE(?,"
        " admin_note), handled_by = ?, updated_at = ? WHERE id = ?",
        (new_status, note or None, g.user["id"], now_str(), submission_id))
    db.commit()
    log_activity(g.user, f"submission.{action}",
                 f"{row['map_code']} (owner @{row['username']}) -> "
                 f"{new_status}")
    flash(f"Map code {row['map_code']} marked as {new_status}.", "success")

    next_url = safe_next(request.form.get("next", ""))
    return redirect(next_url or url_for("admin_submissions"))


# ─────────────────────────────────────────────────────────────────────
#  Admin: admins, logs, settings
# ─────────────────────────────────────────────────────────────────────

@app.route("/admin/admins", methods=["GET", "POST"])
@admin_required
def admin_admins():
    db = get_db()
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        error = None
        if not USERNAME_RE.match(username):
            error = ("Username must be 3-24 characters: letters, numbers, "
                     "dots, dashes or underscores.")
        elif email and not EMAIL_RE.match(email):
            error = "That email address does not look valid."
        elif len(password) < MIN_PASSWORD:
            error = f"Password must be at least {MIN_PASSWORD} characters."
        elif password != confirm:
            error = "Passwords do not match."
        elif db.execute("SELECT 1 FROM users WHERE username = ?",
                        (username,)).fetchone():
            error = "That username is already taken."
        if error:
            flash(error, "error")
        else:
            db.execute(
                "INSERT INTO users (username, email, password_hash, role,"
                " status, created_at) VALUES (?, ?, ?, 'admin', 'approved', ?)",
                (username, email or None, generate_password_hash(password),
                 now_str()))
            db.commit()
            log_activity(g.user, "admin.create",
                         f"Created admin @{username}")
            flash(f"Admin @{username} created. They can sign in through the "
                  "normal login page.", "success")
            return redirect(url_for("admin_admins"))

    admins = db.execute(
        "SELECT * FROM users WHERE role = 'admin' ORDER BY id").fetchall()
    return render_template("admin/admins.html", admins=admins)


@app.route("/admin/logs")
@admin_required
def admin_logs():
    db = get_db()
    query = request.args.get("q", "").strip()
    page = request.args.get("page", 1, type=int)

    where, params = ["1 = 1"], []
    if query:
        where.append("(actor_name LIKE ? OR action LIKE ? OR detail LIKE ?)")
        params += [f"%{query}%"] * 3
    clause = " AND ".join(where)

    total = db.execute(f"SELECT COUNT(*) AS n FROM activity_log WHERE"
                       f" {clause}", params).fetchone()["n"]
    pg = paginate(page, total, per_page=25)
    rows = db.execute(
        f"SELECT * FROM activity_log WHERE {clause} ORDER BY id DESC"
        " LIMIT ? OFFSET ?", params + [pg["per_page"], pg["offset"]]).fetchall()

    return render_template("admin/logs.html", logs=rows, pg=pg, query=query,
                           filters=clean_filters({"q": query}))


@app.route("/admin/logs/clear", methods=["POST"])
@admin_required
def admin_logs_clear():
    db = get_db()
    db.execute("DELETE FROM activity_log")
    db.commit()
    log_activity(g.user, "logs.clear", "Activity log cleared")
    flash("Activity log cleared.", "info")
    return redirect(url_for("admin_logs"))


@app.route("/admin/settings", methods=["GET", "POST"])
@admin_required
def admin_settings():
    if request.method == "POST":
        site_name = request.form.get("site_name", "").strip()[:40] \
            or "XNF CRAFTS"
        registration_open = \
            "1" if request.form.get("registration_open") == "on" else "0"
        maintenance_mode = \
            "1" if request.form.get("maintenance_mode") == "on" else "0"

        def _url_field(name):
            raw = request.form.get(name)
            if raw is None:
                # Field not in this form: keep what is already saved.
                return g.settings.get(name, "")
            raw = raw.strip()[:300]
            if not raw:
                return ""
            from resilience import validate_external_url
            return validate_external_url(raw, max_length=300)

        def _base_url_field(name):
            """A site base URL - same host checks, path optional, slashes clean."""
            raw = request.form.get(name)
            if raw is None:
                return g.settings.get(name, "")
            raw = raw.strip()[:300]
            if not raw:
                return ""
            from resilience import validate_external_url
            cleaned = validate_external_url(
                raw, max_length=320, require_path=False).rstrip("/")
            for suffix in ("/webhook/famgateway", "/webhook/FamGateway"):
                if cleaned.endswith(suffix):
                    cleaned = cleaned[:-len(suffix)]
            return cleaned

        try:
            like_url = _url_field("like_api_url")
        except ValueError as exc:
            like_url = g.settings.get("like_api_url", "")
            flash(f"Like API URL is invalid - old value kept: {exc}", "warning")

        save_setting("site_name", site_name)
        save_setting("registration_open", registration_open)
        save_setting("maintenance_mode", maintenance_mode)
        save_setting("like_api_url", like_url)

        # ── Plans, FamPay and ID pool settings ──
        def _num(name, default, lo, hi):
            # A missing/empty field keeps the CURRENT saved value instead of
            # overwriting it with a default - partial forms never lose data.
            raw = request.form.get(name)
            if raw is None or str(raw).strip() == "":
                try:
                    default = int(float(g.settings.get(name, default)))
                except (TypeError, ValueError):
                    pass
                raw = default
            try:
                val = int(float(raw))
            except (TypeError, ValueError):
                val = default
            return max(lo, min(hi, val))

        fampay_api_key = request.form.get("fampay_api_key", "").strip()[:300]
        if not fampay_api_key:
            # Blank keeps the existing key - the field shows a mask, not the key.
            fampay_api_key = g.settings.get("fampay_api_key", "")
        # Each URL is validated on its own: one bad field keeps its old value
        # and never blocks the rest of the form from saving.
        problems = []

        def _safe_url(name, base=False):
            try:
                return _base_url_field(name) if base else _url_field(name)
            except ValueError as exc:
                problems.append(f"{name.replace('_', ' ')}: {exc}")
                return g.settings.get(name, "")

        fampay_base_url = (_safe_url("fampay_base_url", base=True)
                           or "https://famgateway.in")
        public_base_url = _safe_url("public_base_url", base=True)
        id_check_api_url = (_safe_url("id_check_api_url")
                            or _billing().DEFAULT_ID_CHECK_API)
        if problems:
            flash("Saved, but invalid fields kept their old value - "
                  + " · ".join(problems)[:300], "warning")
        for key, value in (
                ("fampay_api_key", fampay_api_key),
                ("fampay_base_url", fampay_base_url),
                ("public_base_url", public_base_url),
                ("id_check_api_url", id_check_api_url),
                ("fampay_qr_minutes", str(_num(
                    "fampay_qr_minutes",
                    int(g.settings.get("fampay_qr_minutes") or 10), 1, 120))),
                ("pool_batch_size", str(_num("pool_batch_size", 600, 1, 20000))),
                ("pool_user_total", str(_num("pool_user_total", 1800, 1, 20000))),
                ("rotation_hours", str(_num("rotation_hours", 8, 1, 24))),
                ("pool_refill_threshold", str(_num("pool_refill_threshold", 500, 0, 20000))),
                ("points_target", str(_num("points_target", 60000, 1, 100000000))),
                ("id_check_interval_hours",
                 str(_num("id_check_interval_hours", 6, 1, 168))),
                ("plan_normal_price", str(_num("plan_normal_price", 500, 1, 10000000))),
                ("plan_like_price", str(_num("plan_like_price", 700, 1, 10000000))),
                ("plan_upgrade_price",
                 str(_num("plan_upgrade_price", 3200, 1, 10000000)))):
            save_setting(key, value)

        # ── Telegram backup bot & guide video ──
        tg_bot_token = request.form.get("tg_bot_token", "").strip()[:300]
        if not tg_bot_token:
            tg_bot_token = g.settings.get("tg_bot_token", "")
        tg_chat = re.sub(r"[^0-9-]", "",
                         request.form.get("tg_admin_chat_id", ""))[:40] \
            or g.settings.get("tg_admin_chat_id", "")
        tg_extra = re.sub(r"[^0-9,-]", "",
                          request.form.get("tg_extra_backup_chat_ids", ""))[:200]
        if "tg_extra_backup_chat_ids" not in request.form:
            tg_extra = g.settings.get("tg_extra_backup_chat_ids", "")
        tutorial_url = g.settings.get("tutorial_video_url", "")
        if "tutorial_video_url" in request.form:
            try:
                tutorial_url = _url_field("tutorial_video_url")
            except ValueError as exc:
                flash(f"Tutorial video URL invalid: {exc}", "error")
                return redirect(url_for("admin_settings"))
        # Unchecked checkboxes are absent from the form; the hidden marker
        # tells us the form really included the toggle (partial forms keep it).
        if "backup_enabled_present" in request.form:
            backup_enabled = "1" if request.form.get("backup_enabled") == "on" else "0"
        else:
            backup_enabled = g.settings.get("backup_enabled", "1")
        for key, value in (
                ("tg_bot_token", tg_bot_token),
                ("tg_admin_chat_id", tg_chat),
                ("tg_extra_backup_chat_ids", tg_extra),
                ("backup_enabled", backup_enabled),
                ("backup_interval_hours", str(_num("backup_interval_hours", 6, 1, 168))),
                ("tutorial_video_url", tutorial_url)):
            save_setting(key, value)
        log_activity(g.user, "settings.update",
                     f"Site settings updated (maintenance={maintenance_mode},"
                     f" registration={registration_open})")
        flash("Settings saved.", "success")
        return redirect(url_for("admin_settings"))

    return render_template("admin/settings.html")


@app.get("/admin/health")
@admin_required
def admin_health():
    """Admin-only JSON health: queue, workers, circuits and Redis state."""
    jq = _jobqueue()
    return jsonify({
        "queue": jq.health_snapshot(include_workers=True),
        "embedded_worker": _worker_status(),
        "redis": jq.get_redis().snapshot(),
        "time": now_str(),
    })


# ── Shared ID pool & plan orders (admin) ────────────────────────────────

@app.route("/admin/pool", methods=["GET", "POST"])
@admin_required
def admin_pool():
    db = get_db()
    b = _billing()
    if request.method == "POST":
        raw = request.form.get("accounts_json", "")
        file = request.files.get("accounts_file")
        if file is not None and file.filename:
            raw = file.read().decode("utf-8-sig", "ignore")
        accounts = b.parse_bulk_accounts(raw)
        if not accounts:
            flash("No valid IDs found (format: uid password or JSON).", "error")
        else:
            res = b.add_to_pool(db, accounts)
            log_activity(g.user, "pool.upload",
                         f"{res['added']} IDs added to the shared pool")
            flash(f"{res['added']} IDs added to the pool"
                  + (f" · {res['duplicates']} duplicates skipped" if res["duplicates"] else "")
                  + ".", "success")
        return redirect(url_for("admin_pool"))

    stats = b.pool_stats(db)
    rows = []
    for ent in db.execute(
            "SELECT e.*, u.username FROM entitlements e JOIN users u"
            " ON u.id = e.user_id WHERE e.status = 'active' ORDER BY e.id DESC"
            ).fetchall():
        rows.append({"ent": ent, "counts": b.user_pool_counts(db, ent["user_id"]),
                     "points": b.entitlement_points(db, ent),
                     "group": b.current_rotation_group(db, ent),
                     "groups": b.group_count(db)})
    paid_orders = db.execute(
        "SELECT COUNT(*) AS n, COALESCE(SUM(amount), 0) AS total FROM orders"
        " WHERE status = 'paid'").fetchone()
    return render_template("admin/pool.html", stats=stats, rows=rows,
                           check=b.check_state(),
                           paid_orders=paid_orders,
                           batch=b.pool_batch_size(db),
                           total=b.user_total(db),
                           rotation=b.rotation_hours(db),
                           threshold=b.pool_refill_threshold(db))


@app.post("/admin/pool/check")
@admin_required
def admin_pool_check():
    b = _billing()
    api = (g.settings.get("id_check_api_url")
           or b.DEFAULT_ID_CHECK_API).strip()
    started = b.start_check(api, str(DB_PATH))
    flash("ID check started - refresh the page to follow it."
          if started else "A check is already running.", "info")
    return redirect(url_for("admin_pool"))


@app.get("/admin/pool/check-status")
@admin_required
def admin_pool_check_status():
    return jsonify(_billing().check_state())


@app.post("/admin/users/<int:user_id>/refill")
@admin_required
def admin_user_refill(user_id: int):
    res = _billing().refill_user(get_db(), user_id, force=True)
    if res.get("refilled"):
        flash(f"{res['refilled']} IDs refilled · live {res['live']}.", "success")
    elif not res.get("ok"):
        flash(f"Refill failed: {res.get('reason')}.", "error")
    else:
        flash("No available IDs in the pool.", "info")
    return redirect(url_for("admin_user_detail", user_id=user_id))


@app.get("/admin/orders")
@admin_required
def admin_orders():
    db = get_db()
    base = ("SELECT o.*, u.username FROM orders o LEFT JOIN users u"
            " ON u.id = o.user_id WHERE ")
    paid = db.execute(base + "o.status = 'paid' ORDER BY o.id DESC LIMIT 100").fetchall()
    pending = db.execute(base + "o.status != 'paid' ORDER BY o.id DESC LIMIT 100").fetchall()
    ents = db.execute(
        "SELECT e.*, u.username FROM entitlements e LEFT JOIN users u"
        " ON u.id = e.user_id ORDER BY e.id DESC LIMIT 100").fetchall()
    return render_template("admin/orders.html", paid=paid, pending=pending,
                           ents=ents)


@app.post("/admin/orders/<int:order_id>/mark-paid")
@admin_required
def admin_order_mark_paid(order_id: int):
    """Resolve a payment manually (support ticket with a UTR)."""
    db = get_db()
    b = _billing()
    order = b.get_order(db, order_id)
    if order is None:
        abort(404)
    if order["status"] == "paid":
        flash("This order is already paid.", "info")
        return redirect(url_for("admin_orders"))
    utr = request.form.get("utr", "").strip()[:64]
    b.mark_order_paid(db, order, utr=utr, paid_via="admin")
    try:
        b.assign_ids(db, int(order["user_id"]), b.user_total(db))
    except Exception:
        pass
    log_activity(g.user, "order.mark_paid",
                 f"Order #{order_id} marked paid by admin (@{g.user['username']})")
    flash(f"Order #{order_id} marked paid - plan activated.", "success")
    return redirect(url_for("admin_orders"))


# ── Telegram backup & restore (admin) ──────────────────────────────────

@app.get("/admin/backup")
@admin_required
def admin_backup():
    db = get_db()
    rows = db.execute("SELECT * FROM backups ORDER BY id DESC LIMIT 1").fetchall()
    return render_template(
        "admin/backup.html", rows=rows,
        token_set=bool((g.settings.get("tg_bot_token") or "").strip()),
        chat_id=(g.settings.get("tg_admin_chat_id") or "").strip(),
        extra_chats=(g.settings.get("tg_extra_backup_chat_ids") or "").strip(),
        interval=g.settings.get("backup_interval_hours", "6"),
        enabled=g.settings.get("backup_enabled", "1") == "1")


@app.post("/admin/backup/send")
@admin_required
def admin_backup_send():
    t = _tgbackup()
    token = (g.settings.get("tg_bot_token") or "").strip()
    targets = t.chat_ids(dict(g.settings))
    try:
        res = t.send_backup_all(str(DB_PATH), token, targets)
    except Exception as exc:
        try:
            t.record_backup(str(DB_PATH), "manual", "", 0, "failed", str(exc))
        except Exception:
            pass
        flash(f"Backup could not be sent: {exc}", "error")
        return redirect(url_for("admin_backup"))
    status = "sent" if res["sent"] else "failed"
    t.record_backup(str(DB_PATH), "manual", res["filename"], res["size"], status,
                    "; ".join(res["failed"])[:400])
    if not res["sent"]:
        flash("Backup could not be sent to any chat: "
              + "; ".join(res["failed"])[:300], "error")
        return redirect(url_for("admin_backup"))
    log_activity(g.user, "backup.send", f"Backup sent to Telegram ({res['filename']})")
    flash(f"Backup sent to {len(res['sent'])} chat(s) ({res['filename']}, "
          f"{max(1, res['size'] // 1024)} KB)."
          + (f" Failed: {'; '.join(res['failed'])[:150]}" if res["failed"] else ""),
          "success")
    return redirect(url_for("admin_backup"))


@app.post("/admin/backup/restore")
@admin_required
def admin_backup_restore():
    file = request.files.get("backup_file")
    if file is None or not file.filename:
        flash("Choose a backup file (.zip or .db).", "error")
        return redirect(url_for("admin_backup"))
    content = file.read()
    t = _tgbackup()
    # Stop every running session before replacing the database.
    try:
        mgr = _load_runner().manager
        for owner in list(mgr.running_ids()):
            try:
                mgr.stop(owner, wait=3.0)
            except Exception:
                pass
    except Exception:
        pass
    try:
        res = t.restore_backup(str(DB_PATH), content)
    except Exception as exc:
        flash(f"Restore failed: {exc}", "error")
        return redirect(url_for("admin_backup"))
    try:
        t.record_backup(str(DB_PATH), "restore", file.filename, len(content),
                        "restored", res.get("safety_copy", ""))
    except Exception:
        pass
    flash("Restore complete! Your data is back - reload the page.", "success")
    return redirect(url_for("admin_backup"))


# ── Support tickets (admin) ────────────────────────────────────────────

@app.get("/admin/tickets")
@admin_required
def admin_tickets():
    db = get_db()
    status = request.args.get("status", "").strip()
    clause, params = "1 = 1", []
    if status in ("open", "resolved", "closed"):
        clause = "t.status = ?"
        params = [status]
    rows = db.execute(
        f"SELECT t.*, u.username FROM tickets t LEFT JOIN users u"
        f" ON u.id = t.user_id WHERE {clause}"
        " ORDER BY CASE t.status WHEN 'open' THEN 0 ELSE 1 END, t.id DESC"
        " LIMIT 200", params).fetchall()
    counts = {r["status"]: r["n"] for r in db.execute(
        "SELECT status, COUNT(*) AS n FROM tickets GROUP BY status")}
    return render_template("admin/tickets.html", rows=rows, status=status,
                           counts=counts)


@app.post("/admin/tickets/<int:ticket_id>/action")
@admin_required
def admin_ticket_action(ticket_id: int):
    action = request.form.get("action", "")
    if action not in ("open", "resolved", "closed"):
        abort(400)
    reply = request.form.get("admin_reply", "").strip()[:2000]
    db = get_db()
    cur = db.execute(
        "UPDATE tickets SET status = ?, admin_reply = COALESCE(NULLIF(?, ''),"
        " admin_reply), handled_by = ?, updated_at = ? WHERE id = ?",
        (action, reply, g.user["id"], now_str(), ticket_id))
    db.commit()
    if not cur.rowcount:
        abort(404)
    log_activity(g.user, "ticket.update", f"Ticket #{ticket_id} -> {action}")
    flash(f"Ticket #{ticket_id} marked {action}.", "success")
    return redirect(url_for("admin_tickets", status=request.form.get("status", "")))


@app.post("/admin/users/<int:user_id>/give-plan")
@admin_required
def admin_user_give_plan(user_id: int):
    db = get_db()
    b = _billing()
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    plan = b.parse_plan(request.form.get("plan", ""))
    if not plan:
        flash("Choose a plan.", "error")
        return redirect(url_for("admin_user_detail", user_id=user_id))
    if b.active_entitlement(db, user_id) is not None:
        flash(f"@{target['username']} already has an active plan.", "info")
        return redirect(url_for("admin_user_detail", user_id=user_id))
    stamp = now_str()
    cur = db.execute(
        "INSERT INTO orders (user_id, plan, amount, status, created_at, paid_at,"
        " paid_via) VALUES (?, ?, 0, 'paid', ?, ?, 'admin')",
        (user_id, plan, stamp, stamp))
    db.commit()
    order = b.get_order(db, cur.lastrowid)
    b.activate_entitlement(db, order)
    b.assign_ids(db, user_id, b.pool_batch_size(db))
    log_activity(g.user, "plan.give",
                 f"Admin gave {b.PLAN_LABELS[plan]} to @{target['username']}")
    flash(f"{b.PLAN_LABELS[plan]} @{target['username']} ko de diya.", "success")
    return redirect(url_for("admin_user_detail", user_id=user_id))


# ─────────────────────────────────────────────────────────────────────
#  Context, errors, headers
# ─────────────────────────────────────────────────────────────────────

@app.context_processor
def inject_globals():
    admin_counts = {"pending_users": 0, "open_subs": 0}
    if g.get("user") is not None and g.user["role"] == "admin":
        now_ts = time.time()
        cached = _ADMIN_COUNTS["data"]
        if cached is not None and now_ts - _ADMIN_COUNTS["ts"] < 5:
            admin_counts = dict(cached)
        else:
            try:
                db = get_db()
                admin_counts["pending_users"] = db.execute(
                    "SELECT COUNT(*) AS n FROM users WHERE status = 'pending'"
                ).fetchone()["n"]
                admin_counts["open_subs"] = db.execute(
                    "SELECT COUNT(*) AS n FROM submissions WHERE status IN"
                    " ('pending', 'approved', 'running')").fetchone()["n"]
                _ADMIN_COUNTS["data"] = dict(admin_counts)
                _ADMIN_COUNTS["ts"] = now_ts
            except sqlite3.Error:
                pass
    return {
        "current_user": g.get("user"),
        "site": g.get("settings") or DEFAULT_SETTINGS,
        "csrf_token": csrf_token,
        "admin_counts": admin_counts,
        "asset_version": ASSET_VERSION,
        "year": datetime.now().year,
    }


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
@app.errorhandler(500)
def handle_error(exc):
    code = getattr(exc, "code", 400) or 400
    if code >= 500:
        try:
            app.logger.error("Unhandled error: %r", exc, exc_info=True)
        except Exception:
            pass
        code = 500
    messages = {
        400: ("Bad request", getattr(exc, "description", None)
              or "The request could not be processed."),
        403: ("Access denied",
              "You do not have permission to open this page."),
        404: ("Page not found",
              "The page you are looking for does not exist."),
        413: ("Too large",
              "That upload is too large. Try splitting the JSON into smaller "
              "files (uploads are capped at 32 MB per request)."),
        500: ("Something went wrong",
              "An unexpected error occurred. Please try again."),
    }
    title, message = messages.get(code, ("Something went wrong",
                                         "Please try again."))
    return render_template("error.html", code=code, title=title,
                           message=message), code


@app.after_request
def compress_response(response):
    """gzip text responses (HTML / JSON / CSS / JS) when the client asks."""
    if response.direct_passthrough or response.status_code != 200:
        return response
    if "gzip" not in (request.headers.get("Accept-Encoding") or "").lower():
        return response
    ctype = (response.headers.get("Content-Type") or "").lower()
    if not any(kind in ctype for kind in ("text/", "application/json",
                                         "application/javascript",
                                         "application/xml")):
        return response
    data = response.get_data()
    if len(data) < 800:
        return response
    packed = gzip.compress(data, 6)
    if len(packed) >= len(data):
        return response
    response.set_data(packed)
    response.headers["Content-Encoding"] = "gzip"
    response.headers["Vary"] = "Accept-Encoding"
    response.headers["Content-Length"] = str(len(packed))
    return response


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(), microphone=(), camera=(), payment=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data: https://i.ytimg.com; "
        "frame-src https://www.youtube.com https://www.youtube-nocookie.com; "
        "connect-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; "
        "frame-ancestors 'none'")
    if request.is_secure or os.environ.get("XNF_HTTPS") == "1":
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


# ─────────────────────────────────────────────────────────────────────
#  Entry point
# ─────────────────────────────────────────────────────────────────────

def _reset_admin_password() -> None:
    import getpass
    with app.app_context():
        db = get_db()
        admins = db.execute(
            "SELECT * FROM users WHERE role = 'admin' ORDER BY id").fetchall()
        if not admins:
            print("No admin exists yet. Start the site and open /admin/setup.")
            return
        print("Admin accounts:")
        for admin in admins:
            print(f"  #{admin['id']}  {admin['username']}")
        username = input("Admin username: ").strip()
        row = db.execute(
            "SELECT * FROM users WHERE username = ? AND role = 'admin'",
            (username,)).fetchone()
        if row is None:
            print("No admin with that username.")
            return
        password = getpass.getpass("New password: ")
        confirm = getpass.getpass("Confirm new password: ")
        if len(password) < MIN_PASSWORD:
            print(f"Password must be at least {MIN_PASSWORD} characters.")
            return
        if password != confirm:
            print("Passwords do not match.")
            return
        db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                   (generate_password_hash(password), row["id"]))
        db.commit()
        print(f"Password updated for admin '{username}'.")


def _raise_nofile(limit: int = 65536) -> None:
    """Raise the open-file limit so huge bot runs never hit socket limits."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
        if soft < want:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except Exception:
        pass


def main() -> None:
    _raise_nofile()
    parser = argparse.ArgumentParser(description="XNF CRAFTS web console")
    # Pterodactyl (and most panels) inject SERVER_PORT/SERVER_HOST env vars -
    # use them automatically so "python app.py" just works on the panel.
    _env_port = os.environ.get("SERVER_PORT")
    parser.add_argument(
        "--host",
        default=os.environ.get("SERVER_HOST")
        or ("0.0.0.0" if _env_port else "127.0.0.1"))
    parser.add_argument("--port", type=int,
                        default=int(_env_port) if _env_port else 5000)
    parser.add_argument("--reset-admin-password", action="store_true",
                        help="change an admin password from the console")
    args = parser.parse_args()

    with app.app_context():
        init_db()

    if args.reset_admin_password:
        _reset_admin_password()
        return

    # Telegram bot menu (Backup / Upload) - only in the real server process.
    if os.environ.get("XNF_TG_BOT", "1").strip() != "0":
        try:
            _tgbackup().start_bot_listener(str(DB_PATH))
        except Exception as exc:
            app.logger.warning("Telegram bot listener did not start: %s", exc)

    print(f"\n  XNF CRAFTS running on http://{args.host}:{args.port}"
          f"\n  First run? Open http://{args.host}:{args.port}/admin/setup"
          f" to create the admin account.\n")
    app.run(host=args.host, port=args.port, debug=False, threaded=True,
            use_reloader=False)


def _start_embedded_worker() -> None:
    """Start the in-process job worker (disable with XNF_EMBEDDED_WORKER=0)."""
    if os.environ.get("XNF_EMBEDDED_WORKER", "1").strip() == "0":
        return
    try:
        import worker
        worker.start_embedded_worker()
    except Exception as exc:  # never block the web app on the worker
        app.logger.warning("Embedded worker did not start: %s", exc)


def _start_pool_monitor() -> None:
    """Refill IDs / complete plans in the background (daemon thread)."""
    if os.environ.get("XNF_POOL_MONITOR", "1").strip() == "0":
        return
    try:
        _billing().start_pool_monitor(str(DB_PATH))
    except Exception as exc:
        app.logger.warning("ID pool monitor did not start: %s", exc)


def _start_backup_scheduler() -> None:
    """Telegram auto-backup every N hours (daemon thread, settings-driven)."""
    if os.environ.get("XNF_TG_BACKUP", "1").strip() == "0":
        return
    try:
        _tgbackup().start_scheduler(str(DB_PATH))
    except Exception as exc:
        app.logger.warning("Telegram backup scheduler did not start: %s", exc)


def _start_rotation_monitor() -> None:
    """8-hour ID rotation + auto-restart for paid plans (daemon thread)."""
    if os.environ.get("XNF_ROTATION", "1").strip() == "0":
        return

    def _loop():
        time.sleep(20)
        while True:
            try:
                with app.app_context():
                    _rotation_tick()
            except Exception:
                pass
            time.sleep(60)

    threading.Thread(target=_loop, name="xnf-rotation", daemon=True).start()


with app.app_context():
    init_db()
_start_embedded_worker()
_start_pool_monitor()
_start_backup_scheduler()
_start_rotation_monitor()

if __name__ == "__main__":
    main()
