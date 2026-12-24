"""Telegram backup delivery and database restore for XNF CRAFTS.

The bot only ever SENDS backups to the configured admin chat - there is no
update listener, so it can never reply to a group, channel or other user.
"""

from __future__ import annotations

import io
import json
import os
import sqlite3
import tempfile
import threading
import time
import zipfile

import requests

TG_API = "https://api.telegram.org"
BACKUP_DB_NAME = "xnfcrafts.db"
BACKUP_SUMMARY_NAME = "backup_summary.json"
SQLITE_MAGIC = b"SQLite format 3\x00"


class TgError(Exception):
    """Telegram / backup problem that can be shown to the admin."""


# ─────────────────────────────────────────────────────────────────────
#  Telegram Bot API (send-only)
# ─────────────────────────────────────────────────────────────────────

def _api(token: str, method: str) -> str:
    token = (token or "").strip()
    if not token:
        raise TgError("Telegram bot token is not set.")
    return f"{TG_API}/bot{token}/{method}"


def get_me(token: str, timeout: float = 20.0) -> dict:
    try:
        resp = requests.get(_api(token, "getMe"), timeout=timeout)
        data = resp.json()
    except requests.RequestException as exc:
        raise TgError(f"Could not connect to Telegram: {exc}") from exc
    except ValueError as exc:
        raise TgError("Telegram ne galat response diya") from exc
    if not data.get("ok"):
        raise TgError(f"Invalid bot token: {data.get('description', 'error')}")
    return data.get("result") or {}


def send_message(token: str, chat_id: str, text: str, timeout: float = 30.0) -> dict:
    try:
        resp = requests.post(_api(token, "sendMessage"),
                             data={"chat_id": str(chat_id), "text": text[:4000]},
                             timeout=timeout)
        data = resp.json()
    except requests.RequestException as exc:
        raise TgError(f"Telegram message failed: {exc}") from exc
    except ValueError as exc:
        raise TgError("Telegram ne galat response diya") from exc
    if not data.get("ok"):
        raise TgError(f"Telegram message failed: {data.get('description', 'error')}")
    return data.get("result") or {}


def send_document(token: str, chat_id: str, filename: str, content: bytes,
                  caption: str = "", timeout: float = 120.0,
                  parse_mode: str = "") -> dict:
    files = {"document": (filename, content, "application/octet-stream")}
    data = {"chat_id": str(chat_id)}
    if caption:
        data["caption"] = caption[:1000]
        if parse_mode:
            data["parse_mode"] = parse_mode
    try:
        resp = requests.post(_api(token, "sendDocument"), data=data, files=files,
                             timeout=timeout)
        payload = resp.json()
    except requests.RequestException as exc:
        raise TgError(f"Telegram backup send failed: {exc}") from exc
    except ValueError as exc:
        raise TgError("Telegram returned an invalid response") from exc
    if not payload.get("ok"):
        raise TgError(
            f"Telegram backup send failed: {payload.get('description', 'error')}")
    return payload.get("result") or {}


def call_api(token: str, method: str, params: dict | None = None,
             timeout: float = 60.0) -> object:
    try:
        resp = requests.post(_api(token, method), data=params or {}, timeout=timeout)
        payload = resp.json()
    except requests.RequestException as exc:
        raise TgError(f"Telegram request failed: {exc}") from exc
    except ValueError as exc:
        raise TgError("Telegram returned an invalid response") from exc
    if not payload.get("ok"):
        raise TgError(f"Telegram {method} failed: {payload.get('description', 'error')}")
    return payload.get("result")


# ─────────────────────────────────────────────────────────────────────
#  Backup building
# ─────────────────────────────────────────────────────────────────────

def _open(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


def _snapshot(db_path: str, target: str) -> None:
    """Consistent online copy of a live SQLite DB (safe during writes)."""
    src = _open(db_path)
    try:
        dst = sqlite3.connect(target)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()


def summarise(db_path: str) -> dict:
    """Human-readable summary: users, plans, points, purchases and dates."""
    db = _open(db_path)
    try:
        counts = {}
        for table in ("users", "bot_accounts", "orders", "entitlements",
                      "id_pool", "match_runs"):
            try:
                counts[table] = db.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
            except sqlite3.Error:
                counts[table] = 0
        users = []
        for row in db.execute(
                "SELECT id, username, role, status, created_at FROM users"
                " ORDER BY id").fetchall():
            ent = db.execute(
                "SELECT * FROM entitlements WHERE user_id = ? ORDER BY id DESC"
                " LIMIT 1", (row["id"],)).fetchone()
            points, plan, plan_status = 0, "", ""
            if ent is not None:
                plan = ent["plan"]
                plan_status = ent["status"]
                played = db.execute(
                    "SELECT COALESCE(SUM(matches_joined), 0) AS n FROM bot_accounts"
                    " WHERE user_id = ?", (row["id"],)).fetchone()["n"]
                points = max(0, int(ent["carry_points"] or 0) + int(played or 0)
                             - int(ent["baseline_joined"] or 0))
                if ent["status"] == "completed":
                    points = int(ent["target_points"] or points)
            orders = [dict(o) for o in db.execute(
                "SELECT plan, amount, status, created_at, paid_at FROM orders"
                " WHERE user_id = ? ORDER BY id", (row["id"],)).fetchall()]
            users.append({
                "id": row["id"], "username": row["username"],
                "role": row["role"], "status": row["status"],
                "created_at": row["created_at"],
                "plan": plan, "plan_status": plan_status, "points": points,
                "orders": orders,
            })
        return {"created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "counts": counts, "users": users}
    finally:
        db.close()


def build_backup(db_path: str) -> tuple[str, bytes, dict]:
    """Return (filename, zip bytes, summary)."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    filename = f"xnfcrafts-backup-{stamp}.zip"
    tmpdir = tempfile.mkdtemp(prefix="xnf_bkp_")
    snap = os.path.join(tmpdir, BACKUP_DB_NAME)
    try:
        _snapshot(db_path, snap)
        summary = summarise(snap)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            zf.write(snap, BACKUP_DB_NAME)
            zf.writestr(BACKUP_SUMMARY_NAME,
                        json.dumps(summary, indent=2, ensure_ascii=False))
        return filename, buf.getvalue(), summary
    finally:
        try:
            os.remove(snap)
        except OSError:
            pass
        try:
            os.rmdir(tmpdir)
        except OSError:
            pass


def backup_caption(summary: dict) -> str:
    counts = summary.get("counts") or {}
    return ("<b><i>XNF CRAFTS backup</i></b>\n"
            f"<i>Users: {counts.get('users', 0)} · IDs: {counts.get('bot_accounts', 0)}"
            f" · Orders: {counts.get('orders', 0)} · Plans: {counts.get('entitlements', 0)}"
            f" · Pool: {counts.get('id_pool', 0)}</i>\n"
            f"<i>Time: {summary.get('created_at', '')}</i>\n"
            "<i>Restore: Admin panel → Backup → Restore.</i>")


def chat_ids(settings: dict) -> list[str]:
    """Admin DM(s) + the backup group - nothing else ever receives messages."""
    ids: list[str] = []
    for raw in (settings.get("tg_admin_chat_id", ""),
                settings.get("tg_extra_backup_chat_ids", "")):
        for part in str(raw).replace(";", ",").split(","):
            part = part.strip()
            if part and part not in ids:
                ids.append(part)
    return ids


def admin_ids(settings: dict) -> list[str]:
    """Private admin chats allowed to use the bot buttons (no groups)."""
    return [cid for cid in chat_ids(settings) if not cid.startswith("-")]


def send_backup_all(db_path: str, token: str, targets: list[str]) -> dict:
    filename, content, summary = build_backup(db_path)
    sent, failed = [], []
    for target in targets:
        try:
            send_document(token, target, filename, content,
                          backup_caption(summary), parse_mode="HTML")
            sent.append(target)
        except Exception as exc:
            failed.append(f"{target}: {exc}")
    return {"filename": filename, "size": len(content), "summary": summary,
            "sent": sent, "failed": failed}


def send_backup(db_path: str, token: str, chat_id: str) -> dict:
    filename, content, summary = build_backup(db_path)
    send_document(token, chat_id, filename, content, backup_caption(summary))
    return {"filename": filename, "size": len(content), "summary": summary}


# ─────────────────────────────────────────────────────────────────────
#  Restore
# ─────────────────────────────────────────────────────────────────────

def extract_db_bytes(content: bytes) -> bytes:
    """Accept a .zip backup or a raw .db file and return SQLite bytes."""
    if not content:
        raise TgError("The file is empty.")
    if content[:4] == b"PK\x03\x04":
        try:
            zf = zipfile.ZipFile(io.BytesIO(content))
        except zipfile.BadZipFile as exc:
            raise TgError("The ZIP backup is corrupted.") from exc
        names = zf.namelist()
        target = next((n for n in names if n.endswith(".db")), None)
        if target is None:
            raise TgError("No .db backup found in the ZIP.")
        return zf.read(target)
    return content


def validate_db_bytes(content: bytes) -> None:
    data = extract_db_bytes(content)
    if not data.startswith(SQLITE_MAGIC):
        raise TgError("This is not a SQLite database file.")
    tmpdir = tempfile.mkdtemp(prefix="xnf_restore_")
    path = os.path.join(tmpdir, "check.db")
    try:
        with open(path, "wb") as fh:
            fh.write(data)
        db = _open(path)
        try:
            tables = {r["name"] for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
            missing = {"users", "settings"} - tables
            if missing:
                raise TgError(
                    "The backup is missing required tables: " + ", ".join(sorted(missing)))
        finally:
            db.close()
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
        try:
            os.rmdir(tmpdir)
        except OSError:
            pass


def restore_backup(db_path: str, content: bytes, *, keep_copy: bool = True) -> dict:
    """Replace the live DB with the uploaded backup (validated first)."""
    validate_db_bytes(content)
    data = extract_db_bytes(content)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    safety = ""
    if keep_copy:
        safety = os.path.join(
            os.path.dirname(db_path) or ".", f"pre_restore_{stamp}.db")
        _snapshot(db_path, safety)
    tmpdir = tempfile.mkdtemp(prefix="xnf_restore_")
    src_path = os.path.join(tmpdir, "upload.db")
    try:
        with open(src_path, "wb") as fh:
            fh.write(data)
        src = _open(src_path)
        try:
            dst = _open(db_path)
            try:
                dst.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()
        # Migrate an older backup to the current schema.
        db = _open(db_path)
        try:
            import schema as schema_mod
            schema_mod.ensure_schema(db, stamp=time.strftime("%Y-%m-%d %H:%M:%S"))
        finally:
            db.close()
    finally:
        try:
            os.remove(src_path)
        except OSError:
            pass
        try:
            os.rmdir(tmpdir)
        except OSError:
            pass
    return {"restored_at": stamp, "safety_copy": safety}


# ─────────────────────────────────────────────────────────────────────
#  Scheduler
# ─────────────────────────────────────────────────────────────────────

_SCHEDULER_LOCK = threading.Lock()
_SCHEDULER_STARTED = {"v": False}


def last_backup_at(db_path: str) -> float:
    try:
        db = _open(db_path)
        try:
            row = db.execute(
                "SELECT value FROM settings WHERE key = 'last_backup_epoch'"
            ).fetchone()
            if row is not None and row["value"]:
                return float(row["value"])
            row = db.execute(
                "SELECT created_at FROM backups WHERE status = 'sent'"
                " ORDER BY id DESC LIMIT 1").fetchone()
        finally:
            db.close()
    except (sqlite3.Error, ValueError):
        return 0.0
    if row is None or not row["created_at"]:
        return 0.0
    try:
        return time.mktime(time.strptime(row["created_at"], "%Y-%m-%d %H:%M:%S"))
    except ValueError:
        return 0.0


def record_backup(db_path: str, kind: str, filename: str, size: int,
                  status: str, detail: str = "") -> None:
    db = _open(db_path)
    try:
        db.execute(
            "INSERT INTO backups (kind, filename, size, status, detail, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (kind, filename[:200], int(size or 0), status[:30], (detail or "")[:500],
             time.strftime("%Y-%m-%d %H:%M:%S")))
        # History shows only the latest entry - older ones are removed.
        db.execute("DELETE FROM backups WHERE id != (SELECT MAX(id) FROM backups)")
        if status == "sent":
            db.execute(
                "INSERT INTO settings (key, value) VALUES ('last_backup_epoch', ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(time.time()),))
        db.commit()
    finally:
        db.close()


def start_scheduler(db_path: str, interval_check: int = 60) -> None:
    """Send a backup to the admin every N hours (settings-driven).

    The first scheduled backup happens one interval after process start, so
    short-lived test processes never message Telegram.
    """
    with _SCHEDULER_LOCK:
        if _SCHEDULER_STARTED["v"]:
            return
        _SCHEDULER_STARTED["v"] = True
    started = time.time()

    def _loop():
        while True:
            time.sleep(interval_check)
            try:
                db = _open(db_path)
                try:
                    settings = {r["key"]: r["value"] for r in db.execute(
                        "SELECT key, value FROM settings")}
                finally:
                    db.close()
                if (settings.get("backup_enabled") or "1") != "1":
                    continue
                token = (settings.get("tg_bot_token") or "").strip()
                targets = chat_ids(settings)
                if not token or not targets:
                    continue
                try:
                    hours = max(1, int(settings.get("backup_interval_hours") or 6))
                except ValueError:
                    hours = 6
                last = max(last_backup_at(db_path), started - hours * 3600 + 60)
                if time.time() - last < hours * 3600:
                    continue
                try:
                    res = send_backup_all(db_path, token, targets)
                    status = "sent" if res["sent"] else "failed"
                    detail = "" if not res["failed"] else "; ".join(res["failed"])[:400]
                    record_backup(db_path, "auto", res["filename"], res["size"],
                                  status, detail)
                except Exception as exc:
                    record_backup(db_path, "auto", "", 0, "failed", str(exc))
            except Exception:
                continue

    threading.Thread(target=_loop, name="xnf-tg-backup", daemon=True).start()

# ─────────────────────────────────────────────────────────────────────
#  Bot menu & listener (admin-only buttons)
# ─────────────────────────────────────────────────────────────────────

MENU_KEYBOARD = {"inline_keyboard": [[
    {"text": "Backup User Data", "callback_data": "xnf:backup", "style": "primary"},
    {"text": "Upload User Backup", "callback_data": "xnf:upload", "style": "primary"},
]]}


def _html(text: str) -> str:
    import html as _html_mod
    return _html_mod.escape(text or "")


def send_styled(token: str, chat_id: str, text: str,
                keyboard: dict | None = None) -> object:
    params = {"chat_id": str(chat_id),
              "text": f"<b><i>{_html(text)}</i></b>",
              "parse_mode": "HTML"}
    if keyboard is not None:
        params["reply_markup"] = json.dumps(keyboard)
    return call_api(token, "sendMessage", params)


def send_menu(token: str, chat_id: str) -> None:
    call_api(token, "sendMessage", {
        "chat_id": str(chat_id),
        "text": "<b><i>XNF CRAFTS bot</i></b>\n<i>Choose an action:</i>",
        "parse_mode": "HTML",
        "reply_markup": json.dumps(MENU_KEYBOARD),
    })


def _read_settings(db_path: str) -> dict:
    db = _open(db_path)
    try:
        return {r["key"]: r["value"] for r in db.execute("SELECT key, value FROM settings")}
    finally:
        db.close()


def _update_offset(db_path: str, value: int | None = None) -> int:
    db = _open(db_path)
    try:
        if value is not None:
            db.execute("INSERT INTO settings (key, value) VALUES ('tg_update_offset', ?)"
                       " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                       (str(int(value)),))
            db.commit()
        row = db.execute("SELECT value FROM settings WHERE key = 'tg_update_offset'"
                         ).fetchone()
        return int(row["value"]) if row else 0
    finally:
        db.close()


def start_bot_listener(db_path: str) -> threading.Event:
    """Poll Telegram and serve the two admin buttons.

    Only private chats of the configured admin ids are ever answered - the
    group only receives backups, and everybody else is ignored silently.
    """
    stop = threading.Event()

    def _handle(token: str, settings: dict, upd: dict) -> None:
        admins = admin_ids(settings)
        cq = upd.get("callback_query")
        if cq:
            chat_id = str((((cq.get("message") or {}).get("chat")) or {}).get("id", ""))
            if chat_id not in admins:
                return
            data = cq.get("data") or ""
            try:
                call_api(token, "answerCallbackQuery",
                         {"callback_query_id": cq["id"]})
            except Exception:
                pass
            if data == "xnf:backup":
                send_styled(token, chat_id, "Building the backup - sending now…")
                res = send_backup_all(db_path, token, chat_ids(settings))
                record_backup(db_path, "manual", res["filename"], res["size"],
                              "sent" if res["sent"] else "failed",
                              "" if not res["failed"] else "; ".join(res["failed"])[:400])
                if res["sent"]:
                    send_styled(token, chat_id,
                                f"Backup sent ✅ ({res['filename']}, "
                                f"{max(1, res['size'] // 1024)} KB)")
                else:
                    send_styled(token, chat_id,
                                "Backup could not be sent: "
                                + "; ".join(res["failed"])[:200])
            elif data == "xnf:upload":
                send_styled(token, chat_id,
                            "Send the backup file (.zip or .db) and I will restore it.")
            return
        msg = upd.get("message") or {}
        chat = msg.get("chat") or {}
        chat_id = str(chat.get("id", ""))
        if chat.get("type") != "private" or chat_id not in admins:
            return
        doc = msg.get("document")
        if doc:
            try:
                info = call_api(token, "getFile", {"file_id": doc["file_id"]})
                file_path = info.get("file_path")
                url = f"https://api.telegram.org/file/bot{token}/{file_path}"
                resp = requests.get(url, timeout=180)
                if resp.status_code != 200 or not resp.content:
                    raise TgError("file download failed")
                restore_backup(db_path, resp.content)
                record_backup(db_path, "restore",
                              doc.get("file_name") or "telegram-upload",
                              len(resp.content), "restored", "restored from Telegram")
                send_styled(token, chat_id,
                            "Restore complete ✅ - your data is back.")
            except Exception as exc:
                send_styled(token, chat_id, f"Restore failed: {str(exc)[:180]}")
            return
        text = (msg.get("text") or "").strip().lower()
        if text.startswith(("/start", "/menu", "/backup")):
            send_menu(token, chat_id)
        elif text.startswith("/upload"):
            send_styled(token, chat_id,
                        "Send the backup file (.zip or .db) and I will restore it.")

    def _loop():
        while not stop.wait(1):
            try:
                settings = _read_settings(db_path)
            except Exception:
                continue
            token = (settings.get("tg_bot_token") or "").strip()
            if not token:
                time.sleep(5)
                continue
            try:
                updates = call_api(
                    token, "getUpdates",
                    {"offset": _update_offset(db_path) or "", "timeout": 25,
                     "allowed_updates": json.dumps(["message", "callback_query"])},
                    timeout=40)
            except Exception:
                time.sleep(5)
                continue
            for upd in updates or []:
                try:
                    _handle(token, settings, upd)
                except Exception:
                    pass
                try:
                    _update_offset(db_path, int(upd["update_id"]) + 1)
                except Exception:
                    pass

    threading.Thread(target=_loop, name="xnf-tg-bot", daemon=True).start()
    return stop
