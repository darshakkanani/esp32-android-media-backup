"""
db.py — PixelVault Persistent Database Layer (PostgreSQL + SQLite)
==================================================================
Supports:
  - PostgreSQL (local or remote) when DATABASE_URL is set.
  - SQLite fallback at backups/pixelvault.db when unset.

Stores all backup data types:
  - users               : accounts, password hashes, per-user backup tokens
  - devices             : registered Android devices per user
  - backup_files        : metadata, SHA-256, version, optional binary blob
  - backup_json_records : raw JSON payloads (contacts/sms/mms/call_logs/device_info/apps/etc.)
  - contacts            : normalized contact rows extracted from contacts JSON
  - messages            : normalized SMS/MMS rows extracted from sms/mms JSON
  - call_logs           : normalized call history rows extracted from call_logs JSON
  - sha256_manifest     : chain-of-custody SHA-256 index
  - activity_logs       : audit/activity trail per user
  - acquisition_reports : snapshot summaries (global and per-user)
  - backup_checkpoints  : incremental backup checkpoint state
"""

from __future__ import annotations

import hmac
import json
import logging
import mimetypes
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator, Optional

log = logging.getLogger("server.db")

_INIT_LOCK = threading.Lock()
_INITIALIZED = False
_ENGINE = "sqlite"
_SQLITE_PATH: Optional[Path] = None
_DATABASE_URL = ""
_PG_DRIVER = None  # "psycopg" or "psycopg2"

DB_MAX_BLOB_MB = int(os.environ.get("DB_MAX_BLOB_MB", "25"))


def _now_iso() -> str:
    return datetime.utcnow().isoformat() + "Z"


def _normalize_pg_url(url: str) -> str:
    if url.startswith("postgres://"):
        return "postgresql://" + url[len("postgres://"):]
    return url


def _detect_engine(backup_dir: Path) -> None:
    global _ENGINE, _DATABASE_URL, _SQLITE_PATH, _PG_DRIVER
    raw_url = os.environ.get("DATABASE_URL", "").strip()
    if raw_url:
        url = _normalize_pg_url(raw_url)
        try:
            import psycopg  # noqa: F401
            _PG_DRIVER = "psycopg"
            _ENGINE = "postgresql"
            _DATABASE_URL = url
            return
        except ImportError:
            pass
        try:
            import psycopg2  # noqa: F401
            _PG_DRIVER = "psycopg2"
            _ENGINE = "postgresql"
            _DATABASE_URL = url
            return
        except ImportError:
            log.warning(
                "DATABASE_URL is set but neither psycopg nor psycopg2 is installed; "
                "falling back to SQLite."
            )

    _ENGINE = "sqlite"
    sqlite_override = os.environ.get("SQLITE_PATH", "").strip()
    _SQLITE_PATH = Path(sqlite_override) if sqlite_override else (backup_dir / "pixelvault.db")
    _SQLITE_PATH.parent.mkdir(parents=True, exist_ok=True)


def _ph() -> str:
    """Return parameter placeholder for the active SQL engine."""
    return "%s" if _ENGINE == "postgresql" else "?"


def _sql(query: str) -> str:
    """Convert `?` placeholders in queries to `%s` when using PostgreSQL."""
    if _ENGINE == "postgresql":
        return query.replace("?", "%s")
    return query


@contextmanager
def _connect() -> Iterator[Any]:
    if _ENGINE == "postgresql":
        if _PG_DRIVER == "psycopg":
            import psycopg
            conn = psycopg.connect(_DATABASE_URL)
        else:
            import psycopg2
            conn = psycopg2.connect(_DATABASE_URL)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    else:
        assert _SQLITE_PATH is not None
        conn = sqlite3.connect(str(_SQLITE_PATH), timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def _rows_to_dicts(cursor: Any, rows: list[Any]) -> list[dict[str, Any]]:
    if not rows:
        return []
    if _ENGINE == "sqlite":
        return [dict(r) for r in rows]
    cols = [d[0] for d in cursor.description]
    return [dict(zip(cols, r)) for r in rows]


def _schema_statements() -> list[str]:
    if _ENGINE == "postgresql":
        pk = "BIGSERIAL PRIMARY KEY"
        blob = "BYTEA"
        bigint = "BIGINT"
    else:
        pk = "INTEGER PRIMARY KEY AUTOINCREMENT"
        blob = "BLOB"
        bigint = "INTEGER"

    return [
        f"""
        CREATE TABLE IF NOT EXISTS users (
            user_id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            backup_token TEXT UNIQUE NOT NULL,
            session_version INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS devices (
            id {pk},
            user_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            label TEXT DEFAULT '',
            model TEXT DEFAULT '',
            android_version TEXT DEFAULT '',
            registered_at TEXT NOT NULL,
            metadata_json TEXT DEFAULT '{{}}',
            UNIQUE(user_id, device_id)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS backup_files (
            id {pk},
            user_id TEXT NOT NULL,
            device_id TEXT NOT NULL DEFAULT 'default',
            category TEXT NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            stored_rel TEXT NOT NULL,
            orig_path TEXT DEFAULT '',
            mime_type TEXT DEFAULT 'application/octet-stream',
            size_bytes {bigint} NOT NULL DEFAULT 0,
            orig_size {bigint} DEFAULT 0,
            sha256 TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 1,
            client_mtime TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            content_blob {blob},
            UNIQUE(user_id, device_id, stored_rel)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_backup_files_user_cat ON backup_files(user_id, category)",
        "CREATE INDEX IF NOT EXISTS idx_backup_files_sha ON backup_files(user_id, sha256)",
        f"""
        CREATE TABLE IF NOT EXISTS backup_json_records (
            id {pk},
            user_id TEXT NOT NULL,
            device_id TEXT NOT NULL DEFAULT 'default',
            category TEXT NOT NULL,
            subdir TEXT NOT NULL,
            filename TEXT NOT NULL,
            device_label TEXT DEFAULT 'unknown',
            record_count INTEGER NOT NULL DEFAULT 0,
            sha256 TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            received_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_backup_json_user_cat ON backup_json_records(user_id, category)",
        f"""
        CREATE TABLE IF NOT EXISTS contacts (
            id {pk},
            user_id TEXT NOT NULL,
            device_id TEXT NOT NULL DEFAULT 'default',
            name TEXT NOT NULL,
            number TEXT NOT NULL DEFAULT '',
            source_file TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_contacts_user ON contacts(user_id)",
        f"""
        CREATE TABLE IF NOT EXISTS messages (
            id {pk},
            user_id TEXT NOT NULL,
            device_id TEXT NOT NULL DEFAULT 'default',
            msg_type TEXT DEFAULT 'sms',
            address TEXT DEFAULT '',
            body TEXT DEFAULT '',
            direction TEXT DEFAULT '',
            msg_date TEXT DEFAULT '',
            raw_json TEXT DEFAULT '{{}}',
            source_file TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_messages_user ON messages(user_id)",
        f"""
        CREATE TABLE IF NOT EXISTS call_logs (
            id {pk},
            user_id TEXT NOT NULL,
            device_id TEXT NOT NULL DEFAULT 'default',
            number TEXT DEFAULT '',
            contact_name TEXT DEFAULT '',
            call_type TEXT DEFAULT '',
            duration_sec INTEGER DEFAULT 0,
            call_date TEXT DEFAULT '',
            raw_json TEXT DEFAULT '{{}}',
            source_file TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_call_logs_user ON call_logs(user_id)",
        f"""
        CREATE TABLE IF NOT EXISTS sha256_manifest (
            id {pk},
            user_id TEXT NOT NULL,
            device_id TEXT NOT NULL DEFAULT 'default',
            sha256 TEXT NOT NULL,
            stored_rel TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_manifest_user_dev ON sha256_manifest(user_id, device_id)",
        f"""
        CREATE TABLE IF NOT EXISTS activity_logs (
            id {pk},
            user_id TEXT NOT NULL,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_activity_user ON activity_logs(user_id)",
        f"""
        CREATE TABLE IF NOT EXISTS acquisition_reports (
            id {pk},
            scope TEXT NOT NULL,
            total_files INTEGER NOT NULL DEFAULT 0,
            total_bytes {bigint} NOT NULL DEFAULT 0,
            known_hashes INTEGER NOT NULL DEFAULT 0,
            report_json TEXT NOT NULL,
            generated_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_reports_scope ON acquisition_reports(scope)",
        f"""
        CREATE TABLE IF NOT EXISTS backup_checkpoints (
            id {pk},
            user_id TEXT NOT NULL,
            device_id TEXT NOT NULL DEFAULT 'default',
            checkpoint_json TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(user_id, device_id)
        )
        """,
    ]


def init_db(backup_dir: Path, users_file: Optional[Path] = None) -> str:
    """Initialize the database schema and optionally migrate legacy users.json."""
    global _INITIALIZED
    with _INIT_LOCK:
        _detect_engine(backup_dir)
        with _connect() as conn:
            cur = conn.cursor()
            for stmt in _schema_statements():
                cur.execute(stmt)
            if _ENGINE == "postgresql":
                cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 1")
        if _ENGINE == "sqlite":
            # Safe migration for existing SQLite databases missing session_version
            try:
                with _connect() as conn:
                    conn.execute("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1")
            except Exception:
                pass
        _INITIALIZED = True
        log.info(
            "Database initialized (engine=%s%s)",
            _ENGINE,
            f", path={_SQLITE_PATH}" if _ENGINE == "sqlite" else f", driver={_PG_DRIVER}",
        )
    if users_file is not None and users_file.exists():
        migrated = migrate_legacy_users(users_file)
        if migrated:
            log.info("Migrated %d legacy user(s) from users.json into database", migrated)
    return _ENGINE


def get_engine() -> str:
    return _ENGINE


def is_db_only() -> bool:
    """Return True when backups must be stored and served solely from the database."""
    val = os.environ.get("DB_ONLY_STORAGE", "").strip().lower()
    return val in ("1", "true", "yes", "on")


# ── Users ─────────────────────────────────────────────────────────────────────

def migrate_legacy_users(users_file: Path) -> int:
    if not users_file.exists():
        return 0
    try:
        data = json.loads(users_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return 0
    except Exception:
        return 0
    existing = load_users()
    count = 0
    for username, info in data.items():
        if not isinstance(info, dict) or username in existing:
            continue
        uid = info.get("user_id")
        pw_hash = info.get("password_hash")
        token = info.get("backup_token")
        if not (uid and pw_hash and token):
            continue
        save_user(username, info)
        count += 1
    return count


def load_users() -> dict[str, dict[str, Any]]:
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute("SELECT user_id, username, password_hash, backup_token, session_version, created_at FROM users")
        rows = _rows_to_dicts(cur, cur.fetchall())
    result: dict[str, dict[str, Any]] = {}
    for r in rows:
        result[r["username"]] = {
            "user_id": r["user_id"],
            "password_hash": r["password_hash"],
            "backup_token": r["backup_token"],
            "session_version": int(r.get("session_version") or 1),
            "created_at": r["created_at"],
        }
    return result


def save_user(username: str, info: dict[str, Any]) -> None:
    created = info.get("created_at") or _now_iso()
    sver = int(info.get("session_version") or 1)
    with _connect() as conn:
        cur = conn.cursor()
        if _ENGINE == "postgresql":
            cur.execute(
                """
                INSERT INTO users (user_id, username, password_hash, backup_token, session_version, created_at)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (username) DO UPDATE SET
                    password_hash = EXCLUDED.password_hash,
                    backup_token = EXCLUDED.backup_token,
                    session_version = EXCLUDED.session_version
                """,
                (info["user_id"], username, info["password_hash"], info["backup_token"], sver, created),
            )
        else:
            cur.execute(
                """
                INSERT INTO users (user_id, username, password_hash, backup_token, session_version, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    password_hash = excluded.password_hash,
                    backup_token = excluded.backup_token,
                    session_version = excluded.session_version
                """,
                (info["user_id"], username, info["password_hash"], info["backup_token"], sver, created),
            )


def bump_session_version(user_id: str) -> int:
    """Increment a user's session_version to invalidate all existing sessions immediately."""
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            _sql("UPDATE users SET session_version = COALESCE(session_version, 1) + 1 WHERE user_id = ?"),
            (user_id,),
        )
        cur.execute(_sql("SELECT session_version FROM users WHERE user_id = ?"), (user_id,))
        row = cur.fetchone()
    return int(row[0]) if row else 1


def user_category_summary(user_id: str) -> dict[str, dict[str, Any]]:
    """Aggregate backup file & JSON record counts strictly scoped to one user_id."""
    summary: dict[str, dict[str, Any]] = {}
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            _sql(
                """
                SELECT category, stored_name, size_bytes, created_at
                FROM backup_files
                WHERE user_id = ?
                ORDER BY id DESC
                """
            ),
            (user_id,),
        )
        for r in _rows_to_dicts(cur, cur.fetchall()):
            cat = r["category"]
            ent = summary.setdefault(cat, {"count": 0, "size_bytes": 0, "files": [], "last_upload": None})
            ent["count"] += 1
            ent["size_bytes"] += int(r.get("size_bytes") or 0)
            if len(ent["files"]) < 10:
                ent["files"].append(r["stored_name"])
            ts = r.get("created_at") or ""
            if ts and (not ent["last_upload"] or ts > ent["last_upload"]):
                ent["last_upload"] = ts

        cur.execute(
            _sql(
                """
                SELECT subdir, filename, received_at
                FROM backup_json_records
                WHERE user_id = ?
                ORDER BY id DESC
                """
            ),
            (user_id,),
        )
        for r in _rows_to_dicts(cur, cur.fetchall()):
            cat = r["subdir"]
            ent = summary.setdefault(cat, {"count": 0, "size_bytes": 0, "files": [], "last_upload": None})
            ent["count"] += 1
            if len(ent["files"]) < 10:
                ent["files"].append(r["filename"])
            ts = r.get("received_at") or ""
            if ts and (not ent["last_upload"] or ts > ent["last_upload"]):
                ent["last_upload"] = ts
    return summary


def save_all_users(users: dict[str, dict[str, Any]]) -> None:
    for username, info in users.items():
        if isinstance(info, dict):
            save_user(username, info)


def find_user_by_token(token: str) -> Optional[dict[str, Any]]:
    if not token:
        return None
    for username, info in load_users().items():
        bt = info.get("backup_token", "")
        if bt and hmac.compare_digest(token, bt):
            return {"username": username, **info}
    return None


# ── Devices ───────────────────────────────────────────────────────────────────

def upsert_device(user_id: str, profile: dict[str, Any]) -> None:
    device_id = profile.get("device_id", "default")
    meta = json.dumps(profile, ensure_ascii=False)
    reg = profile.get("registered_at") or _now_iso()
    with _connect() as conn:
        cur = conn.cursor()
        if _ENGINE == "postgresql":
            cur.execute(
                """
                INSERT INTO devices (user_id, device_id, label, model, android_version, registered_at, metadata_json)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (user_id, device_id) DO UPDATE SET
                    label = EXCLUDED.label,
                    model = EXCLUDED.model,
                    android_version = EXCLUDED.android_version,
                    metadata_json = EXCLUDED.metadata_json
                """,
                (
                    user_id,
                    device_id,
                    profile.get("label", ""),
                    profile.get("model", ""),
                    profile.get("android_version", ""),
                    reg,
                    meta,
                ),
            )
        else:
            cur.execute(
                """
                INSERT INTO devices (user_id, device_id, label, model, android_version, registered_at, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, device_id) DO UPDATE SET
                    label = excluded.label,
                    model = excluded.model,
                    android_version = excluded.android_version,
                    metadata_json = excluded.metadata_json
                """,
                (
                    user_id,
                    device_id,
                    profile.get("label", ""),
                    profile.get("model", ""),
                    profile.get("android_version", ""),
                    reg,
                    meta,
                ),
            )


def delete_device(user_id: str, device_id: str) -> None:
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(_sql("DELETE FROM devices WHERE user_id = ? AND device_id = ?"), (user_id, device_id))


# ── Backup Files ──────────────────────────────────────────────────────────────

def record_backup_file(
    *,
    user_id: str,
    device_id: str = "default",
    category: str,
    original_name: str,
    stored_name: str,
    stored_rel: str,
    orig_path: str = "",
    size_bytes: int = 0,
    orig_size: int = 0,
    sha256: str = "",
    version: int = 1,
    client_mtime: str = "",
    file_path: Optional[Path] = None,
    raw_bytes: Optional[bytes] = None,
) -> None:
    mime_type, _ = mimetypes.guess_type(original_name)
    mime_type = mime_type or "application/octet-stream"
    blob: Optional[bytes] = raw_bytes
    if blob is None and file_path is not None and file_path.exists():
        if is_db_only() or size_bytes <= max(0, DB_MAX_BLOB_MB) * 1024 * 1024:
            try:
                blob = file_path.read_bytes()
            except Exception:
                blob = None

    now = _now_iso()
    with _connect() as conn:
        cur = conn.cursor()
        if _ENGINE == "postgresql":
            import psycopg
            blob_param = blob if _PG_DRIVER != "psycopg" else blob
            if _PG_DRIVER == "psycopg2" and blob is not None:
                import psycopg2
                blob_param = psycopg2.Binary(blob)
            cur.execute(
                """
                INSERT INTO backup_files (
                    user_id, device_id, category, original_name, stored_name, stored_rel,
                    orig_path, mime_type, size_bytes, orig_size, sha256, version,
                    client_mtime, created_at, content_blob
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (user_id, device_id, stored_rel) DO UPDATE SET
                    sha256 = EXCLUDED.sha256,
                    size_bytes = EXCLUDED.size_bytes,
                    version = EXCLUDED.version,
                    content_blob = COALESCE(EXCLUDED.content_blob, backup_files.content_blob)
                """,
                (
                    user_id, device_id, category, original_name, stored_name, stored_rel,
                    orig_path, mime_type, size_bytes, orig_size or size_bytes, sha256,
                    version, client_mtime, now, blob_param,
                ),
            )
        else:
            cur.execute(
                """
                INSERT INTO backup_files (
                    user_id, device_id, category, original_name, stored_name, stored_rel,
                    orig_path, mime_type, size_bytes, orig_size, sha256, version,
                    client_mtime, created_at, content_blob
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, device_id, stored_rel) DO UPDATE SET
                    sha256 = excluded.sha256,
                    size_bytes = excluded.size_bytes,
                    version = excluded.version,
                    content_blob = COALESCE(excluded.content_blob, backup_files.content_blob)
                """,
                (
                    user_id, device_id, category, original_name, stored_name, stored_rel,
                    orig_path, mime_type, size_bytes, orig_size or size_bytes, sha256,
                    version, client_mtime, now, sqlite3.Binary(blob) if blob is not None else None,
                ),
            )


def get_backup_file_blob(user_id: str, file_id: str) -> Optional[dict[str, Any]]:
    name = Path(file_id).name
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            _sql(
                """
                SELECT stored_name, original_name, mime_type, content_blob, size_bytes
                FROM backup_files
                WHERE user_id = ? AND (stored_rel = ? OR stored_name = ?)
                  AND content_blob IS NOT NULL
                ORDER BY id DESC LIMIT 1
                """
            ),
            (user_id, file_id, name),
        )
        rows = _rows_to_dicts(cur, cur.fetchall())
    if not rows:
        return None
    row = rows[0]
    raw = row.get("content_blob")
    if isinstance(raw, memoryview):
        raw = raw.tobytes()
    row["content_blob"] = raw
    return row


# ── JSON Backup Records + Normalized Tables ───────────────────────────────────

def record_json_backup(
    *,
    user_id: str,
    device_id: str = "default",
    category: str,
    subdir: str,
    filename: str,
    device_label: str = "unknown",
    sha256: str = "",
    data: Any,
    payload: dict[str, Any],
) -> None:
    now = payload.get("received_at") or _now_iso()
    count = int(payload.get("count", len(data) if isinstance(data, list) else 1))
    payload_str = json.dumps(payload, ensure_ascii=False)

    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            _sql(
                """
                INSERT INTO backup_json_records (
                    user_id, device_id, category, subdir, filename,
                    device_label, record_count, sha256, payload_json, received_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """
            ),
            (user_id, device_id, category, subdir, filename, device_label, count, sha256, payload_str, now),
        )

        # Auto-extract normalized records for structured querying
        if isinstance(data, list):
            if category == "contacts":
                for item in data:
                    if not isinstance(item, dict):
                        continue
                    cur.execute(
                        _sql(
                            """
                            INSERT INTO contacts (user_id, device_id, name, number, source_file, created_at)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """
                        ),
                        (
                            user_id,
                            device_id,
                            str(item.get("name") or "Unknown"),
                            str(item.get("number") or item.get("phone") or ""),
                            filename,
                            now,
                        ),
                    )
            elif category in ("sms", "mms"):
                for item in data:
                    if not isinstance(item, dict):
                        continue
                    cur.execute(
                        _sql(
                            """
                            INSERT INTO messages (
                                user_id, device_id, msg_type, address, body,
                                direction, msg_date, raw_json, source_file, created_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """
                        ),
                        (
                            user_id,
                            device_id,
                            category,
                            str(item.get("address") or item.get("number") or item.get("sender") or ""),
                            str(item.get("body") or item.get("text") or ""),
                            str(item.get("type") or item.get("direction") or ""),
                            str(item.get("date") or item.get("received") or ""),
                            json.dumps(item, ensure_ascii=False),
                            filename,
                            now,
                        ),
                    )
            elif category == "call_logs":
                for item in data:
                    if not isinstance(item, dict):
                        continue
                    try:
                        dur = int(item.get("duration") or item.get("duration_sec") or 0)
                    except (TypeError, ValueError):
                        dur = 0
                    cur.execute(
                        _sql(
                            """
                            INSERT INTO call_logs (
                                user_id, device_id, number, contact_name, call_type,
                                duration_sec, call_date, raw_json, source_file, created_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """
                        ),
                        (
                            user_id,
                            device_id,
                            str(item.get("number") or item.get("phone") or ""),
                            str(item.get("name") or item.get("contact_name") or ""),
                            str(item.get("type") or item.get("call_type") or ""),
                            dur,
                            str(item.get("date") or item.get("timestamp") or ""),
                            json.dumps(item, ensure_ascii=False),
                            filename,
                            now,
                        ),
                    )


def get_json_backup_payload(user_id: str, file_id: str) -> Optional[dict[str, Any]]:
    name = Path(file_id).name
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            _sql(
                """
                SELECT payload_json FROM backup_json_records
                WHERE user_id = ? AND (filename = ? OR (subdir || '/' || filename) = ?)
                ORDER BY id DESC LIMIT 1
                """
            ),
            (user_id, name, file_id),
        )
        row = cur.fetchone()
    if not row:
        return None
    raw = row[0] if not isinstance(row, sqlite3.Row) else row["payload_json"]
    try:
        return json.loads(raw)
    except Exception:
        return None


# ── SHA-256 Manifest ──────────────────────────────────────────────────────────

def append_manifest(user_id: str, device_id: str, sha256: str, stored_rel: str) -> None:
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            _sql(
                """
                INSERT INTO sha256_manifest (user_id, device_id, sha256, stored_rel, created_at)
                VALUES (?, ?, ?, ?, ?)
                """
            ),
            (user_id, device_id or "default", sha256, stored_rel, _now_iso()),
        )


def load_manifest(user_id: str, device_id: str = "default") -> dict[str, str]:
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            _sql(
                """
                SELECT sha256, stored_rel FROM sha256_manifest
                WHERE user_id = ? AND device_id = ?
                ORDER BY id ASC
                """
            ),
            (user_id, device_id or "default"),
        )
        rows = _rows_to_dicts(cur, cur.fetchall())
    return {r["sha256"]: r["stored_rel"] for r in rows}


# ── Activity Logs ─────────────────────────────────────────────────────────────

def append_activity(user_id: str, username: str, action: str, detail: str = "") -> None:
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            _sql(
                """
                INSERT INTO activity_logs (user_id, username, action, detail, created_at)
                VALUES (?, ?, ?, ?, ?)
                """
            ),
            (user_id, username, action, detail, _now_iso()),
        )


def load_activity(user_id: str, limit: int = 25) -> list[dict[str, Any]]:
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            _sql(
                """
                SELECT created_at AS timestamp, user_id, username, action, detail
                FROM activity_logs
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT ?
                """
            ),
            (user_id, max(1, min(int(limit), 500))),
        )
        return _rows_to_dicts(cur, cur.fetchall())


# ── Acquisition Reports & Checkpoints ─────────────────────────────────────────

def save_acquisition_report(scope: str, summary: dict[str, Any]) -> None:
    totals = summary.get("totals") or {}
    total_files = int(totals.get("files", 0))
    total_bytes = int(round(float(totals.get("size_mb", 0)) * 1_048_576))
    known_hashes = int(totals.get("known_hashes", 0))
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            _sql(
                """
                INSERT INTO acquisition_reports (
                    scope, total_files, total_bytes, known_hashes, report_json, generated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """
            ),
            (scope, total_files, total_bytes, known_hashes, json.dumps(summary, ensure_ascii=False), _now_iso()),
        )


def upsert_checkpoint(user_id: str, device_id: str, checkpoint: dict[str, Any]) -> None:
    now = _now_iso()
    cp_json = json.dumps(checkpoint, ensure_ascii=False)
    with _connect() as conn:
        cur = conn.cursor()
        if _ENGINE == "postgresql":
            cur.execute(
                """
                INSERT INTO backup_checkpoints (user_id, device_id, checkpoint_json, updated_at)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (user_id, device_id) DO UPDATE SET
                    checkpoint_json = EXCLUDED.checkpoint_json,
                    updated_at = EXCLUDED.updated_at
                """,
                (user_id, device_id or "default", cp_json, now),
            )
        else:
            cur.execute(
                """
                INSERT INTO backup_checkpoints (user_id, device_id, checkpoint_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id, device_id) DO UPDATE SET
                    checkpoint_json = excluded.checkpoint_json,
                    updated_at = excluded.updated_at
                """,
                (user_id, device_id or "default", cp_json, now),
            )


# ── Purge User Data ───────────────────────────────────────────────────────────

def delete_user_data(user_id: str) -> None:
    tables = (
        "backup_files",
        "backup_json_records",
        "contacts",
        "messages",
        "call_logs",
        "sha256_manifest",
        "devices",
        "backup_checkpoints",
        "activity_logs",
    )
    with _connect() as conn:
        cur = conn.cursor()
        for tbl in tables:
            cur.execute(_sql(f"DELETE FROM {tbl} WHERE user_id = ?"), (user_id,))
        cur.execute(_sql("DELETE FROM acquisition_reports WHERE scope = ?"), (user_id,))


# ── Status & Query APIs ───────────────────────────────────────────────────────

def db_status(user_id: Optional[str] = None) -> dict[str, Any]:
    try:
        tables = (
            "users",
            "devices",
            "backup_files",
            "backup_json_records",
            "contacts",
            "messages",
            "call_logs",
            "sha256_manifest",
            "activity_logs",
            "acquisition_reports",
            "backup_checkpoints",
        )
        counts: dict[str, int] = {}
        with _connect() as conn:
            cur = conn.cursor()
            for tbl in tables:
                if user_id and tbl in (
                    "devices", "backup_files", "backup_json_records",
                    "contacts", "messages", "call_logs", "sha256_manifest",
                    "activity_logs", "backup_checkpoints",
                ):
                    cur.execute(_sql(f"SELECT COUNT(*) FROM {tbl} WHERE user_id = ?"), (user_id,))
                else:
                    cur.execute(f"SELECT COUNT(*) FROM {tbl}")
                row = cur.fetchone()
                counts[tbl] = int(row[0]) if row else 0
        return {
            "ok": True,
            "engine": _ENGINE,
            "max_blob_mb": DB_MAX_BLOB_MB,
            "tables": counts,
        }
    except Exception as exc:
        log.exception("Database status check failed")
        return {"ok": False, "engine": _ENGINE, "error": str(exc)}


def query_records(
    user_id: str,
    record_type: str = "files",
    category: str = "",
    q: str = "",
    limit: int = 100,
) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 500))
    like_q = f"%{q.strip()}%" if q.strip() else ""
    with _connect() as conn:
        cur = conn.cursor()
        if record_type == "json":
            sql = """
                SELECT id, device_id, category, subdir, filename, device_label,
                       record_count, sha256, received_at
                FROM backup_json_records
                WHERE user_id = ?
            """
            params: list[Any] = [user_id]
            if category:
                sql += " AND (category = ? OR subdir = ?)"
                params.extend([category, category])
            if like_q:
                sql += " AND (filename LIKE ? OR category LIKE ? OR device_label LIKE ?)"
                params.extend([like_q, like_q, like_q])
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
        elif record_type == "contacts":
            sql = "SELECT id, device_id, name, number, source_file, created_at FROM contacts WHERE user_id = ?"
            params = [user_id]
            if like_q:
                sql += " AND (name LIKE ? OR number LIKE ?)"
                params.extend([like_q, like_q])
            sql += " ORDER BY name ASC LIMIT ?"
            params.append(limit)
        elif record_type == "messages":
            sql = """
                SELECT id, device_id, msg_type, address, body, direction, msg_date, source_file, created_at
                FROM messages WHERE user_id = ?
            """
            params = [user_id]
            if category:
                sql += " AND msg_type = ?"
                params.append(category)
            if like_q:
                sql += " AND (address LIKE ? OR body LIKE ?)"
                params.extend([like_q, like_q])
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
        elif record_type == "call_logs":
            sql = """
                SELECT id, device_id, number, contact_name, call_type, duration_sec, call_date, source_file, created_at
                FROM call_logs WHERE user_id = ?
            """
            params = [user_id]
            if like_q:
                sql += " AND (number LIKE ? OR contact_name LIKE ?)"
                params.extend([like_q, like_q])
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
        else:
            sql = """
                SELECT id, device_id, category, original_name, stored_name, stored_rel,
                       orig_path, mime_type, size_bytes, sha256, version, client_mtime,
                       created_at, (content_blob IS NOT NULL) AS stored_in_db
                FROM backup_files WHERE user_id = ?
            """
            params = [user_id]
            if category:
                sql += " AND category = ?"
                params.append(category)
            if like_q:
                sql += " AND (original_name LIKE ? OR stored_rel LIKE ? OR category LIKE ?)"
                params.extend([like_q, like_q, like_q])
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)

        cur.execute(_sql(sql), tuple(params))
        return _rows_to_dicts(cur, cur.fetchall())


def list_user_items(user_id: str, category: str = "") -> list[dict[str, Any]]:
    """List all files & JSON backups for a user directly from the database."""
    items: list[dict[str, Any]] = []
    with _connect() as conn:
        cur = conn.cursor()
        sql_f = """
            SELECT category, stored_name, size_bytes, created_at
            FROM backup_files
            WHERE user_id = ?
        """
        params_f: list[Any] = [user_id]
        if category:
            sql_f += " AND category = ?"
            params_f.append(category)
        sql_f += " ORDER BY id DESC"
        cur.execute(_sql(sql_f), tuple(params_f))
        for r in _rows_to_dicts(cur, cur.fetchall()):
            name = r["stored_name"]
            sz = int(r.get("size_bytes") or 0)
            ts = str(r.get("created_at") or "")
            items.append({
                "category": r["category"],
                "name": name,
                "ext": Path(name).suffix.lower().lstrip("."),
                "size_bytes": sz,
                "size_kb": round(sz / 1024, 1),
                "mtime": ts[:16].replace("T", " "),
            })

        sql_j = """
            SELECT subdir, filename, payload_json, received_at
            FROM backup_json_records
            WHERE user_id = ?
        """
        params_j: list[Any] = [user_id]
        if category:
            sql_j += " AND subdir = ?"
            params_j.append(category)
        sql_j += " ORDER BY id DESC"
        cur.execute(_sql(sql_j), tuple(params_j))
        for r in _rows_to_dicts(cur, cur.fetchall()):
            name = r["filename"]
            sz = len((r.get("payload_json") or "").encode("utf-8"))
            ts = str(r.get("received_at") or "")
            items.append({
                "category": r["subdir"],
                "name": name,
                "ext": Path(name).suffix.lower().lstrip("."),
                "size_bytes": sz,
                "size_kb": round(sz / 1024, 1),
                "mtime": ts[:16].replace("T", " "),
            })
    items.sort(key=lambda x: x["mtime"], reverse=True)
    return items


def get_latest_json_data(user_id: str, subdir: str) -> Any:
    """Return the parsed 'data' field from the most recent JSON backup in a subdir."""
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            _sql(
                """
                SELECT payload_json FROM backup_json_records
                WHERE user_id = ? AND subdir = ?
                ORDER BY id DESC LIMIT 1
                """
            ),
            (user_id, subdir),
        )
        row = cur.fetchone()
    if not row:
        return []
    raw = row[0] if not isinstance(row, sqlite3.Row) else row["payload_json"]
    try:
        payload = json.loads(raw)
        return payload.get("data") or []
    except Exception:
        return []


def iter_user_export_items(user_id: str, category: str = "") -> list[tuple[str, bytes]]:
    """Return (arc_path, bytes) pairs for all DB-stored files & JSON records of a user."""
    out: list[tuple[str, bytes]] = []
    seen: set[str] = set()
    cat_clean = category.strip().strip("/")
    with _connect() as conn:
        cur = conn.cursor()
        sql_f = """
            SELECT category, stored_name, stored_rel, content_blob
            FROM backup_files
            WHERE user_id = ? AND content_blob IS NOT NULL
        """
        params_f: list[Any] = [user_id]
        if cat_clean:
            sql_f += " AND (category = ? OR stored_rel LIKE ?)"
            params_f.extend([cat_clean, f"{cat_clean}/%"])
        cur.execute(_sql(sql_f), tuple(params_f))
        for r in _rows_to_dicts(cur, cur.fetchall()):
            arc = (r.get("stored_rel") or f"{r['category']}/{r['stored_name']}").lstrip("/")
            if arc in seen:
                continue
            blob = r.get("content_blob")
            if isinstance(blob, memoryview):
                blob = blob.tobytes()
            if blob is not None:
                out.append((arc, blob))
                seen.add(arc)

        sql_j = """
            SELECT subdir, filename, payload_json
            FROM backup_json_records
            WHERE user_id = ?
        """
        params_j: list[Any] = [user_id]
        if cat_clean:
            sql_j += " AND subdir = ?"
            params_j.append(cat_clean)
        cur.execute(_sql(sql_j), tuple(params_j))
        for r in _rows_to_dicts(cur, cur.fetchall()):
            arc = f"{r['subdir']}/{r['filename']}".lstrip("/")
            if arc in seen:
                continue
            raw = (r.get("payload_json") or "").encode("utf-8")
            out.append((arc, raw))
            seen.add(arc)
    return out
