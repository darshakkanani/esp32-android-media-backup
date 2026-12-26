#!/usr/bin/env python3
"""
server.py — macOS Full-Backup Receiver
=======================================
Receives ALL backup data uploaded by Termux running on Android.
The ESP32 (BLE HID keyboard) types the full backup shell script into Termux,
which then curls every category to this server via ngrok HTTPS.

No ADB required — the phone pushes everything to us over HTTPS.

HOW TO START (two Terminal tabs):
  Tab 1:  ngrok http 8019
  Tab 2:  cd server && python3 server.py

Configuration (environment variables or .env file):
  UPLOAD_TOKEN   Required auth header value (X-Backup-Token).
  BACKUP_DIR     Root directory for received files (default: ./Android_Full_Backup).

API endpoints — UPLOAD (called from Termux/curl):
  POST /upload                 Receive a media/document file (multipart)
  POST /upload/json            Receive contacts / SMS / call_logs / device_info (JSON body)

API endpoints — DASHBOARD:
  GET  /                       Full backup dashboard (HTML)
  GET  /health                 Liveness probe
  GET  /files                  Media gallery (HTML)
  GET  /download/<id>          Download a stored file
  GET  /report                 Audit report (HTML in a browser, JSON otherwise)
  GET  /report?format=json     JSON acquisition report
  GET  /payloads/<filename>    Serve shell scripts to Termux (no auth)
  GET  /apk/<filename>         Serve APK files for Termux install
"""

import io
import os
import re
import csv
import json
import uuid
import hmac
import shutil
import hashlib
import logging
import secrets
import time
import zipfile
import threading
import urllib.parse
import urllib.request
from pathlib import Path
from datetime import datetime, timedelta
from functools import wraps

try:
    import pyzipper
except ImportError:
    pyzipper = None

try:
    from PIL import Image, ExifTags
except ImportError:
    Image = None
    ExifTags = None

try:
    from reportlab.lib.pagesizes import letter
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False

import adb_backup
import adb_restore
import forensics
import adb_recover
import db

from flask import (
    Flask, Response, request, jsonify, g, session,
    redirect, url_for,
    send_from_directory, send_file,
    render_template_string, abort
)
from werkzeug.security import generate_password_hash, check_password_hash

# ── Configuration ──────────────────────────────────────────────────────────────

_BASE_DIR     = Path(__file__).resolve().parent
_PROJECT_ROOT = _BASE_DIR.parent
_DOTENV       = _BASE_DIR / ".env"

if _DOTENV.exists():
    with open(_DOTENV) as _f:
        for _line in _f:
            _line = _line.strip()
            if _line and not _line.startswith("#") and "=" in _line:
                _k, _, _v = _line.partition("=")
                os.environ.setdefault(_k.strip(), _v.strip())

UPLOAD_TOKEN  = os.environ.get("UPLOAD_TOKEN", "")
BACKUP_DIR    = Path(os.environ.get("BACKUP_DIR", str(_PROJECT_ROOT / "backups")))
PAYLOAD_DIR   = _PROJECT_ROOT / "client"
APK_DIR       = _PROJECT_ROOT / "client" / "apk"
PORT          = int(os.environ.get("PORT", 8019))
MAX_FILE_MB   = 500

# ── Category directories ───────────────────────────────────────────────────────
# File-based categories (uploaded via POST /upload as multipart)
FILE_CATEGORY_DIRS = {
    "DCIM":         "camera_dcim",
    "Pictures":     "pictures",
    "Screenshots":  "screenshots",
    "Wallpapers":   "wallpapers",
    "Movies":       "videos",
    "Audio":        "audio",
    "Ringtones":    "ringtones",
    "WhatsApp":     "whatsapp",
    "Telegram":     "telegram",
    "Downloads":    "downloads",
    "Documents":    "documents",
    "Archives":     "archives",
    "Ebooks":       "ebooks",
    "Other":        "other",
    "contacts":     "contacts",
    "APKs":         "apks",
    "Recovery":         "recovery",
    "Recovery_Photos":  "recovery/photos",
    "Recovery_Videos":  "recovery/videos",
    "Activity_Logs":    "activity_logs",
}

# JSON-based categories (uploaded via POST /upload/json)
JSON_CATEGORY_DIRS = {
    "contacts":         "contacts",
    "sms":              "sms",
    "mms":              "sms",
    "call_logs":        "call_logs",
    "device_info":      "device_info",
    "alarms_clock":     "alarms_clock",
    "apps":             "apps",
    "activity_logs":    "activity_logs",
    "app_usage_events": "activity_logs",
}

ALL_SUBDIRS = set(FILE_CATEGORY_DIRS.values()) | set(JSON_CATEGORY_DIRS.values()) | {"reports"}

# Allowed file extensions
ALLOWED_EXTS = {
    # Images
    ".jpg", ".jpeg", ".png", ".webp", ".heic", ".gif",
    ".bmp", ".tiff", ".tif", ".dng", ".raw", ".cr2", ".nef",
    # Video
    ".mp4", ".mov", ".avi", ".mkv", ".3gp", ".m4v", ".webm", ".ts", ".flv",
    # Audio
    ".mp3", ".m4a", ".wav", ".flac", ".aac", ".ogg", ".opus", ".wma", ".amr", ".3ga", ".m4b",
    # Documents & Contacts
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".csv", ".md", ".json", ".xml", ".vcf",
    # Archives & E-books & Maps
    ".zip", ".tar", ".gz", ".7z", ".rar",
    ".azw3", ".fb2", ".djvu", ".obf", ".mbtiles",
    # APK
    ".apk", ".xapk",
}

# ── Directory setup ────────────────────────────────────────────────────────────

_DB_ONLY_BOOT = os.environ.get("DB_ONLY_STORAGE", "").strip().lower() in ("1", "true", "yes", "on")
if not _DB_ONLY_BOOT:
    (BACKUP_DIR / "users").mkdir(parents=True, exist_ok=True)
    (BACKUP_DIR / "reports").mkdir(parents=True, exist_ok=True)
PAYLOAD_DIR.mkdir(parents=True, exist_ok=True)
APK_DIR.mkdir(parents=True, exist_ok=True)

_REPORT_DIR   = BACKUP_DIR / "reports"
_LOG_FILE     = _REPORT_DIR / "transfer.log"

# ── Logging ────────────────────────────────────────────────────────────────────

_LOG_HANDLERS: list[logging.Handler] = [logging.StreamHandler()]
if not _DB_ONLY_BOOT:
    _LOG_HANDLERS.append(logging.FileHandler(str(_LOG_FILE), encoding="utf-8"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-7s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=_LOG_HANDLERS,
)
log = logging.getLogger("server")

# ── Flask app ──────────────────────────────────────────────────────────────────

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = (MAX_FILE_MB + 10) * 1024 * 1024
app.config["SESSION_COOKIE_NAME"] = "pv_session"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("SESSION_COOKIE_SECURE", "").strip() in ("1", "true", "yes")
)
app.config["SESSION_REFRESH_EACH_REQUEST"] = False
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=7)

_SECRET_FILE = _BASE_DIR / ".secret_key"
if os.environ.get("SECRET_KEY"):
    app.secret_key = os.environ["SECRET_KEY"]
elif _SECRET_FILE.exists():
    app.secret_key = _SECRET_FILE.read_text(encoding="utf-8").strip()
else:
    _sk = secrets.token_hex(32)
    _SECRET_FILE.write_text(_sk, encoding="utf-8")
    app.secret_key = _sk

USERS_FILE = _BASE_DIR / "users.json"
_USERS_LOCK = threading.Lock()

# Initialize persistent database (PostgreSQL when DATABASE_URL is set, else SQLite)
db.init_db(BACKUP_DIR, users_file=USERS_FILE)

def _root_identity(root: Path) -> tuple[str, str]:
    """Derive (user_id, device_id) from a user or device vault Path."""
    try:
        resolved = root.resolve()
        users_base = (BACKUP_DIR / "users").resolve()
        rel = resolved.relative_to(users_base)
        parts = rel.parts
        if len(parts) >= 3 and parts[1] == "devices":
            return parts[0], parts[2]
        if len(parts) >= 1:
            return parts[0], "default"
    except Exception:
        pass
    return "global", "default"

def _load_users() -> dict:
    try:
        return db.load_users()
    except Exception as exc:
        log.warning("DB load_users failed, falling back to users.json: %s", exc)
    with _USERS_LOCK:
        if not USERS_FILE.exists():
            return {}
        try:
            data = json.loads(USERS_FILE.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

def _save_users(users: dict) -> None:
    try:
        db.save_all_users(users)
    except Exception as exc:
        log.warning("DB save_all_users failed: %s", exc)
    with _USERS_LOCK:
        try:
            tmp = USERS_FILE.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(users, indent=2), encoding="utf-8")
            try:
                os.chmod(str(tmp), 0o600)
            except OSError:
                pass
            os.replace(str(tmp), str(USERS_FILE))
        except Exception as exc:
            log.warning("Mirror to users.json failed: %s", exc)

def _find_user_by_token(token: str):
    if not token:
        return None
    try:
        found = db.find_user_by_token(token)
        if found:
            return found
    except Exception as exc:
        log.warning("DB find_user_by_token failed, falling back: %s", exc)
    for username, info in _load_users().items():
        bt = info.get("backup_token", "")
        if bt and hmac.compare_digest(token, bt):
            return {"username": username, **info}
    return None

def _user_root(user_id: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_-]{3,64}", str(user_id)):
        raise ValueError("Invalid user_id")
    users_base = (BACKUP_DIR / "users").resolve()
    root = (users_base / user_id).resolve()
    root.relative_to(users_base)
    if not db.is_db_only():
        subdirs = set(FILE_CATEGORY_DIRS.values()) | set(JSON_CATEGORY_DIRS.values()) | {
            "reports",
            "recovery/photos",
            "recovery/videos",
        }
        for sub in subdirs:
            (root / sub).mkdir(parents=True, exist_ok=True)
    return root

def _append_activity_for(root: Path, user_id: str, username: str, action: str, detail: str = "") -> None:
    try:
        db.append_activity(user_id, username, action, detail)
    except Exception as exc:
        log.warning("DB append_activity failed: %s", exc)
    if not db.is_db_only():
        act_path = root / "reports" / "activity.jsonl"
        act_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "user_id": user_id,
            "username": username,
            "action": action,
            "detail": detail,
        }
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with open(act_path, "a", encoding="utf-8") as fh:
            fh.write(line)
        # Mirror to global backups/reports/activity.jsonl and transfer.log
        global_reports = BACKUP_DIR / "reports"
        global_reports.mkdir(parents=True, exist_ok=True)
        g_act = global_reports / "activity.jsonl"
        if g_act.resolve() != act_path.resolve():
            with open(g_act, "a", encoding="utf-8") as gfh:
                gfh.write(line)
    log.info("[%s] EVENT %-18s %s", username, action, detail)

def _load_activity_for(root: Path, limit: int = 25) -> list[dict]:
    user_id, _ = _root_identity(root)
    if user_id != "global":
        try:
            db_rows = db.load_activity(user_id, limit=limit)
            if db_rows:
                return db_rows
        except Exception as exc:
            log.warning("DB load_activity failed: %s", exc)
    act_path = root / "reports" / "activity.jsonl"
    if not act_path.exists():
        return []
    rows: list[dict] = []
    try:
        lines = act_path.read_text(encoding="utf-8", errors="replace").splitlines()
        for line in reversed(lines[-200:]):
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
            if len(rows) >= limit:
                break
    except Exception:
        return []
    return rows

@app.after_request
def _no_cache_headers(response):
    """Prevent caching user-scoped responses and attach standard security headers."""
    if not request.path.startswith("/payloads/") and not request.path.startswith("/apk/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    proto = request.headers.get("X-Forwarded-Proto", request.scheme)
    if proto == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response

def _load_manifest_for(root: Path) -> dict[str, str]:
    if db.is_db_only():
        uid, did = _root_identity(root)
        if uid and uid != "global":
            try:
                return db.load_manifest(uid, did)
            except Exception as exc:
                log.warning("DB load_manifest failed: %s", exc)
                return {}
    manifest = root / "reports" / "sha256_manifest.txt"
    idx: dict[str, str] = {}
    if not manifest.exists():
        return idx
    with open(manifest, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                idx[parts[0]] = parts[1]
    return idx

def _append_manifest_for(root: Path, sha256: str, path: str) -> None:
    try:
        uid, did = _root_identity(root)
        db.append_manifest(uid, did, sha256, path)
    except Exception as exc:
        log.warning("DB append_manifest failed: %s", exc)
    if db.is_db_only():
        return
    manifest = root / "reports" / "sha256_manifest.txt"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    with open(manifest, "a", encoding="utf-8") as fh:
        fh.write(f"{sha256}  {path}\n")
    # Mirror to global backups/reports/sha256_manifest.txt
    g_manifest = BACKUP_DIR / "reports" / "sha256_manifest.txt"
    g_manifest.parent.mkdir(parents=True, exist_ok=True)
    if g_manifest.resolve() != manifest.resolve():
        rel_user = root.name if root.parent.name == "users" else ""
        g_path = f"{rel_user}/{path}" if rel_user else path
        with open(g_manifest, "a", encoding="utf-8") as gfh:
            gfh.write(f"{sha256}  {g_path}\n")

_CSV_FIELDS = ["timestamp", "original_name", "saved_name",
               "category", "size_bytes", "orig_size", "sha256", "client_mtime", "orig_path"]

def _write_csv_row(csv_path: Path, row: dict) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    new_file = not csv_path.exists()
    with open(csv_path, "a", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=_CSV_FIELDS)
        if new_file:
            w.writeheader()
        w.writerow({k: row.get(k, "") for k in _CSV_FIELDS})

def _append_csv_for(root: Path, row: dict) -> None:
    if db.is_db_only():
        return
    csv_path = root / "reports" / "acquisition_report.csv"
    _write_csv_row(csv_path, row)
    # Mirror to global backups/reports/acquisition_report.csv
    g_csv = BACKUP_DIR / "reports" / "acquisition_report.csv"
    if g_csv.resolve() != csv_path.resolve():
        g_row = dict(row)
        if root.parent.name == "users":
            g_row["category"] = f"{root.name}/{row.get('category', '')}".rstrip("/")
        _write_csv_row(g_csv, g_row)

def _refresh_global_report() -> dict:
    """Write an aggregated acquisition_report.json across all user vaults into backups/reports/."""
    users_dir = BACKUP_DIR / "users"
    total_files = 0
    total_bytes = 0
    categories: dict[str, dict] = {}
    per_user: dict[str, dict] = {}
    if users_dir.exists():
        for udir in sorted(users_dir.iterdir()):
            if not udir.is_dir():
                continue
            ugroups = _collect_groups(udir)
            u_files = sum(info["count"] for info in ugroups.values())
            u_bytes = sum(info["size_bytes"] for info in ugroups.values())
            total_files += u_files
            total_bytes += u_bytes
            per_user[udir.name] = {"files": u_files, "size_mb": round(u_bytes / 1_048_576, 2)}
            for sub, info in ugroups.items():
                ent = categories.setdefault(sub, {"count": 0, "size_bytes": 0, "size_mb": 0.0, "last_upload": None})
                ent["count"] += info["count"]
                ent["size_bytes"] += info["size_bytes"]
                ent["size_mb"] = round(ent["size_bytes"] / 1_048_576, 2)
                if info["last_upload"] and (not ent["last_upload"] or info["last_upload"] > ent["last_upload"]):
                    ent["last_upload"] = info["last_upload"]
    for ent in categories.values():
        ent.pop("size_bytes", None)
    g_manifest = BACKUP_DIR / "reports" / "sha256_manifest.txt"
    known_hashes = len(_load_manifest_for(BACKUP_DIR)) if g_manifest.exists() else 0
    summary = {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "users": per_user,
        "categories": categories,
        "totals": {
            "files": total_files,
            "size_mb": round(total_bytes / 1_048_576, 2),
            "known_hashes": known_hashes,
            "active_categories": sum(1 for c in categories.values() if c["count"] > 0),
            "categories": len(categories),
        },
    }
    if not db.is_db_only():
        g_json = BACKUP_DIR / "reports" / "acquisition_report.json"
        g_json.parent.mkdir(parents=True, exist_ok=True)
        g_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    try:
        db.save_acquisition_report("global", summary)
    except Exception as exc:
        log.warning("DB save_acquisition_report failed: %s", exc)
    return summary

# ── Helpers ────────────────────────────────────────────────────────────────────

def _safe_filename(name: str) -> str:
    name = os.path.basename(name)
    name = re.sub(r"[^\w.\-]", "_", name)
    name = name.lstrip(".")
    return name or "file"

def _resolve_file_category(raw: str) -> str:
    return FILE_CATEGORY_DIRS.get(raw.strip(), "other")

def _resolve_json_category(raw: str) -> str:
    return JSON_CATEGORY_DIRS.get(raw.strip().lower(), "other")

def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

# ── Auth security helpers ──────────────────────────────────────────────────────

_AUTH_ATTEMPTS_LOCK = threading.Lock()
_AUTH_ATTEMPTS: dict[str, list[float]] = {}
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW_SEC = 300   # 5 minutes
SIGNUP_MAX_ATTEMPTS = 10
SIGNUP_WINDOW_SEC = 600  # 10 minutes


def _client_ip() -> str:
    fwd = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return fwd or (request.remote_addr or "unknown")


def _is_rate_limited(bucket: str, key: str, limit: int, window_sec: int) -> bool:
    now = time.time()
    rk = f"{bucket}:{key}"
    with _AUTH_ATTEMPTS_LOCK:
        hits = [t for t in _AUTH_ATTEMPTS.get(rk, []) if (now - t) < window_sec]
        _AUTH_ATTEMPTS[rk] = hits
        return len(hits) >= limit


def _record_attempt(bucket: str, key: str) -> None:
    now = time.time()
    rk = f"{bucket}:{key}"
    with _AUTH_ATTEMPTS_LOCK:
        hits = _AUTH_ATTEMPTS.setdefault(rk, [])
        hits.append(now)


def _clear_attempts(bucket: str, key: str) -> None:
    rk = f"{bucket}:{key}"
    with _AUTH_ATTEMPTS_LOCK:
        _AUTH_ATTEMPTS.pop(rk, None)


def _validate_password(pw: str) -> str:
    if len(pw) < 8:
        return "Password must be at least 8 characters."
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
        return "Password must include at least one letter and one number."
    return ""


def _hash_password(pw: str) -> str:
    return generate_password_hash(pw, method="pbkdf2:sha256:600000")


def _is_safe_file_id(file_id: str) -> bool:
    if not file_id or "\x00" in file_id or "\\" in file_id:
        return False
    decoded = urllib.parse.unquote(file_id)
    if ".." in file_id or ".." in decoded or decoded.startswith("/") or file_id.startswith("/"):
        return False
    return True


def _verify_same_origin() -> bool:
    """Block cross-site POST requests without modifying existing HTML form templates."""
    origin = request.headers.get("Origin", "").strip()
    referer = request.headers.get("Referer", "").strip()
    target_host = (request.headers.get("X-Forwarded-Host") or request.host or "").split(",")[0].strip().lower()
    if origin:
        parsed = urllib.parse.urlparse(origin)
        return (parsed.netloc or "").lower() == target_host
    if referer:
        parsed = urllib.parse.urlparse(referer)
        return (parsed.netloc or "").lower() == target_host
    return True


def _establish_session(username: str, user_info: dict) -> None:
    session.clear()
    session.permanent = True
    session["username"] = username
    session["user_id"] = user_info["user_id"]
    session["session_ver"] = int(user_info.get("session_version") or 1)
    session["csrf_token"] = secrets.token_urlsafe(24)


# ── Auth decorators ────────────────────────────────────────────────────────────

def require_token(fn):
    """Authenticate upload requests via per-user X-Backup-Token or Bearer token."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        provided = request.headers.get("X-Backup-Token", "").strip()
        if not provided:
            auth_hdr = request.headers.get("Authorization", "").strip()
            if auth_hdr.lower().startswith("bearer "):
                provided = auth_hdr[7:].strip()
        user = _find_user_by_token(provided)
        if user:
            g.user = user
            g.backup_root = _user_root(user["user_id"])
            return fn(*args, **kwargs)
        if UPLOAD_TOKEN and hmac.compare_digest(provided, UPLOAD_TOKEN):
            g.user = {"username": "legacy", "user_id": "legacy"}
            g.backup_root = _user_root("legacy")
            return fn(*args, **kwargs)
        log.warning("Upload auth failure from %s", _client_ip())
        return jsonify({"ok": False, "error": "Unauthorized — valid X-Backup-Token required"}), 401
    return wrapper


def require_login(fn):
    """Protect browser dashboard/gallery/API routes with strict session + version validation."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        uname = session.get("username", "")
        uid   = session.get("user_id", "")
        sver  = session.get("session_ver")
        users = _load_users()
        info  = users.get(uname)
        expected_ver = int(info.get("session_version") or 1) if info else -1
        ver_ok = (sver is None and expected_ver == 1) or (sver is not None and int(sver) == expected_ver)
        if not uname or not uid or not info or info.get("user_id") != uid or not ver_ok:
            session.clear()
            accept = request.headers.get("Accept", "")
            report_as_json = request.path == "/report" and (
                request.args.get("format") == "json" or "text/html" not in accept
            )
            if request.path.startswith("/api/") or report_as_json:
                return jsonify({"ok": False, "error": "Unauthorized — login required"}), 401
            return redirect(url_for("login"))
        if not session.get("csrf_token"):
            session["csrf_token"] = secrets.token_urlsafe(24)
        g.user = {"username": uname, **info}
        g.backup_root = _user_root(info["user_id"])
        return fn(*args, **kwargs)
    return wrapper

# ══════════════════════════════════════════════════════════════════════════════
# UPLOAD ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

# POST /upload ─────────────────────────────────────────────────────────────────
@app.route("/upload", methods=["POST"])
@require_token
def upload():
    """
    Receive ANY file from Termux (media, documents, APKs, audio …).

    multipart/form-data fields:
        file     : binary file data  (required)
        sha256   : hex SHA-256 of original file  (required)
        category : DCIM | Pictures | Screenshots | Movies | Downloads |
                   Documents | Audio | WhatsApp | Telegram | APKs | Other
        mtime    : ISO-8601 original modification time  (optional)
    """
    if "file" not in request.files:
        return jsonify({"ok": False, "error": "Missing 'file' field"}), 400

    f = request.files["file"]
    if not f.filename:
        return jsonify({"ok": False, "error": "Empty filename"}), 400

    client_sha = request.form.get("sha256", "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", client_sha):
        return jsonify({"ok": False, "error": "Missing or invalid sha256"}), 400

    ext = Path(f.filename).suffix.lower()
    if ext not in ALLOWED_EXTS:
        return jsonify({"ok": False, "error": f"Unsupported extension: {ext}"}), 415

    # Optional multi-device routing (X-Device-Id header or device_id form field)
    raw_device_id = (request.form.get("device_id") or request.headers.get("X-Device-Id") or "").strip()
    device_id = "default"
    target_root = g.backup_root
    if raw_device_id and raw_device_id.lower() not in ("default", "primary"):
        try:
            prof = forensics.register_device(
                g.backup_root,
                raw_device_id,
                label=request.form.get("device_label", ""),
                model=request.form.get("device_model", ""),
                android_version=request.form.get("android_version", ""),
            )
            device_id = prof["device_id"]
            target_root = forensics.resolve_device_root(g.backup_root, device_id)
            try:
                db.upsert_device(g.user["user_id"], prof)
            except Exception as exc:
                log.warning("DB upsert_device failed: %s", exc)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    # Duplicate check (skip if same SHA already received for this user/device)
    user_sha_index = _load_manifest_for(target_root)
    if client_sha in user_sha_index:
        return jsonify({"ok": True, "duplicate": True, "device_id": device_id,
                        "saved": user_sha_index[client_sha]}), 200

    raw_category = request.form.get("category", "Other")
    subdir       = _resolve_file_category(raw_category)
    safe_name    = _safe_filename(f.filename)
    ts           = datetime.now().strftime("%Y%m%d_%H%M%S")
    uid          = uuid.uuid4().hex[:8]
    stored_name  = f"{ts}_{uid}_{safe_name}"
    dest_path    = target_root / subdir / stored_name

    db_only = db.is_db_only()

    if db_only:
        # Pure in-memory path: NEVER create any folder or file on disk
        raw_bytes = f.read()
        size_bytes = len(raw_bytes)
        if size_bytes > MAX_FILE_MB * 1024 * 1024:
            return jsonify({"ok": False, "error": f"File exceeds {MAX_FILE_MB} MB"}), 413
        server_sha = hashlib.sha256(raw_bytes).hexdigest()
        if server_sha != client_sha:
            log.error("SHA-256 mismatch %s: client=%s server=%s", f.filename, client_sha, server_sha)
            return jsonify({"ok": False, "error": "SHA-256 mismatch"}), 422
        version = 1
        _append_manifest_for(target_root, server_sha, f"{subdir}/{stored_name}")
        try:
            orig_sz = int(request.form.get("orig_size", str(size_bytes)) or size_bytes)
        except ValueError:
            orig_sz = size_bytes
        try:
            db.record_backup_file(
                user_id=g.user["user_id"],
                device_id=device_id,
                category=subdir,
                original_name=safe_name,
                stored_name=stored_name,
                stored_rel=f"{subdir}/{stored_name}",
                orig_path=request.form.get("orig_path", ""),
                size_bytes=size_bytes,
                orig_size=orig_sz,
                sha256=server_sha,
                version=version,
                client_mtime=request.form.get("mtime", ""),
                raw_bytes=raw_bytes,
            )
        except Exception as exc:
            log.warning("DB record_backup_file failed: %s", exc)
            return jsonify({"ok": False, "error": f"Database upload failed: {exc}"}), 500
        storage_mode = "database"
        _append_activity_for(
            g.backup_root,
            g.user["user_id"],
            g.user["username"],
            "upload_file",
            f"[{device_id}] {subdir}/{stored_name} v{version} ({size_bytes // 1024} KB) [{storage_mode}]",
        )
        _refresh_global_report()
        log.info("[%s] FILE  %-16s → %-26s (%d KB, dev=%s, v%d, storage=%s)", g.user["username"], safe_name[:16], f"{subdir}/", size_bytes // 1024, device_id, version, storage_mode)
        return jsonify({"ok": True, "saved": stored_name, "device_id": device_id,
                        "version": version, "category": subdir, "sha256": server_sha,
                        "storage": storage_mode}), 200

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    f.save(str(dest_path))
    size_bytes = dest_path.stat().st_size

    if size_bytes > MAX_FILE_MB * 1024 * 1024:
        dest_path.unlink(missing_ok=True)
        return jsonify({"ok": False, "error": f"File exceeds {MAX_FILE_MB} MB"}), 413

    server_sha = _sha256_file(dest_path)
    if server_sha != client_sha:
        dest_path.unlink(missing_ok=True)
        log.error("SHA-256 mismatch %s: client=%s server=%s",
                  f.filename, client_sha, server_sha)
        return jsonify({"ok": False, "error": "SHA-256 mismatch"}), 422

    _append_manifest_for(target_root, server_sha, f"{subdir}/{stored_name}")
    _append_csv_for(target_root, {
        "timestamp":     ts,
        "original_name": safe_name,
        "saved_name":    stored_name,
        "category":      subdir,
        "size_bytes":    size_bytes,
        "orig_size":     request.form.get("orig_size", str(size_bytes)),
        "sha256":        server_sha,
        "client_mtime":  request.form.get("mtime", ""),
        "orig_path":     request.form.get("orig_path", ""),
    })
    version = forensics.record_incremental_upload(
        target_root,
        orig_path=request.form.get("orig_path", "") or safe_name,
        stored_rel=f"{subdir}/{stored_name}",
        category=subdir,
        size_bytes=size_bytes,
        sha256=server_sha,
        mtime=request.form.get("mtime", ""),
        device_id=device_id,
    )
    try:
        orig_sz = int(request.form.get("orig_size", str(size_bytes)) or size_bytes)
    except ValueError:
        orig_sz = size_bytes
    try:
        db.record_backup_file(
            user_id=g.user["user_id"],
            device_id=device_id,
            category=subdir,
            original_name=safe_name,
            stored_name=stored_name,
            stored_rel=f"{subdir}/{stored_name}",
            orig_path=request.form.get("orig_path", ""),
            size_bytes=size_bytes,
            orig_size=orig_sz,
            sha256=server_sha,
            version=version,
            client_mtime=request.form.get("mtime", ""),
            file_path=dest_path,
        )
    except Exception as exc:
        log.warning("DB record_backup_file failed: %s", exc)
        if db_only:
            dest_path.unlink(missing_ok=True)
            return jsonify({"ok": False, "error": f"Database upload failed: {exc}"}), 500

    if db_only:
        dest_path.unlink(missing_ok=True)

    storage_mode = "database" if db_only else "local"
    _append_activity_for(
        g.backup_root,
        g.user["user_id"],
        g.user["username"],
        "upload_file",
        f"[{device_id}] {subdir}/{stored_name} v{version} ({size_bytes // 1024} KB) [{storage_mode}]",
    )
    _refresh_global_report()

    log.info("[%s] FILE  %-16s → %-26s (%d KB, dev=%s, v%d, storage=%s)", g.user["username"], safe_name[:16], f"{subdir}/", size_bytes // 1024, device_id, version, storage_mode)
    return jsonify({"ok": True, "saved": stored_name, "device_id": device_id,
                    "version": version, "category": subdir, "sha256": server_sha,
                    "storage": storage_mode}), 200


def _clean_contacts(data: list) -> list:
    """Resolve phone-like contact names, deduplicate by normalized number, and sort named first."""
    def norm_num(s: str) -> str:
        digits = re.sub(r"\D", "", s or "")
        return digits[-10:] if len(digits) >= 10 else digits

    def is_phone_like(s: str) -> bool:
        return bool(re.match(r"^\+?[\d\s\-().]{5,}$", (s or "").strip()))

    real_names: dict[str, str] = {}
    for c in data:
        if not isinstance(c, dict):
            continue
        name = (c.get("name") or "").strip()
        num  = (c.get("number") or "").strip()
        key  = norm_num(num)
        if key and name and not is_phone_like(name):
            real_names.setdefault(key, name)

    seen: set[tuple[str, str]] = set()
    cleaned: list[dict] = []
    for c in data:
        if not isinstance(c, dict):
            continue
        name = (c.get("name") or "").strip()
        num  = (c.get("number") or "").strip()
        key  = norm_num(num)
        if not name or is_phone_like(name):
            name = real_names.get(key, "Unknown")
        dedup_key = (name.lower(), key or num)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        cleaned.append({"name": name, "number": num})

    cleaned.sort(key=lambda x: (x["name"] == "Unknown", x["name"].lower()))
    return cleaned


def _write_contacts_vcf(contacts: list[dict], vcf_path: Path) -> None:
    lines: list[str] = []
    for c in contacts:
        name = c.get("name", "Unknown")
        num  = c.get("number", "")
        parts = name.split(" ", 1)
        family = parts[-1] if len(parts) > 1 else ""
        given  = parts[0] if parts else ""
        lines.extend([
            "BEGIN:VCARD",
            "VERSION:3.0",
            f"FN:{name}",
            f"N:{family};{given};;;",
        ])
        if num:
            lines.append(f"TEL;TYPE=CELL:{num}")
        lines.extend(["END:VCARD", ""])
    vcf_path.write_text("\r\n".join(lines), encoding="utf-8")


# POST /upload/json ─────────────────────────────────────────────────────────────
@app.route("/upload/json", methods=["POST"])
@require_token
def upload_json():
    """
    Receive a JSON payload for structured data categories:
      contacts | sms | mms | call_logs | device_info | apps

    JSON body:
        {
          "category": "contacts",        // required
          "data": [ ... ],               // required — array or object
          "device": "Samsung_Galaxy_S24" // optional label
        }

    The payload is saved as:
      BACKUP_DIR/<category_dir>/<category>_<timestamp>.json
    """
    body = request.get_json(silent=True, force=True)
    if not body:
        return jsonify({"ok": False, "error": "Empty or non-JSON body"}), 400

    category = body.get("category", "").strip().lower()
    if not category:
        return jsonify({"ok": False, "error": "Missing 'category' field"}), 400

    data = body.get("data")
    if data is None:
        return jsonify({"ok": False, "error": "Missing 'data' field"}), 400

    if category == "contacts" and isinstance(data, list):
        data = _clean_contacts(data)

    subdir = _resolve_json_category(category)
    ts     = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname  = f"{category}_{ts}.json"
    dest   = g.backup_root / subdir / fname

    payload = {
        "category":    category,
        "device":      body.get("device", "unknown"),
        "received_at": datetime.utcnow().isoformat() + "Z",
        "count":       len(data) if isinstance(data, list) else 1,
        "data":        data,
    }
    json_text = json.dumps(payload, indent=2, ensure_ascii=False)
    json_bytes = json_text.encode("utf-8")

    db_only = db.is_db_only()
    json_device_id = (body.get("device_id") or request.headers.get("X-Device-Id") or "default").strip() or "default"

    if db_only:
        # Pure in-memory path: NEVER create any folder or file on disk
        if category == "contacts" and isinstance(data, list) and data:
            vcf_lines: list[str] = []
            for c in data:
                cname = c.get("name", "Unknown")
                cnum = c.get("number", "")
                cparts = cname.split(" ", 1)
                cfamily = cparts[-1] if len(cparts) > 1 else ""
                cgiven = cparts[0] if cparts else ""
                vcf_lines.extend(["BEGIN:VCARD", "VERSION:3.0", f"FN:{cname}", f"N:{cfamily};{cgiven};;;"])
                if cnum:
                    vcf_lines.append(f"TEL;TYPE=CELL:{cnum}")
                vcf_lines.extend(["END:VCARD", ""])
            vcf_name = f"contacts_{ts}.vcf"
            vcf_bytes = "\r\n".join(vcf_lines).encode("utf-8")
            try:
                db.record_backup_file(
                    user_id=g.user["user_id"],
                    device_id=json_device_id,
                    category=subdir,
                    original_name=vcf_name,
                    stored_name=vcf_name,
                    stored_rel=f"{subdir}/{vcf_name}",
                    size_bytes=len(vcf_bytes),
                    orig_size=len(vcf_bytes),
                    sha256=hashlib.sha256(vcf_bytes).hexdigest(),
                    version=1,
                    raw_bytes=vcf_bytes,
                )
            except Exception as exc:
                log.warning("DB record VCF failed: %s", exc)
        sha = hashlib.sha256(json_bytes).hexdigest()
        _append_manifest_for(g.backup_root, sha, f"{subdir}/{fname}")
        try:
            db.record_json_backup(
                user_id=g.user["user_id"],
                device_id=json_device_id,
                category=category,
                subdir=subdir,
                filename=fname,
                device_label=body.get("device", "unknown"),
                sha256=sha,
                data=data,
                payload=payload,
            )
        except Exception as exc:
            log.warning("DB record_json_backup failed: %s", exc)
            return jsonify({"ok": False, "error": f"Database upload failed: {exc}"}), 500
        storage_mode = "database"
        count = payload["count"]
        _append_activity_for(
            g.backup_root,
            g.user["user_id"],
            g.user["username"],
            "upload_json",
            f"{subdir}/{fname} ({count} records) [{storage_mode}]",
        )
        _refresh_global_report()
        log.info("[%s] JSON  %-16s → %-26s (%d records, storage=%s)", g.user["username"], category, f"{subdir}/", count, storage_mode)
        return jsonify({"ok": True, "saved": fname, "category": subdir,
                        "count": count, "sha256": sha,
                        "storage": storage_mode}), 200

    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json_text, encoding="utf-8")

    vcf_dest = None
    if category == "contacts" and isinstance(data, list) and data:
        vcf_name = f"contacts_{ts}.vcf"
        vcf_dest = g.backup_root / subdir / vcf_name
        _write_contacts_vcf(data, vcf_dest)
        vcf_bytes = vcf_dest.read_bytes()
        if db_only:
            try:
                db.record_backup_file(
                    user_id=g.user["user_id"],
                    device_id=json_device_id,
                    category=subdir,
                    original_name=vcf_name,
                    stored_name=vcf_name,
                    stored_rel=f"{subdir}/{vcf_name}",
                    size_bytes=len(vcf_bytes),
                    orig_size=len(vcf_bytes),
                    sha256=hashlib.sha256(vcf_bytes).hexdigest(),
                    version=1,
                    raw_bytes=vcf_bytes,
                )
            except Exception as exc:
                log.warning("DB record VCF failed: %s", exc)
            vcf_dest.unlink(missing_ok=True)

    json_bytes = dest.read_bytes()
    sha = hashlib.sha256(json_bytes).hexdigest()
    _append_manifest_for(g.backup_root, sha, f"{subdir}/{fname}")
    try:
        db.record_json_backup(
            user_id=g.user["user_id"],
            device_id=json_device_id,
            category=category,
            subdir=subdir,
            filename=fname,
            device_label=body.get("device", "unknown"),
            sha256=sha,
            data=data,
            payload=payload,
        )
    except Exception as exc:
        log.warning("DB record_json_backup failed: %s", exc)
        if db_only:
            dest.unlink(missing_ok=True)
            return jsonify({"ok": False, "error": f"Database upload failed: {exc}"}), 500

    if db_only:
        dest.unlink(missing_ok=True)

    storage_mode = "database" if db_only else "local"
    count = payload["count"]
    _append_activity_for(
        g.backup_root,
        g.user["user_id"],
        g.user["username"],
        "upload_json",
        f"{subdir}/{fname} ({count} records) [{storage_mode}]",
    )
    _refresh_global_report()
    log.info("[%s] JSON  %-16s → %-26s (%d records, storage=%s)", g.user["username"], category, f"{subdir}/", count, storage_mode)
    return jsonify({"ok": True, "saved": fname, "category": subdir,
                    "count": count, "sha256": sha,
                    "storage": storage_mode}), 200


# ══════════════════════════════════════════════════════════════════════════════
# AUTH ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        uname = request.form.get("username", "").strip().lower()
        pw    = request.form.get("password", "")
        ip    = _client_ip()
        rl_key = f"{ip}:{uname}"
        if _is_rate_limited("login", rl_key, LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_SEC):
            error = "Too many failed login attempts. Please wait 5 minutes and try again."
            return render_template_string(AUTH_HTML, mode="login", error=error), 429
        users = _load_users()
        user  = users.get(uname)
        if user and check_password_hash(user["password_hash"], pw):
            _clear_attempts("login", rl_key)
            _establish_session(uname, user)
            root = _user_root(user["user_id"])
            _append_activity_for(root, user["user_id"], uname, "login", "Signed in to vault")
            return redirect(url_for("dashboard"))
        _record_attempt("login", rl_key)
        error = "Invalid username or password."
    return render_template_string(AUTH_HTML, mode="login", error=error)


@app.route("/signup", methods=["GET", "POST"])
def signup():
    error = ""
    if request.method == "POST":
        ip = _client_ip()
        if _is_rate_limited("signup", ip, SIGNUP_MAX_ATTEMPTS, SIGNUP_WINDOW_SEC):
            error = "Too many signup attempts from this IP. Please try again later."
            return render_template_string(AUTH_HTML, mode="signup", error=error), 429
        uname = request.form.get("username", "").strip().lower()
        pw    = request.form.get("password", "")
        pw_err = _validate_password(pw)
        if not re.fullmatch(r"[a-z0-9_-]{3,32}", uname):
            error = "Username must be 3-32 chars (a-z, 0-9, _, -)."
        elif pw_err:
            error = pw_err
        else:
            users = _load_users()
            if uname in users:
                error = "Username already exists."
            else:
                _record_attempt("signup", ip)
                uid = "u_" + secrets.token_hex(6)
                users[uname] = {
                    "user_id":         uid,
                    "password_hash":   _hash_password(pw),
                    "backup_token":    secrets.token_urlsafe(32),
                    "session_version": 1,
                    "created_at":      datetime.utcnow().isoformat() + "Z",
                }
                _save_users(users)
                root = _user_root(uid)
                _append_activity_for(root, uid, uname, "signup", "Provisioned isolated vault")
                _establish_session(uname, users[uname])
                log.info("New user registered: %s (%s)", uname, uid)
                return redirect(url_for("dashboard"))
    return render_template_string(AUTH_HTML, mode="signup", error=error)


@app.route("/logout", methods=["GET"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    body = request.get_json(silent=True, force=True) or {}
    uname = (body.get("username") or "").strip().lower()
    pw    = body.get("password") or ""
    ip    = _client_ip()
    rl_key = f"{ip}:{uname}"
    if _is_rate_limited("login", rl_key, LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_SEC):
        return jsonify({"ok": False, "error": "Too many failed login attempts. Try again in 5 minutes."}), 429
    users = _load_users()
    user  = users.get(uname)
    if not user or not check_password_hash(user["password_hash"], pw):
        _record_attempt("login", rl_key)
        return jsonify({"ok": False, "error": "Invalid username or password."}), 401
    _clear_attempts("login", rl_key)
    _establish_session(uname, user)
    root = _user_root(user["user_id"])
    _append_activity_for(root, user["user_id"], uname, "login", "Signed in via API")
    return jsonify({
        "ok": True,
        "username": uname,
        "user_id": user["user_id"],
        "csrf_token": session["csrf_token"],
    }), 200


@app.route("/api/auth/signup", methods=["POST"])
def api_auth_signup():
    ip = _client_ip()
    if _is_rate_limited("signup", ip, SIGNUP_MAX_ATTEMPTS, SIGNUP_WINDOW_SEC):
        return jsonify({"ok": False, "error": "Too many signup attempts. Please try again later."}), 429
    body = request.get_json(silent=True, force=True) or {}
    uname = (body.get("username") or "").strip().lower()
    pw    = body.get("password") or ""
    if not re.fullmatch(r"[a-z0-9_-]{3,32}", uname):
        return jsonify({"ok": False, "error": "Username must be 3-32 chars (a-z, 0-9, _, -)."}), 400
    pw_err = _validate_password(pw)
    if pw_err:
        return jsonify({"ok": False, "error": pw_err}), 400
    users = _load_users()
    if uname in users:
        return jsonify({"ok": False, "error": "Username already exists."}), 409
    _record_attempt("signup", ip)
    uid = "u_" + secrets.token_hex(6)
    users[uname] = {
        "user_id":         uid,
        "password_hash":   _hash_password(pw),
        "backup_token":    secrets.token_urlsafe(32),
        "session_version": 1,
        "created_at":      datetime.utcnow().isoformat() + "Z",
    }
    _save_users(users)
    root = _user_root(uid)
    _append_activity_for(root, uid, uname, "signup", "Provisioned isolated vault via API")
    _establish_session(uname, users[uname])
    return jsonify({
        "ok": True,
        "username": uname,
        "user_id": uid,
        "csrf_token": session["csrf_token"],
    }), 201


@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    if not _verify_same_origin():
        return jsonify({"ok": False, "error": "Cross-site request blocked"}), 403
    session.clear()
    return jsonify({"ok": True}), 200


@app.route("/api/auth/logout-all", methods=["POST"])
@require_login
def api_auth_logout_all():
    """Revoke every active session cookie for the signed-in user."""
    if not _verify_same_origin():
        return jsonify({"ok": False, "error": "Cross-site request blocked"}), 403
    try:
        db.bump_session_version(g.user["user_id"])
    except Exception as exc:
        log.warning("DB bump_session_version failed: %s", exc)
    _append_activity_for(g.backup_root, g.user["user_id"], g.user["username"], "logout_all", "Revoked all active sessions")
    session.clear()
    return jsonify({"ok": True, "message": "All sessions revoked."}), 200


@app.route("/account/rotate-token", methods=["POST"])
@require_login
def rotate_token():
    if not _verify_same_origin():
        abort(403)
    users = _load_users()
    uname = g.user["username"]
    if uname in users:
        users[uname]["backup_token"] = secrets.token_urlsafe(32)
        new_ver = int(users[uname].get("session_version") or 1) + 1
        users[uname]["session_version"] = new_ver
        _save_users(users)
        session["session_ver"] = new_ver
        _append_activity_for(g.backup_root, g.user["user_id"], uname, "rotate_token", "Rotated X-Backup-Token and invalidated other sessions")
    return redirect(url_for("dashboard"))


@app.route("/account/delete-all", methods=["POST"])
@require_login
def delete_all_backups():
    """Delete all backed-up files, recovered media, and reports for the signed-in user."""
    if not _verify_same_origin():
        abort(403)
    if g.backup_root.exists():
        for child in list(g.backup_root.iterdir()):
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)
    if not db.is_db_only():
        (g.backup_root / "reports").mkdir(parents=True, exist_ok=True)
    try:
        db.delete_user_data(g.user["user_id"])
    except Exception as exc:
        log.warning("DB delete_user_data failed: %s", exc)
    _append_activity_for(
        g.backup_root, g.user["user_id"], g.user["username"], "delete_all",
        "Purged all user vault data",
    )
    _refresh_global_report()
    log.info("[%s] Deleted all backed-up data.", g.user["username"])
    return redirect(url_for("dashboard", deleted="1"))


# ══════════════════════════════════════════════════════════════════════════════
# DASHBOARD ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/health", methods=["GET"])
def health():
    db_info = db.db_status()
    return jsonify({
        "status": "ok" if db_info.get("ok", True) else "degraded",
        "max_file_mb": MAX_FILE_MB,
        "database": {
            "engine": db_info.get("engine"),
            "db_only": db.is_db_only(),
            "ok": db_info.get("ok", False),
        },
    }), 200


def _collect_groups(root: Path) -> dict:
    """Per-category file counts strictly scoped to one user's vault (disk + DB merged)."""
    seen_dirs: set = set()
    groups: dict = {}
    for subdir in list(FILE_CATEGORY_DIRS.values()) + list(JSON_CATEGORY_DIRS.values()):
        if subdir in seen_dirs:
            continue
        seen_dirs.add(subdir)
        d = root / subdir
        if not d.exists():
            groups[subdir] = {
                "count": 0, "size_bytes": 0, "size_mb": 0,
                "files": [], "last_upload": None,
            }
            continue
        files = [p for p in d.iterdir() if p.is_file()]
        size = sum(p.stat().st_size for p in files)
        last = max((p.stat().st_mtime for p in files), default=0)
        groups[subdir] = {
            "count": len(files),
            "size_bytes": size,
            "size_mb": round(size / 1_048_576, 2),
            "files": sorted((p.name for p in files), reverse=True)[:10],
            "last_upload": datetime.fromtimestamp(last).isoformat(timespec="seconds") if last else None,
        }
    # Merge database records strictly for this user_id so data persists across ephemeral disks
    uid, _ = _root_identity(root)
    if uid and uid != "global":
        try:
            db_summary = db.user_category_summary(uid)
            for subdir, dinfo in db_summary.items():
                ent = groups.setdefault(subdir, {
                    "count": 0, "size_bytes": 0, "size_mb": 0,
                    "files": [], "last_upload": None,
                })
                if dinfo["count"] > ent["count"]:
                    ent["count"] = dinfo["count"]
                if dinfo["size_bytes"] > ent["size_bytes"]:
                    ent["size_bytes"] = dinfo["size_bytes"]
                    ent["size_mb"] = round(ent["size_bytes"] / 1_048_576, 2)
                if dinfo["files"]:
                    merged = list(dict.fromkeys(ent["files"] + dinfo["files"]))[:10]
                    ent["files"] = merged
                if dinfo["last_upload"] and (not ent["last_upload"] or dinfo["last_upload"] > ent["last_upload"]):
                    ent["last_upload"] = dinfo["last_upload"]
        except Exception as exc:
            log.warning("DB user_category_summary merge failed for %s: %s", uid, exc)
    return groups


def _shell_context() -> dict:
    groups = _collect_groups(g.backup_root)
    return {
        "groups": groups,
        "grand_count": sum(info["count"] for info in groups.values()),
        "username": g.user["username"],
        "user_id": g.user["user_id"],
    }


@app.route("/", methods=["GET"])
@require_login
def dashboard():
    """User-scoped backup dashboard — shows only the logged-in user's categories."""
    groups = _collect_groups(g.backup_root)
    grand_count = sum(info["count"] for info in groups.values())
    grand_mb    = round(sum(info["size_bytes"] for info in groups.values()) / 1_048_576, 1)
    proto       = request.headers.get("X-Forwarded-Proto", request.scheme)
    host        = request.headers.get("X-Forwarded-Host", request.host)
    server_url  = f"{proto}://{host}".rstrip("/")
    if any(local in host for local in ("localhost", "127.0.0.1", "0.0.0.0", "10.", "192.168.")):
        ngrok = get_ngrok_url()
        if ngrok:
            server_url = ngrok
    return render_template_string(
        DASHBOARD_HTML,
        groups=groups,
        grand_count=grand_count,
        grand_mb=grand_mb,
        nav="overview",
        username=g.user["username"],
        user_id=g.user["user_id"],
        backup_token=g.user["backup_token"],
        server_url=server_url,
        activity=_load_activity_for(g.backup_root, limit=12),
        deleted=(request.args.get("deleted") == "1"),
    )


@app.route("/api/me", methods=["GET"])
@require_login
def api_me():
    """Return the authenticated user's isolated profile metadata."""
    return jsonify({
        "ok": True,
        "username": g.user["username"],
        "user_id": g.user["user_id"],
        "created_at": g.user.get("created_at", ""),
        "csrf_token": session.get("csrf_token", ""),
    }), 200


@app.route("/api/activity", methods=["GET"])
@require_login
def api_activity():
    """Return activity logs strictly scoped to the authenticated user."""
    return jsonify({
        "ok": True,
        "user_id": g.user["user_id"],
        "username": g.user["username"],
        "activity": _load_activity_for(g.backup_root, limit=50),
    }), 200


@app.route("/api/db/status", methods=["GET"])
@require_login
def api_db_status():
    """Return database engine and per-table record counts for the signed-in user."""
    return jsonify(db.db_status(user_id=g.user["user_id"])), 200


@app.route("/api/db/records", methods=["GET"])
@require_login
def api_db_records():
    """Query structured backup records from the database (files, json, contacts, messages, call_logs)."""
    rec_type = request.args.get("type", "files").strip().lower()
    if rec_type not in ("files", "json", "contacts", "messages", "call_logs"):
        return jsonify({"ok": False, "error": "Invalid type. Use files|json|contacts|messages|call_logs"}), 400
    category = request.args.get("category", "").strip()
    q = request.args.get("q", "").strip()
    try:
        limit = int(request.args.get("limit", "100"))
    except ValueError:
        limit = 100
    rows = db.query_records(g.user["user_id"], record_type=rec_type, category=category, q=q, limit=limit)
    return jsonify({
        "ok": True,
        "engine": db.get_engine(),
        "type": rec_type,
        "count": len(rows),
        "records": rows,
    }), 200


@app.route("/api/storage/status", methods=["GET"])
@require_login
def api_storage_status():
    """Return database storage status for the signed-in user."""
    return jsonify({
        "ok": True,
        "database": db.db_status(user_id=g.user["user_id"]),
    }), 200


@app.route("/files", methods=["GET"])
@require_login
def files_gallery():
    """Media-only gallery scoped to the logged-in user."""
    media_cats = {k: v for k, v in FILE_CATEGORY_DIRS.items()
                  if v in {"camera_dcim", "pictures", "screenshots", "wallpapers", "videos", "whatsapp", "telegram", "recovery", "recovery/photos", "recovery/videos"}}
    groups: dict = {}
    for label, subdir in media_cats.items():
        d = g.backup_root / subdir
        if not d.exists():
            continue
        entries = sorted(d.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)
        items = [p.name for p in entries if p.is_file()]
        if items:
            groups[subdir] = items

    total = sum(len(v) for v in groups.values())
    total_bytes = sum(
        (g.backup_root / cat / fname).stat().st_size
        for cat, fnames in groups.items()
        for fname in fnames
        if (g.backup_root / cat / fname).exists()
    )
    # Merge DB-stored media so gallery works directly from PostgreSQL
    try:
        db_media = db.list_user_items(g.user["user_id"])
        img_vid_exts = {"jpg", "jpeg", "png", "webp", "gif", "bmp", "heic", "mp4", "mov", "avi", "mkv", "3gp", "webm"}
        for item in db_media:
            cat = item["category"]
            name = item["name"]
            if item["ext"] not in img_vid_exts:
                continue
            existing_list = groups.setdefault(cat, [])
            if name not in existing_list:
                existing_list.append(name)
                total += 1
                total_bytes += int(item.get("size_bytes") or 0)
        groups = {k: v for k, v in groups.items() if v}
    except Exception as exc:
        log.warning("DB gallery merge failed: %s", exc)
    total_mb = total_bytes / 1_048_576

    shell = _shell_context()
    return render_template_string(
        GALLERY_HTML,
        media=groups,
        total=total,
        total_mb=round(total_mb, 1),
        nav="gallery",
        **shell,
    )


@app.route("/viewer", methods=["GET"])
@require_login
def viewer():
    """Unified web explorer to view all backed-up media, recovery, files, and JSON data."""
    sections = [
        ("Media", ["camera_dcim", "pictures", "screenshots", "wallpapers", "videos", "whatsapp", "telegram"]),
        ("Recovery", ["recovery/photos", "recovery/videos", "recovery"]),
        ("Personal Data", ["contacts", "sms", "call_logs", "alarms_clock", "device_info", "apps", "activity_logs"]),
        ("Files & Audio", ["audio", "ringtones", "downloads", "documents", "archives", "ebooks", "apks", "other"]),
    ]

    cat_counts: dict[str, int] = {}
    for _, dirs in sections:
        for sub in dirs:
            d = g.backup_root / sub
            cat_counts[sub] = sum(1 for p in d.iterdir() if p.is_file()) if d.exists() else 0
    try:
        db_sum = db.user_category_summary(g.user["user_id"])
        for sub, info in db_sum.items():
            if info["count"] > cat_counts.get(sub, 0):
                cat_counts[sub] = info["count"]
    except Exception as exc:
        log.warning("DB viewer counts merge failed: %s", exc)

    selected = request.args.get("category", "").strip()
    all_valid = {sub for _, dirs in sections for sub in dirs}
    if selected not in all_valid:
        selected = next((sub for _, dirs in sections for sub in dirs if cat_counts.get(sub, 0) > 0), "camera_dcim")

    d = g.backup_root / selected
    items = []
    seen_names: set[str] = set()
    if d.exists():
        for p in sorted(d.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
            if not p.is_file():
                continue
            st = p.stat()
            ext = p.suffix.lower().lstrip(".")
            seen_names.add(p.name)
            items.append({
                "name": p.name,
                "ext": ext,
                "size_kb": round(st.st_size / 1024, 1),
                "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
            })
    try:
        for row in db.list_user_items(g.user["user_id"], category=selected):
            if row["name"] in seen_names:
                continue
            seen_names.add(row["name"])
            items.append({
                "name": row["name"],
                "ext": row["ext"],
                "size_kb": row["size_kb"],
                "mtime": row["mtime"],
            })
        items.sort(key=lambda x: x["mtime"], reverse=True)
    except Exception as exc:
        log.warning("DB viewer items merge failed: %s", exc)

    shell = _shell_context()
    return render_template_string(
        VIEWER_HTML,
        sections=sections,
        cat_counts=cat_counts,
        selected=selected,
        items=items,
        nav="explorer",
        **shell,
    )


@app.route("/api/preview/<path:file_id>", methods=["GET"])
@require_login
def preview_json(file_id):
    """Return parsed JSON or text preview for a backed-up file."""
    if not _is_safe_file_id(file_id):
        abort(400)
    candidate = g.backup_root / file_id
    try:
        candidate.resolve().relative_to(g.backup_root.resolve())
    except ValueError:
        abort(403)
    if not candidate.exists() or not candidate.is_file():
        payload = db.get_json_backup_payload(g.user["user_id"], file_id)
        if payload is not None:
            return jsonify(payload)
        blob_row = db.get_backup_file_blob(g.user["user_id"], file_id)
        if blob_row and blob_row.get("content_blob") is not None:
            raw = blob_row["content_blob"]
            if Path(file_id).suffix.lower() == ".json":
                try:
                    return jsonify(json.loads(raw.decode("utf-8")))
                except Exception as exc:
                    return jsonify({"error": f"Failed to parse JSON: {exc}"}), 500
            return jsonify({"text": raw.decode("utf-8", errors="replace")[:50000]})
        abort(404)
    ext = candidate.suffix.lower()
    if ext == ".json":
        try:
            return jsonify(json.loads(candidate.read_text(encoding="utf-8")))
        except Exception as exc:
            return jsonify({"error": f"Failed to parse JSON: {exc}"}), 500
    text = candidate.read_text(encoding="utf-8", errors="replace")[:50000]
    return jsonify({"text": text})


@app.route("/download/<path:file_id>", methods=["GET"])
@require_login
def download_file(file_id):
    if not _is_safe_file_id(file_id):
        abort(400)
    candidate = g.backup_root / file_id
    if not candidate.exists() or not candidate.is_file():
        name  = Path(file_id).name
        found = None
        for subdir in list(FILE_CATEGORY_DIRS.values()) + list(JSON_CATEGORY_DIRS.values()):
            p = g.backup_root / subdir / name
            if p.exists() and p.is_file():
                found = p
                break
        if not found:
            blob_row = db.get_backup_file_blob(g.user["user_id"], file_id)
            if blob_row and blob_row.get("content_blob") is not None:
                fname = blob_row["stored_name"] or Path(file_id).name
                inline = bool(request.args.get("inline")) and Path(fname).suffix.lower() in {".jpg", ".jpeg", ".png", ".webp", ".gif"}
                return send_file(
                    io.BytesIO(blob_row["content_blob"]),
                    mimetype=blob_row.get("mime_type") or "application/octet-stream",
                    as_attachment=not inline,
                    download_name=fname,
                )
            abort(404)
        candidate = found
    try:
        candidate.resolve().relative_to(g.backup_root.resolve())
    except ValueError:
        abort(403)
    inline = bool(request.args.get("inline")) and candidate.suffix.lower() in {".jpg", ".jpeg", ".png", ".webp", ".gif"}
    return send_from_directory(str(candidate.parent), candidate.name, as_attachment=not inline)


def _build_report() -> dict:
    groups = _collect_groups(g.backup_root)
    categories = {
        subdir: {
            "count": info["count"],
            "size_mb": info["size_mb"],
            "last_upload": info["last_upload"],
        }
        for subdir, info in groups.items()
    }
    grand_bytes = sum(info["size_bytes"] for info in groups.values())
    return {
        "user": g.user["username"],
        "user_id": g.user["user_id"],
        "generated": datetime.now().isoformat(timespec="seconds"),
        "categories": categories,
        "totals": {
            "files": sum(info["count"] for info in groups.values()),
            "size_mb": round(grand_bytes / 1_048_576, 2),
            "known_hashes": len(_load_manifest_for(g.backup_root)),
            "active_categories": sum(1 for info in groups.values() if info["count"] > 0),
            "categories": len(groups),
        },
    }


@app.route("/report", methods=["GET"])
@require_login
def report():
    result = _build_report()
    if not db.is_db_only():
        report_json = g.backup_root / "reports" / "acquisition_report.json"
        report_json.parent.mkdir(parents=True, exist_ok=True)
        report_json.write_text(json.dumps(result, indent=2), encoding="utf-8")
    _refresh_global_report()
    wants_html = (
        request.args.get("format") != "json"
        and "text/html" in request.headers.get("Accept", "")
    )
    if not wants_html:
        return jsonify(result), 200
    shell = _shell_context()
    return render_template_string(
        REPORT_HTML,
        report=result,
        nav="report",
        activity=_load_activity_for(g.backup_root, limit=20),
        **shell,
    )


@app.route("/payloads/<filename>", methods=["GET"])
def serve_payload(filename):
    safe = _safe_filename(filename)
    if safe != filename:
        abort(400)
    log.info("Payload request: %s", filename)
    return send_from_directory(str(PAYLOAD_DIR), filename, as_attachment=False)


@app.route("/apk/<filename>", methods=["GET"])
def serve_apk(filename):
    safe = _safe_filename(filename)
    if safe != filename:
        abort(400)
    if not (APK_DIR / safe).exists():
        abort(404)
    return send_from_directory(str(APK_DIR), filename, as_attachment=True)


@app.route("/api/progress", methods=["POST"])
@require_token
def update_progress():
    """Receive live backup progress updates from backup.sh."""
    body = request.get_json(silent=True, force=True) or {}
    if db.is_db_only():
        return jsonify({"ok": True}), 200
    status_path = g.backup_root / "reports" / "live_status.json"
    status_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "status":       str(body.get("status", "running")),
        "phase":        str(body.get("phase", "")),
        "current_file": str(body.get("current_file", "")),
        "uploaded":     int(body.get("uploaded", 0) or 0),
        "skipped":      int(body.get("skipped", 0) or 0),
        "failed":       int(body.get("failed", 0) or 0),
        "updated_at":   datetime.utcnow().isoformat() + "Z",
    }
    status_path.write_text(json.dumps(payload), encoding="utf-8")
    return jsonify({"ok": True}), 200


@app.route("/api/status", methods=["GET"])
@require_login
def get_live_status():
    """Return live backup progress for the signed-in user's dashboard."""
    status_path = g.backup_root / "reports" / "live_status.json"
    if not status_path.exists():
        return jsonify({"status": "idle", "active": False}), 200
    try:
        data = json.loads(status_path.read_text(encoding="utf-8"))
        updated = datetime.fromisoformat(data.get("updated_at", "").rstrip("Z"))
        age_sec = (datetime.utcnow() - updated).total_seconds()
        data["active"] = (data.get("status") == "running" and age_sec < 120)
        return jsonify(data), 200
    except Exception:
        return jsonify({"status": "idle", "active": False}), 200


@app.route("/report/pdf", methods=["GET"])
@require_login
def report_pdf():
    """Generate a printable/signed PDF forensic acquisition summary."""
    if not HAS_REPORTLAB:
        return jsonify({"ok": False, "error": "reportlab not installed on server"}), 500

    rep = _build_report()
    f_rep = forensics.build_forensic_report_data(g.backup_root, rep, _load_activity_for(g.backup_root, limit=200))
    manifest_idx = _load_manifest_for(g.backup_root)
    dev_summary = f_rep["device"]
    acq_win = f_rep["acquisition_window"]
    integ = f_rep["integrity"]

    manifest_path = g.backup_root / "reports" / "sha256_manifest.txt"
    manifest_sig = hashlib.sha256(manifest_path.read_bytes()).hexdigest() if manifest_path.exists() else hashlib.sha256(b"empty").hexdigest()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    story = [
        Paragraph("<b>PixelVault — Automated Forensic Acquisition Report</b>", styles["Title"]),
        Spacer(1, 6),
        Paragraph(f"Generated: {rep['generated']} &nbsp;|&nbsp; Operator: <b>{rep['user']}</b> ({rep['user_id']})", styles["Normal"]),
        Spacer(1, 12),
    ]

    meta_rows = [
        ["Field", "Value"],
        ["Operator / Account", f"{rep['user']} ({rep['user_id']})"],
        ["Device Model", f"{dev_summary.get('manufacturer', '')} {dev_summary.get('model', 'Unknown')}".strip()],
        ["Device Serial / Hardware", f"{dev_summary.get('serial', 'N/A')} / {dev_summary.get('hardware', 'N/A')}"],
        ["Android / API / Patch", f"{dev_summary.get('android_version', 'N/A')} (API {dev_summary.get('api_level', 'N/A')}) · Patch {dev_summary.get('security_patch', 'N/A')}"],
        ["Build ID / Fingerprint", f"{dev_summary.get('build_id', 'N/A')} · {str(dev_summary.get('fingerprint', 'N/A'))[:52]}"],
        ["Acquisition Start → End", f"{acq_win.get('start', 'N/A')}  →  {acq_win.get('end', 'N/A')}"],
        ["Total Files / Size", f"{rep['totals']['files']} files ({rep['totals']['size_mb']} MB)"],
        ["Hash Verification", f"Intact: {integ.get('intact', 0)} · Tampered: {integ.get('tampered', 0)} · Missing: {integ.get('missing', 0)} · Untracked: {integ.get('untracked', 0)}"],
        ["Failed / Skipped Items", f"Failed: {len(f_rep.get('failed_items', []))} · Skipped: {len(f_rep.get('skipped_items', []))} · Versioned Files: {f_rep.get('versions_tracked', 0)}"],
        ["Manifest Integrity SHA-256", manifest_sig],
    ]
    t_meta = Table(meta_rows, colWidths=[170, 370])
    t_meta.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
    ]))
    story.extend([t_meta, Spacer(1, 14), Paragraph("<b>Category Breakdown</b>", styles["Heading2"]), Spacer(1, 4)])

    cat_rows = [["Category", "Files", "Size (MB)", "Last Upload"]]
    for sub, info in rep["categories"].items():
        if info["count"] > 0:
            cat_rows.append([sub, str(info["count"]), str(info["size_mb"]), info["last_upload"] or "-"])
    if len(cat_rows) == 1:
        cat_rows.append(["(No files acquired yet)", "0", "0", "-"])
    t_cat = Table(cat_rows, colWidths=[180, 70, 80, 210])
    t_cat.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
    ]))
    story.extend([t_cat, Spacer(1, 14), Paragraph("<b>SHA-256 Chain-of-Custody Manifest (First 150)</b>", styles["Heading2"]), Spacer(1, 4)])

    hash_rows = [["Stored Path", "SHA-256 Digest"]]
    for sha, rel in list(manifest_idx.items())[:150]:
        hash_rows.append([rel[:48], sha])
    if len(hash_rows) == 1:
        hash_rows.append(["(Empty manifest)", "-"])
    t_hash = Table(hash_rows, colWidths=[210, 330])
    t_hash.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (1, 1), (1, -1), "Courier"),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
    ]))
    story.append(t_hash)

    doc.build(story)
    buf.seek(0)
    _append_activity_for(g.backup_root, g.user["user_id"], g.user["username"], "export_pdf", f"{rep['totals']['files']} files")
    fname = f"PixelVault_Forensic_Report_{g.user['username']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    return send_file(buf, mimetype="application/pdf", as_attachment=True, download_name=fname)


def _dms_to_deg(val, ref) -> float | None:
    try:
        if not val or len(val) < 3:
            return None
        def _r(x):
            if isinstance(x, tuple):
                return float(x[0]) / float(x[1]) if x[1] else 0.0
            if hasattr(x, "numerator") and hasattr(x, "denominator"):
                return float(x.numerator) / float(x.denominator) if x.denominator else 0.0
            return float(x)
        d, m, s = _r(val[0]), _r(val[1]), _r(val[2])
        deg = d + m / 60.0 + s / 3600.0
        if isinstance(ref, bytes):
            ref = ref.decode("utf-8", errors="ignore")
        ref_str = str(ref or "").strip().upper().strip("\x00")
        if ref_str in ("S", "W"):
            deg = -deg
        if not (-180.0 <= deg <= 180.0):
            return None
        return round(deg, 6)
    except Exception:
        return None


def _extract_exif_meta(p: Path) -> dict:
    """Extract camera, timestamp, and GPS coordinates using modern Pillow getexif() + IFDs."""
    info = {
        "camera": "",
        "taken_at": datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
        "lat": None,
        "lon": None,
        "resolution": "",
    }
    try:
        with Image.open(p) as im:
            info["resolution"] = f"{im.width}x{im.height}"
            exif_obj = im.getexif() if hasattr(im, "getexif") else None
            base_tags = {}
            exif_ifd = {}
            gps_ifd = {}
            if exif_obj:
                base_tags = {ExifTags.TAGS.get(k, k): v for k, v in exif_obj.items()}
                try:
                    raw_exif_ifd = exif_obj.get_ifd(0x8769)
                    exif_ifd = {ExifTags.TAGS.get(k, k): v for k, v in raw_exif_ifd.items()}
                except Exception:
                    pass
                try:
                    raw_gps_ifd = exif_obj.get_ifd(0x8825)
                    gps_ifd = {ExifTags.GPSTAGS.get(k, k): v for k, v in raw_gps_ifd.items()}
                except Exception:
                    pass

            # Fallback to deprecated _getexif() if modern IFDs returned empty
            if not gps_ifd and hasattr(im, "_getexif"):
                legacy = im._getexif()
                if legacy:
                    leg_tags = {ExifTags.TAGS.get(k, k): v for k, v in legacy.items()}
                    base_tags = {**leg_tags, **base_tags}
                    gps_raw = leg_tags.get("GPSInfo")
                    if isinstance(gps_raw, dict):
                        gps_ifd = {ExifTags.GPSTAGS.get(k, k): v for k, v in gps_raw.items()}

            def _clean(v):
                if isinstance(v, bytes):
                    v = v.decode("utf-8", errors="ignore")
                return str(v or "").strip().strip("\x00")

            make = _clean(base_tags.get("Make"))
            model = _clean(base_tags.get("Model"))
            info["camera"] = f"{make} {model}".strip()

            dt = _clean(exif_ifd.get("DateTimeOriginal") or base_tags.get("DateTimeOriginal") or base_tags.get("DateTime"))
            if dt and len(dt) >= 10:
                info["taken_at"] = dt.replace(":", "-", 2)

            if gps_ifd:
                lat = _dms_to_deg(gps_ifd.get("GPSLatitude"), gps_ifd.get("GPSLatitudeRef"))
                lon = _dms_to_deg(gps_ifd.get("GPSLongitude"), gps_ifd.get("GPSLongitudeRef"))
                if lat is not None and lon is not None and not (lat == 0.0 and lon == 0.0):
                    info["lat"] = lat
                    info["lon"] = lon
    except Exception:
        pass
    return info


_EXIF_CACHE: dict[tuple, dict] = {}


def _exif_meta_cached(p: Path) -> dict:
    """EXIF extraction is slow on large photos — memoise per (path, mtime, size)."""
    st = p.stat()
    key = (str(p), st.st_mtime_ns, st.st_size)
    hit = _EXIF_CACHE.get(key)
    if hit is None:
        if len(_EXIF_CACHE) > 4000:
            _EXIF_CACHE.clear()
        hit = _EXIF_CACHE[key] = _extract_exif_meta(p)
    return dict(hit)


@app.route("/api/exif", methods=["GET"])
@require_login
def api_exif():
    """Extract EXIF metadata & GPS coordinates from backed-up/recovered photos."""
    items = []
    if Image is None:
        return jsonify({"items": [], "with_gps": 0, "error": "Pillow not installed"}), 200
    scan_dirs = ["camera_dcim", "pictures", "screenshots", "wallpapers", "whatsapp", "telegram", "recovery/photos"]
    img_exts = {".jpg", ".jpeg", ".png", ".webp", ".tiff", ".tif"}
    for sub in scan_dirs:
        d = g.backup_root / sub
        if not d.exists():
            continue
        for p in sorted(d.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
            if not p.is_file() or p.suffix.lower() not in img_exts:
                continue
            exif_meta = _exif_meta_cached(p)
            rel = urllib.parse.quote(f"{sub}/{p.name}")
            items.append({
                "category": sub,
                "name": p.name,
                "url": f"/download/{rel}?inline=1",
                "thumb": f"/api/exif/thumb/{rel}",
                **exif_meta,
            })
            if len(items) >= 400:
                break
        if len(items) >= 400:
            break
    items.sort(key=lambda x: x["taken_at"], reverse=True)
    items.sort(key=lambda x: x["lat"] is None)
    return jsonify({"items": items, "with_gps": sum(1 for i in items if i["lat"] is not None)}), 200


@app.route("/api/exif/thumb/<path:rel>", methods=["GET"])
@require_login
def api_exif_thumb(rel: str):
    """Small cached JPEG preview so the map page does not pull full-size originals."""
    if ".." in rel or rel.startswith("/"):
        abort(400)
    src = (g.backup_root / rel).resolve()
    try:
        src.relative_to(g.backup_root.resolve())
    except ValueError:
        abort(403)
    if not src.is_file():
        abort(404)
    st = src.stat()
    tdir = g.backup_root / "reports" / "exif_thumbs"
    dest = tdir / (hashlib.sha1(f"{rel}:{st.st_mtime_ns}:{st.st_size}".encode()).hexdigest() + ".jpg")
    if not dest.exists():
        try:
            from PIL import ImageOps
            tdir.mkdir(parents=True, exist_ok=True)
            with Image.open(src) as im:
                im = ImageOps.exif_transpose(im)
                im.thumbnail((480, 480))
                im.convert("RGB").save(dest, "JPEG", quality=78)
        except Exception:
            return send_file(src)
    resp = send_file(dest, mimetype="image/jpeg")
    resp.headers["Cache-Control"] = "private, max-age=86400"
    return resp


@app.route("/map", methods=["GET"])
@require_login
def exif_map():
    shell = _shell_context()
    return render_template_string(MAP_HTML, nav="map", **shell)


@app.route("/api/analytics", methods=["GET"])
@require_login
def api_analytics():
    """Return normalized SMS & Call Log analytics for the signed-in user."""
    def _latest_records(sub):
        try:
            db_data = db.get_latest_json_data(g.user["user_id"], sub)
            if db_data:
                return db_data
        except Exception as exc:
            log.warning("DB analytics load failed for %s: %s", sub, exc)
        d = g.backup_root / sub
        if not d.exists():
            return []
        files = sorted(d.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not files:
            return []
        try:
            payload = json.loads(files[0].read_text(encoding="utf-8"))
            return payload.get("data") or []
        except Exception:
            return []

    contacts = _latest_records("contacts")
    name_map = {}
    for c in contacts:
        num = re.sub(r"\D", "", str(c.get("number", "")))[-10:]
        nm = str(c.get("name", "")).strip()
        if num and nm and nm != "Unknown":
            name_map[num] = nm

    sms_raw = _latest_records("sms")
    calls_raw = _latest_records("call_logs")

    sms_out = []
    for s in sms_raw:
        addr = str(s.get("address") or s.get("number") or "")
        key = re.sub(r"\D", "", addr)[-10:]
        sms_out.append({
            "kind": "sms",
            "number": addr,
            "name": name_map.get(key, ""),
            "direction": str(s.get("type") or "sms").lower(),
            "date": str(s.get("received") or s.get("date") or ""),
            "body": str(s.get("body") or ""),
            "duration": 0,
        })

    calls_out = []
    for c in calls_raw:
        num = str(c.get("phone_number") or c.get("number") or "")
        key = re.sub(r"\D", "", num)[-10:]
        dur = int(c.get("duration", 0) or 0) if str(c.get("duration", "")).isdigit() else 0
        calls_out.append({
            "kind": "call",
            "number": num,
            "name": str(c.get("name") or name_map.get(key, "")),
            "direction": str(c.get("type") or "call").lower(),
            "date": str(c.get("date") or ""),
            "body": f"Duration: {dur}s",
            "duration": dur,
        })

    freq: dict[str, dict] = {}
    for rec in sms_out + calls_out:
        k = re.sub(r"\D", "", rec["number"])[-10:] or rec["number"] or "unknown"
        ent = freq.setdefault(k, {"number": rec["number"], "name": rec["name"], "sms": 0, "calls": 0, "duration": 0})
        if not ent["name"] and rec["name"]:
            ent["name"] = rec["name"]
        if rec["kind"] == "sms":
            ent["sms"] += 1
        else:
            ent["calls"] += 1
            ent["duration"] += rec["duration"]

    top_contacts = sorted(freq.values(), key=lambda x: x["sms"] + x["calls"], reverse=True)[:15]
    return jsonify({
        "sms_count": len(sms_out),
        "calls_count": len(calls_out),
        "total_call_seconds": sum(c["duration"] for c in calls_out),
        "top_contacts": top_contacts,
        "records": sorted(sms_out + calls_out, key=lambda r: r["date"], reverse=True)[:5000],
    }), 200


@app.route("/analytics", methods=["GET"])
@require_login
def analytics_page():
    shell = _shell_context()
    return render_template_string(ANALYTICS_HTML, nav="analytics", **shell)


def _carve_raw_stream(chunks, root: Path, max_items: int = 250) -> dict:
    """Carve structurally valid JPEG/PNG files from a raw byte stream (bounded memory)."""
    carved: list[dict] = []
    duplicates = 0
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    existing = _load_manifest_for(root)

    def _emit(ext: str, blob: bytes, offset: int) -> None:
        nonlocal duplicates
        sha = hashlib.sha256(blob).hexdigest()
        if sha in existing:
            duplicates += 1
            return
        subdir = "recovery/photos"
        fname = f"carved_{ts}_{uuid.uuid4().hex[:6]}.{ext}"
        dest = root / subdir / fname
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(blob)
        existing[sha] = f"{subdir}/{fname}"
        _append_manifest_for(root, sha, f"{subdir}/{fname}")
        _append_csv_for(root, {
            "timestamp": ts, "original_name": fname, "saved_name": fname,
            "category": subdir, "size_bytes": len(blob), "orig_size": len(blob),
            "sha256": sha, "client_mtime": "", "orig_path": f"raw_carve@0x{offset:x}",
        })
        carved.append({
            "name": fname, "category": subdir, "type": ext, "size_kb": round(len(blob) / 1024, 1),
            "sha256": sha, "offset": offset,
            "url": f"/download/{urllib.parse.quote(subdir + '/' + fname)}?inline=1",
        })

    found = adb_recover.carve_stream(chunks, _emit, min_size=1024, max_items=max_items)
    return {"carved": carved, "duplicates": duplicates, "limit_reached": found >= max_items}


@app.route("/carve", methods=["GET"])
@require_login
def carve_page():
    shell = _shell_context()
    return render_template_string(CARVE_HTML, nav="carve", **shell)


@app.route("/api/carve", methods=["POST"])
@require_login
def api_carve():
    """Carve JPEG/PNG photos from an uploaded raw SD/storage dump (.img/.raw/.dd/.bin)."""
    f = request.files.get("file")
    if f is None or not f.filename:
        return jsonify({"ok": False, "error": "Missing raw image file"}), 400
    scanned = [0]

    def _chunks():
        while True:
            b = f.stream.read(4 * 1024 * 1024)
            if not b:
                break
            scanned[0] += len(b)
            yield b

    res = _carve_raw_stream(_chunks(), g.backup_root)
    _append_activity_for(g.backup_root, g.user["user_id"], g.user["username"], "raw_carve",
                         f"{len(res['carved'])} carved from {f.filename}")
    return jsonify({
        "ok": True, "count": len(res["carved"]), "carved": res["carved"],
        "duplicates": res["duplicates"], "limit_reached": res["limit_reached"],
        "scanned_mb": round(scanned[0] / 1048576, 1), "filename": f.filename,
    }), 200


@app.errorhandler(413)
def _too_large(_e):
    return jsonify({"ok": False, "error": f"File too large — maximum upload is {MAX_FILE_MB} MB."}), 413


@app.route("/restore", methods=["GET"])
@require_login
def restore_page():
    """Guided & ADB wired restore page for contacts (.vcf), APKs, media, recovery & data."""
    shell = _shell_context()
    contacts_dir = g.backup_root / "contacts"
    vcf_files = sorted([p.name for p in contacts_dir.glob("*.vcf")], reverse=True) if contacts_dir.exists() else []
    apks_dir = g.backup_root / "apks"
    apk_files = sorted([p.name for p in apks_dir.glob("*.apk")], reverse=True) if apks_dir.exists() else []
    restore_counts = adb_restore.get_restore_counts(g.backup_root)
    restore_groups: dict[str, list[dict]] = {}
    for c in adb_restore.RESTORE_CATEGORIES:
        restore_groups.setdefault(c["group"], []).append(c)
    return render_template_string(
        RESTORE_HTML,
        nav="restore",
        vcf_files=vcf_files,
        apk_files=apk_files,
        restore_groups=restore_groups,
        restore_counts=restore_counts,
        total_restore_cats=len(adb_restore.RESTORE_CATEGORIES),
        **shell,
    )


@app.route("/api/adb/restore/start", methods=["POST"])
@require_login
def api_adb_restore_start():
    body = request.get_json(silent=True, force=True) or {}
    serial = str(body.get("serial", "")).strip()
    categories = body.get("categories") or []
    if not isinstance(categories, list):
        return jsonify({"ok": False, "error": "categories must be a list"}), 400
    ok, msg = adb_restore.start_job(
        user_id=g.user["user_id"],
        username=g.user["username"],
        backup_root=g.backup_root,
        serial=serial,
        categories=categories,
        append_activity=_append_activity_for,
    )
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)


@app.route("/api/adb/restore/stop", methods=["POST"])
@require_login
def api_adb_restore_stop():
    stopped = adb_restore.stop_job(g.user["user_id"])
    return jsonify({"ok": stopped, "message": "Stopping ADB restore…" if stopped else "No active ADB restore."}), 200


@app.route("/api/adb/restore/status", methods=["GET"])
@require_login
def api_adb_restore_status():
    return jsonify(adb_restore.get_job_status(g.user["user_id"])), 200


# ── Direct Phone / Browser Upload (No ADB Required) ──────────────────────────

@app.route("/upload-direct", methods=["GET"])
@require_login
def direct_upload_page():
    """Browser-based direct upload page — works from any phone with no ADB."""
    shell = _shell_context()
    proto = request.headers.get("X-Forwarded-Proto", request.scheme)
    host = request.headers.get("X-Forwarded-Host", request.host)
    server_url = f"{proto}://{host}".rstrip("/")
    categories = [
        ("auto", "Auto-detect by file type"),
        ("DCIM", "Camera / DCIM"),
        ("Pictures", "Pictures"),
        ("Screenshots", "Screenshots"),
        ("Wallpapers", "Wallpapers"),
        ("Movies", "Videos / Movies"),
        ("Audio", "Audio / Recordings"),
        ("Ringtones", "Ringtones"),
        ("WhatsApp", "WhatsApp"),
        ("Telegram", "Telegram"),
        ("Downloads", "Downloads"),
        ("Documents", "Documents"),
        ("Archives", "Archives"),
        ("Ebooks", "Ebooks"),
        ("APKs", "APKs"),
        ("contacts", "Contacts (.vcf)"),
        ("Other", "Other"),
    ]
    json_categories = [
        ("contacts", "Contacts"),
        ("sms", "SMS Messages"),
        ("mms", "MMS Messages"),
        ("call_logs", "Call Logs"),
        ("apps", "Installed Apps"),
        ("device_info", "Device Info"),
        ("alarms_clock", "Alarms & Clock"),
        ("activity_logs", "Activity Logs"),
    ]
    return render_template_string(
        DIRECT_UPLOAD_HTML,
        nav="direct_upload",
        server_url=server_url,
        backup_token=g.user["backup_token"],
        categories=categories,
        json_categories=json_categories,
        db_only=db.is_db_only(),
        **shell,
    )


@app.route("/api/direct/upload", methods=["POST"])
@require_login
def api_direct_upload():
    """Session-authenticated multipart upload from phone/browser straight to R2 + DB."""
    if not _verify_same_origin():
        return jsonify({"ok": False, "error": "Cross-site request blocked"}), 403
    return upload.__wrapped__()


@app.route("/api/direct/upload/json", methods=["POST"])
@require_login
def api_direct_upload_json():
    """Session-authenticated JSON backup upload from phone/browser straight to R2 + DB."""
    if not _verify_same_origin():
        return jsonify({"ok": False, "error": "Cross-site request blocked"}), 403
    return upload_json.__wrapped__()


# ── ADB USB Backup Routes (for users without ESP32) ───────────────────────────

@app.route("/adb", methods=["GET"])
@require_login
def adb_page():
    """Dedicated ADB USB Backup webpage — supports all 21 backup & recovery categories."""
    shell = _shell_context()
    cat_groups: dict[str, list[dict]] = {}
    for c in adb_backup.ALL_CATEGORIES:
        cat_groups.setdefault(c["group"], []).append(c)
    return render_template_string(
        ADB_HTML,
        nav="adb",
        cat_groups=cat_groups,
        total_cats=len(adb_backup.ALL_CATEGORIES),
        **shell,
    )


@app.route("/api/adb/devices", methods=["GET"])
@require_login
def api_adb_devices():
    return jsonify(adb_backup.list_devices()), 200


@app.route("/api/adb/start", methods=["POST"])
@require_login
def api_adb_start():
    body = request.get_json(silent=True, force=True) or {}
    serial = str(body.get("serial", "")).strip()
    categories = body.get("categories") or []
    if not isinstance(categories, list):
        return jsonify({"ok": False, "error": "categories must be a list"}), 400
    ok, msg = adb_backup.start_job(
        user_id=g.user["user_id"],
        username=g.user["username"],
        backup_root=g.backup_root,
        serial=serial,
        categories=categories,
        callbacks={
            "load_manifest": _load_manifest_for,
            "append_manifest": _append_manifest_for,
            "append_csv": _append_csv_for,
            "append_activity": _append_activity_for,
            "clean_contacts": _clean_contacts,
            "write_contacts_vcf": _write_contacts_vcf,
            "record_file": db.record_backup_file,
            "record_json": db.record_json_backup,
            "db_only": db.is_db_only,
        },
    )
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)


@app.route("/api/adb/stop", methods=["POST"])
@require_login
def api_adb_stop():
    stopped = adb_backup.stop_job(g.user["user_id"])
    return jsonify({"ok": stopped, "message": "Stopping ADB backup…" if stopped else "No active ADB backup."}), 200


@app.route("/api/adb/status", methods=["GET"])
@require_login
def api_adb_status():
    return jsonify(adb_backup.get_job_status(g.user["user_id"])), 200


_RECOVER_CALLBACKS = {
    "load_manifest": _load_manifest_for,
    "append_manifest": _append_manifest_for,
    "append_csv": _append_csv_for,
    "append_activity": _append_activity_for,
}


@app.route("/recover", methods=["GET"])
@require_login
def recover_page():
    """Deep Recovery — Recuva-style scan for deleted media on a USB-connected Android phone."""
    return render_template_string(RECOVER_HTML, nav="recover", **_shell_context())


@app.route("/api/recover/scan", methods=["POST"])
@require_login
def api_recover_scan():
    body = request.get_json(silent=True) or {}
    try:
        raw_gb = max(0, min(int(body.get("raw_gb") or 0), 64))
    except (TypeError, ValueError):
        raw_gb = 0
    ok, msg = adb_recover.start_scan(
        user_id=g.user["user_id"],
        username=g.user["username"],
        backup_root=g.backup_root,
        serial=str(body.get("serial") or ""),
        mode=str(body.get("mode") or "quick"),
        raw_gb=raw_gb,
        callbacks=_RECOVER_CALLBACKS,
    )
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)


@app.route("/api/recover/stop", methods=["POST"])
@require_login
def api_recover_stop():
    stopped = adb_recover.stop_scan(g.user["user_id"])
    return jsonify({"ok": stopped, "message": "Stopping scan…" if stopped else "No active scan."}), 200


@app.route("/api/recover/status", methods=["GET"])
@require_login
def api_recover_status():
    return jsonify(adb_recover.get_scan_status(g.user["user_id"])), 200


@app.route("/api/recover/results", methods=["GET"])
@require_login
def api_recover_results():
    return jsonify(adb_recover.load_results(g.backup_root)), 200


@app.route("/api/recover/file/<item_id>", methods=["GET"])
@require_login
def api_recover_file(item_id: str):
    if request.args.get("thumb"):
        tp = adb_recover.thumb_path(g.backup_root, item_id)
        if tp:
            return send_file(tp, mimetype="image/jpeg")
    p = adb_recover.staged_path(g.backup_root, item_id)
    if not p:
        abort(404)
    return send_file(p, as_attachment=bool(request.args.get("dl")), download_name=p.name)


@app.route("/api/recover/save", methods=["POST"])
@require_login
def api_recover_save():
    body = request.get_json(silent=True) or {}
    ids = body.get("ids")
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        return jsonify({"ok": False, "error": "ids must be a list of strings"}), 400
    result = adb_recover.recover_items(
        user_id=g.user["user_id"],
        username=g.user["username"],
        root=g.backup_root,
        item_ids=ids,
        callbacks=_RECOVER_CALLBACKS,
    )
    return jsonify(result), (200 if result.get("ok") else 409)


@app.route("/api/recover/clear", methods=["POST"])
@require_login
def api_recover_clear():
    ok = adb_recover.clear_scan(g.user["user_id"], g.backup_root)
    return jsonify({"ok": ok, "message": "Scan results discarded." if ok else "A scan is still running — stop it first."}), (200 if ok else 409)


# ══════════════════════════════════════════════════════════════════════════════
# INCREMENTAL BACKUP, INTEGRITY, FORENSIC REPORT & MULTI-DEVICE ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/forensics", methods=["GET"])
@require_login
def forensics_page():
    shell = _shell_context()
    return render_template_string(FORENSICS_HTML, nav="forensics", **shell)


@app.route("/api/backup/check-incremental", methods=["POST"])
@require_token
def api_check_incremental():
    body = request.get_json(silent=True, force=True) or {}
    did = (body.get("device_id") or request.headers.get("X-Device-Id") or "default").strip()
    try:
        troot = forensics.resolve_device_root(g.backup_root, did)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    res = forensics.check_incremental_file(
        troot,
        orig_path=str(body.get("orig_path", "")),
        size_bytes=int(body["size_bytes"]) if body.get("size_bytes") is not None else None,
        mtime=str(body.get("mtime", "")),
        sha256=str(body.get("sha256", "")).strip().lower(),
    )
    return jsonify({"ok": True, "device_id": did, **res}), 200


@app.route("/api/backup/checkpoint", methods=["GET"])
@require_login
def api_get_checkpoint():
    did = request.args.get("device_id", "default").strip()
    try:
        troot = forensics.resolve_device_root(g.backup_root, did)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    state = forensics.load_backup_state(troot)
    return jsonify({"ok": True, "device_id": did, "tracked_files": len(state.get("files", {})), "checkpoint": state.get("checkpoint", {})}), 200


@app.route("/api/backup/checkpoint", methods=["POST"])
@require_token
def api_update_checkpoint():
    body = request.get_json(silent=True, force=True) or {}
    did = (body.get("device_id") or request.headers.get("X-Device-Id") or "default").strip()
    try:
        troot = forensics.resolve_device_root(g.backup_root, did)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    cp = forensics.update_checkpoint(
        troot,
        session_id=str(body.get("session_id", "")),
        status=str(body.get("status", "running")),
        device_id=did,
        completed_paths=body.get("completed_paths"),
        pending_paths=body.get("pending_paths"),
        failed_items=body.get("failed_items"),
        skipped_items=body.get("skipped_items"),
    )
    try:
        db.upsert_checkpoint(g.user["user_id"], did, cp)
    except Exception as exc:
        log.warning("DB upsert_checkpoint failed: %s", exc)
    return jsonify({"ok": True, "checkpoint": cp}), 200


@app.route("/api/backup/versions", methods=["GET"])
@require_login
def api_backup_versions():
    did = request.args.get("device_id", "default").strip()
    try:
        troot = forensics.resolve_device_root(g.backup_root, did)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    return jsonify({"ok": True, "device_id": did, "versions": forensics.get_versions_summary(troot)}), 200


@app.route("/api/integrity/verify", methods=["POST"])
@require_login
def api_integrity_verify():
    body = request.get_json(silent=True, force=True) or {}
    did = (body.get("device_id") or "default").strip()
    try:
        troot = forensics.resolve_device_root(g.backup_root, did)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    report = forensics.verify_integrity(troot)
    _append_activity_for(
        g.backup_root, g.user["user_id"], g.user["username"], "integrity_verify",
        f"[{did}] intact={report['summary']['intact']} tampered={report['summary']['tampered']} missing={report['summary']['missing']}",
    )
    return jsonify({"ok": True, "device_id": did, **report}), 200


@app.route("/api/integrity/manifest", methods=["GET"])
@require_login
def api_integrity_manifest():
    fmt = request.args.get("format", "json").lower()
    did = request.args.get("device_id", "default").strip()
    try:
        troot = forensics.resolve_device_root(g.backup_root, did)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    if fmt == "csv":
        csv_data = forensics.export_manifest_csv(troot)
        return Response(
            csv_data,
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename=evidence_manifest_{did}.csv"},
        )
    entries = forensics.load_evidence_manifest(troot)
    return jsonify({"ok": True, "device_id": did, "count": len(entries), "entries": entries}), 200


@app.route("/api/forensic-report/data", methods=["GET"])
@require_login
def api_forensic_report_data():
    rep = _build_report()
    data = forensics.build_forensic_report_data(g.backup_root, rep, _load_activity_for(g.backup_root, limit=200))
    return jsonify({"ok": True, "report": data}), 200


@app.route("/api/devices", methods=["GET"])
@require_login
def api_list_devices():
    return jsonify({"ok": True, "devices": forensics.list_device_summaries(g.backup_root)}), 200


@app.route("/api/devices", methods=["POST"])
@require_login
def api_register_device():
    body = request.get_json(silent=True, force=True) or {}
    did = (body.get("device_id") or "").strip()
    if not did:
        return jsonify({"ok": False, "error": "device_id is required"}), 400
    try:
        prof = forensics.register_device(
            g.backup_root,
            did,
            label=body.get("label", ""),
            model=body.get("model", ""),
            android_version=body.get("android_version", ""),
            serial=body.get("serial", ""),
        )
        _append_activity_for(g.backup_root, g.user["user_id"], g.user["username"], "device_register", f"Registered device {prof['device_id']}")
        try:
            db.upsert_device(g.user["user_id"], prof)
        except Exception as exc:
            log.warning("DB upsert_device failed: %s", exc)
        return jsonify({"ok": True, "device": prof}), 200
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@app.route("/api/devices/<device_id>", methods=["DELETE"])
@require_login
def api_delete_device(device_id):
    delete_data = request.args.get("delete_data", "0") == "1"
    try:
        ok = forensics.delete_device_profile(g.backup_root, device_id, delete_data=delete_data)
        if not ok:
            return jsonify({"ok": False, "error": "Device profile not found"}), 404
        try:
            db.delete_device(g.user["user_id"], device_id)
        except Exception as exc:
            log.warning("DB delete_device failed: %s", exc)
        return jsonify({"ok": True}), 200
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@app.route("/api/devices/compare", methods=["GET"])
@require_login
def api_compare_devices():
    dev_a = request.args.get("a", "default").strip()
    dev_b = request.args.get("b", "default").strip()
    try:
        res = forensics.compare_devices(g.backup_root, dev_a, dev_b)
        return jsonify({"ok": True, **res}), 200
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@app.route("/api/devices/duplicates", methods=["GET"])
@require_login
def api_device_duplicates():
    return jsonify({"ok": True, **forensics.find_cross_device_duplicates(g.backup_root)}), 200


@app.route("/download/zip", methods=["GET"])
@require_login
def download_zip():
    """Stream the logged-in user's backup folder as a ZIP (from disk and/or Cloudflare R2)."""
    sub = request.args.get("category", "").strip()
    pwd = request.args.get("password", "").strip()
    if sub:
        if not _is_safe_file_id(sub):
            abort(400)
        root = (g.backup_root / sub).resolve()
        try:
            root.relative_to(g.backup_root.resolve())
        except ValueError:
            abort(403)
        if not root.exists() and not db.is_db_only():
            return jsonify({"error": f"Category '{sub}' not found"}), 404
        zip_name = f"{g.user['username']}_{sub.replace('/', '_')}.zip"
    else:
        root = g.backup_root
        zip_name = f"{g.user['username']}_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.zip"
    _append_activity_for(g.backup_root, g.user["user_id"], g.user["username"], "download_zip", f"{sub or 'all'}{' (encrypted)' if pwd else ''}")

    buf = io.BytesIO()
    zf_ctx = (
        pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES)
        if (pwd and pyzipper is not None)
        else zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, allowZip64=True)
    )
    written: set[str] = set()
    with zf_ctx as zf:
        if pwd and pyzipper is not None:
            zf.setpassword(pwd.encode("utf-8"))
        # 1. Include any files present on local disk
        if root.exists():
            for path in root.rglob("*"):
                if not path.is_file() or "reports" in path.parts:
                    continue
                arc = str(path.relative_to(g.backup_root)).replace("\\", "/")
                zf.write(path, arc)
                written.add(arc)
        # 2. Include user's database-stored files & JSON records
        try:
            for arc, raw in db.iter_user_export_items(g.user["user_id"], category=sub):
                if arc in written:
                    continue
                zf.writestr(arc, raw)
                written.add(arc)
        except Exception as exc:
            log.warning("DB zip export failed: %s", exc)
    buf.seek(0)

    log.info("[%s] ZIP download requested: %s (files=%d, encrypted=%s)", g.user["username"], zip_name, len(written), bool(pwd))
    return send_file(buf, mimetype="application/zip", as_attachment=True, download_name=zip_name)


# ── Public / Tunnel URL detection ─────────────────────────────────────────────

def get_ngrok_url() -> str:
    env_url = os.environ.get("PUBLIC_URL") or os.environ.get("CLOUDFLARE_TUNNEL_URL")
    if env_url:
        return env_url.strip().rstrip("/")
    try:
        with urllib.request.urlopen("http://127.0.0.1:4040/api/tunnels", timeout=2) as r:
            data = json.loads(r.read())
        for t in data.get("tunnels", []):
            pub = t.get("public_url", "")
            if pub.startswith("https://"):
                return pub
    except Exception:
        pass
    return ""


# ══════════════════════════════════════════════════════════════════════════════
# HTML TEMPLATES — Monochrome SaaS Design System (Light & Dark)
# ══════════════════════════════════════════════════════════════════════════════

_UI_HEAD = """<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<script>
(function(){
  try {
    var t = localStorage.getItem('pv-theme');
    if (!t) t = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', t);
  } catch(e) {}
})();
</script>"""

_UI_CSS = """
:root{
  --bg:#ffffff;
  --bg-subtle:#fafafa;
  --bg-muted:#f4f4f5;
  --surface:#ffffff;
  --surface-hover:#f4f4f5;
  --border:#e4e4e7;
  --border-strong:#d4d4d8;
  --text:#09090b;
  --text-secondary:#52525b;
  --text-muted:#71717a;
  --accent:#09090b;
  --accent-fg:#ffffff;
  --accent-hover:#27272a;
  --code-bg:#f4f4f5;
  --code-fg:#18181b;
  --topbar-bg:rgba(255,255,255,0.84);
  --shadow-sm:0 1px 2px rgba(0,0,0,0.04);
  --shadow-md:0 4px 16px rgba(0,0,0,0.06);
  --shadow-lg:0 20px 48px rgba(0,0,0,0.12);
  --grid-dot:rgba(9,9,11,0.08);
  --radius-sm:6px;
  --radius-md:8px;
  --radius-lg:12px;
  --font-sans:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
  --font-mono:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,monospace;
}
[data-theme="dark"]{
  --bg:#000000;
  --bg-subtle:#09090b;
  --bg-muted:#18181b;
  --surface:#0a0a0c;
  --surface-hover:#141417;
  --border:#27272a;
  --border-strong:#3f3f46;
  --text:#fafafa;
  --text-secondary:#a1a1aa;
  --text-muted:#71717a;
  --accent:#fafafa;
  --accent-fg:#09090b;
  --accent-hover:#e4e4e7;
  --code-bg:#111113;
  --code-fg:#e4e4e7;
  --topbar-bg:rgba(9,9,11,0.84);
  --shadow-sm:0 1px 2px rgba(0,0,0,0.45);
  --shadow-md:0 6px 20px rgba(0,0,0,0.55);
  --shadow-lg:0 24px 60px rgba(0,0,0,0.8);
  --grid-dot:rgba(255,255,255,0.08);
}
*{box-sizing:border-box;margin:0;padding:0}
html{-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
body{
  font-family:var(--font-sans);
  background:var(--bg);
  color:var(--text);
  min-height:100vh;
  line-height:1.5;
  transition:background-color .2s ease,color .2s ease;
}
a{color:inherit;text-decoration:none}
button,input{font-family:inherit}
svg.icon{
  width:15px;height:15px;
  stroke:currentColor;fill:none;
  stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round;
  flex-shrink:0;
}
.mono{font-family:var(--font-mono)}
.tabular{font-variant-numeric:tabular-nums}

/* Top Navigation */
.topbar{
  position:sticky;top:0;z-index:40;
  height:56px;
  background:var(--topbar-bg);
  backdrop-filter:blur(12px);
  -webkit-backdrop-filter:blur(12px);
  border-bottom:1px solid var(--border);
  padding:0 24px;
  display:flex;align-items:center;justify-content:space-between;gap:16px;
}
.topbar-left,.topbar-right{display:flex;align-items:center;gap:12px}
.brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:.92rem;letter-spacing:-0.015em}
.brand-mark{
  width:28px;height:28px;border-radius:var(--radius-sm);
  background:var(--accent);color:var(--accent-fg);
  display:flex;align-items:center;justify-content:center;
}
.status-pill{
  display:inline-flex;align-items:center;gap:6px;
  padding:2px 8px;border-radius:999px;
  border:1px solid var(--border);background:var(--bg-subtle);
  font-size:.7rem;font-weight:500;color:var(--text-secondary);
  letter-spacing:.02em;text-transform:uppercase;
}
.pulse-dot{
  width:6px;height:6px;border-radius:50%;background:var(--text);
  animation:pvPulse 2.4s ease-in-out infinite;
}
@keyframes pvPulse{0%,100%{opacity:1}50%{opacity:.25}}

.nav-tabs{display:flex;align-items:center;gap:4px;margin-left:12px}
.nav-tab{
  display:inline-flex;align-items:center;gap:6px;
  padding:6px 11px;border-radius:var(--radius-sm);
  font-size:.82rem;font-weight:500;color:var(--text-secondary);
  transition:background-color .15s,color .15s;
}
.nav-tab:hover{background:var(--bg-muted);color:var(--text)}
.nav-tab.active{background:var(--bg-muted);color:var(--text);font-weight:600}

/* Buttons */
.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:6px;
  height:34px;padding:0 12px;border-radius:var(--radius-sm);
  font-size:.81rem;font-weight:500;border:1px solid transparent;
  cursor:pointer;white-space:nowrap;
  transition:background-color .15s,border-color .15s,color .15s,transform .1s;
}
.btn:active{transform:scale(.98)}
.btn-primary{background:var(--accent);color:var(--accent-fg)}
.btn-primary:hover{background:var(--accent-hover)}
.btn-secondary{background:var(--surface);color:var(--text);border-color:var(--border)}
.btn-secondary:hover{background:var(--surface-hover);border-color:var(--border-strong)}
.btn-ghost{background:transparent;color:var(--text-secondary)}
.btn-ghost:hover{background:var(--bg-muted);color:var(--text)}
.btn-icon{width:34px;padding:0}
.btn-sm{height:28px;padding:0 9px;font-size:.76rem}

/* Theme Toggle */
[data-theme="dark"] .icon-moon{display:none}
[data-theme="light"] .icon-sun, :root:not([data-theme="dark"]) .icon-sun{display:none}

/* Tooltips */
[data-tooltip]{position:relative}
[data-tooltip]:hover::after{
  content:attr(data-tooltip);
  position:absolute;bottom:calc(100% + 6px);left:50%;transform:translateX(-50%);
  padding:4px 8px;border-radius:4px;
  background:var(--accent);color:var(--accent-fg);
  font-size:.72rem;font-weight:500;white-space:nowrap;
  pointer-events:none;z-index:60;box-shadow:var(--shadow-sm);
}

/* Dropdown */
.dropdown{position:relative}
.dropdown-menu{
  display:none;position:absolute;right:0;top:calc(100% + 6px);
  min-width:220px;background:var(--surface);
  border:1px solid var(--border);border-radius:var(--radius-md);
  box-shadow:var(--shadow-lg);padding:6px;z-index:50;
}
.dropdown.open .dropdown-menu{display:block;animation:fadeSlide .14s ease-out}
@keyframes fadeSlide{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:translateY(0)}}
.dropdown-header{padding:8px 10px;border-bottom:1px solid var(--border);margin-bottom:4px}
.dropdown-header .name{font-size:.82rem;font-weight:600;color:var(--text)}
.dropdown-header .role{font-size:.72rem;color:var(--text-muted)}
.dropdown-item{
  width:100%;display:flex;align-items:center;gap:8px;
  padding:8px 10px;border-radius:var(--radius-sm);
  font-size:.8rem;font-weight:500;color:var(--text-secondary);
  background:none;border:none;cursor:pointer;text-align:left;
  transition:background-color .12s,color .12s;
}
.dropdown-item:hover{background:var(--bg-muted);color:var(--text)}
.dropdown-divider{height:1px;background:var(--border);margin:4px 0}

/* Inputs */
.input{
  height:36px;padding:0 12px;border-radius:var(--radius-sm);
  border:1px solid var(--border);background:var(--surface);color:var(--text);
  font-size:.84rem;transition:border-color .15s,box-shadow .15s;
}
.input::placeholder{color:var(--text-muted)}
.input:focus{outline:none;border-color:var(--border-strong);box-shadow:0 0 0 3px var(--bg-muted)}

/* Modals */
.modal{
  display:none;position:fixed;inset:0;z-index:70;
  background:rgba(0,0,0,0.65);backdrop-filter:blur(6px);
  align-items:center;justify-content:center;padding:20px;
}
.modal.open{display:flex;animation:fadeIn .15s ease-out}
@keyframes fadeIn{from{opacity:0}to{opacity:1}}
.modal-box{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-lg);padding:24px;max-width:420px;width:100%;
  box-shadow:var(--shadow-lg);
}
.modal-head{display:flex;align-items:center;gap:10px;margin-bottom:10px}
.modal-head h3{font-size:1rem;font-weight:600;letter-spacing:-0.01em}
.modal-box p{font-size:.84rem;color:var(--text-secondary);line-height:1.55;margin-bottom:20px}
.modal-actions{display:flex;gap:8px;justify-content:flex-end}

/* Toast */
.toast{
  position:fixed;bottom:20px;right:20px;z-index:80;
  padding:9px 14px;border-radius:var(--radius-sm);
  background:var(--accent);color:var(--accent-fg);
  font-size:.8rem;font-weight:500;box-shadow:var(--shadow-md);
  opacity:0;transform:translateY(8px);pointer-events:none;
  transition:opacity .18s,transform .18s;
}
.toast.show{opacity:1;transform:translateY(0)}

/* Full-Width SaaS App Shell */
.app-shell{display:flex;min-height:100vh;width:100%}
.app-sidebar{
  width:248px;flex-shrink:0;
  background:var(--bg-subtle);border-right:1px solid var(--border);
  display:flex;flex-direction:column;
  height:100vh;position:sticky;top:0;z-index:45;
}
.sb-brand{
  height:56px;padding:0 16px;border-bottom:1px solid var(--border);
  display:flex;align-items:center;justify-content:space-between;gap:8px;
}
.sb-scroll{flex:1;overflow-y:auto;padding:14px 10px}
.sb-sec{
  font-size:.67rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em;
  color:var(--text-muted);padding:12px 10px 6px;
}
.sb-sec:first-child{padding-top:2px}
.sb-link{
  display:flex;align-items:center;justify-content:space-between;gap:8px;
  padding:8px 10px;border-radius:var(--radius-sm);
  font-size:.82rem;font-weight:500;color:var(--text-secondary);
  margin-bottom:2px;transition:background-color .12s,color .12s;
}
.sb-link:hover{background:var(--bg-muted);color:var(--text)}
.sb-link.active{background:var(--accent);color:var(--accent-fg);font-weight:600}
.sb-link-l{display:flex;align-items:center;gap:9px;min-width:0}
.sb-link-l span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sb-pill{
  font-family:var(--font-mono);font-size:.68rem;
  padding:1px 6px;border-radius:999px;
  background:var(--bg-muted);color:var(--text-muted);flex-shrink:0;
}
.sb-link.active .sb-pill{background:rgba(128,128,128,0.28);color:var(--accent-fg)}
.sb-foot{
  padding:12px;border-top:1px solid var(--border);
  display:flex;align-items:center;justify-content:space-between;gap:8px;
}
.sb-user{min-width:0}
.sb-user .u-name{font-size:.8rem;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sb-user .u-id{font-size:.69rem;color:var(--text-muted);font-family:var(--font-mono);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

.app-main{flex:1;min-width:0;display:flex;flex-direction:column;width:100%}
.app-content{flex:1;width:100%;padding:24px 32px 48px}
.crumb{display:flex;align-items:center;gap:8px;font-size:.84rem;color:var(--text-muted)}
.crumb strong{color:var(--text);font-weight:600}
.sb-toggle{display:none}
.sb-backdrop{display:none;position:fixed;inset:0;background:rgba(0,0,0,0.5);z-index:42}

@media(max-width:960px){
  .sb-toggle{display:inline-flex}
  .app-sidebar{position:fixed;left:-260px;top:0;transition:left .2s ease}
  .app-sidebar.open{left:0}
  .sb-backdrop.open{display:block}
  .app-content{padding:20px 16px 40px}
}
@media(max-width:860px){
  .nav-tabs{display:none}
  .status-pill{display:none}
  .topbar{padding:0 16px}
}
.data-table{width:100%;border-collapse:collapse;font-size:.8rem}
.data-table th,.data-table td{padding:10px 12px;border-bottom:1px solid var(--border);text-align:left;white-space:nowrap}
.data-table th{font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:var(--text-muted);background:var(--bg-subtle)}
.data-table tbody tr:hover td{background:var(--surface-hover)}
.data-table td.wrap{white-space:normal}

/* Shared page blocks (pages may override these locally) */
.page-head{display:flex;align-items:flex-end;justify-content:space-between;flex-wrap:wrap;gap:14px;margin-bottom:22px}
.page-head h1{font-size:1.5rem;font-weight:600;letter-spacing:-0.025em}
.page-head p{font-size:.84rem;color:var(--text-secondary);margin-top:3px;max-width:820px}
.sync-pill{
  display:inline-flex;align-items:center;gap:6px;
  padding:5px 10px;border-radius:999px;border:1px solid var(--border);
  background:var(--bg-subtle);font-size:.74rem;color:var(--text-secondary);
}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:18px}
.stat{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-md);padding:16px 18px;
  box-shadow:var(--shadow-sm);transition:border-color .15s;
}
.stat:hover{border-color:var(--border-strong)}
.stat-lbl{font-size:.72rem;font-weight:600;color:var(--text-muted);text-transform:uppercase;letter-spacing:.04em}
.stat-val{font-size:1.55rem;font-weight:600;letter-spacing:-0.025em;line-height:1.1;margin-top:6px}
.panel{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-md);padding:20px;
  box-shadow:var(--shadow-sm);min-width:0;
}
.panel-head{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-bottom:14px}
.panel-title{font-size:.9rem;font-weight:600;letter-spacing:-0.01em;display:flex;align-items:center;gap:8px}
.panel-sub{font-size:.78rem;color:var(--text-muted)}
.seg-ctrl{display:inline-flex;padding:2px;border-radius:var(--radius-sm);background:var(--bg-muted);border:1px solid var(--border)}
.seg-btn{
  padding:4px 10px;border:none;background:transparent;color:var(--text-secondary);
  font-size:.76rem;font-weight:500;border-radius:4px;cursor:pointer;font-family:inherit;
}
.seg-btn.active{background:var(--surface);color:var(--text);box-shadow:var(--shadow-sm)}
select.input{cursor:pointer}
@media(max-width:1180px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:560px){.stats{grid-template-columns:1fr}}

/* ── Global responsive & mobile hardening (desktop untouched) ───────────── */
html,body{max-width:100%;overflow-x:hidden}
.app-shell,.app-main,.app-content{min-width:0;max-width:100%}
.app-content img,.app-content video,.app-content canvas{max-width:100%;height:auto}
.app-content pre,.app-content code,.du-code{max-width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch}
.table-wrap,.tbl-wrap{width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch}
@media(max-width:1024px){
  .app-content{padding:20px 20px 44px}
}
@media(max-width:960px){
  .app-sidebar{width:min(260px,84vw);left:calc(-1 * min(260px,84vw));z-index:50}
  .app-sidebar.open{left:0;box-shadow:0 12px 40px rgba(0,0,0,0.45)}
  .app-content{padding:16px 14px calc(36px + env(safe-area-inset-bottom))}
  .topbar{padding:0 max(12px,env(safe-area-inset-right)) 0 max(12px,env(safe-area-inset-left));gap:8px}
  .topbar-left,.topbar-right{min-width:0;gap:6px}
  .topbar-right{overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:none}
  .topbar-right::-webkit-scrollbar{display:none}
}
@media(max-width:768px){
  .data-table{display:block;width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch}
  .panel,.du-panel,.adb-panel,.rs-panel,.rc-panel{padding:14px}
  .page-head{margin-bottom:16px;gap:10px}
  .page-head h1{font-size:1.25rem}
  .page-head p{font-size:.8rem}
  .crumb span{display:none}
  .crumb strong{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:44vw;display:inline-block}
  .btn{white-space:nowrap}
}
@media(max-width:640px){
  input,select,textarea,.input,.du-input,.du-select,.du-textarea{font-size:16px}
  .topbar-right .btn{padding:6px 10px;font-size:.76rem}
  .topbar-right .btn svg{width:15px;height:15px}
  .panel-head,.du-head,.adb-panel-head{gap:8px}
  .stat{padding:14px}
  .stat-val{font-size:1.35rem}
  .preset-bar{display:flex;flex-wrap:wrap;gap:6px;width:100%}
  .du-drop{padding:20px 12px}
  .du-actions .btn{flex:1 1 auto;justify-content:center}
  .modal,.rc-modal-box{max-width:calc(100vw - 20px);max-height:calc(100vh - 24px);overflow-y:auto}
}
@media(max-width:420px){
  .app-content{padding:12px 10px calc(28px + env(safe-area-inset-bottom))}
  .page-head h1{font-size:1.12rem}
  .sync-pill{font-size:.7rem;padding:4px 8px}
  .crumb strong{max-width:34vw}
}

"""

_UI_SCRIPT = """
function toggleAppSidebar(){
  var s = document.getElementById('appSidebar');
  var b = document.getElementById('sbBackdrop');
  if(s) s.classList.toggle('open');
  if(b) b.classList.toggle('open');
}
document.addEventListener('keydown', function(e){
  if(e.key === 'Escape'){
    var s = document.getElementById('appSidebar');
    var b = document.getElementById('sbBackdrop');
    if(s) s.classList.remove('open');
    if(b) b.classList.remove('open');
  }
});
function toggleTheme(){
  var cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
  var next = cur === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  try { localStorage.setItem('pv-theme', next); } catch(e) {}
}
function showToast(msg){
  var el = document.getElementById('pvToast');
  if(!el) return;
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(el._t);
  el._t = setTimeout(function(){ el.classList.remove('show'); }, 2200);
}
document.addEventListener('click', function(e){
  document.querySelectorAll('.dropdown.open').forEach(function(d){
    if(!d.contains(e.target)) d.classList.remove('open');
  });
});
document.addEventListener('keydown', function(e){
  if(e.key === 'Escape'){
    document.querySelectorAll('.modal.open').forEach(function(m){ m.classList.remove('open'); });
    document.querySelectorAll('.dropdown.open').forEach(function(d){ d.classList.remove('open'); });
  }
});
"""

_THEME_BTN_HTML = """<button type="button" class="btn btn-secondary btn-icon" onclick="toggleTheme()" aria-label="Toggle theme" data-tooltip="Toggle theme">
  <svg class="icon icon-sun" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>
  <svg class="icon icon-moon" viewBox="0 0 24 24"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>
</button>"""

_APP_SIDEBAR = """
  <aside id="appSidebar" class="app-sidebar">
    <div class="sb-brand">
      <a class="brand" href="/">
        <div class="brand-mark">
          <svg class="icon" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/></svg>
        </div>
        <span>PixelVault</span>
      </a>
      <span class="status-pill"><span class="pulse-dot"></span>Live</span>
    </div>
    <div class="sb-scroll">
      <div class="sb-sec">Workspace</div>
      <a class="sb-link {{ 'active' if nav == 'overview' else '' }}" href="/">
        <span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/></svg><span>Overview</span></span>
      </a>
      <a class="sb-link {{ 'active' if nav == 'direct_upload' else '' }}" href="/upload-direct">
        <span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/></svg><span>Direct Upload</span></span>
      </a>
      <a class="sb-link {{ 'active' if nav == 'adb' else '' }}" href="/adb">
        <span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M12 18h.01"/><path d="M12 2v4"/><path d="M9 6h6"/></svg><span>ADB USB Backup</span></span>
      </a>
      <a class="sb-link {{ 'active' if nav == 'explorer' else '' }}" href="/viewer">
        <span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg><span>Data Explorer</span></span>
        <span class="sb-pill">{{ grand_count }}</span>
      </a>
      <a class="sb-link {{ 'active' if nav == 'gallery' else '' }}" href="/files">
        <span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><rect width="18" height="18" x="3" y="3" rx="2" ry="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg><span>Media Gallery</span></span>
      </a>
      <a class="sb-link {{ 'active' if nav == 'report' else '' }}" href="/report">
        <span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><polyline points="14 2 14 8 20 8"/></svg><span>Audit Report</span></span>
      </a>
      <a class="sb-link {{ 'active' if nav == 'map' else '' }}" href="/map">
        <span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><path d="M20 10c0 6-8 12-8 12s-8-6-8-12a8 8 0 0 1 16 0Z"/><circle cx="12" cy="10" r="3"/></svg><span>EXIF &amp; GPS Map</span></span>
      </a>
      <a class="sb-link {{ 'active' if nav == 'analytics' else '' }}" href="/analytics">
        <span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><path d="M3 3v18h18"/><path d="m19 9-5 5-4-4-3 3"/></svg><span>Comms Analytics</span></span>
      </a>
      <a class="sb-link {{ 'active' if nav == 'carve' else '' }}" href="/carve">
        <span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/></svg><span>Raw Image Carver</span></span>
      </a>
      <a class="sb-link {{ 'active' if nav == 'recover' else '' }}" href="/recover">
        <span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/><path d="M11 8v6"/><path d="m8 11 3 3 3-3"/></svg><span>Deep Recovery</span></span>
      </a>
      <a class="sb-link {{ 'active' if nav == 'restore' else '' }}" href="/restore">
        <span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/></svg><span>Restore Vault</span></span>
      </a>
      <a class="sb-link {{ 'active' if nav == 'forensics' else '' }}" href="/forensics">
        <span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><span>Forensics &amp; Devices</span></span>
      </a>
    </div>
    <div class="sb-foot">
      <div class="sb-user">
        <div class="u-name">{{ username }}</div>
        <div class="u-id">{{ user_id }}</div>
      </div>
      <a class="btn btn-ghost btn-icon" href="/logout" data-tooltip="Sign out">
        <svg class="icon" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/></svg>
      </a>
    </div>
  </aside>
"""

AUTH_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
""" + _UI_HEAD + """
<title>{{ 'Create Vault' if mode == 'signup' else 'Sign In' }} · PixelVault</title>
<style>
""" + _UI_CSS + """
.auth-split{display:grid;grid-template-columns:1fr 1fr;min-height:100vh;width:100%}
.auth-hero{
  background:var(--bg-subtle);border-right:1px solid var(--border);
  padding:40px 48px;display:flex;flex-direction:column;justify-content:space-between;
  background-image:radial-gradient(var(--grid-dot) 1px,transparent 1px);
  background-size:24px 24px;
}
.hero-mid{max-width:460px}
.hero-badge{
  display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;
  border:1px solid var(--border);background:var(--surface);
  font-size:.72rem;font-weight:500;color:var(--text-secondary);margin-bottom:20px;
}
.hero-mid h2{font-size:2rem;font-weight:600;letter-spacing:-0.03em;line-height:1.18;margin-bottom:14px}
.hero-mid p{font-size:.92rem;color:var(--text-secondary);line-height:1.6;margin-bottom:28px}
.spec-list{display:grid;gap:12px}
.spec-item{
  display:flex;align-items:flex-start;gap:12px;padding:12px 14px;
  border:1px solid var(--border);border-radius:var(--radius-md);background:var(--surface);
}
.spec-item strong{display:block;font-size:.82rem;font-weight:600}
.spec-item span{display:block;font-size:.76rem;color:var(--text-muted);margin-top:2px}

.auth-pane{
  position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;
  padding:32px 24px;background:var(--bg);
}
.auth-top{position:absolute;top:20px;right:24px}
.auth-card{width:100%;max-width:380px}
h1{font-size:1.4rem;font-weight:600;letter-spacing:-0.025em;margin-bottom:6px}
.sub{font-size:.85rem;color:var(--text-secondary);margin-bottom:24px}
.field{margin-bottom:16px}
.field label{display:block;font-size:.76rem;font-weight:500;color:var(--text-secondary);margin-bottom:6px}
.field .input{width:100%;height:40px}
.pw-wrap{position:relative}
.pw-wrap .input{padding-right:40px}
.pw-toggle{
  position:absolute;right:10px;top:50%;transform:translateY(-50%);
  background:none;border:none;color:var(--text-muted);cursor:pointer;padding:4px;
  display:flex;align-items:center;justify-content:center;
}
.pw-toggle:hover{color:var(--text)}
.err-box{
  display:flex;align-items:center;gap:8px;
  padding:10px 12px;border-radius:var(--radius-sm);
  border:1px solid var(--border-strong);background:var(--bg-muted);
  color:var(--text);font-size:.8rem;margin-bottom:18px;
}
.submit-btn{width:100%;height:40px;margin-top:6px}
.auth-foot{
  margin-top:22px;padding-top:16px;border-top:1px solid var(--border);
  display:flex;align-items:center;justify-content:space-between;
  font-size:.81rem;color:var(--text-secondary);
}
.auth-foot a{color:var(--text);font-weight:500;text-decoration:underline;text-underline-offset:3px}
@media(max-width:900px){
  .auth-split{grid-template-columns:1fr}
  .auth-hero{display:none}
}
</style>
</head>
<body>
<div class="auth-split">
  <section class="auth-hero">
    <div class="brand">
      <div class="brand-mark">
        <svg class="icon" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/><path d="m9 12 2 2 4-4"/></svg>
      </div>
      <span>PixelVault</span>
    </div>
    <div class="hero-mid">
      <span class="hero-badge"><span class="pulse-dot"></span>Isolated Endpoint Vault</span>
      <h2>Forensic-grade Android backup &amp; recovery.</h2>
      <p>Every operator receives an isolated storage namespace, dedicated bearer token, and SHA-256 verified artifact pipeline.</p>
      <div class="spec-list">
        <div class="spec-item">
          <svg class="icon" style="margin-top:2px" viewBox="0 0 24 24"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
          <div><strong>Per-User Data Isolation</strong><span>Strict session &amp; directory boundaries per user ID.</span></div>
        </div>
        <div class="spec-item">
          <svg class="icon" style="margin-top:2px" viewBox="0 0 24 24"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
          <div><strong>SHA-256 Deduplicated Ingest</strong><span>Every uploaded artifact is hash-verified on arrival.</span></div>
        </div>
      </div>
    </div>
    <div style="font-size:.74rem;color:var(--text-muted)">PixelVault Security Architecture · Multi-Tenant Edition</div>
  </section>

  <section class="auth-pane">
    <div class="auth-top">""" + _THEME_BTN_HTML + """</div>
    <div class="auth-card">
      <h1>{{ 'Create isolated vault' if mode == 'signup' else 'Sign in to vault' }}</h1>
      <p class="sub">{{ 'Provision a dedicated per-user backup namespace.' if mode == 'signup' else 'Authenticate to access your encrypted Android artifacts.' }}</p>

      {% if error %}
      <div class="err-box">
        <svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="12" x2="12" y1="8" y2="12"/><line x1="12" x2="12.01" y1="16" y2="16"/></svg>
        <span>{{ error }}</span>
      </div>
      {% endif %}

      <form method="POST">
        <div class="field">
          <label for="uname">Username</label>
          <input id="uname" class="input" name="username" type="text" required autocomplete="username" placeholder="e.g. operator">
        </div>
        <div class="field">
          <label for="pw">Password</label>
          <div class="pw-wrap">
            <input id="pw" class="input" name="password" type="password" required autocomplete="{{ 'new-password' if mode == 'signup' else 'current-password' }}" placeholder="Minimum 6 characters">
            <button type="button" class="pw-toggle" onclick="var i=document.getElementById('pw');i.type=i.type==='password'?'text':'password'" aria-label="Show password">
              <svg class="icon" viewBox="0 0 24 24"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>
            </button>
          </div>
        </div>
        <button type="submit" class="btn btn-primary submit-btn">{{ 'Create Account' if mode == 'signup' else 'Continue' }}</button>
      </form>

      <div class="auth-foot">
        {% if mode == 'signup' %}
          <span>Already provisioned?</span><a href="/login">Sign in</a>
        {% else %}
          <span>New operator?</span><a href="/signup">Create account</a>
        {% endif %}
      </div>
    </div>
  </section>
</div>
<script>""" + _UI_SCRIPT + """</script>
</body>
</html>"""

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
""" + _UI_HEAD + """
<title>Overview · PixelVault</title>
<style>
""" + _UI_CSS + """
.page-head{display:flex;align-items:flex-end;justify-content:space-between;flex-wrap:wrap;gap:14px;margin-bottom:22px}
.page-head h1{font-size:1.5rem;font-weight:600;letter-spacing:-0.025em}
.page-head p{font-size:.84rem;color:var(--text-secondary);margin-top:3px}
.sync-pill{
  display:inline-flex;align-items:center;gap:6px;
  padding:5px 10px;border-radius:999px;border:1px solid var(--border);
  background:var(--bg-subtle);font-size:.74rem;color:var(--text-secondary);
}

.banner{
  display:flex;align-items:center;gap:10px;
  padding:12px 16px;border-radius:var(--radius-md);
  border:1px solid var(--border-strong);background:var(--bg-muted);
  font-size:.84rem;font-weight:500;margin-bottom:20px;
}

/* Full-width KPI Grid */
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:18px}
.stat{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-md);padding:18px 20px;
  box-shadow:var(--shadow-sm);transition:border-color .15s;
}
.stat:hover{border-color:var(--border-strong)}
.stat-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:10px}
.stat-lbl{font-size:.74rem;font-weight:500;color:var(--text-muted);text-transform:uppercase;letter-spacing:.04em}
.stat-val{font-size:1.65rem;font-weight:600;letter-spacing:-0.025em;line-height:1.1}
.stat-sub{font-size:.75rem;color:var(--text-secondary);margin-top:6px}

/* Full-width 2-Column Workspace Row */
.split-row{display:grid;grid-template-columns:1.15fr 1fr;gap:14px;margin-bottom:22px}
.panel{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-md);padding:20px;
  box-shadow:var(--shadow-sm);min-width:0;
}
.panel-head{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-bottom:14px}
.panel-title{font-size:.9rem;font-weight:600;letter-spacing:-0.01em;display:flex;align-items:center;gap:8px}
.panel-sub{font-size:.78rem;color:var(--text-muted)}

.dist-bar{
  height:14px;border-radius:999px;background:var(--bg-muted);
  overflow:hidden;display:flex;gap:2px;margin-bottom:14px;
}
.dist-seg{height:100%;transition:opacity .15s;min-width:4px}
.dist-seg:hover{opacity:.75}
.dist-legend{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px 14px}
.legend-item{display:flex;align-items:center;gap:6px;font-size:.76rem;color:var(--text-secondary)}
.legend-swatch{width:9px;height:9px;border-radius:3px;flex-shrink:0}

/* CLI Card */
.cmd-row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:12px}
.cmd-box{
  flex:1;min-width:200px;background:var(--code-bg);color:var(--code-fg);
  border:1px solid var(--border);border-radius:var(--radius-sm);
  padding:9px 12px;font-size:.76rem;font-family:var(--font-mono);
  overflow-x:auto;white-space:nowrap;
}

/* Category Section */
.section-bar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;margin:24px 0 14px}
.section-bar h2{font-size:1.02rem;font-weight:600;letter-spacing:-0.015em}
.filter-group{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.seg-ctrl{display:inline-flex;padding:2px;border-radius:var(--radius-sm);background:var(--bg-muted);border:1px solid var(--border)}
.seg-btn{
  padding:4px 10px;border:none;background:transparent;color:var(--text-secondary);
  font-size:.76rem;font-weight:500;border-radius:4px;cursor:pointer;
}
.seg-btn.active{background:var(--surface);color:var(--text);box-shadow:var(--shadow-sm)}

.cat-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:14px}
.cat-card{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-md);padding:18px;
  display:flex;flex-direction:column;justify-content:space-between;
  transition:border-color .15s,transform .15s,box-shadow .15s;
}
.cat-card:hover{border-color:var(--border-strong);transform:translateY(-1px);box-shadow:var(--shadow-md)}
.cat-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px}
.cat-name{display:flex;align-items:center;gap:8px;font-size:.86rem;font-weight:600;text-transform:capitalize}
.cat-icon{
  width:28px;height:28px;border-radius:var(--radius-sm);
  border:1px solid var(--border);background:var(--bg-subtle);
  display:flex;align-items:center;justify-content:center;color:var(--text-secondary);
}
.cat-metrics{display:flex;align-items:baseline;justify-content:space-between;margin-bottom:10px}
.cat-cnt{font-size:1.5rem;font-weight:600;letter-spacing:-0.02em}
.cat-sz{font-size:.76rem;color:var(--text-muted);font-family:var(--font-mono)}
.prog-track{height:3px;background:var(--bg-muted);border-radius:999px;overflow:hidden;margin-bottom:12px}
.prog-fill{height:100%;background:var(--text);border-radius:999px}
.recent-list{border-top:1px solid var(--border);padding-top:10px;margin-top:4px;min-height:54px}
.recent-list li{
  list-style:none;font-family:var(--font-mono);font-size:.72rem;
  color:var(--text-muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;padding:2px 0;
}
.cat-foot{
  display:flex;align-items:center;justify-content:space-between;
  margin-top:12px;padding-top:10px;border-top:1px solid var(--border);font-size:.76rem;
}
.cat-link{display:inline-flex;align-items:center;gap:4px;font-weight:500;color:var(--text-secondary);transition:color .12s}
.cat-link:hover{color:var(--text)}

footer{margin-top:36px;padding-top:18px;border-top:1px solid var(--border);display:flex;justify-content:space-between;flex-wrap:wrap;gap:10px;font-size:.75rem;color:var(--text-muted)}

@media(max-width:1180px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.split-row{grid-template-columns:1fr}}
@media(max-width:560px){.stats{grid-template-columns:1fr}}
</style>
</head>
<body>
<div id="sbBackdrop" class="sb-backdrop" onclick="toggleAppSidebar()"></div>
<div class="app-shell">
""" + _APP_SIDEBAR + """
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()" aria-label="Toggle menu">
          <svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg>
        </button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>Overview</strong></div>
      </div>
      <div class="topbar-right">
        """ + _THEME_BTN_HTML + """
        <a class="btn btn-secondary" href="/report/pdf" data-tooltip="Download signed PDF summary">
          <span>PDF Report</span>
        </a>
        <button type="button" class="btn btn-secondary" onclick="document.getElementById('encZipModal').classList.add('open')" data-tooltip="AES-256 encrypted archive">
          <span>Encrypted ZIP</span>
        </button>
        <a class="btn btn-secondary" href="/download/zip" data-tooltip="Download full archive">
          <svg class="icon" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>
          <span>Export ZIP</span>
        </a>
        <div class="dropdown" id="acctMenu">
          <button type="button" class="btn btn-primary" onclick="document.getElementById('acctMenu').classList.toggle('open')">
            <svg class="icon" viewBox="0 0 24 24"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
            <span>{{ username }}</span>
            <svg class="icon" style="width:13px;height:13px" viewBox="0 0 24 24"><path d="m6 9 6 6 6-6"/></svg>
          </button>
          <div class="dropdown-menu">
            <div class="dropdown-header">
              <div class="name">{{ username }}</div>
              <div class="role mono">{{ user_id }}</div>
            </div>
            <form method="POST" action="/account/rotate-token" style="margin:0">
              <button type="submit" class="dropdown-item">
                <svg class="icon" viewBox="0 0 24 24"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>
                <span>Rotate Backup Token</span>
              </button>
            </form>
            <button type="button" class="dropdown-item" onclick="document.getElementById('acctMenu').classList.remove('open');document.getElementById('delModal').classList.add('open')">
              <svg class="icon" viewBox="0 0 24 24"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/></svg>
              <span>Purge All Vault Data</span>
            </button>
            <div class="dropdown-divider"></div>
            <a class="dropdown-item" href="/logout">
              <svg class="icon" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/></svg>
              <span>Sign Out</span>
            </a>
          </div>
        </div>
      </div>
    </header>

    <main class="app-content">
      <div class="page-head">
        <div>
          <h1>Security &amp; Backup Overview</h1>
          <p>Isolated endpoint acquisition, SHA-256 verification, and forensic recovery telemetry.</p>
        </div>
        <div style="display:flex;align-items:center;gap:8px">
          <span class="sync-pill"><span class="pulse-dot"></span><span>Session live</span></span>
          <button type="button" class="btn btn-secondary btn-sm" onclick="location.reload()">
            <svg class="icon" style="width:13px;height:13px" viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/></svg>
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {% if deleted %}
      <div class="banner">
        <svg class="icon" viewBox="0 0 24 24"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
        <span>All backed-up artifacts, recovered media, and reports for {{ username }} have been permanently purged.</span>
      </div>
      {% endif %}

      <div id="liveProgress" class="panel" style="display:none;margin-bottom:16px">
        <div class="panel-head" style="margin-bottom:8px">
          <div class="panel-title"><span class="pulse-dot"></span><span id="lpTitle">Backup running…</span></div>
          <span id="lpStats" class="panel-sub mono"></span>
        </div>
        <div id="lpFile" class="mono" style="font-size:.76rem;color:var(--text-secondary)"></div>
      </div>

      {% set active_cats = groups.values()|selectattr('count','gt',0)|list|length %}
      <section class="stats">
        <div class="stat">
          <div class="stat-top"><span class="stat-lbl">Vault Identity</span><svg class="icon" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/></svg></div>
          <div class="stat-val" style="font-size:1.35rem">{{ username }}</div>
          <div class="stat-sub mono">{{ user_id }}</div>
        </div>
        <div class="stat">
          <div class="stat-top"><span class="stat-lbl">Total Artifacts</span><svg class="icon" viewBox="0 0 24 24"><path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><polyline points="14 2 14 8 20 8"/></svg></div>
          <div class="stat-val tabular">{{ grand_count }}</div>
          <div class="stat-sub">SHA-256 deduplicated</div>
        </div>
        <div class="stat">
          <div class="stat-top"><span class="stat-lbl">Storage Footprint</span><svg class="icon" viewBox="0 0 24 24"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/></svg></div>
          <div class="stat-val tabular">{{ grand_mb }} MB</div>
          <div class="stat-sub">Isolated user directory</div>
        </div>
        <div class="stat">
          <div class="stat-top"><span class="stat-lbl">Active Channels</span><svg class="icon" viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg></div>
          <div class="stat-val tabular">{{ active_cats }} <span style="font-size:.95rem;color:var(--text-muted);font-weight:500">/ {{ groups|length }}</span></div>
          <div class="stat-sub">Populated data categories</div>
        </div>
      </section>

      <section class="split-row">
        <div class="panel">
          <div class="panel-head">
            <div class="panel-title">
              <svg class="icon" viewBox="0 0 24 24"><line x1="18" x2="18" y1="20" y2="10"/><line x1="12" x2="12" y1="20" y2="4"/><line x1="6" x2="6" y1="20" y2="14"/></svg>
              <span>Artifact Distribution</span>
            </div>
            <span class="panel-sub tabular">{{ active_cats }} active categories</span>
          </div>
          {% if grand_count > 0 %}
            <div class="dist-bar">
              {% set shades = ['#6366f1', '#06b6d4', '#10b981', '#f59e0b', '#ef4444', '#ec4899', '#8b5cf6', '#64748b'] %}
              {% for subdir, info in groups.items() if info.count > 0 %}
                {% set pct = ((info.count / grand_count) * 100)|round(1) %}
                <div class="dist-seg" style="width:{{ pct }}%;background:{{ shades[loop.index0 % 8] }}" data-tooltip="{{ subdir }}: {{ info.count }} files ({{ pct }}%)"></div>
              {% endfor %}
            </div>
            <div class="dist-legend">
              {% for subdir, info in groups.items() if info.count > 0 %}
                {% if loop.index <= 12 %}
                <div class="legend-item">
                  <span class="legend-swatch" style="background:{{ shades[loop.index0 % 8] }}"></span>
                  <span>{{ subdir.replace('_', ' ') }}</span>
                  <span class="mono tabular" style="color:var(--text-muted)">{{ info.count }}</span>
                </div>
                {% endif %}
              {% endfor %}
            </div>
          {% else %}
            <p style="font-size:.82rem;color:var(--text-muted);padding:12px 0">No artifacts uploaded yet. Run the acquisition command to populate distribution telemetry.</p>
          {% endif %}
        </div>

        <div class="panel">
          <div class="panel-head" style="margin-bottom:6px">
            <div class="panel-title">
              <svg class="icon" viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/></svg>
              <span>Endpoint Acquisition Command</span>
            </div>
            <span class="panel-sub">Termux / ESP32</span>
          </div>
          <p style="font-size:.78rem;color:var(--text-secondary)">Run this in Termux, or flash the same URL and token to the ESP32 trigger. The token stays hidden until you reveal it.</p>
          <div class="cmd-row">
            <code id="cmd" class="cmd-box"></code>
            <button type="button" class="btn btn-secondary" id="revealBtn" onclick="toggleToken()">
              <span>Show token</span>
            </button>
            <button type="button" class="btn btn-primary" onclick="copyCommand()">
              <svg class="icon" viewBox="0 0 24 24"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>
              <span>Copy</span>
            </button>
            <form method="POST" action="/account/rotate-token" style="margin:0">
              <button type="submit" class="btn btn-secondary" data-tooltip="Invalidate old token">
                <svg class="icon" viewBox="0 0 24 24"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>
                <span>Rotate</span>
              </button>
            </form>
          </div>
        </div>
      </section>

      <div class="section-bar">
        <h2>Backup &amp; Recovery Categories</h2>
        <div class="filter-group">
          <input id="catSearch" class="input" type="search" placeholder="Filter categories…" oninput="filterCats()" style="height:32px;width:220px">
          <div class="seg-ctrl">
            <button type="button" class="seg-btn active" id="btnAll" onclick="setCatMode('all')">All</button>
            <button type="button" class="seg-btn" id="btnActive" onclick="setCatMode('active')">Active Only</button>
          </div>
        </div>
      </div>

      <section class="cat-grid" id="catGrid">
      {% for subdir, info in groups.items() %}
      {% set pct = ((info.count / grand_count) * 100)|round(1) if grand_count > 0 else 0 %}
      <div class="cat-card" data-name="{{ subdir|lower }}" data-count="{{ info.count }}">
        <div>
          <div class="cat-top">
            <a class="cat-name" href="/viewer?category={{ subdir }}">
              <span class="cat-icon">
                {% if 'recovery' in subdir %}
                  <svg class="icon" viewBox="0 0 24 24"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/></svg>
                {% elif 'video' in subdir %}
                  <svg class="icon" viewBox="0 0 24 24"><path d="m22 8-6 4 6 4V8Z"/><rect width="14" height="12" x="2" y="6" rx="2" ry="2"/></svg>
                {% elif 'camera' in subdir or 'picture' in subdir or 'screenshot' in subdir or 'wallpaper' in subdir %}
                  <svg class="icon" viewBox="0 0 24 24"><rect width="18" height="18" x="3" y="3" rx="2" ry="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg>
                {% elif 'audio' in subdir or 'ringtone' in subdir %}
                  <svg class="icon" viewBox="0 0 24 24"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>
                {% elif 'contact' in subdir or 'sms' in subdir or 'call' in subdir or 'whatsapp' in subdir or 'telegram' in subdir %}
                  <svg class="icon" viewBox="0 0 24 24"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
                {% else %}
                  <svg class="icon" viewBox="0 0 24 24"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg>
                {% endif %}
              </span>
              <span>{{ subdir.replace('_', ' ') }}</span>
            </a>
            <span class="mono" style="font-size:.7rem;color:var(--text-muted)">{{ pct }}%</span>
          </div>
          <div class="cat-metrics">
            <div class="cat-cnt tabular">{{ info.count }}</div>
            <div class="cat-sz">{{ info.size_mb }} MB</div>
          </div>
          <div class="prog-track"><div class="prog-fill" style="width:{{ pct }}%"></div></div>
          <ul class="recent-list">
            {% if info.files %}
              {% for f in info.files[:3] %}<li title="{{ f }}">{{ f }}</li>{% endfor %}
            {% else %}
              <li style="font-family:var(--font-sans);font-style:italic">No artifacts recorded</li>
            {% endif %}
          </ul>
        </div>
        <div class="cat-foot">
          <a class="cat-link" href="/viewer?category={{ subdir }}">
            <span>Inspect</span>
            <svg class="icon" style="width:13px;height:13px" viewBox="0 0 24 24"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>
          </a>
          {% if info.count > 0 %}
          <a class="cat-link" href="/download/zip?category={{ subdir }}">
            <svg class="icon" style="width:13px;height:13px" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>
            <span>ZIP</span>
          </a>
          {% endif %}
        </div>
      </div>
      {% endfor %}
      </section>

      {% if activity %}
      <section class="panel" style="margin-top:24px">
        <div class="panel-head">
          <div class="panel-title">
            <svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
            <span>Recent Vault Activity</span>
          </div>
          <span class="panel-sub mono">{{ user_id }}</span>
        </div>
        <div style="overflow-x:auto">
          <table style="width:100%;border-collapse:collapse;font-size:.79rem">
            <thead>
              <tr style="border-bottom:1px solid var(--border);color:var(--text-muted);text-align:left">
                <th style="padding:8px 10px;font-weight:600">Timestamp</th>
                <th style="padding:8px 10px;font-weight:600">Event</th>
                <th style="padding:8px 10px;font-weight:600">Details</th>
              </tr>
            </thead>
            <tbody>
              {% for ev in activity %}
              <tr style="border-bottom:1px solid var(--border)">
                <td class="mono" style="padding:8px 10px;color:var(--text-muted);white-space:nowrap">{{ ev.timestamp[:19].replace('T', ' ') }} UTC</td>
                <td class="mono" style="padding:8px 10px;font-weight:500">{{ ev.action }}</td>
                <td class="mono" style="padding:8px 10px;color:var(--text-secondary)">{{ ev.detail }}</td>
              </tr>
              {% endfor %}
            </tbody>
          </table>
        </div>
      </section>
      {% endif %}

      <footer>
        <span>Signed in as <strong>{{ username }}</strong> ({{ user_id }})</span>
        <span>PixelVault Security Architecture · SHA-256 Integrity Verified</span>
      </footer>
    </main>
  </div>
</div>

<div id="delModal" class="modal" onclick="if(event.target===this)this.classList.remove('open')">
  <div class="modal-box">
    <div class="modal-head">
      <svg class="icon" style="width:18px;height:18px" viewBox="0 0 24 24"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" x2="12" y1="9" y2="13"/><line x1="12" x2="12.01" y1="17" y2="17"/></svg>
      <h3>Purge All Vault Data?</h3>
    </div>
    <p>This will permanently erase all backed-up files, media, contacts, SMS, call logs, recovered artifacts, and audit reports for <strong>{{ username }}</strong>. This operation is irreversible.</p>
    <div class="modal-actions">
      <button type="button" class="btn btn-secondary" onclick="document.getElementById('delModal').classList.remove('open')">Cancel</button>
      <form method="POST" action="/account/delete-all" style="margin:0">
        <button type="submit" class="btn btn-primary">Confirm Purge</button>
      </form>
    </div>
  </div>
</div>

<div id="encZipModal" class="modal" onclick="if(event.target===this)this.classList.remove('open')">
  <div class="modal-box">
    <div class="modal-head"><h3>Download AES-256 Encrypted ZIP</h3></div>
    <p>Protect your exported vault with an AES-256 password before downloading.</p>
    <form method="GET" action="/download/zip">
      <input class="input" type="password" name="password" required minlength="4" placeholder="Enter ZIP password" style="width:100%;margin-bottom:16px">
      <div class="modal-actions">
        <button type="button" class="btn btn-secondary" onclick="document.getElementById('encZipModal').classList.remove('open')">Cancel</button>
        <button type="submit" class="btn btn-primary" onclick="document.getElementById('encZipModal').classList.remove('open')">Download Encrypted ZIP</button>
      </div>
    </form>
  </div>
</div>

<script>
async function pollLiveStatus(){
  try{
    const r=await fetch('/api/status');
    const d=await r.json();
    const box=document.getElementById('liveProgress');
    if(!box) return;
    if(d.active){
      box.style.display='block';
      document.getElementById('lpTitle').innerText='Live Backup · '+(d.phase||'Running');
      document.getElementById('lpStats').innerText='Uploaded: '+d.uploaded+' · Skipped: '+d.skipped+' · Failed: '+d.failed;
      document.getElementById('lpFile').innerText=d.current_file?('Current: '+d.current_file):'Scanning…';
    } else {
      box.style.display='none';
    }
  }catch(e){}
}
pollLiveStatus();
setInterval(pollLiveStatus, 2500);
</script>

<div id="pvToast" class="toast"></div>

<script>
""" + _UI_SCRIPT + """
function toggleAppSidebar(){
  document.getElementById('appSidebar').classList.toggle('open');
  document.getElementById('sbBackdrop').classList.toggle('open');
}
var catMode = 'all';
function setCatMode(m){
  catMode = m;
  document.getElementById('btnAll').classList.toggle('active', m==='all');
  document.getElementById('btnActive').classList.toggle('active', m==='active');
  filterCats();
}
function filterCats(){
  var q = document.getElementById('catSearch').value.toLowerCase();
  document.querySelectorAll('.cat-card').forEach(function(el){
    var matchName = el.dataset.name.includes(q);
    var matchCount = catMode === 'all' || parseInt(el.dataset.count, 10) > 0;
    el.style.display = (matchName && matchCount) ? '' : 'none';
  });
}
var SERVER_URL = {{ server_url|tojson }};
var BACKUP_TOKEN = {{ backup_token|tojson }};
var tokenVisible = false;
function commandText(reveal){
  var token = reveal ? BACKUP_TOKEN : '••••••••••••';
  return 'SERVER_URL="' + SERVER_URL + '" BACKUP_TOKEN="' + token + '" bash <(curl -fsSL -H "ngrok-skip-browser-warning: true" "' + SERVER_URL + '/payloads/backup.sh") --menu';
}
function paintCmd(){
  var el = document.getElementById('cmd');
  if(el) el.textContent = commandText(tokenVisible);
}
function toggleToken(){
  tokenVisible = !tokenVisible;
  var label = document.querySelector('#revealBtn span');
  if(label) label.textContent = tokenVisible ? 'Hide token' : 'Show token';
  paintCmd();
}
function copyCommand(){
  navigator.clipboard.writeText(commandText(true)).then(function(){
    showToast('Command copied with token');
  });
}
paintCmd();
</script>
</body>
</html>"""

GALLERY_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
""" + _UI_HEAD + """
<title>Media Gallery · PixelVault</title>
<style>
""" + _UI_CSS + """
.wrap{max-width:1280px;margin:0 auto;padding:28px 24px 56px}
.page-head{display:flex;align-items:flex-end;justify-content:space-between;flex-wrap:wrap;gap:14px;margin-bottom:22px}
.page-head h1{font-size:1.45rem;font-weight:600;letter-spacing:-0.025em}
.page-head p{font-size:.84rem;color:var(--text-secondary);margin-top:3px}
.meta-pills{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.pill-badge{
  display:inline-flex;align-items:center;gap:6px;
  padding:4px 10px;border-radius:999px;border:1px solid var(--border);
  background:var(--bg-subtle);font-size:.76rem;font-weight:500;color:var(--text-secondary);
}
.toolbar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-bottom:22px}
.seg-ctrl{display:inline-flex;padding:2px;border-radius:var(--radius-sm);background:var(--bg-muted);border:1px solid var(--border)}
.seg-btn{
  padding:5px 12px;border:none;background:transparent;color:var(--text-secondary);
  font-size:.78rem;font-weight:500;border-radius:4px;cursor:pointer;
}
.seg-btn.active{background:var(--surface);color:var(--text);box-shadow:var(--shadow-sm)}

.group-head{
  display:flex;align-items:center;justify-content:space-between;
  margin:28px 0 12px;padding-bottom:8px;border-bottom:1px solid var(--border);
}
.group-head h2{font-size:.95rem;font-weight:600;text-transform:capitalize;letter-spacing:-0.01em}
.group-head span{font-size:.76rem;color:var(--text-muted);font-family:var(--font-mono)}

.m-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:14px}
.m-card{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-md);overflow:hidden;
  transition:border-color .15s,transform .15s,box-shadow .15s;
}
.m-card:hover{border-color:var(--border-strong);transform:translateY(-1px);box-shadow:var(--shadow-md)}
.m-thumb{position:relative;height:152px;background:var(--bg-muted);overflow:hidden}
.m-thumb img,.m-thumb video{width:100%;height:100%;object-fit:cover;display:block;cursor:pointer;transition:transform .25s ease}
.m-card:hover .m-thumb img{transform:scale(1.03)}
.m-thumb .doc-ph{height:100%;display:flex;align-items:center;justify-content:center;color:var(--text-muted)}
.m-body{padding:10px 12px;display:flex;align-items:center;justify-content:space-between;gap:8px;border-top:1px solid var(--border)}
.m-name{font-size:.74rem;font-family:var(--font-mono);color:var(--text-secondary);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.m-dl{
  width:26px;height:26px;border-radius:4px;display:flex;align-items:center;justify-content:center;
  color:var(--text-secondary);flex-shrink:0;transition:background-color .12s,color .12s;
}
.m-dl:hover{background:var(--bg-muted);color:var(--text)}

.empty{
  padding:56px 24px;text-align:center;
  border:1px dashed var(--border-strong);border-radius:var(--radius-lg);
  background:var(--bg-subtle);color:var(--text-secondary);
}
.empty svg{width:28px;height:28px;margin-bottom:10px;color:var(--text-muted)}
.lightbox img{max-width:92vw;max-height:86vh;border-radius:var(--radius-md);border:1px solid var(--border)}
.mobile-nav{display:none;gap:6px;padding:10px 16px;border-bottom:1px solid var(--border);background:var(--bg-subtle);overflow-x:auto}
@media(max-width:860px){.mobile-nav{display:flex}}
@media(max-width:560px){.wrap{padding:20px 16px 40px}}
</style>
</head>
<body>
<div id="sbBackdrop" class="sb-backdrop" onclick="toggleAppSidebar()"></div>
<div class="app-shell">
""" + _APP_SIDEBAR + """
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()" aria-label="Toggle menu">
          <svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg>
        </button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>Media Gallery</strong></div>
      </div>
      <div class="topbar-right">
        """ + _THEME_BTN_HTML + """
        <a class="btn btn-secondary" href="/download/zip">
          <svg class="icon" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>
          <span>Export ZIP</span>
        </a>
      </div>
    </header>
    <main class="app-content">
  <div class="page-head">
    <div>
      <h1>Media &amp; Recovery Gallery</h1>
      <p>Visual artifacts and recovered media streams across all indexed folders.</p>
    </div>
    <div class="meta-pills">
      <span class="pill-badge tabular">{{ total }} artifacts</span>
      <span class="pill-badge tabular">{{ total_mb }} MB</span>
    </div>
  </div>

  <div class="toolbar">
    <input id="gSearch" class="input" type="search" placeholder="Search filename…" oninput="filterGallery()" style="width:260px;max-width:100%">
    <div class="seg-ctrl">
      <button type="button" class="seg-btn active" onclick="setMediaType('all', this)">All</button>
      <button type="button" class="seg-btn" onclick="setMediaType('image', this)">Images</button>
      <button type="button" class="seg-btn" onclick="setMediaType('video', this)">Video</button>
    </div>
  </div>

{% if media %}
  {% for cat, files in media.items() %}
  <div class="group-section">
    <div class="group-head">
      <h2>{{ cat.replace('_', ' ') }}</h2>
      <span>{{ files|length }} items</span>
    </div>
    <div class="m-grid">
      {% for fname in files %}
      {% set ext = fname.rsplit('.',1)[-1].lower() %}
      {% set mtype = 'image' if ext in ['jpg','jpeg','png','webp','gif','bmp','tiff','tif','heic'] else ('video' if ext in ['mp4','mov','avi','mkv','3gp','m4v','webm'] else 'other') %}
      <div class="m-card" data-name="{{ fname|lower }}" data-type="{{ mtype }}">
        <div class="m-thumb">
          {% if mtype == 'image' %}
          <img src="/download/{{ cat }}/{{ fname }}" alt="{{ fname }}" loading="lazy" onclick="openLightbox('/download/{{ cat }}/{{ fname }}')">
          {% elif mtype == 'video' %}
          <video controls preload="metadata">
            <source src="/download/{{ cat }}/{{ fname }}">
          </video>
          {% else %}
          <div class="doc-ph">
            <svg class="icon" style="width:26px;height:26px" viewBox="0 0 24 24"><path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><polyline points="14 2 14 8 20 8"/></svg>
          </div>
          {% endif %}
        </div>
        <div class="m-body">
          <span class="m-name" title="{{ fname }}">{{ fname }}</span>
          <a class="m-dl" href="/download/{{ cat }}/{{ fname }}" download data-tooltip="Download">
            <svg class="icon" style="width:14px;height:14px" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>
          </a>
        </div>
      </div>
      {% endfor %}
    </div>
  </div>
  {% endfor %}
{% else %}
  <div class="empty">
    <svg class="icon" viewBox="0 0 24 24"><rect width="18" height="18" x="3" y="3" rx="2" ry="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg>
    <p style="font-weight:500;color:var(--text)">No media artifacts received yet</p>
    <p style="font-size:.82rem;margin-top:4px">Run an acquisition from your Android endpoint to populate this gallery.</p>
  </div>
{% endif %}
    </main>
  </div>
</div>

<div id="imgModal" class="modal lightbox" onclick="this.classList.remove('open')">
  <img id="modalImg" src="" alt="">
</div>

<script>
""" + _UI_SCRIPT + """
var mediaFilter = 'all';
function openLightbox(src){
  document.getElementById('modalImg').src = src;
  document.getElementById('imgModal').classList.add('open');
}
function setMediaType(t, btn){
  mediaFilter = t;
  btn.parentElement.querySelectorAll('.seg-btn').forEach(function(b){ b.classList.remove('active'); });
  btn.classList.add('active');
  filterGallery();
}
function filterGallery(){
  var q = document.getElementById('gSearch').value.toLowerCase();
  document.querySelectorAll('.group-section').forEach(function(sec){
    var vis = 0;
    sec.querySelectorAll('.m-card').forEach(function(c){
      var ok = c.dataset.name.includes(q) && (mediaFilter === 'all' || c.dataset.type === mediaFilter);
      c.style.display = ok ? '' : 'none';
      if(ok) vis++;
    });
    sec.style.display = vis > 0 ? '' : 'none';
  });
}
</script>
</body>
</html>"""

VIEWER_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
""" + _UI_HEAD + """
<title>Data Explorer · PixelVault</title>
<style>
""" + _UI_CSS + """
.shell{display:flex;min-height:calc(100vh - 56px)}
.sidebar{
  width:260px;flex-shrink:0;
  background:var(--bg-subtle);border-right:1px solid var(--border);
  padding:18px 12px;overflow-y:auto;
  height:calc(100vh - 56px);position:sticky;top:56px;
}
.side-sec{
  font-size:.68rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em;
  color:var(--text-muted);padding:14px 10px 6px;
}
.side-sec:first-child{padding-top:4px}
.side-link{
  display:flex;align-items:center;justify-content:space-between;
  padding:7px 10px;border-radius:var(--radius-sm);
  font-size:.81rem;font-weight:500;color:var(--text-secondary);
  margin-bottom:2px;transition:background-color .12s,color .12s;
}
.side-link:hover{background:var(--bg-muted);color:var(--text)}
.side-link.active{background:var(--accent);color:var(--accent-fg);font-weight:600}
.side-link .pill{
  font-family:var(--font-mono);font-size:.69rem;
  padding:1px 6px;border-radius:999px;
  background:var(--bg-muted);color:var(--text-muted);
}
.side-link.active .pill{background:rgba(128,128,128,0.28);color:var(--accent-fg)}

.main{flex:1;min-width:0;padding:24px 28px 56px}
.view-head{display:flex;align-items:flex-end;justify-content:space-between;flex-wrap:wrap;gap:14px;margin-bottom:20px}
.view-head h1{font-size:1.35rem;font-weight:600;letter-spacing:-0.02em;text-transform:capitalize}
.view-head .sub{font-size:.8rem;color:var(--text-muted);margin-top:2px;font-family:var(--font-mono)}
.view-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}

.seg-ctrl{display:inline-flex;padding:2px;border-radius:var(--radius-sm);background:var(--bg-muted);border:1px solid var(--border)}
.seg-btn{
  display:inline-flex;align-items:center;justify-content:center;
  padding:5px 9px;border:none;background:transparent;color:var(--text-secondary);
  border-radius:4px;cursor:pointer;
}
.seg-btn.active{background:var(--surface);color:var(--text);box-shadow:var(--shadow-sm)}

/* File Grid */
.f-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(205px,1fr));gap:14px}
.f-card{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-md);overflow:hidden;
  transition:border-color .15s,transform .15s,box-shadow .15s;
}
.f-card:hover{border-color:var(--border-strong);transform:translateY(-1px);box-shadow:var(--shadow-md)}
.f-media{height:142px;background:var(--bg-muted);overflow:hidden;display:flex;align-items:center;justify-content:center}
.f-media img,.f-media video{width:100%;height:100%;object-fit:cover;display:block;cursor:pointer}
.f-media .audio-wrap{width:100%;padding:0 12px}
.f-media audio{width:100%}
.f-placeholder{
  width:100%;height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;
  gap:6px;color:var(--text-secondary);cursor:pointer;
}
.f-placeholder span{font-size:.73rem;font-weight:500}
.f-meta{padding:10px 12px 6px;font-size:.75rem;font-family:var(--font-mono);color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.f-foot{
  display:flex;align-items:center;justify-content:space-between;
  padding:0 12px 10px;font-size:.72rem;color:var(--text-muted);
}
.f-foot-acts{display:flex;align-items:center;gap:10px}
.f-act{
  background:none;border:none;color:var(--text-secondary);
  font-size:.73rem;font-weight:500;cursor:pointer;padding:0;
  display:inline-flex;align-items:center;gap:3px;
}
.f-act:hover{color:var(--text);text-decoration:underline;text-underline-offset:2px}

/* Table View & JSON Table */
.table-wrap{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-md);overflow:auto;box-shadow:var(--shadow-sm);
}
table{width:100%;border-collapse:collapse;font-size:.8rem}
th,td{
  padding:10px 14px;border-bottom:1px solid var(--border);
  text-align:left;max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
}
th{
  background:var(--bg-subtle);font-size:.72rem;font-weight:600;
  text-transform:uppercase;letter-spacing:.04em;color:var(--text-muted);
}
tr:last-child td{border-bottom:none}
tbody tr:hover{background:var(--surface-hover)}

.json-panel{
  margin-top:20px;background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-md);padding:18px;box-shadow:var(--shadow-sm);
}
.json-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;gap:10px;flex-wrap:wrap}
.json-head strong{font-size:.86rem;font-family:var(--font-mono)}

.empty{
  padding:56px 24px;text-align:center;
  border:1px dashed var(--border-strong);border-radius:var(--radius-lg);
  background:var(--bg-subtle);color:var(--text-secondary);
}
.lightbox img{max-width:92vw;max-height:86vh;border-radius:var(--radius-md);border:1px solid var(--border)}
.side-toggle{display:none}
.side-backdrop{display:none;position:fixed;inset:0;background:rgba(0,0,0,0.5);z-index:45}

@media(max-width:860px){
  .side-toggle{display:inline-flex}
  .sidebar{
    position:fixed;left:-270px;top:56px;z-index:48;
    height:calc(100vh - 56px);transition:left .2s ease;
  }
  .sidebar.open{left:0}
  .side-backdrop.open{display:block}
  .main{padding:20px 16px 40px}
}
</style>
</head>
<body>
<div id="sbBackdrop" class="sb-backdrop" onclick="toggleAppSidebar()"></div>
<div class="app-shell">
""" + _APP_SIDEBAR + """
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()" aria-label="Toggle menu">
          <svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg>
        </button>
        <button type="button" class="btn btn-secondary btn-icon side-toggle" onclick="toggleSidebar()" aria-label="Toggle categories">
          <svg class="icon" viewBox="0 0 24 24"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg>
        </button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>Data Explorer</strong></div>
      </div>
      <div class="topbar-right">
        """ + _THEME_BTN_HTML + """
        <a class="btn btn-secondary" href="/files">Gallery</a>
      </div>
    </header>
    <div id="sideBackdrop" class="side-backdrop" onclick="toggleSidebar()"></div>

<div class="shell">
  <aside id="vSidebar" class="sidebar">
    {% for title, dirs in sections %}
      <div class="side-sec">{{ title }}</div>
      {% for sub in dirs %}
        <a class="side-link {{ 'active' if sub == selected else '' }}" href="/viewer?category={{ sub }}">
          <span>{{ sub.replace('_', ' ') }}</span>
          <span class="pill">{{ cat_counts.get(sub, 0) }}</span>
        </a>
      {% endfor %}
    {% endfor %}
  </aside>

  <main class="main">
    <div class="view-head">
      <div>
        <h1>{{ selected.replace('_', ' ') }}</h1>
        <div class="sub">{{ items|length }} artifact(s) · /{{ selected }}</div>
      </div>
      <div class="view-actions">
        <input id="filter" class="input" type="search" placeholder="Filter filename or records…" oninput="filterItems()" style="width:230px;max-width:100%">
        <div class="seg-ctrl">
          <button type="button" class="seg-btn active" id="vGridBtn" onclick="setView('grid')" data-tooltip="Grid view">
            <svg class="icon" style="width:14px;height:14px" viewBox="0 0 24 24"><rect width="7" height="7" x="3" y="3" rx="1"/><rect width="7" height="7" x="14" y="3" rx="1"/><rect width="7" height="7" x="14" y="14" rx="1"/><rect width="7" height="7" x="3" y="14" rx="1"/></svg>
          </button>
          <button type="button" class="seg-btn" id="vListBtn" onclick="setView('list')" data-tooltip="Table view">
            <svg class="icon" style="width:14px;height:14px" viewBox="0 0 24 24"><line x1="8" x2="21" y1="6" y2="6"/><line x1="8" x2="21" y1="12" y2="12"/><line x1="8" x2="21" y1="18" y2="18"/><line x1="3" x2="3.01" y1="6" y2="6"/><line x1="3" x2="3.01" y1="12" y2="12"/><line x1="3" x2="3.01" y1="18" y2="18"/></svg>
          </button>
        </div>
        {% if items %}
        <a class="btn btn-primary" href="/download/zip?category={{ selected }}">
          <svg class="icon" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>
          <span>Category ZIP</span>
        </a>
        {% endif %}
      </div>
    </div>

    {% if items %}
      <div class="f-grid" id="fileGrid">
        {% for item in items %}
        <div class="f-card file-item" data-name="{{ item.name|lower }}">
          <div class="f-media">
            {% if item.ext in ['jpg','jpeg','png','webp','gif','bmp','tiff','tif','heic'] %}
              <img src="/download/{{ selected }}/{{ item.name }}" alt="{{ item.name }}" loading="lazy" onclick="openModal('/download/{{ selected }}/{{ item.name }}')">
            {% elif item.ext in ['mp4','mov','avi','mkv','3gp','m4v','webm'] %}
              <video controls preload="metadata"><source src="/download/{{ selected }}/{{ item.name }}"></video>
            {% elif item.ext in ['mp3','m4a','wav','flac','aac','ogg','opus','wma','amr','3ga','m4b'] %}
              <div class="audio-wrap"><audio controls preload="none"><source src="/download/{{ selected }}/{{ item.name }}"></audio></div>
            {% elif item.ext == 'json' %}
              <div class="f-placeholder" onclick="loadJson('{{ selected }}/{{ item.name }}')">
                <svg class="icon" style="width:24px;height:24px" viewBox="0 0 24 24"><path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><polyline points="14 2 14 8 20 8"/><line x1="8" x2="16" y1="13" y2="13"/><line x1="8" x2="16" y1="17" y2="17"/></svg>
                <span>Inspect JSON</span>
              </div>
            {% else %}
              <div class="f-placeholder" style="cursor:default">
                <svg class="icon" style="width:24px;height:24px" viewBox="0 0 24 24"><path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><polyline points="14 2 14 8 20 8"/></svg>
                <span class="mono">.{{ item.ext or 'bin' }}</span>
              </div>
            {% endif %}
          </div>
          <div class="f-meta" title="{{ item.name }}">{{ item.name }}</div>
          <div class="f-foot">
            <span class="mono tabular">{{ item.size_kb }} KB</span>
            <div class="f-foot-acts">
              {% if item.ext == 'json' %}
              <button type="button" class="f-act" onclick="loadJson('{{ selected }}/{{ item.name }}')">Inspect</button>
              {% endif %}
              <a class="f-act" href="/download/{{ selected }}/{{ item.name }}" download>Download</a>
            </div>
          </div>
        </div>
        {% endfor %}
      </div>

      <div class="table-wrap" id="fileTable" style="display:none">
        <table>
          <thead><tr><th>Filename</th><th>Type</th><th>Size</th><th>Modified</th><th>Actions</th></tr></thead>
          <tbody>
            {% for item in items %}
            <tr class="file-row" data-name="{{ item.name|lower }}">
              <td class="mono" title="{{ item.name }}">{{ item.name }}</td>
              <td class="mono">{{ item.ext or 'file' }}</td>
              <td class="mono tabular">{{ item.size_kb }} KB</td>
              <td class="mono tabular">{{ item.mtime }}</td>
              <td>
                {% if item.ext == 'json' %}
                <button type="button" class="f-act" style="margin-right:10px" onclick="loadJson('{{ selected }}/{{ item.name }}')">Inspect</button>
                {% endif %}
                <a class="f-act" href="/download/{{ selected }}/{{ item.name }}" download>Download</a>
              </td>
            </tr>
            {% endfor %}
          </tbody>
        </table>
      </div>

      <div id="jsonViewer" class="json-panel" style="display:none"></div>
    {% else %}
      <div class="empty">
        <svg class="icon" style="width:28px;height:28px;margin-bottom:10px;color:var(--text-muted)" viewBox="0 0 24 24"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg>
        <p style="font-weight:500;color:var(--text)">No artifacts in {{ selected }}</p>
        <p style="font-size:.82rem;margin-top:4px">This category will populate automatically once uploaded from your endpoint.</p>
      </div>
    {% endif %}
  </main>
</div>
  </div>
</div>

<div id="imgModal" class="modal lightbox" onclick="this.classList.remove('open')">
  <img id="modalImg" src="" alt="">
</div>

<script>
""" + _UI_SCRIPT + """
function toggleSidebar(){
  document.getElementById('vSidebar').classList.toggle('open');
  document.getElementById('sideBackdrop').classList.toggle('open');
}
function setView(mode){
  var g = document.getElementById('fileGrid');
  var t = document.getElementById('fileTable');
  if(!g || !t) return;
  g.style.display = mode === 'grid' ? 'grid' : 'none';
  t.style.display = mode === 'list' ? 'block' : 'none';
  document.getElementById('vGridBtn').classList.toggle('active', mode === 'grid');
  document.getElementById('vListBtn').classList.toggle('active', mode === 'list');
}
function openModal(src){
  document.getElementById('modalImg').src = src;
  document.getElementById('imgModal').classList.add('open');
}
function filterItems(){
  var q = document.getElementById('filter').value.toLowerCase();
  document.querySelectorAll('.file-item,.file-row').forEach(function(el){
    el.style.display = el.dataset.name.includes(q) ? '' : 'none';
  });
  document.querySelectorAll('#jsonViewer tbody tr').forEach(function(tr){
    tr.style.display = tr.innerText.toLowerCase().includes(q) ? '' : 'none';
  });
}
async function loadJson(path){
  var box = document.getElementById('jsonViewer');
  box.style.display = 'block';
  box.innerHTML = '<p style="font-size:.82rem;color:var(--text-secondary)">Loading ' + path + '…</p>';
  var res = await fetch('/api/preview/' + encodeURI(path));
  var payload = await res.json();
  var rows = Array.isArray(payload.data) ? payload.data : [payload];
  if(!rows.length || typeof rows[0] !== 'object'){
    box.innerHTML = '<pre class="mono" style="font-size:.77rem;overflow:auto">' + JSON.stringify(payload, null, 2) + '</pre>';
    return;
  }
  var cols = [...new Set(rows.slice(0, 50).flatMap(function(r){ return Object.keys(r || {}); }))].slice(0, 8);
  var html = '<div class="json-head"><strong>' + path + ' · ' + rows.length + ' records</strong><button type="button" class="btn btn-secondary btn-sm" onclick="document.getElementById(\\'jsonViewer\\').style.display=\\'none\\'">Close</button></div>';
  html += '<div class="table-wrap"><table><thead><tr>' + cols.map(function(c){ return '<th>' + c + '</th>'; }).join('') + '</tr></thead><tbody>';
  for(var i = 0; i < Math.min(rows.length, 500); i++){
    var r = rows[i];
    html += '<tr>' + cols.map(function(c){
      var v = r && r[c] !== undefined ? (typeof r[c] === 'object' ? JSON.stringify(r[c]) : String(r[c])) : '';
      return '<td title="' + v.replace(/"/g, '&quot;') + '">' + v.replace(/</g, '&lt;') + '</td>';
    }).join('') + '</tr>';
  }
  html += '</tbody></table></div>';
  if(rows.length > 500) html += '<p style="font-size:.76rem;color:var(--text-muted);margin-top:10px">Showing first 500 of ' + rows.length + ' records. Download the JSON file for the full dataset.</p>';
  box.innerHTML = html;
  box.scrollIntoView({behavior: 'smooth'});
}
</script>
</body>
</html>"""

REPORT_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
""" + _UI_HEAD + """
<title>Audit Report · PixelVault</title>
<style>
""" + _UI_CSS + """
.page-head{display:flex;align-items:flex-end;justify-content:space-between;flex-wrap:wrap;gap:14px;margin-bottom:22px}
.page-head h1{font-size:1.45rem;font-weight:600;letter-spacing:-0.025em}
.page-head p{font-size:.84rem;color:var(--text-secondary);margin-top:3px}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:18px}
.stat{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-md);padding:16px 18px;box-shadow:var(--shadow-sm)}
.stat-lbl{font-size:.72rem;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:var(--text-muted)}
.stat-val{font-size:1.45rem;font-weight:600;letter-spacing:-0.02em;margin-top:6px}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-md);box-shadow:var(--shadow-sm);overflow:auto;padding:0}
.panel + .panel{margin-top:16px}
.panel-head{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:16px 16px 0;margin-bottom:0}
.panel-title{font-size:.9rem;font-weight:600}
.zero{color:var(--text-muted)}
@media(max-width:900px){.stats{grid-template-columns:1fr 1fr}}
</style>
</head>
<body>
<div id="sbBackdrop" class="sb-backdrop" onclick="toggleAppSidebar()"></div>
<div class="app-shell">
""" + _APP_SIDEBAR + """
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()" aria-label="Toggle menu">
          <svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg>
        </button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>Audit Report</strong></div>
      </div>
      <div class="topbar-right">
        """ + _THEME_BTN_HTML + """
        <a class="btn btn-secondary" href="/report?format=json">JSON</a>
        <a class="btn btn-primary" href="/download/zip">Export ZIP</a>
      </div>
    </header>
    <main class="app-content">
      <div class="page-head">
        <div>
          <h1>Acquisition audit</h1>
          <p>Integrity summary for {{ report.user }} · generated {{ report.generated }}</p>
        </div>
        <a class="btn btn-primary" href="/report/pdf">Download Signed PDF</a>
      </div>
      <section class="stats">
        <div class="stat"><div class="stat-lbl">Artifacts</div><div class="stat-val tabular">{{ report.totals.files }}</div></div>
        <div class="stat"><div class="stat-lbl">Storage</div><div class="stat-val tabular">{{ report.totals.size_mb }} MB</div></div>
        <div class="stat"><div class="stat-lbl">SHA-256 hashes</div><div class="stat-val tabular">{{ report.totals.known_hashes }}</div></div>
        <div class="stat"><div class="stat-lbl">Active categories</div><div class="stat-val tabular">{{ report.totals.active_categories }}<span style="font-size:.9rem;color:var(--text-muted);font-weight:500"> / {{ report.totals.categories }}</span></div></div>
      </section>
      <section class="panel">
        <div class="panel-head"><div class="panel-title">Categories</div></div>
        <table class="data-table" style="margin-top:12px">
          <thead><tr><th>Category</th><th>Files</th><th>Size</th><th>Last upload</th><th></th></tr></thead>
          <tbody>
          {% for subdir, info in report.categories.items() %}
            <tr class="{{ 'zero' if info.count == 0 else '' }}">
              <td style="text-transform:capitalize">{{ subdir.replace('_', ' ') }}</td>
              <td class="tabular">{{ info.count }}</td>
              <td class="tabular">{{ info.size_mb }} MB</td>
              <td class="mono">{{ info.last_upload or '—' }}</td>
              <td>{% if info.count %}<a href="/viewer?category={{ subdir }}">Open</a>{% endif %}</td>
            </tr>
          {% endfor %}
          </tbody>
        </table>
      </section>
      {% if activity %}
      <section class="panel">
        <div class="panel-head"><div class="panel-title">Recent activity</div></div>
        <table class="data-table" style="margin-top:12px">
          <thead><tr><th>Time</th><th>Event</th><th>Detail</th></tr></thead>
          <tbody>
          {% for ev in activity %}
            <tr>
              <td class="mono">{{ ev.timestamp[:19].replace('T', ' ') }}</td>
              <td class="mono">{{ ev.action }}</td>
              <td class="wrap">{{ ev.detail }}</td>
            </tr>
          {% endfor %}
          </tbody>
        </table>
      </section>
      {% endif %}
    </main>
  </div>
</div>
<script>""" + _UI_SCRIPT + """</script>
</body>
</html>"""

MAP_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
""" + _UI_HEAD + """
<title>EXIF &amp; GPS Map · PixelVault</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<style>
""" + _UI_CSS + """
.map-stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:16px}
.map-panel{
  position:relative;background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-lg);padding:10px;box-shadow:var(--shadow-sm);margin-bottom:18px;
}
#map{height:clamp(300px,50vh,520px);border-radius:var(--radius-md);z-index:1;background:var(--bg-muted)}
[data-theme="dark"] #map .leaflet-tile-pane{filter:brightness(.82) contrast(1.05) saturate(.8)}
[data-theme="dark"] .leaflet-container{background:#111113}
[data-theme="dark"] .leaflet-popup-content-wrapper,[data-theme="dark"] .leaflet-popup-tip{background:var(--surface);color:var(--text)}
[data-theme="dark"] .leaflet-container a{color:#60a5fa}
.map-tools{position:absolute;top:20px;right:20px;z-index:500;display:flex;gap:6px}
.map-note{
  position:absolute;left:50%;bottom:26px;transform:translateX(-50%);z-index:500;
  background:var(--surface);border:1px solid var(--border);border-radius:999px;box-shadow:var(--shadow-md);
  padding:6px 14px;font-size:.78rem;color:var(--text-secondary);display:none;white-space:nowrap;max-width:90%;overflow:hidden;text-overflow:ellipsis;
}
.exif-bar{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:12px}
.exif-bar-l{display:flex;align-items:center;gap:10px;flex-wrap:wrap;flex:1;min-width:0}
.exif-count{font-size:.76rem;color:var(--text-muted);margin-bottom:12px}
.exif-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:12px}
.exif-card{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-md);overflow:hidden;box-shadow:var(--shadow-sm);
  transition:border-color .15s,transform .12s;display:flex;flex-direction:column;
}
.exif-card:hover{border-color:var(--border-strong);transform:translateY(-1px)}
.exif-thumb{position:relative;height:150px;background:var(--bg-muted);overflow:hidden;display:block}
.exif-thumb img{width:100%;height:100%;object-fit:cover;display:block}
.exif-tag{
  position:absolute;top:8px;right:8px;
  padding:2px 8px;border-radius:999px;font-size:.66rem;font-weight:600;
  font-family:var(--font-mono);backdrop-filter:blur(6px);
  background:rgba(9,9,11,.72);color:#fafafa;border:1px solid rgba(255,255,255,.15);
}
.exif-tag.gps{background:rgba(5,150,105,.9);border-color:rgba(255,255,255,.2)}
.exif-body{padding:11px 12px;display:flex;flex-direction:column;gap:4px;font-size:.74rem;color:var(--text-secondary);flex:1}
.exif-name{font-weight:600;font-size:.8rem;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.exif-meta-row{display:flex;align-items:center;justify-content:space-between;gap:6px;color:var(--text-muted);font-size:.71rem}
.exif-meta-row span:first-child{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.exif-foot{
  display:flex;align-items:center;justify-content:space-between;gap:8px;
  margin-top:auto;padding-top:8px;border-top:1px solid var(--border);font-size:.72rem;
}
.exif-foot a{color:var(--text-secondary);text-decoration:underline;text-underline-offset:2px}
.gps-link{
  color:var(--text);font-family:var(--font-mono);font-size:.7rem;font-weight:500;
  cursor:pointer;background:none;border:none;padding:0;
}
.gps-link:hover{text-decoration:underline}
.empty-state{
  grid-column:1/-1;padding:42px 24px;text-align:center;
  background:var(--surface);border:1px dashed var(--border-strong);
  border-radius:var(--radius-lg);color:var(--text-muted);font-size:.84rem;line-height:1.6;
}
.more-row{display:flex;justify-content:center;margin-top:16px}
.pop{font-size:12px;line-height:1.45;width:170px}
.pop img{width:100%;height:110px;object-fit:cover;border-radius:6px;display:block;margin-bottom:6px;background:#e4e4e7}
@media(max-width:860px){.map-stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:520px){.map-stats{grid-template-columns:1fr}}
</style>
</head>
<body>
<div id="sbBackdrop" class="sb-backdrop" onclick="toggleAppSidebar()"></div>
<div class="app-shell">
""" + _APP_SIDEBAR + """
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()" aria-label="Toggle menu">
          <svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg>
        </button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>EXIF &amp; GPS Map</strong></div>
      </div>
      <div class="topbar-right">
        """ + _THEME_BTN_HTML + """
        <a class="btn btn-secondary" href="/files">Media Gallery</a>
        <a class="btn btn-primary" href="/viewer?category=camera_dcim">Open DCIM</a>
      </div>
    </header>
    <main class="app-content">
      <div class="page-head">
        <div>
          <h1>EXIF Metadata &amp; GPS Map</h1>
          <p id="gpsSummary">Scanning backed-up and recovered photos for camera, timestamp, and GPS metadata…</p>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" onclick="location.reload()">
          <svg class="icon" style="width:13px;height:13px" viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/></svg>
          <span>Rescan</span>
        </button>
      </div>

      <section class="map-stats">
        <div class="stat"><div class="stat-lbl">Photos Scanned</div><div id="exTotal" class="stat-val tabular">–</div></div>
        <div class="stat"><div class="stat-lbl">GPS Tagged</div><div id="exGps" class="stat-val tabular" style="color:#059669">–</div></div>
        <div class="stat"><div class="stat-lbl">Camera Models</div><div id="exCams" class="stat-val tabular">–</div></div>
        <div class="stat"><div class="stat-lbl">Without GPS</div><div id="exNoGps" class="stat-val tabular">–</div></div>
      </section>

      <section class="map-panel">
        <div class="map-tools">
          <button type="button" class="btn btn-secondary btn-sm" onclick="fitMap()">Fit all</button>
        </div>
        <div id="map"></div>
        <div id="mapNote" class="map-note"></div>
      </section>

      <div class="exif-bar">
        <div class="exif-bar-l">
          <input id="exifSearch" class="input" type="search" placeholder="Filter by filename, camera, or date…" oninput="resetExif()" style="width:280px;max-width:100%">
          <select id="exifCam" class="input" onchange="resetExif()" style="max-width:220px"><option value="">All cameras</option></select>
        </div>
        <div class="seg-ctrl">
          <button type="button" class="seg-btn active" id="btnExifAll" onclick="setExifFilter('all')">All Photos</button>
          <button type="button" class="seg-btn" id="btnExifGps" onclick="setExifFilter('gps')">GPS Tagged Only</button>
        </div>
      </div>
      <div id="exifCount" class="exif-count"></div>
      <div id="exifGrid" class="exif-grid"></div>
      <div class="more-row"><button type="button" id="exifMore" class="btn btn-secondary" onclick="showMoreExif()" style="display:none">Show more</button></div>
    </main>
  </div>
</div>
<script>
""" + _UI_SCRIPT + """
const PAGE = 60;
let EXIF_ITEMS = [], SHOWN = [];
let EXIF_FILTER = 'all';
let LIMIT = PAGE;
let LEAFLET_MAP = null, MARKERS = null;

function esc(s){
  return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
function hasGps(i){ return i.lat !== null && i.lon !== null; }
function catLabel(c){ return String(c || '').split('_').join(' '); }

function setExifFilter(mode){
  EXIF_FILTER = mode;
  document.getElementById('btnExifAll').classList.toggle('active', mode === 'all');
  document.getElementById('btnExifGps').classList.toggle('active', mode === 'gps');
  resetExif();
}
function resetExif(){ LIMIT = PAGE; renderExif(); }
function showMoreExif(){ LIMIT += PAGE; renderExif(); }

function focusGps(lat, lon){
  if (!LEAFLET_MAP) return;
  LEAFLET_MAP.setView([lat, lon], 15);
  document.getElementById('map').scrollIntoView({behavior: 'smooth', block: 'center'});
}
function fitMap(){
  if (!LEAFLET_MAP) return;
  const pts = SHOWN.filter(hasGps).map(i => [i.lat, i.lon]);
  if (pts.length) LEAFLET_MAP.fitBounds(pts, {padding: [40, 40], maxZoom: 14});
  else LEAFLET_MAP.setView([20, 0], 2);
}

function filterItems(){
  const q = (document.getElementById('exifSearch').value || '').toLowerCase().trim();
  const cam = document.getElementById('exifCam').value;
  return EXIF_ITEMS.filter(function(i){
    if (EXIF_FILTER === 'gps' && !hasGps(i)) return false;
    if (cam && i.camera !== cam) return false;
    if (q && !((i.name + ' ' + i.camera + ' ' + i.taken_at + ' ' + i.category).toLowerCase().includes(q))) return false;
    return true;
  });
}

function updateMarkers(){
  if (!LEAFLET_MAP) return;
  MARKERS.clearLayers();
  const pts = [];
  SHOWN.forEach(function(it){
    if (!hasGps(it)) return;
    pts.push([it.lat, it.lon]);
    L.marker([it.lat, it.lon]).addTo(MARKERS).bindPopup(
      '<div class="pop"><img alt="" src="' + esc(it.thumb) + '"><b>' + esc(it.name) + '</b><br>' +
      esc(it.camera || 'Unknown camera') + '<br>' + esc(it.taken_at) + '<br>' +
      '<a href="' + esc(it.url) + '" target="_blank" rel="noopener">Open photo ↗</a></div>');
  });
  const note = document.getElementById('mapNote');
  if (!pts.length) {
    note.innerText = EXIF_ITEMS.some(hasGps) ? 'No GPS-tagged photos match the current filter' : 'None of your photos carry GPS coordinates';
    note.style.display = 'block';
  } else {
    note.style.display = 'none';
  }
  fitMap();
}

function renderExif(){
  SHOWN = filterItems();
  const grid = document.getElementById('exifGrid');
  const gpsN = SHOWN.filter(hasGps).length;
  document.getElementById('exifCount').innerText = EXIF_ITEMS.length
    ? ('Showing ' + Math.min(LIMIT, SHOWN.length) + ' of ' + SHOWN.length + ' photo(s) · ' + gpsN + ' on map')
    : '';
  const more = document.getElementById('exifMore');
  more.style.display = SHOWN.length > LIMIT ? '' : 'none';
  more.innerText = 'Show ' + Math.min(PAGE, SHOWN.length - LIMIT) + ' more';
  updateMarkers();
  if (!SHOWN.length) {
    grid.innerHTML = '<div class="empty-state">' +
      (EXIF_ITEMS.length ? 'No photos match the current filter. Try switching to <strong>All Photos</strong> or clearing the search.' : 'No photos in your vault yet.<br>Back up Camera Roll or Recovery photos, then click <strong>Rescan</strong>.') +
      '</div>';
    return;
  }
  grid.innerHTML = SHOWN.slice(0, LIMIT).map(function(it){
    const gps = hasGps(it);
    const osmUrl = gps ? ('https://www.openstreetmap.org/?mlat=' + it.lat + '&mlon=' + it.lon + '#map=15/' + it.lat + '/' + it.lon) : '';
    return '<div class="exif-card">' +
      '<a class="exif-thumb" href="' + esc(it.url) + '" target="_blank" rel="noopener">' +
        '<img src="' + esc(it.thumb) + '" loading="lazy" alt="' + esc(it.name) + '">' +
        '<span class="exif-tag ' + (gps ? 'gps' : '') + '">' + (gps ? 'GPS' : esc(catLabel(it.category))) + '</span>' +
      '</a>' +
      '<div class="exif-body">' +
        '<div class="exif-name" title="' + esc(it.name) + '">' + esc(it.name) + '</div>' +
        '<div class="exif-meta-row"><span>' + esc(it.camera || 'Unknown camera') + '</span><span class="mono">' + esc(it.resolution || '') + '</span></div>' +
        '<div class="mono" style="font-size:.7rem;color:var(--text-muted)">' + esc(it.taken_at) + '</div>' +
        '<div class="exif-foot">' +
          (gps
            ? '<button type="button" class="gps-link" data-lat="' + it.lat + '" data-lon="' + it.lon + '" title="Show on map">' + it.lat.toFixed(4) + ', ' + it.lon.toFixed(4) + '</button><a href="' + osmUrl + '" target="_blank" rel="noopener">OSM ↗</a>'
            : '<span style="color:var(--text-muted)">No GPS tag</span><a href="' + esc(it.url) + '" download>Download</a>') +
        '</div>' +
      '</div></div>';
  }).join('');
}

document.getElementById('exifGrid').addEventListener('click', function(e){
  const b = e.target.closest('.gps-link');
  if (b) focusGps(parseFloat(b.dataset.lat), parseFloat(b.dataset.lon));
});
window.addEventListener('resize', function(){ if (LEAFLET_MAP) LEAFLET_MAP.invalidateSize(); });

(async function(){
  const summary = document.getElementById('gpsSummary');
  try {
    const data = await (await fetch('/api/exif')).json();
    EXIF_ITEMS = data.items || [];
    const gpsCount = data.with_gps || 0;
    const cams = Array.from(new Set(EXIF_ITEMS.map(i => i.camera).filter(Boolean))).sort();
    document.getElementById('exTotal').innerText = EXIF_ITEMS.length;
    document.getElementById('exGps').innerText = gpsCount;
    document.getElementById('exCams').innerText = cams.length;
    document.getElementById('exNoGps').innerText = Math.max(0, EXIF_ITEMS.length - gpsCount);
    document.getElementById('exifCam').innerHTML = '<option value="">All cameras</option>' + cams.map(c => '<option value="' + esc(c) + '">' + esc(c) + '</option>').join('');
    if (data.error) {
      summary.innerText = 'Error: ' + data.error + ' — restart the server via ./start.sh so .venv is used.';
    } else {
      summary.innerText = EXIF_ITEMS.length + ' photo(s) indexed across camera, gallery, messaging & recovery · ' + gpsCount + ' with GPS.';
    }
    if (typeof L !== 'undefined') {
      LEAFLET_MAP = L.map('map', {worldCopyJump: true}).setView([20, 0], 2);
      L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {maxZoom: 19, attribution: '© OpenStreetMap'}).addTo(LEAFLET_MAP);
      MARKERS = L.layerGroup().addTo(LEAFLET_MAP);
    } else {
      document.getElementById('map').innerHTML = '<div style="padding:24px;color:var(--text-muted);font-size:.84rem">Map tiles unavailable (offline). Photo EXIF metadata is still listed below.</div>';
    }
    renderExif();
  } catch (err) {
    summary.innerText = 'Failed to load EXIF data: ' + err;
  }
})();
</script>
</body>
</html>"""

ANALYTICS_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
""" + _UI_HEAD + """
<title>Comms Analytics · PixelVault</title>
<style>
""" + _UI_CSS + """
.an-split{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(0,1fr);gap:16px;margin-bottom:18px}
.an-legend{display:flex;gap:14px;font-size:.74rem;color:var(--text-secondary)}
.an-legend i{display:inline-block;width:9px;height:9px;border-radius:3px;margin-right:6px;vertical-align:baseline}
.c-sms{background:#6366f1}.c-call{background:#10b981}
.chart{display:flex;align-items:flex-end;gap:8px;height:215px;padding-top:8px}
.chart-col{flex:1;min-width:0;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;height:100%;gap:6px}
.chart-stack{width:100%;max-width:38px;display:flex;flex-direction:column;justify-content:flex-end;flex:1;border-radius:5px 5px 0 0;overflow:hidden}
.chart-stack div{width:100%;min-height:0;transition:opacity .15s}
.chart-col:hover .chart-stack div{opacity:.8}
.chart-lbl{font-size:.64rem;color:var(--text-muted);font-family:var(--font-mono);white-space:nowrap}
.top-list{display:flex;flex-direction:column;gap:4px;max-height:218px;overflow-y:auto;margin:0 -6px;padding:0 6px}
.top-row{
  display:grid;grid-template-columns:22px minmax(0,1fr) auto;align-items:center;gap:10px;
  padding:7px 8px;border-radius:var(--radius-sm);border:1px solid transparent;
  background:none;color:inherit;text-align:left;cursor:pointer;width:100%;font-family:inherit;
}
.top-row:hover{background:var(--bg-muted)}
.top-row.on{background:var(--bg-muted);border-color:var(--border-strong)}
.top-rank{font-size:.68rem;font-family:var(--font-mono);color:var(--text-muted);text-align:center}
.top-name{display:block;font-size:.8rem;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.top-num{display:block;font-size:.68rem;color:var(--text-muted);font-family:var(--font-mono);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.top-bar{display:block;height:4px;border-radius:999px;background:var(--bg-muted);margin-top:5px;overflow:hidden}
.top-bar span{display:block;height:100%;background:var(--text);border-radius:999px}
.top-cnt{font-size:.72rem;font-family:var(--font-mono);color:var(--text-secondary);text-align:right;white-space:nowrap}
.filters{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px}
.filters .input{min-width:0}
.res-bar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:10px;font-size:.76rem;color:var(--text-muted)}
.tbl-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:var(--radius-md)}
.tbl-wrap .data-table th:first-child,.tbl-wrap .data-table td:first-child{padding-left:14px}
.data-table td.det{white-space:normal;min-width:260px;max-width:520px;line-height:1.45;color:var(--text-secondary);word-break:break-word}
.data-table td.dt{font-family:var(--font-mono);font-size:.74rem;color:var(--text-secondary)}
.badge{display:inline-flex;align-items:center;padding:2px 8px;border-radius:999px;font-size:.68rem;font-weight:600;border:1px solid var(--border);background:var(--bg-muted);color:var(--text-secondary);text-transform:capitalize}
.badge.k-sms{color:#6366f1;border-color:rgba(99,102,241,.35);background:rgba(99,102,241,.1)}
.badge.k-call{color:#059669;border-color:rgba(16,185,129,.35);background:rgba(16,185,129,.1)}
.badge.d-in{color:#2563eb;border-color:rgba(37,99,235,.3);background:rgba(37,99,235,.08)}
.badge.d-out{color:#7c3aed;border-color:rgba(124,58,237,.3);background:rgba(124,58,237,.08)}
.badge.d-bad{color:#dc2626;border-color:rgba(220,38,38,.3);background:rgba(220,38,38,.08)}
.ct-name{font-weight:600;color:var(--text)}
.ct-num{font-family:var(--font-mono);font-size:.74rem;color:var(--text-muted)}
.empty-box{padding:46px 24px;text-align:center;color:var(--text-muted);font-size:.86rem;line-height:1.6}
.empty-box strong{display:block;color:var(--text);font-size:.98rem;margin-bottom:6px}
.more-row{display:flex;justify-content:center;margin-top:14px}
@media(max-width:1000px){.an-split{grid-template-columns:1fr}}
</style>
</head>
<body>
<div id="sbBackdrop" class="sb-backdrop" onclick="toggleAppSidebar()"></div>
<div class="app-shell">
""" + _APP_SIDEBAR + """
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()" aria-label="Toggle menu"><svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg></button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>Comms Analytics</strong></div>
      </div>
      <div class="topbar-right">""" + _THEME_BTN_HTML + """</div>
    </header>
    <main class="app-content">
      <div class="page-head">
        <div><h1>SMS &amp; Call Log Analytics</h1><p id="anSummary">Filter communications by number, direction, or call duration.</p></div>
        <button type="button" class="btn btn-secondary btn-sm" id="btnCsv" onclick="exportCsv()" disabled>
          <svg class="icon" style="width:13px;height:13px" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>
          <span>Export CSV</span>
        </button>
      </div>

      <section class="stats">
        <div class="stat"><div class="stat-lbl">Total SMS</div><div id="stSms" class="stat-val tabular">–</div></div>
        <div class="stat"><div class="stat-lbl">Total Calls</div><div id="stCalls" class="stat-val tabular">–</div></div>
        <div class="stat"><div class="stat-lbl">Call Duration</div><div id="stDur" class="stat-val tabular">–</div></div>
        <div class="stat"><div class="stat-lbl">Unique Contacts</div><div id="stTop" class="stat-val tabular">–</div></div>
      </section>

      <div id="anEmpty" class="panel" style="display:none">
        <div class="empty-box"><strong>No SMS or call logs in your vault yet</strong>
          Run an <a href="/adb" style="text-decoration:underline">ADB USB backup</a> with <em>SMS</em> and <em>Call Logs</em> selected, or run the Termux client with <code>--sms --call-logs</code>.</div>
      </div>

      <div id="anBody" style="display:none">
        <div class="an-split">
          <section class="panel">
            <div class="panel-head">
              <div class="panel-title">Activity by month</div>
              <div class="an-legend"><span><i class="c-sms"></i>SMS</span><span><i class="c-call"></i>Calls</span></div>
            </div>
            <div id="chart" class="chart"></div>
          </section>
          <section class="panel">
            <div class="panel-head"><div class="panel-title">Top contacted</div><span class="panel-sub" id="topHint">Click to filter</span></div>
            <div id="topList" class="top-list"></div>
          </section>
        </div>

        <section class="panel">
          <div class="filters">
            <input id="qNum" class="input" type="search" placeholder="Search number, name, or message…" oninput="resetPage()" style="flex:1;min-width:220px">
            <select id="qKind" class="input" onchange="resetPage()"><option value="">SMS &amp; Calls</option><option value="sms">SMS only</option><option value="call">Calls only</option></select>
            <select id="qDir" class="input" onchange="resetPage()"><option value="">Any direction</option><option value="in">Incoming</option><option value="out">Outgoing</option><option value="missed">Missed / rejected</option></select>
            <input id="qMinDur" class="input" type="number" min="0" placeholder="Min call secs" oninput="resetPage()" style="width:130px">
            <select id="qSort" class="input" onchange="resetPage()"><option value="new">Newest first</option><option value="old">Oldest first</option></select>
          </div>
          <div class="res-bar"><span id="resCount"></span><button type="button" class="btn btn-ghost btn-sm" id="btnReset" onclick="resetFilters()" style="display:none">Clear filters</button></div>
          <div class="tbl-wrap">
            <table class="data-table">
              <thead><tr><th>Type</th><th>Direction</th><th>Contact</th><th>Date</th><th>Details</th></tr></thead>
              <tbody id="commsBody"></tbody>
            </table>
          </div>
          <div class="more-row"><button type="button" id="btnMore" class="btn btn-secondary" onclick="showMore()" style="display:none">Show more</button></div>
        </section>
      </div>
    </main>
  </div>
</div>
<div id="pvToast" class="toast"></div>
<script>
""" + _UI_SCRIPT + """
const PAGE = 100;
let ALL_RECS = [], FILTERED = [], LIMIT = PAGE, TOPS = [];

function esc(s){
  return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
function fmtDur(sec){
  sec = Math.round(sec || 0);
  if (sec < 60) return sec + 's';
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  if (h) return h + 'h ' + m + 'm';
  return m + 'm' + (s ? ' ' + s + 's' : '');
}
function dirClass(r){
  const d = (r.direction || '').toLowerCase();
  if (d === 'inbox' || d === 'incoming') return 'd-in';
  if (d === 'sent' || d === 'outgoing' || d === 'outbox') return 'd-out';
  if (d === 'missed' || d === 'rejected' || d === 'blocked' || d === 'failed') return 'd-bad';
  return '';
}
function dirGroup(r){
  const c = dirClass(r);
  return c === 'd-in' ? 'in' : c === 'd-out' ? 'out' : c === 'd-bad' ? 'missed' : '';
}
function contactKey(r){ return (String(r.number || '').replace(/[^0-9]/g, '').slice(-10)) || r.number || 'unknown'; }

function renderChart(){
  const months = {};
  ALL_RECS.forEach(function(r){
    const m = String(r.date || '').slice(0, 7);
    if (m.length !== 7) return;
    const e = months[m] || (months[m] = {sms: 0, call: 0});
    e[r.kind === 'call' ? 'call' : 'sms']++;
  });
  const keys = Object.keys(months).sort().slice(-12);
  const max = Math.max.apply(null, keys.map(k => months[k].sms + months[k].call).concat([1]));
  const box = document.getElementById('chart');
  if (!keys.length) { box.innerHTML = '<div class="empty-box" style="width:100%">No dated records to chart.</div>'; return; }
  box.innerHTML = keys.map(function(k){
    const e = months[k], tot = e.sms + e.call;
    return '<div class="chart-col" title="' + esc(k + ': ' + e.sms + ' SMS, ' + e.call + ' calls') + '">' +
      '<div class="chart-stack" style="height:' + Math.max(4, Math.round(tot / max * 100)) + '%">' +
      '<div class="c-call" style="flex:' + e.call + '"></div><div class="c-sms" style="flex:' + e.sms + '"></div></div>' +
      '<div class="chart-lbl">' + esc(k.slice(2).replace('-', '/')) + '</div></div>';
  }).join('');
}

function renderTop(){
  const sel = document.getElementById('qNum').value.trim();
  const max = Math.max.apply(null, TOPS.map(t => t.sms + t.calls).concat([1]));
  document.getElementById('topList').innerHTML = TOPS.map(function(t, i){
    const total = t.sms + t.calls;
    const label = t.name || t.number || 'Unknown';
    return '<button type="button" class="top-row' + (sel && sel === t.number ? ' on' : '') + '" data-num="' + esc(t.number) + '">' +
      '<span class="top-rank">' + (i + 1) + '</span>' +
      '<span style="min-width:0"><span class="top-name">' + esc(label) + '</span>' +
      (t.name ? '<span class="top-num">' + esc(t.number) + '</span>' : '') +
      '<span class="top-bar"><span style="width:' + Math.round(total / max * 100) + '%"></span></span></span>' +
      '<span class="top-cnt">' + t.sms + ' sms · ' + t.calls + ' calls</span></button>';
  }).join('') || '<div class="empty-box">No contacts yet.</div>';
}

function applyFilters(){
  const q = document.getElementById('qNum').value.toLowerCase().trim();
  const k = document.getElementById('qKind').value;
  const dr = document.getElementById('qDir').value;
  const md = parseInt(document.getElementById('qMinDur').value || '0', 10);
  const old = document.getElementById('qSort').value === 'old';
  FILTERED = ALL_RECS.filter(function(r){
    if (k && r.kind !== k) return false;
    if (dr && dirGroup(r) !== dr) return false;
    if (md > 0 && !(r.kind === 'call' && r.duration >= md)) return false;
    if (q && !((r.number + ' ' + r.name + ' ' + r.body + ' ' + r.direction).toLowerCase().includes(q))) return false;
    return true;
  });
  if (old) FILTERED = FILTERED.slice().reverse();
}

function renderRows(){
  applyFilters();
  const rows = FILTERED.slice(0, LIMIT);
  document.getElementById('commsBody').innerHTML = rows.map(function(r){
    const who = r.name
      ? '<span class="ct-name">' + esc(r.name) + '</span><br><span class="ct-num">' + esc(r.number) + '</span>'
      : '<span class="ct-name">' + esc(r.number || 'Unknown') + '</span>';
    const det = r.kind === 'call' ? ('Call · ' + fmtDur(r.duration)) : esc(r.body || '');
    return '<tr><td><span class="badge k-' + (r.kind === 'call' ? 'call' : 'sms') + '">' + (r.kind === 'call' ? 'Call' : 'SMS') + '</span></td>' +
      '<td><span class="badge ' + dirClass(r) + '">' + esc(r.direction || '—') + '</span></td>' +
      '<td>' + who + '</td><td class="dt">' + esc(r.date || '—') + '</td><td class="det">' + det + '</td></tr>';
  }).join('') || '<tr><td colspan="5"><div class="empty-box">No records match the current filters.</div></td></tr>';
  document.getElementById('resCount').innerText = 'Showing ' + Math.min(LIMIT, FILTERED.length).toLocaleString() + ' of ' + FILTERED.length.toLocaleString() + ' record(s)';
  const more = document.getElementById('btnMore');
  more.style.display = FILTERED.length > LIMIT ? '' : 'none';
  more.innerText = 'Show ' + Math.min(PAGE, FILTERED.length - LIMIT) + ' more';
  const active = document.getElementById('qNum').value || document.getElementById('qKind').value || document.getElementById('qDir').value || document.getElementById('qMinDur').value;
  document.getElementById('btnReset').style.display = active ? '' : 'none';
  document.getElementById('btnCsv').disabled = !FILTERED.length;
  renderTop();
}
function resetPage(){ LIMIT = PAGE; renderRows(); }
function showMore(){ LIMIT += PAGE; renderRows(); }
function resetFilters(){
  ['qNum', 'qKind', 'qDir', 'qMinDur'].forEach(id => { document.getElementById(id).value = ''; });
  resetPage();
}

function exportCsv(){
  const cell = v => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
  const lines = [['kind', 'direction', 'name', 'number', 'date', 'duration_sec', 'body'].join(',')].concat(
    FILTERED.map(r => [r.kind, r.direction, r.name, r.number, r.date, r.duration, r.body].map(cell).join(',')));
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([lines.join(String.fromCharCode(10))], {type: 'text/csv'}));
  a.download = 'comms_export.csv';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

document.getElementById('topList').addEventListener('click', function(e){
  const b = e.target.closest('.top-row');
  if (!b) return;
  const input = document.getElementById('qNum');
  input.value = (input.value === b.dataset.num) ? '' : b.dataset.num;
  resetPage();
});

(async function(){
  try {
    const d = await (await fetch('/api/analytics')).json();
    ALL_RECS = d.records || [];
    TOPS = d.top_contacts || [];
    document.getElementById('stSms').innerText = (d.sms_count || 0).toLocaleString();
    document.getElementById('stCalls').innerText = (d.calls_count || 0).toLocaleString();
    document.getElementById('stDur').innerText = fmtDur(d.total_call_seconds || 0);
    document.getElementById('stTop').innerText = new Set(ALL_RECS.map(contactKey)).size.toLocaleString();
    if (!d.sms_count && !d.calls_count) {
      document.getElementById('anEmpty').style.display = '';
      document.getElementById('anSummary').innerText = 'No communications have been backed up yet.';
      return;
    }
    document.getElementById('anSummary').innerText = 'Filter ' + ((d.sms_count || 0) + (d.calls_count || 0)).toLocaleString() + ' backed-up messages and calls by number, direction, or call duration.';
    document.getElementById('anBody').style.display = '';
    renderChart();
    renderRows();
  } catch (err) {
    document.getElementById('anSummary').innerText = 'Failed to load analytics: ' + err;
  }
})();
</script>
</body>
</html>"""

CARVE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
""" + _UI_HEAD + """
<title>Raw Image Carver · PixelVault</title>
<style>
""" + _UI_CSS + """
.cv-layout{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:20px;align-items:start}
.cv-panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-lg);padding:22px;box-shadow:var(--shadow-sm);min-width:0}
.dropzone{
  display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;
  padding:42px 24px;border:1.5px dashed var(--border-strong);border-radius:var(--radius-md);
  background:var(--bg-subtle);cursor:pointer;transition:border-color .15s,background-color .15s;
}
.dropzone:hover,.dropzone.drag{border-color:var(--text);background:var(--surface-hover)}
.dropzone.has-file{border-style:solid}
.dz-icon{
  width:46px;height:46px;border-radius:var(--radius-md);border:1px solid var(--border);
  background:var(--surface);display:flex;align-items:center;justify-content:center;margin-bottom:12px;color:var(--text);
}
.dz-title{font-size:.92rem;font-weight:600;color:var(--text)}
.dz-sub{font-size:.78rem;color:var(--text-muted);margin-top:4px}
.dz-file{
  display:none;align-items:center;gap:8px;margin-top:14px;max-width:100%;
  font-family:var(--font-mono);font-size:.76rem;color:var(--text);
  background:var(--surface);border:1px solid var(--border);border-radius:999px;padding:4px 6px 4px 12px;
}
.dz-file.show{display:inline-flex}
.dz-file span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dz-clear{
  width:20px;height:20px;border-radius:50%;border:none;background:var(--bg-muted);color:var(--text-secondary);
  cursor:pointer;display:flex;align-items:center;justify-content:center;flex-shrink:0;font-size:.8rem;line-height:1;
}
.dz-clear:hover{background:var(--border-strong);color:var(--text)}
.cv-actions{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-top:16px}
.sig-row{display:flex;gap:8px;flex-wrap:wrap}
.sig-pill{font-family:var(--font-mono);font-size:.7rem;padding:4px 9px;border-radius:999px;border:1px solid var(--border);background:var(--bg-muted);color:var(--text-secondary)}
.cv-progress{display:none;margin-top:16px}
.cv-progress.show{display:block}
.cv-prog-top{display:flex;justify-content:space-between;gap:10px;font-size:.76rem;color:var(--text-secondary);margin-bottom:6px}
.cv-bar{height:6px;border-radius:999px;background:var(--bg-muted);overflow:hidden}
.cv-bar-fill{height:100%;width:0;background:var(--text);border-radius:999px;transition:width .15s}
.cv-bar.indet .cv-bar-fill{width:40%;animation:cvSlide 1.2s ease-in-out infinite}
@keyframes cvSlide{0%{transform:translateX(-110%)}100%{transform:translateX(350%)}}
.step-list{display:flex;flex-direction:column;gap:12px;margin-top:10px}
.step-item{display:flex;gap:10px;align-items:flex-start;font-size:.8rem;color:var(--text-secondary);line-height:1.45}
.step-num{
  width:22px;height:22px;border-radius:50%;background:var(--bg-muted);border:1px solid var(--border);
  display:flex;align-items:center;justify-content:center;font-size:.7rem;font-weight:700;color:var(--text);flex-shrink:0;
}
.cv-result{margin-top:20px;padding-top:20px;border-top:1px solid var(--border);display:none}
.cv-result.show{display:block}
.cv-banner{
  display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;
  padding:12px 14px;border-radius:var(--radius-md);border:1px solid rgba(5,150,105,.35);
  background:rgba(5,150,105,.08);color:#059669;font-size:.84rem;font-weight:600;margin-bottom:14px;
}
.cv-banner.err{border-color:rgba(220,38,38,.35);background:rgba(220,38,38,.08);color:#dc2626}
.cv-banner.info{border-color:var(--border-strong);background:var(--bg-subtle);color:var(--text-secondary)}
.cv-sum{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-bottom:16px}
.cv-k{border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--bg-subtle);padding:10px 12px}
.cv-k .l{font-size:.67rem;font-weight:600;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted)}
.cv-k .v{font-size:1.2rem;font-weight:700;margin-top:2px;font-variant-numeric:tabular-nums}
.cv-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px}
.cv-item{border:1px solid var(--border);border-radius:var(--radius-md);overflow:hidden;background:var(--bg-subtle);display:flex;flex-direction:column}
.cv-item a.th{display:block;background:var(--bg-muted)}
.cv-item img{width:100%;height:112px;object-fit:cover;display:block}
.cv-item .m{padding:8px 10px;font-size:.7rem;color:var(--text-muted);display:flex;flex-direction:column;gap:2px}
.cv-item .m b{font-size:.72rem;font-weight:600;color:var(--text);font-family:var(--font-mono);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.cv-tip{margin-top:16px;padding:10px 12px;border-radius:var(--radius-sm);background:var(--bg-subtle);border:1px solid var(--border);font-size:.74rem;color:var(--text-muted);line-height:1.5}
@media(max-width:960px){.cv-layout{grid-template-columns:1fr}}
@media(max-width:560px){.cv-sum{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
</head>
<body>
<div id="sbBackdrop" class="sb-backdrop" onclick="toggleAppSidebar()"></div>
<div class="app-shell">
""" + _APP_SIDEBAR + """
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()" aria-label="Toggle menu">
          <svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg>
        </button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>Raw Image Carver</strong></div>
      </div>
      <div class="topbar-right">
        """ + _THEME_BTN_HTML + """
        <a class="btn btn-secondary" href="/viewer?category=recovery/photos">Open Recovery Folder</a>
      </div>
    </header>
    <main class="app-content">
      <div class="page-head">
        <div>
          <h1>Raw Storage / SD Image Carver</h1>
          <p>Scan binary disk images or raw dumps for deleted JPEG &amp; PNG files. Every candidate is structure-checked, hashed with SHA-256 and saved to your vault.</p>
        </div>
      </div>

      <div class="cv-layout">
        <section class="cv-panel">
          <form id="carveForm" onsubmit="runCarve(event)">
            <label id="dropzone" class="dropzone" for="carveFile">
              <div class="dz-icon">
                <svg class="icon" style="width:22px;height:22px" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/></svg>
              </div>
              <div class="dz-title">Choose a raw image or drag &amp; drop it here</div>
              <div class="dz-sub">Any binary dump (.img, .dd, .raw, .bin, .iso) · up to """ + str(MAX_FILE_MB) + """ MB per scan</div>
              <div id="dzFile" class="dz-file"><span id="dzName"></span><button type="button" class="dz-clear" onclick="clearFile(event)" aria-label="Remove file">&times;</button></div>
              <input id="carveFile" type="file" name="file" style="display:none" onchange="onFilePicked(this.files[0])">
            </label>

            <div class="cv-actions">
              <div class="sig-row">
                <span class="sig-pill">JPEG · FF D8 FF</span>
                <span class="sig-pill">PNG · 89 50 4E 47</span>
              </div>
              <button id="carveBtn" type="submit" class="btn btn-primary" style="height:38px;padding:0 18px" disabled>
                <svg class="icon" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
                <span>Start File Carving</span>
              </button>
            </div>
          </form>

          <div id="cvProgress" class="cv-progress">
            <div class="cv-prog-top"><span id="cvStage">Uploading…</span><span id="cvPct" class="tabular"></span></div>
            <div id="cvBar" class="cv-bar"><div id="cvFill" class="cv-bar-fill"></div></div>
          </div>

          <div id="carveOut" class="cv-result"></div>
        </section>

        <aside class="cv-panel">
          <div style="font-size:.9rem;font-weight:600;color:var(--text);margin-bottom:4px">How Signature Carving Works</div>
          <p style="font-size:.78rem;color:var(--text-muted);line-height:1.45">Bypasses the filesystem table to recover intact media directly from raw bytes.</p>
          <div class="step-list">
            <div class="step-item"><span class="step-num">1</span><div><strong>Binary scan:</strong> streams the dump and finds JPEG &amp; PNG headers, then walks each file's internal structure to find its true end.</div></div>
            <div class="step-item"><span class="step-num">2</span><div><strong>Integrity hash:</strong> computes SHA-256 for every carved file and skips duplicates already in your vault.</div></div>
            <div class="step-item"><span class="step-num">3</span><div><strong>Vault storage:</strong> saves photos into <code>recovery/photos/</code> and logs them to your audit CSV &amp; manifest.</div></div>
          </div>
          <div class="cv-tip">Tip: no dump file? Use <a href="/recover" style="text-decoration:underline">Deep Recovery</a> to scan a USB-connected phone directly over ADB.</div>
        </aside>
      </div>
    </main>
  </div>
</div>
<div id="pvToast" class="toast"></div>
<script>
""" + _UI_SCRIPT + """
const MAX_MB = """ + str(MAX_FILE_MB) + """;
function escHtml(s){
  return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
function fmtMb(b){ return (b / 1048576).toFixed(b < 10485760 ? 2 : 1) + ' MB'; }
const fileInput = document.getElementById('carveFile');
const dz = document.getElementById('dropzone');
const startBtn = document.getElementById('carveBtn');

function onFilePicked(f){
  const chip = document.getElementById('dzFile');
  if (!f) { chip.classList.remove('show'); dz.classList.remove('has-file'); startBtn.disabled = true; return; }
  document.getElementById('dzName').innerText = f.name + ' · ' + fmtMb(f.size);
  chip.classList.add('show');
  dz.classList.add('has-file');
  startBtn.disabled = false;
}
function clearFile(e){
  e.preventDefault(); e.stopPropagation();
  fileInput.value = '';
  onFilePicked(null);
}
['dragenter','dragover'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add('drag'); }));
['dragleave','drop'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove('drag'); }));
dz.addEventListener('drop', e => {
  const f = e.dataTransfer.files[0];
  if (f) { fileInput.files = e.dataTransfer.files; onFilePicked(f); }
});

function showResult(html){
  const out = document.getElementById('carveOut');
  out.innerHTML = html;
  out.classList.add('show');
}
function setProgress(stage, pct, indet){
  document.getElementById('cvProgress').classList.add('show');
  document.getElementById('cvStage').innerText = stage;
  document.getElementById('cvPct').innerText = (pct == null) ? '' : pct + '%';
  document.getElementById('cvBar').classList.toggle('indet', !!indet);
  if (pct != null) document.getElementById('cvFill').style.width = pct + '%';
}
function finishRun(){
  document.getElementById('cvProgress').classList.remove('show');
  startBtn.disabled = !fileInput.files.length;
}

function renderCarved(d){
  const n = d.count || 0;
  let html;
  if (n) {
    html = '<div class="cv-banner"><span>Carved ' + n + ' new file' + (n === 1 ? '' : 's') + ' into recovery/photos/</span>' +
      '<a class="btn btn-primary btn-sm" href="/viewer?category=recovery/photos">Open Recovery Viewer →</a></div>';
  } else if (d.duplicates) {
    html = '<div class="cv-banner info">Every file found (' + d.duplicates + ') is already in your vault — nothing new to save.</div>';
  } else {
    html = '<div class="cv-banner info">No complete JPEG or PNG files were found in this image. Data may be overwritten, encrypted, or stored in a different format.</div>';
  }
  const jpg = (d.carved || []).filter(c => c.type === 'jpg').length;
  const png = (d.carved || []).filter(c => c.type === 'png').length;
  html += '<div class="cv-sum">' +
    '<div class="cv-k"><div class="l">Scanned</div><div class="v">' + escHtml(d.scanned_mb) + ' MB</div></div>' +
    '<div class="cv-k"><div class="l">New files</div><div class="v">' + n + '</div></div>' +
    '<div class="cv-k"><div class="l">JPEG · PNG</div><div class="v">' + jpg + ' · ' + png + '</div></div>' +
    '<div class="cv-k"><div class="l">Duplicates</div><div class="v">' + (d.duplicates || 0) + '</div></div></div>';
  if (d.limit_reached) html += '<div class="cv-banner info">Stopped at the 250-file limit — run the scan again to continue with a smaller dump.</div>';
  if (n) {
    html += '<div class="cv-grid">' + d.carved.map(function(c){
      const thumb = '/api/exif/thumb/recovery/photos/' + encodeURIComponent(c.name);
      return '<div class="cv-item"><a class="th" href="' + escHtml(c.url) + '" target="_blank" rel="noopener"><img loading="lazy" alt="" src="' + escHtml(thumb) + '"></a>' +
        '<div class="m"><b title="' + escHtml(c.name) + '">' + escHtml(c.name) + '</b>' +
        '<span>' + c.type.toUpperCase() + ' · ' + c.size_kb + ' KB · @0x' + c.offset.toString(16) + '</span>' +
        '<span class="mono" title="' + escHtml(c.sha256) + '">' + escHtml((c.sha256 || '').slice(0, 14)) + '…</span></div></div>';
    }).join('') + '</div>';
  }
  showResult(html);
}

function runCarve(e){
  e.preventDefault();
  const f = fileInput.files[0];
  if (!f) { showToast('Choose a raw image first.'); return; }
  if (f.size > MAX_MB * 1048576) {
    showResult('<div class="cv-banner err">File is ' + fmtMb(f.size) + ' — the limit is ' + MAX_MB + ' MB per scan. Split the dump (e.g. with dd) and scan the parts.</div>');
    return;
  }
  startBtn.disabled = true;
  document.getElementById('carveOut').classList.remove('show');
  setProgress('Uploading ' + f.name + '…', 0, false);
  const xhr = new XMLHttpRequest();
  xhr.open('POST', '/api/carve');
  xhr.upload.onprogress = function(ev){
    if (ev.lengthComputable) setProgress('Uploading ' + f.name + '…', Math.min(99, Math.round(ev.loaded / ev.total * 100)), false);
  };
  xhr.upload.onload = function(){ setProgress('Scanning for JPEG / PNG signatures…', null, true); };
  xhr.onerror = function(){ finishRun(); showResult('<div class="cv-banner err">Upload failed — check your connection and try again.</div>'); };
  xhr.onload = function(){
    finishRun();
    let d = null;
    try { d = JSON.parse(xhr.responseText); } catch (err) {}
    if (!d || !d.ok) {
      showResult('<div class="cv-banner err">' + escHtml((d && d.error) || ('Carving failed (HTTP ' + xhr.status + ')')) + '</div>');
      return;
    }
    renderCarved(d);
  };
  const fd = new FormData();
  fd.append('file', f);
  xhr.send(fd);
}
</script>
</body>
</html>"""

FORENSICS_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
""" + _UI_HEAD + """
<title>Forensics &amp; Multi-Device · PixelVault</title>
<style>
""" + _UI_CSS + """
.fx-tabs{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
.fx-tab{padding:8px 14px;border-radius:var(--radius-md);border:1px solid var(--border);background:var(--surface);color:var(--text-secondary);font-size:.82rem;font-weight:600;cursor:pointer}
.fx-tab.active{background:var(--text);color:var(--surface);border-color:var(--text)}
.fx-panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-lg);padding:20px;box-shadow:var(--shadow-sm);margin-bottom:16px}
.fx-kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:12px 0}
.fx-kpi{background:var(--bg-subtle);border:1px solid var(--border);border-radius:var(--radius-md);padding:12px 14px}
.fx-kpi .k{font-size:.7rem;text-transform:uppercase;letter-spacing:.04em;color:var(--text-muted);font-weight:600}
.fx-kpi .v{font-size:1.25rem;font-weight:700;color:var(--text);margin-top:2px}
.fx-kpi.good .v{color:#059669}.fx-kpi.bad .v{color:#dc2626}.fx-kpi.warn .v{color:#d97706}
.fx-tbl{width:100%;border-collapse:collapse;font-size:.8rem;margin-top:10px}
.fx-tbl th{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);font-size:.7rem;text-transform:uppercase;color:var(--text-muted)}
.fx-tbl td{padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top}
.badge-ok{background:rgba(5,150,105,.12);color:#059669;padding:2px 8px;border-radius:999px;font-weight:700;font-size:.72rem}
.badge-bad{background:rgba(220,38,38,.12);color:#dc2626;padding:2px 8px;border-radius:999px;font-weight:700;font-size:.72rem}
.badge-warn{background:rgba(217,119,6,.14);color:#b45309;padding:2px 8px;border-radius:999px;font-weight:700;font-size:.72rem}
.fx-row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.fx-inp{height:36px;border:1px solid var(--border);border-radius:var(--radius-md);padding:0 10px;background:var(--bg-subtle);color:var(--text);font-size:.82rem}
@media(max-width:900px){.fx-kpis{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
</head>
<body>
<div id="sbBackdrop" class="sb-backdrop" onclick="toggleAppSidebar()"></div>
<div class="app-shell">
""" + _APP_SIDEBAR + """
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()" aria-label="Toggle menu">
          <svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg>
        </button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>Forensics &amp; Multi-Device</strong></div>
      </div>
      <div class="topbar-right">
        """ + _THEME_BTN_HTML + """
        <a class="btn btn-primary" href="/report/pdf">Export PDF Report</a>
      </div>
    </header>
    <main class="app-content">
      <div class="page-head">
        <div>
          <h1>Forensics, Incremental &amp; Multi-Device Suite</h1>
          <p>Smart incremental backups with versioning &amp; resume checkpoints, live SHA-256 tamper detection, automated forensic reports, and multi-device comparison &amp; deduplication.</p>
        </div>
      </div>

      <div class="fx-tabs">
        <button type="button" class="fx-tab active" onclick="fxTab('inc', this)">Incremental &amp; Versions</button>
        <button type="button" class="fx-tab" onclick="fxTab('int', this)">Evidence Integrity</button>
        <button type="button" class="fx-tab" onclick="fxTab('rep', this)">Forensic Report</button>
        <button type="button" class="fx-tab" onclick="fxTab('dev', this)">Multi-Device Manager</button>
      </div>

      <!-- TAB 1: INCREMENTAL -->
      <section id="pane-inc" class="fx-panel">
        <div style="font-weight:700;font-size:.95rem">Incremental Backup State &amp; Resume Checkpoint</div>
        <div id="incSummary" class="fx-kpis"></div>
        <div style="font-weight:700;font-size:.9rem;margin-top:16px">File Version History</div>
        <div id="incVersions" style="font-size:.82rem;color:var(--text-muted);margin-top:6px">Loading…</div>
      </section>

      <!-- TAB 2: INTEGRITY -->
      <section id="pane-int" class="fx-panel" style="display:none">
        <div class="fx-row" style="justify-content:space-between">
          <div>
            <div style="font-weight:700;font-size:.95rem">SHA-256 Evidence Integrity &amp; Tamper Detection</div>
            <div style="font-size:.78rem;color:var(--text-muted)">Re-hashes every file on disk against the recorded manifest to detect tampering, missing files, or untracked additions.</div>
          </div>
          <div class="fx-row">
            <a class="btn btn-secondary btn-sm" href="/api/integrity/manifest?format=json" target="_blank">Manifest JSON</a>
            <a class="btn btn-secondary btn-sm" href="/api/integrity/manifest?format=csv">Manifest CSV</a>
            <button type="button" class="btn btn-primary btn-sm" onclick="runVerify()">Run Tamper Check</button>
          </div>
        </div>
        <div id="intKpis" class="fx-kpis"></div>
        <div id="intTable" style="overflow-x:auto"></div>
      </section>

      <!-- TAB 3: REPORT -->
      <section id="pane-rep" class="fx-panel" style="display:none">
        <div class="fx-row" style="justify-content:space-between">
          <div>
            <div style="font-weight:700;font-size:.95rem">Automated Forensic Report Preview</div>
            <div style="font-size:.78rem;color:var(--text-muted)">Device identification, Android build, acquisition window, hash verification, and failed/skipped items.</div>
          </div>
          <a class="btn btn-primary btn-sm" href="/report/pdf">Download PDF Report</a>
        </div>
        <div id="repBody" style="margin-top:12px">Loading…</div>
      </section>

      <!-- TAB 4: MULTI-DEVICE -->
      <section id="pane-dev" class="fx-panel" style="display:none">
        <div style="font-weight:700;font-size:.95rem">Registered Device Profiles</div>
        <form class="fx-row" style="margin-top:10px" onsubmit="addDevice(event)">
          <input id="dId" class="fx-inp" placeholder="Device ID (e.g. pixel7pro)" required>
          <input id="dLabel" class="fx-inp" placeholder="Label (e.g. Personal Pixel 7)">
          <input id="dModel" class="fx-inp" placeholder="Model">
          <input id="dVer" class="fx-inp" placeholder="Android Ver" style="width:110px">
          <button type="submit" class="btn btn-primary btn-sm">Add Profile</button>
        </form>
        <div id="devTable" style="overflow-x:auto"></div>

        <hr style="border:none;border-top:1px solid var(--border);margin:18px 0">
        <div class="fx-row">
          <strong style="font-size:.88rem">Compare Two Backups:</strong>
          <select id="cmpA" class="fx-inp"></select>
          <span>vs</span>
          <select id="cmpB" class="fx-inp"></select>
          <button type="button" class="btn btn-secondary btn-sm" onclick="runCompare()">Compare</button>
          <button type="button" class="btn btn-secondary btn-sm" onclick="runDupes()">Find Cross-Device Duplicates</button>
        </div>
        <div id="cmpOut" style="margin-top:12px"></div>
      </section>
    </main>
  </div>
</div>
<script>
""" + _UI_SCRIPT + """
function fxTab(id, btn){
  document.querySelectorAll('.fx-tab').forEach(b => b.classList.toggle('active', b === btn));
  ['inc','int','rep','dev'].forEach(k => document.getElementById('pane-' + k).style.display = (k === id) ? 'block' : 'none');
  if(id === 'inc') loadInc();
  if(id === 'rep') loadRep();
  if(id === 'dev') loadDevs();
}

async function loadInc(){
  const [cpRes, vRes] = await Promise.all([fetch('/api/backup/checkpoint'), fetch('/api/backup/versions')]);
  const cp = await cpRes.json(); const vj = await vRes.json();
  const c = cp.checkpoint || {};
  document.getElementById('incSummary').innerHTML =
    '<div class="fx-kpi"><div class="k">Tracked Files</div><div class="v">' + (cp.tracked_files||0) + '</div></div>' +
    '<div class="fx-kpi"><div class="k">Checkpoint Status</div><div class="v" style="font-size:1rem">' + (c.status||'idle') + '</div></div>' +
    '<div class="fx-kpi good"><div class="k">Completed Paths</div><div class="v">' + ((c.completed_paths||[]).length) + '</div></div>' +
    '<div class="fx-kpi warn"><div class="k">Pending (Resume)</div><div class="v">' + ((c.pending_paths||[]).length) + '</div></div>';
  const rows = vj.versions || [];
  if(!rows.length){ document.getElementById('incVersions').innerHTML = 'No modified files with multiple versions yet.'; return; }
  document.getElementById('incVersions').innerHTML = '<table class="fx-tbl"><thead><tr><th>Original Path</th><th>Current Version</th><th>Previous Copies</th><th>Updated</th></tr></thead><tbody>' +
    rows.map(r => '<tr><td class="mono">' + r.orig_path + '</td><td>v' + r.current_version + '</td><td>' + r.previous_versions.length + ' archived</td><td>' + (r.updated_at||'-') + '</td></tr>').join('') + '</tbody></table>';
}

async function runVerify(){
  document.getElementById('intTable').innerHTML = '<p style="font-size:.82rem;color:var(--text-muted)">Re-hashing files on disk…</p>';
  const res = await fetch('/api/integrity/verify', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
  const j = await res.json();
  const s = j.summary || {};
  document.getElementById('intKpis').innerHTML =
    '<div class="fx-kpi good"><div class="k">Intact</div><div class="v">' + (s.intact||0) + '</div></div>' +
    '<div class="fx-kpi bad"><div class="k">Tampered</div><div class="v">' + (s.tampered||0) + '</div></div>' +
    '<div class="fx-kpi bad"><div class="k">Missing</div><div class="v">' + (s.missing||0) + '</div></div>' +
    '<div class="fx-kpi warn"><div class="k">Untracked</div><div class="v">' + (s.untracked||0) + '</div></div>';
  const items = j.results || [];
  if(!items.length){ document.getElementById('intTable').innerHTML = '<p style="font-size:.82rem;color:var(--text-muted)">No files in vault yet.</p>'; return; }
  document.getElementById('intTable').innerHTML = '<table class="fx-tbl"><thead><tr><th>Status</th><th>Path</th><th>Size</th><th>SHA-256</th></tr></thead><tbody>' +
    items.slice(0, 200).map(r => {
      const cls = r.status === 'INTACT' ? 'badge-ok' : (r.status === 'UNTRACKED' ? 'badge-warn' : 'badge-bad');
      return '<tr><td><span class="' + cls + '">' + r.status + '</span></td><td class="mono">' + r.path + '</td><td>' + Math.round((r.size_bytes||0)/1024) + ' KB</td><td class="mono" style="font-size:.72rem">' + (r.actual_sha256||r.expected_sha256||'-').slice(0,24) + '…</td></tr>';
    }).join('') + '</tbody></table>';
}

async function loadRep(){
  const res = await fetch('/api/forensic-report/data');
  const j = await res.json();
  const r = j.report || {}; const d = r.device || {}; const w = r.acquisition_window || {}; const it = r.integrity || {};
  document.getElementById('repBody').innerHTML =
    '<table class="fx-tbl"><tbody>' +
    '<tr><th style="width:200px">Device</th><td>' + (d.manufacturer||'') + ' ' + (d.model||'Unknown') + ' (Serial: ' + (d.serial||'N/A') + ')</td></tr>' +
    '<tr><th>Android / Build</th><td>Android ' + (d.android_version||'N/A') + ' · API ' + (d.api_level||'N/A') + ' · Build ' + (d.build_id||'N/A') + ' · Patch ' + (d.security_patch||'N/A') + '</td></tr>' +
    '<tr><th>Acquisition Window</th><td>' + (w.start||'N/A') + ' → ' + (w.end||'N/A') + '</td></tr>' +
    '<tr><th>Totals</th><td>' + ((r.totals||{}).files||0) + ' files · ' + ((r.totals||{}).size_mb||0) + ' MB · ' + (r.versions_tracked||0) + ' versioned paths</td></tr>' +
    '<tr><th>Hash Verification</th><td>Intact: ' + (it.intact||0) + ' · Tampered: ' + (it.tampered||0) + ' · Missing: ' + (it.missing||0) + ' · Untracked: ' + (it.untracked||0) + '</td></tr>' +
    '<tr><th>Failed / Skipped</th><td>Failed: ' + ((r.failed_items||[]).length) + ' · Skipped: ' + ((r.skipped_items||[]).length) + '</td></tr>' +
    '</tbody></table>';
}

async function loadDevs(){
  const res = await fetch('/api/devices');
  const j = await res.json();
  const devs = j.devices || [];
  document.getElementById('devTable').innerHTML = '<table class="fx-tbl"><thead><tr><th>Device ID</th><th>Label</th><th>Model</th><th>Android</th><th>Files</th><th>Size</th></tr></thead><tbody>' +
    devs.map(d => '<tr><td class="mono">' + d.device_id + '</td><td>' + d.label + '</td><td>' + (d.model||'-') + '</td><td>' + (d.android_version||'-') + '</td><td>' + d.file_count + '</td><td>' + d.size_mb + ' MB</td></tr>').join('') + '</tbody></table>';
  const opts = devs.map(d => '<option value="' + d.device_id + '">' + d.label + ' (' + d.device_id + ')</option>').join('');
  document.getElementById('cmpA').innerHTML = opts;
  document.getElementById('cmpB').innerHTML = opts;
  if(devs.length > 1) document.getElementById('cmpB').selectedIndex = 1;
}

async function addDevice(e){
  e.preventDefault();
  const res = await fetch('/api/devices', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({
    device_id: document.getElementById('dId').value,
    label: document.getElementById('dLabel').value,
    model: document.getElementById('dModel').value,
    android_version: document.getElementById('dVer').value,
  })});
  const j = await res.json();
  if(!j.ok){ alert(j.error || 'Failed'); return; }
  e.target.reset();
  loadDevs();
}

async function runCompare(){
  const a = document.getElementById('cmpA').value;
  const b = document.getElementById('cmpB').value;
  const res = await fetch('/api/devices/compare?a=' + encodeURIComponent(a) + '&b=' + encodeURIComponent(b));
  const j = await res.json();
  const t = j.totals || {};
  document.getElementById('cmpOut').innerHTML =
    '<div class="fx-kpis">' +
    '<div class="fx-kpi"><div class="k">' + a + ' Files</div><div class="v">' + t.a_files + '</div></div>' +
    '<div class="fx-kpi"><div class="k">' + b + ' Files</div><div class="v">' + t.b_files + '</div></div>' +
    '<div class="fx-kpi good"><div class="k">Shared</div><div class="v">' + t.shared + '</div></div>' +
    '<div class="fx-kpi warn"><div class="k">Only A / Only B</div><div class="v">' + t.only_in_a + ' / ' + t.only_in_b + '</div></div>' +
    '</div>';
}

async function runDupes(){
  const res = await fetch('/api/devices/duplicates');
  const j = await res.json();
  if(!j.duplicate_groups){ document.getElementById('cmpOut').innerHTML = '<p style="font-size:.82rem;color:var(--text-muted)">No duplicate files found across devices.</p>'; return; }
  document.getElementById('cmpOut').innerHTML =
    '<p style="font-size:.82rem"><strong>' + j.duplicate_groups + '</strong> duplicate group(s), <strong>' + j.total_redundant_copies + '</strong> redundant copies (~' + j.wasted_mb + ' MB wasted).</p>' +
    '<table class="fx-tbl"><thead><tr><th>SHA-256</th><th>Size</th><th>Copies</th><th>Locations</th></tr></thead><tbody>' +
    j.groups.slice(0, 50).map(g => '<tr><td class="mono">' + g.sha256.slice(0,16) + '…</td><td>' + g.size_kb + ' KB</td><td>' + g.copies + '</td><td class="mono">' + g.locations.map(l => l.device_id + ':' + l.path).join('<br>') + '</td></tr>').join('') +
    '</tbody></table>';
}

loadInc();
</script>
</body>
</html>"""

RESTORE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
""" + _UI_HEAD + """
<title>Restore Vault · PixelVault</title>
<style>
""" + _UI_CSS + """
.rs-stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:18px}
.rs-layout{display:grid;grid-template-columns:minmax(0,1fr) 370px;gap:18px;align-items:start;margin-bottom:22px}
.rs-sticky{position:sticky;top:76px;display:flex;flex-direction:column;gap:14px}
.rs-panel{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-lg);padding:20px;box-shadow:var(--shadow-sm);
}
.rs-panel-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:12px}
.rs-panel-title{display:flex;align-items:center;gap:8px;font-size:.9rem;font-weight:600;color:var(--text)}
.rs-cat-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(215px,1fr));gap:8px}
.rs-grp-title{font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--text-muted);margin:14px 0 6px;padding-bottom:4px;border-bottom:1px solid var(--border)}
.rs-opt{
  display:flex;align-items:flex-start;gap:9px;padding:10px 11px;
  border:1px solid var(--border);border-radius:var(--radius-md);
  background:var(--bg-subtle);cursor:pointer;transition:border-color .14s,background-color .14s;
}
.rs-opt:hover{border-color:var(--border-strong);background:var(--surface)}
.rs-opt:has(input:checked){border-color:var(--text);background:var(--surface);box-shadow:0 0 0 1px var(--text) inset}
.rs-opt input{margin-top:2px;width:15px;height:15px;accent-color:var(--text);flex-shrink:0;cursor:pointer}
.rs-opt .rt{font-size:.8rem;font-weight:600;color:var(--text);display:flex;align-items:center;justify-content:space-between;gap:6px}
.rs-opt .rc{font-family:var(--font-mono);font-size:.66rem;padding:1px 6px;border-radius:999px;background:var(--bg-muted);border:1px solid var(--border);color:var(--text-secondary)}
.rs-opt .rc.has{color:#059669;border-color:rgba(5,150,105,.35);background:rgba(5,150,105,.08)}
.rs-opt .rd{font-size:.7rem;color:var(--text-muted);margin-top:2px;line-height:1.3}
.rs-dev{
  display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
  padding:10px 12px;border:1px solid var(--border);border-radius:var(--radius-sm);
  background:var(--bg-subtle);font-size:.8rem;margin-bottom:12px;
}
.rs-badge{font-family:var(--font-mono);font-size:.68rem;font-weight:600;padding:2px 8px;border-radius:999px;border:1px solid var(--border);background:var(--bg-muted);color:var(--text-secondary);text-transform:uppercase}
.rs-badge.running,.rs-badge.ok{color:#059669;border-color:rgba(5,150,105,.35);background:rgba(5,150,105,.08)}
.rs-badge.done{color:#2563eb;border-color:rgba(37,99,235,.35);background:rgba(37,99,235,.08)}
.rs-badge.error{color:#dc2626;border-color:rgba(220,38,38,.35);background:rgba(220,38,38,.08)}
.rs-kpis{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:10px 0}
.rs-kpi{border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--bg-subtle);padding:9px 10px}
.rs-kpi .lbl{font-size:.66rem;text-transform:uppercase;letter-spacing:.04em;color:var(--text-muted);font-weight:600}
.rs-kpi .val{font-size:1.25rem;font-weight:700;margin-top:2px;font-variant-numeric:tabular-nums}
.rs-term{background:#09090b;color:#d4d4d8;border:1px solid #27272a;border-radius:var(--radius-md);overflow:hidden}
.rs-term-head{padding:7px 11px;background:#111113;border-bottom:1px solid #27272a;font-family:var(--font-mono);font-size:.69rem;color:#a1a1aa;display:flex;justify-content:space-between}
.rs-term-body{padding:11px;font-family:var(--font-mono);font-size:.71rem;line-height:1.55;height:240px;overflow-y:auto;white-space:pre-wrap;word-break:break-word}
.ln-ok{color:#4ade80}.ln-err{color:#f87171}.ln-warn{color:#fbbf24}.ln-skip{color:#94a3b8}.ln-head{color:#60a5fa;font-weight:600}.ln-dim{color:#71717a}

.rs-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}
.rs-card{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-lg);padding:20px;box-shadow:var(--shadow-sm);
  display:flex;flex-direction:column;gap:12px;
}
.rs-head{display:flex;align-items:center;gap:10px}
.rs-icon{
  width:38px;height:38px;border-radius:var(--radius-sm);
  border:1px solid var(--border);background:var(--bg-subtle);
  display:flex;align-items:center;justify-content:center;color:var(--text);flex-shrink:0;
}
.rs-title{font-size:.94rem;font-weight:600;color:var(--text)}
.rs-sub{font-size:.75rem;color:var(--text-muted)}
.rs-desc{font-size:.8rem;color:var(--text-secondary);line-height:1.5}
.rs-list{border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--bg-subtle);max-height:160px;overflow-y:auto}
.rs-item{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 10px;border-bottom:1px solid var(--border);font-size:.75rem}
.rs-item:last-child{border-bottom:none}
.rs-item span{font-family:var(--font-mono);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:var(--text-secondary)}
.rs-item a{font-weight:600;color:var(--text);text-decoration:none;flex-shrink:0}
.rs-item a:hover{text-decoration:underline}
.rs-steps{margin-top:4px;padding-top:10px;border-top:1px solid var(--border);font-size:.74rem;color:var(--text-muted);line-height:1.6}
.rs-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:auto}
@media(max-width:1080px){.rs-layout{grid-template-columns:1fr}.rs-sticky{position:static}.rs-grid{grid-template-columns:1fr}}
@media(max-width:760px){.rs-stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
</head>
<body>
<div id="sbBackdrop" class="sb-backdrop" onclick="toggleAppSidebar()"></div>
<div class="app-shell">
""" + _APP_SIDEBAR + """
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()" aria-label="Toggle menu">
          <svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg>
        </button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>Restore Vault</strong></div>
      </div>
      <div class="topbar-right">
        """ + _THEME_BTN_HTML + """
        <button type="button" class="btn btn-secondary" onclick="scanRestoreDevices()">Scan USB</button>
        <a class="btn btn-primary" href="/download/zip">Export Full ZIP</a>
      </div>
    </header>
    <main class="app-content">
      <div class="page-head">
        <div>
          <h1>ADB Wired Restore &amp; Manual Recovery</h1>
          <p>Push backed-up photos, videos, documents, WhatsApp media, recovered files, contacts (.vcf), APKs &amp; data straight back to your Android phone via USB ADB.</p>
        </div>
      </div>

      <section class="rs-stats">
        <div class="stat"><div class="stat-lbl">Contact Cards (.vcf)</div><div class="stat-val tabular">{{ vcf_files|length }}</div></div>
        <div class="stat"><div class="stat-lbl">APK Packages</div><div class="stat-val tabular">{{ apk_files|length }}</div></div>
        <div class="stat"><div class="stat-lbl">Recovered Photos</div><div class="stat-val tabular">{{ groups.get('recovery/photos', {}).get('count', 0) }}</div></div>
        <div class="stat"><div class="stat-lbl">Total Artifacts</div><div class="stat-val tabular">{{ grand_count }}</div></div>
      </section>

      <div class="rs-layout">
        <section class="rs-panel">
          <div class="rs-panel-head">
            <div class="rs-panel-title">
              <svg class="icon" viewBox="0 0 24 24"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/></svg>
              <span>Select Backed-Up Categories to Restore via ADB</span>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap">
              <button type="button" class="btn btn-secondary btn-sm" onclick="rsPreset('available')">All With Data</button>
              <button type="button" class="btn btn-secondary btn-sm" onclick="rsPreset('media')">Media &amp; Files</button>
              <button type="button" class="btn btn-secondary btn-sm" onclick="rsPreset('apps')">Contacts + APKs</button>
              <button type="button" class="btn btn-ghost btn-sm" onclick="rsPreset('none')">Clear</button>
            </div>
          </div>

          <div class="rs-dev" id="rsDevBox">
            <span id="rsDevText" style="color:var(--text-secondary)">Scanning for connected USB Android device…</span>
            <span id="rsDevBadge" class="rs-badge">Checking</span>
          </div>

          {% for grp, items in restore_groups.items() %}
            <div class="rs-grp-title">{{ grp }}</div>
            <div class="rs-cat-grid">
              {% for c in items %}
                {% set cnt = restore_counts.get(c.id, 0) %}
                <label class="rs-opt">
                  <input type="checkbox" class="rs-cat" value="{{ c.id }}" data-group="{{ c.group }}" data-count="{{ cnt }}" {{ 'checked' if cnt > 0 else '' }}>
                  <div style="flex:1;min-width:0">
                    <div class="rt"><span>{{ c.label }}</span><span class="rc {{ 'has' if cnt > 0 else '' }}">{{ cnt }}</span></div>
                    <div class="rd">{{ c.desc }}</div>
                  </div>
                </label>
              {% endfor %}
            </div>
          {% endfor %}
        </section>

        <aside class="rs-sticky">
          <section class="rs-panel">
            <div class="rs-panel-head" style="margin-bottom:6px">
              <div class="rs-panel-title">
                <span class="pulse-dot" id="rsDot" style="display:none"></span>
                <span id="rsPhase">Ready to Restore</span>
              </div>
              <span id="rsStatusBadge" class="rs-badge">idle</span>
            </div>
            <div class="rs-kpis">
              <div class="rs-kpi"><div class="lbl">Restored</div><div id="rsOk" class="val" style="color:#059669">0</div></div>
              <div class="rs-kpi"><div class="lbl">Skipped</div><div id="rsSkip" class="val">0</div></div>
              <div class="rs-kpi"><div class="lbl">Failed</div><div id="rsFail" class="val" style="color:#dc2626">0</div></div>
            </div>
            <div id="rsCur" class="mono" style="font-size:.71rem;color:var(--text-muted);margin-bottom:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">Waiting for command…</div>
            <div style="display:flex;gap:8px">
              <button type="button" id="rsStartBtn" class="btn btn-primary" onclick="startAdbRestore()" style="flex:1;height:38px">Start ADB Restore</button>
              <button type="button" id="rsStopBtn" class="btn btn-secondary" onclick="stopAdbRestore()" style="display:none;height:38px">Stop</button>
            </div>
          </section>

          <section class="rs-term">
            <div class="rs-term-head"><span>adb restore log</span><span id="rsLogCnt">0 lines</span></div>
            <div id="rsLog" class="rs-term-body"><span class="ln-dim">Connect phone via USB (USB Debugging ON), select categories with backups, and click Start ADB Restore.</span></div>
          </section>
        </aside>
      </div>

      <h2 style="font-size:.95rem;font-weight:600;margin-bottom:12px;color:var(--text)">Manual Downloads &amp; Offline Restore</h2>
      <div class="rs-grid">
        <section class="rs-card">
          <div class="rs-head">
            <div class="rs-icon">
              <svg class="icon" viewBox="0 0 24 24"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
            </div>
            <div><div class="rs-title">Contacts (.vcf)</div><div class="rs-sub">Cleaned &amp; deduplicated vCards</div></div>
          </div>
          {% if vcf_files %}
          <div class="rs-list">
            {% for vf in vcf_files[:6] %}
            <div class="rs-item"><span title="{{ vf }}">{{ vf }}</span><a href="/download/contacts/{{ vf }}" download>Download</a></div>
            {% endfor %}
          </div>
          <div class="rs-actions"><a class="btn btn-primary" href="/download/contacts/{{ vcf_files[0] }}" download style="flex:1">Download Latest .vcf</a></div>
          {% else %}
          <div class="rs-list"><div class="rs-item"><span>No .vcf cards backed up yet.</span></div></div>
          {% endif %}
          <div class="rs-steps">Android: <strong>Contacts → Settings → Import → .vcf file</strong>.</div>
        </section>

        <section class="rs-card">
          <div class="rs-head">
            <div class="rs-icon">
              <svg class="icon" viewBox="0 0 24 24"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>
            </div>
            <div><div class="rs-title">APK Packages</div><div class="rs-sub">{{ apk_files|length }} third-party app(s) archived</div></div>
          </div>
          {% if apk_files %}
          <div class="rs-list">
            {% for af in apk_files[:8] %}
            <div class="rs-item"><span title="{{ af }}">{{ af }}</span><a href="/download/apks/{{ af }}" download>APK</a></div>
            {% endfor %}
          </div>
          <div class="rs-actions"><a class="btn btn-primary" href="/download/zip?category=apks" style="flex:1">Download All APKs (ZIP)</a></div>
          {% else %}
          <div class="rs-list"><div class="rs-item"><span>No APK packages backed up yet.</span></div></div>
          {% endif %}
          <div class="rs-steps">Via ADB: <code>adb install app.apk</code></div>
        </section>

        <section class="rs-card">
          <div class="rs-head">
            <div class="rs-icon">
              <svg class="icon" viewBox="0 0 24 24"><rect width="18" height="18" x="3" y="3" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg>
            </div>
            <div><div class="rs-title">Media, Recovery &amp; Vault</div><div class="rs-sub">Full archive &amp; forensic reports</div></div>
          </div>
          <div class="rs-list">
            <div class="rs-item"><span>camera_dcim ({{ groups.get('camera_dcim', {}).get('count', 0) }})</span><a href="/download/zip?category=camera_dcim">ZIP</a></div>
            <div class="rs-item"><span>whatsapp ({{ groups.get('whatsapp', {}).get('count', 0) }})</span><a href="/download/zip?category=whatsapp">ZIP</a></div>
            <div class="rs-item"><span>recovery/photos ({{ groups.get('recovery/photos', {}).get('count', 0) }})</span><a href="/download/zip?category=recovery/photos">ZIP</a></div>
            <div class="rs-item"><span>sms &amp; call_logs</span><a href="/analytics">Analytics</a></div>
          </div>
          <div class="rs-actions">
            <a class="btn btn-primary" href="/download/zip" style="flex:1">Full Vault ZIP</a>
            <a class="btn btn-secondary" href="/report/pdf">PDF Report</a>
          </div>
          <div class="rs-steps">For encrypted exports, use <strong>Encrypted ZIP</strong> on Overview.</div>
        </section>
      </div>
    </main>
  </div>
</div>

<div id="pvToast" class="toast"></div>

<script>
""" + _UI_SCRIPT + """
let RS_SERIAL = '';

function escHtml(s){
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function rsPreset(mode){
  document.querySelectorAll('.rs-cat').forEach(function(cb){
    const g = cb.dataset.group;
    const cnt = parseInt(cb.dataset.count || '0', 10);
    if (mode === 'available') cb.checked = (cnt > 0);
    else if (mode === 'none') cb.checked = false;
    else if (mode === 'media') cb.checked = (cnt > 0 && (g === 'Media' || g === 'Messaging' || g === 'Files' || g === 'Recovery'));
    else if (mode === 'apps') cb.checked = (cnt > 0 && (cb.value === 'CONTACTS' || cb.value === 'APKS'));
  });
}

async function scanRestoreDevices(){
  const txt = document.getElementById('rsDevText');
  const b = document.getElementById('rsDevBadge');
  try {
    const res = await fetch('/api/adb/devices');
    const d = await res.json();
    if (!d.adb_installed) {
      txt.innerText = 'ADB not installed on server.';
      b.className = 'rs-badge error'; b.innerText = 'Missing';
      return;
    }
    const devs = d.devices || [];
    if (!devs.length) {
      RS_SERIAL = '';
      txt.innerText = 'No USB device detected. Plug in phone with USB Debugging ON.';
      b.className = 'rs-badge'; b.innerText = 'Offline';
      return;
    }
    const auth = devs.find(x => x.state === 'device') || devs[0];
    RS_SERIAL = auth.serial;
    txt.innerHTML = '<strong>' + escHtml(auth.model || auth.device || 'Android Device') + '</strong> <span class="mono" style="font-size:.72rem;color:var(--text-muted)">(' + escHtml(auth.serial) + ')</span>';
    b.className = 'rs-badge ' + (auth.state === 'device' ? 'ok' : 'error');
    b.innerText = auth.state === 'device' ? 'Authorized' : auth.state;
  } catch (e) {
    txt.innerText = 'Error scanning USB: ' + e;
  }
}

function fmtRsLog(lines){
  return lines.map(function(ln){
    const s = escHtml(ln);
    if (ln.includes('[OK]')) return '<div class="ln-ok">' + s + '</div>';
    if (ln.includes('[ERR]')) return '<div class="ln-err">' + s + '</div>';
    if (ln.includes('[WARN]')) return '<div class="ln-warn">' + s + '</div>';
    if (ln.includes('[SKIP]')) return '<div class="ln-skip">' + s + '</div>';
    if (ln.includes('═══')) return '<div class="ln-head">' + s + '</div>';
    return '<div>' + s + '</div>';
  }).join('');
}

async function startAdbRestore(){
  const cats = Array.from(document.querySelectorAll('.rs-cat:checked')).map(cb => cb.value);
  if (!cats.length) { showToast('Select at least one category to restore.'); return; }
  const res = await fetch('/api/adb/restore/start', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({serial: RS_SERIAL, categories: cats}),
  });
  const d = await res.json();
  showToast(d.message || (d.ok ? 'Restore started' : 'Failed to start'));
  pollRestoreStatus();
}

async function stopAdbRestore(){
  const res = await fetch('/api/adb/restore/stop', {method: 'POST'});
  const d = await res.json();
  showToast(d.message || 'Stopping…');
  pollRestoreStatus();
}

async function pollRestoreStatus(){
  try {
    const res = await fetch('/api/adb/restore/status');
    const s = await res.json();
    document.getElementById('rsDot').style.display = s.active ? '' : 'none';
    document.getElementById('rsStartBtn').disabled = !!s.active;
    document.getElementById('rsStopBtn').style.display = s.active ? '' : 'none';
    const b = document.getElementById('rsStatusBadge');
    b.className = 'rs-badge ' + (s.status || 'idle');
    b.innerText = s.status || 'idle';
    document.getElementById('rsPhase').innerText = s.active ? (s.phase || 'Restoring…') : (s.status === 'idle' ? 'Ready to Restore' : (s.phase || s.status));
    document.getElementById('rsCur').innerText = s.current_file || (s.active ? 'Pushing files to device…' : 'Waiting for command…');
    document.getElementById('rsOk').innerText = s.restored || 0;
    document.getElementById('rsSkip').innerText = s.skipped || 0;
    document.getElementById('rsFail').innerText = s.failed || 0;
    if (s.logs && s.logs.length) {
      const box = document.getElementById('rsLog');
      document.getElementById('rsLogCnt').innerText = s.logs.length + ' lines';
      box.innerHTML = fmtRsLog(s.logs);
      box.scrollTop = box.scrollHeight;
    }
  } catch (e) {}
}

scanRestoreDevices();
pollRestoreStatus();
setInterval(pollRestoreStatus, 2000);
</script>
</body>
</html>"""

ADB_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
""" + _UI_HEAD + """
<title>ADB USB Backup · PixelVault</title>
<style>
""" + _UI_CSS + """
.adb-layout{
  display:grid;
  grid-template-columns:minmax(0,1fr) 390px;
  gap:20px;
  align-items:start;
}
.adb-col{display:flex;flex-direction:column;gap:16px;min-width:0}
.adb-sticky{position:sticky;top:76px;display:flex;flex-direction:column;gap:16px}

/* Panel refinement */
.adb-panel{
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:var(--radius-lg);
  padding:20px;
  box-shadow:var(--shadow-sm);
}
.adb-panel-head{
  display:flex;align-items:center;justify-content:space-between;
  gap:12px;flex-wrap:wrap;margin-bottom:14px;
}
.adb-panel-title{
  display:flex;align-items:center;gap:8px;
  font-size:.9rem;font-weight:600;color:var(--text);letter-spacing:-0.01em;
}
.adb-panel-sub{font-size:.76rem;color:var(--text-muted)}

/* Connected devices */
.dev-empty{
  display:flex;gap:14px;align-items:flex-start;
  padding:16px;border:1px dashed var(--border-strong);
  border-radius:var(--radius-md);background:var(--bg-subtle);
}
.dev-empty-icon{
  width:38px;height:38px;border-radius:var(--radius-sm);
  border:1px solid var(--border);background:var(--surface);
  display:flex;align-items:center;justify-content:center;flex-shrink:0;
  color:var(--text-secondary);
}
.dev-empty h4{font-size:.86rem;font-weight:600;color:var(--text);margin-bottom:3px}
.dev-empty p{font-size:.78rem;color:var(--text-muted);line-height:1.5}
.dev-steps{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
.dev-step{
  font-size:.72rem;font-weight:500;color:var(--text-secondary);
  background:var(--surface);border:1px solid var(--border);
  border-radius:999px;padding:3px 9px;
}
.dev-list{display:flex;flex-direction:column;gap:8px}
.dev-card{
  display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
  padding:12px 14px;border:1px solid var(--border);border-radius:var(--radius-md);
  background:var(--bg-subtle);cursor:pointer;transition:border-color .15s,background-color .15s;
}
.dev-card:hover{border-color:var(--border-strong);background:var(--surface-hover)}
.dev-card.selected{border-color:var(--text);background:var(--surface)}
.dev-card-l{display:flex;align-items:center;gap:12px;min-width:0}
.dev-radio{width:16px;height:16px;accent-color:var(--text);cursor:pointer;flex-shrink:0}
.dev-icon{
  width:36px;height:36px;border-radius:var(--radius-sm);
  border:1px solid var(--border);background:var(--surface);
  display:flex;align-items:center;justify-content:center;color:var(--text);flex-shrink:0;
}
.dev-name{font-size:.86rem;font-weight:600;color:var(--text)}
.dev-serial{font-family:var(--font-mono);font-size:.72rem;color:var(--text-muted);margin-top:1px}
.dev-badge{
  display:inline-flex;align-items:center;gap:6px;
  padding:4px 10px;border-radius:999px;font-size:.72rem;font-weight:600;
  border:1px solid var(--border);background:var(--surface);color:var(--text-secondary);
}
.dev-badge.ok{color:#059669;border-color:rgba(5,150,105,.35);background:rgba(5,150,105,.08)}
.dev-badge.warn{color:#d97706;border-color:rgba(217,119,6,.35);background:rgba(217,119,6,.08)}
.dev-dot{width:6px;height:6px;border-radius:50%;background:currentColor}

/* Preset toolbar */
.preset-bar{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.sel-count{
  font-family:var(--font-mono);font-size:.72rem;font-weight:500;
  padding:3px 9px;border-radius:999px;
  border:1px solid var(--border);background:var(--bg-muted);color:var(--text-secondary);
}

/* Category groups */
.grp-block{margin-top:16px}
.grp-block:first-of-type{margin-top:6px}
.grp-head{
  display:flex;align-items:center;justify-content:space-between;
  padding-bottom:6px;margin-bottom:8px;border-bottom:1px solid var(--border);
}
.grp-title{
  font-size:.71rem;font-weight:600;text-transform:uppercase;
  letter-spacing:.06em;color:var(--text-muted);
}
.grp-toggle{
  background:none;border:none;font-size:.72rem;font-weight:500;
  color:var(--text-secondary);cursor:pointer;padding:2px 6px;border-radius:4px;
}
.grp-toggle:hover{color:var(--text);background:var(--bg-muted)}
.adb-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:8px}
.cat-opt{
  display:flex;align-items:flex-start;gap:10px;
  padding:11px 12px;border:1px solid var(--border);border-radius:var(--radius-md);
  background:var(--bg-subtle);cursor:pointer;
  transition:border-color .14s,background-color .14s,box-shadow .14s;
}
.cat-opt:hover{border-color:var(--border-strong);background:var(--surface)}
.cat-opt:has(input:checked){
  border-color:var(--text);
  background:var(--surface);
  box-shadow:0 0 0 1px var(--text) inset;
}
.cat-opt input{
  margin-top:2px;width:15px;height:15px;
  accent-color:var(--text);cursor:pointer;flex-shrink:0;
}
.cat-opt .ct{font-size:.82rem;font-weight:600;color:var(--text);line-height:1.25}
.cat-opt .cd{font-size:.72rem;color:var(--text-muted);margin-top:3px;line-height:1.35}

/* Right sticky console */
.run-head{
  display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px;
}
.run-status{
  display:inline-flex;align-items:center;gap:8px;
  font-size:.84rem;font-weight:600;color:var(--text);
}
.run-badge{
  font-family:var(--font-mono);font-size:.7rem;font-weight:600;
  text-transform:uppercase;letter-spacing:.05em;
  padding:3px 8px;border-radius:999px;
  border:1px solid var(--border);background:var(--bg-muted);color:var(--text-secondary);
}
.run-badge.running{color:#059669;border-color:rgba(5,150,105,.35);background:rgba(5,150,105,.08)}
.run-badge.done{color:#2563eb;border-color:rgba(37,99,235,.35);background:rgba(37,99,235,.08)}
.run-badge.error{color:#dc2626;border-color:rgba(220,38,38,.35);background:rgba(220,38,38,.08)}

.run-bar{
  height:4px;border-radius:999px;background:var(--bg-muted);
  overflow:hidden;margin-bottom:14px;
}
.run-bar-fill{height:100%;width:0%;background:var(--text);border-radius:999px;transition:width .25s ease}
.run-bar.indeterminate .run-bar-fill{
  width:40%;animation:adbSlide 1.3s ease-in-out infinite;
}
@keyframes adbSlide{0%{transform:translateX(-110%)}100%{transform:translateX(350%)}}

.kpi-grid{
  display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-bottom:12px;
}
.kpi{
  border:1px solid var(--border);border-radius:var(--radius-sm);
  background:var(--bg-subtle);padding:10px 12px;
}
.kpi-lbl{font-size:.69rem;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted);font-weight:600}
.kpi-val{font-size:1.35rem;font-weight:700;color:var(--text);margin-top:2px;font-variant-numeric:tabular-nums}
.kpi-val.err{color:#dc2626}
.kpi-val.ok{color:#059669}

.cur-file{
  font-family:var(--font-mono);font-size:.72rem;color:var(--text-secondary);
  background:var(--bg-subtle);border:1px solid var(--border);border-radius:var(--radius-sm);
  padding:7px 10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-bottom:12px;
  min-height:30px;display:flex;align-items:center;
}
.run-actions{display:flex;gap:8px}
.run-actions .btn{flex:1;height:38px}

/* Terminal log */
.term{
  background:#09090b;color:#d4d4d8;
  border:1px solid #27272a;border-radius:var(--radius-md);
  overflow:hidden;
}
.term-head{
  display:flex;align-items:center;justify-content:space-between;
  padding:8px 12px;background:#111113;border-bottom:1px solid #27272a;
  font-family:var(--font-mono);font-size:.7rem;color:#a1a1aa;
}
.term-dots{display:flex;gap:5px}
.term-dots span{width:8px;height:8px;border-radius:50%;background:#3f3f46}
.term-body{
  padding:12px;font-family:var(--font-mono);font-size:.72rem;line-height:1.6;
  height:290px;overflow-y:auto;white-space:pre-wrap;word-break:break-word;
}
.ln-ok{color:#4ade80}
.ln-err{color:#f87171}
.ln-warn{color:#fbbf24}
.ln-skip{color:#94a3b8}
.ln-head{color:#60a5fa;font-weight:600}
.ln-dim{color:#71717a}

@media(max-width:1080px){
  .adb-layout{grid-template-columns:1fr}
  .adb-sticky{position:static}
}
@media(max-width:560px){
  .adb-grid{grid-template-columns:1fr}
}
</style>
</head>
<body>
<div id="sbBackdrop" class="sb-backdrop" onclick="toggleAppSidebar()"></div>
<div class="app-shell">
""" + _APP_SIDEBAR + """
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()" aria-label="Toggle menu">
          <svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg>
        </button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>ADB USB Backup</strong></div>
      </div>
      <div class="topbar-right">
        """ + _THEME_BTN_HTML + """
        <a class="btn btn-secondary" href="/viewer">
          <svg class="icon" viewBox="0 0 24 24"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg>
          <span>Open Explorer</span>
        </a>
        <button type="button" class="btn btn-secondary" onclick="refreshDevices()">
          <svg class="icon" viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/></svg>
          <span>Scan USB</span>
        </button>
      </div>
    </header>

    <main class="app-content">
      <div class="page-head">
        <div>
          <h1>ADB Wired USB Backup</h1>
          <p>Direct USB acquisition for all {{ total_cats }} categories — ideal when no ESP32 BLE trigger is available. Files verify with SHA-256 and sync directly to your vault.</p>
        </div>
        <span class="sync-pill"><span class="pulse-dot"></span><span>Direct USB Mode</span></span>
      </div>

      <div class="adb-layout">
        <!-- LEFT COLUMN: Device + Categories -->
        <div class="adb-col">
          <section class="adb-panel">
            <div class="adb-panel-head">
              <div class="adb-panel-title">
                <svg class="icon" viewBox="0 0 24 24"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M12 18h.01"/><path d="M12 2v4"/><path d="M9 6h6"/></svg>
                <span>Connected USB Device</span>
              </div>
              <span id="adbVer" class="adb-panel-sub mono">Checking ADB…</span>
            </div>
            <div id="deviceArea"></div>
          </section>

          <section class="adb-panel">
            <div class="adb-panel-head">
              <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
                <div class="adb-panel-title">
                  <svg class="icon" viewBox="0 0 24 24"><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/></svg>
                  <span>Backup &amp; Recovery Categories</span>
                </div>
                <span id="selCount" class="sel-count">{{ total_cats }} / {{ total_cats }} selected</span>
              </div>
              <div class="preset-bar">
                <button type="button" class="btn btn-secondary btn-sm" onclick="selectPreset('all')">All</button>
                <button type="button" class="btn btn-secondary btn-sm" onclick="selectPreset('data')">Personal Data</button>
                <button type="button" class="btn btn-secondary btn-sm" onclick="selectPreset('media')">Media &amp; Files</button>
                <button type="button" class="btn btn-secondary btn-sm" onclick="selectPreset('recovery')">Recovery</button>
                <button type="button" class="btn btn-ghost btn-sm" onclick="selectPreset('none')">Clear</button>
              </div>
            </div>

            {% for grp, items in cat_groups.items() %}
              <div class="grp-block">
                <div class="grp-head">
                  <span class="grp-title">{{ grp }} · {{ items|length }}</span>
                  <button type="button" class="grp-toggle" onclick="toggleGroup('{{ grp }}')">Toggle group</button>
                </div>
                <div class="adb-grid">
                  {% for c in items %}
                  <label class="cat-opt">
                    <input type="checkbox" class="adb-cat" value="{{ c.id }}" data-group="{{ c.group }}" checked onchange="updateSelCount()">
                    <div>
                      <div class="ct">{{ c.label }}</div>
                      <div class="cd">{{ c.desc }}</div>
                    </div>
                  </label>
                  {% endfor %}
                </div>
              </div>
            {% endfor %}
          </section>
        </div>

        <!-- RIGHT COLUMN: Sticky Execution Console -->
        <aside class="adb-sticky">
          <section class="adb-panel">
            <div class="run-head">
              <div class="run-status">
                <span class="pulse-dot" id="adbDot" style="display:none"></span>
                <span id="adbPhase">Ready</span>
              </div>
              <span id="adbBadge" class="run-badge">Idle</span>
            </div>

            <div class="run-bar" id="adbBar"><div class="run-bar-fill" id="adbBarFill"></div></div>

            <div class="kpi-grid">
              <div class="kpi"><div class="kpi-lbl">Saved</div><div id="stSaved" class="kpi-val ok">0</div></div>
              <div class="kpi"><div class="kpi-lbl">Skipped</div><div id="stSkip" class="kpi-val">0</div></div>
              <div class="kpi"><div class="kpi-lbl">Failed</div><div id="stFail" class="kpi-val err">0</div></div>
              <div class="kpi"><div class="kpi-lbl">Records</div><div id="stRecs" class="kpi-val">0</div></div>
            </div>

            <div class="cur-file" id="adbCurFile" title="Current artifact">Waiting to start acquisition…</div>

            <div class="run-actions">
              <button type="button" id="adbStartBtn" class="btn btn-primary" onclick="startAdb()">
                <svg class="icon" viewBox="0 0 24 24"><polygon points="6 3 20 12 6 21 6 3"/></svg>
                <span>Start Backup</span>
              </button>
              <button type="button" id="adbStopBtn" class="btn btn-secondary" onclick="stopAdb()" style="display:none">
                <svg class="icon" viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="1"/></svg>
                <span>Stop</span>
              </button>
            </div>
          </section>

          <section class="term">
            <div class="term-head">
              <div class="term-dots"><span></span><span></span><span></span></div>
              <span>adb acquisition log</span>
              <span id="logCount">0 lines</span>
            </div>
            <div id="adbLog" class="term-body"><span class="ln-dim">Ready. Connect your Android device via USB (with USB debugging enabled), select categories, and click Start Backup.</span></div>
          </section>
        </aside>
      </div>
    </main>
  </div>
</div>

<div id="pvToast" class="toast"></div>

<script>
""" + _UI_SCRIPT + """
let SELECTED_SERIAL = '';

function escHtml(s){
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function updateSelCount(){
  const all = document.querySelectorAll('.adb-cat').length;
  const chk = document.querySelectorAll('.adb-cat:checked').length;
  document.getElementById('selCount').innerText = chk + ' / ' + all + ' selected';
}

function toggleGroup(grp){
  const boxes = Array.from(document.querySelectorAll('.adb-cat')).filter(b => b.dataset.group === grp);
  const allOn = boxes.every(b => b.checked);
  boxes.forEach(b => b.checked = !allOn);
  updateSelCount();
}

function selectPreset(mode){
  document.querySelectorAll('.adb-cat').forEach(function(cb){
    const g = cb.dataset.group;
    if (mode === 'all') cb.checked = true;
    else if (mode === 'none') cb.checked = false;
    else if (mode === 'data') cb.checked = (g === 'Personal Data');
    else if (mode === 'media') cb.checked = (g === 'Media' || g === 'Messaging' || g === 'Files & Apps');
    else if (mode === 'recovery') cb.checked = (cb.value === 'RECOVERY');
  });
  updateSelCount();
}

async function refreshDevices(){
  const area = document.getElementById('deviceArea');
  const ver = document.getElementById('adbVer');
  try {
    const res = await fetch('/api/adb/devices');
    const d = await res.json();
    ver.innerText = d.adb_installed ? (d.adb_version || d.adb_path) : 'ADB missing';
    if (!d.adb_installed) {
      area.innerHTML = '<div class="dev-empty"><div class="dev-empty-icon"><svg class="icon" viewBox="0 0 24 24"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" x2="12" y1="9" y2="13"/><line x1="12" x2="12.01" y1="17" y2="17"/></svg></div><div><h4>ADB Not Installed</h4><p>' + escHtml(d.error || 'Install android-platform-tools to enable wired backups.') + '</p></div></div>';
      return;
    }
    const devs = d.devices || [];
    if (!devs.length) {
      SELECTED_SERIAL = '';
      area.innerHTML = '<div class="dev-empty"><div class="dev-empty-icon"><svg class="icon" viewBox="0 0 24 24"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M12 18h.01"/></svg></div><div><h4>No USB Device Detected</h4><p>Plug your Android phone into this computer with a data USB cable, then click <strong>Scan USB</strong>.</p><div class="dev-steps"><span class="dev-step">1. Enable Developer Options</span><span class="dev-step">2. Turn on USB Debugging</span><span class="dev-step">3. Tap Allow on Phone</span></div></div></div>';
      return;
    }
    if (!SELECTED_SERIAL || !devs.some(x => x.serial === SELECTED_SERIAL)) {
      const auth = devs.find(x => x.state === 'device');
      SELECTED_SERIAL = auth ? auth.serial : devs[0].serial;
    }
    area.innerHTML = '<div class="dev-list">' + devs.map(function(dev){
      const isOk = dev.state === 'device';
      const sel = dev.serial === SELECTED_SERIAL;
      return '<label class="dev-card ' + (sel ? 'selected' : '') + '" onclick="SELECTED_SERIAL=\\'' + escHtml(dev.serial) + '\\';refreshDevices()">' +
        '<div class="dev-card-l">' +
        '<input type="radio" class="dev-radio" name="adbDev" value="' + escHtml(dev.serial) + '" ' + (sel ? 'checked' : '') + '>' +
        '<div class="dev-icon"><svg class="icon" viewBox="0 0 24 24"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M12 18h.01"/></svg></div>' +
        '<div><div class="dev-name">' + escHtml(dev.model || dev.device || 'Android Device') + '</div>' +
        '<div class="dev-serial">Serial: ' + escHtml(dev.serial) + (dev.product ? (' · ' + escHtml(dev.product)) : '') + '</div></div>' +
        '</div>' +
        '<span class="dev-badge ' + (isOk ? 'ok' : 'warn') + '"><span class="dev-dot"></span>' + (isOk ? 'Authorized' : escHtml(dev.state)) + '</span>' +
        '</label>';
    }).join('') + '</div>';
  } catch (err) {
    area.innerHTML = '<div class="dev-empty"><div><h4>Connection Error</h4><p>' + escHtml(String(err)) + '</p></div></div>';
  }
}

function formatLogLines(lines){
  return lines.map(function(ln){
    const safe = escHtml(ln);
    if (ln.includes('[OK]')) return '<div class="ln-ok">' + safe + '</div>';
    if (ln.includes('[ERR]')) return '<div class="ln-err">' + safe + '</div>';
    if (ln.includes('[WARN]')) return '<div class="ln-warn">' + safe + '</div>';
    if (ln.includes('[SKIP]')) return '<div class="ln-skip">' + safe + '</div>';
    if (ln.includes('═══')) return '<div class="ln-head">' + safe + '</div>';
    return '<div>' + safe + '</div>';
  }).join('');
}

async function startAdb(){
  const cats = Array.from(document.querySelectorAll('.adb-cat:checked')).map(cb => cb.value);
  if (!cats.length) { showToast('Select at least one category.'); return; }
  const res = await fetch('/api/adb/start', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({serial: SELECTED_SERIAL, categories: cats}),
  });
  const d = await res.json();
  showToast(d.message || (d.ok ? 'ADB backup started' : 'Failed to start'));
  pollAdbStatus();
}

async function stopAdb(){
  const res = await fetch('/api/adb/stop', {method: 'POST'});
  const d = await res.json();
  showToast(d.message || 'Stopping…');
  pollAdbStatus();
}

async function pollAdbStatus(){
  try {
    const res = await fetch('/api/adb/status');
    const s = await res.json();
    const dot = document.getElementById('adbDot');
    const phase = document.getElementById('adbPhase');
    const badge = document.getElementById('adbBadge');
    const bar = document.getElementById('adbBar');
    const fill = document.getElementById('adbBarFill');
    const startBtn = document.getElementById('adbStartBtn');
    const stopBtn = document.getElementById('adbStopBtn');

    dot.style.display = s.active ? '' : 'none';
    startBtn.disabled = !!s.active;
    stopBtn.style.display = s.active ? '' : 'none';

    badge.className = 'run-badge ' + (s.status || 'idle');
    badge.innerText = s.status || 'idle';
    phase.innerText = s.active ? (s.phase || 'Running…') : (s.status === 'idle' ? 'Ready' : (s.phase || s.status));

    if (s.active) {
      bar.classList.add('indeterminate');
      fill.style.width = '40%';
    } else {
      bar.classList.remove('indeterminate');
      fill.style.width = s.status === 'done' ? '100%' : '0%';
    }

    document.getElementById('adbCurFile').innerText = s.current_file || (s.active ? 'Scanning device storage…' : (s.status === 'done' ? 'Acquisition complete.' : 'Waiting to start acquisition…'));
    document.getElementById('stSaved').innerText = s.uploaded || 0;
    document.getElementById('stSkip').innerText = s.skipped || 0;
    document.getElementById('stFail').innerText = s.failed || 0;
    document.getElementById('stRecs').innerText = s.records || 0;

    if (s.logs && s.logs.length) {
      const box = document.getElementById('adbLog');
      document.getElementById('logCount').innerText = s.logs.length + ' lines';
      box.innerHTML = formatLogLines(s.logs);
      box.scrollTop = box.scrollHeight;
    }
  } catch (e) {}
}

updateSelCount();
refreshDevices();
pollAdbStatus();
setInterval(pollAdbStatus, 2000);
</script>
</body>
</html>"""

RECOVER_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
""" + _UI_HEAD + """
<title>Deep Recovery · PixelVault</title>
<style>
""" + _UI_CSS + """
.page-head{display:flex;align-items:flex-end;justify-content:space-between;flex-wrap:wrap;gap:14px;margin-bottom:22px}
.page-head h1{font-size:1.5rem;font-weight:600;letter-spacing:-0.025em}
.page-head p{font-size:.84rem;color:var(--text-secondary);margin-top:3px;max-width:820px}
.sync-pill{display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:999px;border:1px solid var(--border);background:var(--bg-subtle);font-size:.74rem;color:var(--text-secondary)}

.rc-layout{display:grid;grid-template-columns:minmax(0,1fr) 390px;gap:20px;align-items:start}
.rc-col{display:flex;flex-direction:column;gap:16px;min-width:0}
.rc-sticky{position:sticky;top:76px;display:flex;flex-direction:column;gap:16px}
.rc-panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-lg);padding:20px;box-shadow:var(--shadow-sm)}
.rc-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:14px}
.rc-title{display:flex;align-items:center;gap:8px;font-size:.9rem;font-weight:600;letter-spacing:-0.01em}
.rc-sub{font-size:.76rem;color:var(--text-muted)}

/* Device card (same look as ADB page) */
.dev-empty{display:flex;gap:14px;align-items:flex-start;padding:16px;border:1px dashed var(--border-strong);border-radius:var(--radius-md);background:var(--bg-subtle)}
.dev-empty-icon{width:38px;height:38px;border-radius:var(--radius-sm);border:1px solid var(--border);background:var(--surface);display:flex;align-items:center;justify-content:center;flex-shrink:0;color:var(--text-secondary)}
.dev-empty h4{font-size:.86rem;font-weight:600;margin-bottom:3px}
.dev-empty p{font-size:.78rem;color:var(--text-muted);line-height:1.5}
.dev-list{display:flex;flex-direction:column;gap:8px}
.dev-card{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:12px 14px;border:1px solid var(--border);border-radius:var(--radius-md);background:var(--bg-subtle);cursor:pointer;transition:border-color .15s,background-color .15s}
.dev-card:hover{border-color:var(--border-strong)}
.dev-card.selected{border-color:var(--text);background:var(--surface)}
.dev-card-l{display:flex;align-items:center;gap:12px;min-width:0}
.dev-radio{width:16px;height:16px;accent-color:var(--text);cursor:pointer;flex-shrink:0}
.dev-icon{width:36px;height:36px;border-radius:var(--radius-sm);border:1px solid var(--border);background:var(--surface);display:flex;align-items:center;justify-content:center;flex-shrink:0}
.dev-name{font-size:.86rem;font-weight:600}
.dev-serial{font-family:var(--font-mono);font-size:.72rem;color:var(--text-muted);margin-top:1px}
.dev-badge{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;font-size:.72rem;font-weight:600;border:1px solid var(--border);background:var(--surface);color:var(--text-secondary)}
.dev-badge.ok{color:#059669;border-color:rgba(5,150,105,.35);background:rgba(5,150,105,.08)}
.dev-badge.warn{color:#d97706;border-color:rgba(217,119,6,.35);background:rgba(217,119,6,.08)}
.dev-dot{width:6px;height:6px;border-radius:50%;background:currentColor}

/* Scan options */
.rc-modes{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.rc-mode{display:flex;align-items:flex-start;gap:10px;padding:12px 14px;border:1px solid var(--border);border-radius:var(--radius-md);background:var(--bg-subtle);cursor:pointer;transition:border-color .14s,background-color .14s}
.rc-mode:hover{border-color:var(--border-strong)}
.rc-mode:has(input:checked){border-color:var(--text);background:var(--surface);box-shadow:0 0 0 1px var(--text) inset}
.rc-mode input{margin-top:3px;accent-color:var(--text)}
.rc-mode .ct{font-size:.84rem;font-weight:600}
.rc-mode .cd{font-size:.73rem;color:var(--text-muted);margin-top:3px;line-height:1.45}
.rc-raw{margin-top:12px;padding:12px 14px;border:1px dashed var(--border-strong);border-radius:var(--radius-md);background:var(--bg-subtle)}
.rc-raw.off{opacity:.5;pointer-events:none}
.rc-raw label{display:flex;align-items:center;gap:8px;font-size:.82rem;font-weight:600;cursor:pointer}
.rc-raw select{margin-left:auto;height:28px;border-radius:var(--radius-sm);border:1px solid var(--border);background:var(--surface);color:var(--text);font-size:.76rem;padding:0 8px}
.rc-raw p{font-size:.73rem;color:var(--text-muted);margin-top:6px;line-height:1.5}
.rc-sources{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:8px;margin-top:14px}
.rc-src{font-size:.73rem;color:var(--text-secondary);padding:8px 10px;border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--bg-subtle);line-height:1.4}
.rc-src b{display:block;color:var(--text);font-size:.76rem;margin-bottom:2px}

/* Run console */
.run-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px}
.run-status{display:inline-flex;align-items:center;gap:8px;font-size:.84rem;font-weight:600}
.run-badge{font-family:var(--font-mono);font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.05em;padding:3px 8px;border-radius:999px;border:1px solid var(--border);background:var(--bg-muted);color:var(--text-secondary)}
.run-badge.running{color:#059669;border-color:rgba(5,150,105,.35);background:rgba(5,150,105,.08)}
.run-badge.done{color:#2563eb;border-color:rgba(37,99,235,.35);background:rgba(37,99,235,.08)}
.run-badge.stopped{color:#d97706;border-color:rgba(217,119,6,.35);background:rgba(217,119,6,.08)}
.run-badge.error{color:#dc2626;border-color:rgba(220,38,38,.35);background:rgba(220,38,38,.08)}
.run-bar{height:4px;border-radius:999px;background:var(--bg-muted);overflow:hidden;margin-bottom:14px}
.run-bar-fill{height:100%;width:0%;background:var(--text);border-radius:999px;transition:width .25s ease}
.run-bar.indeterminate .run-bar-fill{width:40%;animation:rcSlide 1.3s ease-in-out infinite}
@keyframes rcSlide{0%{transform:translateX(-110%)}100%{transform:translateX(350%)}}
.kpi-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-bottom:12px}
.kpi{border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--bg-subtle);padding:10px 12px}
.kpi-lbl{font-size:.69rem;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted);font-weight:600;display:flex;align-items:center;gap:6px}
.kpi-val{font-size:1.35rem;font-weight:700;margin-top:2px;font-variant-numeric:tabular-nums}
.cur-file{font-family:var(--font-mono);font-size:.72rem;color:var(--text-secondary);background:var(--bg-subtle);border:1px solid var(--border);border-radius:var(--radius-sm);padding:7px 10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-bottom:12px;min-height:30px;display:flex;align-items:center}
.run-actions{display:flex;gap:8px}
.run-actions .btn{flex:1;height:38px}
.term{background:#09090b;color:#d4d4d8;border:1px solid #27272a;border-radius:var(--radius-md);overflow:hidden}
.term-head{display:flex;align-items:center;justify-content:space-between;padding:8px 12px;background:#111113;border-bottom:1px solid #27272a;font-family:var(--font-mono);font-size:.7rem;color:#a1a1aa}
.term-dots{display:flex;gap:5px}
.term-dots span{width:8px;height:8px;border-radius:50%;background:#3f3f46}
.term-body{padding:12px;font-family:var(--font-mono);font-size:.72rem;line-height:1.6;height:260px;overflow-y:auto;white-space:pre-wrap;word-break:break-word}
.ln-ok{color:#4ade80}.ln-err{color:#f87171}.ln-warn{color:#fbbf24}.ln-skip{color:#94a3b8}.ln-head{color:#60a5fa;font-weight:600}.ln-dim{color:#71717a}

/* Recuva-style state colours */
:root{--st-excellent:#10b981;--st-good:#38bdf8;--st-poor:#f59e0b;--st-unrecoverable:#ef4444}
.st-dot{width:9px;height:9px;border-radius:50%;display:inline-block;flex-shrink:0}
.st-excellent{background:var(--st-excellent)}.st-good{background:var(--st-good)}.st-poor{background:var(--st-poor)}.st-unrecoverable{background:var(--st-unrecoverable)}

/* Results */
.rc-results{margin-top:20px}
.rc-toolbar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:12px}
.rc-toolbar .input{height:34px;min-width:200px;flex:1;max-width:320px}
.rc-select{height:34px;border-radius:var(--radius-sm);border:1px solid var(--border);background:var(--surface);color:var(--text);font-size:.8rem;padding:0 8px}
.rc-chips{display:flex;gap:6px;flex-wrap:wrap}
.rc-chip{display:inline-flex;align-items:center;gap:7px;padding:5px 11px;border-radius:999px;border:1px solid var(--border);background:var(--surface);font-size:.76rem;font-weight:500;color:var(--text-secondary);cursor:pointer;transition:border-color .12s,background-color .12s}
.rc-chip:hover{border-color:var(--border-strong)}
.rc-chip.active{border-color:var(--text);color:var(--text);background:var(--bg-muted);font-weight:600}
.rc-chip .n{font-family:var(--font-mono);font-size:.7rem;color:var(--text-muted)}
.rc-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-left:auto}
.seg-ctrl{display:inline-flex;padding:2px;border-radius:var(--radius-sm);background:var(--bg-muted);border:1px solid var(--border)}
.seg-btn{padding:4px 10px;border:none;background:transparent;color:var(--text-secondary);font-size:.76rem;font-weight:500;border-radius:4px;cursor:pointer}
.seg-btn.active{background:var(--surface);color:var(--text);box-shadow:var(--shadow-sm)}
.rc-info{font-size:.76rem;color:var(--text-muted);margin:2px 0 12px}

.rc-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(188px,1fr));gap:12px}
.rc-card{position:relative;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-md);overflow:hidden;transition:border-color .15s,box-shadow .15s}
.rc-card:hover{border-color:var(--border-strong);box-shadow:var(--shadow-md)}
.rc-card.sel{border-color:var(--text);box-shadow:0 0 0 1px var(--text) inset}
.rc-card.done{opacity:.6}
.rc-thumb{position:relative;height:130px;background:var(--bg-muted);display:flex;align-items:center;justify-content:center;color:var(--text-muted);cursor:pointer}
.rc-thumb img{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}
.rc-thumb svg.icon{width:30px;height:30px;stroke-width:1.4}
.rc-chk{position:absolute;top:8px;left:8px;width:17px;height:17px;accent-color:var(--text);cursor:pointer;z-index:2}
.rc-stbadge{position:absolute;top:8px;right:8px;z-index:2;display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:999px;background:var(--surface);border:1px solid var(--border);font-size:.67rem;font-weight:600}
.rc-body{padding:10px 12px 12px}
.rc-name{font-size:.8rem;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.rc-meta{font-size:.7rem;color:var(--text-muted);margin-top:3px;font-family:var(--font-mono);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.rc-src-tag{display:inline-block;margin-top:6px;font-size:.66rem;font-weight:600;padding:1px 7px;border-radius:999px;background:var(--bg-muted);color:var(--text-secondary);border:1px solid var(--border)}
.rc-ok{display:inline-block;margin-left:4px;font-size:.66rem;font-weight:600;color:#059669}
.rc-table-wrap{border:1px solid var(--border);border-radius:var(--radius-md);overflow:auto;background:var(--surface)}
.data-table td.name-cell{max-width:260px;overflow:hidden;text-overflow:ellipsis}
.data-table td.path-cell{max-width:340px;overflow:hidden;text-overflow:ellipsis;font-family:var(--font-mono);font-size:.72rem;color:var(--text-muted)}
.rc-empty{padding:42px 20px;text-align:center;border:1px dashed var(--border-strong);border-radius:var(--radius-lg);color:var(--text-muted);font-size:.84rem;background:var(--bg-subtle)}
.rc-more{display:flex;justify-content:center;margin-top:14px}

/* Preview modal */
.rc-modal-box{max-width:820px;width:100%;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-lg);box-shadow:var(--shadow-lg);overflow:hidden;display:grid;grid-template-columns:minmax(0,1.4fr) minmax(0,1fr)}
.rc-stage{background:#000;display:flex;align-items:center;justify-content:center;min-height:320px;max-height:70vh}
.rc-stage img,.rc-stage video{max-width:100%;max-height:70vh}
.rc-side{padding:20px;display:flex;flex-direction:column;gap:10px;min-width:0}
.rc-side h3{font-size:.95rem;font-weight:600;word-break:break-all}
.rc-kv{font-size:.76rem;color:var(--text-secondary);line-height:1.5}
.rc-kv b{display:block;font-size:.68rem;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted);margin-top:8px}
.rc-kv span{word-break:break-all}
@media(max-width:1080px){.rc-layout{grid-template-columns:1fr}.rc-sticky{position:static}.rc-modal-box{grid-template-columns:1fr}}
@media(max-width:560px){.rc-modes{grid-template-columns:1fr}}
</style>
</head>
<body>
<div id="sbBackdrop" class="sb-backdrop" onclick="toggleAppSidebar()"></div>
<div class="app-shell">
""" + _APP_SIDEBAR + """
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()" aria-label="Toggle menu">
          <svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg>
        </button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>Deep Recovery</strong></div>
      </div>
      <div class="topbar-right">
        """ + _THEME_BTN_HTML + """
        <a class="btn btn-secondary" href="/viewer?category=recovery/photos">
          <svg class="icon" viewBox="0 0 24 24"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg>
          <span>Recovered Files</span>
        </a>
        <button type="button" class="btn btn-secondary" onclick="refreshDevices()">
          <svg class="icon" viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/></svg>
          <span>Scan USB</span>
        </button>
      </div>
    </header>

    <main class="app-content">
      <div class="page-head">
        <div>
          <h1>Deep Recovery</h1>
          <p>Recuva-style recovery of deleted photos, videos and files straight from the phone over USB ADB — no .img / .dd dump needed. Every result is validated and rated Excellent, Good, Poor or Unrecoverable before you recover it.</p>
        </div>
        <span class="sync-pill"><span class="pulse-dot"></span><span>ADB Direct Scan</span></span>
      </div>

      <div class="rc-layout">
        <div class="rc-col">
          <section class="rc-panel">
            <div class="rc-head">
              <div class="rc-title">
                <svg class="icon" viewBox="0 0 24 24"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M12 18h.01"/></svg>
                <span>Connected USB Device</span>
              </div>
              <span id="adbVer" class="rc-sub mono">Checking ADB…</span>
            </div>
            <div id="deviceArea"></div>
          </section>

          <section class="rc-panel">
            <div class="rc-head">
              <div class="rc-title">
                <svg class="icon" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
                <span>Scan Mode</span>
              </div>
            </div>
            <div class="rc-modes">
              <label class="rc-mode"><input type="radio" name="rcMode" value="quick" checked onchange="modeChanged()">
                <div><div class="ct">Quick Scan</div><div class="cd">Gallery trash, recycle folders, thumbnail caches (thumbdata carving) and deleted-file records in the media index. Usually a few minutes.</div></div></label>
              <label class="rc-mode"><input type="radio" name="rcMode" value="deep" onchange="modeChanged()">
                <div><div class="ct">Deep Scan</div><div class="cd">Everything in Quick Scan plus app caches &amp; app media (Google Photos, Gallery, WhatsApp, Telegram…). Optional raw-storage carve on rooted phones.</div></div></label>
            </div>
            <div id="rcRawBox" class="rc-raw off">
              <label><input type="checkbox" id="rcRaw"> <span>Raw storage carve — rooted devices only</span>
                <select id="rcRawSize"><option value="2">First 2 GB</option><option value="8" selected>First 8 GB</option><option value="32">First 32 GB</option><option value="-1">Whole partition</option></select>
              </label>
              <p>Streams the userdata partition through <span class="mono">adb exec-out</span> and carves JPEG/PNG on the fly — nothing is written as an image file. Needs <span class="mono">su</span> or <span class="mono">adb root</span>; on phones with file-based encryption the raw blocks are encrypted and usually yield nothing. Non-rooted phones skip this step automatically.</p>
            </div>
            <div class="rc-sources">
              <div class="rc-src"><b>Gallery trash</b>.trashed-* and .pending-* files (Android 11+ keeps them ~30 days)</div>
              <div class="rc-src"><b>Recycle folders</b>.Trash, recycle, .deleted, .dustbin, LOST.DIR</div>
              <div class="rc-src"><b>Thumbnail caches</b>.thumbdata / .thumbnails still hold thumbnails of deleted photos</div>
              <div class="rc-src"><b>Media index</b>Names &amp; dates of files whose data is already gone</div>
            </div>
          </section>
        </div>

        <aside class="rc-sticky">
          <section class="rc-panel">
            <div class="run-head">
              <div class="run-status"><span class="pulse-dot" id="rcDot" style="display:none"></span><span id="rcPhase">Ready</span></div>
              <span id="rcBadge" class="run-badge">Idle</span>
            </div>
            <div class="run-bar" id="rcBar"><div class="run-bar-fill" id="rcBarFill"></div></div>
            <div class="kpi-grid">
              <div class="kpi"><div class="kpi-lbl"><span class="st-dot st-excellent"></span>Excellent</div><div id="kExc" class="kpi-val">0</div></div>
              <div class="kpi"><div class="kpi-lbl"><span class="st-dot st-good"></span>Good</div><div id="kGood" class="kpi-val">0</div></div>
              <div class="kpi"><div class="kpi-lbl"><span class="st-dot st-poor"></span>Poor</div><div id="kPoor" class="kpi-val">0</div></div>
              <div class="kpi"><div class="kpi-lbl"><span class="st-dot st-unrecoverable"></span>Unrecoverable</div><div id="kUnrec" class="kpi-val">0</div></div>
            </div>
            <div class="cur-file" id="rcCur">Waiting to start scan…</div>
            <div class="run-actions">
              <button type="button" id="rcStartBtn" class="btn btn-primary" onclick="startScan()">
                <svg class="icon" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg><span>Start Scan</span>
              </button>
              <button type="button" id="rcStopBtn" class="btn btn-secondary" onclick="stopScan()" style="display:none">
                <svg class="icon" viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="1"/></svg><span>Stop</span>
              </button>
            </div>
          </section>
          <section class="term">
            <div class="term-head"><div class="term-dots"><span></span><span></span><span></span></div><span>deep recovery log</span><span id="rcLogCount">0 lines</span></div>
            <div id="rcLog" class="term-body"><span class="ln-dim">Ready. Connect your phone via USB (USB debugging on), choose a scan mode and press Start Scan.</span></div>
          </section>
        </aside>
      </div>

      <section class="rc-results">
        <div class="rc-head">
          <div class="rc-title">
            <svg class="icon" viewBox="0 0 24 24"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/></svg>
            <span>Scan Results</span>
            <span id="rcScanInfo" class="rc-sub mono"></span>
          </div>
          <div class="rc-actions">
            <div class="seg-ctrl">
              <button type="button" id="vGrid" class="seg-btn active" onclick="setView('grid')">Grid</button>
              <button type="button" id="vList" class="seg-btn" onclick="setView('list')">List</button>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" onclick="selectVisible()">Select visible</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="clearSelection()">Clear selection</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="recoverGood()">Recover all Excellent + Good</button>
            <button type="button" id="rcRecoverBtn" class="btn btn-primary btn-sm" onclick="recoverSelected()" disabled><span>Recover selected (0)</span></button>
            <button type="button" class="btn btn-ghost btn-sm" onclick="clearScan()">Discard scan</button>
          </div>
        </div>

        <div class="rc-toolbar">
          <input id="rcSearch" class="input" type="search" placeholder="Search name or path…" oninput="LIMIT=PAGE;render()">
          <div class="rc-chips" id="rcChips"></div>
          <select id="rcType" class="rc-select" onchange="LIMIT=PAGE;render()">
            <option value="all">All types</option><option value="image">Pictures</option><option value="video">Videos</option><option value="audio">Audio</option><option value="document">Documents</option><option value="other">Other</option>
          </select>
          <select id="rcSource" class="rc-select" onchange="LIMIT=PAGE;render()"><option value="all">All sources</option></select>
          <select id="rcSort" class="rc-select" onchange="render()">
            <option value="state">Best condition first</option><option value="new">Newest first</option><option value="size">Largest first</option>
          </select>
        </div>
        <div id="rcInfo" class="rc-info"></div>
        <div id="rcResults"></div>
        <div class="rc-more"><button type="button" id="rcMore" class="btn btn-secondary" style="display:none" onclick="LIMIT+=PAGE;render()">Show more</button></div>
      </section>
    </main>
  </div>
</div>

<div id="rcModal" class="modal" onclick="if(event.target===this)closePreview()">
  <div class="rc-modal-box">
    <div id="rcStage" class="rc-stage"></div>
    <div class="rc-side">
      <h3 id="rcPName"></h3>
      <div id="rcPKv" class="rc-kv"></div>
      <div style="display:flex;gap:8px;margin-top:auto;flex-wrap:wrap">
        <button type="button" id="rcPRecover" class="btn btn-primary" onclick="recoverOne()">Recover</button>
        <a id="rcPDl" class="btn btn-secondary" href="#">Download</a>
        <button type="button" class="btn btn-ghost" onclick="closePreview()">Close</button>
      </div>
    </div>
  </div>
</div>

<div id="pvToast" class="toast"></div>

<script>
""" + _UI_SCRIPT + """
const PAGE = 120;
const STATE_LABEL = {excellent:'Excellent', good:'Good', poor:'Poor', unrecoverable:'Unrecoverable'};
const ICONS = {
  image:'<svg class="icon" viewBox="0 0 24 24"><rect width="18" height="18" x="3" y="3" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg>',
  video:'<svg class="icon" viewBox="0 0 24 24"><rect width="18" height="14" x="3" y="5" rx="2"/><path d="m10 9 5 3-5 3Z"/></svg>',
  audio:'<svg class="icon" viewBox="0 0 24 24"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>',
  document:'<svg class="icon" viewBox="0 0 24 24"><path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><polyline points="14 2 14 8 20 8"/></svg>',
  other:'<svg class="icon" viewBox="0 0 24 24"><path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/></svg>'
};
let SERIAL = '', RESULTS = [], SCAN_ID = '', VIEW = 'grid', FSTATE = 'all', LIMIT = PAGE;
let SELECTED = new Set(), LAST_TOTAL = -1, WAS_ACTIVE = false, PREVIEW_ID = '';

function escHtml(s){ return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
function fmtSize(b){ if (!b) return '0 B'; if (b < 1024) return b + ' B'; if (b < 1048576) return (b/1024).toFixed(1) + ' KB'; if (b < 1073741824) return (b/1048576).toFixed(1) + ' MB'; return (b/1073741824).toFixed(2) + ' GB'; }
function fmtDate(t){ if (!t) return '—'; const d = new Date(t * 1000); return d.getFullYear() + '-' + String(d.getMonth()+1).padStart(2,'0') + '-' + String(d.getDate()).padStart(2,'0') + ' ' + String(d.getHours()).padStart(2,'0') + ':' + String(d.getMinutes()).padStart(2,'0'); }

function modeChanged(){
  const deep = document.querySelector('input[name=rcMode]:checked').value === 'deep';
  document.getElementById('rcRawBox').classList.toggle('off', !deep);
  if (!deep) document.getElementById('rcRaw').checked = false;
}

async function refreshDevices(){
  const area = document.getElementById('deviceArea');
  const ver = document.getElementById('adbVer');
  try {
    const res = await fetch('/api/adb/devices');
    const d = await res.json();
    ver.innerText = d.adb_installed ? (d.adb_version || d.adb_path) : 'ADB missing';
    if (!d.adb_installed) {
      area.innerHTML = '<div class="dev-empty"><div><h4>ADB Not Installed</h4><p>' + escHtml(d.error || 'Install android-platform-tools to scan a phone.') + '</p></div></div>';
      return;
    }
    const devs = d.devices || [];
    if (!devs.length) {
      SERIAL = '';
      area.innerHTML = '<div class="dev-empty"><div class="dev-empty-icon">' + ICONS.other + '</div><div><h4>No USB Device Detected</h4><p>Plug your phone in with a data cable, enable USB debugging, tap Allow on the phone, then click <strong>Scan USB</strong>.</p></div></div>';
      return;
    }
    if (!SERIAL || !devs.some(x => x.serial === SERIAL)) {
      const auth = devs.find(x => x.state === 'device');
      SERIAL = auth ? auth.serial : devs[0].serial;
    }
    area.innerHTML = '<div class="dev-list">' + devs.map(function(dev){
      const ok = dev.state === 'device';
      const sel = dev.serial === SERIAL;
      return '<label class="dev-card ' + (sel ? 'selected' : '') + '" data-serial="' + escHtml(dev.serial) + '">' +
        '<div class="dev-card-l"><input type="radio" class="dev-radio" name="rcDev" ' + (sel ? 'checked' : '') + '>' +
        '<div class="dev-icon"><svg class="icon" viewBox="0 0 24 24"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M12 18h.01"/></svg></div>' +
        '<div><div class="dev-name">' + escHtml(dev.model || dev.device || 'Android Device') + '</div>' +
        '<div class="dev-serial">Serial: ' + escHtml(dev.serial) + '</div></div></div>' +
        '<span class="dev-badge ' + (ok ? 'ok' : 'warn') + '"><span class="dev-dot"></span>' + (ok ? 'Authorized' : escHtml(dev.state)) + '</span></label>';
    }).join('') + '</div>';
    area.querySelectorAll('.dev-card').forEach(function(el){
      el.addEventListener('click', function(){ SERIAL = el.dataset.serial; refreshDevices(); });
    });
  } catch (err) {
    area.innerHTML = '<div class="dev-empty"><div><h4>Connection Error</h4><p>' + escHtml(String(err)) + '</p></div></div>';
  }
}

function formatLogLines(lines){
  return lines.map(function(ln){
    const s = escHtml(ln);
    if (ln.includes('[OK]')) return '<div class="ln-ok">' + s + '</div>';
    if (ln.includes('[ERR]')) return '<div class="ln-err">' + s + '</div>';
    if (ln.includes('[WARN]')) return '<div class="ln-warn">' + s + '</div>';
    if (ln.includes('[SKIP]')) return '<div class="ln-skip">' + s + '</div>';
    if (ln.includes('═══')) return '<div class="ln-head">' + s + '</div>';
    return '<div>' + s + '</div>';
  }).join('');
}

async function startScan(){
  const mode = document.querySelector('input[name=rcMode]:checked').value;
  const raw = (mode === 'deep' && document.getElementById('rcRaw').checked) ? parseInt(document.getElementById('rcRawSize').value, 10) : 0;
  SELECTED.clear();
  const res = await fetch('/api/recover/scan', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({serial: SERIAL, mode: mode, raw_gb: raw})});
  const d = await res.json();
  showToast(d.message || (d.ok ? 'Scan started' : 'Failed to start'));
  LAST_TOTAL = -1;
  pollStatus();
}

async function stopScan(){
  const res = await fetch('/api/recover/stop', {method:'POST'});
  const d = await res.json();
  showToast(d.message || 'Stopping…');
  pollStatus();
}

async function pollStatus(){
  try {
    const s = await (await fetch('/api/recover/status')).json();
    const c = s.counts || {};
    document.getElementById('rcDot').style.display = s.active ? '' : 'none';
    document.getElementById('rcStartBtn').disabled = !!s.active;
    document.getElementById('rcStopBtn').style.display = s.active ? '' : 'none';
    const badge = document.getElementById('rcBadge');
    badge.className = 'run-badge ' + (s.status || 'idle');
    badge.innerText = s.status || 'idle';
    document.getElementById('rcPhase').innerText = s.active ? (s.phase || 'Scanning…') : (s.status === 'idle' ? 'Ready' : (s.phase || s.status));
    const bar = document.getElementById('rcBar');
    bar.classList.toggle('indeterminate', !!s.active);
    document.getElementById('rcBarFill').style.width = s.active ? '40%' : (s.status === 'done' ? '100%' : '0%');
    document.getElementById('rcCur').innerText = s.current_file || (s.active ? 'Scanning device storage…' : (s.status === 'done' ? ('Scan complete — ' + (c.total || 0) + ' result(s), ' + (s.pulled_mb || 0) + ' MB read') : 'Waiting to start scan…'));
    document.getElementById('kExc').innerText = c.excellent || 0;
    document.getElementById('kGood').innerText = c.good || 0;
    document.getElementById('kPoor').innerText = c.poor || 0;
    document.getElementById('kUnrec').innerText = c.unrecoverable || 0;
    if (s.logs && s.logs.length) {
      const box = document.getElementById('rcLog');
      document.getElementById('rcLogCount').innerText = s.logs.length + ' lines';
      box.innerHTML = formatLogLines(s.logs);
      box.scrollTop = box.scrollHeight;
    }
    if ((c.total || 0) !== LAST_TOTAL || (WAS_ACTIVE && !s.active)) {
      LAST_TOTAL = c.total || 0;
      await loadResults();
    }
    WAS_ACTIVE = !!s.active;
  } catch (e) {}
}

async function loadResults(){
  try {
    const d = await (await fetch('/api/recover/results')).json();
    RESULTS = d.items || [];
    SCAN_ID = d.scan_id || '';
    const info = document.getElementById('rcScanInfo');
    info.innerText = SCAN_ID ? (RESULTS.length + ' item(s) · ' + (d.mode || '') + ' scan' + (d.finished ? '' : ' (in progress)')) : '';
    const sel = document.getElementById('rcSource');
    const cur = sel.value;
    const srcs = Array.from(new Set(RESULTS.map(i => i.source + '|' + i.source_label)));
    sel.innerHTML = '<option value="all">All sources</option>' + srcs.map(function(x){ const p = x.split('|'); return '<option value="' + escHtml(p[0]) + '">' + escHtml(p[1]) + '</option>'; }).join('');
    sel.value = srcs.some(x => x.split('|')[0] === cur) ? cur : 'all';
    render();
  } catch (e) {}
}

function baseFiltered(){
  const q = document.getElementById('rcSearch').value.trim().toLowerCase();
  const t = document.getElementById('rcType').value;
  const s = document.getElementById('rcSource').value;
  return RESULTS.filter(function(i){
    if (t !== 'all' && i.type !== t) return false;
    if (s !== 'all' && i.source !== s) return false;
    if (q && (i.name + ' ' + i.orig_path).toLowerCase().indexOf(q) === -1) return false;
    return true;
  });
}

function visibleItems(){
  const list = baseFiltered().filter(i => FSTATE === 'all' || i.state === FSTATE);
  const sort = document.getElementById('rcSort').value;
  list.sort(function(a, b){
    if (sort === 'new') return (b.mtime || 0) - (a.mtime || 0);
    if (sort === 'size') return (b.size || 0) - (a.size || 0);
    return (b.score - a.score) || ((b.mtime || 0) - (a.mtime || 0));
  });
  return list;
}

function renderChips(base){
  const cnt = {all: base.length, excellent: 0, good: 0, poor: 0, unrecoverable: 0};
  base.forEach(i => { cnt[i.state] = (cnt[i.state] || 0) + 1; });
  const defs = [['all','All'],['excellent','Excellent'],['good','Good'],['poor','Poor'],['unrecoverable','Unrecoverable']];
  document.getElementById('rcChips').innerHTML = defs.map(function(d){
    return '<span class="rc-chip ' + (FSTATE === d[0] ? 'active' : '') + '" data-state="' + d[0] + '">' +
      (d[0] === 'all' ? '' : '<span class="st-dot st-' + d[0] + '"></span>') + d[1] + ' <span class="n">' + cnt[d[0]] + '</span></span>';
  }).join('');
}

function stBadge(i){ return '<span class="st-dot st-' + i.state + '"></span>' + STATE_LABEL[i.state]; }

function cardHtml(i){
  const dis = i.metadata_only || i.recovered;
  const thumb = (i.type === 'image' && i.staged) ? '<img loading="lazy" alt="" src="/api/recover/file/' + i.id + '?thumb=1" onerror="this.style.display=\\'none\\'">' : '';
  return '<div class="rc-card ' + (SELECTED.has(i.id) ? 'sel' : '') + (i.recovered ? ' done' : '') + '" data-id="' + i.id + '">' +
    '<input type="checkbox" class="rc-chk" data-id="' + i.id + '" ' + (SELECTED.has(i.id) ? 'checked' : '') + ' ' + (dis ? 'disabled' : '') + '>' +
    '<span class="rc-stbadge">' + stBadge(i) + '</span>' +
    '<div class="rc-thumb" data-open="' + i.id + '">' + (ICONS[i.type] || ICONS.other) + thumb + '</div>' +
    '<div class="rc-body"><div class="rc-name" title="' + escHtml(i.name) + '">' + escHtml(i.name) + '</div>' +
    '<div class="rc-meta">' + fmtSize(i.size) + ' · ' + fmtDate(i.mtime) + '</div>' +
    '<span class="rc-src-tag">' + escHtml(i.source_label) + '</span>' +
    (i.recovered ? '<span class="rc-ok">✓ Recovered</span>' : (i.in_vault ? '<span class="rc-ok">In vault</span>' : '')) + '</div></div>';
}

function rowHtml(i){
  const dis = i.metadata_only || i.recovered;
  return '<tr data-id="' + i.id + '"><td><input type="checkbox" class="rc-chk-row" data-id="' + i.id + '" ' + (SELECTED.has(i.id) ? 'checked' : '') + ' ' + (dis ? 'disabled' : '') + '></td>' +
    '<td>' + stBadge(i) + '</td><td class="name-cell"><a href="#" data-open="' + i.id + '">' + escHtml(i.name) + '</a>' + (i.recovered ? ' <span class="rc-ok">✓</span>' : '') + '</td>' +
    '<td class="path-cell" title="' + escHtml(i.orig_path) + '">' + escHtml(i.orig_path) + '</td><td>' + fmtSize(i.size) + '</td><td>' + fmtDate(i.mtime) + '</td><td>' + escHtml(i.source_label) + '</td></tr>';
}

function render(){
  const base = baseFiltered();
  renderChips(base);
  const list = visibleItems();
  const shown = list.slice(0, LIMIT);
  const box = document.getElementById('rcResults');
  if (!RESULTS.length) {
    box.innerHTML = '<div class="rc-empty">No scan results yet. Connect a phone and press <strong>Start Scan</strong>.</div>';
  } else if (!list.length) {
    box.innerHTML = '<div class="rc-empty">No results match the current filters.</div>';
  } else if (VIEW === 'grid') {
    box.innerHTML = '<div class="rc-grid">' + shown.map(cardHtml).join('') + '</div>';
  } else {
    box.innerHTML = '<div class="rc-table-wrap"><table class="data-table"><thead><tr><th></th><th>State</th><th>Name</th><th>Original path</th><th>Size</th><th>Modified</th><th>Source</th></tr></thead><tbody>' + shown.map(rowHtml).join('') + '</tbody></table></div>';
  }
  document.getElementById('rcMore').style.display = list.length > shown.length ? '' : 'none';
  document.getElementById('rcInfo').innerText = RESULTS.length ? ('Showing ' + shown.length + ' of ' + list.length + ' matching result(s). Green = intact, blue = valid, orange = partly damaged, red = data gone.') : '';
  updateSelUi();
}

function updateSelUi(){
  const btn = document.getElementById('rcRecoverBtn');
  btn.disabled = SELECTED.size === 0;
  btn.firstElementChild.innerText = 'Recover selected (' + SELECTED.size + ')';
}

function toggleSel(id, on){
  if (on) SELECTED.add(id); else SELECTED.delete(id);
  const card = document.querySelector('.rc-card[data-id="' + id + '"]');
  if (card) card.classList.toggle('sel', on);
  updateSelUi();
}

function selectVisible(){
  visibleItems().slice(0, LIMIT).forEach(i => { if (!i.metadata_only && !i.recovered) SELECTED.add(i.id); });
  render();
}
function clearSelection(){ SELECTED.clear(); render(); }
function setView(v){
  VIEW = v;
  document.getElementById('vGrid').classList.toggle('active', v === 'grid');
  document.getElementById('vList').classList.toggle('active', v === 'list');
  render();
}

async function saveIds(ids){
  if (!ids.length) { showToast('Nothing to recover.'); return; }
  const res = await fetch('/api/recover/save', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ids: ids})});
  const d = await res.json();
  if (!d.ok) { showToast(d.error || 'Recovery failed'); return; }
  ids.forEach(id => SELECTED.delete(id));
  showToast('Recovered ' + d.recovered.length + ' · already in vault ' + d.skipped.length + ' · failed ' + d.failed.length);
  await loadResults();
}
function recoverSelected(){ saveIds(Array.from(SELECTED)); }
function recoverGood(){ saveIds(RESULTS.filter(i => !i.metadata_only && !i.recovered && i.score >= 3).map(i => i.id)); }
function recoverOne(){ if (PREVIEW_ID) { saveIds([PREVIEW_ID]); closePreview(); } }

async function clearScan(){
  if (!confirm('Discard the current scan results and all staged files? Files already recovered into the vault are kept.')) return;
  const d = await (await fetch('/api/recover/clear', {method:'POST'})).json();
  showToast(d.message || 'Cleared');
  SELECTED.clear(); LAST_TOTAL = -1;
  await loadResults(); pollStatus();
}

function openPreview(id){
  const i = RESULTS.find(x => x.id === id);
  if (!i) return;
  PREVIEW_ID = id;
  const url = '/api/recover/file/' + id;
  let stage;
  if (i.metadata_only) stage = '<div style="color:#a1a1aa;font-size:.84rem;padding:30px;text-align:center">No file content left to preview.<br>Only the deleted file\\'s index record exists.</div>';
  else if (i.type === 'image') stage = '<img alt="" src="' + url + '">';
  else if (i.type === 'video') stage = '<video controls preload="metadata" src="' + url + '"></video>';
  else if (i.type === 'audio') stage = '<audio controls src="' + url + '"></audio>';
  else stage = '<div style="color:#a1a1aa;padding:30px">' + (ICONS[i.type] || ICONS.other) + '</div>';
  document.getElementById('rcStage').innerHTML = stage;
  document.getElementById('rcPName').innerText = i.name;
  document.getElementById('rcPKv').innerHTML =
    '<b>Condition</b><span>' + stBadge(i) + '</span><b>Details</b><span>' + escHtml(i.note || '—') + '</span>' +
    '<b>Original path</b><span class="mono">' + escHtml(i.orig_path) + '</span><b>Size · modified</b><span>' + fmtSize(i.size) + ' · ' + fmtDate(i.mtime) + '</span>' +
    '<b>Found in</b><span>' + escHtml(i.source_label) + '</span>' + (i.sha256 ? '<b>SHA-256</b><span class="mono">' + i.sha256.slice(0, 32) + '…</span>' : '');
  const rb = document.getElementById('rcPRecover');
  rb.style.display = (i.metadata_only || i.recovered) ? 'none' : '';
  const dl = document.getElementById('rcPDl');
  dl.style.display = i.metadata_only ? 'none' : '';
  dl.href = url + '?dl=1';
  document.getElementById('rcModal').classList.add('open');
}
function closePreview(){
  document.getElementById('rcModal').classList.remove('open');
  document.getElementById('rcStage').innerHTML = '';
  PREVIEW_ID = '';
}

document.getElementById('rcChips').addEventListener('click', function(e){
  const c = e.target.closest('.rc-chip');
  if (!c) return;
  FSTATE = c.dataset.state; LIMIT = PAGE; render();
});
document.getElementById('rcResults').addEventListener('click', function(e){
  const chk = e.target.closest('.rc-chk, .rc-chk-row');
  if (chk) { toggleSel(chk.dataset.id, chk.checked); return; }
  const open = e.target.closest('[data-open]');
  if (open) { e.preventDefault(); openPreview(open.dataset.open); }
});

modeChanged();
refreshDevices();
loadResults();
pollStatus();
setInterval(pollStatus, 1500);
</script>
</body>
</html>"""




DIRECT_UPLOAD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  """ + _UI_HEAD + """
  <title>Direct Phone Upload · PixelVault</title>
  <style>""" + _UI_CSS + """
    .du-grid{display:grid;grid-template-columns:minmax(0,1.08fr) minmax(0,0.92fr);gap:18px;align-items:start;width:100%}
    .du-grid > *{min-width:0}
    @media(max-width:1060px){.du-grid{grid-template-columns:minmax(0,1fr)}}
    .du-panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-md,12px);padding:20px;margin-bottom:16px;min-width:0;max-width:100%;overflow:hidden;box-shadow:var(--shadow-sm,none)}
    .du-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:16px;flex-wrap:wrap}
    .du-title{display:flex;align-items:center;gap:8px;font-weight:600;font-size:.92rem;color:var(--text)}
    .du-sub{font-size:.76rem;color:var(--text-muted);line-height:1.45}
    .du-drop{border:1.5px dashed var(--border-strong,var(--border));border-radius:10px;padding:28px 18px;text-align:center;cursor:pointer;transition:border-color .15s,background .15s;background:var(--bg-subtle,transparent)}
    .du-drop.drag,.du-drop:hover{border-color:var(--text);background:var(--surface-hover,rgba(255,255,255,.04))}
    .du-drop h3{font-size:.92rem;font-weight:600;color:var(--text);margin:8px 0 4px}
    .du-drop p{font-size:.78rem;color:var(--text-muted);margin:0 0 14px;max-width:420px;margin-left:auto;margin-right:auto}
    .du-row{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:12px;margin-bottom:14px}
    .du-row > *{min-width:0}
    @media(max-width:600px){.du-row{grid-template-columns:minmax(0,1fr)}}
    .du-label{display:block;font-size:.75rem;color:var(--text-muted);margin-bottom:6px;font-weight:500}
    .du-input,.du-select,.du-textarea{display:block;width:100%;max-width:100%;min-width:0;box-sizing:border-box;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:9px 11px;font-size:.82rem;font-family:inherit;outline:none}
    .du-input:focus,.du-select:focus,.du-textarea:focus{border-color:var(--border-strong,var(--text))}
    .du-input[type=file]{padding:6px 8px;font-size:.78rem}
    .du-textarea{min-height:130px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.76rem;line-height:1.5;resize:vertical}
    .du-bar{height:8px;border-radius:999px;background:var(--border);overflow:hidden;margin:14px 0 6px}
    .du-bar-fill{height:100%;width:0;background:var(--text);transition:width .2s}
    .du-log{max-height:220px;overflow:auto;background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:10px 12px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.74rem;line-height:1.6;color:var(--text-secondary,var(--text-muted));word-break:break-word}
    .du-ok{color:#10b981}.du-dup{color:#f59e0b}.du-err{color:#ef4444}
    .du-code{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:11px 12px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.74rem;line-height:1.55;color:var(--text);white-space:pre-wrap;word-break:break-all;overflow-wrap:anywhere;margin:8px 0}
    .du-actions{display:flex;gap:8px;flex-wrap:wrap;justify-content:center}
  </style>
</head>
<body>
<div class="app-shell">
  """ + _APP_SIDEBAR + """
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()" aria-label="Toggle menu">
          <svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg>
        </button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>Direct Phone Upload</strong></div>
      </div>
      <div class="topbar-right">
        """ + _THEME_BTN_HTML + """
        <a class="btn btn-secondary" href="/adb"><span>ADB USB Backup</span></a>
        <a class="btn btn-secondary" href="/viewer"><span>Open Explorer</span></a>
      </div>
    </header>

    <main class="app-content">
      <div class="page-head">
        <div>
          <h1>Direct Phone Upload</h1>
          <p>Upload photos, videos, documents, audio, contacts, SMS, and call logs straight from your phone or browser — no ADB or USB cable required. Every file is SHA-256 verified and saved to your private cloud vault.</p>
        </div>
        <span class="sync-pill"><span class="pulse-dot"></span><span>{% if db_only %}PostgreSQL Direct Mode{% else %}Direct HTTPS Mode{% endif %}</span></span>
      </div>

      <div class="du-grid">
        <div>
          <section class="du-panel">
            <div class="du-head">
              <div class="du-title">
                <svg class="icon" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/></svg>
                <span>Upload Files &amp; Media</span>
              </div>
              <span class="du-sub">SHA-256 verified · Deduped</span>
            </div>

            <div class="du-row">
              <div>
                <label class="du-label" for="duCategory">Category</label>
                <select id="duCategory" class="du-select">
                  {% for val, lbl in categories %}
                  <option value="{{ val }}">{{ lbl }}</option>
                  {% endfor %}
                </select>
              </div>
              <div>
                <label class="du-label" for="duDevice">Device Label (optional)</label>
                <input id="duDevice" class="du-input" type="text" placeholder="e.g. pixel_8_pro" autocomplete="off">
              </div>
            </div>

            <div id="duDrop" class="du-drop">
              <svg class="icon" style="width:28px;height:28px;opacity:.75" viewBox="0 0 24 24"><path d="M4 14.899A7 7 0 1 1 15.71 8h1.79a4.5 4.5 0 0 1 2.5 8.242"/><path d="M12 12v9"/><path d="m16 16-4-4-4 4"/></svg>
              <h3>Tap to choose files or drag &amp; drop here</h3>
              <p>Photos, videos, audio, WhatsApp/Telegram media, PDFs, docs, archives, APKs, or .vcf contacts</p>
              <div class="du-actions">
                <button type="button" class="btn btn-primary" onclick="document.getElementById('duFileInput').click()">Select Files</button>
                <button type="button" class="btn btn-secondary" onclick="document.getElementById('duFolderInput').click()">Select Folder</button>
              </div>
              <input id="duFileInput" type="file" multiple style="display:none">
              <input id="duFolderInput" type="file" webkitdirectory directory multiple style="display:none">
            </div>

            <div class="du-bar"><div id="duBarFill" class="du-bar-fill"></div></div>
            <div id="duProgressText" class="du-sub" style="margin-bottom:10px">Ready to upload</div>
            <div id="duLog" class="du-log">No uploads yet in this session.</div>
          </section>
        </div>

        <div>
          <section class="du-panel">
            <div class="du-head">
              <div class="du-title">
                <svg class="icon" viewBox="0 0 24 24"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 9 0 0 0 18 0V5"/><path d="M3 12a9 9 0 0 0 18 0"/></svg>
                <span>Structured Data (JSON)</span>
              </div>
              <span class="du-sub">Contacts, SMS, Calls</span>
            </div>
            <div class="du-row">
              <div>
                <label class="du-label" for="duJsonCat">Data Type</label>
                <select id="duJsonCat" class="du-select">
                  {% for val, lbl in json_categories %}
                  <option value="{{ val }}">{{ lbl }}</option>
                  {% endfor %}
                </select>
              </div>
              <div>
                <label class="du-label" for="duJsonFile">Or Load .json File</label>
                <input id="duJsonFile" class="du-input" type="file" accept=".json,application/json">
              </div>
            </div>
            <label class="du-label" for="duJsonBody">JSON Array / Object Payload</label>
            <textarea id="duJsonBody" class="du-textarea" placeholder='[{"name":"Alice","number":"+15551234"}]'></textarea>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-top:10px">
              <span id="duJsonMsg" class="du-sub"></span>
              <button type="button" class="btn btn-primary" onclick="uploadJsonPayload()">Upload Data</button>
            </div>
          </section>

          <section class="du-panel">
            <div class="du-head">
              <div class="du-title">
                <svg class="icon" viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/></svg>
                <span>Automated Phone Backup (Termux)</span>
              </div>
              <button type="button" class="btn btn-secondary btn-sm" onclick="copyTermuxCmd()">Copy</button>
            </div>
            <p class="du-sub" style="margin:0 0 6px">Run directly on Android in Termux over Wi-Fi/4G — backs up all categories straight to this cloud server without ADB:</p>
            <div id="duTermuxCmd" class="du-code">BACKUP_TOKEN="{{ backup_token }}" SERVER_URL="{{ server_url }}" bash &lt;(curl -fsSL "{{ server_url }}/payloads/backup.sh")</div>
            <p class="du-sub" style="margin:8px 0 0">Have a USB cable plugged into a Mac/PC? You can still use <a href="/adb" style="text-decoration:underline">ADB USB Backup</a> locally.</p>
          </section>
        </div>
      </div>
    </main>
  </div>
</div>

<script>
""" + _UI_SCRIPT + """
const logEl = document.getElementById('duLog');
const barEl = document.getElementById('duBarFill');
const txtEl = document.getElementById('duProgressText');
let firstLog = true;

function addLog(cls, msg){
  if (firstLog){ logEl.innerHTML = ''; firstLog = false; }
  const div = document.createElement('div');
  div.className = cls || '';
  div.textContent = msg;
  logEl.prepend(div);
}

function guessCategory(file){
  const sel = document.getElementById('duCategory').value;
  if (sel && sel !== 'auto') return sel;
  const name = (file.name || '').toLowerCase();
  const path = (file.webkitRelativePath || '').toLowerCase();
  const type = (file.type || '').toLowerCase();
  if (path.includes('whatsapp')) return 'WhatsApp';
  if (path.includes('telegram')) return 'Telegram';
  if (path.includes('screenshot') || name.includes('screenshot')) return 'Screenshots';
  if (name.endsWith('.vcf')) return 'contacts';
  if (name.endsWith('.apk') || name.endsWith('.xapk')) return 'APKs';
  if (name.endsWith('.zip') || name.endsWith('.7z') || name.endsWith('.rar') || name.endsWith('.tar') || name.endsWith('.gz')) return 'Archives';
  if (name.endsWith('.azw3') || name.endsWith('.fb2') || name.endsWith('.djvu')) return 'Ebooks';
  if (type.startsWith('image/')) return path.includes('dcim') ? 'DCIM' : 'Pictures';
  if (type.startsWith('video/')) return 'Movies';
  if (type.startsWith('audio/')) return 'Audio';
  if (name.endsWith('.pdf') || name.endsWith('.doc') || name.endsWith('.docx') || name.endsWith('.xls') || name.endsWith('.xlsx') || name.endsWith('.ppt') || name.endsWith('.pptx') || name.endsWith('.txt') || name.endsWith('.csv') || name.endsWith('.md')) return 'Documents';
  return 'Other';
}

async function sha256Hex(file){
  const buf = await file.arrayBuffer();
  const hash = await crypto.subtle.digest('SHA-256', buf);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2,'0')).join('');
}

async function uploadFiles(fileList){
  const files = Array.from(fileList || []);
  if (!files.length) return;
  const deviceId = document.getElementById('duDevice').value.trim();
  let ok = 0, dup = 0, fail = 0;

  for (let i = 0; i < files.length; i++){
    const f = files[i];
    const cat = guessCategory(f);
    txtEl.textContent = `Hashing & uploading ${i + 1} / ${files.length}: ${f.name}`;
    try {
      const sha = await sha256Hex(f);
      const fd = new FormData();
      fd.append('file', f, f.name);
      fd.append('sha256', sha);
      fd.append('category', cat);
      fd.append('orig_size', String(f.size));
      if (f.lastModified) fd.append('mtime', new Date(f.lastModified).toISOString());
      if (f.webkitRelativePath) fd.append('orig_path', f.webkitRelativePath);
      if (deviceId) fd.append('device_id', deviceId);

      const res = await fetch('/api/direct/upload', { method: 'POST', body: fd });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok){
        if (data.duplicate){
          dup++;
          addLog('du-dup', `[SKIP DUP] ${f.name} (${cat})`);
        } else {
          ok++;
          addLog('du-ok', `[OK ${data.storage || 'saved'}] ${f.name} → ${data.category}/${data.saved}`);
        }
      } else {
        fail++;
        addLog('du-err', `[FAIL ${res.status}] ${f.name}: ${data.error || 'Upload error'}`);
      }
    } catch (err) {
      fail++;
      addLog('du-err', `[ERROR] ${f.name}: ${err.message || err}`);
    }
    barEl.style.width = `${Math.round(((i + 1) / files.length) * 100)}%`;
  }
  txtEl.textContent = `Done — ${ok} uploaded, ${dup} duplicates skipped, ${fail} failed.`;
}

document.getElementById('duFileInput').addEventListener('change', e => uploadFiles(e.target.files));
document.getElementById('duFolderInput').addEventListener('change', e => uploadFiles(e.target.files));
document.getElementById('duJsonFile').addEventListener('change', async e => {
  const f = e.target.files && e.target.files[0];
  if (f) document.getElementById('duJsonBody').value = await f.text();
});

const drop = document.getElementById('duDrop');
drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('drag'); });
drop.addEventListener('dragleave', () => drop.classList.remove('drag'));
drop.addEventListener('drop', e => { e.preventDefault(); drop.classList.remove('drag'); uploadFiles(e.dataTransfer.files); });

async function uploadJsonPayload(){
  const msgEl = document.getElementById('duJsonMsg');
  const cat = document.getElementById('duJsonCat').value;
  const raw = document.getElementById('duJsonBody').value.trim();
  const deviceId = document.getElementById('duDevice').value.trim();
  if (!raw){ msgEl.textContent = 'Paste JSON or select a file first.'; return; }
  let parsed;
  try { parsed = JSON.parse(raw); }
  catch (err){ msgEl.textContent = 'Invalid JSON: ' + err.message; return; }

  const payload = { category: cat, data: parsed, device: deviceId || 'browser_direct' };
  if (deviceId) payload.device_id = deviceId;
  msgEl.textContent = 'Uploading…';
  try {
    const res = await fetch('/api/direct/upload/json', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.ok){
      msgEl.textContent = `Uploaded ${data.count} record(s) to ${data.storage || 'vault'}.`;
      addLog('du-ok', `[JSON OK] ${cat} → ${data.saved} (${data.count} records)`);
    } else {
      msgEl.textContent = data.error || 'Upload failed.';
      addLog('du-err', `[JSON FAIL] ${cat}: ${data.error || res.status}`);
    }
  } catch (err) {
    msgEl.textContent = err.message || 'Network error.';
  }
}

function copyTermuxCmd(){
  const txt = document.getElementById('duTermuxCmd').textContent;
  navigator.clipboard.writeText(txt).then(() => addLog('du-ok', '[COPIED] Termux backup command copied.'));
}
</script>
</body>
</html>"""


# ── Entry point ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    public_url = get_ngrok_url()

    url_file = _BASE_DIR / "ngrok_url.txt"

    if public_url:
        url_file.write_text(public_url + "\n")
        print(f"""
  ╔══════════════════════════════════════════════════════════════╗
  ║      Android Full-Backup Server  —  ngrok active            ║
  ╠══════════════════════════════════════════════════════════════╣
  ║  Public URL   :  {public_url}
  ║  Dashboard    :  {public_url}/
  ║  Sign In      :  {public_url}/login
  ║  Sign Up      :  {public_url}/signup
  ║  File upload  :  {public_url}/upload         (POST multipart)
  ║  JSON upload  :  {public_url}/upload/json    (POST JSON)
  ║  Gallery      :  {public_url}/files
  ║  Report       :  {public_url}/report
  ║  Auth mode    :  Per-user login + X-Backup-Token ✓
  ╠══════════════════════════════════════════════════════════════╣
  ║  Paste Public URL into WAN_SERVER_URL in the .ino file       ║
  ║  URL saved → {url_file}
  ╚══════════════════════════════════════════════════════════════╝
""")
    else:
        print("""
  ╔══════════════════════════════════════════════════════════════╗
  ║  [!] ngrok NOT detected on 127.0.0.1:4040                   ║
  ║      Start ngrok FIRST:  ngrok http 8019                    ║
  ║      Then restart this server.                              ║
  ╚══════════════════════════════════════════════════════════════╝
""")

    app.run(host="0.0.0.0", port=PORT, debug=False)
