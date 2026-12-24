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
import zipfile
import threading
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

from flask import (
    Flask, request, jsonify, g, session,
    redirect, url_for,
    send_from_directory, send_file,
    render_template_string, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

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
PAYLOAD_DIR   = _PROJECT_ROOT / "esp32" / "client"
APK_DIR       = _PROJECT_ROOT / "esp32" / "client" / "apk"
PORT          = int(os.environ.get("PORT", "8019"))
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

(BACKUP_DIR / "users").mkdir(parents=True, exist_ok=True)
(BACKUP_DIR / "reports").mkdir(parents=True, exist_ok=True)
PAYLOAD_DIR.mkdir(parents=True, exist_ok=True)
APK_DIR.mkdir(parents=True, exist_ok=True)

_REPORT_DIR   = BACKUP_DIR / "reports"
_LOG_FILE     = _REPORT_DIR / "transfer.log"

# ── Logging ────────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-7s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(str(_LOG_FILE), encoding="utf-8"),
    ],
)
log = logging.getLogger("server")

# ── Flask app ──────────────────────────────────────────────────────────────────

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
app.config["MAX_CONTENT_LENGTH"] = (MAX_FILE_MB + 10) * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SESSION_COOKIE_SECURE", "0").lower() in ("1", "true", "yes")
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

def _load_users() -> dict:
    with _USERS_LOCK:
        if not USERS_FILE.exists():
            return {}
        try:
            data = json.loads(USERS_FILE.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

def _save_users(users: dict) -> None:
    with _USERS_LOCK:
        tmp = USERS_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(users, indent=2), encoding="utf-8")
        os.replace(str(tmp), str(USERS_FILE))

def _find_user_by_token(token: str):
    if not token:
        return None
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
    (root / "reports").mkdir(parents=True, exist_ok=True)
    return root

def _append_activity_for(root: Path, user_id: str, username: str, action: str, detail: str = "") -> None:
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
    """Prevent browsers/proxies from caching user-scoped responses across sessions."""
    if not request.path.startswith("/payloads/") and not request.path.startswith("/apk/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response

def _load_manifest_for(root: Path) -> dict[str, str]:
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
    g_json = BACKUP_DIR / "reports" / "acquisition_report.json"
    g_json.parent.mkdir(parents=True, exist_ok=True)
    g_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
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

# ── Auth decorators ────────────────────────────────────────────────────────────

def require_token(fn):
    """Authenticate upload requests via per-user X-Backup-Token (or scoped legacy UPLOAD_TOKEN)."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        provided = request.headers.get("X-Backup-Token", "").strip()
        user = _find_user_by_token(provided)
        if user:
            g.user = user
            g.backup_root = _user_root(user["user_id"])
            return fn(*args, **kwargs)
        if UPLOAD_TOKEN and hmac.compare_digest(provided, UPLOAD_TOKEN):
            g.user = {"username": "legacy", "user_id": "legacy"}
            g.backup_root = _user_root("legacy")
            return fn(*args, **kwargs)
        log.warning("Upload auth failure from %s", request.remote_addr)
        return jsonify({"ok": False, "error": "Unauthorized — valid X-Backup-Token required"}), 401
    return wrapper

def require_login(fn):
    """Protect browser dashboard/gallery/API routes with strict session + user_id validation."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        uname = session.get("username", "")
        uid   = session.get("user_id", "")
        users = _load_users()
        info  = users.get(uname)
        if not uname or not uid or not info or info.get("user_id") != uid:
            session.clear()
            accept = request.headers.get("Accept", "")
            report_as_json = request.path == "/report" and (
                request.args.get("format") == "json" or "text/html" not in accept
            )
            if request.path.startswith("/api/") or report_as_json:
                return jsonify({"ok": False, "error": "Unauthorized — login required"}), 401
            return redirect(url_for("login"))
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

    # Duplicate check (skip if same SHA already received for this user)
    user_sha_index = _load_manifest_for(g.backup_root)
    if client_sha in user_sha_index:
        return jsonify({"ok": True, "duplicate": True,
                        "saved": user_sha_index[client_sha]}), 200

    raw_category = request.form.get("category", "Other")
    subdir       = _resolve_file_category(raw_category)
    safe_name    = _safe_filename(f.filename)
    ts           = datetime.now().strftime("%Y%m%d_%H%M%S")
    uid          = uuid.uuid4().hex[:8]
    stored_name  = f"{ts}_{uid}_{safe_name}"
    dest_path    = g.backup_root / subdir / stored_name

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

    _append_manifest_for(g.backup_root, server_sha, f"{subdir}/{stored_name}")
    _append_csv_for(g.backup_root, {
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
    _append_activity_for(
        g.backup_root,
        g.user["user_id"],
        g.user["username"],
        "upload_file",
        f"{subdir}/{stored_name} ({size_bytes // 1024} KB)",
    )
    _refresh_global_report()

    log.info("[%s] FILE  %-16s → %-26s (%d KB)", g.user["username"], safe_name[:16], f"{subdir}/", size_bytes // 1024)
    return jsonify({"ok": True, "saved": stored_name,
                    "category": subdir, "sha256": server_sha}), 200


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
    dest.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "category":    category,
        "device":      body.get("device", "unknown"),
        "received_at": datetime.utcnow().isoformat() + "Z",
        "count":       len(data) if isinstance(data, list) else 1,
        "data":        data,
    }
    dest.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    if category == "contacts" and isinstance(data, list) and data:
        vcf_dest = g.backup_root / subdir / f"contacts_{ts}.vcf"
        _write_contacts_vcf(data, vcf_dest)

    sha = hashlib.sha256(dest.read_bytes()).hexdigest()
    _append_manifest_for(g.backup_root, sha, f"{subdir}/{fname}")

    count = payload["count"]
    _append_activity_for(
        g.backup_root,
        g.user["user_id"],
        g.user["username"],
        "upload_json",
        f"{subdir}/{fname} ({count} records)",
    )
    _refresh_global_report()
    log.info("[%s] JSON  %-16s → %-26s (%d records)", g.user["username"], category, f"{subdir}/", count)
    return jsonify({"ok": True, "saved": fname, "category": subdir,
                    "count": count, "sha256": sha}), 200


# ══════════════════════════════════════════════════════════════════════════════
# AUTH ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        uname = request.form.get("username", "").strip().lower()
        pw    = request.form.get("password", "")
        users = _load_users()
        user  = users.get(uname)
        if user and check_password_hash(user["password_hash"], pw):
            session.clear()
            session.permanent = True
            session["username"] = uname
            session["user_id"]  = user["user_id"]
            root = _user_root(user["user_id"])
            _append_activity_for(root, user["user_id"], uname, "login", "Signed in to vault")
            return redirect(url_for("dashboard"))
        error = "Invalid username or password."
    return render_template_string(AUTH_HTML, mode="login", error=error)


@app.route("/signup", methods=["GET", "POST"])
def signup():
    error = ""
    if request.method == "POST":
        uname = request.form.get("username", "").strip().lower()
        pw    = request.form.get("password", "")
        if not re.fullmatch(r"[a-z0-9_-]{3,32}", uname):
            error = "Username must be 3-32 chars (a-z, 0-9, _, -)."
        elif len(pw) < 6:
            error = "Password must be at least 6 characters."
        else:
            users = _load_users()
            if uname in users:
                error = "Username already exists."
            else:
                uid = "u_" + secrets.token_hex(6)
                users[uname] = {
                    "user_id":       uid,
                    "password_hash": generate_password_hash(pw),
                    "backup_token":  secrets.token_urlsafe(24),
                    "created_at":    datetime.utcnow().isoformat() + "Z",
                }
                _save_users(users)
                root = _user_root(uid)
                _append_activity_for(root, uid, uname, "signup", "Provisioned isolated vault")
                session.clear()
                session.permanent = True
                session["username"] = uname
                session["user_id"]  = uid
                log.info("New user registered: %s (%s)", uname, uid)
                return redirect(url_for("dashboard"))
    return render_template_string(AUTH_HTML, mode="signup", error=error)


@app.route("/logout", methods=["GET"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/account/rotate-token", methods=["POST"])
@require_login
def rotate_token():
    users = _load_users()
    uname = g.user["username"]
    if uname in users:
        users[uname]["backup_token"] = secrets.token_urlsafe(24)
        _save_users(users)
        _append_activity_for(g.backup_root, g.user["user_id"], uname, "rotate_token", "Rotated X-Backup-Token")
    return redirect(url_for("dashboard"))


@app.route("/account/delete-all", methods=["POST"])
@require_login
def delete_all_backups():
    """Delete all backed-up files, recovered media, and reports for the signed-in user."""
    if g.backup_root.exists():
        for child in list(g.backup_root.iterdir()):
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)
    (g.backup_root / "reports").mkdir(parents=True, exist_ok=True)
    _append_activity_for(g.backup_root, g.user["user_id"], g.user["username"], "delete_all", "Purged all user vault data")
    _refresh_global_report()
    log.info("[%s] Deleted all backed-up data.", g.user["username"])
    return redirect(url_for("dashboard", deleted="1"))


# ══════════════════════════════════════════════════════════════════════════════
# DASHBOARD ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "max_file_mb": MAX_FILE_MB}), 200


def _collect_groups(root: Path) -> dict:
    """Per-category file counts for the signed-in user's vault."""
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

    total    = sum(len(v) for v in groups.values())
    total_mb = sum(
        (g.backup_root / cat / fname).stat().st_size
        for cat, fnames in groups.items()
        for fname in fnames
    ) / 1_048_576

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

    selected = request.args.get("category", "").strip()
    all_valid = {sub for _, dirs in sections for sub in dirs}
    if selected not in all_valid:
        selected = next((sub for _, dirs in sections for sub in dirs if cat_counts.get(sub, 0) > 0), "camera_dcim")

    d = g.backup_root / selected
    items = []
    if d.exists():
        for p in sorted(d.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
            if not p.is_file():
                continue
            st = p.stat()
            ext = p.suffix.lower().lstrip(".")
            items.append({
                "name": p.name,
                "ext": ext,
                "size_kb": round(st.st_size / 1024, 1),
                "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
            })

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
    if ".." in file_id or file_id.startswith("/"):
        abort(400)
    candidate = g.backup_root / file_id
    try:
        candidate.resolve().relative_to(g.backup_root.resolve())
    except ValueError:
        abort(403)
    if not candidate.exists() or not candidate.is_file():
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
    if ".." in file_id or file_id.startswith("/"):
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
            abort(404)
        candidate = found
    try:
        candidate.resolve().relative_to(g.backup_root.resolve())
    except ValueError:
        abort(403)
    return send_from_directory(str(candidate.parent), candidate.name, as_attachment=True)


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
    manifest_idx = _load_manifest_for(g.backup_root)

    # Latest device_info summary
    dev_summary = {}
    dev_dir = g.backup_root / "device_info"
    if dev_dir.exists():
        dev_files = sorted(dev_dir.glob("device_info_*.json"), reverse=True)
        if dev_files:
            try:
                d = json.loads(dev_files[0].read_text(encoding="utf-8"))
                rows = d.get("data") or []
                if rows and isinstance(rows[0], dict):
                    dev_summary = rows[0]
            except Exception:
                pass

    manifest_path = g.backup_root / "reports" / "sha256_manifest.txt"
    manifest_sig = hashlib.sha256(manifest_path.read_bytes()).hexdigest() if manifest_path.exists() else hashlib.sha256(b"empty").hexdigest()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    story = [
        Paragraph("<b>PixelVault — Forensic Acquisition Report</b>", styles["Title"]),
        Spacer(1, 6),
        Paragraph(f"Generated: {rep['generated']} &nbsp;|&nbsp; Operator: <b>{rep['user']}</b> ({rep['user_id']})", styles["Normal"]),
        Spacer(1, 12),
    ]

    meta_rows = [
        ["Field", "Value"],
        ["Operator / Account", f"{rep['user']} ({rep['user_id']})"],
        ["Device Model", f"{dev_summary.get('manufacturer', '')} {dev_summary.get('model', 'Unknown')}".strip()],
        ["Android / API", f"{dev_summary.get('android_version', dev_summary.get('android', 'N/A'))} (API {dev_summary.get('api_level', 'N/A')})"],
        ["Build Fingerprint", str(dev_summary.get("fingerprint", "N/A"))[:72]],
        ["Total Files", str(rep["totals"]["files"])],
        ["Total Size", f"{rep['totals']['size_mb']} MB"],
        ["Verified SHA-256 Hashes", str(rep["totals"]["known_hashes"])],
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
            exif_meta = _extract_exif_meta(p)
            items.append({
                "category": sub,
                "name": p.name,
                "url": f"/download/{sub}/{p.name}",
                **exif_meta,
            })
            if len(items) >= 400:
                break
        if len(items) >= 400:
            break
    items.sort(key=lambda x: (x["lat"] is None, x["taken_at"]), reverse=False)
    return jsonify({"items": items, "with_gps": sum(1 for i in items if i["lat"] is not None)}), 200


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
        "records": (sms_out + calls_out)[:1500],
    }), 200


@app.route("/analytics", methods=["GET"])
@require_login
def analytics_page():
    shell = _shell_context()
    return render_template_string(ANALYTICS_HTML, nav="analytics", **shell)


def _carve_raw_bytes(data: bytes, root: Path) -> list[dict]:
    """Carve JPEG, PNG, and MP4 signatures from a raw binary image/dump."""
    carved: list[dict] = []
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    existing = _load_manifest_for(root)

    def _save_carved(blob: bytes, ext: str, subdir: str):
        if len(blob) < 1024 or len(blob) > 50 * 1024 * 1024:
            return
        sha = hashlib.sha256(blob).hexdigest()
        if sha in existing:
            return
        existing[sha] = f"{subdir}/carved_{ts}_{len(carved)+1}.{ext}"
        fname = f"carved_{ts}_{uuid.uuid4().hex[:6]}.{ext}"
        dest = root / subdir / fname
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(blob)
        _append_manifest_for(root, sha, f"{subdir}/{fname}")
        _append_csv_for(root, {
            "timestamp": ts, "original_name": fname, "saved_name": fname,
            "category": subdir, "size_bytes": len(blob), "orig_size": len(blob),
            "sha256": sha, "client_mtime": "", "orig_path": "raw_carve",
        })
        carved.append({"name": fname, "category": subdir, "size_kb": round(len(blob) / 1024, 1), "sha256": sha})

    # JPEG carving (FF D8 FF ... FF D9)
    pos = 0
    while len(carved) < 200:
        start = data.find(b"\xff\xd8\xff", pos)
        if start == -1:
            break
        end = data.find(b"\xff\xd9", start + 3)
        if end == -1 or (end - start) > 20 * 1024 * 1024:
            pos = start + 3
            continue
        _save_carved(data[start:end + 2], "jpg", "recovery/photos")
        pos = end + 2

    # PNG carving (89 50 4E 47 0D 0A 1A 0A ... IEND AE 42 60 82)
    pos = 0
    png_end_sig = b"IEND\xaeB`\x82"
    while len(carved) < 250:
        start = data.find(b"\x89PNG\r\n\x1a\n", pos)
        if start == -1:
            break
        end = data.find(png_end_sig, start + 8)
        if end == -1 or (end - start) > 20 * 1024 * 1024:
            pos = start + 8
            continue
        _save_carved(data[start:end + len(png_end_sig)], "png", "recovery/photos")
        pos = end + len(png_end_sig)

    return carved


@app.route("/carve", methods=["GET"])
@require_login
def carve_page():
    shell = _shell_context()
    return render_template_string(CARVE_HTML, nav="carve", **shell)


@app.route("/api/carve", methods=["POST"])
@require_login
def api_carve():
    """Carve JPEG/PNG photos from an uploaded raw SD/storage dump (.img/.raw/.dd/.bin)."""
    if "file" not in request.files:
        return jsonify({"ok": False, "error": "Missing raw image file"}), 400
    f = request.files["file"]
    raw = f.read(150 * 1024 * 1024)
    carved = _carve_raw_bytes(raw, g.backup_root)
    _append_activity_for(g.backup_root, g.user["user_id"], g.user["username"], "raw_carve", f"{len(carved)} carved from {f.filename}")
    return jsonify({"ok": True, "count": len(carved), "carved": carved}), 200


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


@app.route("/download/zip", methods=["GET"])
@require_login
def download_zip():
    """Stream the logged-in user's backup folder as a ZIP (optionally AES-256 encrypted with ?password=)."""
    sub = request.args.get("category", "").strip()
    pwd = request.args.get("password", "").strip()
    if sub:
        if ".." in sub or sub.startswith("/"):
            abort(400)
        root = (g.backup_root / sub).resolve()
        try:
            root.relative_to(g.backup_root.resolve())
        except ValueError:
            abort(403)
        if not root.exists():
            return jsonify({"error": f"Category '{sub}' not found"}), 404
        zip_name = f"{g.user['username']}_{sub.replace('/', '_')}.zip"
    else:
        root = g.backup_root
        zip_name = f"{g.user['username']}_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.zip"
    _append_activity_for(g.backup_root, g.user["user_id"], g.user["username"], "download_zip", f"{sub or 'all'}{' (encrypted)' if pwd else ''}")

    buf = io.BytesIO()
    if pwd and pyzipper is not None:
        with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
            zf.setpassword(pwd.encode("utf-8"))
            for path in root.rglob("*"):
                if not path.is_file() or "reports" in path.parts:
                    continue
                zf.write(path, path.relative_to(g.backup_root))
    else:
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            for path in root.rglob("*"):
                if not path.is_file() or "reports" in path.parts:
                    continue
                zf.write(path, path.relative_to(g.backup_root))
    buf.seek(0)

    log.info("[%s] ZIP download requested: %s (encrypted=%s)", g.user["username"], zip_name, bool(pwd))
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
<meta name="viewport" content="width=device-width,initial-scale=1">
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
"""

_UI_SCRIPT = """
function toggleAppSidebar(){
  var s = document.getElementById('appSidebar');
  var b = document.getElementById('sbBackdrop');
  if(s) s.classList.toggle('open');
  if(b) b.classList.toggle('open');
}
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
      <a class="sb-link {{ 'active' if nav == 'restore' else '' }}" href="/restore">
        <span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/></svg><span>Restore Vault</span></span>
      </a>
      <div class="sb-sec">Quick Channels</div>
      {% for ch in ['camera_dcim', 'contacts', 'sms', 'call_logs', 'whatsapp', 'recovery/photos'] %}
      <a class="sb-link" href="/viewer?category={{ ch }}">
        <span class="sb-link-l"><span style="text-transform:capitalize">{{ ch.replace('_', ' ').replace('/', ' · ') }}</span></span>
        <span class="sb-pill">{{ groups.get(ch, {}).get('count', 0) }}</span>
      </a>
      {% endfor %}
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
  height:10px;border-radius:999px;background:var(--bg-muted);
  overflow:hidden;display:flex;gap:2px;margin-bottom:14px;
}
.dist-seg{height:100%;transition:opacity .15s;min-width:4px}
.dist-seg:hover{opacity:.75}
.dist-legend{display:flex;flex-wrap:wrap;gap:14px}
.legend-item{display:flex;align-items:center;gap:6px;font-size:.76rem;color:var(--text-secondary)}
.legend-swatch{width:8px;height:8px;border-radius:2px}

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
              {% set shades = ['var(--text)', 'var(--text-secondary)', 'var(--text-muted)', 'var(--border-strong)'] %}
              {% for subdir, info in groups.items() if info.count > 0 %}
                {% set pct = ((info.count / grand_count) * 100)|round(1) %}
                <div class="dist-seg" style="width:{{ pct }}%;background:{{ shades[loop.index0 % 4] }}" data-tooltip="{{ subdir }}: {{ info.count }} files ({{ pct }}%)"></div>
              {% endfor %}
            </div>
            <div class="dist-legend">
              {% for subdir, info in groups.items() if info.count > 0 %}
                {% if loop.index <= 8 %}
                <div class="legend-item">
                  <span class="legend-swatch" style="background:{{ shades[loop.index0 % 4] }}"></span>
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
.panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-md);box-shadow:var(--shadow-sm);overflow:auto}
.panel + .panel{margin-top:16px}
.panel-head{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:16px 16px 0}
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
.map-stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}
.map-panel{
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-lg);padding:14px;box-shadow:var(--shadow-sm);margin-bottom:18px;
}
#map{height:430px;border-radius:var(--radius-md);border:1px solid var(--border);z-index:1;background:var(--bg-muted)}
[data-theme="dark"] #map .leaflet-tile-pane{filter:brightness(.88) contrast(1.06) saturate(.85)}
.exif-bar{
  display:flex;align-items:center;justify-content:space-between;
  gap:10px;flex-wrap:wrap;margin-bottom:14px;
}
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
.exif-foot{
  display:flex;align-items:center;justify-content:space-between;gap:8px;
  margin-top:auto;padding-top:8px;border-top:1px solid var(--border);font-size:.72rem;
}
.gps-link{
  color:var(--text);font-family:var(--font-mono);font-size:.7rem;font-weight:500;
  text-decoration:none;cursor:pointer;background:none;border:none;padding:0;
}
.gps-link:hover{text-decoration:underline}
.empty-state{
  grid-column:1/-1;padding:42px 24px;text-align:center;
  background:var(--surface);border:1px dashed var(--border-strong);
  border-radius:var(--radius-lg);color:var(--text-muted);font-size:.84rem;
}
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
        <div class="stat"><div class="stat-lbl">Photos Scanned</div><div id="exTotal" class="stat-val tabular">0</div></div>
        <div class="stat"><div class="stat-lbl">GPS Tagged</div><div id="exGps" class="stat-val tabular" style="color:#059669">0</div></div>
        <div class="stat"><div class="stat-lbl">Camera Models</div><div id="exCams" class="stat-val tabular">0</div></div>
        <div class="stat"><div class="stat-lbl">Without GPS</div><div id="exNoGps" class="stat-val tabular">0</div></div>
      </section>

      <section class="map-panel">
        <div id="map"></div>
      </section>

      <div class="exif-bar">
        <input id="exifSearch" class="input" type="search" placeholder="Filter by filename, camera, or date…" oninput="renderExif()" style="width:280px;max-width:100%">
        <div class="seg-ctrl">
          <button type="button" class="seg-btn active" id="btnExifAll" onclick="setExifFilter('all')">All Photos</button>
          <button type="button" class="seg-btn" id="btnExifGps" onclick="setExifFilter('gps')">GPS Tagged Only</button>
        </div>
      </div>
      <div id="exifGrid" class="exif-grid"></div>
    </main>
  </div>
</div>
<script>
""" + _UI_SCRIPT + """
let EXIF_ITEMS = [];
let EXIF_FILTER = 'all';
let LEAFLET_MAP = null;

function esc(s){
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function setExifFilter(mode){
  EXIF_FILTER = mode;
  document.getElementById('btnExifAll').classList.toggle('active', mode === 'all');
  document.getElementById('btnExifGps').classList.toggle('active', mode === 'gps');
  renderExif();
}

function focusGps(lat, lon){
  if (LEAFLET_MAP) {
    LEAFLET_MAP.setView([lat, lon], 15);
    window.scrollTo({top: 0, behavior: 'smooth'});
  }
}

function renderExif(){
  const grid = document.getElementById('exifGrid');
  const q = (document.getElementById('exifSearch').value || '').toLowerCase();
  const shown = EXIF_ITEMS.filter(function(i){
    if (EXIF_FILTER === 'gps' && (i.lat === null || i.lon === null)) return false;
    if (q && !(i.name + ' ' + i.camera + ' ' + i.taken_at + ' ' + i.category).toLowerCase().includes(q)) return false;
    return true;
  });
  if (!shown.length) {
    grid.innerHTML = '<div class="empty-state">' +
      (EXIF_ITEMS.length ? 'No photos match the current filter. Try switching to <strong>All Photos</strong>.' : 'No photos in your vault yet. Back up Camera Roll or Recovery photos and click <strong>Rescan</strong>.') +
      '</div>';
    return;
  }
  grid.innerHTML = shown.map(function(it){
    const hasGps = it.lat !== null && it.lon !== null;
    const osmUrl = hasGps ? ('https://www.openstreetmap.org/?mlat=' + it.lat + '&mlon=' + it.lon + '#map=15/' + it.lat + '/' + it.lon) : '';
    return '<div class="exif-card">' +
      '<a class="exif-thumb" href="' + esc(it.url) + '" target="_blank">' +
        '<img src="' + esc(it.url) + '" loading="lazy" alt="' + esc(it.name) + '">' +
        '<span class="exif-tag ' + (hasGps ? 'gps' : '') + '">' + (hasGps ? 'GPS' : esc(it.category.replace('_', ' '))) + '</span>' +
      '</a>' +
      '<div class="exif-body">' +
        '<div class="exif-name" title="' + esc(it.name) + '">' + esc(it.name) + '</div>' +
        '<div class="exif-meta-row"><span>' + esc(it.camera || 'Unknown camera') + '</span><span class="mono">' + esc(it.resolution || '') + '</span></div>' +
        '<div class="mono" style="font-size:.7rem;color:var(--text-muted)">' + esc(it.taken_at) + '</div>' +
        '<div class="exif-foot">' +
          (hasGps
            ? '<button type="button" class="gps-link" onclick="focusGps(' + it.lat + ',' + it.lon + ')">' + it.lat + ', ' + it.lon + '</button><a href="' + osmUrl + '" target="_blank" style="color:var(--text-secondary);text-decoration:underline">OSM ↗</a>'
            : '<span style="color:var(--text-muted)">No GPS tag</span><a href="' + esc(it.url) + '" download style="color:var(--text-secondary);text-decoration:underline">Download</a>') +
        '</div>' +
      '</div></div>';
  }).join('');
}

(async function(){
  const summary = document.getElementById('gpsSummary');
  try {
    const res = await fetch('/api/exif');
    const data = await res.json();
    EXIF_ITEMS = data.items || [];
    const gpsCount = data.with_gps || 0;
    const camSet = new Set(EXIF_ITEMS.map(i => i.camera).filter(Boolean));
    document.getElementById('exTotal').innerText = EXIF_ITEMS.length;
    document.getElementById('exGps').innerText = gpsCount;
    document.getElementById('exCams').innerText = camSet.size;
    document.getElementById('exNoGps').innerText = Math.max(0, EXIF_ITEMS.length - gpsCount);
    if (data.error) {
      summary.innerText = 'Error: ' + data.error + ' — restart the server via ./start.sh so .venv is used.';
    } else {
      summary.innerText = EXIF_ITEMS.length + ' photo(s) indexed across camera, gallery, messaging & recovery · ' + gpsCount + ' plotted on map.';
    }
    if (typeof L !== 'undefined') {
      LEAFLET_MAP = L.map('map').setView([20.5937, 78.9629], 4);
      L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {maxZoom: 19, attribution: '© OpenStreetMap'}).addTo(LEAFLET_MAP);
      const bounds = [];
      for (const it of EXIF_ITEMS) {
        if (it.lat !== null && it.lon !== null) {
          bounds.push([it.lat, it.lon]);
          L.marker([it.lat, it.lon]).addTo(LEAFLET_MAP).bindPopup(
            '<div style="font-size:12px;line-height:1.45"><b>' + esc(it.name) + '</b><br>' +
            esc(it.camera || 'Unknown camera') + '<br>' +
            esc(it.taken_at) + '<br>' +
            '<a href="' + esc(it.url) + '" target="_blank">Open photo ↗</a></div>'
          );
        }
      }
      if (bounds.length) LEAFLET_MAP.fitBounds(bounds, {padding: [30, 30]});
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
.filters{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px}
.data-table{width:100%;border-collapse:collapse;font-size:.8rem}
.data-table th,.data-table td{padding:9px 10px;border-bottom:1px solid var(--border);text-align:left}
.data-table th{color:var(--text-muted);font-weight:600}
</style>
</head>
<body>
<div id="sbBackdrop" class="sb-backdrop" onclick="toggleAppSidebar()"></div>
<div class="app-shell">
""" + _APP_SIDEBAR + """
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()"><svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg></button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>Comms Analytics</strong></div>
      </div>
      <div class="topbar-right">""" + _THEME_BTN_HTML + """</div>
    </header>
    <main class="app-content">
      <div class="page-head"><div><h1>SMS &amp; Call Log Analytics</h1><p>Filter communications by number, direction, or call duration.</p></div></div>
      <section class="stats">
        <div class="stat"><div class="stat-lbl">Total SMS</div><div id="stSms" class="stat-val tabular">0</div></div>
        <div class="stat"><div class="stat-lbl">Total Calls</div><div id="stCalls" class="stat-val tabular">0</div></div>
        <div class="stat"><div class="stat-lbl">Call Duration</div><div id="stDur" class="stat-val tabular">0m</div></div>
        <div class="stat"><div class="stat-lbl">Unique Contacts</div><div id="stTop" class="stat-val tabular">0</div></div>
      </section>
      <section class="panel" style="margin-bottom:18px">
        <div class="panel-head"><div class="panel-title">Top Contacted Numbers</div></div>
        <div id="topList" style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px"></div>
      </section>
      <section class="panel">
        <div class="filters">
          <input id="qNum" class="input" placeholder="Search number, name, or message…" oninput="renderRows()" style="flex:1;min-width:200px">
          <select id="qKind" class="input" onchange="renderRows()"><option value="">All (SMS &amp; Calls)</option><option value="sms">SMS only</option><option value="call">Calls only</option></select>
          <input id="qMinDur" class="input" type="number" min="0" placeholder="Min duration (sec)" oninput="renderRows()" style="width:160px">
        </div>
        <div style="overflow-x:auto">
          <table class="data-table">
            <thead><tr><th>Kind</th><th>Direction</th><th>Contact / Number</th><th>Date</th><th>Details</th></tr></thead>
            <tbody id="commsBody"></tbody>
          </table>
        </div>
      </section>
    </main>
  </div>
</div>
<script>
""" + _UI_SCRIPT + """
let ALL_RECS = [];
function renderRows(){
  const q = document.getElementById('qNum').value.toLowerCase();
  const k = document.getElementById('qKind').value;
  const md = parseInt(document.getElementById('qMinDur').value || '0', 10);
  const tbody = document.getElementById('commsBody');
  const filtered = ALL_RECS.filter(r => {
    if (k && r.kind !== k) return false;
    if (md > 0 && r.duration < md) return false;
    if (q && !(r.number + ' ' + r.name + ' ' + r.body + ' ' + r.direction).toLowerCase().includes(q)) return false;
    return true;
  }).slice(0, 400);
  tbody.innerHTML = filtered.map(r => '<tr><td class="mono">' + r.kind.toUpperCase() + '</td><td class="mono">' + r.direction + '</td><td><strong>' + (r.name || '') + '</strong> <span class="mono">' + r.number + '</span></td><td class="mono">' + r.date + '</td><td>' + (r.body || '').replace(/</g,'&lt;').slice(0,120) + '</td></tr>').join('') || '<tr><td colspan="5">No matching records.</td></tr>';
}
(async function(){
  const res = await fetch('/api/analytics');
  const d = await res.json();
  document.getElementById('stSms').innerText = d.sms_count || 0;
  document.getElementById('stCalls').innerText = d.calls_count || 0;
  document.getElementById('stDur').innerText = Math.round((d.total_call_seconds || 0) / 60) + 'm';
  document.getElementById('stTop').innerText = (d.top_contacts || []).length;
  document.getElementById('topList').innerHTML = (d.top_contacts || []).map(t => '<button class="btn btn-secondary btn-sm" onclick="document.getElementById(\\'qNum\\').value=\\'' + (t.number||'').replace(/'/g,'') + '\\';renderRows()">' + (t.name || t.number) + ' (' + (t.sms + t.calls) + ')</button>').join('');
  ALL_RECS = d.records || [];
  renderRows();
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
.cv-panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-lg);padding:22px;box-shadow:var(--shadow-sm)}
.dropzone{
  display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;
  padding:42px 24px;border:1.5px dashed var(--border-strong);border-radius:var(--radius-md);
  background:var(--bg-subtle);cursor:pointer;transition:border-color .15s,background-color .15s;
}
.dropzone:hover,.dropzone.drag{border-color:var(--text);background:var(--surface-hover)}
.dz-icon{
  width:46px;height:46px;border-radius:var(--radius-md);border:1px solid var(--border);
  background:var(--surface);display:flex;align-items:center;justify-content:center;margin-bottom:12px;color:var(--text);
}
.dz-title{font-size:.92rem;font-weight:600;color:var(--text)}
.dz-sub{font-size:.78rem;color:var(--text-muted);margin-top:4px}
.dz-file{margin-top:12px;font-family:var(--font-mono);font-size:.76rem;color:var(--text);background:var(--surface);border:1px solid var(--border);border-radius:999px;padding:4px 12px;display:none}
.sig-row{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}
.sig-pill{font-family:var(--font-mono);font-size:.7rem;padding:4px 9px;border-radius:999px;border:1px solid var(--border);background:var(--bg-muted);color:var(--text-secondary)}
.cv-bar{height:4px;border-radius:999px;background:var(--bg-muted);overflow:hidden;margin-top:14px;display:none}
.cv-bar-fill{height:100%;width:40%;background:var(--text);animation:cvSlide 1.2s ease-in-out infinite}
@keyframes cvSlide{0%{transform:translateX(-110%)}100%{transform:translateX(350%)}}
.step-list{display:flex;flex-direction:column;gap:12px;margin-top:10px}
.step-item{display:flex;gap:10px;align-items:flex-start;font-size:.8rem;color:var(--text-secondary);line-height:1.45}
.step-num{
  width:22px;height:22px;border-radius:50%;background:var(--bg-muted);border:1px solid var(--border);
  display:flex;align-items:center;justify-content:center;font-size:.7rem;font-weight:700;color:var(--text);flex-shrink:0;
}
.cv-result{margin-top:18px;display:none}
.cv-banner{
  display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;
  padding:12px 14px;border-radius:var(--radius-md);border:1px solid rgba(5,150,105,.35);
  background:rgba(5,150,105,.08);color:#059669;font-size:.84rem;font-weight:600;margin-bottom:12px;
}
.cv-banner.err{border-color:rgba(220,38,38,.35);background:rgba(220,38,38,.08);color:#dc2626}
@media(max-width:960px){.cv-layout{grid-template-columns:1fr}}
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
          <p>Scan binary disk images or raw dumps for deleted JPEG &amp; PNG file signatures and save recovered artifacts with SHA-256 verification.</p>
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
              <div class="dz-sub">Supports .img, .dd, .raw, .bin binary dumps · Max 150 MB per scan</div>
              <div id="dzFile" class="dz-file"></div>
              <input id="carveFile" type="file" name="file" required style="display:none" onchange="onFilePicked(this.files[0])">
            </label>

            <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-top:16px">
              <div class="sig-row" style="margin-top:0">
                <span class="sig-pill">JPEG · FF D8 FF → FF D9</span>
                <span class="sig-pill">PNG · 89 50 4E 47 → IEND</span>
              </div>
              <button id="carveBtn" type="submit" class="btn btn-primary" style="height:38px;padding:0 18px">
                <svg class="icon" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
                <span>Start File Carving</span>
              </button>
            </div>
          </form>

          <div id="cvBar" class="cv-bar"><div class="cv-bar-fill"></div></div>

          <div id="carveOut" class="cv-result"></div>
        </section>

        <aside class="cv-panel">
          <div style="font-size:.9rem;font-weight:600;color:var(--text);margin-bottom:4px">How Signature Carving Works</div>
          <p style="font-size:.78rem;color:var(--text-muted);line-height:1.45">Bypasses the filesystem table to recover intact media blocks directly from raw bytes.</p>
          <div class="step-list">
            <div class="step-item"><span class="step-num">1</span><div><strong>Binary Scan:</strong> Reads the uploaded dump and locates embedded JPEG &amp; PNG headers and footers.</div></div>
            <div class="step-item"><span class="step-num">2</span><div><strong>Integrity Hash:</strong> Computes a SHA-256 digest for each carved artifact and skips duplicates already in your vault.</div></div>
            <div class="step-item"><span class="step-num">3</span><div><strong>Vault Storage:</strong> Saves recovered photos into <code>recovery/photos/</code> and logs them to your audit CSV &amp; manifest.</div></div>
          </div>
        </aside>
      </div>
    </main>
  </div>
</div>
<script>
""" + _UI_SCRIPT + """
function escHtml(s){
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
function onFilePicked(f){
  const el = document.getElementById('dzFile');
  if (!f) { el.style.display = 'none'; return; }
  el.style.display = 'inline-block';
  el.innerText = f.name + ' · ' + (f.size / 1048576).toFixed(2) + ' MB';
}
const dz = document.getElementById('dropzone');
['dragenter','dragover'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add('drag'); }));
['dragleave','drop'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove('drag'); }));
dz.addEventListener('drop', e => {
  const f = e.dataTransfer.files[0];
  if (f) {
    document.getElementById('carveFile').files = e.dataTransfer.files;
    onFilePicked(f);
  }
});
async function runCarve(e){
  e.preventDefault();
  const out = document.getElementById('carveOut');
  const bar = document.getElementById('cvBar');
  const btn = document.getElementById('carveBtn');
  out.style.display = 'block';
  bar.style.display = 'block';
  btn.disabled = true;
  out.innerHTML = '<div style="font-size:.82rem;color:var(--text-secondary)">Scanning binary signatures (JPEG / PNG)…</div>';
  try {
    const fd = new FormData(document.getElementById('carveForm'));
    const res = await fetch('/api/carve', {method: 'POST', body: fd});
    const d = await res.json();
    if (!d.ok) {
      out.innerHTML = '<div class="cv-banner err">Error: ' + escHtml(d.error || 'Carving failed') + '</div>';
      return;
    }
    let html = '<div class="cv-banner"><span>Carved ' + d.count + ' unique file(s) into recovery/photos/</span><a class="btn btn-primary btn-sm" href="/viewer?category=recovery/photos">Open Recovery Viewer →</a></div>';
    if (d.carved && d.carved.length) {
      html += '<div style="overflow-x:auto"><table class="data-table"><thead><tr><th>File</th><th>Size</th><th>SHA-256</th></tr></thead><tbody>' +
        d.carved.map(c => '<tr><td class="mono">' + escHtml(c.name) + '</td><td class="tabular">' + c.size_kb + ' KB</td><td class="mono">' + escHtml((c.sha256 || '').slice(0, 16)) + '…</td></tr>').join('') +
        '</tbody></table></div>';
    }
    out.innerHTML = html;
  } catch (err) {
    out.innerHTML = '<div class="cv-banner err">Upload failed: ' + escHtml(String(err)) + '</div>';
  } finally {
    bar.style.display = 'none';
    btn.disabled = false;
  }
}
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
