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
  GET  /report                 JSON acquisition report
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
import urllib.request
from pathlib import Path
from datetime import datetime
from functools import wraps

from flask import (
    Flask, request, jsonify, g, session,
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
PORT          = 8019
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
    "SD_Card":         "sd_card",
    "Offline_Maps":    "offline_maps",
    "Recovery":        "recovery",
    "Recovery_Photos": "recovery/photos",
    "Recovery_Videos": "recovery/videos",
}

# JSON-based categories (uploaded via POST /upload/json)
JSON_CATEGORY_DIRS = {
    "contacts":     "contacts",
    "sms":          "sms",
    "mms":          "sms",
    "call_logs":    "call_logs",
    "device_info":  "device_info",
    "alarms_clock": "alarms_clock",
    "apps":         "apps",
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
app.config["MAX_CONTENT_LENGTH"] = (MAX_FILE_MB + 10) * 1024 * 1024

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

def _load_users() -> dict:
    if not USERS_FILE.exists():
        return {}
    try:
        return json.loads(USERS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}

def _save_users(users: dict) -> None:
    USERS_FILE.write_text(json.dumps(users, indent=2), encoding="utf-8")

def _find_user_by_token(token: str):
    if not token:
        return None
    for username, info in _load_users().items():
        if hmac.compare_digest(token, info.get("backup_token", "")):
            return {"username": username, **info}
    return None

def _user_root(user_id: str) -> Path:
    root = BACKUP_DIR / "users" / user_id
    (root / "reports").mkdir(parents=True, exist_ok=True)
    return root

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

_CSV_FIELDS = ["timestamp", "original_name", "saved_name",
               "category", "size_bytes", "sha256", "client_mtime"]

def _append_csv_for(root: Path, row: dict) -> None:
    csv_path = root / "reports" / "acquisition_report.csv"
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    new_file = not csv_path.exists()
    with open(csv_path, "a", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=_CSV_FIELDS)
        if new_file:
            w.writeheader()
        w.writerow({k: row.get(k, "") for k in _CSV_FIELDS})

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
    """Authenticate upload requests via per-user X-Backup-Token (or legacy UPLOAD_TOKEN)."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        provided = request.headers.get("X-Backup-Token", "").strip()
        user = _find_user_by_token(provided)
        if user:
            g.user = user
            g.backup_root = _user_root(user["user_id"])
            return fn(*args, **kwargs)
        if UPLOAD_TOKEN and hmac.compare_digest(provided, UPLOAD_TOKEN):
            g.user = {"username": "admin", "user_id": "legacy"}
            g.backup_root = BACKUP_DIR
            return fn(*args, **kwargs)
        log.warning("Upload auth failure from %s", request.remote_addr)
        return jsonify({"ok": False, "error": "Unauthorized — valid X-Backup-Token required"}), 401
    return wrapper

def require_login(fn):
    """Protect browser dashboard/gallery/download routes with session login."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        uname = session.get("username", "")
        users = _load_users()
        if not uname or uname not in users:
            return redirect(url_for("login"))
        info = users[uname]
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
        "sha256":        server_sha,
        "client_mtime":  request.form.get("mtime", ""),
    })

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
            session["username"] = uname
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
                _user_root(uid)
                session["username"] = uname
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
    log.info("[%s] Deleted all backed-up data.", g.user["username"])
    return redirect(url_for("dashboard", deleted="1"))


# ══════════════════════════════════════════════════════════════════════════════
# DASHBOARD ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "max_file_mb": MAX_FILE_MB}), 200


@app.route("/", methods=["GET"])
@require_login
def dashboard():
    """User-scoped backup dashboard — shows only the logged-in user's categories."""
    seen_dirs: set = set()
    groups: dict = {}
    for label, subdir in {**FILE_CATEGORY_DIRS, **JSON_CATEGORY_DIRS}.items():
        if subdir in seen_dirs:
            continue
        seen_dirs.add(subdir)
        d = g.backup_root / subdir
        if not d.exists():
            groups[subdir] = {"count": 0, "size_mb": 0, "files": []}
            continue
        files = [p for p in d.iterdir() if p.is_file()]
        size  = sum(p.stat().st_size for p in files)
        groups[subdir] = {
            "count":   len(files),
            "size_mb": round(size / 1_048_576, 2),
            "files":   sorted([p.name for p in files], reverse=True)[:10],
        }

    grand_count = sum(g_info["count"] for g_info in groups.values())
    grand_mb    = round(sum(g_info["size_mb"] for g_info in groups.values()), 1)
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
        username=g.user["username"],
        backup_token=g.user["backup_token"],
        server_url=server_url,
        deleted=(request.args.get("deleted") == "1"),
    )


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

    return render_template_string(GALLERY_HTML, groups=groups,
                                  total=total, total_mb=round(total_mb, 1))


@app.route("/viewer", methods=["GET"])
@require_login
def viewer():
    """Unified web explorer to view all backed-up media, recovery, files, and JSON data."""
    sections = [
        ("Media", ["camera_dcim", "pictures", "screenshots", "wallpapers", "videos", "whatsapp", "telegram"]),
        ("Recovery", ["recovery/photos", "recovery/videos", "recovery"]),
        ("Personal Data", ["contacts", "sms", "call_logs", "alarms_clock", "device_info", "apps"]),
        ("Files & Audio", ["audio", "ringtones", "downloads", "documents", "archives", "ebooks", "apks", "sd_card", "offline_maps", "other"]),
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

    return render_template_string(
        VIEWER_HTML,
        sections=sections,
        cat_counts=cat_counts,
        selected=selected,
        items=items,
        username=g.user["username"],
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


@app.route("/report", methods=["GET"])
@require_login
def report():
    result  = {"user": g.user["username"], "generated": datetime.now().isoformat(), "categories": {}, "totals": {}}
    grand_count = 0
    grand_bytes = 0

    seen: set = set()
    for subdir in list(FILE_CATEGORY_DIRS.values()) + list(JSON_CATEGORY_DIRS.values()):
        if subdir in seen:
            continue
        seen.add(subdir)
        d = g.backup_root / subdir
        if not d.exists():
            result["categories"][subdir] = {"count": 0, "size_mb": 0}
            continue
        files = [p for p in d.iterdir() if p.is_file()]
        size  = sum(p.stat().st_size for p in files)
        last  = max((p.stat().st_mtime for p in files), default=0)
        result["categories"][subdir] = {
            "count":       len(files),
            "size_mb":     round(size / 1_048_576, 2),
            "last_upload": datetime.fromtimestamp(last).isoformat() if last else None,
        }
        grand_count += len(files)
        grand_bytes += size

    result["totals"] = {
        "files":        grand_count,
        "size_mb":      round(grand_bytes / 1_048_576, 2),
        "known_hashes": len(_load_manifest_for(g.backup_root)),
    }
    report_json = g.backup_root / "reports" / "acquisition_report.json"
    report_json.parent.mkdir(parents=True, exist_ok=True)
    report_json.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return jsonify(result), 200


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


@app.route("/download/zip", methods=["GET"])
@require_login
def download_zip():
    """Stream the logged-in user's backup folder as a ZIP archive."""
    sub = request.args.get("category", "").strip()
    if sub:
        if ".." in sub or sub.startswith("/"):
            abort(400)
        root = g.backup_root / sub
        if not root.exists():
            return jsonify({"error": f"Category '{sub}' not found"}), 404
        zip_name = f"backup_{sub.replace('/', '_')}.zip"
    else:
        root = g.backup_root
        zip_name = f"{g.user['username']}_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.zip"

    def generate():
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            for path in root.rglob("*"):
                if not path.is_file():
                    continue
                if "reports" in path.parts:
                    continue
                arc_name = path.relative_to(g.backup_root)
                zf.write(path, arc_name)
        buf.seek(0)
        yield buf.read()

    log.info("[%s] ZIP download requested: %s", g.user["username"], zip_name)
    return app.response_class(
        generate(),
        mimetype="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{zip_name}"',
            "X-Accel-Buffering": "no",
        },
    )


# ── ngrok URL detection ────────────────────────────────────────────────────────

def get_ngrok_url() -> str:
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
# HTML TEMPLATES
# ══════════════════════════════════════════════════════════════════════════════

AUTH_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ 'Create Account' if mode == 'signup' else 'Sign In' }} · PixelVault Backup</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:linear-gradient(135deg,#0f172a 0%,#1e293b 100%);color:#0f172a;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:20px}
.box{background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:34px 32px;width:100%;max-width:400px;box-shadow:0 20px 50px rgba(0,0,0,.25)}
.brand{display:flex;align-items:center;gap:10px;margin-bottom:18px}
.logo{width:36px;height:36px;border-radius:10px;background:linear-gradient(135deg,#2563eb,#0d9488);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:1rem}
h1{font-size:1.3rem;font-weight:700;color:#0f172a}
.sub{font-size:.85rem;color:#64748b;margin-bottom:22px}
label{display:block;font-size:.8rem;font-weight:600;margin-bottom:6px;color:#334155}
input{width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:.92rem;margin-bottom:16px;transition:border-color .15s}
input:focus{outline:none;border-color:#2563eb;box-shadow:0 0 0 3px rgba(37,99,235,.12)}
button{width:100%;padding:11px;border:none;border-radius:8px;background:#2563eb;color:#fff;font-size:.94rem;font-weight:600;cursor:pointer;transition:background .15s}
button:hover{background:#1d4ed8}
.err{background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;padding:9px 12px;border-radius:8px;font-size:.82rem;margin-bottom:16px}
.switch{margin-top:18px;font-size:.84rem;color:#64748b;text-align:center}
.switch a{color:#2563eb;text-decoration:none;font-weight:600}
</style>
</head>
<body>
<div class="box">
  <div class="brand">
    <div class="logo">AB</div>
    <div>
      <h1>{{ 'Create Account' if mode == 'signup' else 'Welcome Back' }}</h1>
    </div>
  </div>
  <p class="sub">Sign {{ 'up' if mode == 'signup' else 'in' }} to access your isolated Android backup &amp; recovery vault.</p>
  {% if error %}<div class="err">{{ error }}</div>{% endif %}
  <form method="POST">
    <label>Username</label>
    <input name="username" type="text" required autocomplete="username" placeholder="e.g. darshak">
    <label>Password</label>
    <input name="password" type="password" required autocomplete="{{ 'new-password' if mode == 'signup' else 'current-password' }}" placeholder="Min 6 characters">
    <button type="submit">{{ 'Create Account' if mode == 'signup' else 'Sign In' }}</button>
  </form>
  <div class="switch">
    {% if mode == 'signup' %}
      Already have an account? <a href="/login">Sign in</a>
    {% else %}
      New here? <a href="/signup">Create an account</a>
    {% endif %}
  </div>
</div>
</body>
</html>"""

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Dashboard · Android Backup Vault</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f1f5f9;color:#0f172a;min-height:100vh}
.topbar{background:#0f172a;color:#fff;padding:14px 28px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;box-shadow:0 2px 10px rgba(0,0,0,.1)}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:1.05rem}
.logo{width:30px;height:30px;border-radius:8px;background:linear-gradient(135deg,#2563eb,#0d9488);display:flex;align-items:center;justify-content:center;font-size:.82rem;font-weight:800}
.navlinks{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.navbtn{padding:7px 13px;border-radius:7px;font-size:.82rem;font-weight:600;text-decoration:none;color:#e2e8f0;background:rgba(255,255,255,.08);transition:background .15s}
.navbtn:hover{background:rgba(255,255,255,.16);color:#fff}
.navbtn.primary{background:#2563eb;color:#fff}
.navbtn.danger{background:#dc2626;color:#fff;border:none;cursor:pointer}
.wrap{max-width:1280px;margin:0 auto;padding:24px 24px 48px}
.banner{background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46;padding:12px 16px;border-radius:10px;font-size:.88rem;font-weight:600;margin-bottom:18px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin-bottom:20px}
.stat{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;box-shadow:0 1px 3px rgba(0,0,0,.04)}
.stat .lbl{font-size:.75rem;text-transform:uppercase;letter-spacing:.04em;color:#64748b;font-weight:700}
.stat .val{font-size:1.7rem;font-weight:800;color:#0f172a;margin-top:4px}
.cmd-card{background:#fff;border:1px solid #cbd5e1;border-radius:12px;padding:18px 20px;margin-bottom:24px;box-shadow:0 1px 3px rgba(0,0,0,.04)}
.cmd-card h3{font-size:.92rem;font-weight:700;margin-bottom:4px}
.cmd-row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px}
.cmd-box{flex:1;min-width:220px;background:#0f172a;color:#e2e8f0;border-radius:8px;padding:10px 12px;font-size:.78rem;overflow-x:auto;white-space:nowrap;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.btn{display:inline-flex;align-items:center;gap:6px;padding:8px 14px;border-radius:8px;font-size:.83rem;font-weight:600;text-decoration:none;border:none;cursor:pointer;transition:opacity .15s}
.btn:hover{opacity:.9}
.btn-blue{background:#2563eb;color:#fff}
.btn-teal{background:#0d9488;color:#fff}
.btn-slate{background:#fff;color:#334155;border:1px solid #cbd5e1}
.btn-red{background:#dc2626;color:#fff}
.toolbar{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(235px,1fr));gap:14px}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;box-shadow:0 1px 3px rgba(0,0,0,.04);display:flex;flex-direction:column;justify-content:space-between}
.card h3{font-size:.9rem;font-weight:700;margin-bottom:6px;color:#0f172a;text-transform:capitalize}
.card .cnt{font-size:1.65rem;font-weight:800;color:#2563eb;line-height:1}
.card .sz{font-size:.78rem;color:#64748b;margin-top:4px}
.card .recent{font-size:.73rem;color:#64748b;margin-top:10px;border-top:1px solid #f1f5f9;padding-top:8px}
.card .recent li{list-style:none;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;padding:2px 0}
.card .foot{display:flex;justify-content:space-between;align-items:center;margin-top:12px;padding-top:8px;border-top:1px solid #f1f5f9;font-size:.76rem}
.modal{display:none;position:fixed;inset:0;background:rgba(15,23,42,.65);align-items:center;justify-content:center;z-index:50;padding:20px}
.modal.open{display:flex}
.modal-box{background:#fff;border-radius:14px;padding:24px;max-width:420px;width:100%;box-shadow:0 20px 40px rgba(0,0,0,.25)}
.modal-box h3{font-size:1.1rem;margin-bottom:8px;color:#b91c1c}
.modal-box p{font-size:.86rem;color:#475569;line-height:1.5;margin-bottom:18px}
.modal-actions{display:flex;gap:10px;justify-content:flex-end}
footer{margin-top:36px;font-size:.76rem;color:#64748b;text-align:center}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <div class="logo">AB</div>
    <span>Android Backup Vault</span>
  </div>
  <nav class="navlinks">
    <a class="navbtn primary" href="/viewer">All Data &amp; Recovery</a>
    <a class="navbtn" href="/files">Media Gallery</a>
    <a class="navbtn" href="/report">JSON Report</a>
    <a class="navbtn" href="/download/zip" style="background:#059669;color:#fff">⬇ Download All ZIP</a>
    <button class="navbtn danger" onclick="document.getElementById('delModal').classList.add('open')">🗑 Delete All Data</button>
    <a class="navbtn" href="/logout">Sign Out ({{ username }})</a>
  </nav>
</header>

<main class="wrap">
  {% if deleted %}
  <div class="banner">✓ All backed-up files, recovered media, and reports for {{ username }} have been permanently deleted.</div>
  {% endif %}

  <div class="stats">
    <div class="stat"><div class="lbl">Account</div><div class="val" style="font-size:1.25rem">{{ username }}</div></div>
    <div class="stat"><div class="lbl">Total Files</div><div class="val">{{ grand_count }}</div></div>
    <div class="stat"><div class="lbl">Storage Used</div><div class="val">{{ grand_mb }} MB</div></div>
    <div class="stat"><div class="lbl">Active Categories</div><div class="val">{{ groups.values()|selectattr('count','gt',0)|list|length }}</div></div>
  </div>

  <div class="cmd-card">
    <h3>Termux Quick-Backup Command</h3>
    <p style="font-size:.8rem;color:#64748b">Run this in Termux on your Android phone, or flash <code>BACKUP_TOKEN="{{ backup_token }}"</code> to your ESP32.</p>
    <div class="cmd-row">
      <code id="cmd" class="cmd-box">SERVER_URL="{{ server_url }}" BACKUP_TOKEN="{{ backup_token }}" bash &lt;(curl -fsSL -H "ngrok-skip-browser-warning: true" "{{ server_url }}/payloads/backup.sh") --menu</code>
      <button class="btn btn-blue" onclick="navigator.clipboard.writeText(document.getElementById('cmd').innerText);this.innerText='Copied!'">Copy</button>
      <form method="POST" action="/account/rotate-token" style="margin:0"><button type="submit" class="btn btn-slate">Rotate Token</button></form>
    </div>
  </div>

  <div class="toolbar">
    <h2 style="font-size:1.05rem;font-weight:700">Backup &amp; Recovery Categories</h2>
    <span style="font-size:.78rem;color:#64748b">Auto-refreshes every 20s</span>
  </div>

  <div class="grid">
  {% for subdir, info in groups.items() %}
  <div class="card">
    <div>
      <h3><a href="/viewer?category={{ subdir }}" style="color:inherit;text-decoration:none">{{ subdir.replace('_', ' ') }}</a></h3>
      <div class="cnt">{{ info.count }}</div>
      <div class="sz">{{ info.size_mb }} MB</div>
      {% if info.files %}
      <ul class="recent">
        {% for f in info.files[:4] %}
        <li title="{{ f }}">{{ f }}</li>
        {% endfor %}
      </ul>
      {% endif %}
    </div>
    <div class="foot">
      <a href="/viewer?category={{ subdir }}" style="color:#0d9488;text-decoration:none;font-weight:600">Open Viewer →</a>
      {% if info.count > 0 %}
      <a href="/download/zip?category={{ subdir }}" style="color:#2563eb;text-decoration:none;font-weight:600">⬇ ZIP</a>
      {% endif %}
    </div>
  </div>
  {% endfor %}
  </div>

  <footer>Signed in as <strong>{{ username }}</strong> · Private isolated storage · SHA-256 verified</footer>
</main>

<div id="delModal" class="modal" onclick="if(event.target===this)this.classList.remove('open')">
  <div class="modal-box">
    <h3>Delete All Backed-Up Data?</h3>
    <p>This will permanently delete all backed-up files, photos, videos, contacts, SMS, call logs, recovered media, and reports for <strong>{{ username }}</strong>. This action cannot be undone.</p>
    <div class="modal-actions">
      <button type="button" class="btn btn-slate" onclick="document.getElementById('delModal').classList.remove('open')">Cancel</button>
      <form method="POST" action="/account/delete-all" style="margin:0">
        <button type="submit" class="btn btn-red">Yes, Delete Everything</button>
      </form>
    </div>
  </div>
</div>

<script>setTimeout(()=>location.reload(),20000)</script>
</body>
</html>"""

GALLERY_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Media Gallery · Android Backup Vault</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f1f5f9;color:#0f172a}
.topbar{background:#0f172a;color:#fff;padding:14px 28px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px}
.navbtn{padding:7px 13px;border-radius:7px;font-size:.82rem;font-weight:600;text-decoration:none;color:#e2e8f0;background:rgba(255,255,255,.08)}
.navbtn:hover{background:rgba(255,255,255,.16)}
.wrap{max-width:1280px;margin:0 auto;padding:24px}
.badge{background:#e2e8f0;border-radius:20px;padding:4px 12px;font-size:.8rem;color:#334155;font-weight:600}
h2{font-size:1rem;margin:24px 0 10px;border-bottom:1px solid #cbd5e1;padding-bottom:6px;text-transform:capitalize}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(195px,1fr));gap:12px}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.04)}
.card img,.card video{width:100%;height:145px;object-fit:cover;display:block;background:#0f172a}
.card .meta{padding:7px 10px;font-size:.73rem;color:#64748b;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.card a.dl{display:block;font-size:.75rem;padding:0 10px 9px;color:#2563eb;text-decoration:none;font-weight:600}
.empty{color:#64748b;font-size:.9rem;margin-top:40px;text-align:center;background:#fff;padding:40px;border-radius:12px;border:1px dashed #cbd5e1}
</style>
</head>
<body>
<header class="topbar">
  <div style="font-weight:700;font-size:1.05rem">Media &amp; Recovery Gallery</div>
  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
    <a class="navbtn" href="/">← Dashboard</a>
    <a class="navbtn" href="/viewer" style="background:#0d9488;color:#fff">All Data Viewer</a>
    <a class="navbtn" href="/report">JSON Report</a>
  </div>
</header>
<main class="wrap">
  <div style="display:flex;gap:10px;margin-bottom:14px">
    <span class="badge">{{ total }} files</span>
    <span class="badge">{{ total_mb }} MB</span>
  </div>
{% if groups %}
  {% for cat, files in groups.items() %}
  <h2>{{ cat.replace('_', ' ') }} &mdash; {{ files|length }} files</h2>
  <div class="grid">
    {% for fname in files %}
    {% set ext = fname.rsplit('.',1)[-1].lower() %}
    <div class="card">
      {% if ext in ['jpg','jpeg','png','webp','gif','bmp','tiff','tif','heic'] %}
      <a href="/download/{{ cat }}/{{ fname }}" target="_blank">
        <img src="/download/{{ cat }}/{{ fname }}" alt="{{ fname }}" loading="lazy">
      </a>
      {% elif ext in ['mp4','mov','avi','mkv','3gp','m4v','webm'] %}
      <video controls preload="metadata">
        <source src="/download/{{ cat }}/{{ fname }}">
      </video>
      {% else %}
      <div style="height:145px;display:flex;align-items:center;justify-content:center;font-size:2rem;background:#f1f5f9">📄</div>
      {% endif %}
      <div class="meta" title="{{ fname }}">{{ fname }}</div>
      <a class="dl" href="/download/{{ cat }}/{{ fname }}" download>⬇ Download</a>
    </div>
    {% endfor %}
  </div>
  {% endfor %}
{% else %}
<p class="empty">No media received yet.</p>
{% endif %}
</main>
<script>setTimeout(()=>location.reload(),15000)</script>
</body>
</html>"""

VIEWER_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Backup &amp; Recovery Viewer</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,"Segoe UI",system-ui,sans-serif;background:#f7f8fa;color:#1f2328;display:flex;min-height:100vh}
.side{width:250px;background:#fff;border-right:1px solid #e5e7eb;padding:18px 14px;flex-shrink:0;overflow-y:auto}
.side h2{font-size:1rem;margin-bottom:4px}
.side .user{font-size:.76rem;color:#57606a;margin-bottom:14px}
.sec{font-size:.7rem;text-transform:uppercase;letter-spacing:.05em;color:#6b7280;margin:14px 0 6px;font-weight:700}
.nav{display:flex;justify-content:space-between;align-items:center;padding:6px 10px;border-radius:6px;text-decoration:none;color:#374151;font-size:.82rem;margin-bottom:2px}
.nav:hover{background:#f3f4f6}
.nav.active{background:#e0f2fe;color:#0369a1;font-weight:700}
.nav .pill{background:#e5e7eb;border-radius:10px;padding:1px 7px;font-size:.7rem;color:#4b5563}
.nav.active .pill{background:#bae6fd;color:#0369a1}
.main{flex:1;padding:24px 28px;min-width:0}
.topbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;justify-content:space-between;margin-bottom:18px}
.btn{display:inline-block;padding:7px 14px;border-radius:6px;font-size:.82rem;font-weight:600;text-decoration:none;color:#fff;background:#3b82d4;border:none;cursor:pointer}
.search{padding:8px 12px;border:1px solid #d1d5db;border-radius:7px;font-size:.85rem;width:260px;max-width:100%}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(195px,1fr));gap:12px}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden}
.card img,.card video{width:100%;height:145px;object-fit:cover;display:block;background:#111;cursor:pointer}
.card .audio-box{padding:14px 10px;background:#f9fafb}
.card audio{width:100%}
.card .meta{padding:8px 10px;font-size:.74rem;color:#57606a;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.card .actions{display:flex;justify-content:space-between;padding:0 10px 8px;font-size:.75rem}
.card .actions a,.card .actions button{color:#3b82d4;text-decoration:none;background:none;border:none;cursor:pointer;font-size:.75rem;padding:0}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden;font-size:.8rem;margin-top:12px}
th,td{padding:8px 10px;border-bottom:1px solid #f0f0f0;text-align:left;max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
th{background:#f9fafb;font-weight:700;color:#374151}
.json-box{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:14px;margin-top:14px;overflow-x:auto}
.modal{display:none;position:fixed;inset:0;background:rgba(0,0,0,.8);align-items:center;justify-content:center;z-index:50;padding:24px}
.modal.open{display:flex}
.modal img{max-width:92vw;max-height:86vh;border-radius:8px}
.empty{color:#57606a;padding:40px;text-align:center;background:#fff;border:1px dashed #d1d5db;border-radius:10px}
@media(max-width:760px){body{flex-direction:column}.side{width:100%;border-right:none;border-bottom:1px solid #e5e7eb}}
</style>
</head>
<body>
<aside class="side">
  <h2>Backup Explorer</h2>
  <div class="user">Signed in as <strong>{{ username }}</strong></div>
  <a class="btn" href="/" style="width:100%;text-align:center;margin-bottom:8px">← Dashboard</a>
  {% for title, dirs in sections %}
    <div class="sec">{{ title }}</div>
    {% for sub in dirs %}
      <a class="nav {{ 'active' if sub == selected else '' }}" href="/viewer?category={{ sub }}">
        <span>{{ sub }}</span>
        <span class="pill">{{ cat_counts.get(sub, 0) }}</span>
      </a>
    {% endfor %}
  {% endfor %}
</aside>

<main class="main">
  <div class="topbar">
    <div>
      <h1 style="font-size:1.25rem">{{ selected }}</h1>
      <span style="font-size:.8rem;color:#57606a">{{ items|length }} item(s)</span>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
      <input id="filter" class="search" type="search" placeholder="Filter by filename or record…" oninput="filterItems()">
      {% if items %}
      <a class="btn" href="/download/zip?category={{ selected }}" style="background:#065f46">⬇ Download Category ZIP</a>
      {% endif %}
    </div>
  </div>

  {% if items %}
    <div class="grid" id="fileGrid">
      {% for item in items %}
        <div class="card file-item" data-name="{{ item.name|lower }}">
          {% if item.ext in ['jpg','jpeg','png','webp','gif','bmp','tiff','tif','heic'] %}
            <img src="/download/{{ selected }}/{{ item.name }}" alt="{{ item.name }}" loading="lazy" onclick="openModal('/download/{{ selected }}/{{ item.name }}')">
          {% elif item.ext in ['mp4','mov','avi','mkv','3gp','m4v','webm'] %}
            <video controls preload="metadata"><source src="/download/{{ selected }}/{{ item.name }}"></video>
          {% elif item.ext in ['mp3','m4a','wav','flac','aac','ogg','opus','wma','amr','3ga','m4b'] %}
            <div class="audio-box"><audio controls preload="none"><source src="/download/{{ selected }}/{{ item.name }}"></audio></div>
          {% elif item.ext == 'json' %}
            <div style="height:105px;display:flex;flex-direction:column;align-items:center;justify-content:center;background:#eff6ff;color:#1d4ed8;cursor:pointer" onclick="loadJson('{{ selected }}/{{ item.name }}')">
              <div style="font-size:1.8rem">📋</div>
              <div style="font-size:.75rem;font-weight:600;margin-top:4px">Click to view records</div>
            </div>
          {% else %}
            <div style="height:105px;display:flex;align-items:center;justify-content:center;font-size:2rem;background:#f3f4f6">📄</div>
          {% endif %}
          <div class="meta" title="{{ item.name }}">{{ item.name }}</div>
          <div class="actions">
            <span style="color:#6b7280">{{ item.size_kb }} KB</span>
            {% if item.ext == 'json' %}
              <button onclick="loadJson('{{ selected }}/{{ item.name }}')">Preview</button>
            {% endif %}
            <a href="/download/{{ selected }}/{{ item.name }}" download>⬇ Download</a>
          </div>
        </div>
      {% endfor %}
    </div>
    <div id="jsonViewer" class="json-box" style="display:none"></div>
  {% else %}
    <div class="empty">No files in <strong>{{ selected }}</strong> yet.</div>
  {% endif %}
</main>

<div id="imgModal" class="modal" onclick="this.classList.remove('open')">
  <img id="modalImg" src="" alt="">
</div>

<script>
function openModal(src) {
  document.getElementById('modalImg').src = src;
  document.getElementById('imgModal').classList.add('open');
}

function filterItems() {
  const q = document.getElementById('filter').value.toLowerCase();
  document.querySelectorAll('.file-item').forEach(el => {
    el.style.display = el.dataset.name.includes(q) ? '' : 'none';
  });
  document.querySelectorAll('#jsonViewer tbody tr').forEach(tr => {
    tr.style.display = tr.innerText.toLowerCase().includes(q) ? '' : 'none';
  });
}

async function loadJson(path) {
  const box = document.getElementById('jsonViewer');
  box.style.display = 'block';
  box.innerHTML = '<p style="color:#57606a">Loading ' + path + '…</p>';
  const res = await fetch('/api/preview/' + encodeURI(path));
  const payload = await res.json();
  const rows = Array.isArray(payload.data) ? payload.data : [payload];
  if (!rows.length || typeof rows[0] !== 'object') {
    box.innerHTML = '<pre style="font-size:.78rem">' + JSON.stringify(payload, null, 2) + '</pre>';
    return;
  }
  const cols = [...new Set(rows.slice(0, 50).flatMap(r => Object.keys(r || {})))].slice(0, 8);
  let html = '<div style="display:flex;justify-content:space-between;align-items:center"><strong>' + path + ' (' + rows.length + ' records)</strong><button class="btn" style="padding:4px 10px;font-size:.75rem" onclick="document.getElementById(\\'jsonViewer\\').style.display=\\'none\\'">Close</button></div>';
  html += '<table><thead><tr>' + cols.map(c => '<th>' + c + '</th>').join('') + '</tr></thead><tbody>';
  for (const r of rows.slice(0, 500)) {
    html += '<tr>' + cols.map(c => {
      const v = r && r[c] !== undefined ? (typeof r[c] === 'object' ? JSON.stringify(r[c]) : String(r[c])) : '';
      return '<td title="' + v.replace(/"/g, '&quot;') + '">' + v.replace(/</g, '&lt;') + '</td>';
    }).join('') + '</tr>';
  }
  html += '</tbody></table>';
  if (rows.length > 500) html += '<p style="font-size:.76rem;color:#57606a;margin-top:8px">Showing first 500 of ' + rows.length + ' records. Download the JSON file for the full dataset.</p>';
  box.innerHTML = html;
  box.scrollIntoView({behavior: 'smooth'});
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
