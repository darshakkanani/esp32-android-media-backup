#!/usr/bin/env python3
"""
adb_backup.py — Wired USB / ADB Full Backup Engine for PixelVault
=================================================================
Acquires all 21 backup & recovery categories directly over USB ADB
for users who don't have an ESP32 BLE trigger.

Saves directly into the signed-in user's isolated vault directory
using the exact same folder layout, JSON schema, SHA-256 manifest,
CSV audit report, and live_status.json progress file as backup.sh.
"""

import os
import re
import json
import uuid
import shutil
import hashlib
import tempfile
import threading
import subprocess
from pathlib import Path
from datetime import datetime

# ── File extension sets (mirrors client/backup.sh) ────────────────────────────
IMG_EXTS = (".jpg", ".jpeg", ".png", ".webp", ".heic", ".heif", ".gif", ".bmp", ".dng", ".raw", ".cr2", ".nef")
VID_EXTS = (".mp4", ".mov", ".avi", ".mkv", ".3gp", ".m4v", ".webm", ".ts", ".flv", ".wmv")
AUD_EXTS = (".mp3", ".m4a", ".wav", ".flac", ".aac", ".ogg", ".opus", ".wma", ".amr", ".3ga", ".m4b")
DOC_EXTS = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".csv", ".md", ".epub", ".mobi")
ARC_EXTS = (".zip", ".tar", ".gz", ".7z", ".rar")
EBOOK_EXTS = (".epub", ".mobi", ".azw3", ".fb2", ".djvu", ".pdf")
ALL_MEDIA_EXTS = IMG_EXTS + VID_EXTS + AUD_EXTS + (".pdf", ".doc", ".docx")
RECOVERY_EXTS = IMG_EXTS + VID_EXTS

ALL_CATEGORIES = [
    {"id": "DEVICE_INFO",  "label": "Device Info",       "group": "Personal Data", "desc": "Hardware, SoC, OS, RAM, storage, battery"},
    {"id": "APPS",         "label": "Installed Apps",    "group": "Personal Data", "desc": "Third-party package list (JSON)"},
    {"id": "CONTACTS",     "label": "Contacts",          "group": "Personal Data", "desc": "Cleaned JSON + importable .vcf"},
    {"id": "SMS",          "label": "SMS Messages",      "group": "Personal Data", "desc": "Inbox & Sent messages (JSON)"},
    {"id": "CALL_LOGS",    "label": "Call Logs",         "group": "Personal Data", "desc": "Incoming, outgoing & missed calls"},
    {"id": "ALARMS_CLOCK", "label": "Alarms & Clock",    "group": "Personal Data", "desc": "Timezone, alarm settings & ringtones"},
    {"id": "DCIM",         "label": "Camera Roll (DCIM)","group": "Media",         "desc": "/sdcard/DCIM/Camera & /sdcard/DCIM"},
    {"id": "SCREENSHOTS",  "label": "Screenshots",       "group": "Media",         "desc": "Pictures/Screenshots & DCIM/Screenshots"},
    {"id": "PICTURES",     "label": "Pictures",          "group": "Media",         "desc": "/sdcard/Pictures"},
    {"id": "WALLPAPERS",   "label": "Wallpapers",        "group": "Media",         "desc": "Wallpapers folders"},
    {"id": "VIDEOS",       "label": "Videos / Movies",   "group": "Media",         "desc": "/sdcard/Movies & DCIM videos"},
    {"id": "AUDIO",        "label": "Audio & Music",     "group": "Media",         "desc": "Music, Recordings, Podcasts, Alarms"},
    {"id": "RINGTONES",    "label": "Ringtones",         "group": "Media",         "desc": "Ringtones & Notifications audio"},
    {"id": "WHATSAPP",     "label": "WhatsApp Media",    "group": "Messaging",     "desc": "Images, video, voice notes, documents"},
    {"id": "TELEGRAM",     "label": "Telegram Media",    "group": "Messaging",     "desc": "/sdcard/Telegram media"},
    {"id": "DOWNLOADS",    "label": "Downloads",         "group": "Files & Apps",  "desc": "/sdcard/Download"},
    {"id": "DOCUMENTS",    "label": "Documents",         "group": "Files & Apps",  "desc": "/sdcard/Documents"},
    {"id": "ARCHIVES",     "label": "Archives",          "group": "Files & Apps",  "desc": ".zip, .tar, .gz, .7z, .rar"},
    {"id": "EBOOKS",       "label": "E-Books",           "group": "Files & Apps",  "desc": "Books, eBooks (.epub, .mobi, .pdf)"},
    {"id": "APKS",         "label": "APK Packages",      "group": "Files & Apps",  "desc": "Third-party base.apk files"},
    {"id": "RECOVERY",      "label": "Photo/Video Recovery","group": "Recovery",    "desc": ".trashed-*, .Trash, .thumbnails, .Statuses"},
    {"id": "ACTIVITY_LOGS", "label": "Android Activity Logs","group": "Forensic Logs","desc": "logcat, app usage stats, recent tasks, power & notification events"},
]

CATEGORY_IDS = [c["id"] for c in ALL_CATEGORIES]

# ── Per-user job registry ─────────────────────────────────────────────────────
_JOBS_LOCK = threading.Lock()
_JOBS: dict[str, dict] = {}


def find_adb() -> str | None:
    env_adb = os.environ.get("ADB_PATH", "").strip()
    if env_adb and os.path.isfile(env_adb) and os.access(env_adb, os.X_OK):
        return env_adb
    adb = shutil.which("adb")
    if adb:
        return adb
    candidates: list[str] = [
        "/opt/homebrew/bin/adb",
        "/usr/local/bin/adb",
        "/usr/bin/adb",
        os.path.expanduser("~/Library/Android/sdk/platform-tools/adb"),
        os.path.expanduser("~/Android/Sdk/platform-tools/adb"),
    ]
    for sdk_var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        sdk_root = os.environ.get(sdk_var, "").strip()
        if sdk_root:
            candidates.insert(0, os.path.join(sdk_root, "platform-tools", "adb"))
    # Check Homebrew Caskroom directly in case the symlink isn't on PATH
    cask_root = Path("/opt/homebrew/Caskroom/android-platform-tools")
    if cask_root.exists():
        for p in sorted(cask_root.glob("*/platform-tools/adb"), reverse=True):
            candidates.append(str(p))
    for p in candidates:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def parse_adb_devices(output: str) -> list[dict]:
    """Parse `adb devices -l` output into structured dicts."""
    devices: list[dict] = []
    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        meta = {}
        for tok in parts[2:]:
            if ":" in tok:
                k, _, v = tok.partition(":")
                meta[k] = v.replace("_", " ")
        devices.append({
            "serial": serial,
            "state": state,
            "model": meta.get("model", ""),
            "device": meta.get("device", ""),
            "product": meta.get("product", ""),
            "transport_id": meta.get("transport_id", ""),
        })
    return devices


def list_devices() -> dict:
    adb = find_adb()
    if not adb:
        return {
            "adb_installed": False,
            "adb_path": None,
            "adb_version": "",
            "devices": [],
            "error": "ADB is not installed on this computer. Install with: brew install android-platform-tools",
        }
    ver = ""
    try:
        vp = subprocess.run([adb, "version"], capture_output=True, text=True, timeout=5)
        ver = (vp.stdout or "").splitlines()[0] if vp.stdout else ""
    except Exception:
        pass
    try:
        p = subprocess.run([adb, "devices", "-l"], capture_output=True, text=True, timeout=10)
        devices = parse_adb_devices(p.stdout)
        return {
            "adb_installed": True,
            "adb_path": adb,
            "adb_version": ver,
            "devices": devices,
            "error": "",
        }
    except Exception as exc:
        return {
            "adb_installed": True,
            "adb_path": adb,
            "adb_version": ver,
            "devices": [],
            "error": str(exc),
        }


def parse_usagestats_events(output: str) -> list[dict]:
    """Extract timestamped app/screen events from `dumpsys usagestats` output."""
    events: list[dict] = []
    time_re = re.compile(r'time="([^"]+)"|time=(\S+)')
    type_re = re.compile(r'type=([A-Z0-9_]+)')
    pkg_re = re.compile(r'package=([^\s",]+)')
    cls_re = re.compile(r'class=([^\s",]+)')
    for raw in (output or "").splitlines():
        line = raw.strip()
        tm = type_re.search(line)
        if not tm:
            continue
        tmatch = time_re.search(line)
        pmatch = pkg_re.search(line)
        cmatch = cls_re.search(line)
        events.append({
            "time": (tmatch.group(1) or tmatch.group(2)) if tmatch else "",
            "event_type": tm.group(1),
            "package": pmatch.group(1) if pmatch else "",
            "activity": cmatch.group(1) if cmatch else "",
        })
    return events


def parse_content_query(output: str) -> list[dict]:
    """
    Parse Android `content query --uri ...` output into a list of dicts.
    Handles multi-line field values (e.g. SMS bodies with newlines).
    """
    rows: list[dict] = []
    current: dict | None = None
    last_key: str | None = None
    kv_re = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(.*?)(?=,\s+[A-Za-z_][A-Za-z0-9_]*=|$)")

    for raw_line in (output or "").splitlines():
        line = raw_line.rstrip("\r")
        if re.match(r"^Row:\s+\d+\s+", line):
            if current is not None:
                rows.append(current)
            current = {}
            last_key = None
            body = re.sub(r"^Row:\s+\d+\s+", "", line)
            for m in kv_re.finditer(body):
                k = m.group(1)
                v = m.group(2)
                if v == "NULL":
                    v = ""
                current[k] = v
                last_key = k
        elif current is not None and last_key is not None:
            # Continuation line for multi-line value (e.g. SMS body)
            current[last_key] = f"{current[last_key]}\n{line}"

    if current is not None:
        rows.append(current)
    return rows


def _fmt_android_ts(ms_str: str) -> str:
    try:
        ms = int(ms_str)
        if ms > 10_000_000_000:
            return datetime.fromtimestamp(ms / 1000.0).strftime("%Y-%m-%d %H:%M:%S")
        return datetime.fromtimestamp(ms).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ms_str or ""


def _adb_cmd(adb: str, serial: str, args: list[str], timeout: int = 30) -> subprocess.CompletedProcess:
    cmd = [adb]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)


def _adb_shell(adb: str, serial: str, shell_cmd: str, timeout: int = 30) -> str:
    try:
        p = _adb_cmd(adb, serial, ["shell", shell_cmd], timeout=timeout)
        return p.stdout or ""
    except Exception:
        return ""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_filename(name: str) -> str:
    name = os.path.basename(name)
    name = re.sub(r"[^\w.\-]", "_", name)
    name = name.lstrip(".")
    return name or "file"


def get_job_status(user_id: str) -> dict:
    with _JOBS_LOCK:
        job = _JOBS.get(user_id)
        if not job:
            return {
                "status": "idle",
                "active": False,
                "device": "",
                "phase": "",
                "current_file": "",
                "uploaded": 0,
                "skipped": 0,
                "failed": 0,
                "records": 0,
                "logs": [],
            }
        return {
            "status": job["status"],
            "active": job["status"] == "running",
            "device": job["device"],
            "phase": job["phase"],
            "current_file": job["current_file"],
            "uploaded": job["uploaded"],
            "skipped": job["skipped"],
            "failed": job["failed"],
            "records": job["records"],
            "started_at": job["started_at"],
            "finished_at": job.get("finished_at", ""),
            "categories": job["categories"],
            "logs": list(job["logs"][-60:]),
        }


def stop_job(user_id: str) -> bool:
    with _JOBS_LOCK:
        job = _JOBS.get(user_id)
        if not job or job["status"] != "running":
            return False
        job["cancel_event"].set()
        job["logs"].append(f"[{datetime.now().strftime('%H:%M:%S')}] Cancellation requested…")
        return True


def start_job(
    *,
    user_id: str,
    username: str,
    backup_root: Path,
    serial: str,
    categories: list[str],
    callbacks: dict,
) -> tuple[bool, str]:
    """
    Launch a background ADB backup thread for the given user.
    callbacks must provide:
      - load_manifest(root) -> dict
      - append_manifest(root, sha256, rel_path)
      - append_csv(root, row_dict)
      - append_activity(root, user_id, username, action, detail)
      - clean_contacts(list) -> list
      - write_contacts_vcf(list, Path)
    """
    adb = find_adb()
    if not adb:
        return False, "ADB is not installed on this computer."

    dev_info = list_devices()
    authorized = [d for d in dev_info["devices"] if d["state"] == "device"]
    if not authorized:
        if any(d["state"] == "unauthorized" for d in dev_info["devices"]):
            return False, "Device is connected but UNAUTHORIZED. Unlock your phone and tap 'Allow USB debugging'."
        return False, "No authorized Android device connected via USB."

    target_serial = serial.strip()
    if target_serial:
        match = [d for d in authorized if d["serial"] == target_serial]
        if not match:
            return False, f"Selected device '{target_serial}' is not connected or authorized."
    else:
        target_serial = authorized[0]["serial"]

    norm_cats = [c.strip().upper() for c in categories if c.strip().upper() in CATEGORY_IDS]
    if not norm_cats:
        norm_cats = list(CATEGORY_IDS)

    with _JOBS_LOCK:
        existing = _JOBS.get(user_id)
        if existing and existing["status"] == "running":
            return False, "An ADB backup is already running for your account."
        cancel_ev = threading.Event()
        job = {
            "status": "running",
            "device": target_serial,
            "phase": "Initializing",
            "current_file": "",
            "uploaded": 0,
            "skipped": 0,
            "failed": 0,
            "records": 0,
            "started_at": datetime.now().isoformat(timespec="seconds"),
            "finished_at": "",
            "categories": norm_cats,
            "logs": [],
            "cancel_event": cancel_ev,
        }
        _JOBS[user_id] = job

    t = threading.Thread(
        target=_run_job,
        args=(adb, user_id, username, backup_root, target_serial, norm_cats, job, cancel_ev, callbacks),
        daemon=True,
    )
    t.start()
    return True, f"Started ADB backup on {target_serial} ({len(norm_cats)} categories)."


def _run_job(
    adb: str,
    user_id: str,
    username: str,
    root: Path,
    serial: str,
    cats: list[str],
    job: dict,
    cancel_ev: threading.Event,
    cb: dict,
) -> None:
    def log_line(msg: str) -> None:
        line = f"[{datetime.now().strftime('%H:%M:%S')}] {msg}"
        with _JOBS_LOCK:
            job["logs"].append(line)
            if len(job["logs"]) > 200:
                job["logs"] = job["logs"][-200:]

    def write_live(status: str = "running", phase: str | None = None, cur: str = "") -> None:
        with _JOBS_LOCK:
            if phase is not None:
                job["phase"] = phase
            job["current_file"] = cur
            payload = {
                "status": status,
                "phase": f"ADB: {job['phase']}",
                "current_file": job["current_file"],
                "uploaded": job["uploaded"],
                "skipped": job["skipped"],
                "failed": job["failed"],
                "updated_at": datetime.utcnow().isoformat() + "Z",
            }
        if cb.get("db_only") and cb["db_only"]():
            return
        sp = root / "reports" / "live_status.json"
        sp.parent.mkdir(parents=True, exist_ok=True)
        try:
            sp.write_text(json.dumps(payload), encoding="utf-8")
        except Exception:
            pass

    def save_json(category: str, subdir: str, data) -> None:
        if not data:
            log_line(f"[WARN] {category}: no records found")
            return
        if category == "contacts" and isinstance(data, list):
            data = cb["clean_contacts"](data)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        fname = f"{category}_{ts}.json"
        payload = {
            "category": category,
            "device": serial,
            "source": "adb",
            "received_at": datetime.utcnow().isoformat() + "Z",
            "count": len(data) if isinstance(data, list) else 1,
            "data": data,
        }
        json_bytes = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        sha = hashlib.sha256(json_bytes).hexdigest()
        db_only = bool(cb.get("db_only") and cb["db_only"]())

        if db_only and cb.get("record_json"):
            if category == "contacts" and isinstance(data, list) and data and cb.get("record_file"):
                lines: list[str] = []
                for c in data:
                    cname = c.get("name", "Unknown")
                    cnum = c.get("number", "")
                    parts = cname.split(" ", 1)
                    lines.extend([
                        "BEGIN:VCARD", "VERSION:3.0",
                        f"FN:{cname}",
                        f"N:{parts[-1] if len(parts) > 1 else ''};{parts[0] if parts else ''};;;",
                    ])
                    if cnum:
                        lines.append(f"TEL;TYPE=CELL:{cnum}")
                    lines.extend(["END:VCARD", ""])
                vcf_bytes = "\r\n".join(lines).encode("utf-8")
                vcf_name = f"contacts_{ts}.vcf"
                cb["record_file"](
                    user_id=user_id, device_id="default", category=subdir,
                    original_name=vcf_name, stored_name=vcf_name,
                    stored_rel=f"{subdir}/{vcf_name}", size_bytes=len(vcf_bytes),
                    orig_size=len(vcf_bytes), sha256=hashlib.sha256(vcf_bytes).hexdigest(),
                    version=1, raw_bytes=vcf_bytes,
                )
            cb["record_json"](
                user_id=user_id, device_id="default", category=category,
                subdir=subdir, filename=fname, device_label=serial,
                sha256=sha, data=data, payload=payload,
            )
        else:
            dest = root / subdir / fname
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(json_bytes)
            if category == "contacts" and isinstance(data, list) and data:
                cb["write_contacts_vcf"](data, root / subdir / f"contacts_{ts}.vcf")
            if cb.get("record_json"):
                try:
                    cb["record_json"](
                        user_id=user_id, device_id="default", category=category,
                        subdir=subdir, filename=fname, device_label=serial,
                        sha256=sha, data=data, payload=payload,
                    )
                except Exception:
                    pass
        cb["append_manifest"](root, sha, f"{subdir}/{fname}")
        cnt = payload["count"]
        with _JOBS_LOCK:
            job["uploaded"] += 1
            job["records"] += cnt
        cb["append_activity"](root, user_id, username, "adb_json", f"{subdir}/{fname} ({cnt} records)")
        log_line(f"[OK] {category} → {cnt} records saved{' to database' if db_only else ''}")

    manifest_idx = cb["load_manifest"](root)
    tmp_dir = Path(tempfile.mkdtemp(prefix="pv_adb_"))

    def pull_remote_file(remote_path: str, subdir: str) -> None:
        if cancel_ev.is_set():
            return
        base = _safe_filename(os.path.basename(remote_path))
        write_live("running", cur=base)
        local_tmp = tmp_dir / f"{uuid.uuid4().hex[:8]}_{base}"
        try:
            p = _adb_cmd(adb, serial, ["pull", "-a", remote_path, str(local_tmp)], timeout=180)
            if p.returncode != 0 or not local_tmp.exists():
                with _JOBS_LOCK:
                    job["failed"] += 1
                log_line(f"[ERR] Failed pulling {base}")
                return
            size_bytes = local_tmp.stat().st_size
            sha = _sha256_file(local_tmp)
            if sha in manifest_idx:
                local_tmp.unlink(missing_ok=True)
                with _JOBS_LOCK:
                    job["skipped"] += 1
                return
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            uid = uuid.uuid4().hex[:8]
            stored = f"{ts}_{uid}_{base}"
            mtime = str(int(local_tmp.stat().st_mtime))
            db_only = bool(cb.get("db_only") and cb["db_only"]())
            if db_only and cb.get("record_file"):
                raw_bytes = local_tmp.read_bytes()
                local_tmp.unlink(missing_ok=True)
                cb["record_file"](
                    user_id=user_id, device_id="default", category=subdir,
                    original_name=base, stored_name=stored,
                    stored_rel=f"{subdir}/{stored}", orig_path=f"adb:{remote_path}",
                    size_bytes=size_bytes, orig_size=size_bytes, sha256=sha,
                    version=1, client_mtime=mtime, raw_bytes=raw_bytes,
                )
            else:
                dest = root / subdir / stored
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(local_tmp), str(dest))
                if cb.get("record_file"):
                    try:
                        cb["record_file"](
                            user_id=user_id, device_id="default", category=subdir,
                            original_name=base, stored_name=stored,
                            stored_rel=f"{subdir}/{stored}", orig_path=f"adb:{remote_path}",
                            size_bytes=size_bytes, orig_size=size_bytes, sha256=sha,
                            version=1, client_mtime=mtime, file_path=dest,
                        )
                    except Exception:
                        pass
            manifest_idx[sha] = f"{subdir}/{stored}"
            cb["append_manifest"](root, sha, f"{subdir}/{stored}")
            cb["append_csv"](root, {
                "timestamp": ts,
                "original_name": base,
                "saved_name": stored,
                "category": subdir,
                "size_bytes": size_bytes,
                "orig_size": size_bytes,
                "sha256": sha,
                "client_mtime": mtime,
                "orig_path": f"adb:{remote_path}",
            })
            with _JOBS_LOCK:
                job["uploaded"] += 1
            log_line(f"[OK] {base} → {subdir}/ ({size_bytes // 1024} KB){' [DB]' if db_only else ''}")
        except Exception as exc:
            local_tmp.unlink(missing_ok=True)
            with _JOBS_LOCK:
                job["failed"] += 1
            log_line(f"[ERR] {base}: {exc}")

    def scan_and_pull_dir(remote_dir: str, subdir: str, exts: tuple[str, ...], name_prefix: str = "") -> None:
        if cancel_ev.is_set():
            return
        ext_clause = " -o ".join(f"-iname '*{e}'" for e in exts)
        prefix_clause = f"-name '{name_prefix}' " if name_prefix else ""
        q_dir = remote_dir.replace("'", "'\\''")
        cmd = f"[ -d '{q_dir}' ] && find '{q_dir}' -maxdepth 15 -type f {prefix_clause}\\( {ext_clause} \\) 2>/dev/null"
        out = _adb_shell(adb, serial, cmd, timeout=45)
        paths = [ln.strip() for ln in out.splitlines() if ln.strip().startswith("/")]
        if not paths:
            log_line(f"[SKIP] {remote_dir}: 0 matching files")
            return
        log_line(f"Found {len(paths)} file(s) in {remote_dir} → {subdir}/")
        for rp in paths:
            if cancel_ev.is_set():
                break
            pull_remote_file(rp, subdir)

    try:
        cb["append_activity"](root, user_id, username, "adb_start", f"device={serial} cats={','.join(cats)}")
        log_line(f"Connected to {serial}. Starting {len(cats)} category(ies)…")

        # ── 1. Device Info ───────────────────────────────────────────────────
        if "DEVICE_INFO" in cats and not cancel_ev.is_set():
            write_live("running", "Device Info")
            gp = lambda k: _adb_shell(adb, serial, f"getprop {k}").strip()
            mem = _adb_shell(adb, serial, "cat /proc/meminfo | grep -E 'MemTotal|MemAvailable'")
            ram_total = ram_avail = ""
            for ml in mem.splitlines():
                m = re.search(r"(\d+)", ml)
                if not m:
                    continue
                gb = f"{int(m.group(1)) / 1048576:.2f} GB"
                if "MemTotal" in ml:
                    ram_total = gb
                elif "MemAvailable" in ml:
                    ram_avail = gb
            df_line = _adb_shell(adb, serial, "df -h /sdcard | tail -1").split()
            bat_raw = _adb_shell(adb, serial, "dumpsys battery | grep -E 'level|status|temperature|health'").strip().replace("\n", "; ")
            info = [{
                "manufacturer": gp("ro.product.manufacturer"),
                "brand": gp("ro.product.brand"),
                "model": gp("ro.product.model"),
                "device": gp("ro.product.device"),
                "hardware": gp("ro.hardware"),
                "board": gp("ro.product.board"),
                "soc_manufacturer": gp("ro.soc.manufacturer"),
                "soc_model": gp("ro.soc.model"),
                "cpu_abi": gp("ro.product.cpu.abi"),
                "cpu_abilist": gp("ro.product.cpu.abilist"),
                "cpu_cores": _adb_shell(adb, serial, "nproc").strip(),
                "android_version": gp("ro.build.version.release"),
                "api_level": gp("ro.build.version.sdk"),
                "security_patch": gp("ro.build.version.security_patch"),
                "build_id": gp("ro.build.display.id"),
                "fingerprint": gp("ro.build.fingerprint"),
                "bootloader": gp("ro.bootloader"),
                "baseband": gp("gsm.version.baseband"),
                "kernel": _adb_shell(adb, serial, "uname -r").strip(),
                "timezone": gp("persist.sys.timezone"),
                "locale": gp("persist.sys.locale") or gp("ro.product.locale"),
                "screen_density_dpi": gp("ro.sf.lcd_density"),
                "ram_total": ram_total,
                "ram_available": ram_avail,
                "storage_total": df_line[1] if len(df_line) >= 5 else "",
                "storage_used": df_line[2] if len(df_line) >= 5 else "",
                "storage_free": df_line[3] if len(df_line) >= 5 else "",
                "storage_used_pct": df_line[4] if len(df_line) >= 5 else "",
                "sim_operator": gp("gsm.sim.operator.alpha"),
                "network_operator": gp("gsm.operator.alpha"),
                "network_type": gp("gsm.network.type"),
                "battery": bat_raw,
                "serial": serial,
                "backup_time": datetime.now().isoformat(timespec="seconds"),
            }]
            save_json("device_info", "device_info", info)

        # ── 2. Installed Apps ────────────────────────────────────────────────
        if "APPS" in cats and not cancel_ev.is_set():
            write_live("running", "Installed Apps")
            raw_pkgs = _adb_shell(adb, serial, "pm list packages -3 -i")
            apps = []
            for ln in raw_pkgs.splitlines():
                ln = ln.strip()
                if not ln.startswith("package:"):
                    continue
                body = ln[len("package:"):].strip()
                parts = body.split()
                pkg = parts[0] if parts else ""
                inst = ""
                for pt in parts[1:]:
                    if pt.startswith("installer="):
                        inst = pt.split("=", 1)[1]
                if pkg:
                    apps.append({"package": pkg, "installer": inst})
            save_json("apps", "apps", apps)

        # ── 3. Contacts ──────────────────────────────────────────────────────
        if "CONTACTS" in cats and not cancel_ev.is_set():
            write_live("running", "Contacts")
            out = _adb_shell(
                adb, serial,
                "content query --uri content://com.android.contacts/data/phones --projection display_name:data1",
                timeout=60,
            )
            rows = parse_content_query(out)
            contacts = []
            for r in rows:
                num = (r.get("data1") or "").strip()
                name = (r.get("display_name") or "").strip()
                if num or name:
                    contacts.append({"name": name or num, "number": num})
            save_json("contacts", "contacts", contacts)

        # ── 4. SMS Messages ──────────────────────────────────────────────────
        if "SMS" in cats and not cancel_ev.is_set():
            write_live("running", "SMS Messages")
            out = _adb_shell(
                adb, serial,
                "content query --uri content://sms/ --projection address:type:date:body:read",
                timeout=90,
            )
            rows = parse_content_query(out)
            type_map = {"1": "inbox", "2": "sent", "3": "draft", "4": "outbox", "5": "failed", "6": "queued"}
            sms = []
            for r in rows:
                sms.append({
                    "address": r.get("address", ""),
                    "type": type_map.get(r.get("type", ""), r.get("type", "")),
                    "received": _fmt_android_ts(r.get("date", "")),
                    "body": r.get("body", ""),
                    "read": r.get("read", ""),
                })
            save_json("sms", "sms", sms)

        # ── 5. Call Logs ─────────────────────────────────────────────────────
        if "CALL_LOGS" in cats and not cancel_ev.is_set():
            write_live("running", "Call Logs")
            out = _adb_shell(
                adb, serial,
                "content query --uri content://call_log/calls/ --projection name:number:type:date:duration",
                timeout=60,
            )
            rows = parse_content_query(out)
            ctype_map = {"1": "incoming", "2": "outgoing", "3": "missed", "4": "voicemail", "5": "rejected", "6": "blocked"}
            calls = []
            for r in rows:
                calls.append({
                    "name": r.get("name", ""),
                    "phone_number": r.get("number", ""),
                    "type": ctype_map.get(r.get("type", ""), r.get("type", "")),
                    "date": _fmt_android_ts(r.get("date", "")),
                    "duration": r.get("duration", "0"),
                })
            save_json("call_logs", "call_logs", calls)

        # ── 6. Alarms & Clock ────────────────────────────────────────────────
        if "ALARMS_CLOCK" in cats and not cancel_ev.is_set():
            write_live("running", "Alarms & Clock")
            tz = _adb_shell(adb, serial, "getprop persist.sys.timezone").strip()
            sys_s = _adb_shell(adb, serial, "settings list system | grep -iE 'alarm|clock|time|snooze|timer'")
            glb_s = _adb_shell(adb, serial, "settings list global | grep -iE 'alarm|clock|time_12_24|auto_time|next_alarm'")
            dump_s = _adb_shell(adb, serial, "dumpsys alarm | grep -iE 'Next alarm|AlarmClock|alarm_alert|RTC_WAKEUP' | head -n 40")

            def _kv(txt: str) -> dict:
                out_d = {}
                for l in txt.splitlines():
                    if "=" in l:
                        k, _, v = l.partition("=")
                        out_d[k.strip()] = v.strip()
                return out_d

            alarm_files = [
                p.strip() for p in _adb_shell(adb, serial, "find /sdcard/Alarms /sdcard/Notifications -maxdepth 3 -type f 2>/dev/null").splitlines()
                if p.strip()
            ]
            alarms_data = [{
                "timezone": tz,
                "local_time": datetime.now().isoformat(timespec="seconds"),
                "system_settings": _kv(sys_s),
                "global_settings": _kv(glb_s),
                "dumpsys_summary": [l.strip() for l in dump_s.splitlines() if l.strip()],
                "alarm_audio_files": alarm_files,
            }]
            save_json("alarms_clock", "alarms_clock", alarms_data)

        # ── 7-19. File-based Categories ──────────────────────────────────────
        file_plan = [
            ("DCIM",        "camera_dcim", [("/sdcard/DCIM/Camera", IMG_EXTS), ("/sdcard/DCIM", IMG_EXTS)]),
            ("SCREENSHOTS", "screenshots", [("/sdcard/Pictures/Screenshots", IMG_EXTS), ("/sdcard/DCIM/Screenshots", IMG_EXTS)]),
            ("PICTURES",    "pictures",    [("/sdcard/Pictures", IMG_EXTS)]),
            ("WALLPAPERS",  "wallpapers",  [("/sdcard/Wallpapers", IMG_EXTS), ("/sdcard/Pictures/Wallpapers", IMG_EXTS)]),
            ("VIDEOS",      "videos",      [("/sdcard/Movies", VID_EXTS), ("/sdcard/DCIM/Camera", VID_EXTS), ("/sdcard/DCIM/Video", VID_EXTS)]),
            ("AUDIO",       "audio",       [
                ("/sdcard/Music", AUD_EXTS), ("/sdcard/Recordings", AUD_EXTS),
                ("/sdcard/Audiobooks", AUD_EXTS), ("/sdcard/Podcasts", AUD_EXTS),
                ("/sdcard/Ringtones", AUD_EXTS), ("/sdcard/Notifications", AUD_EXTS),
                ("/sdcard/Alarms", AUD_EXTS), ("/sdcard/Download", AUD_EXTS),
            ]),
            ("RINGTONES",   "ringtones",   [("/sdcard/Ringtones", AUD_EXTS), ("/sdcard/Notifications", AUD_EXTS)]),
            ("WHATSAPP",    "whatsapp",    [
                ("/sdcard/WhatsApp/Media", ALL_MEDIA_EXTS),
                ("/sdcard/Android/media/com.whatsapp/WhatsApp/Media", ALL_MEDIA_EXTS),
            ]),
            ("TELEGRAM",    "telegram",    [("/sdcard/Telegram", ALL_MEDIA_EXTS)]),
            ("DOWNLOADS",   "downloads",   [("/sdcard/Download", IMG_EXTS + VID_EXTS + AUD_EXTS + DOC_EXTS + ARC_EXTS + (".apk",))]),
            ("DOCUMENTS",   "documents",   [("/sdcard/Documents", DOC_EXTS + ARC_EXTS)]),
            ("ARCHIVES",    "archives",    [("/sdcard/Download", ARC_EXTS), ("/sdcard/Documents", ARC_EXTS)]),
            ("EBOOKS",      "ebooks",      [
                ("/sdcard/Books", EBOOK_EXTS), ("/sdcard/eBooks", EBOOK_EXTS),
                ("/sdcard/Download", (".epub", ".mobi", ".azw3", ".fb2", ".djvu")),
                ("/sdcard/Documents", (".epub", ".mobi", ".azw3", ".fb2", ".djvu")),
            ]),
        ]

        for cat_id, subdir, targets in file_plan:
            if cat_id in cats and not cancel_ev.is_set():
                write_live("running", cat_id)
                for remote_dir, exts in targets:
                    if cancel_ev.is_set():
                        break
                    scan_and_pull_dir(remote_dir, subdir, exts)

        # ── 20. APKs ─────────────────────────────────────────────────────────
        if "APKS" in cats and not cancel_ev.is_set():
            write_live("running", "APK Packages")
            raw_pkgs = _adb_shell(adb, serial, "pm list packages -3")
            pkgs = [ln.strip()[len("package:"):] for ln in raw_pkgs.splitlines() if ln.strip().startswith("package:")]
            log_line(f"Extracting APKs for {len(pkgs)} third-party apps…")
            for pkg in pkgs:
                if cancel_ev.is_set():
                    break
                apk_out = _adb_shell(adb, serial, f"pm path {pkg}")
                apk_path = ""
                for al in apk_out.splitlines():
                    if al.startswith("package:") and al.strip().endswith("base.apk"):
                        apk_path = al.strip()[len("package:"):]
                        break
                if not apk_path and apk_out.strip().startswith("package:"):
                    apk_path = apk_out.splitlines()[0].strip()[len("package:"):]
                if not apk_path:
                    continue
                local_tmp = tmp_dir / f"{pkg}.apk"
                try:
                    p = _adb_cmd(adb, serial, ["pull", apk_path, str(local_tmp)], timeout=120)
                    if p.returncode != 0 or not local_tmp.exists():
                        with _JOBS_LOCK:
                            job["failed"] += 1
                        continue
                    size_bytes = local_tmp.stat().st_size
                    sha = _sha256_file(local_tmp)
                    if sha in manifest_idx:
                        local_tmp.unlink(missing_ok=True)
                        with _JOBS_LOCK:
                            job["skipped"] += 1
                        continue
                    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                    uid = uuid.uuid4().hex[:8]
                    stored = f"{ts}_{uid}_{pkg}.apk"
                    db_only = bool(cb.get("db_only") and cb["db_only"]())
                    if db_only and cb.get("record_file"):
                        raw_bytes = local_tmp.read_bytes()
                        local_tmp.unlink(missing_ok=True)
                        cb["record_file"](
                            user_id=user_id, device_id="default", category="apks",
                            original_name=f"{pkg}.apk", stored_name=stored,
                            stored_rel=f"apks/{stored}", orig_path=f"adb:{apk_path}",
                            size_bytes=size_bytes, orig_size=size_bytes, sha256=sha,
                            version=1, client_mtime="", raw_bytes=raw_bytes,
                        )
                    else:
                        dest = root / "apks" / stored
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        shutil.move(str(local_tmp), str(dest))
                        if cb.get("record_file"):
                            try:
                                cb["record_file"](
                                    user_id=user_id, device_id="default", category="apks",
                                    original_name=f"{pkg}.apk", stored_name=stored,
                                    stored_rel=f"apks/{stored}", orig_path=f"adb:{apk_path}",
                                    size_bytes=size_bytes, orig_size=size_bytes, sha256=sha,
                                    version=1, client_mtime="", file_path=dest,
                                )
                            except Exception:
                                pass
                    manifest_idx[sha] = f"apks/{stored}"
                    cb["append_manifest"](root, sha, f"apks/{stored}")
                    cb["append_csv"](root, {
                        "timestamp": ts, "original_name": f"{pkg}.apk", "saved_name": stored,
                        "category": "apks", "size_bytes": size_bytes, "orig_size": size_bytes,
                        "sha256": sha, "client_mtime": "", "orig_path": f"adb:{apk_path}",
                    })
                    with _JOBS_LOCK:
                        job["uploaded"] += 1
                    log_line(f"[OK] {pkg}.apk → apks/ ({size_bytes // 1024} KB){' [DB]' if db_only else ''}")
                except Exception as exc:
                    local_tmp.unlink(missing_ok=True)
                    with _JOBS_LOCK:
                        job["failed"] += 1
                    log_line(f"[ERR] {pkg}.apk: {exc}")

        # ── 21. Photo & Video Recovery ───────────────────────────────────────
        if "RECOVERY" in cats and not cancel_ev.is_set():
            write_live("running", "Photo & Video Recovery")
            scan_and_pull_dir("/sdcard", "recovery/photos", IMG_EXTS, name_prefix=".trashed-*")
            scan_and_pull_dir("/sdcard", "recovery/videos", VID_EXTS, name_prefix=".trashed-*")
            recov_dirs = [
                "/sdcard/.Trash", "/sdcard/.trash", "/sdcard/.Recycle",
                "/sdcard/DCIM/.Trash", "/sdcard/Pictures/.Trash", "/sdcard/Movies/.Trash",
                "/sdcard/.thumbnails", "/sdcard/DCIM/.thumbnails",
                "/sdcard/Pictures/.thumbnails", "/sdcard/Movies/.thumbnails",
                "/sdcard/WhatsApp/Media/.Statuses",
                "/sdcard/Android/media/com.whatsapp/WhatsApp/Media/.Statuses",
                "/sdcard/Android/media/com.whatsapp/WhatsApp/Media/.Links",
                "/sdcard/Android/media/com.whatsapp/WhatsApp/.Shared",
            ]
            for rd in recov_dirs:
                if cancel_ev.is_set():
                    break
                scan_and_pull_dir(rd, "recovery/photos", IMG_EXTS)
                scan_and_pull_dir(rd, "recovery/videos", VID_EXTS)

        # ── 22. Android Activity & ALL Stored System Logs ────────────────────
        if "ACTIVITY_LOGS" in cats and not cancel_ev.is_set():
            write_live("running", "All Stored Android Logs")
            log_line("Collecting ALL accessible stored Android logs (full buffers, no truncation)…")
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            saved_logs: list[dict] = []

            def _save_raw_log(filename: str, content: str, source_desc: str) -> int:
                if not content or not content.strip():
                    return 0
                raw_bytes = content.encode("utf-8", errors="replace")
                size_b = len(raw_bytes)
                sha = hashlib.sha256(raw_bytes).hexdigest()
                line_cnt = content.count("\n") + 1
                mtime_s = str(int(datetime.utcnow().timestamp()))
                db_only = bool(cb.get("db_only") and cb["db_only"]())
                if db_only and cb.get("record_file"):
                    cb["record_file"](
                        user_id=user_id, device_id="default", category="activity_logs",
                        original_name=filename, stored_name=filename,
                        stored_rel=f"activity_logs/{filename}", orig_path=f"adb:{source_desc}",
                        size_bytes=size_b, orig_size=size_b, sha256=sha,
                        version=1, client_mtime=mtime_s, raw_bytes=raw_bytes,
                    )
                else:
                    dest = root / "activity_logs" / filename
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(raw_bytes)
                    if cb.get("record_file"):
                        try:
                            cb["record_file"](
                                user_id=user_id, device_id="default", category="activity_logs",
                                original_name=filename, stored_name=filename,
                                stored_rel=f"activity_logs/{filename}", orig_path=f"adb:{source_desc}",
                                size_bytes=size_b, orig_size=size_b, sha256=sha,
                                version=1, client_mtime=mtime_s, file_path=dest,
                            )
                        except Exception:
                            pass
                cb["append_manifest"](root, sha, f"activity_logs/{filename}")
                cb["append_csv"](root, {
                    "timestamp": ts,
                    "original_name": filename,
                    "saved_name": filename,
                    "category": "activity_logs",
                    "size_bytes": size_b,
                    "orig_size": size_b,
                    "sha256": sha,
                    "client_mtime": mtime_s,
                    "orig_path": f"adb:{source_desc}",
                })
                with _JOBS_LOCK:
                    job["uploaded"] += 1
                saved_logs.append({"file": filename, "source": source_desc, "lines": line_cnt, "size_kb": round(size_b / 1024, 1)})
                log_line(f"[OK] {filename} → {line_cnt} lines ({size_b // 1024} KB){' [DB]' if db_only else ''}")
                return line_cnt

            # 1. FULL logcat across ALL ring buffers (main, system, radio, events, crash, kernel)
            if not cancel_ev.is_set():
                write_live("running", "Logs: logcat (all buffers)")
                lc_all = _adb_shell(adb, serial, "logcat -d -b all -v threadtime", timeout=120)
                if not lc_all.strip():
                    lc_all = _adb_shell(adb, serial, "logcat -d -v threadtime", timeout=120)
                _save_raw_log(f"logcat_all_buffers_{ts}.txt", lc_all, "logcat -d -b all -v threadtime")

            # 2. FULL DropBoxManager (stored days of crashes, ANRs, WTF, system events)
            if not cancel_ev.is_set():
                write_live("running", "Logs: DropBox history")
                dropbox_raw = _adb_shell(adb, serial, "dumpsys dropbox --print", timeout=120)
                _save_raw_log(f"dropbox_full_{ts}.txt", dropbox_raw, "dumpsys dropbox --print")

            # 3. FULL UsageStats (all stored foreground/background app & screen events)
            usage_raw = ""
            if not cancel_ev.is_set():
                write_live("running", "Logs: UsageStats (full)")
                usage_raw = _adb_shell(adb, serial, "dumpsys usagestats", timeout=120)
                _save_raw_log(f"usagestats_full_{ts}.txt", usage_raw, "dumpsys usagestats")

            # 4. FULL BatteryStats (charging, screen on/off, app wake history)
            if not cancel_ev.is_set():
                write_live("running", "Logs: BatteryStats (full)")
                bat_raw = _adb_shell(adb, serial, "dumpsys batterystats", timeout=120)
                _save_raw_log(f"batterystats_full_{ts}.txt", bat_raw, "dumpsys batterystats")

            # 5. FULL Activity, Tasks & Broadcast history
            if not cancel_ev.is_set():
                write_live("running", "Logs: Activity & Recents")
                act_raw = _adb_shell(adb, serial, "dumpsys activity recents; echo '=== BROADCASTS ==='; dumpsys activity broadcasts history", timeout=90)
                _save_raw_log(f"activity_full_{ts}.txt", act_raw, "dumpsys activity recents + broadcasts")

            # 6. FULL Notification history
            if not cancel_ev.is_set():
                write_live("running", "Logs: Notifications (full)")
                notif_raw = _adb_shell(adb, serial, "dumpsys notification", timeout=90)
                _save_raw_log(f"notifications_full_{ts}.txt", notif_raw, "dumpsys notification")

            # 7. FULL Power & Connectivity history
            if not cancel_ev.is_set():
                write_live("running", "Logs: Power & Network")
                pwr_raw = _adb_shell(adb, serial, "dumpsys power", timeout=60)
                _save_raw_log(f"power_full_{ts}.txt", pwr_raw, "dumpsys power")
                net_raw = _adb_shell(adb, serial, "dumpsys connectivity; echo '=== WIFI ==='; dumpsys wifi", timeout=90)
                _save_raw_log(f"network_full_{ts}.txt", net_raw, "dumpsys connectivity + wifi")

            # 8. Stored .log / .slog / bugreport files on /sdcard
            if not cancel_ev.is_set():
                write_live("running", "Logs: /sdcard log files")
                scan_and_pull_dir("/sdcard", "activity_logs", (".log", ".slog", ".bugreport"))
                for ldir in ("/sdcard/logs", "/sdcard/Logs", "/sdcard/log", "/sdcard/bugreports", "/sdcard/crash"):
                    if cancel_ev.is_set():
                        break
                    scan_and_pull_dir(ldir, "activity_logs", (".txt", ".log", ".zip", ".gz", ".json"))

            # Structured app usage events (ALL events, no 500-line cap)
            structured_events = parse_usagestats_events(usage_raw) if usage_raw else []
            if structured_events:
                save_json("app_usage_events", "activity_logs", structured_events)

            summary_payload = [{
                "device": serial,
                "collected_at": datetime.now().isoformat(timespec="seconds"),
                "files_saved": saved_logs,
                "total_usage_events": len(structured_events),
                "note": "Collected all unrooted ADB-accessible stored logs (all logcat buffers, dropbox, usagestats, batterystats, activity, notifications, power, network, and /sdcard log files). Root-only /data/misc/logd & /data/tombstones require root access.",
            }]
            save_json("activity_logs", "activity_logs", summary_payload)

        final_status = "cancelled" if cancel_ev.is_set() else "done"
        with _JOBS_LOCK:
            job["status"] = final_status
            job["finished_at"] = datetime.now().isoformat(timespec="seconds")
        write_live("done", "Completed" if final_status == "done" else "Cancelled", "")
        log_line(f"═══ ADB Backup {final_status.upper()} (Saved: {job['uploaded']}, Skipped: {job['skipped']}, Failed: {job['failed']}) ═══")
        cb["append_activity"](
            root, user_id, username, "adb_finish",
            f"{final_status} saved={job['uploaded']} skipped={job['skipped']} failed={job['failed']}",
        )
    except Exception as exc:
        with _JOBS_LOCK:
            job["status"] = "error"
            job["finished_at"] = datetime.now().isoformat(timespec="seconds")
        write_live("error", "Error", str(exc))
        log_line(f"[ERR] Fatal ADB error: {exc}")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
