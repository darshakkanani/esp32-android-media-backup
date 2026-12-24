#!/usr/bin/env python3
"""
adb_restore.py — Wired USB / ADB Restore Engine for PixelVault
==============================================================
Restores every restorable backup & recovery category from a user's
isolated vault back onto a connected Android device over USB ADB.

Supports:
  - Media, Messaging, Files & Recovery folders (adb push + original filename
    restoration + MediaStore scan broadcast)
  - APK packages (adb install -r)
  - Contacts (push latest .vcf + trigger Android vCard import intent)
  - Call Logs (content insert with graceful fallback to Download JSON)
  - SMS & Alarms/Clock (best-effort settings/JSON restore to Download)
"""

import os
import re
import json
import threading
import subprocess
from pathlib import Path
from datetime import datetime

from adb_backup import find_adb, list_devices, _adb_cmd, _adb_shell

RESTORE_CATEGORIES = [
    {"id": "CONTACTS",        "label": "Contacts (.vcf)",     "group": "Personal Data", "subdir": "contacts",        "dest": "/sdcard/Download/contacts_restore.vcf", "desc": "Push .vcf & launch Android Contacts import"},
    {"id": "APKS",            "label": "APK Packages",        "group": "Apps",          "subdir": "apks",            "dest": "adb install -r",                        "desc": "Reinstall backed-up third-party apps"},
    {"id": "DCIM",            "label": "Camera Roll (DCIM)",  "group": "Media",         "subdir": "camera_dcim",     "dest": "/sdcard/DCIM/Camera",                   "desc": "Restore photos to Camera Roll"},
    {"id": "SCREENSHOTS",     "label": "Screenshots",         "group": "Media",         "subdir": "screenshots",     "dest": "/sdcard/Pictures/Screenshots",          "desc": "Restore screenshots folder"},
    {"id": "PICTURES",        "label": "Pictures",            "group": "Media",         "subdir": "pictures",        "dest": "/sdcard/Pictures",                      "desc": "Restore Pictures directory"},
    {"id": "WALLPAPERS",      "label": "Wallpapers",          "group": "Media",         "subdir": "wallpapers",      "dest": "/sdcard/Pictures/Wallpapers",           "desc": "Restore wallpapers"},
    {"id": "VIDEOS",          "label": "Videos / Movies",     "group": "Media",         "subdir": "videos",          "dest": "/sdcard/Movies",                        "desc": "Restore videos & movies"},
    {"id": "AUDIO",           "label": "Audio & Music",       "group": "Media",         "subdir": "audio",           "dest": "/sdcard/Music",                         "desc": "Restore music & recordings"},
    {"id": "RINGTONES",       "label": "Ringtones",           "group": "Media",         "subdir": "ringtones",       "dest": "/sdcard/Ringtones",                     "desc": "Restore ringtone audio files"},
    {"id": "WHATSAPP",        "label": "WhatsApp Media",      "group": "Messaging",     "subdir": "whatsapp",        "dest": "/sdcard/Android/media/com.whatsapp/WhatsApp/Media/PixelVault_Restored", "desc": "Restore WhatsApp media files"},
    {"id": "TELEGRAM",        "label": "Telegram Media",      "group": "Messaging",     "subdir": "telegram",        "dest": "/sdcard/Telegram/PixelVault_Restored",  "desc": "Restore Telegram media files"},
    {"id": "DOWNLOADS",       "label": "Downloads",           "group": "Files",         "subdir": "downloads",       "dest": "/sdcard/Download",                      "desc": "Restore downloaded files"},
    {"id": "DOCUMENTS",       "label": "Documents",           "group": "Files",         "subdir": "documents",       "dest": "/sdcard/Documents",                     "desc": "Restore documents"},
    {"id": "ARCHIVES",        "label": "Archives",            "group": "Files",         "subdir": "archives",        "dest": "/sdcard/Download/Archives",             "desc": "Restore ZIP/TAR/7Z/RAR archives"},
    {"id": "EBOOKS",          "label": "E-Books",             "group": "Files",         "subdir": "ebooks",          "dest": "/sdcard/Books",                         "desc": "Restore EPUB/MOBI/PDF e-books"},
    {"id": "RECOVERY_PHOTOS", "label": "Recovered Photos",    "group": "Recovery",      "subdir": "recovery/photos", "dest": "/sdcard/Pictures/PixelVault_Recovered", "desc": "Restore recovered & carved photos"},
    {"id": "RECOVERY_VIDEOS", "label": "Recovered Videos",    "group": "Recovery",      "subdir": "recovery/videos", "dest": "/sdcard/Movies/PixelVault_Recovered",   "desc": "Restore recovered videos"},
    {"id": "CALL_LOGS",       "label": "Call Logs",           "group": "Personal Data", "subdir": "call_logs",       "dest": "content://call_log/calls/ + Download",  "desc": "Best-effort insert + export JSON to phone"},
    {"id": "SMS",             "label": "SMS Backup JSON",     "group": "Personal Data", "subdir": "sms",             "dest": "/sdcard/Download/PixelVault_Restored",  "desc": "Push SMS JSON to phone (Android restricts direct SMS write)"},
    {"id": "ALARMS_CLOCK",    "label": "Alarms & Clock",      "group": "Personal Data", "subdir": "alarms_clock",    "dest": "/sdcard/Download/PixelVault_Restored",  "desc": "Restore clock JSON & permitted alarm settings"},
]

RESTORE_CATEGORY_IDS = [c["id"] for c in RESTORE_CATEGORIES]
_FILE_CAT_MAP = {
    c["id"]: (c["subdir"], c["dest"])
    for c in RESTORE_CATEGORIES
    if c["id"] not in ("CONTACTS", "APKS", "CALL_LOGS", "SMS", "ALARMS_CLOCK")
}

_PREFIX_RE = re.compile(r"^\d{8}_\d{6}_[0-9a-fA-F]{8}_(.+)$")

_JOBS_LOCK = threading.Lock()
_JOBS: dict[str, dict] = {}


def strip_storage_prefix(filename: str) -> str:
    """Convert '20261223_105440_49cc8919_PXL_123.jpg' back to 'PXL_123.jpg'."""
    m = _PREFIX_RE.match(filename)
    return m.group(1) if m else filename


def get_restore_counts(backup_root: Path) -> dict[str, int]:
    counts: dict[str, int] = {}
    for c in RESTORE_CATEGORIES:
        d = backup_root / c["subdir"]
        if not d.exists():
            counts[c["id"]] = 0
            continue
        if c["id"] == "CONTACTS":
            counts[c["id"]] = sum(1 for p in d.glob("*.vcf") if p.is_file())
        elif c["id"] == "APKS":
            counts[c["id"]] = sum(1 for p in d.glob("*.apk") if p.is_file())
        elif c["id"] in ("CALL_LOGS", "SMS", "ALARMS_CLOCK"):
            counts[c["id"]] = sum(1 for p in d.glob("*.json") if p.is_file())
        else:
            counts[c["id"]] = sum(1 for p in d.iterdir() if p.is_file())
    return counts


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
                "restored": 0,
                "skipped": 0,
                "failed": 0,
                "logs": [],
            }
        return {
            "status": job["status"],
            "active": job["status"] == "running",
            "device": job["device"],
            "phase": job["phase"],
            "current_file": job["current_file"],
            "restored": job["restored"],
            "skipped": job["skipped"],
            "failed": job["failed"],
            "started_at": job["started_at"],
            "finished_at": job.get("finished_at", ""),
            "categories": job["categories"],
            "logs": list(job["logs"][-80:]),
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
    append_activity,
) -> tuple[bool, str]:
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
        if not any(d["serial"] == target_serial for d in authorized):
            return False, f"Selected device '{target_serial}' is not connected or authorized."
    else:
        target_serial = authorized[0]["serial"]

    norm_cats = [c.strip().upper() for c in categories if c.strip().upper() in RESTORE_CATEGORY_IDS]
    if not norm_cats:
        return False, "Please select at least one category to restore."

    with _JOBS_LOCK:
        existing = _JOBS.get(user_id)
        if existing and existing["status"] == "running":
            return False, "An ADB restore is already running for your account."
        cancel_ev = threading.Event()
        job = {
            "status": "running",
            "device": target_serial,
            "phase": "Initializing",
            "current_file": "",
            "restored": 0,
            "skipped": 0,
            "failed": 0,
            "started_at": datetime.now().isoformat(timespec="seconds"),
            "finished_at": "",
            "categories": norm_cats,
            "logs": [],
            "cancel_event": cancel_ev,
        }
        _JOBS[user_id] = job

    t = threading.Thread(
        target=_run_restore,
        args=(adb, user_id, username, backup_root, target_serial, norm_cats, job, cancel_ev, append_activity),
        daemon=True,
    )
    t.start()
    return True, f"Started ADB restore to {target_serial} ({len(norm_cats)} categories)."


def _run_restore(
    adb: str,
    user_id: str,
    username: str,
    root: Path,
    serial: str,
    cats: list[str],
    job: dict,
    cancel_ev: threading.Event,
    append_activity,
) -> None:
    def log_line(msg: str) -> None:
        line = f"[{datetime.now().strftime('%H:%M:%S')}] {msg}"
        with _JOBS_LOCK:
            job["logs"].append(line)
            if len(job["logs"]) > 250:
                job["logs"] = job["logs"][-250:]

    def set_phase(phase: str, cur: str = "") -> None:
        with _JOBS_LOCK:
            job["phase"] = phase
            job["current_file"] = cur

    def trigger_media_scan(remote_path: str) -> None:
        qp = remote_path.replace("'", "'\\''")
        _adb_shell(adb, serial, f"am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d 'file://{qp}' >/dev/null 2>&1")

    def push_file(local_path: Path, remote_dest: str, scan: bool = True) -> bool:
        set_phase(job["phase"], local_path.name)
        try:
            p = _adb_cmd(adb, serial, ["push", str(local_path), remote_dest], timeout=180)
            if p.returncode == 0:
                with _JOBS_LOCK:
                    job["restored"] += 1
                if scan:
                    trigger_media_scan(remote_dest)
                return True
            with _JOBS_LOCK:
                job["failed"] += 1
            log_line(f"[ERR] push failed {local_path.name}: {(p.stderr or p.stdout).strip()[:120]}")
            return False
        except Exception as exc:
            with _JOBS_LOCK:
                job["failed"] += 1
            log_line(f"[ERR] {local_path.name}: {exc}")
            return False

    try:
        append_activity(root, user_id, username, "adb_restore_start", f"device={serial} cats={','.join(cats)}")
        log_line(f"Connected to {serial}. Starting ADB restore ({len(cats)} category(ies))…")

        # ── 1. Contacts (.vcf push + launch Android import UI) ───────────────
        if "CONTACTS" in cats and not cancel_ev.is_set():
            set_phase("Contacts (.vcf)")
            cdir = root / "contacts"
            vcfs = sorted(cdir.glob("*.vcf"), reverse=True) if cdir.exists() else []
            if not vcfs:
                log_line("[SKIP] contacts: no .vcf file found in vault")
            else:
                latest_vcf = vcfs[0]
                remote_vcf = "/sdcard/Download/contacts_restore.vcf"
                if push_file(latest_vcf, remote_vcf, scan=True):
                    log_line(f"[OK] Pushed {latest_vcf.name} → {remote_vcf}")
                    _adb_shell(
                        adb, serial,
                        "am start -a android.intent.action.VIEW -d 'file:///sdcard/Download/contacts_restore.vcf' -t 'text/vcard' >/dev/null 2>&1 || true",
                    )
                    log_line("[INFO] Triggered Android Contacts import dialog on phone screen.")

        # ── 2. APK Packages (adb install -r) ─────────────────────────────────
        if "APKS" in cats and not cancel_ev.is_set():
            set_phase("APK Packages")
            adir = root / "apks"
            apks = sorted(adir.glob("*.apk")) if adir.exists() else []
            if not apks:
                log_line("[SKIP] apks: no .apk files in vault")
            else:
                log_line(f"Installing {len(apks)} APK package(s)…")
                for apk in apks:
                    if cancel_ev.is_set():
                        break
                    clean_name = strip_storage_prefix(apk.name)
                    set_phase("APK Packages", clean_name)
                    try:
                        p = _adb_cmd(adb, serial, ["install", "-r", str(apk)], timeout=180)
                        out = (p.stdout or "") + (p.stderr or "")
                        if p.returncode == 0 and "Success" in out:
                            with _JOBS_LOCK:
                                job["restored"] += 1
                            log_line(f"[OK] Installed {clean_name}")
                        else:
                            with _JOBS_LOCK:
                                job["failed"] += 1
                            log_line(f"[ERR] Install failed {clean_name}: {out.strip().splitlines()[-1] if out.strip() else 'error'}")
                    except Exception as exc:
                        with _JOBS_LOCK:
                            job["failed"] += 1
                        log_line(f"[ERR] {clean_name}: {exc}")

        # ── 3. File-based Media, Messaging, Files & Recovery ─────────────────
        for cat_id, (subdir, remote_dir) in _FILE_CAT_MAP.items():
            if cat_id not in cats or cancel_ev.is_set():
                continue
            set_phase(cat_id)
            ldir = root / subdir
            files = sorted([p for p in ldir.iterdir() if p.is_file()]) if ldir.exists() else []
            if not files:
                log_line(f"[SKIP] {subdir}: 0 files in vault")
                continue
            _adb_shell(adb, serial, f"mkdir -p '{remote_dir}'")
            log_line(f"Restoring {len(files)} file(s) from {subdir}/ → {remote_dir}/")
            for lf in files:
                if cancel_ev.is_set():
                    break
                orig_name = strip_storage_prefix(lf.name)
                remote_target = f"{remote_dir}/{orig_name}"
                if push_file(lf, remote_target, scan=False):
                    log_line(f"[OK] {orig_name} → {remote_dir}/")
            # Scan the restored directory once per category
            _adb_shell(adb, serial, f"am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d 'file://{remote_dir}' >/dev/null 2>&1")

        # ── 4. Call Logs (best-effort content insert + JSON push) ────────────
        if "CALL_LOGS" in cats and not cancel_ev.is_set():
            set_phase("Call Logs")
            cdir = root / "call_logs"
            jsons = sorted(cdir.glob("*.json"), reverse=True) if cdir.exists() else []
            if not jsons:
                log_line("[SKIP] call_logs: no JSON backup in vault")
            else:
                latest = jsons[0]
                _adb_shell(adb, serial, "mkdir -p /sdcard/Download/PixelVault_Restored")
                push_file(latest, "/sdcard/Download/PixelVault_Restored/call_logs_restore.json", scan=False)
                inserted = 0
                try:
                    rows = (json.loads(latest.read_text(encoding="utf-8")).get("data") or [])
                    type_rev = {"incoming": "1", "outgoing": "2", "missed": "3", "voicemail": "4", "rejected": "5", "blocked": "6"}
                    for r in rows[:200]:
                        if cancel_ev.is_set():
                            break
                        num = str(r.get("phone_number") or r.get("number") or "").replace("'", "")
                        if not num:
                            continue
                        ctype = type_rev.get(str(r.get("type", "")).lower(), "1")
                        dur = str(r.get("duration", "0"))
                        if not dur.isdigit():
                            dur = "0"
                        dt_raw = str(r.get("date", ""))
                        date_ms = ""
                        try:
                            dt_obj = datetime.strptime(dt_raw[:19], "%Y-%m-%d %H:%M:%S")
                            date_ms = str(int(dt_obj.timestamp() * 1000))
                        except Exception:
                            date_ms = str(int(datetime.now().timestamp() * 1000))
                        res = _adb_cmd(
                            adb, serial,
                            ["shell", f"content insert --uri content://call_log/calls/ --bind number:s:'{num}' --bind type:i:{ctype} --bind date:l:{date_ms} --bind duration:i:{dur}"],
                            timeout=10,
                        )
                        if res.returncode == 0 and "Error" not in (res.stderr + res.stdout):
                            inserted += 1
                        else:
                            break
                    if inserted > 0:
                        log_line(f"[OK] Inserted {inserted} call log entries directly into Android Call Log.")
                    else:
                        log_line("[WARN] Direct call log insert restricted by Android; JSON saved to /sdcard/Download/PixelVault_Restored/.")
                except Exception as exc:
                    log_line(f"[WARN] Call log insert skipped ({exc}); JSON saved to Download.")

        # ── 5. SMS (push JSON — Android blocks direct non-default SMS write) ─
        if "SMS" in cats and not cancel_ev.is_set():
            set_phase("SMS Messages")
            sdir = root / "sms"
            jsons = sorted(sdir.glob("*.json"), reverse=True) if sdir.exists() else []
            if not jsons:
                log_line("[SKIP] sms: no JSON backup in vault")
            else:
                latest = jsons[0]
                _adb_shell(adb, serial, "mkdir -p /sdcard/Download/PixelVault_Restored")
                if push_file(latest, "/sdcard/Download/PixelVault_Restored/sms_restore.json", scan=False):
                    log_line("[OK] Pushed sms_restore.json → /sdcard/Download/PixelVault_Restored/")
                    log_line("[WARN] Android blocks direct ADB SMS write on non-rooted devices; import JSON via SMS Backup & Restore.")

        # ── 6. Alarms & Clock ────────────────────────────────────────────────
        if "ALARMS_CLOCK" in cats and not cancel_ev.is_set():
            set_phase("Alarms & Clock")
            adir = root / "alarms_clock"
            jsons = sorted(adir.glob("*.json"), reverse=True) if adir.exists() else []
            if not jsons:
                log_line("[SKIP] alarms_clock: no JSON backup in vault")
            else:
                latest = jsons[0]
                _adb_shell(adb, serial, "mkdir -p /sdcard/Download/PixelVault_Restored")
                push_file(latest, "/sdcard/Download/PixelVault_Restored/alarms_clock_restore.json", scan=False)
                restored_keys = 0
                try:
                    data = (json.loads(latest.read_text(encoding="utf-8")).get("data") or [])
                    if data and isinstance(data[0], dict):
                        for ns, field in (("system", "system_settings"), ("global", "global_settings")):
                            kv = data[0].get(field) or {}
                            if isinstance(kv, dict):
                                for k, v in kv.items():
                                    if not re.fullmatch(r"[A-Za-z0-9_.\-]+", str(k)):
                                        continue
                                    qv = str(v).replace("'", "")
                                    res = _adb_cmd(adb, serial, ["shell", f"settings put {ns} {k} '{qv}'"], timeout=10)
                                    if res.returncode == 0:
                                        restored_keys += 1
                except Exception:
                    pass
                log_line(f"[OK] Alarms JSON pushed ({restored_keys} permitted setting(s) applied).")

        final_status = "cancelled" if cancel_ev.is_set() else "done"
        with _JOBS_LOCK:
            job["status"] = final_status
            job["finished_at"] = datetime.now().isoformat(timespec="seconds")
        set_phase("Completed" if final_status == "done" else "Cancelled", "")
        log_line(f"═══ ADB Restore {final_status.upper()} (Restored: {job['restored']}, Skipped: {job['skipped']}, Failed: {job['failed']}) ═══")
        append_activity(
            root, user_id, username, "adb_restore_finish",
            f"{final_status} restored={job['restored']} skipped={job['skipped']} failed={job['failed']}",
        )
    except Exception as exc:
        with _JOBS_LOCK:
            job["status"] = "error"
            job["finished_at"] = datetime.now().isoformat(timespec="seconds")
        set_phase("Error", str(exc))
        log_line(f"[ERR] Fatal ADB restore error: {exc}")
