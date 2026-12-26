#!/usr/bin/env python3
"""
adb_recover.py — PixelVault Deep Recovery engine (Recuva-style, over USB ADB)
==============================================================================
Finds deleted photos / videos / audio / documents on a connected Android phone
using ADB only (no .img / .dd files required) and rates every result the way
Recuva does:  Excellent · Good · Poor · Unrecoverable.

Where deleted media still lives on a *non-rooted* phone (all read through ADB):
  1. Gallery trash          .trashed-<expiry>-<name> / .pending-<ts>-<name>
  2. Recycle folders        .Trash*, *recycle*, .deleted*, .dustbin*, LOST.DIR
  3. Thumbnail caches       .thumbnails/*  and  .thumbdata*  (JPEG-carved)
  4. MediaStore index       rows whose file no longer exists (metadata only)
  5. App caches (deep)      Android/data + Android/media (Photos, Gallery, …)
  6. Raw userdata carve     ROOTED devices only — streamed through `adb exec-out`
                            and carved on the fly (nothing is written to an image)

Scan results are staged under  <vault>/reports/recovery_scan/  (excluded from
ZIP exports) and are only copied into the vault (recovery/photos, …) when the
operator presses "Recover".
"""

from __future__ import annotations

import os
import re
import json
import uuid
import shutil
import hashlib
import threading
import subprocess
from pathlib import Path
from datetime import datetime

import adb_backup as ab

try:
    from PIL import Image
    HAS_PIL = True
except Exception:  # pragma: no cover
    HAS_PIL = False

# ── Constants ────────────────────────────────────────────────────────────────
STATE_SCORE = {"excellent": 4, "good": 3, "poor": 2, "unrecoverable": 1}

IMG_EXT = {".jpg", ".jpeg", ".png", ".webp", ".heic", ".heif", ".gif", ".bmp", ".dng", ".avif"}
VID_EXT = {".mp4", ".mov", ".avi", ".mkv", ".3gp", ".m4v", ".webm", ".ts", ".flv", ".wmv"}
AUD_EXT = {".mp3", ".m4a", ".wav", ".flac", ".aac", ".ogg", ".opus", ".amr", ".3ga"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".csv", ".epub"}

SOURCE_LABELS = {
    "trash":     "Gallery trash",
    "pending":   "Pending / unfinished",
    "trash_dir": "Recycle folder",
    "thumbnail": "Thumbnail cache",
    "thumbdata": "Thumbdata carve",
    "app_cache": "App cache / media",
    "orphan":    "MediaStore index (file gone)",
    "raw_carve": "Raw storage carve (root)",
}

MAX_TRASH_PULL = 400 * 1024 * 1024     # per-file cap for trash/pending/recycle
MAX_SWEEP_PULL = 60 * 1024 * 1024      # per-file cap for app-cache sweep
SWEEP_BUDGET = 2 * 1024 * 1024 * 1024  # total bytes pulled during app-cache sweep
MAX_SWEEP_FILES = 1500
MAX_THUMBDATA_READ = 400 * 1024 * 1024
MAX_ORPHANS = 500
MAX_CARVE = 25 * 1024 * 1024
MIN_CARVE = 8 * 1024

_JOBS_LOCK = threading.Lock()
_JOBS: dict[str, dict] = {}
_RESULTS_LOCK = threading.Lock()


# ══════════════════════════════════════════════════════════════════════════════
# File-structure validators & carver (pure Python — unit testable, no device)
# ══════════════════════════════════════════════════════════════════════════════

def jpeg_end(buf, start: int = 0) -> int:
    """
    Walk JPEG segments from `start` (SOI). Returns the index just past EOI,
    -1 if more data is needed, -2 if the structure is invalid.
    Segment-walking skips EXIF-embedded thumbnails correctly.
    """
    n = len(buf)
    if n < start + 4 or buf[start:start + 3] != b"\xff\xd8\xff":
        return -2 if n >= start + 3 else -1
    i = start + 2
    while True:
        if i + 2 > n:
            return -1
        if buf[i] != 0xFF:
            return -2
        m = buf[i + 1]
        if m == 0xFF:
            i += 1
            continue
        if m == 0xD9:
            return i + 2
        if m == 0x01 or 0xD0 <= m <= 0xD7:
            i += 2
            continue
        if i + 4 > n:
            return -1
        seg_len = (buf[i + 2] << 8) | buf[i + 3]
        if seg_len < 2:
            return -2
        i += 2 + seg_len
        if m == 0xDA:  # SOS → entropy-coded data until next real marker
            while True:
                j = buf.find(b"\xff", i)
                if j == -1 or j + 1 >= n:
                    return -1
                nxt = buf[j + 1]
                if nxt == 0x00 or 0xD0 <= nxt <= 0xD7:
                    i = j + 2
                    continue
                if nxt == 0xFF:
                    i = j + 1
                    continue
                i = j
                break


def png_end(buf, start: int = 0) -> int:
    """Walk PNG chunks from `start`. Same return convention as jpeg_end()."""
    n = len(buf)
    if n < start + 8:
        return -1
    if bytes(buf[start:start + 8]) != b"\x89PNG\r\n\x1a\n":
        return -2
    i = start + 8
    while True:
        if i + 8 > n:
            return -1
        length = int.from_bytes(buf[i:i + 4], "big")
        ctype = bytes(buf[i + 4:i + 8])
        if length > 0x7FFFFFFF or not re.fullmatch(rb"[A-Za-z]{4}", ctype):
            return -2
        i += 12 + length
        if ctype == b"IEND":
            return i if i <= n else -1
        if i > n:
            return -1


def carve_stream(chunks, emit, cancel=None, min_size: int = MIN_CARVE, max_items: int = 5000) -> int:
    """
    Streaming JPEG/PNG carver. `chunks` is any iterable of bytes; `emit(ext, blob, offset)`
    is called for every structurally valid image found. Memory use stays bounded.
    Returns the number of emitted items.
    """
    buf = bytearray()
    base = 0
    found = 0

    def process(final: bool) -> None:
        nonlocal base, found
        pos = 0
        n = len(buf)
        keep_from = None
        while pos < n and found < max_items:
            j = buf.find(b"\xff\xd8\xff", pos)
            p = buf.find(b"\x89PNG\r\n\x1a\n", pos)
            cands = [x for x in (j, p) if x != -1]
            if not cands:
                break
            s = min(cands)
            is_jpeg = (s == j)
            end = jpeg_end(buf, s) if is_jpeg else png_end(buf, s)
            if end == -1:
                if final or (n - s) > MAX_CARVE:
                    pos = s + 3
                    continue
                keep_from = s
                break
            if end < 0:
                pos = s + 3
                continue
            if end - s >= min_size and end - s <= MAX_CARVE:
                emit("jpg" if is_jpeg else "png", bytes(buf[s:end]), base + s)
                found += 1
            pos = end
        if keep_from is None:
            keep_from = max(0, n - 8)  # signature may straddle chunk boundary
        if keep_from:
            del buf[:keep_from]
            base += keep_from

    for chunk in chunks:
        if cancel is not None and cancel.is_set():
            return found
        if not chunk:
            continue
        buf.extend(chunk)
        process(False)
        if found >= max_items:
            return found
    process(True)
    return found


def _walk_boxes(path: Path, size: int) -> tuple[set, bool]:
    """Walk top-level ISO-BMFF boxes. Returns (box types seen, truncated?)."""
    seen: set = set()
    truncated = False
    pos = 0
    with open(path, "rb") as f:
        for _ in range(400):
            if pos + 8 > size:
                break
            f.seek(pos)
            hdr = f.read(16)
            if len(hdr) < 8:
                break
            sz = int.from_bytes(hdr[:4], "big")
            typ = hdr[4:8]
            if sz == 1 and len(hdr) >= 16:
                sz = int.from_bytes(hdr[8:16], "big")
            elif sz == 0:
                sz = size - pos
            if sz < 8:
                break
            seen.add(typ)
            if pos + sz > size:
                truncated = True
                break
            pos += sz
    return seen, truncated


def _kind_from_ext(ext: str) -> str:
    if ext in IMG_EXT:
        return "image"
    if ext in VID_EXT:
        return "video"
    if ext in AUD_EXT:
        return "audio"
    if ext in DOC_EXT:
        return "document"
    return "other"


def _sniff(head: bytes):
    """Return (kind, ext) from magic bytes, or None."""
    if head[:3] == b"\xff\xd8\xff":
        return "image", ".jpg"
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "image", ".png"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "image", ".gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image", ".webp"
    if head[:4] == b"RIFF" and head[8:12] == b"AVI ":
        return "video", ".avi"
    if head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "audio", ".wav"
    if head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"heic", b"heix", b"hevc", b"mif1", b"msf1", b"heim", b"heis"):
            return "image", ".heic"
        if brand == b"avif":
            return "image", ".avif"
        if brand == b"qt  ":
            return "video", ".mov"
        if brand[:3] == b"3gp":
            return "video", ".3gp"
        if brand in (b"M4A ", b"M4B "):
            return "audio", ".m4a"
        return "video", ".mp4"
    if head[:4] == b"\x1a\x45\xdf\xa3":
        return "video", ".mkv"
    if head[:3] == b"ID3" or head[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        return "audio", ".mp3"
    if head[:4] == b"OggS":
        return "audio", ".ogg"
    if head[:4] == b"fLaC":
        return "audio", ".flac"
    if head[:4] == b"%PDF":
        return "document", ".pdf"
    return None


def inspect_file(path: Path, name: str = "") -> dict:
    """
    Recuva-style recoverability rating by validating the file's real structure.
    Returns {kind, ext, state, note, sniffed}. kind is None when the file is not
    recognisable media/document content.
    """
    size = path.stat().st_size
    ext_hint = Path(name or path.name).suffix.lower()
    if size == 0:
        return {"kind": _kind_from_ext(ext_hint), "ext": ext_hint, "state": "unrecoverable",
                "note": "Empty file (0 bytes) — data already lost", "sniffed": False}
    with open(path, "rb") as f:
        head = f.read(32)
    sig = _sniff(head)
    if sig is None:
        kind = _kind_from_ext(ext_hint)
        if kind in ("image", "video"):
            return {"kind": kind, "ext": ext_hint, "state": "unrecoverable", "sniffed": False,
                    "note": "No valid file signature — header overwritten or file corrupt"}
        if kind in ("audio", "document"):
            return {"kind": kind, "ext": ext_hint, "state": "good", "sniffed": False,
                    "note": "File present; content signature not verifiable"}
        return {"kind": None, "ext": ext_hint, "state": "unrecoverable", "sniffed": False, "note": ""}

    kind, ext = sig
    if ext_hint and _kind_from_ext(ext_hint) == kind:
        ext = ".jpg" if ext_hint == ".jpeg" else ext_hint
    state, note = "good", "Valid file signature"

    try:
        if ext in (".jpg", ".png") and size <= 120 * 1024 * 1024:
            data = path.read_bytes()
            end = jpeg_end(data, 0) if sig[1] == ".jpg" else png_end(data, 0)
            if end > 0:
                state, note = "excellent", "Complete file — structure fully intact"
            elif end == -1:
                state, note = "poor", "Truncated — end of image missing, partial picture may open"
            else:
                state, note = "poor", "Damaged internal structure — partial picture may open"
        elif ext == ".gif":
            with open(path, "rb") as f:
                f.seek(max(0, size - 1))
                state, note = ("excellent", "Complete file — structure fully intact") if f.read(1) == b";" \
                    else ("poor", "Truncated GIF — trailer missing")
        elif ext == ".webp":
            riff_len = int.from_bytes(head[4:8], "little") + 8
            state, note = ("excellent", "Complete file — structure fully intact") if riff_len <= size \
                else ("poor", "Truncated WebP — RIFF length exceeds file size")
        elif head[4:8] == b"ftyp":
            seen, truncated = _walk_boxes(path, size)
            need = b"meta" if kind == "image" else b"moov"
            if need in seen and not truncated:
                state, note = "excellent", "Complete file — structure fully intact"
            elif need not in seen:
                state, note = "poor", f"'{need.decode()}' index missing — file cannot play without repair"
            else:
                state, note = "poor", "Truncated — data ends before the declared size"
    except Exception as exc:
        state, note = "poor", f"Validation error: {exc}"
    return {"kind": kind, "ext": ext, "state": state, "note": note, "sniffed": True}


def _cap_state(state: str, cap: str | None) -> str:
    if cap and STATE_SCORE[state] > STATE_SCORE[cap]:
        return cap
    return state


# ══════════════════════════════════════════════════════════════════════════════
# ADB helpers
# ══════════════════════════════════════════════════════════════════════════════

_STAT_RE = re.compile(r"^(\d+)\|(\d+)\|(/.*)$")
_TRASHED_RE = re.compile(r"^\.(trashed|pending)-(\d+)-(.+)$")


def _q(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def _storage_roots(adb: str, serial: str) -> list[str]:
    roots = ["/sdcard/"]
    out = ab._adb_shell(adb, serial, "ls /storage 2>/dev/null", timeout=10)
    for d in out.split():
        if d in ("emulated", "self") or not re.fullmatch(r"[\w.\-]+", d):
            continue
        roots.append(f"/storage/{d}/")
    return roots


def _find_stat(adb: str, serial: str, roots: list[str], expr: str, maxdepth: int = 12,
               timeout: int = 180) -> list[dict]:
    cmds = []
    for r in roots:
        q = _q(r)
        cmds.append(f"[ -d {q} ] && find {q} -maxdepth {maxdepth} -type f {expr} "
                    f"-exec stat -c '%s|%Y|%n' {{}} + 2>/dev/null")
    out = ab._adb_shell(adb, serial, "; ".join(cmds), timeout=timeout)
    rows, seen = [], set()
    for ln in out.splitlines():
        m = _STAT_RE.match(ln.strip())
        if m and m.group(3) not in seen:
            seen.add(m.group(3))
            rows.append({"size": int(m.group(1)), "mtime": int(m.group(2)), "path": m.group(3)})
    return rows


def _find_dirs(adb: str, serial: str, roots: list[str], expr: str, maxdepth: int = 8) -> list[str]:
    cmds = [f"[ -d {_q(r)} ] && find {_q(r)} -maxdepth {maxdepth} -type d {expr} 2>/dev/null" for r in roots]
    out = ab._adb_shell(adb, serial, "; ".join(cmds), timeout=120)
    return [ln.strip() for ln in out.splitlines() if ln.strip().startswith("/")]


def _remote_missing(adb: str, serial: str, paths: list[str]) -> set[str]:
    """Return the subset of `paths` that no longer exist on the device."""
    missing: set[str] = set()
    for i in range(0, len(paths), 80):
        batch = paths[i:i + 80]
        lst = " ".join(_q(p) for p in batch)
        out = ab._adb_shell(adb, serial, f'for p in {lst}; do [ -e "$p" ] || echo "$p"; done', timeout=60)
        missing.update(ln.strip() for ln in out.splitlines() if ln.strip())
    return missing


def detect_root(adb: str, serial: str) -> str:
    """'' (no root) · 'adbd' (adb running as root) · 'su' (su binary works)."""
    if "uid=0" in ab._adb_shell(adb, serial, "id", timeout=10):
        return "adbd"
    if "uid=0" in ab._adb_shell(adb, serial, "su -c id 2>&1", timeout=15):
        return "su"
    return ""


def _root_wrap(root_mode: str, cmd: str) -> str:
    return cmd if root_mode == "adbd" else f"su -c {_q(cmd)}"


def _data_block_device(adb: str, serial: str, root_mode: str) -> str:
    cmd = ("ls /dev/block/by-name/userdata /dev/block/bootdevice/by-name/userdata "
           "/dev/block/platform/*/by-name/userdata 2>/dev/null | head -1")
    lines = ab._adb_shell(adb, serial, _root_wrap(root_mode, cmd), timeout=15).strip().splitlines()
    return lines[0].strip() if lines else ""


# ══════════════════════════════════════════════════════════════════════════════
# Job registry / status
# ══════════════════════════════════════════════════════════════════════════════

def _empty_counts() -> dict:
    return {"total": 0, "excellent": 0, "good": 0, "poor": 0, "unrecoverable": 0}


def get_scan_status(user_id: str) -> dict:
    with _JOBS_LOCK:
        job = _JOBS.get(user_id)
        if not job:
            return {"status": "idle", "active": False, "phase": "", "current_file": "", "scanned": 0,
                    "pulled_mb": 0, "counts": _empty_counts(), "logs": [], "scan_id": "",
                    "root_mode": "", "device": ""}
        return {
            "status": job["status"], "active": job["status"] == "running",
            "phase": job["phase"], "current_file": job["current_file"],
            "scanned": job["scanned"], "pulled_mb": round(job["pulled_bytes"] / 1048576, 1),
            "counts": dict(job["counts"]), "logs": list(job["logs"][-80:]),
            "scan_id": job["scan_id"], "root_mode": job["root_mode"], "device": job["device"],
            "mode": job["mode"], "started_at": job["started_at"], "finished_at": job.get("finished_at", ""),
        }


def stop_scan(user_id: str) -> bool:
    with _JOBS_LOCK:
        job = _JOBS.get(user_id)
        if not job or job["status"] != "running":
            return False
        job["cancel"].set()
        job["logs"].append(f"[{datetime.now().strftime('%H:%M:%S')}] Cancellation requested…")
        return True


def scan_dir(root: Path) -> Path:
    return root / "reports" / "recovery_scan"


def load_results(root: Path) -> dict:
    p = scan_dir(root) / "results.json"
    if not p.exists():
        return {"scan_id": "", "items": [], "counts": _empty_counts()}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {"scan_id": "", "items": [], "counts": _empty_counts()}


def _save_results(root: Path, data: dict) -> None:
    sd = scan_dir(root)
    sd.mkdir(parents=True, exist_ok=True)
    tmp = sd / "results.json.tmp"
    with _RESULTS_LOCK:
        tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, sd / "results.json")


def staged_path(root: Path, item_id: str) -> Path | None:
    if not re.fullmatch(r"[0-9a-f]{6,32}", item_id or ""):
        return None
    for it in load_results(root).get("items", []):
        if it["id"] == item_id and it.get("staged"):
            p = (scan_dir(root) / "files" / it["staged"]).resolve()
            try:
                p.relative_to((scan_dir(root) / "files").resolve())
            except ValueError:
                return None
            return p if p.is_file() else None
    return None


def thumb_path(root: Path, item_id: str) -> Path | None:
    """Return a cached small JPEG thumbnail for an image item (None if unavailable)."""
    src = staged_path(root, item_id)
    if not src or not HAS_PIL:
        return None
    tdir = scan_dir(root) / "thumbs"
    tdir.mkdir(parents=True, exist_ok=True)
    dest = tdir / f"{item_id}.jpg"
    if dest.exists():
        return dest
    try:
        with Image.open(src) as im:
            im.thumbnail((320, 320))
            im.convert("RGB").save(dest, "JPEG", quality=80)
        return dest
    except Exception:
        return None


def clear_scan(user_id: str, root: Path) -> bool:
    with _JOBS_LOCK:
        job = _JOBS.get(user_id)
        if job and job["status"] == "running":
            return False
        _JOBS.pop(user_id, None)
    shutil.rmtree(scan_dir(root), ignore_errors=True)
    return True


# ══════════════════════════════════════════════════════════════════════════════
# Scan
# ══════════════════════════════════════════════════════════════════════════════

def start_scan(*, user_id: str, username: str, backup_root: Path, serial: str, mode: str,
               raw_gb: int, callbacks: dict) -> tuple[bool, str]:
    adb = ab.find_adb()
    if not adb:
        return False, "ADB is not installed on this computer."
    dev = ab.list_devices()
    authorized = [d for d in dev["devices"] if d["state"] == "device"]
    if not authorized:
        if any(d["state"] == "unauthorized" for d in dev["devices"]):
            return False, "Device is connected but UNAUTHORIZED. Unlock your phone and tap 'Allow USB debugging'."
        return False, "No authorized Android device connected via USB."
    target = serial.strip()
    if target:
        if not any(d["serial"] == target for d in authorized):
            return False, f"Selected device '{target}' is not connected or authorized."
    else:
        target = authorized[0]["serial"]
    mode = mode if mode in ("quick", "deep") else "quick"

    with _JOBS_LOCK:
        old = _JOBS.get(user_id)
        if old and old["status"] == "running":
            return False, "A recovery scan is already running for your account."
        job = {
            "status": "running", "device": target, "mode": mode, "phase": "Initializing",
            "current_file": "", "scanned": 0, "pulled_bytes": 0, "counts": _empty_counts(),
            "logs": [], "scan_id": uuid.uuid4().hex[:12], "root_mode": "",
            "started_at": datetime.now().isoformat(timespec="seconds"), "finished_at": "",
            "cancel": threading.Event(),
        }
        _JOBS[user_id] = job
    threading.Thread(
        target=_run_scan,
        args=(adb, user_id, username, backup_root, target, mode, int(raw_gb or 0), job, callbacks),
        daemon=True,
    ).start()
    return True, f"Started {mode} recovery scan on {target}."


def _run_scan(adb: str, user_id: str, username: str, root: Path, serial: str, mode: str,
              raw_gb: int, job: dict, cb: dict) -> None:
    cancel: threading.Event = job["cancel"]
    sd = scan_dir(root)
    shutil.rmtree(sd, ignore_errors=True)
    files_dir = sd / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    items: list[dict] = []
    seen_sha: set[str] = set()
    vault_idx = cb["load_manifest"](root)

    def log(msg: str) -> None:
        with _JOBS_LOCK:
            job["logs"].append(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")
            if len(job["logs"]) > 300:
                job["logs"] = job["logs"][-300:]

    def phase(name: str, cur: str = "") -> None:
        with _JOBS_LOCK:
            job["phase"] = name
            job["current_file"] = cur

    def flush(final: bool = False) -> None:
        with _JOBS_LOCK:
            counts = dict(job["counts"])
        _save_results(root, {
            "scan_id": job["scan_id"], "device": serial, "mode": mode, "root_mode": job["root_mode"],
            "started_at": job["started_at"], "finished": final, "items": items, "counts": counts,
        })

    def add_item(local: Path, *, remote: str, source: str, mtime: int, name: str,
                 note_extra: str = "", cap: str | None = None, require_known: bool = False) -> bool:
        info = inspect_file(local, name)
        if info["kind"] is None and require_known:
            local.unlink(missing_ok=True)
            return False
        h = hashlib.sha256()
        with open(local, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        sha = h.hexdigest()
        if sha in seen_sha:
            local.unlink(missing_ok=True)
            return False
        seen_sha.add(sha)
        item_id = uuid.uuid4().hex[:10]
        ext = info["ext"] if info["ext"] else Path(name).suffix.lower()
        staged = f"{item_id}{ext}"
        shutil.move(str(local), str(files_dir / staged))
        stem = Path(name).stem or "file"
        disp = stem + ext if ext else name
        state = _cap_state(info["state"], cap)
        note = info["note"]
        if note_extra:
            note = f"{note_extra} · {note}" if note else note_extra
        if cap and state != info["state"]:
            note = f"{note} · limited to low resolution ({SOURCE_LABELS.get(source, source)})"
        items.append({
            "id": item_id, "name": disp, "orig_path": remote, "source": source,
            "source_label": SOURCE_LABELS.get(source, source), "type": info["kind"] or _kind_from_ext(ext),
            "ext": ext, "size": (files_dir / staged).stat().st_size, "mtime": mtime,
            "state": state, "score": STATE_SCORE[state], "note": note, "sha256": sha,
            "staged": staged, "metadata_only": False, "in_vault": sha in vault_idx, "recovered": False,
        })
        with _JOBS_LOCK:
            job["counts"]["total"] += 1
            job["counts"][state] += 1
        if len(items) % 15 == 0:
            flush()
        return True

    def pull_item(r: dict, source: str, *, name: str, max_size: int, note_extra: str = "",
                  cap: str | None = None, require_known: bool = False) -> bool:
        if cancel.is_set():
            return False
        with _JOBS_LOCK:
            job["scanned"] += 1
            job["current_file"] = r["path"]
        if r["size"] > max_size:
            log(f"[SKIP] {os.path.basename(r['path'])} — {r['size'] // 1048576} MB exceeds pull limit")
            return False
        tmp = files_dir / f".tmp_{uuid.uuid4().hex[:8]}"
        try:
            p = ab._adb_cmd(adb, serial, ["pull", r["path"], str(tmp)], timeout=300)
        except Exception as exc:
            log(f"[ERR] pull {r['path']}: {exc}")
            return False
        if p.returncode != 0 or not tmp.exists():
            tmp.unlink(missing_ok=True)
            log(f"[ERR] could not read {r['path']}")
            return False
        with _JOBS_LOCK:
            job["pulled_bytes"] += tmp.stat().st_size
        return add_item(tmp, remote=r["path"], source=source, mtime=r["mtime"], name=name,
                        note_extra=note_extra, cap=cap, require_known=require_known)

    def add_blob(data: bytes, ext: str, *, source: str, name: str, remote: str, mtime: int,
                 cap: str | None = None, note_extra: str = "") -> None:
        tmp = files_dir / f".tmp_{uuid.uuid4().hex[:8]}"
        tmp.write_bytes(data)
        with _JOBS_LOCK:
            job["scanned"] += 1
        add_item(tmp, remote=remote, source=source, mtime=mtime, name=name, cap=cap, note_extra=note_extra)

    try:
        cb["append_activity"](root, user_id, username, "recover_scan_start", f"device={serial} mode={mode}")
        phase("Probing device")
        model = ab._adb_shell(adb, serial, "getprop ro.product.model", timeout=10).strip()
        sdk = ab._adb_shell(adb, serial, "getprop ro.build.version.sdk", timeout=10).strip()
        roots = _storage_roots(adb, serial)
        log(f"═══ Deep Recovery scan ({mode}) on {model or serial} · Android API {sdk or '?'} ═══")
        log(f"Storage volumes: {', '.join(roots)}")

        # 1 ── Gallery trash & pending files ─────────────────────────────────
        phase("Gallery trash (.trashed-* / .pending-*)")
        rows = _find_stat(adb, serial, roots, r"\( -name '.trashed-*' -o -name '.pending-*' \)", maxdepth=12)
        log(f"Gallery trash: {len(rows)} candidate file(s)")
        for r in rows:
            if cancel.is_set():
                break
            m = _TRASHED_RE.match(os.path.basename(r["path"]))
            if not m:
                continue
            kind, expiry, orig = m.group(1), int(m.group(2)), m.group(3)
            note = ""
            if kind == "trashed":
                note = "In Gallery trash — auto-deleted after " + \
                    datetime.fromtimestamp(expiry).strftime("%Y-%m-%d")
            else:
                note = "Unfinished/pending file"
            pull_item(r, "trash" if kind == "trashed" else "pending", name=orig,
                      max_size=MAX_TRASH_PULL, note_extra=note)

        # 2 ── Recycle-bin style folders ─────────────────────────────────────
        if not cancel.is_set():
            phase("Recycle folders")
            dirs = _find_dirs(
                adb, serial, roots,
                r"\( -iname '.trash*' -o -iname '*recycle*' -o -iname '.deleted*' -o -iname '*trashbin*' "
                r"-o -iname '.dustbin*' -o -name 'LOST.DIR' \)")
            dirs = [d for d in dict.fromkeys(dirs) if "/cache/" not in d.lower()][:40]
            log(f"Recycle folders: {len(dirs)} found")
            for d in dirs:
                if cancel.is_set():
                    break
                for r in _find_stat(adb, serial, [d + "/"], "", maxdepth=6):
                    if cancel.is_set():
                        break
                    pull_item(r, "trash_dir", name=os.path.basename(r["path"]), max_size=MAX_TRASH_PULL,
                              note_extra=f"From {d}", require_known=True)

        # 3 ── Thumbnail caches ──────────────────────────────────────────────
        if not cancel.is_set():
            phase("Thumbnail caches")
            rows = _find_stat(adb, serial, roots,
                              r"\( -name '.thumbdata*' -o -path '*/.thumbnails/*' \)", maxdepth=8)
            td = [r for r in rows if os.path.basename(r["path"]).startswith(".thumbdata")]
            th = [r for r in rows if r not in td]
            log(f"Thumbnail caches: {len(td)} thumbdata file(s), {len(th)} cached thumbnail(s)")
            for r in td:
                if cancel.is_set():
                    break
                if r["size"] > MAX_THUMBDATA_READ:
                    log(f"[SKIP] {r['path']} too large")
                    continue
                phase("Carving thumbdata", r["path"])
                tmp = files_dir / f".tmp_{uuid.uuid4().hex[:8]}"
                p = ab._adb_cmd(adb, serial, ["pull", r["path"], str(tmp)], timeout=600)
                if p.returncode != 0 or not tmp.exists():
                    tmp.unlink(missing_ok=True)
                    log(f"[ERR] could not read {r['path']}")
                    continue
                with _JOBS_LOCK:
                    job["pulled_bytes"] += tmp.stat().st_size

                def _chunks(path=tmp):
                    with open(path, "rb") as fh:
                        while True:
                            b = fh.read(4 * 1024 * 1024)
                            if not b:
                                break
                            yield b

                n_before = len(items)
                carve_stream(
                    _chunks(),
                    lambda ext, blob, off, r=r: add_blob(
                        blob, "." + ext, source="thumbdata", cap="poor", mtime=r["mtime"],
                        name=f"thumb_{off:x}.{ext}", remote=f"{r['path']}@0x{off:x}",
                        note_extra="Embedded thumbnail"),
                    cancel=cancel, min_size=2048)
                tmp.unlink(missing_ok=True)
                log(f"[OK] {os.path.basename(r['path'])}: carved {len(items) - n_before} thumbnail(s)")
            for r in th:
                if cancel.is_set():
                    break
                if r["size"] < 2048:
                    continue
                pull_item(r, "thumbnail", name=os.path.basename(r["path"]), max_size=MAX_SWEEP_PULL,
                          cap="poor", require_known=True)

        # 4 ── MediaStore index entries whose file is gone ───────────────────
        if not cancel.is_set():
            phase("MediaStore index")
            total_orphans = 0
            for kind, uri in (("image", "content://media/external/images/media"),
                              ("video", "content://media/external/video/media")):
                if cancel.is_set():
                    break
                out = ab._adb_shell(
                    adb, serial,
                    f"content query --uri {uri} --projection _id:_data:_display_name:_size:date_modified",
                    timeout=90)
                rows_ms = [r for r in ab.parse_content_query(out) if r.get("_data", "").startswith("/")]
                if not rows_ms:
                    continue
                gone = _remote_missing(adb, serial, [r["_data"] for r in rows_ms])
                for r in rows_ms:
                    if r["_data"] not in gone or total_orphans >= MAX_ORPHANS:
                        continue
                    total_orphans += 1
                    try:
                        size = int(r.get("_size") or 0)
                    except ValueError:
                        size = 0
                    try:
                        mt = int(r.get("date_modified") or 0)
                    except ValueError:
                        mt = 0
                    item_id = uuid.uuid4().hex[:10]
                    items.append({
                        "id": item_id, "name": r.get("_display_name") or os.path.basename(r["_data"]),
                        "orig_path": r["_data"], "source": "orphan", "source_label": SOURCE_LABELS["orphan"],
                        "type": kind, "ext": Path(r["_data"]).suffix.lower(), "size": size, "mtime": mt,
                        "state": "unrecoverable", "score": 1,
                        "note": "File was deleted — only its media-index entry remains (evidence of deletion)",
                        "sha256": "", "staged": "", "metadata_only": True, "in_vault": False, "recovered": False,
                    })
                    with _JOBS_LOCK:
                        job["counts"]["total"] += 1
                        job["counts"]["unrecoverable"] += 1
            log(f"MediaStore index: {total_orphans} deleted-file record(s)")

        # 5 ── Deep: app caches / app media ──────────────────────────────────
        if mode == "deep" and not cancel.is_set():
            phase("Deep: app caches & app media")
            media_ext = " -o ".join(f"-iname '*{e}'" for e in sorted(IMG_EXT | VID_EXT))
            expr_a = rf"-size +30k \( {media_ext} \)"
            rows = _find_stat(adb, serial, ["/sdcard/Android/data/", "/sdcard/Android/media/"], expr_a,
                              maxdepth=12, timeout=240)
            rows += _find_stat(adb, serial, ["/sdcard/Android/data/"],
                               r"-size +30k \( -ipath '*/cache/*' -o -ipath '*/.cache/*' \)",
                               maxdepth=12, timeout=240)
            uniq = {r["path"]: r for r in rows}
            rows = sorted(uniq.values(), key=lambda x: x["mtime"], reverse=True)[:MAX_SWEEP_FILES]
            log(f"App caches/media: {len(rows)} candidate file(s) (newest first)")
            for r in rows:
                if cancel.is_set():
                    break
                with _JOBS_LOCK:
                    if job["pulled_bytes"] > SWEEP_BUDGET:
                        log("[WARN] Sweep size budget reached — stopping app-cache sweep")
                        break
                pkg = r["path"].split("/Android/")[-1].split("/")[1] if "/Android/" in r["path"] else ""
                pull_item(r, "app_cache", name=os.path.basename(r["path"]), max_size=MAX_SWEEP_PULL,
                          note_extra=f"App: {pkg}" if pkg else "", require_known=True)

        # 6 ── Deep: raw userdata carve (root only) ──────────────────────────
        if mode == "deep" and raw_gb and not cancel.is_set():
            phase("Deep: raw storage carve (root)")
            rm = detect_root(adb, serial)
            job["root_mode"] = rm
            if not rm:
                log("[WARN] Raw carve skipped — device is not rooted. Android blocks raw partition access "
                    "for the ADB shell user, so only the file-level sources above were scanned.")
            else:
                dev_path = _data_block_device(adb, serial, rm)
                crypto = ab._adb_shell(adb, serial, "getprop ro.crypto.type", timeout=10).strip()
                if crypto == "file":
                    log("[WARN] File-based encryption (FBE) detected: raw blocks are encrypted, so the "
                        "carve will usually find nothing on this device.")
                if not dev_path:
                    log("[WARN] Raw carve skipped — could not locate the userdata block device.")
                else:
                    count = f" count={raw_gb * 256}" if raw_gb > 0 else ""
                    log(f"Streaming {dev_path} via adb exec-out ({'full partition' if raw_gb < 0 else f'{raw_gb} GB'}) — "
                        "carving live, no image file written")
                    cmd = _root_wrap(rm, f"dd if={dev_path} bs=4194304{count} 2>/dev/null")
                    proc = subprocess.Popen([adb, "-s", serial, "exec-out", cmd],
                                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                    read_total = [0]

                    def _dd_chunks():
                        while True:
                            b = proc.stdout.read(4 * 1024 * 1024)
                            if not b:
                                break
                            read_total[0] += len(b)
                            with _JOBS_LOCK:
                                job["pulled_bytes"] += len(b)
                                job["current_file"] = f"offset {read_total[0] // 1048576} MB"
                            yield b

                    try:
                        n_raw = carve_stream(
                            _dd_chunks(),
                            lambda ext, blob, off: add_blob(
                                blob, "." + ext, source="raw_carve", mtime=int(datetime.now().timestamp()),
                                name=f"carved_{off:x}.{ext}", remote=f"{dev_path}@0x{off:x}",
                                note_extra="Carved from raw storage; fragmented files may be incomplete"),
                            cancel=cancel)
                    finally:
                        proc.kill()
                        proc.wait()
                    log(f"[OK] Raw carve read {read_total[0] // 1048576} MB → {n_raw} image(s)")

        final = "stopped" if cancel.is_set() else "done"
        flush(True)
        cnt = job["counts"]
        log(f"═══ Scan {final}: {cnt['total']} result(s) — {cnt['excellent']} excellent, "
            f"{cnt['good']} good, {cnt['poor']} poor, {cnt['unrecoverable']} unrecoverable ═══")
        cb["append_activity"](root, user_id, username, "recover_scan_done",
                              f"{cnt['total']} results ({cnt['excellent']} excellent)")
        with _JOBS_LOCK:
            job["status"] = final
            job["phase"] = "Completed" if final == "done" else "Stopped"
            job["current_file"] = ""
            job["finished_at"] = datetime.now().isoformat(timespec="seconds")
    except Exception as exc:  # pragma: no cover
        log(f"[ERR] Scan failed: {exc}")
        flush(True)
        with _JOBS_LOCK:
            job["status"] = "error"
            job["phase"] = "Failed"
            job["finished_at"] = datetime.now().isoformat(timespec="seconds")


# ══════════════════════════════════════════════════════════════════════════════
# Recover (stage → vault)
# ══════════════════════════════════════════════════════════════════════════════

def _safe_name(name: str) -> str:
    name = re.sub(r"[^\w.\-]", "_", os.path.basename(name)).lstrip(".")
    return name or "file"


def recover_items(*, user_id: str, username: str, root: Path, item_ids: list[str], callbacks: dict) -> dict:
    """Copy selected scan results into the vault (recovery/photos, recovery/videos, recovery)."""
    with _JOBS_LOCK:
        job = _JOBS.get(user_id)
        if job and job["status"] == "running":
            return {"ok": False, "error": "A scan is still running — stop it or wait for it to finish."}
    data = load_results(root)
    by_id = {it["id"]: it for it in data.get("items", [])}
    manifest = callbacks["load_manifest"](root)
    files_dir = scan_dir(root) / "files"
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    recovered, skipped, failed = [], [], []

    for iid in item_ids:
        it = by_id.get(iid)
        if not it:
            failed.append({"id": iid, "reason": "Unknown item"})
            continue
        if it.get("metadata_only") or not it.get("staged"):
            failed.append({"id": iid, "name": it["name"], "reason": "Metadata only — file content is gone"})
            continue
        src = files_dir / it["staged"]
        if not src.is_file():
            failed.append({"id": iid, "name": it["name"], "reason": "Staged file missing"})
            continue
        if it["sha256"] in manifest:
            it["recovered"] = True
            it["vault_path"] = manifest[it["sha256"]]
            skipped.append({"id": iid, "name": it["name"], "reason": "Identical file already in vault"})
            continue
        subdir = {"image": "recovery/photos", "video": "recovery/videos"}.get(it["type"], "recovery")
        stored = f"{ts}_{uuid.uuid4().hex[:6]}_{_safe_name(it['name'])}"
        dest = root / subdir / stored
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)
        manifest[it["sha256"]] = f"{subdir}/{stored}"
        callbacks["append_manifest"](root, it["sha256"], f"{subdir}/{stored}")
        callbacks["append_csv"](root, {
            "timestamp": ts, "original_name": it["name"], "saved_name": stored, "category": subdir,
            "size_bytes": it["size"], "orig_size": it["size"], "sha256": it["sha256"],
            "client_mtime": str(it.get("mtime") or ""), "orig_path": f"recover:{it['source']}:{it['orig_path']}",
        })
        it["recovered"] = True
        it["vault_path"] = f"{subdir}/{stored}"
        recovered.append({"id": iid, "name": it["name"], "path": f"{subdir}/{stored}", "state": it["state"]})

    _save_results(root, data)
    callbacks["append_activity"](root, user_id, username, "recover_items",
                                 f"{len(recovered)} recovered, {len(skipped)} duplicate, {len(failed)} failed")
    return {"ok": True, "recovered": recovered, "skipped": skipped, "failed": failed}
