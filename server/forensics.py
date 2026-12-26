#!/usr/bin/env python3
"""
forensics.py — PixelVault Enterprise & Forensic Suite

Provides four unified capabilities scoped strictly per user vault:
  1. Smart Incremental Backup & Versioning
       - Detects new / modified / unchanged files (path + size + mtime + SHA-256)
       - Archives previous versions under versions/ when a file changes
       - Persists resumable checkpoint state in reports/backup_state.json
  2. Forensic Evidence Integrity
       - Append-only JSONL evidence manifest (SHA-256, timestamp, size, orig_path, device_id)
       - Live tamper detection (re-hashes every file on disk: INTACT / TAMPERED / MISSING / UNTRACKED)
       - JSON & CSV evidence manifest export
  3. Automated Forensic Report Data
       - Device identification, Android version & build info
       - Acquisition start/end window
       - Category totals, hash verification summary, failed & skipped items
  4. Multi-Device Management
       - Separate device profiles & isolated storage under backups/users/<uid>/devices/<device_id>/
       - Side-by-side comparison of two device backups
       - Cross-device SHA-256 duplicate detection
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import shutil
import threading
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

_LOCK = threading.Lock()
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{2,64}$")

IGNORE_DIRS = {"reports", "versions", "devices"}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_id(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", (raw or "").strip()).strip("_")[:64]
    if not cleaned or not _SAFE_ID_RE.match(cleaned):
        raise ValueError("Invalid device_id (use 2-64 chars: A-Z, a-z, 0-9, _, -)")
    return cleaned


def _now_iso() -> str:
    return datetime.utcnow().isoformat() + "Z"


def _read_json(path: Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json_atomic(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(str(tmp), str(path))


# ══════════════════════════════════════════════════════════════════════════════
# 1. SMART INCREMENTAL BACKUP, VERSIONING & CHECKPOINTS
# ══════════════════════════════════════════════════════════════════════════════

def load_backup_state(root: Path) -> dict:
    p = root / "reports" / "backup_state.json"
    default = {
        "files": {},          # orig_path -> {sha256, size_bytes, mtime, stored_rel, category, updated_at, version}
        "checkpoint": {
            "status": "idle",
            "session_id": "",
            "device_id": "default",
            "started_at": "",
            "updated_at": "",
            "completed_paths": [],
            "pending_paths": [],
            "failed_items": [],
            "skipped_items": [],
        },
    }
    data = _read_json(p, default)
    if not isinstance(data, dict):
        return default
    data.setdefault("files", {})
    data.setdefault("checkpoint", default["checkpoint"])
    return data


def save_backup_state(root: Path, state: dict) -> None:
    with _LOCK:
        _write_json_atomic(root / "reports" / "backup_state.json", state)


def load_versions(root: Path) -> dict:
    return _read_json(root / "reports" / "versions.json", {})


def _save_versions(root: Path, versions: dict) -> None:
    with _LOCK:
        _write_json_atomic(root / "reports" / "versions.json", versions)


def check_incremental_file(
    root: Path,
    orig_path: str,
    size_bytes: Optional[int] = None,
    mtime: str = "",
    sha256: str = "",
) -> dict:
    """
    Determine whether a file is 'new', 'modified', or 'skip' (unchanged).
    """
    state = load_backup_state(root)
    files_map = state.get("files", {})
    rec = files_map.get(orig_path) if orig_path else None

    if rec:
        same_sha = bool(sha256 and rec.get("sha256") and sha256 == rec["sha256"])
        same_meta = (
            size_bytes is not None
            and rec.get("size_bytes") == size_bytes
            and bool(mtime)
            and rec.get("mtime") == mtime
        )
        if same_sha or same_meta:
            return {
                "action": "skip",
                "reason": "unchanged_sha256" if same_sha else "unchanged_size_mtime",
                "existing": rec,
            }
        return {
            "action": "modified",
            "reason": "file_changed_new_version",
            "existing": rec,
        }

    # Check SHA-256 across all known files (handles renamed/moved copies)
    if sha256:
        for path_key, meta in files_map.items():
            if meta.get("sha256") == sha256:
                return {
                    "action": "skip",
                    "reason": "duplicate_sha256",
                    "existing": {**meta, "orig_path": path_key},
                }

    return {"action": "new", "reason": "not_backed_up_yet", "existing": None}


def record_incremental_upload(
    root: Path,
    orig_path: str,
    stored_rel: str,
    category: str,
    size_bytes: int,
    sha256: str,
    mtime: str = "",
    device_id: str = "default",
) -> int:
    """
    Update backup_state.json and archive the previous version under versions/
    if orig_path already existed with a different SHA-256. Returns new version number.
    """
    key = (orig_path or stored_rel).strip()
    state = load_backup_state(root)
    prev = state["files"].get(key)
    version = 1

    if prev and prev.get("sha256") and prev.get("sha256") != sha256:
        version = int(prev.get("version", 1)) + 1
        prev_rel = prev.get("stored_rel", "")
        prev_file = root / prev_rel if prev_rel else None
        archived_rel = ""
        if prev_file and prev_file.exists() and prev_file.is_file():
            safe_key = hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            arch_name = f"v{version - 1}_{ts}_{prev['sha256'][:8]}_{prev_file.name}"
            arch_dest = root / "versions" / safe_key / arch_name
            arch_dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(str(prev_file), str(arch_dest))
            archived_rel = f"versions/{safe_key}/{arch_name}"

        versions = load_versions(root)
        hist = versions.setdefault(key, [])
        hist.append({
            "version": int(prev.get("version", 1)),
            "sha256": prev.get("sha256", ""),
            "size_bytes": prev.get("size_bytes", 0),
            "mtime": prev.get("mtime", ""),
            "stored_rel": prev_rel,
            "archived_rel": archived_rel,
            "archived_at": _now_iso(),
        })
        _save_versions(root, versions)
    elif prev:
        version = int(prev.get("version", 1))

    state["files"][key] = {
        "sha256": sha256,
        "size_bytes": size_bytes,
        "mtime": mtime,
        "stored_rel": stored_rel,
        "category": category,
        "device_id": device_id or "default",
        "version": version,
        "updated_at": _now_iso(),
    }
    save_backup_state(root, state)

    record_evidence_entry(root, {
        "timestamp": _now_iso(),
        "orig_path": key,
        "stored_rel": stored_rel,
        "category": category,
        "size_bytes": size_bytes,
        "sha256": sha256,
        "client_mtime": mtime,
        "device_id": device_id or "default",
        "version": version,
    })
    return version


def update_checkpoint(
    root: Path,
    *,
    session_id: str = "",
    status: str = "running",
    device_id: str = "default",
    completed_paths: Optional[list[str]] = None,
    pending_paths: Optional[list[str]] = None,
    failed_items: Optional[list[dict]] = None,
    skipped_items: Optional[list[dict]] = None,
) -> dict:
    state = load_backup_state(root)
    cp = state["checkpoint"]
    if session_id:
        cp["session_id"] = session_id
    elif not cp.get("session_id"):
        cp["session_id"] = "sess_" + uuid.uuid4().hex[:8]
    if status == "running" and not cp.get("started_at"):
        cp["started_at"] = _now_iso()
    cp["status"] = status
    cp["device_id"] = device_id or "default"
    cp["updated_at"] = _now_iso()
    if completed_paths is not None:
        cp["completed_paths"] = completed_paths[-5000:]
    if pending_paths is not None:
        cp["pending_paths"] = pending_paths[-5000:]
    if failed_items is not None:
        cp["failed_items"] = failed_items[-1000:]
    if skipped_items is not None:
        cp["skipped_items"] = skipped_items[-1000:]
    save_backup_state(root, state)
    return cp


def get_versions_summary(root: Path) -> list[dict]:
    state = load_backup_state(root)
    versions = load_versions(root)
    out: list[dict] = []
    for key, hist in versions.items():
        cur = state.get("files", {}).get(key, {})
        out.append({
            "orig_path": key,
            "current_version": cur.get("version", len(hist) + 1),
            "current_sha256": cur.get("sha256", ""),
            "current_rel": cur.get("stored_rel", ""),
            "updated_at": cur.get("updated_at", ""),
            "previous_versions": hist,
            "version_count": len(hist) + (1 if cur else 0),
        })
    out.sort(key=lambda x: x["updated_at"], reverse=True)
    return out


# ══════════════════════════════════════════════════════════════════════════════
# 2. FORENSIC EVIDENCE INTEGRITY & TAMPER DETECTION
# ══════════════════════════════════════════════════════════════════════════════

def record_evidence_entry(root: Path, entry: dict) -> None:
    p = root / "reports" / "evidence_manifest.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def load_evidence_manifest(root: Path) -> list[dict]:
    """
    Load full forensic evidence entries.
    Uses evidence_manifest.jsonl when available, supplemented by acquisition_report.csv
    and sha256_manifest.txt so pre-existing backups are included too.
    """
    by_rel: dict[str, dict] = {}

    # Seed from legacy acquisition_report.csv
    csv_path = root / "reports" / "acquisition_report.csv"
    if csv_path.exists():
        try:
            with open(csv_path, encoding="utf-8", errors="replace", newline="") as fh:
                for row in csv.DictReader(fh):
                    cat = (row.get("category") or "").strip()
                    saved = (row.get("saved_name") or "").strip()
                    rel = f"{cat}/{saved}" if cat and saved else saved
                    if not rel:
                        continue
                    by_rel[rel] = {
                        "timestamp": row.get("timestamp", ""),
                        "orig_path": row.get("orig_path", "") or row.get("original_name", saved),
                        "stored_rel": rel,
                        "category": cat,
                        "size_bytes": int(row.get("size_bytes") or 0),
                        "sha256": (row.get("sha256") or "").strip(),
                        "client_mtime": row.get("client_mtime", ""),
                        "device_id": "default",
                        "version": 1,
                    }
        except Exception:
            pass

    # Seed from sha256_manifest.txt
    m_path = root / "reports" / "sha256_manifest.txt"
    if m_path.exists():
        try:
            for line in m_path.read_text(encoding="utf-8", errors="replace").splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) == 2:
                    sha, rel = parts[0].strip(), parts[1].strip()
                    if rel not in by_rel:
                        by_rel[rel] = {
                            "timestamp": "",
                            "orig_path": rel,
                            "stored_rel": rel,
                            "category": rel.split("/", 1)[0] if "/" in rel else "",
                            "size_bytes": 0,
                            "sha256": sha,
                            "client_mtime": "",
                            "device_id": "default",
                            "version": 1,
                        }
                    elif not by_rel[rel].get("sha256"):
                        by_rel[rel]["sha256"] = sha
        except Exception:
            pass

    # Overlay authoritative evidence_manifest.jsonl (latest entry per stored_rel wins)
    jsonl_path = root / "reports" / "evidence_manifest.jsonl"
    if jsonl_path.exists():
        try:
            for line in jsonl_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                rel = rec.get("stored_rel", "")
                if rel:
                    by_rel[rel] = rec
        except Exception:
            pass

    rows = list(by_rel.values())
    rows.sort(key=lambda r: r.get("timestamp", ""), reverse=True)
    return rows


def verify_integrity(root: Path) -> dict:
    """
    Live tamper detection: re-hash every tracked file on disk against its recorded SHA-256.
    """
    entries = load_evidence_manifest(root)
    results: list[dict] = []
    tracked_rels: set[str] = set()
    intact = tampered = missing = 0

    for rec in entries:
        rel = rec.get("stored_rel", "")
        if not rel:
            continue
        tracked_rels.add(rel)
        expected = (rec.get("sha256") or "").lower().strip()
        fpath = root / rel
        if not fpath.exists() or not fpath.is_file():
            missing += 1
            results.append({
                "path": rel,
                "orig_path": rec.get("orig_path", ""),
                "category": rec.get("category", ""),
                "size_bytes": rec.get("size_bytes", 0),
                "acquired_at": rec.get("timestamp", ""),
                "expected_sha256": expected,
                "actual_sha256": "",
                "status": "MISSING",
            })
            continue

        actual = _sha256_file(fpath)
        actual_size = fpath.stat().st_size
        if expected and actual == expected:
            intact += 1
            status = "INTACT"
        elif expected:
            tampered += 1
            status = "TAMPERED"
        else:
            intact += 1
            status = "INTACT"

        results.append({
            "path": rel,
            "orig_path": rec.get("orig_path", ""),
            "category": rec.get("category", ""),
            "size_bytes": actual_size,
            "acquired_at": rec.get("timestamp", ""),
            "expected_sha256": expected,
            "actual_sha256": actual,
            "status": status,
        })

    # Detect untracked files residing in category folders
    untracked = 0
    if root.exists():
        for p in root.rglob("*"):
            if not p.is_file():
                continue
            rel_parts = p.relative_to(root).parts
            if not rel_parts or rel_parts[0] in IGNORE_DIRS:
                continue
            rel_str = str(p.relative_to(root))
            if rel_str not in tracked_rels:
                untracked += 1
                results.append({
                    "path": rel_str,
                    "orig_path": "",
                    "category": rel_parts[0],
                    "size_bytes": p.stat().st_size,
                    "acquired_at": "",
                    "expected_sha256": "",
                    "actual_sha256": _sha256_file(p),
                    "status": "UNTRACKED",
                })

    summary = {
        "verified_at": _now_iso(),
        "total_tracked": len(entries),
        "intact": intact,
        "tampered": tampered,
        "missing": missing,
        "untracked": untracked,
        "integrity_ok": (tampered == 0 and missing == 0),
    }
    report = {"summary": summary, "results": results}
    with _LOCK:
        _write_json_atomic(root / "reports" / "integrity_check.json", report)
    return report


def export_manifest_csv(root: Path) -> str:
    rows = load_evidence_manifest(root)
    buf = io.StringIO()
    cols = ["timestamp", "device_id", "category", "orig_path", "stored_rel", "size_bytes", "client_mtime", "version", "sha256"]
    writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    writer.writeheader()
    for r in rows:
        writer.writerow(r)
    return buf.getvalue()


# ══════════════════════════════════════════════════════════════════════════════
# 3. AUTOMATED FORENSIC REPORT DATA
# ══════════════════════════════════════════════════════════════════════════════

def build_forensic_report_data(root: Path, base_report: dict, activity_rows: list[dict]) -> dict:
    """Enrich base report with device ID, Android build, acquisition window, integrity & failures."""
    dev_summary: dict = {}
    dev_dir = root / "device_info"
    if dev_dir.exists():
        dev_files = sorted(dev_dir.glob("device_info_*.json"), reverse=True)
        if dev_files:
            try:
                raw = json.loads(dev_files[0].read_text(encoding="utf-8"))
                data = raw.get("data")
                if isinstance(data, list) and data and isinstance(data[0], dict):
                    dev_summary = data[0]
                elif isinstance(data, dict):
                    dev_summary = data
            except Exception:
                pass

    # Acquisition start/end times
    timestamps: list[str] = []
    for r in load_evidence_manifest(root):
        ts = r.get("timestamp", "")
        if ts:
            timestamps.append(ts)
    for a in activity_rows:
        if a.get("action") in ("upload_file", "upload_json", "adb_backup_start", "adb_backup_done"):
            if a.get("timestamp"):
                timestamps.append(a["timestamp"])
    timestamps.sort()
    acq_start = timestamps[0] if timestamps else "N/A"
    acq_end = timestamps[-1] if timestamps else "N/A"

    # Failed & skipped items from backup_state + activity log
    state = load_backup_state(root)
    cp = state.get("checkpoint", {})
    failed_items = list(cp.get("failed_items", []))
    skipped_items = list(cp.get("skipped_items", []))
    for a in activity_rows:
        act = a.get("action", "")
        if "fail" in act or "error" in act:
            failed_items.append({"time": a.get("timestamp", ""), "detail": a.get("detail", act)})
        elif "skip" in act:
            skipped_items.append({"time": a.get("timestamp", ""), "detail": a.get("detail", act)})

    # Hash verification results (cached or freshly computed if absent)
    ic_path = root / "reports" / "integrity_check.json"
    integrity = _read_json(ic_path, None)
    if not integrity:
        integrity = verify_integrity(root)

    return {
        **base_report,
        "device": {
            "manufacturer": dev_summary.get("manufacturer", "Unknown"),
            "brand": dev_summary.get("brand", ""),
            "model": dev_summary.get("model", "Unknown"),
            "serial": dev_summary.get("serial", "N/A"),
            "hardware": dev_summary.get("hardware", "N/A"),
            "soc": dev_summary.get("soc_model", dev_summary.get("soc_manufacturer", "N/A")),
            "android_version": dev_summary.get("android_version", dev_summary.get("android", "N/A")),
            "api_level": dev_summary.get("api_level", "N/A"),
            "security_patch": dev_summary.get("security_patch", "N/A"),
            "build_id": dev_summary.get("build_id", "N/A"),
            "fingerprint": dev_summary.get("fingerprint", "N/A"),
            "kernel": dev_summary.get("kernel", "N/A"),
        },
        "acquisition_window": {
            "start": acq_start,
            "end": acq_end,
        },
        "integrity": integrity.get("summary", {}),
        "failed_items": failed_items[:50],
        "skipped_items": skipped_items[:50],
        "versions_tracked": len(load_versions(root)),
    }


# ══════════════════════════════════════════════════════════════════════════════
# 4. MULTI-DEVICE MANAGEMENT, COMPARISON & CROSS-DEVICE DUPLICATES
# ══════════════════════════════════════════════════════════════════════════════

def load_devices(user_root: Path) -> dict:
    return _read_json(user_root / "devices.json", {})


def save_devices(user_root: Path, devices: dict) -> None:
    with _LOCK:
        _write_json_atomic(user_root / "devices.json", devices)


def resolve_device_root(user_root: Path, device_id: Optional[str]) -> Path:
    """
    Resolve storage root for a device profile inside a user's isolated vault.
    Empty or 'default' maps to the user's primary root vault.
    """
    if not device_id or device_id.strip().lower() in ("", "default", "primary"):
        return user_root
    did = _safe_id(device_id)
    base = (user_root / "devices").resolve()
    droot = (base / did).resolve()
    droot.relative_to(base)
    (droot / "reports").mkdir(parents=True, exist_ok=True)
    return droot


def register_device(
    user_root: Path,
    device_id: str,
    label: str = "",
    model: str = "",
    android_version: str = "",
    serial: str = "",
) -> dict:
    did = _safe_id(device_id)
    devices = load_devices(user_root)
    existing = devices.get(did, {})
    profile = {
        "device_id": did,
        "label": (label or existing.get("label") or did).strip(),
        "model": (model or existing.get("model") or "").strip(),
        "android_version": (android_version or existing.get("android_version") or "").strip(),
        "serial": (serial or existing.get("serial") or "").strip(),
        "created_at": existing.get("created_at") or _now_iso(),
        "last_seen_at": _now_iso(),
    }
    devices[did] = profile
    save_devices(user_root, devices)
    resolve_device_root(user_root, did)
    return profile


def delete_device_profile(user_root: Path, device_id: str, delete_data: bool = False) -> bool:
    did = _safe_id(device_id)
    devices = load_devices(user_root)
    if did not in devices:
        return False
    del devices[did]
    save_devices(user_root, devices)
    if delete_data:
        droot = resolve_device_root(user_root, did)
        if droot != user_root and droot.exists():
            shutil.rmtree(droot, ignore_errors=True)
    return True


def _scan_vault_hashes(root: Path) -> tuple[dict[str, dict], dict[str, int]]:
    """Return ({sha256: {path, category, size_bytes}}, {category: count}) for a vault root."""
    by_hash: dict[str, dict] = {}
    cat_counts: dict[str, int] = {}
    if not root.exists():
        return by_hash, cat_counts
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        parts = p.relative_to(root).parts
        if not parts or parts[0] in IGNORE_DIRS:
            continue
        cat = parts[0]
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
        sha = _sha256_file(p)
        by_hash[sha] = {
            "path": str(p.relative_to(root)),
            "category": cat,
            "size_bytes": p.stat().st_size,
            "name": p.name,
        }
    return by_hash, cat_counts


def list_device_summaries(user_root: Path) -> list[dict]:
    devices = load_devices(user_root)
    out: list[dict] = []

    def _stat_root(r: Path) -> tuple[int, float]:
        count = 0
        total_b = 0
        if r.exists():
            for p in r.rglob("*"):
                if not p.is_file():
                    continue
                parts = p.relative_to(r).parts
                if not parts or parts[0] in IGNORE_DIRS:
                    continue
                count += 1
                total_b += p.stat().st_size
        return count, round(total_b / (1024 * 1024), 2)

    c0, mb0 = _stat_root(user_root)
    out.append({
        "device_id": "default",
        "label": "Primary Vault (Default)",
        "model": "",
        "android_version": "",
        "serial": "",
        "file_count": c0,
        "size_mb": mb0,
        "created_at": "",
        "last_seen_at": "",
    })

    for did, meta in devices.items():
        droot = user_root / "devices" / did
        c, mb = _stat_root(droot)
        out.append({
            **meta,
            "file_count": c,
            "size_mb": mb,
        })
    return out


def compare_devices(user_root: Path, device_a: str, device_b: str) -> dict:
    root_a = resolve_device_root(user_root, device_a)
    root_b = resolve_device_root(user_root, device_b)
    ha, ca = _scan_vault_hashes(root_a)
    hb, cb = _scan_vault_hashes(root_b)

    keys_a = set(ha.keys())
    keys_b = set(hb.keys())
    shared = keys_a & keys_b
    only_a = keys_a - keys_b
    only_b = keys_b - keys_a

    all_cats = sorted(set(ca.keys()) | set(cb.keys()))
    cat_diff = [
        {"category": c, "count_a": ca.get(c, 0), "count_b": cb.get(c, 0), "delta": cb.get(c, 0) - ca.get(c, 0)}
        for c in all_cats
    ]

    return {
        "device_a": device_a or "default",
        "device_b": device_b or "default",
        "totals": {
            "a_files": len(ha),
            "b_files": len(hb),
            "shared": len(shared),
            "only_in_a": len(only_a),
            "only_in_b": len(only_b),
        },
        "category_diff": cat_diff,
        "only_in_a_sample": [ha[k] for k in list(only_a)[:50]],
        "only_in_b_sample": [hb[k] for k in list(only_b)[:50]],
        "shared_sample": [ha[k] for k in list(shared)[:50]],
    }


def find_cross_device_duplicates(user_root: Path) -> dict:
    summaries = list_device_summaries(user_root)
    hash_locations: dict[str, list[dict]] = {}

    for dev in summaries:
        did = dev["device_id"]
        droot = resolve_device_root(user_root, did)
        by_hash, _ = _scan_vault_hashes(droot)
        for sha, info in by_hash.items():
            hash_locations.setdefault(sha, []).append({
                "device_id": did,
                "label": dev["label"],
                **info,
            })

    dups: list[dict] = []
    wasted_bytes = 0
    for sha, locs in hash_locations.items():
        if len(locs) < 2:
            continue
        size = locs[0]["size_bytes"]
        wasted_bytes += size * (len(locs) - 1)
        dups.append({
            "sha256": sha,
            "size_bytes": size,
            "size_kb": round(size / 1024, 1),
            "copies": len(locs),
            "locations": locs,
        })

    dups.sort(key=lambda d: d["size_bytes"] * d["copies"], reverse=True)
    return {
        "duplicate_groups": len(dups),
        "total_redundant_copies": sum(d["copies"] - 1 for d in dups),
        "wasted_mb": round(wasted_bytes / (1024 * 1024), 2),
        "groups": dups[:150],
    }
