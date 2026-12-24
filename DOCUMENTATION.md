# PixelVault — Complete Technical & User Documentation

> **Dual-Mode Android Full Backup, Media Recovery, Restore & Forensic Investigation Suite**  
> **For Authorized Devices, Personal Backups & Controlled Security Research Only**

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [System Architecture (Dual-Mode)](#2-system-architecture-dual-mode)
3. [Complete Directory Structure & File Reference](#3-complete-directory-structure--file-reference)
4. [Backup, Recovery & Forensic Log Categories (All 22)](#4-backup-recovery--forensic-log-categories-all-22)
5. [Android Activity & Stored Logs Reference (`activity_logs/`)](#5-android-activity--stored-logs-reference-activity_logs)
6. [Photo & Video Recovery & Raw Image Carver](#6-photo--video-recovery--raw-image-carver)
7. [ADB Wired USB Restore Engine (All 20 Categories)](#7-adb-wired-usb-restore-engine-all-20-categories)
8. [ESP32 Hardware Firmware & GPIO Pinout](#8-esp32-hardware-firmware--gpio-pinout)
9. [Security, Multi-User Isolation & Forensic Integrity](#9-security-multi-user-isolation--forensic-integrity)
10. [Web Vault Pages & Complete API Reference](#10-web-vault-pages--complete-api-reference)
11. [Step-by-Step Installation & Setup](#11-step-by-step-installation--setup)
12. [Usage Guide (All 3 Operating Modes)](#12-usage-guide-all-3-operating-modes)
13. [Configuration Reference](#13-configuration-reference)
14. [Audit Logs & Report Files Reference](#14-audit-logs--report-files-reference)
15. [Troubleshooting & Known Android Limitations](#15-troubleshooting--known-android-limitations)

---

## 1. Project Overview

**PixelVault** is a self-hosted, multi-user Android backup, recovery, restore, and forensic acquisition platform. It works on **unrooted Android devices** (tested on **Google Pixel 7 Pro**) without requiring cloud accounts or vendor-locked backup suites.

It solves two real-world scenarios using **one unified web vault**:
- **Mode A — Wireless (No ADB / No USB Cable):** An **ESP32 microcontroller** acting as a Bluetooth HID keyboard opens **Termux** on the phone and executes `client/backup.sh`, uploading files securely over HTTPS (via a permanent **Cloudflare Tunnel** or **ngrok**).
- **Mode B — Wired USB ADB (No ESP32 Required):** Connect the phone directly to your computer via USB cable (with USB Debugging enabled) and control full backups (`/adb`), full stored Android logs, and **20-category restores** (`/restore`) straight from the browser.

Both modes write into the exact same **isolated per-user vault** (`backups/users/<user_id>/`) and mirror audit records into the global `backups/reports/` directory.

---

## 2. System Architecture (Dual-Mode)

```text
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │                       MODE A — WIRELESS (No ADB / No Cable)                     │
  │                                                                                 │
  │  ┌──────────────────────┐    BLE HID     ┌──────────────────────┐               │
  │  │ ESP32 Dev Board      │ ─────────────▶ │ Android Phone        │               │
  │  │ 9 Push Buttons       │  launches app  │ Termux + Termux:API  │               │
  │  │ esp32_backup_trigger │  types token   │ backup.sh (4x async) │               │
  │  └──────────────────────┘                └──────────┬───────────┘               │
  │                                                     │ HTTPS POST + SHA-256      │
  │                                                     ▼                           │
  │                                          ┌──────────────────────┐               │
  │                                          │ Cloudflare Tunnel OR │               │
  │                                          │ ngrok HTTPS Tunnel   │               │
  │                                          └──────────┬───────────┘               │
  └─────────────────────────────────────────────────────┼───────────────────────────┘
                                                        ▼
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │                    UNIFIED FLASK WEB VAULT (server/server.py)                   │
  │  Port 8019 · Multi-User Auth · SHA-256 Verification · Deduplication · UI        │
  │  Pages: /  /adb  /viewer  /files  /map  /analytics  /carve  /restore  /report   │
  │  Storage: backups/users/<user_id>/  +  Global Mirror: backups/reports/          │
  └─────────────────────────────────────────────────────▲───────────────────────────┘
                                                        │ Direct local writes
  ┌─────────────────────────────────────────────────────┼───────────────────────────┐
  │                       MODE B — WIRED (No ESP32 Required)                        │
  │                                                     │                           │
  │  ┌──────────────────────┐    USB Cable   ┌──────────┴───────────┐               │
  │  │ Android Phone        │ ◀────────────▶ │ adb_backup.py (22)   │               │
  │  │ USB Debugging ON     │      ADB       │ adb_restore.py (20)  │               │
  │  └──────────────────────┘                └──────────────────────┘               │
  └─────────────────────────────────────────────────────────────────────────────────┘
```

### Key Design Properties
- **100% Interoperable Output:** Files backed up over ESP32/Termux or over USB ADB produce identical folder paths, JSON schemas, SHA-256 manifests, and CSV reports.
- **No `ARG_MAX` Failures:** Large SMS and call-log JSON payloads are written to temporary files and uploaded with `curl --data-binary @tmpfile` (and merged via temp files in Python).
- **Parallel Transfers:** `client/backup.sh` uploads up to `4` files concurrently (`--parallel N`) for fast backups of large media libraries.
- **Live Telemetry:** Termux streams progress to `POST /api/progress` (polled at `/api/status` every `2.5s`), while ADB jobs stream color-coded logs via `/api/adb/status` and `/api/adb/restore/status` every `2s`.

---

## 3. Complete Directory Structure & File Reference

```text
Android V5/
├── README.md                              # Concise quick-start & overview documentation
├── DOCUMENTATION.md                       # This complete technical & user manual
├── PixelVault_Final_Presentation.pptx     # 7-slide executive presentation deck
├── LICENSE                                # Project license
├── .gitignore                             # Excludes runtime vaults, secrets & venv from Git
├── firmware/
│   └── esp32_backup_trigger/
│       └── esp32_backup_trigger.ino       # ESP32 BLE HID keyboard firmware (9 GPIO groups)
├── client/
│   ├── backup.sh                          # Termux client backup & recovery script
│   └── apk/
│       └── com.termux_googleplay.2026.10.09.xapk  # Offline Termux installer bundle
├── server/
│   ├── README.md                          # Server quick reference guide
│   ├── server.py                          # Main Flask app, auth, APIs & all HTML templates
│   ├── adb_backup.py                      # Wired USB ADB backup engine (22 categories)
│   ├── adb_restore.py                     # Wired USB ADB restore engine (20 categories)
│   ├── start.sh                           # One-command macOS/Linux launcher (.venv + deps)
│   ├── start_cloudflare.sh                # Cloudflare Tunnel launcher (named/token/quick)
│   ├── requirements.txt                   # Python deps: flask, reportlab, Pillow, pyzipper
│   ├── .env.example                       # Environment config template
│   ├── .secret_key                        # Auto-generated Flask session signing secret
│   ├── users.json                         # User database (hashed passwords & backup tokens)
│   └── ngrok_url.txt                      # Auto-saved active HTTPS public tunnel URL
└── backups/
    ├── reports/                           # Global aggregated audit logs & reports
    │   ├── transfer.log                   # Full server HTTP & event log
    │   ├── activity.jsonl                 # Global JSONL event stream across all users
    │   ├── sha256_manifest.txt            # Global SHA-256 hash list (<user_id>/<path>)
    │   ├── acquisition_report.csv         # Global spreadsheet audit trail
    │   └── acquisition_report.json        # Global aggregated totals & category stats
    └── users/
        └── <user_id>/                     # Isolated per-user backup vault (e.g. u_1183a6205573)
            ├── activity_logs/             # Full stored Android logs (ADB)
            ├── alarms_clock/              # Timezone, alarm/clock settings & ringtone list
            ├── apks/                      # Extracted third-party base.apk packages
            ├── apps/                      # Installed package inventory (JSON)
            ├── archives/                  # .zip, .tar, .gz, .7z, .rar
            ├── audio/                     # Music, Recordings, Audiobooks, Podcasts, Alarms
            ├── call_logs/                 # Call history (JSON)
            ├── camera_dcim/               # Camera Roll (/sdcard/DCIM)
            ├── contacts/                  # Cleaned JSON + importable contacts_<ts>.vcf
            ├── device_info/               # Hardware, SoC, OS, RAM, storage, radio & battery
            ├── documents/                 # PDF, Office docs, TXT, CSV, MD
            ├── downloads/                 # /sdcard/Download files
            ├── ebooks/                    # .epub, .mobi, .azw3, .fb2, .djvu, Books PDFs
            ├── other/                     # Fallback category
            ├── pictures/                  # /sdcard/Pictures
            ├── recovery/
            │   ├── photos/                # Recovered & carved images
            │   └── videos/                # Recovered videos
            ├── reports/                   # Per-user manifest, CSV, JSON, activity.jsonl, live_status.json
            ├── ringtones/                 # /sdcard/Ringtones & /sdcard/Notifications audio
            ├── screenshots/               # Screenshots
            ├── sms/                       # Merged SMS inbox + sent (JSON)
            ├── telegram/                  # /sdcard/Telegram media
            ├── videos/                    # /sdcard/Movies & DCIM videos
            ├── wallpapers/                # Wallpapers
            └── whatsapp/                  # WhatsApp Images, Video, Audio, Documents
```

### Key File Descriptions
| File | Purpose |
|---|---|
| `server/server.py` | Multi-user Flask server (port `8019`). Implements auth, upload APIs, contact deduplication & `.vcf` generation, EXIF/GPS parsing, raw image carving, PDF report generation, SMS/Call analytics, AES-256 ZIP export, global + per-user report mirroring, and all HTML/CSS/JS templates. |
| `server/adb_backup.py` | Background USB ADB acquisition engine supporting all `22` categories, including full untruncated `ACTIVITY_LOGS`. Parses `adb devices -l`, `content query` (multi-line safe), and `dumpsys usagestats`. |
| `server/adb_restore.py` | Background USB ADB restore engine supporting `20` categories. Strips `<timestamp>_<uid>_` server prefixes to restore original filenames, broadcasts `MEDIA_SCANNER_SCAN_FILE`, installs APKs (`adb install -r`), triggers Android `.vcf` import intent, attempts call-log insertion, and pushes JSON backups to `/sdcard/Download/PixelVault_Restored/`. |
| `server/start.sh` | Checks Python 3, creates/activates `.venv`, installs `requirements.txt`, loads `server/.env`, reports tunnel status, and launches `server.py`. |
| `server/start_cloudflare.sh` | Exposes port `8019` via Cloudflare Tunnel (`cloudflared`) in named-tunnel, token-tunnel, or quick-tunnel mode. |
| `server/requirements.txt` | Lists `flask`, `reportlab` (PDF generation), `Pillow` (EXIF/GPS extraction), and `pyzipper` (AES-256 ZIP encryption). |
| `client/backup.sh` | Phone-side Termux script. Handles CLI parsing (`--menu`, `--only`, `--parallel`, individual flags), SHA-256 computation, original file metadata (`mtime`, `orig_size`, `orig_path`), parallel uploads, contact cleanup, SMS merging, recovery scanning, and live progress updates. |
| `firmware/esp32_backup_trigger/esp32_backup_trigger.ino` | Arduino sketch using `ESP32-BLE-Keyboard` (`BleKeyboard`). Polls 9 `INPUT_PULLUP` push buttons, opens Termux via launcher search, clears prompt, and types a short heredoc bootstrap that downloads and runs `backup.sh`. |

---

## 4. Backup, Recovery & Forensic Log Categories (All 22)

| # | Category ID | CLI Flag (`backup.sh`) | Modes | Android Source | Stored Folder | Format |
|---|---|---|---|---|---|---|
| 1 | `DEVICE_INFO` | `--device-info` | ESP32 / ADB / CLI | `getprop`, `/proc/meminfo`, `df`, `termux-battery-status` / `dumpsys battery` | `device_info/` | JSON |
| 2 | `APPS` | `--apps` | ESP32 / ADB / CLI | `pm list packages -3 -i` | `apps/` | JSON |
| 3 | `CONTACTS` | `--contacts` | ESP32 / ADB / CLI | `termux-contact-list` / `content://com.android.contacts/data/phones` | `contacts/` | Cleaned JSON + `.vcf` |
| 4 | `SMS` | `--sms` | ESP32 / ADB / CLI | `termux-sms-list` (inbox+sent) / `content://sms/` | `sms/` | JSON |
| 5 | `CALL_LOGS` | `--call-logs` | ESP32 / ADB / CLI | `termux-call-log` / `content://call_log/calls/` | `call_logs/` | JSON |
| 6 | `ALARMS_CLOCK` | `--alarms-clock` | ESP32 / ADB / CLI | `settings list`, `dumpsys alarm`, `/sdcard/Alarms` | `alarms_clock/` | JSON + audio |
| 7 | `ACTIVITY_LOGS` | *(ADB only)* | **ADB (`/adb`)** | `logcat -b all`, `dropbox`, `usagestats`, `batterystats`, `activity`, `notification`, `power`, `connectivity`/`wifi`, `/sdcard` logs | `activity_logs/` | `.txt` + JSON + events table |
| 8 | `DCIM` | `--dcim` | ESP32 / ADB / CLI | `/sdcard/DCIM/Camera`, `/sdcard/DCIM` | `camera_dcim/` | Original image files |
| 9 | `SCREENSHOTS` | `--screenshots` | ESP32 / ADB / CLI | `/sdcard/Pictures/Screenshots`, `/sdcard/DCIM/Screenshots` | `screenshots/` | Original image files |
| 10 | `PICTURES` | `--pictures` | ESP32 / ADB / CLI | `/sdcard/Pictures` | `pictures/` | Original image files |
| 11 | `WALLPAPERS` | `--wallpapers` | ESP32 / ADB / CLI | `/sdcard/Wallpapers`, `/sdcard/Pictures/Wallpapers` | `wallpapers/` | Original image files |
| 12 | `VIDEOS` | `--videos` | ESP32 / ADB / CLI | `/sdcard/Movies`, `/sdcard/DCIM/Camera`, `/sdcard/DCIM/Video` | `videos/` | Original video files |
| 13 | `AUDIO` | `--audio` | ESP32 / ADB / CLI | `Music`, `Recordings`, `Audiobooks`, `Podcasts`, `Ringtones`, `Notifications`, `Alarms`, `Download` | `audio/` | `.mp3/.m4a/.wav/.flac/.aac/.ogg/.opus/.wma/.amr/.3ga/.m4b` |
| 14 | `RINGTONES` | `--ringtones` | ESP32 / ADB / CLI | `/sdcard/Ringtones`, `/sdcard/Notifications` | `ringtones/` | Original audio files |
| 15 | `WHATSAPP` | `--whatsapp` | ESP32 / ADB / CLI | `/sdcard/WhatsApp/Media`, `/sdcard/Android/media/com.whatsapp/WhatsApp/Media` | `whatsapp/` | Images, Video, Audio, Docs |
| 16 | `TELEGRAM` | `--telegram` | ESP32 / ADB / CLI | `/sdcard/Telegram` | `telegram/` | Images, Video, Audio, Docs |
| 17 | `DOWNLOADS` | `--downloads` | ESP32 / ADB / CLI | `/sdcard/Download` | `downloads/` | Images, Video, Audio, Docs, Archives, APKs |
| 18 | `DOCUMENTS` | `--documents` | ESP32 / ADB / CLI | `/sdcard/Documents` | `documents/` | Docs & Archives |
| 19 | `ARCHIVES` | `--archives` | ESP32 / ADB / CLI | `/sdcard/Download`, `/sdcard/Documents` | `archives/` | `.zip/.tar/.gz/.7z/.rar` |
| 20 | `EBOOKS` | `--ebooks` | ESP32 / ADB / CLI | `/sdcard/Books`, `/sdcard/eBooks`, `Download`, `Documents` | `ebooks/` | `.epub/.mobi/.azw3/.fb2/.djvu/.pdf` |
| 21 | `APKS` | `--apks` | ESP32 / ADB / CLI | `pm path <pkg>` (`base.apk`) | `apks/` | `.apk` files |
| 22 | `RECOVERY` | `--recovery` | ESP32 / ADB / CLI | `.trashed-*`, `.Trash*`, `.Recycle`, `.thumbnails`, WhatsApp `.Statuses`/`.Links`/`.Shared` | `recovery/photos/`, `recovery/videos/` | Original media files |

### Detailed `DEVICE_INFO` Fields
- **Hardware & SoC:** `manufacturer`, `brand`, `model`, `device`, `hardware`, `board`, `soc_manufacturer`, `soc_model`, `cpu_abi`, `cpu_abilist`, `cpu_cores`, `cpu_arch`, `screen_density_dpi`
- **OS & Build:** `android_version`, `api_level`, `security_patch`, `build_id`, `build_type`, `fingerprint`, `bootloader`, `baseband`, `kernel`, `uptime_seconds`, `timezone`, `locale`
- **Memory & Storage:** `ram_total`, `ram_available`, `storage_total`, `storage_used`, `storage_free`, `storage_used_pct`
- **Carrier & Radio:** `sim_operator`, `network_operator`, `network_type`
- **Battery & Timestamp:** `battery` (structured JSON from `termux-battery-status` or `dumpsys battery` dump), `backup_time`, plus `serial` (ADB mode).

### Supported File Extensions (`ALLOWED_EXTS`)
- **Images:** `.jpg`, `.jpeg`, `.png`, `.webp`, `.heic`, `.heif`, `.gif`, `.bmp`, `.tiff`, `.tif`, `.dng`, `.raw`, `.cr2`, `.nef`
- **Video:** `.mp4`, `.mov`, `.avi`, `.mkv`, `.3gp`, `.m4v`, `.webm`, `.ts`, `.flv`, `.wmv`
- **Audio:** `.mp3`, `.m4a`, `.wav`, `.flac`, `.aac`, `.ogg`, `.opus`, `.wma`, `.amr`, `.3ga`, `.m4b`
- **Documents & Contacts:** `.pdf`, `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.txt`, `.csv`, `.md`, `.json`, `.xml`, `.vcf`
- **Archives, E-Books & Maps:** `.zip`, `.tar`, `.gz`, `.7z`, `.rar`, `.azw3`, `.fb2`, `.djvu`, `.obf`, `.mbtiles`
- **Packages:** `.apk`, `.xapk`

---

## 5. Android Activity & Stored Logs Reference (`activity_logs/`)

Collected over **ADB (`/adb` → Android Activity Logs)** with **no truncation or line caps**:

| Saved File | Source Command | Investigative Value |
|---|---|---|
| `logcat_all_buffers_<ts>.txt` | `logcat -d -b all -v threadtime` | Complete ring-buffer logs (`main`, `system`, `radio`, `events`, `crash`, `kernel`) with timestamps, PID/TID, severity, tag, and message. |
| `dropbox_full_<ts>.txt` | `dumpsys dropbox --print` | Multi-day stored history of crashes, ANRs, WTF errors, and system events (survives `logcat` rotation). |
| `usagestats_full_<ts>.txt` | `dumpsys usagestats` | Raw app usage database: foreground/background transitions, daily/weekly/monthly screen time, and last-time-used records. |
| `app_usage_events_<ts>.json` | Parsed from `dumpsys usagestats` | Structured timeline table of **all** timestamped events (`ACTIVITY_RESUMED`, `ACTIVITY_PAUSED`, `SCREEN_INTERACTIVE`, `KEYGUARD_*`, `DEVICE_SHUTDOWN`/`STARTUP`). |
| `batterystats_full_<ts>.txt` | `dumpsys batterystats` | Charging/unplugging, battery level changes, screen on/off intervals, wake locks, and per-app power/network activity. |
| `activity_full_<ts>.txt` | `dumpsys activity recents` + `broadcasts history` | Recently opened apps/tasks and system broadcast history (boot, screen, USB, network). |
| `notifications_full_<ts>.txt` | `dumpsys notification` | Posted notification metadata (package names, timestamps, channels, listeners). |
| `power_full_<ts>.txt` | `dumpsys power` | Wake/sleep state, last wake/sleep/user-activity timestamps, active wake locks, and USB plug state. |
| `network_full_<ts>.txt` | `dumpsys connectivity` + `dumpsys wifi` | Active/recent network connections, Wi-Fi state, cellular/Wi-Fi transitions, and DHCP/IP info. |
| `activity_logs_<ts>.json` | Generated index | Master inventory of all saved log files, exact line counts, file sizes, and source commands. |
| `/sdcard` logs | `find /sdcard` + `/sdcard/{logs,Logs,log,bugreports,crash}` | Pulls any stored `.log`, `.slog`, `.bugreport`, and log-folder archives. |

---

## 6. Photo & Video Recovery & Raw Image Carver

### Automated Android Media Recovery (`RECOVERY`)
Available in both **Termux (`backup.sh --recovery` / ESP32 `GPIO 13`)** and **ADB (`/adb`)**:
1. **Android Scoped Storage Trash:** Scans `/sdcard` (depth 12) for `.trashed-*` image and video files retained for up to 30 days after deletion.
2. **Trash / Recycle Bin Folders:** `/sdcard/.Trash`, `/sdcard/.trash`, `/sdcard/.Recycle`, `/sdcard/DCIM/.Trash`, `/sdcard/Pictures/.Trash`, `/sdcard/Movies/.Trash`.
3. **Thumbnail Caches:** `/sdcard/.thumbnails`, `/sdcard/DCIM/.thumbnails`, `/sdcard/Pictures/.thumbnails`, `/sdcard/Movies/.thumbnails`.
4. **WhatsApp Hidden Media:** `.Statuses`, `.Links`, and `.Shared`.

Images are saved to `recovery/photos/`, videos to `recovery/videos/`.

### Raw Storage / SD Image Carver (`/carve`, `POST /api/carve`)
Upload any raw binary dump (`.img`, `.dd`, `.raw`, `.bin` up to **150 MB**):
- Scans raw bytes directly (bypassing the filesystem table) for:
  - **JPEG:** `FF D8 FF` … `FF D9`
  - **PNG:** `89 50 4E 47 0D 0A 1A 0A` … `IEND AE 42 60 82`
- Computes SHA-256 hashes, skips duplicates already in the vault, saves recovered files into `recovery/photos/`, and logs every carved artifact to `sha256_manifest.txt` and `acquisition_report.csv`.

---

## 7. ADB Wired USB Restore Engine (All 20 Categories)

Managed via **`/restore`** (`server/adb_restore.py`):

| Category | Restoration Method | Target Location on Phone |
|---|---|---|
| `CONTACTS` | `adb push` latest `.vcf` + MediaStore scan + `ACTION_VIEW` (`text/vcard`) intent | `/sdcard/Download/contacts_restore.vcf` |
| `APKS` | `adb install -r` for each backed-up `.apk` | Installed directly as Android apps |
| `DCIM` | `adb push` (original filename restored) + media scan | `/sdcard/DCIM/Camera/` |
| `SCREENSHOTS` | `adb push` + media scan | `/sdcard/Pictures/Screenshots/` |
| `PICTURES` | `adb push` + media scan | `/sdcard/Pictures/` |
| `WALLPAPERS` | `adb push` + media scan | `/sdcard/Pictures/Wallpapers/` |
| `VIDEOS` | `adb push` + media scan | `/sdcard/Movies/` |
| `AUDIO` | `adb push` + media scan | `/sdcard/Music/` |
| `RINGTONES` | `adb push` + media scan | `/sdcard/Ringtones/` |
| `WHATSAPP` | `adb push` + media scan | `/sdcard/Android/media/com.whatsapp/WhatsApp/Media/PixelVault_Restored/` |
| `TELEGRAM` | `adb push` + media scan | `/sdcard/Telegram/PixelVault_Restored/` |
| `DOWNLOADS` | `adb push` + media scan | `/sdcard/Download/` |
| `DOCUMENTS` | `adb push` + media scan | `/sdcard/Documents/` |
| `ARCHIVES` | `adb push` | `/sdcard/Download/Archives/` |
| `EBOOKS` | `adb push` | `/sdcard/Books/` |
| `RECOVERY_PHOTOS` | `adb push` + media scan | `/sdcard/Pictures/PixelVault_Recovered/` |
| `RECOVERY_VIDEOS` | `adb push` + media scan | `/sdcard/Movies/PixelVault_Recovered/` |
| `CALL_LOGS` | Best-effort `content insert` into `content://call_log/calls/` + JSON push | Android Call Log + `/sdcard/Download/PixelVault_Restored/` |
| `SMS` | JSON push *(Android blocks direct non-default SMS DB writes without root)* | `/sdcard/Download/PixelVault_Restored/sms_restore.json` |
| `ALARMS_CLOCK` | JSON push + permitted `settings put` keys | `/sdcard/Download/PixelVault_Restored/alarms_clock_restore.json` |

---

## 8. ESP32 Hardware Firmware & GPIO Pinout

Firmware file: [`firmware/esp32_backup_trigger/esp32_backup_trigger.ino`](firmware/esp32_backup_trigger/esp32_backup_trigger.ino)  
Library required: **ESP32 BLE Keyboard** (by T-vK).  
Wiring: Connect each momentary push button between its **GPIO pin** and **GND** (internal `INPUT_PULLUP` is enabled — no external resistors needed).

| GPIO | Button Group | `BACKUP_CATEGORY` Sent to Termux |
|---|---|---|
| **19** | **Universal (Full Backup)** | `""` (all Termux categories) |
| **16** | Photos & Images | `DCIM,SCREENSHOTS,PICTURES,WALLPAPERS` |
| **17** | Video & Audio | `VIDEOS,AUDIO,RINGTONES` |
| **23** | Messaging Media | `WHATSAPP,TELEGRAM` |
| **26** | Files & E-Books | `DOWNLOADS,DOCUMENTS,ARCHIVES,EBOOKS` |
| **18** | Comms Data | `CONTACTS,SMS,CALL_LOGS` |
| **4** | Device & Alarms | `DEVICE_INFO,ALARMS_CLOCK` |
| **33** | Apps & APKs | `APPS,APKS` |
| **13** | Media Recovery | `RECOVERY` |

**Free safe `INPUT_PULLUP` spare GPIOs:** `5, 14, 21, 22, 25, 27, 32` (ideal for future SSD1306 OLED on `21`/`22`, LEDs, or extra buttons).  
**Avoid:** `6–11` (internal SPI flash), `34–39` (input-only, no internal pull-up).

---

## 9. Security, Multi-User Isolation & Forensic Integrity

- **Password Hashing:** `werkzeug.security` (`generate_password_hash` / `check_password_hash` using `scrypt`).
- **Session Protection:** Signed Flask sessions using `server/.secret_key` (or `SECRET_KEY` env var); `Cache-Control: no-store, private` prevents proxy/browser caching across sessions.
- **Per-User Storage Isolation:** Every user owns `backups/users/<user_id>/`. All routes validate path containment with `Path.resolve().relative_to(...)` to block directory traversal (`..`).
- **Per-User Upload Authentication:** `POST /upload`, `POST /upload/json`, and `POST /api/progress` require a valid `X-Backup-Token` matched via constant-time `hmac.compare_digest`. Users can rotate tokens instantly via `/account/rotate-token`.
- **SHA-256 Chain-of-Custody:**
  - Client computes SHA-256 before uploading.
  - Server recomputes SHA-256 on receipt; mismatches are deleted and rejected with `HTTP 422`.
  - Duplicate hashes are skipped automatically.
  - Original metadata (`mtime`, `orig_size`, `orig_path`) is recorded in `acquisition_report.csv`.
- **Signed PDF Forensic Summary (`/report/pdf`):** Includes operator account, device model/OS/build fingerprint, category totals, SHA-256 digest of the manifest file itself, and up to 150 file-level SHA-256 hashes.
- **AES-256 Encrypted ZIP Exports (`/download/zip?password=...`):** Uses `pyzipper.AESZipFile` with `WZ_AES` encryption.

---

## 10. Web Vault Pages & Complete API Reference

| Route | Method | Auth | Description |
|---|---|---|---|
| `/signup` | `GET, POST` | Public | Register new account (`username` 3–32 chars, `password` ≥ 6 chars) |
| `/login` | `GET, POST` | Public | Sign in to isolated vault |
| `/logout` | `GET` | Public | Clear session and return to `/login` |
| `/` | `GET` | Login | Overview dashboard, KPIs, live backup banner, Termux command, Encrypted ZIP, Rotate Token & Delete All |
| `/adb` | `GET` | Login | Wired USB ADB Backup (22 categories, device selector, presets, live log console) |
| `/viewer` | `GET` | Login | Unified Data Explorer (media lightbox, video/audio players, JSON tables, search) |
| `/files` | `GET` | Login | Visual Media & Recovery Gallery |
| `/map` | `GET` | Login | EXIF Metadata & interactive GPS Map (Leaflet/OSM, KPIs, search, GPS-only toggle) |
| `/analytics` | `GET` | Login | SMS & Call Log Analytics (top contacts, direction & duration filters) |
| `/carve` | `GET` | Login | Drag-and-drop Raw Storage / SD Image Carver (JPEG / PNG) |
| `/restore` | `GET` | Login | ADB Wired Restore (20 categories) + manual `.vcf`, APK & ZIP downloads |
| `/report` | `GET` | Login | HTML audit report in browser; JSON report when `format=json` or non-HTML `Accept` |
| `/report/pdf` | `GET` | Login | Printable/signed PDF forensic acquisition summary |
| `/download/<path>` | `GET` | Login | Download a single user-scoped artifact |
| `/download/zip` | `GET` | Login | Export full vault ZIP (optional `?category=<subdir>&password=<pw>` for AES-256) |
| `/account/rotate-token` | `POST` | Login | Rotate user's `X-Backup-Token` (invalidates old token) |
| `/account/delete-all` | `POST` | Login | Permanently wipe all backed-up files, recovery data & reports for signed-in user |
| `/api/me` | `GET` | Login | Current signed-in user metadata |
| `/api/preview/<path>` | `GET` | Login | Parsed JSON or text preview for `/viewer` |
| `/api/exif` | `GET` | Login | Extracts camera, resolution, timestamp & GPS coordinates from photos |
| `/api/analytics` | `GET` | Login | Returns normalized SMS, call logs, duration totals & top contacts |
| `/api/carve` | `POST` | Login | Carves JPEG/PNG signatures from uploaded raw binary dump (≤ 150 MB) |
| `/api/status` | `GET` | Login | Live backup progress for dashboard polling |
| `/api/progress` | `POST` | Token | Receives live backup progress updates from `backup.sh` |
| `/api/adb/devices` | `GET` | Login | Scans connected USB ADB devices |
| `/api/adb/start` | `POST` | Login | Starts background ADB backup job (`{serial, categories}`) |
| `/api/adb/stop` | `POST` | Login | Cancels active ADB backup job |
| `/api/adb/status` | `GET` | Login | Live status, counters & log lines for ADB backup |
| `/api/adb/restore/start` | `POST` | Login | Starts background ADB restore job (`{serial, categories}`) |
| `/api/adb/restore/stop` | `POST` | Login | Cancels active ADB restore job |
| `/api/adb/restore/status` | `GET` | Login | Live status, counters & log lines for ADB restore |
| `/upload` | `POST` | Token | Multipart file upload (`file`, `sha256`, `category`, `mtime`, `orig_size`, `orig_path`) |
| `/upload/json` | `POST` | Token | JSON upload (`{category, data, device}`); auto-cleans `contacts` & creates `.vcf` |
| `/payloads/<filename>` | `GET` | Public | Serves `client/backup.sh` to Termux |
| `/apk/<filename>` | `GET` | Public | Serves offline APKs from `client/apk/` |
| `/health` | `GET` | Public | Liveness probe (`{"status":"ok","max_file_mb":500}`) |

---

## 11. Step-by-Step Installation & Setup

### Prerequisites
- **Computer (macOS / Linux):** Python 3.10+
- **For Wireless Mode:** `cloudflared` (`brew install cloudflared`) **or** `ngrok` (`brew install ngrok/ngrok/ngrok`)
- **For Wired ADB Mode:** Android Platform Tools (`brew install android-platform-tools`)
- **For ESP32 Mode:** ESP32 dev board + Arduino IDE + **ESP32 BLE Keyboard** library (by T-vK)
- **Android Phone:**
  - *Wireless:* **Termux** + **Termux:API** (from F-Droid / GitHub, or `client/apk/`)
  - *Wired ADB:* **Settings → Developer options → USB debugging** enabled

### Step 1 — Launch the Flask Server
```bash
cd "Android V5/server"
./start.sh
```
This creates/activates `.venv`, installs `flask`, `reportlab`, `Pillow`, and `pyzipper`, loads `.env`, and starts `server.py` on port `8019`.

### Step 2 — Configure Tunnel (Wireless Mode Only)
**Option A — Permanent Domain via Cloudflare Tunnel (Recommended):**
```bash
brew install cloudflared
cloudflared tunnel login
cloudflared tunnel create pixelvault
cloudflared tunnel route dns pixelvault backup.yourdomain.com
```
Create `server/.env`:
```ini
PUBLIC_URL=https://backup.yourdomain.com
```
Run the tunnel:
```bash
cd "Android V5/server"
CLOUDFLARE_TUNNEL_NAME=pixelvault ./start_cloudflare.sh
```
*(Or run `./start_cloudflare.sh` with no env vars for a temporary `*.trycloudflare.com` quick tunnel.)*

**Option B — ngrok:**
```bash
ngrok http 8019
```

### Step 3 — Create Your Account & Copy Token
1. Open `http://localhost:8019/` (or your public tunnel URL).
2. Click **Create account** (`/signup`).
3. On the dashboard, copy your personal **Backup Token**.

### Step 4 — Flash ESP32 (Wireless Hardware Mode Only)
1. Open `firmware/esp32_backup_trigger/esp32_backup_trigger.ino` in Arduino IDE.
2. Update:
   ```cpp
   #define WAN_SERVER_URL "https://backup.yourdomain.com"
   #define BACKUP_TOKEN   "your_personal_backup_token"
   ```
3. Upload to ESP32 and pair it with your phone via Bluetooth (**ESP32 Backup KB**).

### Step 5 — One-Time Termux Setup (Wireless Mode Only)
Grant **Files and media (All files)**, **Contacts**, **SMS**, and **Phone** permissions in Android Settings for both **Termux** and **Termux:API**, then run:
```bash
pkg update -y
pkg install termux-api curl coreutils tar python -y
termux-setup-storage
```

---

## 12. Usage Guide (All 3 Operating Modes)

### Mode 1 — Wired USB ADB Backup & Restore (No ESP32 Required)
1. Connect your Android phone to the computer with a USB data cable and tap **Allow USB debugging**.
2. **To Back Up:** Open `http://localhost:8019/adb` → click **Scan USB** → select device & categories (including **Android Activity Logs**) → click **Start Backup**.
3. **To Restore:** Open `http://localhost:8019/restore` → select categories with data → click **Start ADB Restore**.

### Mode 2 — ESP32 Hardware Buttons (Wireless)
1. Ensure `server.py` and your tunnel are running.
2. Keep the phone unlocked and paired with **ESP32 Backup KB**.
3. Press any of the **9 GPIO buttons** (e.g., **GPIO 19** Full Backup, **GPIO 13** Media Recovery, **GPIO 18** Comms).
4. Monitor live progress on the dashboard (`/`).

### Mode 3 — Manual Termux CLI
```bash
# Download client script
curl -fsSL -H "ngrok-skip-browser-warning: true" "<PUBLIC_URL>/payloads/backup.sh" -o backup.sh

# Interactive category picker
SERVER_URL="<PUBLIC_URL>" BACKUP_TOKEN="<TOKEN>" bash backup.sh --menu

# Run specific categories with 4x parallel uploads
SERVER_URL="<PUBLIC_URL>" BACKUP_TOKEN="<TOKEN>" bash backup.sh --dcim --recovery --parallel 4

# Comma-separated filter
SERVER_URL="<PUBLIC_URL>" BACKUP_TOKEN="<TOKEN>" bash backup.sh --only device_info,contacts,sms,call_logs

# Show all CLI flags
bash backup.sh --help
```

---

## 13. Configuration Reference

### `server/.env` (optional; template in `server/.env.example`)
| Variable | Purpose |
|---|---|
| `PUBLIC_URL` | Permanent HTTPS URL (e.g. Cloudflare Tunnel or VPS domain) |
| `CLOUDFLARE_TUNNEL_URL` | Alternative alias for `PUBLIC_URL` |
| `SECRET_KEY` | Custom Flask session signing secret (auto-generated in `.secret_key` if omitted) |
| `BACKUP_DIR` | Custom backup root directory (default: `Android V5/backups`) |
| `UPLOAD_TOKEN` | Optional legacy fallback token for `POST /upload` |

### `client/backup.sh` Environment Variables
| Variable | Default | Purpose |
|---|---|---|
| `SERVER_URL` | *(required)* | Base URL of PixelVault server |
| `BACKUP_TOKEN` | *(required)* | User's personal `X-Backup-Token` from dashboard |
| `BACKUP_CATEGORY` | `""` (Full) | Comma-separated categories (e.g. `SMS,CONTACTS,RECOVERY`) |
| `PARALLEL_UPLOADS` | `4` | Concurrent upload worker count (overridden by `--parallel N`) |

---

## 14. Audit Logs & Report Files Reference

Every backup, restore, carve, export, and purge writes to **two** places:
- **Per-user (isolated):** `backups/users/<user_id>/reports/`
- **Global mirror (all users):** `backups/reports/`

| File | Contents |
|---|---|
| `sha256_manifest.txt` | `<sha256>  <path>` line per verified artifact (used for integrity & deduplication). |
| `acquisition_report.csv` | Columns: `timestamp, original_name, saved_name, category, size_bytes, orig_size, sha256, client_mtime, orig_path`. |
| `acquisition_report.json` | Structured summary of total files, total MB, known SHA-256 hashes, active categories, and timestamps. |
| `activity.jsonl` | Append-only JSON Lines log of every event (`signup`, `login`, `upload_file`, `upload_json`, `adb_start`, `adb_finish`, `adb_restore_start`, `adb_restore_finish`, `raw_carve`, `export_pdf`, `download_zip`, `rotate_token`, `delete_all`). |
| `transfer.log` | Human-readable server HTTP & event log. |
| `live_status.json` | Latest active backup state for dashboard live progress bar *(per-user only)*. |

---

## 15. Troubleshooting & Known Android Limitations

### Common Fixes
- **`/map` shows `0 photos` or Pillow error:** Always start the server with `cd "Android V5/server" && ./start.sh` so the project `.venv` (with `Pillow`, `reportlab`, and `pyzipper`) is activated.
- **`Unauthorized — valid X-Backup-Token required`:** Copy your personal token from `/` into `esp32_backup_trigger.ino` (re-flash) or pass `BACKUP_TOKEN="..."` in Termux.
- **ADB shows `unauthorized`:** Unlock the phone screen, tap **Allow USB debugging** (or revoke USB debugging authorizations in Developer Options and reconnect).
- **Contacts show phone numbers instead of names:** PixelVault's server automatically resolves matching numbers, labels truly unnamed contacts as `Unknown`, deduplicates entries, and generates a clean `.vcf`.
- **Server code edits not visible in browser:** Restart `server.py` (`Ctrl+C`, then `./start.sh`) and hard-refresh (`Cmd+Shift+R`).
- **ngrok URL expired:** Free ngrok URLs change on every restart. Switch to `server/start_cloudflare.sh` with a named Cloudflare Tunnel for a permanent domain.

### Unrooted Android OS Limitations (By Design)
- **SMS Restore:** Android blocks direct writes to the SMS database by non-default SMS apps; PixelVault pushes `sms_restore.json` to `/sdcard/Download/PixelVault_Restored/` for import via SMS apps.
- **App Private Data:** `/data/data/*` (e.g. Authenticator secrets, browser cookies/passwords, private app DBs) is protected by Android's sandbox and cannot be read without root.
- **Saved Alarms (Individual Times):** Google Clock stores individual alarm entries inside its private DB; unrooted backup captures timezone, clock/alarm system settings, `dumpsys alarm` summary, and alarm audio files.
- **Root-Only Kernel Logs:** `/data/misc/logd` and `/data/tombstones` require root; ADB captures all unrooted system buffers (`logcat -b all`, `dropbox`, `usagestats`, `batterystats`, `activity`, `notification`, `power`, `connectivity`/`wifi`, and `/sdcard` logs).
