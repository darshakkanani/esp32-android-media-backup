# PixelVault — Android Full Backup, Recovery & Forensic Suite

> **Dual-Mode Android Acquisition, Media Recovery & Investigation Platform (Authorized Devices Only)**

A complete **no-root** Android backup, media-recovery, and forensic investigation system supporting **two acquisition modes**:

- **Mode A — Wireless (No ADB / No Cable):** An **ESP32** acts as a Bluetooth HID keyboard, opens **Termux** on your Android phone, and runs [`client/backup.sh`](client/backup.sh) over a **Cloudflare Tunnel** or **ngrok HTTPS** tunnel.
- **Mode B — Wired USB ADB (No ESP32 Required):** Connect your Android phone via USB cable, open **`/adb`** in the web vault, select any of the **22 categories**, and back up directly via [`server/adb_backup.py`](server/adb_backup.py).

Both modes write into the exact same **isolated per-user vault** (`backups/users/<user_id>/`) with **SHA-256 verification**, deduplication, CSV/JSON/PDF audit reports, EXIF/GPS mapping, call/SMS analytics, raw image carving, and AES-256 encrypted ZIP exports.

---

## Table of Contents

1. [Architecture & How It Works](#architecture--how-it-works)
2. [Key Features](#key-features)
3. [Project Structure](#project-structure)
4. [Backup, Recovery & Log Categories (22 Total)](#backup-recovery--log-categories-22-total)
5. [ESP32 GPIO Pinout (9 Groups)](#esp32-gpio-pinout-9-groups)
6. [Step-by-Step Installation & Setup](#step-by-step-installation--setup)
7. [How to Run (ESP32 / ADB / Termux CLI)](#how-to-run)
8. [Web Vault & API Endpoints](#web-vault--api-endpoints)
9. [Troubleshooting](#troubleshooting)

---

## Architecture & How It Works

```text
  MODE A — WIRELESS (No ADB)
  ┌────────────────────────┐   BLE HID    ┌─────────────────────────┐   HTTPS Tunnel
  │ ESP32 (9 GPIO Buttons) │ ───────────▶ │ Android Phone (Termux)  │ ───(Cloudflare / ngrok)───┐
  │ esp32_backup_trigger   │              │ backup.sh (--parallel 4)│                           │
  └────────────────────────┘              └─────────────────────────┘                           ▼
                                                                                     ┌─────────────────────┐
  MODE B — WIRED (No ESP32)                                                          │  Flask Web Vault    │
  ┌────────────────────────┐   USB Cable  ┌─────────────────────────┐                │  server/server.py   │
  │ Android Phone          │ ───────────▶ │ server/adb_backup.py    │ ──────────────▶│  SHA-256 Verified   │
  │ (USB Debugging ON)     │     ADB      │ controlled via /adb UI  │                │  users/<user_id>/   │
  └────────────────────────┘              └─────────────────────────┘                └─────────────────────┘
```

---

## Key Features

- **Dual Acquisition Modes:** Wireless **ESP32 BLE HID + Termux** (no ADB) **AND** wired **USB ADB (`/adb`)** (no ESP32 needed) sharing the exact same vault format.
- **Full Android Activity & Stored Logs (`ACTIVITY_LOGS`, ADB):** Collects complete, untruncated stored logs for investigation — `logcat -b all` (all ring buffers), `dumpsys dropbox --print` (multi-day crashes/ANRs/events), full `usagestats` (plus parsed `app_usage_events.json`), `batterystats`, `activity recents + broadcasts`, `notification`, `power`, `connectivity + wifi`, and `/sdcard` `.log`/`.slog`/bugreport files.
- **Multi-User Authentication & Isolation:** Scrypt/PBKDF2 account auth (`/signup`, `/login`). Every user gets an isolated `backups/users/<user_id>/` vault and a personal `X-Backup-Token` (with one-click rotation).
- **Signed PDF Acquisition Report (`/report/pdf`):** Generates a printable forensic PDF summary with operator ID, device model/OS/build fingerprint, category totals, manifest integrity digest, and file-level SHA-256 hashes.
- **EXIF Metadata & GPS Map (`/map`):** Extracts camera model, resolution, timestamp, and GPS coordinates from backed-up & recovered photos using Pillow IFD parsing (`getexif()` + GPS IFD) and plots pins on an interactive Leaflet/OpenStreetMap view with search & GPS-only filters.
- **SMS & Call Log Analytics (`/analytics`):** Unifies SMS & call logs with resolved contact names, highlights **Top Contacted Numbers**, and filters by number/name/message, type, and minimum call duration.
- **Photo/Video Recovery & Raw Image Carver (`/carve`):** Scans `.trashed-*`, `.Trash*`, `.Recycle`, `.thumbnails`, and WhatsApp `.Statuses`/`.Links`/`.Shared` into `recovery/photos/` & `recovery/videos/`; `/carve` extracts deleted JPEG & PNG signatures from raw `.img`/`.dd`/`.raw` dumps (up to 150 MB).
- **Restore Vault & ADB Wired Restore (`/restore`):** Push backed-up photos, videos, documents, WhatsApp/Telegram media, recovered files, `.vcf` contacts (auto-triggers Android import dialog), APKs (`adb install -r`), call logs, SMS JSON, and alarm settings straight back to your Android phone via USB ADB — plus one-click manual downloads.
- **AES-256 Encrypted ZIP Export:** Password-protect full or category ZIP downloads using `pyzipper` (`WZ_AES`).
- **Live Progress & Parallel Uploads:** Real-time dashboard progress bar (`/api/status`), live color-coded ADB console log (`/api/adb/status`), and 4× concurrent Termux uploads (`--parallel 4`).
- **Permanent Domain Support (Cloudflare Tunnel):** Use `server/start_cloudflare.sh` with `PUBLIC_URL` in `server/.env` so your ESP32 URL never expires.
- **Modern Monochrome SaaS UI:** Light & dark themes, responsive sidebar, KPI cards, and one-click **Delete All Data** purge per account.

---

## Project Structure

```text
Android V5/
├── README.md                            # Complete project documentation
├── PixelVault_Project_Presentation.pptx # 7-slide executive presentation
├── LICENSE
├── .gitignore
├── firmware/
│   └── esp32_backup_trigger/
│       └── esp32_backup_trigger.ino     # ESP32 BLE HID keyboard trigger (9 GPIO groups)
├── client/
│   ├── backup.sh                        # Termux backup & recovery script (parallel uploads)
│   └── apk/
│       └── com.termux_googleplay.2026.10.09.xapk
├── server/
│   ├── README.md                        # Server quick reference
│   ├── server.py                        # Multi-user Flask server, auth & web vault UI
│   ├── adb_backup.py                    # Wired USB ADB backup engine (all 22 categories)
│   ├── adb_restore.py                   # Wired USB ADB restore engine (20 categories)
│   ├── start.sh                         # One-command macOS/Linux launcher (.venv + deps)
│   ├── start_cloudflare.sh              # Permanent Cloudflare Tunnel launcher
│   ├── requirements.txt                 # flask, reportlab, Pillow, pyzipper
│   ├── .env.example                     # Config template (PUBLIC_URL, SECRET_KEY)
│   ├── users.json                       # Auto-generated user accounts & tokens
│   └── ngrok_url.txt                    # Auto-saved active tunnel URL
└── backups/
    ├── reports/
    │   └── transfer.log                 # Server-wide transfer log
    └── users/
        └── <user_id>/                   # Isolated per-user backup vault
            ├── activity_logs/           # logcat, dropbox, usagestats, batterystats, power, network
            ├── alarms_clock/            # Timezone, alarm/clock settings & audio list
            ├── apks/                    # Extracted third-party app .apk files
            ├── apps/                    # Installed packages list (JSON)
            ├── archives/                # .zip, .tar, .gz, .7z, .rar
            ├── audio/                   # Music, Recordings, Audiobooks, Podcasts, Alarms
            ├── call_logs/               # Call history (JSON)
            ├── camera_dcim/             # Camera roll photos (/sdcard/DCIM)
            ├── contacts/                # Cleaned contacts JSON + contacts_<ts>.vcf
            ├── device_info/             # Full hardware, SoC, OS, RAM, storage & battery JSON
            ├── documents/               # PDFs, Office docs, text, markdown, CSV
            ├── downloads/               # /sdcard/Download files
            ├── ebooks/                  # .epub, .mobi, .azw3, .fb2, .djvu, Books PDFs
            ├── other/                   # Fallback category
            ├── pictures/                # /sdcard/Pictures
            ├── recovery/
            │   ├── photos/              # Recovered & carved images
            │   └── videos/              # Recovered videos
            ├── reports/                 # sha256_manifest.txt, acquisition_report.csv, .json, live_status.json
            ├── ringtones/               # /sdcard/Ringtones & /sdcard/Notifications audio
            ├── screenshots/             # Screenshots
            ├── sms/                     # Merged SMS inbox + sent (JSON)
            ├── telegram/                # /sdcard/Telegram media
            ├── videos/                  # /sdcard/Movies & DCIM videos
            ├── wallpapers/              # Wallpapers
            └── whatsapp/                # WhatsApp Images, Video, Audio, Documents
```

---

## Backup, Recovery & Log Categories (22 Total)

| Category | Mode / Flag | Source on Android | Output |
|---|---|---|---|
| `DEVICE_INFO` | ESP32 / ADB / `--device-info` | `getprop`, `/proc/meminfo`, `df`, battery | JSON |
| `APPS` | ESP32 / ADB / `--apps` | `pm list packages -3 -i` | JSON |
| `CONTACTS` | ESP32 / ADB / `--contacts` | `termux-contact-list` / `content://com.android.contacts` | Cleaned JSON + `.vcf` |
| `SMS` | ESP32 / ADB / `--sms` | `termux-sms-list` / `content://sms/` | JSON |
| `CALL_LOGS` | ESP32 / ADB / `--call-logs` | `termux-call-log` / `content://call_log/calls/` | JSON |
| `ALARMS_CLOCK` | ESP32 / ADB / `--alarms-clock` | `settings`, `dumpsys alarm`, `/sdcard/Alarms` | JSON + audio |
| `ACTIVITY_LOGS` | **ADB (`/adb`)** | `logcat -b all`, `dropbox`, `usagestats`, `batterystats`, `activity`, `notification`, `power`, `connectivity`/`wifi`, `/sdcard` logs | `.txt` + JSON + events table |
| `DCIM` | ESP32 / ADB / `--dcim` | `/sdcard/DCIM` | Original files |
| `SCREENSHOTS` | ESP32 / ADB / `--screenshots` | `/sdcard/Pictures/Screenshots`, `DCIM/Screenshots` | Original files |
| `PICTURES` | ESP32 / ADB / `--pictures` | `/sdcard/Pictures` | Original files |
| `WALLPAPERS` | ESP32 / ADB / `--wallpapers` | `/sdcard/Wallpapers`, `Pictures/Wallpapers` | Original files |
| `VIDEOS` | ESP32 / ADB / `--videos` | `/sdcard/Movies`, `DCIM/Camera`, `DCIM/Video` | Original files |
| `AUDIO` | ESP32 / ADB / `--audio` | `Music`, `Recordings`, `Audiobooks`, `Podcasts`, `Alarms`, `Download` | Original files |
| `RINGTONES` | ESP32 / ADB / `--ringtones` | `/sdcard/Ringtones`, `/sdcard/Notifications` | Original files |
| `WHATSAPP` | ESP32 / ADB / `--whatsapp` | `/sdcard/WhatsApp/Media`, `Android/media/com.whatsapp/...` | Original files |
| `TELEGRAM` | ESP32 / ADB / `--telegram` | `/sdcard/Telegram` | Original files |
| `DOWNLOADS` | ESP32 / ADB / `--downloads` | `/sdcard/Download` | Original files |
| `DOCUMENTS` | ESP32 / ADB / `--documents` | `/sdcard/Documents` | Original files |
| `ARCHIVES` | ESP32 / ADB / `--archives` | `/sdcard/Download`, `/sdcard/Documents` | Original files |
| `EBOOKS` | ESP32 / ADB / `--ebooks` | `/sdcard/Books`, `/sdcard/eBooks`, `Download`, `Documents` | Original files |
| `APKS` | ESP32 / ADB / `--apks` | `pm path` (`base.apk` for third-party apps) | `.apk` files |
| `RECOVERY` | ESP32 / ADB / `--recovery` | `.trashed-*`, `.Trash*`, `.thumbnails`, WhatsApp `.Statuses` | `recovery/photos` & `videos` |

---

## ESP32 GPIO Pinout (9 Groups)

Wire each momentary button between its **GPIO pin** and **GND** (internal `INPUT_PULLUP` enabled — no external resistors needed). Safe spare GPIOs left free: `5, 14, 21, 22, 25, 27, 32`.

| GPIO | Button Group | `BACKUP_CATEGORY` |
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

---

## Step-by-Step Installation & Setup

### Prerequisites
- **Computer (macOS / Linux):** Python 3.10+, optional `adb` (`brew install android-platform-tools`), and `cloudflared` or `ngrok` for wireless mode.
- **ESP32 Board (Optional — Wireless Mode):** Any BLE-capable ESP32 + Arduino IDE with **ESP32 BLE Keyboard** (by T-vK).
- **Android Phone:**
  - For **Wireless Mode:** Install **Termux** + **Termux:API** (F-Droid / GitHub / `client/apk/`).
  - For **Wired ADB Mode:** Enable **Settings → Developer options → USB debugging**.

### Step 1 — Start the Server (Always Required)
```bash
cd "Android V5/server"
./start.sh
```
`start.sh` creates `.venv`, installs `flask`, `reportlab`, `Pillow`, and `pyzipper`, and launches `server.py` on port `8019`.

### Step 2 — Optional Tunnel (For Wireless ESP32 / Termux Mode)
- **Cloudflare Tunnel (permanent domain, recommended):**
  ```bash
  cd "Android V5/server"
  cp .env.example .env   # set PUBLIC_URL=https://backup.yourdomain.com
  CLOUDFLARE_TUNNEL_NAME=pixelvault ./start_cloudflare.sh
  ```
- **Or ngrok:**
  ```bash
  ngrok http 8019
  ```

### Step 3 — Create Your Account & Copy Token
1. Open `http://localhost:8019/` (or your public tunnel URL).
2. Click **Create account** (`/signup`), sign in, and copy your personal **Backup Token** (for ESP32/Termux).

### Step 4 — Optional ESP32 Flash (Wireless Mode)
1. Open [`firmware/esp32_backup_trigger/esp32_backup_trigger.ino`](firmware/esp32_backup_trigger/esp32_backup_trigger.ino) in Arduino IDE.
2. Update `WAN_SERVER_URL` and `BACKUP_TOKEN`.
3. Upload to ESP32 and pair with your phone as **ESP32 Backup KB**.

### Step 5 — One-Time Termux Setup (Wireless Mode)
Grant **Files and media (All files)**, **Contacts**, **SMS**, and **Phone** permissions in Android Settings for **Termux** and **Termux:API**, then run:
```bash
pkg update -y
pkg install termux-api curl coreutils tar python -y
termux-setup-storage
```

---

## How to Run

### Option A — Wired USB ADB (No ESP32 Needed)
1. Connect your Android phone to your computer with a USB data cable and tap **Allow USB debugging**.
2. Open **`http://localhost:8019/adb`** in your browser.
3. Click **Scan USB**, select your device, choose categories (including **Android Activity Logs** for all stored logs), and click **Start Backup**.

### Option B — ESP32 Hardware Buttons (Wireless)
Ensure `server.py` + tunnel are running and your phone is paired with **ESP32 Backup KB**, then press any GPIO button (e.g. **GPIO 19** Full, **GPIO 13** Recovery, **GPIO 18** Comms).

### Option C — Manual Termux CLI
```bash
curl -fsSL -H "ngrok-skip-browser-warning: true" "<PUBLIC_URL>/payloads/backup.sh" -o backup.sh

# Interactive menu
SERVER_URL="<PUBLIC_URL>" BACKUP_TOKEN="<TOKEN>" bash backup.sh --menu

# Specific categories + parallel uploads
SERVER_URL="<PUBLIC_URL>" BACKUP_TOKEN="<TOKEN>" bash backup.sh --dcim --recovery --parallel 4
SERVER_URL="<PUBLIC_URL>" BACKUP_TOKEN="<TOKEN>" bash backup.sh --device-info --contacts --sms --call-logs
```

---

## Web Vault & API Endpoints

| Route | Auth | Description |
|---|---|---|
| `/signup`, `/login`, `/logout` | Public | Create account, sign in, sign out |
| `/` | Login | Overview dashboard, KPIs, live backup progress, Termux command, Encrypted ZIP & Delete All |
| `/adb` | Login | **ADB Wired USB Backup** (all 22 categories, presets, live color-coded log console) |
| `/viewer` | Login | **Data Explorer** (media lightbox, video/audio players, JSON tables, `activity_logs`) |
| `/files` | Login | Visual Media & Recovery Gallery |
| `/map` | Login | **EXIF Metadata & GPS Map** (KPI strip, search, GPS-only toggle, Leaflet/OSM pins) |
| `/analytics` | Login | **SMS & Call Log Analytics** (top contacts, direction & duration filters) |
| `/carve` | Login | **Raw Storage / SD Image Carver** (drag-and-drop `.img`/`.dd`/`.raw` → JPEG/PNG) |
| `/restore` | Login | **Restore Vault** (`.vcf` contacts, APKs ZIP, media ZIP & restore guides) |
| `/report`, `/report/pdf` | Login | Web/JSON audit report & printable **signed PDF forensic report** |
| `/download/zip` | Login | Full or `?category=<subdir>` ZIP (add `&password=<pw>` for **AES-256 encryption**) |
| `/api/adb/devices`, `/api/adb/start`, `/api/adb/stop`, `/api/adb/status` | Login | Manage wired ADB backup jobs |
| `/api/adb/restore/start`, `/api/adb/restore/stop`, `/api/adb/restore/status` | Login | Manage wired ADB restore jobs |
| `/api/exif`, `/api/analytics`, `/api/carve`, `/api/preview/<path>` | Login | JSON APIs for EXIF/GPS, comms analytics, carving & previews |
| `/api/status`, `/api/progress` | Login / Token | Live upload progress streaming |
| `/upload`, `/upload/json` | `X-Backup-Token` | SHA-256 verified file upload & JSON payload upload |
| `/account/rotate-token`, `/account/delete-all` | Login (`POST`) | Rotate backup token / permanently wipe user vault |
| `/payloads/<filename>`, `/health` | Public | Serves `backup.sh` to Termux & liveness check |

---

## Troubleshooting

- **`/map` shows `0 photos` or missing Pillow error:** Always start the server via `cd "Android V5/server" && ./start.sh` so the project `.venv` (with `Pillow`, `reportlab`, and `pyzipper`) is used.
- **`Unauthorized — valid X-Backup-Token required`:** Copy your personal `BACKUP_TOKEN` from the dashboard into `esp32_backup_trigger.ino` (and re-flash) or pass it to `backup.sh`.
- **ADB device shows `unauthorized`:** Unlock your phone screen, revoke/re-enable USB Debugging if needed, and tap **Allow USB debugging**.
- **Root-only logs:** On unrooted Android, ADB captures `logcat -b all`, `dumpsys dropbox --print`, `usagestats`, `batterystats`, `activity`, `notification`, `power`, `connectivity`/`wifi`, and `/sdcard` log files. Kernel/system files in `/data/misc/logd` or `/data/tombstones` require root access.
- **Changes not visible in browser:** Restart `server.py` (`Ctrl+C` then `./start.sh`) and hard-refresh (`Cmd+Shift+R`).
