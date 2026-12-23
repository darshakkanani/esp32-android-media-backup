# Android Full Backup Vault — ESP32 BLE HID + Termux + Flask

> **Personal Device Backup, Media Recovery & Hardware Trigger Suite (Authorized Devices Only)**

A complete, **no-ADB** Android backup and media-recovery system. An **ESP32** acts as a Bluetooth HID keyboard, launches **Termux** on your Android phone (tested on Google Pixel 7 Pro), and runs [`client/backup.sh`](client/backup.sh) to securely upload photos, videos, recovered/trashed media, WhatsApp/Telegram files, contacts, SMS, call logs, APKs, alarms, and detailed device info over an **ngrok HTTPS tunnel** to a **multi-user Flask web vault** on your computer.

---

## Table of Contents

1. [Summary & How It Works](#summary--how-it-works)
2. [Key Features](#key-features)
3. [Project Structure](#project-structure)
4. [Backup & Recovery Categories](#backup--recovery-categories)
5. [ESP32 GPIO Pinout (9 Groups)](#esp32-gpio-pinout-9-groups)
6. [Step-by-Step Installation & Setup](#step-by-step-installation--setup)
7. [How to Run](#how-to-run)
8. [Web Vault & Endpoints](#web-vault--endpoints)
9. [Troubleshooting](#troubleshooting)

---

## Summary & How It Works

```
┌─────────────────────────┐     Bluetooth HID      ┌──────────────────────────┐
│  ESP32 (9 Push Buttons) │ ─────────────────────▶ │  Android Phone (Termux)  │
│  esp32_backup_trigger   │  opens Termux & types  │  runs client/backup.sh   │
└─────────────────────────┘  bootstrap + token     └────────────┬─────────────┘
                                                                │ HTTPS (curl + SHA-256)
                                                                ▼
┌─────────────────────────┐     HTTPS Tunnel       ┌──────────────────────────┐
│  Web Vault (Browser)    │ ◀───────────────────── │  ngrok  ──▶  server.py   │
│  /login  /  /viewer     │   per-user isolation   │  backups/users/<user_id> │
└─────────────────────────┘                        └──────────────────────────┘
```

1. **Press a button on the ESP32** (or run `backup.sh` directly in Termux).
2. **ESP32** unlocks/wakes Termux via Bluetooth HID and types a short bootstrap command with your `SERVER_URL`, `BACKUP_TOKEN`, and `BACKUP_CATEGORY`.
3. **Termux (`backup.sh`)** scans the selected categories, computes **SHA-256** hashes, cleans/merges JSON payloads (contacts, SMS, call logs, device info, alarms), and uploads everything to your Flask server over ngrok.
4. **Flask server (`server.py`)** verifies `X-Backup-Token`, checks SHA-256 integrity, skips duplicates, saves files into your isolated `backups/users/<user_id>/` directory, and lets you browse, preview, or ZIP-download everything from the browser.

---

## Key Features

- **No ADB or Root Required:** Runs over HTTPS from Termux + Termux:API.
- **Multi-User Authentication & Isolation:** Sign up / sign in (`/signup`, `/login`). Each user gets an isolated `backups/users/<user_id>/` vault and a personal `X-Backup-Token` (with one-click token rotation).
- **Unified Web Backup & Recovery Explorer (`/viewer`):**
  - Grouped sidebar for **Media**, **Recovery**, **Personal Data**, and **Files & Audio**.
  - Inline image lightbox, HTML5 video & audio players, live filename/record search, and an interactive **JSON table viewer** for contacts, SMS, call logs, device info, alarms, and apps.
- **Media Gallery (`/files`) & One-Click ZIP (`/download/zip`):** Download your entire vault or any individual category as a ZIP archive.
- **One-Click Delete All Data:** Permanently wipe all backed-up files, recovered media, and reports for your account from the dashboard.
- **Signed PDF Acquisition Report (`/report/pdf`):** Generates a printable forensic PDF summary with device info, operator account, total files, category breakdown, and SHA-256 chain-of-custody hashes.
- **EXIF Metadata & GPS Map (`/map`):** Extracts camera model, timestamp, and GPS coordinates from backed-up/recovered photos and plots them on an interactive map.
- **SMS & Call Log Analytics (`/analytics`):** Search and filter calls/SMS by number, direction, and duration, with top-contacted number shortcuts.
- **Raw Image Carver (`/carve`) & Recovery Metadata:** Logs original file `mtime`, `orig_size`, and `orig_path`; supports uploading raw `.img`/`.dd`/`.raw` dumps to carve deleted JPEG & PNG files into `recovery/photos/`.
- **Live Upload Progress (`/api/status`):** `backup.sh` streams active phase, current file, and Uploaded/Skipped/Failed counts directly to the dashboard.
- **Parallel Uploads (`--parallel N`):** Uploads up to 4 files concurrently by default for faster media backups.
- **Permanent Domain Support (Cloudflare Tunnel):** Use `server/start_cloudflare.sh` with a named tunnel and `PUBLIC_URL` in `server/.env` so your ESP32 URL never expires.
- **AES-256 Encrypted ZIP & Restore Flow (`/restore`):** Password-protect exported ZIPs (`?password=...` or dashboard modal) and restore contacts (`.vcf`) or APKs with one-click downloads.
- **SHA-256 Verification & Deduplication:** Every uploaded file is verified against its SHA-256 hash; already-backed-up files are automatically skipped.
- **Photo & Video Recovery (`--recovery`):** Scans Android Scoped Storage trash (`.trashed-*`), `.Trash*`/`.Recycle` folders, `.thumbnails` caches, and WhatsApp `.Statuses`/`.Links`/`.Shared`, sorting recovered files into `recovery/photos/` and `recovery/videos/`.
- **Smart Contact Cleanup & VCF Export:** Resolves phone-number-only display names, deduplicates entries, and saves both cleaned JSON and a ready-to-import `.vcf` file.
- **9 Hardware Trigger Groups + CLI Menu:** Trigger full backups or specific data groups with physical ESP32 buttons, or pick any combination via `backup.sh --menu` or CLI flags.

---

## Project Structure

```text
Android V5/
├── README.md                          # Project documentation
├── LICENSE
├── .gitignore
├── firmware/
│   └── esp32_backup_trigger/
│       └── esp32_backup_trigger.ino   # ESP32 BLE HID keyboard firmware (9 GPIO groups)
├── client/
│   ├── backup.sh                      # Termux backup & recovery script
│   └── apk/
│       └── com.termux_googleplay.2026.10.09.xapk
├── server/
│   ├── README.md                      # Server quick reference
│   ├── server.py                      # Multi-user Flask receiver, auth, dashboard & /viewer
│   ├── start.sh                       # One-command macOS/Linux launcher (.venv + deps)
│   ├── requirements.txt               # Python dependencies (Flask, Werkzeug)
│   ├── users.json                     # Auto-generated user accounts & tokens
│   └── ngrok_url.txt                  # Auto-saved active ngrok URL
└── backups/
    ├── reports/
    │   └── transfer.log               # Server-wide transfer log
    └── users/
        └── <user_id>/                 # Isolated per-user backup vault
            ├── alarms_clock/          # Timezone, alarm/clock settings & audio list
            ├── apks/                  # Extracted third-party app .apk files
            ├── apps/                  # Installed packages list (JSON)
            ├── archives/              # .zip, .tar, .gz, .7z, .rar
            ├── audio/                 # Music, Recordings, Audiobooks, Podcasts, Alarms
            ├── call_logs/             # Call history (JSON)
            ├── camera_dcim/           # Camera roll photos (/sdcard/DCIM)
            ├── contacts/              # Cleaned contacts JSON + contacts_<ts>.vcf
            ├── device_info/           # Full hardware, SoC, OS, RAM, storage & battery JSON
            ├── documents/             # PDFs, Office docs, text, markdown, CSV
            ├── downloads/             # /sdcard/Download files
            ├── ebooks/                # .epub, .mobi, .azw3, .fb2, .djvu, Books PDFs
            ├── other/                 # Fallback category
            ├── pictures/              # /sdcard/Pictures
            ├── recovery/
            │   ├── photos/            # Recovered images
            │   └── videos/            # Recovered videos
            ├── reports/               # sha256_manifest.txt, acquisition_report.csv, .json
            ├── ringtones/             # /sdcard/Ringtones & /sdcard/Notifications audio
            ├── screenshots/           # Screenshots
            ├── sms/                   # Merged SMS inbox + sent (JSON)
            ├── telegram/              # /sdcard/Telegram media
            ├── videos/                # /sdcard/Movies & DCIM videos
            ├── wallpapers/            # Wallpapers
            └── whatsapp/              # WhatsApp Images, Video, Audio, Documents
```

---

## Backup & Recovery Categories

| Category | CLI Flag | Source on Android | Output Format |
|---|---|---|---|
| `DEVICE_INFO` | `--device-info` | `getprop`, `/proc/meminfo`, `df`, `termux-battery-status` | JSON |
| `APPS` | `--apps` | `pm list packages -3 -i` | JSON |
| `CONTACTS` | `--contacts` | `termux-contact-list` | JSON + `.vcf` |
| `SMS` | `--sms` | `termux-sms-list` (inbox + sent) | JSON |
| `CALL_LOGS` | `--call-logs` | `termux-call-log` | JSON |
| `ALARMS_CLOCK` | `--alarms-clock` | `settings`, `dumpsys alarm`, `/sdcard/Alarms` | JSON + audio |
| `DCIM` | `--dcim` | `/sdcard/DCIM` | Original files |
| `SCREENSHOTS` | `--screenshots` | `/sdcard/Pictures/Screenshots`, `DCIM/Screenshots` | Original files |
| `PICTURES` | `--pictures` | `/sdcard/Pictures` | Original files |
| `WALLPAPERS` | `--wallpapers` | `/sdcard/Wallpapers`, `Pictures/Wallpapers` | Original files |
| `VIDEOS` | `--videos` | `/sdcard/Movies`, `DCIM/Camera`, `DCIM/Video` | Original files |
| `AUDIO` | `--audio` | `Music`, `Recordings`, `Audiobooks`, `Podcasts`, `Alarms`, `Download` | Original files |
| `RINGTONES` | `--ringtones` | `/sdcard/Ringtones`, `/sdcard/Notifications` | Original files |
| `WHATSAPP` | `--whatsapp` | `/sdcard/WhatsApp/Media`, `Android/media/com.whatsapp/...` | Original files |
| `TELEGRAM` | `--telegram` | `/sdcard/Telegram` | Original files |
| `DOWNLOADS` | `--downloads` | `/sdcard/Download` | Original files |
| `DOCUMENTS` | `--documents` | `/sdcard/Documents` | Original files |
| `ARCHIVES` | `--archives` | `/sdcard/Download`, `/sdcard/Documents` | Original files |
| `EBOOKS` | `--ebooks` | `/sdcard/Books`, `/sdcard/eBooks`, `Download`, `Documents` | Original files |
| `APKS` | `--apks` | `pm path` (`base.apk` for third-party apps) | `.apk` files |
| `RECOVERY` | `--recovery` | `.trashed-*`, `.Trash*`, `.thumbnails`, WhatsApp `.Statuses` | `recovery/photos` & `videos` |

Group shortcuts: `--full` (all categories), `--media` (all media, files, APKs & recovery), `--data` (device info, apps, contacts, SMS, call logs, alarms).

---

## ESP32 GPIO Pinout (9 Groups)

Wire each momentary push button between its **GPIO pin** and **GND** (internal `INPUT_PULLUP` is enabled—no external resistors needed). Safe spare GPIOs left free: `5, 14, 21, 22, 25, 27, 32`.

| GPIO | Button Group | `BACKUP_CATEGORY` |
|---|---|---|
| **19** | **Universal (Full Backup)** | `""` (all categories) |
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
- **Computer (macOS / Linux):** Python 3.10+ and an [ngrok](https://ngrok.com/) account (`ngrok config add-authtoken <TOKEN>`).
- **ESP32 Board:** Any ESP32 supporting BLE (e.g. ESP32-WROOM-32) + Arduino IDE.
- **Android Phone:** **Termux** + **Termux:API** (install from F-Droid / GitHub, or use `client/apk/`).

---

### Step 1 — Start ngrok & the Flask Server (Computer)

1. Open **Terminal 1** and start the ngrok tunnel on port `8019`:
   ```bash
   ngrok http 8019
   ```
   Copy the generated `https://xxxx.ngrok-free.app` URL.

2. Open **Terminal 2** and launch the server:
   ```bash
   cd "Android V5/server"
   ./start.sh
   ```
   `start.sh` automatically creates `.venv`, installs Flask/dependencies from `requirements.txt`, detects the active ngrok URL, and starts `server.py` on port `8019`.

---

### Step 2 — Create Your Web Vault Account & Copy Token

1. Open your ngrok URL (or `http://localhost:8019/`) in a browser.
2. Click **Create an account** (`/signup`), enter a username and password (min 6 characters).
3. On the dashboard, copy:
   - Your personal **Backup Token** (`BACKUP_TOKEN`)
   - Or the one-line **Termux Quick-Backup Command** shown on the dashboard.

---

### Step 3 — Configure & Flash the ESP32

1. Open [`firmware/esp32_backup_trigger/esp32_backup_trigger.ino`](firmware/esp32_backup_trigger/esp32_backup_trigger.ino) in **Arduino IDE**.
2. Install the **ESP32 BLE Keyboard** library (by **T-vK**) via Library Manager.
3. Update these two lines near the top of the sketch:
   ```cpp
   #define WAN_SERVER_URL "https://xxxx.ngrok-free.app"
   #define BACKUP_TOKEN   "your_personal_backup_token_here"
   ```
4. Select your ESP32 board and port, then click **Upload**.
5. On your Android phone, open **Settings → Connected devices → Pair new device** and pair with **ESP32 Backup KB**.

---

### Step 4 — One-Time Android / Termux Setup

1. Install **Termux** and **Termux:API** on your phone.
2. Grant permissions in **Android Settings → Apps → Termux** (and **Termux:API**) → **Permissions**:
   - **Files and media / Storage** (Allow management of all files)
   - **Contacts**
   - **SMS**
   - **Phone / Call logs**
3. Open **Termux** and run:
   ```bash
   pkg update -y
   pkg install termux-api curl coreutils tar python -y
   termux-setup-storage
   ```
   Tap **Allow** when Android prompts for storage access.

---

## How to Run

### Option A — Hardware Trigger (ESP32 Buttons)
1. Ensure `ngrok http 8019` and `./start.sh` are running on your Mac.
2. Make sure the phone is unlocked and paired with **ESP32 Backup KB**.
3. Press any of the **9 GPIO buttons** (e.g. **GPIO 19** for Full Backup, **GPIO 13** for Media Recovery, **GPIO 18** for Contacts/SMS/Calls).
4. The ESP32 opens Termux, exports your `SERVER_URL` and `BACKUP_TOKEN`, downloads `backup.sh`, and runs the selected backup automatically.

### Option B — Manual / CLI Mode in Termux
Paste the **Termux Quick-Backup Command** from your dashboard, or run `backup.sh` with flags:

```bash
# 1. Download the script once
curl -fsSL -H "ngrok-skip-browser-warning: true" "<NGROK_URL>/payloads/backup.sh" -o backup.sh

# 2. Interactive menu
SERVER_URL="<NGROK_URL>" BACKUP_TOKEN="<YOUR_TOKEN>" bash backup.sh --menu

# 3. Specific categories
SERVER_URL="<NGROK_URL>" BACKUP_TOKEN="<YOUR_TOKEN>" bash backup.sh --recovery
SERVER_URL="<NGROK_URL>" BACKUP_TOKEN="<YOUR_TOKEN>" bash backup.sh --sms --contacts --call-logs
SERVER_URL="<NGROK_URL>" BACKUP_TOKEN="<YOUR_TOKEN>" bash backup.sh --device-info --alarms-clock

# 4. Comma-separated filter
SERVER_URL="<NGROK_URL>" BACKUP_TOKEN="<YOUR_TOKEN>" bash backup.sh --only whatsapp,dcim,audio

# 5. Show all options
bash backup.sh --help
```

---

## Web Vault & Endpoints

| Route | Auth | Description |
|---|---|---|
| `/signup`, `/login`, `/logout` | Public | Create account, sign in, sign out |
| `/` | Login | Dashboard: stats, Termux command, category cards, token rotation, **Delete All Data** |
| `/viewer` | Login | Unified **Backup & Recovery Explorer** (media, recovery, JSON tables, search) |
| `/files` | Login | Visual Media & Recovery Gallery |
| `/report` | Login | JSON / HTML acquisition report (`totals`, per-category counts & sizes) |
| `/report/pdf` | Login | Printable/signed PDF forensic summary with SHA-256 manifest |
| `/map` | Login | Interactive EXIF metadata & GPS photo map |
| `/analytics` | Login | SMS & Call Log analytics, search, and top-contacted numbers |
| `/carve` | Login | Upload raw `.img`/`.dd`/`.raw` dumps to carve deleted JPEG/PNG photos |
| `/restore` | Login | Guided restore for contacts (`.vcf`) and backed-up APKs |
| `/api/status`, `/api/progress` | Login / Token | Live upload progress streaming to dashboard |
| `/download/zip` | Login | Download all backups (optional `?category=<subdir>` and `?password=<pw>` for AES-256) |
| `/account/rotate-token` | Login (`POST`) | Generate a new `X-Backup-Token` (invalidates the old one) |
| `/account/delete-all` | Login (`POST`) | Permanently delete all backed-up data for the signed-in user |
| `/upload`, `/upload/json` | `X-Backup-Token` | Multipart file upload (SHA-256 verified) & JSON payload upload |
| `/payloads/<filename>` | Public | Serves `backup.sh` to Termux |
| `/health` | Public | Liveness check (`{"status":"ok"}`) |

---

## Troubleshooting

- **`Unauthorized — valid X-Backup-Token required`:** Copy your `BACKUP_TOKEN` from the dashboard into `esp32_backup_trigger.ino` (and re-flash) or pass `BACKUP_TOKEN="..."` in Termux.
- **ngrok URL changed:** Every free ngrok restart generates a new URL. Update `WAN_SERVER_URL` in `esp32_backup_trigger.ino` and re-upload, or use the updated command shown on the dashboard.
- **Contacts/SMS/Call logs return empty:** Confirm **Termux:API** app is installed and **Contacts / SMS / Phone** permissions are granted in Android Settings for both **Termux** and **Termux:API**.
- **Server changes not showing in browser:** Restart `server.py` (`Ctrl+C` then `./start.sh`) and refresh the page.
