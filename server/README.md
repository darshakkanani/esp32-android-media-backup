# Android Full Backup — ESP32 + Termux + ngrok

**No ADB required.** Press a button on the ESP32 → Termux backs up everything → files land on your Mac → download via browser.

---

## What gets backed up

| Group (ESP32 GPIO) | Categories | Source / Method | Format |
|---|---|---|---|
| **Universal (GPIO 19)** | Full Backup | All categories below | JSON + files |
| **Photos & Images (GPIO 16)** | `DCIM`, `PICTURES`, `SCREENSHOTS`, `WALLPAPERS` | `/sdcard/DCIM`, `Pictures`, `Screenshots`, `Wallpapers` | original files |
| **Video & Audio (GPIO 17)** | `VIDEOS`, `AUDIO`, `RINGTONES` | `/sdcard/Movies`, `DCIM`, `Music`, `Recordings`, `Audiobooks`, `Ringtones`, `Notifications` | original files |
| **Messaging Media (GPIO 23)** | `WHATSAPP`, `TELEGRAM` | `/sdcard/WhatsApp/Media`, `/sdcard/Telegram` | original files |
| **Files & E-Books (GPIO 26)** | `DOWNLOADS`, `DOCUMENTS`, `ARCHIVES`, `EBOOKS` | `/sdcard/Download`, `Documents`, `Books` | original files |
| **Comms Data (GPIO 18)** | `CONTACTS`, `SMS`, `CALL_LOGS` | `termux-contact-list`, `termux-sms-list`, `termux-call-log` | JSON + VCF |
| **Device & Alarms (GPIO 4)** | `DEVICE_INFO`, `ALARMS_CLOCK` | `getprop`, `df`, `termux-battery-status`, `settings list` | JSON |
| **Apps & APKs (GPIO 33)** | `APPS`, `APKS` | `pm list packages -3`, `pm path` | JSON + `.apk` |
| **Media Recovery (GPIO 13)** | `RECOVERY` | `.trashed-*`, `.Trash*`, `.thumbnails`, `.Statuses` | original files |

**Files SHA-256 verified** at upload — server rejects any corrupted transfer.  
**Duplicates skipped** — running backup again only transfers new files.

---

## Project structure

```
Android V5/
├── README.md
├── LICENSE
├── .gitignore
├── firmware/
│   └── esp32_backup_trigger/
│       └── esp32_backup_trigger.ino  ← Flash to ESP32 (BLE HID trigger)
├── client/
│   ├── backup.sh                     ← Runs in Termux (--menu, --only, or individual flags)
│   └── apk/                          ← Termux APK/XAPK installers
├── server/
│   ├── server.py                     ← Multi-user Flask receiver + auth + /viewer (port 8019)
│   ├── requirements.txt              ← flask
│   ├── start.sh                      ← One-command launcher
│   ├── users.json                    ← Auto-created user accounts & personal backup tokens
│   └── .env                          ← Optional legacy UPLOAD_TOKEN / SECRET_KEY
└── backups/
    ├── reports/
    │   └── transfer.log
    └── users/
        └── <user_id>/                ← Isolated per-user backups (created on demand)
            ├── alarms_clock/
            ├── apks/
            ├── apps/
            ├── archives/
            ├── audio/
            ├── call_logs/
            ├── camera_dcim/
            ├── contacts/
            ├── device_info/
            ├── documents/
            ├── downloads/
            ├── ebooks/
            ├── other/
            ├── pictures/
            ├── recovery/
            │   ├── photos/
            │   └── videos/
            ├── reports/              ← sha256_manifest.txt, acquisition_report.csv, .json
            ├── ringtones/
            ├── screenshots/
            ├── sms/
            ├── telegram/
            ├── videos/
            ├── wallpapers/
            └── whatsapp/
```

---

## Quick start

### Step 1 — Mac: Install ngrok

```bash
brew install ngrok/ngrok/ngrok
# or download from https://ngrok.com/download
```

### Step 2 — Mac: Start the server & create your account

```bash
cd server
./start.sh
# Opens venv, installs flask, starts server on port 8019
```

Open `http://localhost:8019/signup` (or your ngrok URL) to create an account and copy your personal `BACKUP_TOKEN`.

### Step 3 — Mac: Start ngrok tunnel (new terminal tab)

```bash
ngrok http 8019
```

Copy the `https://xxxx.ngrok-free.app` URL.

### Step 4 — ESP32: Update the URL & Token and flash

Open `firmware/esp32_backup_trigger/esp32_backup_trigger.ino` in Arduino IDE.  
Set your ngrok URL and personal account token:

```cpp
#define WAN_SERVER_URL "https://xxxx.ngrok-free.app"
#define BACKUP_TOKEN   "your_personal_token_from_dashboard"
```

Flash to ESP32 (Board: ESP32 Dev Module, 115200 baud).  
Library needed: **ESP32 BLE Keyboard** by T-vK (search in Library Manager).

### Step 6 — Phone: One-time Termux setup

Install Termux from [F-Droid](https://f-droid.org/packages/com.termux/) (not Play Store).

```bash
# In Termux:
pkg update -y
pkg install termux-api curl coreutils tar python -y
termux-setup-storage    # tap "Allow" when prompted
```

Grant permissions (Android Settings → Apps → Termux → Permissions):
- ✅ Contacts
- ✅ Phone (for call logs)
- ✅ SMS
- ✅ Files and media / Storage

---

## Using the ESP32 buttons

| GPIO | Press | What runs |
|---|---|---|
| **19** | Short | **Full backup** — all 14 categories |
| **18** | Short | **Media only** — photos, videos, WhatsApp, Downloads |
| **5** | Short | **Data only** — contacts, SMS, call logs |
| **19** | Long ≥2s | Opens the **dashboard** in Chrome |

Wiring: button between GPIO pin and GND. No resistor needed (INPUT_PULLUP).

---

## How the backup flow works

```
Press ESP32 button
  ↓
ESP32 (BLE keyboard) types 6 lines into Termux:
  bash << 'BKEOF'
  export SERVER_URL="https://xxxx.ngrok-free.app"
  export BACKUP_TOKEN="..."
  export BACKUP_CATEGORY=""
  curl -fsSL ... /payloads/backup.sh | bash
  BKEOF
  ↓
Termux downloads backup.sh from the Mac server
  ↓
backup.sh runs on the phone:
  Phase 1  → getprop + pm list    → POST /upload/json  → device_info/
  Phase 2  → termux-contact-list  → POST /upload/json  → contacts/
                                   POST /upload        → contacts/ (VCF file)
  Phase 3-11 → find + curl        → POST /upload       → media/ files/
  Phase 12 → pm path + cp APK    → POST /upload        → apps/apks/
  Phase 13 → termux-sms-list     → POST /upload/json  → sms/
  Phase 14 → termux-call-log     → POST /upload/json  → call_logs/
  ↓
Mac server verifies SHA-256, deduplicates, saves files
```

---

## Dashboard & Downloads

After backup, open your browser:

| URL | What you see |
|---|---|
| `http://localhost:8019/` | Dashboard — all categories with file counts and sizes |
| `http://localhost:8019/files` | Photo/video gallery with thumbnails |
| `http://localhost:8019/report` | JSON report — counts, sizes, timestamps |
| `http://localhost:8019/download/zip` | **Download everything as one ZIP** |
| `http://localhost:8019/download/zip?category=contacts` | Download just contacts |
| `http://localhost:8019/download/zip?category=media/DCIM` | Download just camera photos |
| `http://localhost:8019/download/<subdir>/<filename>` | Download a specific file |

The dashboard also has a **⬇ Download ALL (ZIP)** button and per-category ZIP links.

---

## Running manually without ESP32

You can also trigger the backup manually from Termux at any time:

```bash
# In Termux on Android:
export SERVER_URL="https://xxxx.ngrok-free.app"
export BACKUP_TOKEN="your_token_here"   # optional
curl -fsSL -H "ngrok-skip-browser-warning: true" \
  "${SERVER_URL}/payloads/backup.sh" | bash
```

Or for specific categories:

```bash
export BACKUP_CATEGORY="MEDIA"   # media only
export BACKUP_CATEGORY="DATA"    # contacts + SMS + calls only
export BACKUP_CATEGORY=""        # full backup
```

---

## SHA-256 verification (on Mac)

```bash
cd server/Android_Full_Backup
while IFS='  ' read -r hash relpath; do
  actual=$(shasum -a 256 "$relpath" 2>/dev/null | awk '{print $1}')
  [ "$actual" = "$hash" ] && echo "OK  $relpath" || echo "FAIL $relpath"
done < reports/sha256_manifest.txt
```

---

## API reference

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | No | Server liveness probe |
| `GET` | `/` | No | Full dashboard |
| `GET` | `/files` | No | Media gallery |
| `GET` | `/report` | No | JSON acquisition report |
| `GET` | `/download/zip` | No | Download all as ZIP |
| `GET` | `/download/zip?category=X` | No | Download category as ZIP |
| `GET` | `/download/<path>` | No | Download a single file |
| `POST` | `/upload` | Token | Upload a file (multipart) |
| `POST` | `/upload/json` | Token | Upload JSON data (contacts/SMS/etc) |
| `GET` | `/payloads/<file>` | No | Serve scripts to Termux |

**POST `/upload` fields:** `file`, `sha256`, `category`, `mtime`  
**POST `/upload/json` body:** `{"category": "...", "data": [...]}`

---

## Troubleshooting

| Problem | Fix |
|---|---|
| ESP32 opens wrong app | Increase `APP_OPEN_MS` in `.ino` from 3000 to 4500 |
| Termux doesn't respond | Termux must be in foreground when pairing BLE |
| `Server not reachable` | Make sure `ngrok http 8019` is running AND `server.py` is running |
| URL changed | Re-flash ESP32 with new `WAN_SERVER_URL` after each ngrok restart |
| `termux-contact-list` returns empty | Grant Contacts permission in Android Settings → Apps → Termux |
| SMS/call log empty | Grant Phone + SMS permissions in Android Settings → Apps → Termux |
| Photos not found | Run `termux-setup-storage` and tap Allow, then reopen Termux |
| Large files fail | 500 MB per file limit. For videos: edit `MAX_FILE_MB = 500` in `server.py` |
| BLE not connecting | Unpair ESP32 from phone, restart ESP32, pair again |
| `pkg install` fails | Run `pkg update -y` first |

---

## Security notes

- Auth token uses `hmac.compare_digest` — immune to timing attacks.
- Filenames sanitised before saving — no path traversal possible.
- Downloads verified with `Path.resolve().relative_to(BACKUP_DIR)`.
- Server only accepts files with whitelisted extensions.
- `termux-setup-storage` only grants access to `/sdcard` — not app private storage.
- Private app data (`/data/data/`) is **never accessible** without root and is not attempted.
