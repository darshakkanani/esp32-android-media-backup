# Android Full Backup — ESP32 BLE HID + Termux + Flask

> **Personal Device Backup & Hardware Trigger Project (Authorized Devices Only)**

An **ESP32 acts as a Bluetooth HID keyboard**, opens **Termux** on your Android phone (e.g., Google Pixel 7 Pro), and runs [`client/backup.sh`](client/backup.sh) to upload media, files, contacts, SMS, call logs, apps, and device settings over an **ngrok HTTPS tunnel** to a **Flask server** on your Mac — with **no ADB required**.

---

## Project Structure

```
Android/
├── README.md
├── LICENSE
├── .gitignore
├── firmware/
│   └── esp32_backup_trigger/
│       └── esp32_backup_trigger.ino   # ESP32 BLE HID keyboard trigger (10 GPIO groups)
├── client/
│   ├── backup.sh                      # Termux backup script (--menu, --only, per-type flags)
│   └── apk/
│       └── com.termux_googleplay.2026.10.09.xapk
├── server/
│   ├── README.md
│   ├── server.py                      # Flask receiver + dashboard + gallery (port 8019)
│   ├── start.sh                       # One-command macOS/Linux launcher
│   ├── requirements.txt
│   └── ngrok_url.txt
└── backups/                           # All received backups (one clean folder per type)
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
    ├── offline_maps/
    ├── other/
    ├── pictures/
    ├── recovery/                      # photos/, videos/ (recovered .trashed-*, .thumbnails, .Statuses)
    ├── reports/                       # transfer.log, sha256_manifest.txt, acquisition_report.csv
    ├── ringtones/
    ├── screenshots/
    ├── sd_card/
    ├── sms/
    ├── telegram/
    ├── videos/
    ├── wallpapers/
    └── whatsapp/
```

---

## ESP32 GPIO Pinout (10 Groups)

Wire each momentary button between its GPIO pin and `GND` (internal `INPUT_PULLUP`, no external resistors needed). Safe spare GPIOs left free: `14, 21, 22, 25, 27, 32`.

| GPIO | Group | Categories Backed Up |
|---|---|---|
| **19** | **Universal (Full)** | All categories |
| **16** | Photos & Images | `DCIM,SCREENSHOTS,PICTURES,WALLPAPERS` |
| **17** | Video & Audio | `VIDEOS,AUDIO,RINGTONES` |
| **23** | Messaging Media | `WHATSAPP,TELEGRAM` |
| **26** | Files & E-Books | `DOWNLOADS,DOCUMENTS,ARCHIVES,EBOOKS` |
| **18** | Comms Data | `CONTACTS,SMS,CALL_LOGS` |
| **4** | Device & Alarms | `DEVICE_INFO,ALARMS_CLOCK` |
| **33** | Apps & APKs | `APPS,APKS` |
| **5** | Storage & Maps | `SD_CARD,OFFLINE_MAPS` |
| **13** | Media Recovery | `RECOVERY` |

---

## Quick Start

### 1. Start the Server & ngrok (Mac)

Terminal 1 — start ngrok:
```bash
ngrok http 8019
```

Terminal 2 — start the Flask server:
```bash
cd server
./start.sh
```

Dashboard & gallery:
- Dashboard: `http://localhost:8019/`
- Gallery: `http://localhost:8019/files`
- Report: `http://localhost:8019/report`
- Download ZIP: `http://localhost:8019/download/zip`

*(Optional)* Set an upload token in `server/.env`:
```ini
UPLOAD_TOKEN=your_secret_token_here
```

### 2. Flash the ESP32

1. Open [`firmware/esp32_backup_trigger/esp32_backup_trigger.ino`](firmware/esp32_backup_trigger/esp32_backup_trigger.ino) in Arduino IDE.
2. Install the **ESP32 BLE Keyboard** library (by T-vK).
3. Update `WAN_SERVER_URL` with your `https://xxxx.ngrok-free.app` URL (and `BACKUP_TOKEN` if set).
4. Upload to your ESP32 and pair it with your Android phone via Bluetooth (**ESP32 Backup KB**).

### 3. One-Time Termux Setup (Android)

Install **Termux** + **Termux:API** (from F-Droid / GitHub, or `client/apk/`), grant Android permissions (Contacts, Phone, SMS, Files/Storage) under **Settings → Apps → Termux → Permissions**, and run:

```bash
pkg update -y
pkg install termux-api curl coreutils tar python -y
termux-setup-storage
```

---

## Manual / Per-Category Usage in Termux

You can also run [`client/backup.sh`](client/backup.sh) directly in Termux with `--menu`, `--only`, or individual flags:

```bash
# Download the script
curl -fsSL -H "ngrok-skip-browser-warning: true" "<NGROK_URL>/payloads/backup.sh" -o backup.sh

# Interactive picker
SERVER_URL="<NGROK_URL>" bash backup.sh --menu

# Run specific categories
SERVER_URL="<NGROK_URL>" bash backup.sh --sms --contacts --call-logs
SERVER_URL="<NGROK_URL>" bash backup.sh --alarms-clock --audio
SERVER_URL="<NGROK_URL>" BACKUP_CATEGORY="WHATSAPP,DCIM" bash backup.sh

# List all options
bash backup.sh --help
```
