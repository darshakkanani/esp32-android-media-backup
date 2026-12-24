# Hosting PixelVault on GoDaddy (`afforise.com`)

This package is pre-configured to host PixelVault at **`https://afforise.com`**.

> **Important Note on ADB Mode:**
> - **Wireless Mode (ESP32 + Termux + Web Vault)** works 100% online at **`https://afforise.com`**.
> - **Wired USB ADB Mode (`/adb` & `/restore`)** requires a physical USB cable plugged into the machine running `server.py`. On a remote GoDaddy server there is no USB phone attached—for wired ADB backups/restores, run `./start.sh` locally on your Mac.

---

## Option 1 — GoDaddy VPS (Recommended — Full Upload Speed & 500 MB Files)

### 1. Point Your GoDaddy Domain DNS
In **GoDaddy → Domain Portfolio → `afforise.com` → DNS**:
| Type | Name | Value | TTL |
|---|---|---|---|
| `A` | `@` | `<YOUR_VPS_PUBLIC_IP>` | 600 |
| `A` | `www` | `<YOUR_VPS_PUBLIC_IP>` | 600 |

### 2. Upload Project & Install Dependencies on VPS
```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip nginx certbot python3-certbot-nginx

sudo mkdir -p /var/www/pixelvault
# Upload or git clone this project into /var/www/pixelvault

cd /var/www/pixelvault/server
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Configure Environment Variables (`server/.env`)
```bash
cp /var/www/pixelvault/server/.env.example /var/www/pixelvault/server/.env
nano /var/www/pixelvault/server/.env
```
Set:
```ini
PUBLIC_URL=https://afforise.com
SESSION_COOKIE_SECURE=1
PORT=8019
SECRET_KEY=<generate with: python3 -c "import secrets; print(secrets.token_hex(32))">
```

Set ownership so the service user can write backups, logs, and `users.json`:
```bash
sudo chown -R www-data:www-data /var/www/pixelvault
```

### 4. Start PixelVault via `systemd`
```bash
sudo cp /var/www/pixelvault/deploy/pixelvault.service /etc/systemd/system/pixelvault.service
sudo systemctl daemon-reload
sudo systemctl enable --now pixelvault
sudo systemctl status pixelvault
```

> Why `--workers 1 --threads 8`? PixelVault keeps lightweight in-process locks/state (`users.json` + job status). Using 1 worker with 8 threads handles concurrent phone uploads safely without multi-process lock conflicts.

### 5. Enable Nginx Reverse Proxy & Free HTTPS (SSL)
```bash
sudo cp /var/www/pixelvault/deploy/nginx_afforise.conf /etc/nginx/sites-available/afforise.com
sudo ln -s /etc/nginx/sites-available/afforise.com /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx

sudo certbot --nginx -d afforise.com -d www.afforise.com
```

### 6. Verify Live Deployment
- Health check: `https://afforise.com/health` → `{"status":"ok","max_file_mb":500}`
- Open `https://afforise.com/signup` → create your account → copy your personal `BACKUP_TOKEN`.

---

## Option 2 — GoDaddy Shared Hosting (cPanel "Setup Python App")

1. Upload the project folder (`client/`, `server/`, `backups/`) to `/home/<cpanel_user>/pixelvault/`.
2. Open **cPanel → Setup Python App → Create Application**:
   - **Python version:** `3.10+`
   - **Application root:** `pixelvault/server`
   - **Application URL:** `afforise.com`
   - **Application startup file:** `passenger_wsgi.py`
   - **Application Entry point:** `application`
3. In the cPanel Python App screen, add environment variables:
   - `PUBLIC_URL` = `https://afforise.com`
   - `SESSION_COOKIE_SECURE` = `1`
   - `SECRET_KEY` = *(random 64-char hex string)*
4. Run `pip install -r requirements.txt` using the virtualenv command shown by cPanel, then click **Restart**.
5. Make sure AutoSSL / HTTPS is enabled for `afforise.com` in **cPanel → SSL/TLS Status**.

---

## 7. ESP32 Firmware Update (Already Set)
[`firmware/esp32_backup_trigger/esp32_backup_trigger.ino`](../firmware/esp32_backup_trigger/esp32_backup_trigger.ino) is now updated to:
```cpp
#define WAN_SERVER_URL "https://afforise.com"
```
After creating your account on `https://afforise.com`, paste your personal `BACKUP_TOKEN` into `esp32_backup_trigger.ino` and upload it to the ESP32. You will **never** need to change the URL again.
