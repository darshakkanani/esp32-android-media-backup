```bash
#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# start.sh — macOS / Linux launcher for Android Media Backup server
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail
cd "$(dirname "$0")"

# 1. Python check
if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 not found."
    echo "macOS: brew install python"
    echo "Ubuntu: sudo apt install python3 python3-venv python3-pip"
    exit 1
fi

PY=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo "[start.sh] Python $PY detected."

# 2. Create virtual environment
if [ ! -d ".venv" ]; then
    echo "[start.sh] Creating virtual environment..."
    python3 -m venv .venv
fi

# Activate virtual environment
source .venv/bin/activate

# 3. Check pip
echo "[start.sh] Checking pip..."

if ! python -m pip --version &>/dev/null; then
    echo "[start.sh] Installing pip..."
    python -m ensurepip --upgrade
fi

# 4. Install dependencies
echo "[start.sh] Installing / checking dependencies..."

python -m pip install --upgrade pip

if [ -f "requirements.txt" ]; then
    python -m pip install -r requirements.txt
else
    echo "[ERROR] requirements.txt not found!"
    exit 1
fi

# 5. Load environment variables
if [ -f ".env" ]; then
    echo "[start.sh] Loading .env..."
    set -o allexport
    source .env
    set +o allexport
fi

# 6. Token warning
if [ -z "${UPLOAD_TOKEN:-}" ]; then
    echo ""
    echo "[WARNING] UPLOAD_TOKEN is not set."
    echo "Server may accept uploads without authentication."
    echo ""
    echo "Generate token:"
    echo 'python3 -c "import secrets; print(secrets.token_hex(32))"'
    echo ""
    echo "Add it to .env:"
    echo "UPLOAD_TOKEN=your_generated_token"
    echo ""
fi

# 7. Start server
echo "[start.sh] Starting server on port 8019..."
echo "Open in browser: http://localhost:8019/files"
echo ""

exec python server.py
```