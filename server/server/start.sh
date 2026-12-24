#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# start.sh — macOS launcher for the Android Full Backup server
#
# Usage:  cd server && ./start.sh
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail
cd "$(dirname "$0")"

# ── Python check ──────────────────────────────────────────────────────────────
if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 not found."
    echo "  macOS: brew install python"
    exit 1
fi
PY=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo "[start.sh] Python $PY"

# ── Virtual environment ───────────────────────────────────────────────────────
if [ ! -d ".venv" ]; then
    echo "[start.sh] Creating virtual environment..."
    python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate

# ── Dependencies ──────────────────────────────────────────────────────────────
echo "[start.sh] Installing dependencies..."
pip install -q --upgrade pip
pip install -q -r requirements.txt

# ── Load .env if present ──────────────────────────────────────────────────────
if [ -f ".env" ]; then
    echo "[start.sh] Loading .env..."
    set -o allexport
    # shellcheck disable=SC1091
    source .env
    set +o allexport
fi

# ── Token warning ─────────────────────────────────────────────────────────────
if [ -z "${UPLOAD_TOKEN:-}" ]; then
    echo ""
    echo "[WARNING] UPLOAD_TOKEN is not set — uploads will be unauthenticated."
    echo "  Generate:  python3 -c \"import secrets; print(secrets.token_hex(32))\""
    echo "  Then add to server/.env:  UPLOAD_TOKEN=<your_token>"
    echo ""
fi

# ── Public URL / Tunnel check ─────────────────────────────────────────────────
if [ -n "${PUBLIC_URL:-${CLOUDFLARE_TUNNEL_URL:-}}" ]; then
    echo "[start.sh] Permanent public URL configured: ${PUBLIC_URL:-$CLOUDFLARE_TUNNEL_URL}"
elif ! curl -s http://127.0.0.1:4040/api/tunnels &>/dev/null; then
    echo ""
    echo "[INFO] No ngrok detected on port 4040 and no PUBLIC_URL set."
    echo "  Cloudflare (recommended):  ./start_cloudflare.sh"
    echo "  ngrok:                     ngrok http 8019"
    echo ""
fi

echo "[start.sh] Starting server on port 8019..."
echo "  Dashboard   : http://localhost:8019/"
echo "  Explorer    : http://localhost:8019/viewer"
echo "  EXIF Map    : http://localhost:8019/map"
echo "  Analytics   : http://localhost:8019/analytics"
echo "  Carver      : http://localhost:8019/carve"
echo "  Restore     : http://localhost:8019/restore"
echo "  PDF Report  : http://localhost:8019/report/pdf"
echo ""

exec python3 server.py
