#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# start_cloudflare.sh — Expose PixelVault via a permanent Cloudflare Tunnel
#
# Usage:
#   Named tunnel (permanent custom domain):
#     CLOUDFLARE_TUNNEL_NAME=pixelvault ./start_cloudflare.sh
#
#   Quick tunnel (no domain required, temporary trycloudflare.com URL):
#     ./start_cloudflare.sh
#
# To install cloudflared on macOS:
#   brew install cloudflared
#
# One-time setup for a permanent domain:
#   1. cloudflared tunnel login
#   2. cloudflared tunnel create pixelvault
#   3. cloudflared tunnel route dns pixelvault backup.yourdomain.com
#   4. Set PUBLIC_URL=https://backup.yourdomain.com in server/.env
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail

if ! command -v cloudflared &>/dev/null; then
  echo "[ERROR] cloudflared is not installed."
  echo "  Install on macOS:  brew install cloudflared"
  echo "  Docs:              https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/install-and-setup/"
  exit 1
fi

PORT="${PORT:-8019}"
if [ -n "${CLOUDFLARE_TUNNEL_NAME:-}" ]; then
  echo "[cloudflared] Starting named tunnel '${CLOUDFLARE_TUNNEL_NAME}' → http://127.0.0.1:${PORT}"
  exec cloudflared tunnel run "${CLOUDFLARE_TUNNEL_NAME}"
elif [ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]; then
  echo "[cloudflared] Starting token-authenticated tunnel → http://127.0.0.1:${PORT}"
  exec cloudflared tunnel run --token "${CLOUDFLARE_TUNNEL_TOKEN}"
else
  echo "[cloudflared] Starting quick HTTPS tunnel → http://127.0.0.1:${PORT}"
  echo "[cloudflared] Copy the https://*.trycloudflare.com URL into server/.env as PUBLIC_URL=..."
  exec cloudflared tunnel --url "http://127.0.0.1:${PORT}"
fi
