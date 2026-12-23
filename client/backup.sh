#!/data/data/com.termux/files/usr/bin/bash
# ─────────────────────────────────────────────────────────────────────────────
# backup.sh  —  Complete Android → macOS backup via Termux + ngrok
#
# No ADB required. Runs entirely on the phone inside Termux.
# The ESP32 BLE keyboard types a small bootstrap into Termux that downloads
# and runs this script automatically.
#
# WHAT GETS BACKED UP
#   Phase 1  Device info      getprop + df + pm list    → JSON
#   Phase 2  Contacts         termux-contact-list        → JSON  + VCF
#   Phase 3  Photos / DCIM    /sdcard/DCIM               → files
#   Phase 4  Screenshots      /sdcard/Pictures/Screenshots → files
#   Phase 5  All Pictures     /sdcard/Pictures           → files
#   Phase 6  Videos           /sdcard/Movies + DCIM      → files
#   Phase 7  WhatsApp media   /sdcard/WhatsApp/Media     → files
#   Phase 8  Telegram media   /sdcard/Telegram           → files
#   Phase 9  Downloads        /sdcard/Download           → files
#   Phase 10 Documents        /sdcard/Documents          → files
#   Phase 11 Audio / Music    /sdcard/Music etc          → files
#   Phase 12 APK packages     pm path + base.apk pull    → files
#   Phase 13 SMS              termux-sms-list            → JSON
#   Phase 14 Call logs        termux-call-log            → JSON
#
# ONE-TIME PHONE SETUP (do this once in Termux before first backup):
#   pkg update -y
#   pkg install termux-api curl coreutils tar python -y
#   termux-setup-storage              # tap Allow when Android prompts
#
# PERMISSIONS (grant once via Android Settings → Apps → Termux → Permissions):
#   Contacts, Phone, SMS, Files/Storage
#
# MODES (via BACKUP_CATEGORY env var, CLI flags, or --menu):
#   "" / FULL / ALL → full backup (all 14 phases)
#   MEDIA           → phases 1,3-12 (device info + apps + all media/files)
#   DATA            → phases 1,2,13,14 (device info + apps + contacts, SMS, calls)
#   Or any comma-separated / individual option(s):
#     DEVICE_INFO, APPS, CONTACTS, DCIM (CAMERA/PHOTOS), SCREENSHOTS,
#     PICTURES, VIDEOS (MOVIES), WHATSAPP, TELEGRAM, DOWNLOADS,
#     DOCUMENTS, AUDIO (MUSIC), APKS, SMS, CALL_LOGS (CALLS), ALARMS_CLOCK
# ─────────────────────────────────────────────────────────────────────────────

set -uo pipefail

# ── Config injected by ESP32 bootstrap (or set manually) ─────────────────────
SERVER="${SERVER_URL:-__SERVER_URL__}"
TOKEN="${BACKUP_TOKEN:-}"
CATEGORY="${BACKUP_CATEGORY:-}"        # ""=full, or comma-separated categories
PARALLEL="${PARALLEL_UPLOADS:-4}"      # concurrent file uploads (1-8)

# ── Usage & interactive menu ──────────────────────────────────────────────────
show_help() {
  cat <<'HELP'
Usage: backup.sh [OPTIONS] [CATEGORIES...]

Options:
  --menu, -m         Interactive menu to pick data types to back up
  --list, -l         List all available backup categories
  --only <cats>      Comma-separated categories (e.g. --only sms,contacts)
  --parallel <N>     Concurrent file uploads (default: 4)
  --help, -h         Show this help message

Group shortcuts:
  --full / --all     All 14 phases (default if no category is set)
  --media            All media & files (DCIM, Screenshots, Pictures, Videos,
                     WhatsApp, Telegram, Downloads, Documents, Audio, APKs)
  --data             Personal data (Device Info, Apps, Contacts, SMS, Call Logs)

Individual data type options:
  --device-info      Device hardware/OS/battery info
  --apps             Installed apps list (JSON)
  --contacts         Contacts (JSON + VCF)
  --dcim             Camera photos (/sdcard/DCIM)
  --screenshots      Screenshots
  --pictures         Pictures (/sdcard/Pictures)
  --videos           Videos (/sdcard/Movies, DCIM)
  --whatsapp         WhatsApp media
  --telegram         Telegram media
  --downloads        Downloads
  --documents        Documents
  --audio            Audio / Music / Podcasts
  --apks             Installed app APKs
  --sms              SMS messages (inbox + sent)
  --call-logs        Call logs
  --alarms-clock     Alarm & clock configurations
  --wallpapers       Wallpapers
  --ringtones        Ringtones & notification sounds
  --archives         Archive files (.zip, .tar, .7z, .rar)
  --ebooks           E-books (.epub, .mobi, .azw3, .pdf in Books)
  --recovery         Recover deleted/trashed/cached photos & videos

Examples:
  BACKUP_CATEGORY="SMS,CALL_LOGS" bash backup.sh
  bash backup.sh --sms --contacts
  bash backup.sh --menu
HELP
}

run_menu() {
  echo ""
  echo "Select data types to back up (space or comma separated, e.g. 1 13 14):"
  echo "   0) FULL        - Everything (all categories)"
  echo "   1) DEVICE_INFO - Device hardware & OS info"
  echo "   2) APPS        - Installed apps list (JSON)"
  echo "   3) CONTACTS    - Contacts (JSON + VCF)"
  echo "   4) DCIM        - Camera photos"
  echo "   5) SCREENSHOTS - Screenshots"
  echo "   6) PICTURES    - Pictures"
  echo "   7) VIDEOS      - Videos / Movies"
  echo "   8) WHATSAPP    - WhatsApp media"
  echo "   9) TELEGRAM    - Telegram media"
  echo "  10) DOWNLOADS   - Downloads"
  echo "  11) DOCUMENTS   - Documents"
  echo "  12) AUDIO       - Audio / Music"
  echo "  13) APKS        - Installed app APKs"
  echo "  14) SMS         - SMS messages"
  echo "  15) CALL_LOGS       - Call logs"
  echo "  16) ALARMS_CLOCK    - Alarm & clock configurations"
  echo "  17) WALLPAPERS      - Wallpapers"
  echo "  18) RINGTONES       - Ringtones & notification sounds"
  echo "  19) ARCHIVES        - Archive files (.zip, .tar, .7z, .rar)"
  echo "  20) EBOOKS          - E-books (.epub, .mobi, .azw3)"
  echo "  21) RECOVERY        - Photo & video recovery (.trashed, .thumbnails, .Statuses)"
  echo "  22) MEDIA           - Group: all media & files"
  echo "  23) DATA            - Group: personal data & system info"
  echo ""
  printf "Choice [0]: "
  local choice
  read -r choice
  choice="${choice:-0}"
  local picked=()
  for tok in ${choice//,/ }; do
    case "$tok" in
      0)  CATEGORY=""; return ;;
      1)  picked+=("DEVICE_INFO") ;;
      2)  picked+=("APPS") ;;
      3)  picked+=("CONTACTS") ;;
      4)  picked+=("DCIM") ;;
      5)  picked+=("SCREENSHOTS") ;;
      6)  picked+=("PICTURES") ;;
      7)  picked+=("VIDEOS") ;;
      8)  picked+=("WHATSAPP") ;;
      9)  picked+=("TELEGRAM") ;;
      10) picked+=("DOWNLOADS") ;;
      11) picked+=("DOCUMENTS") ;;
      12) picked+=("AUDIO") ;;
      13) picked+=("APKS") ;;
      14) picked+=("SMS") ;;
      15) picked+=("CALL_LOGS") ;;
      16) picked+=("ALARMS_CLOCK") ;;
      17) picked+=("WALLPAPERS") ;;
      18) picked+=("RINGTONES") ;;
      19) picked+=("ARCHIVES") ;;
      20) picked+=("EBOOKS") ;;
      21) picked+=("RECOVERY") ;;
      22) picked+=("MEDIA") ;;
      23) picked+=("DATA") ;;
      *)  echo "Unknown option: $tok" >&2; exit 1 ;;
    esac
  done
  local IFS=","
  CATEGORY="${picked[*]}"
}

# Parse CLI arguments if provided
if [ $# -gt 0 ]; then
  CLI_CATS=()
  while [ $# -gt 0 ]; do
    case "$1" in
      -h|--help) show_help; exit 0 ;;
      -l|--list) show_help; exit 0 ;;
      -m|--menu) run_menu; shift ;;
      --only)
        [ $# -lt 2 ] && { echo "--only requires a value" >&2; exit 1; }
        CLI_CATS+=("$2"); shift 2 ;;
      --parallel)
        [ $# -lt 2 ] && { echo "--parallel requires a number" >&2; exit 1; }
        PARALLEL="$2"; shift 2 ;;
      --*)
        CLI_CATS+=("${1#--}"); shift ;;
      *)
        CLI_CATS+=("$1"); shift ;;
    esac
  done
  if [ ${#CLI_CATS[@]} -gt 0 ]; then
    IFS="," CATEGORY="${CLI_CATS[*]}"
  fi
fi

# Normalize CATEGORY: uppercase, hyphens to underscores
CATEGORY=$(echo "$CATEGORY" | tr '[:lower:]-' '[:upper:]_')

# ── Colour output ─────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

log()   { echo -e "${CYAN}[$(date '+%H:%M:%S')]${NC} $*"; }
ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()   { echo -e "${RED}[ERR]${NC} $*"; }

# ── Counters ──────────────────────────────────────────────────────────────────
TOTAL_OK=0; TOTAL_FAIL=0; TOTAL_SKIP=0; TOTAL_RECORDS=0

CURRENT_PHASE=""
# ── Endpoints ─────────────────────────────────────────────────────────────────
UPLOAD_URL="${SERVER}/upload"
JSON_URL="${SERVER}/upload/json"
PROGRESS_URL="${SERVER}/api/progress"

report_progress() {
  local st="${1:-running}" cur="${2:-}"
  [ -z "$TOKEN" ] && return 0
  local esc_phase esc_file
  esc_phase=$(printf '%s' "$CURRENT_PHASE" | sed 's/\\/\\\\/g; s/"/\\"/g')
  esc_file=$(printf '%s' "$cur" | sed 's/\\/\\\\/g; s/"/\\"/g')
  curl -s -L -X POST \
    -H "Content-Type: application/json" \
    -H "ngrok-skip-browser-warning: true" \
    -H "X-Backup-Token: $TOKEN" \
    -d "{\"status\":\"$st\",\"phase\":\"$esc_phase\",\"current_file\":\"$esc_file\",\"uploaded\":$TOTAL_OK,\"skipped\":$TOTAL_SKIP,\"failed\":$TOTAL_FAIL}" \
    --connect-timeout 3 --max-time 4 \
    "$PROGRESS_URL" >/dev/null 2>&1 || true
}

title() { CURRENT_PHASE="$*"; echo -e "\n${BOLD}${CYAN}══════ $* ══════${NC}"; report_progress "running" ""; }

# ── Category gate: returns 0=run, 1=skip ─────────────────────────────────────
# Usage:  should_run SMS DATA
# Returns 0 if CATEGORY is empty/FULL/ALL, or if any token in CATEGORY matches
# any of the keys passed to should_run.
should_run() {
  [ -z "$CATEGORY" ] && return 0
  local req item
  for item in ${CATEGORY//,/ }; do
    [ -z "$item" ] && continue
    case "$item" in
      FULL|ALL) return 0 ;;
    esac
    for req in "$@"; do
      [ "$item" = "$req" ] && return 0
    done
  done
  return 1
}

# ── Upload a single file (multipart + SHA-256 + original metadata) ────────────
upload_file() {
  local f="$1" cat="$2" stat_file="${3:-}"
  [ ! -f "$f" ] && return
  local sha mtime orig_size base resp
  base=$(basename "$f")
  sha=$(sha256sum "$f" 2>/dev/null | awk '{print $1}')
  [ -z "$sha" ] && {
    err "sha256sum failed: $f"
    if [ -n "$stat_file" ]; then echo "FAIL" >> "$stat_file"; else TOTAL_FAIL=$((TOTAL_FAIL+1)); fi
    return
  }
  mtime=$(stat -c '%Y' "$f" 2>/dev/null || echo "")
  orig_size=$(stat -c '%s' "$f" 2>/dev/null || wc -c < "$f" 2>/dev/null | tr -d ' ' || echo "")
  resp=$(curl -s -L \
    -H "ngrok-skip-browser-warning: true" \
    ${TOKEN:+-H "X-Backup-Token: $TOKEN"} \
    -F "file=@${f};filename=${base}" \
    -F "sha256=$sha" \
    -F "category=$cat" \
    -F "mtime=$mtime" \
    -F "orig_size=$orig_size" \
    -F "orig_path=$f" \
    --connect-timeout 15 \
    --max-time 600 \
    "$UPLOAD_URL" 2>&1)
  if echo "$resp" | grep -q '"ok": *true'; then
    if echo "$resp" | grep -q '"duplicate": *true'; then
      if [ -n "$stat_file" ]; then echo "SKIP" >> "$stat_file"; else TOTAL_SKIP=$((TOTAL_SKIP+1)); fi
    else
      if [ -n "$stat_file" ]; then echo "OK" >> "$stat_file"; else TOTAL_OK=$((TOTAL_OK+1)); fi
      ok "${base} [${cat}]"
    fi
  else
    if [ -n "$stat_file" ]; then echo "FAIL" >> "$stat_file"; else TOTAL_FAIL=$((TOTAL_FAIL+1)); fi
    err "FAIL ${base}: $resp"
  fi
}

# ── Upload all matching files in a directory recursively (parallel) ───────────
# Args: <dir> <category> [ext1 ext2 ...]  (exts like "*.jpg")
upload_dir() {
  local dir="$1" cat="$2"
  shift 2
  [ ! -d "$dir" ] && { warn "Skip (not found): $dir"; return; }
  local exts=("$@")
  local find_args=()
  if [ ${#exts[@]} -gt 0 ]; then
    find_args+=("(")
    local i=0
    for ext in "${exts[@]}"; do
      [ $i -gt 0 ] && find_args+=("-o")
      find_args+=("-iname" "$ext")
      i=$((i+1))
    done
    find_args+=(")")
  fi
  log "Scanning $dir → [$cat] (parallel=${PARALLEL}) …"
  local list_file stat_file n
  list_file=$(mktemp) || return
  stat_file=$(mktemp) || { rm -f "$list_file"; return; }
  find "$dir" -maxdepth 20 -type f "${find_args[@]}" -print0 2>/dev/null > "$list_file"
  n=$(tr -cd '\0' < "$list_file" | wc -c | tr -d ' ')
  if [ "$n" -gt 0 ]; then
    report_progress "running" "$dir ($n files)"
    local workers="${PARALLEL:-4}"
    case "$workers" in
      ''|*[!0-9]*|0) workers=1 ;;
    esac
    if [ "$workers" -le 1 ]; then
      while IFS= read -r -d '' f; do
        upload_file "$f" "$cat" "$stat_file"
      done < "$list_file"
    else
      local active=0
      while IFS= read -r -d '' f; do
        upload_file "$f" "$cat" "$stat_file" &
        active=$((active+1))
        if [ "$active" -ge "$workers" ]; then
          wait -n 2>/dev/null || wait
          active=$((active-1))
        fi
      done < "$list_file"
      wait
    fi
    local ok_c skip_c fail_c
    ok_c=$(grep -c '^OK$' "$stat_file" 2>/dev/null || true)
    skip_c=$(grep -c '^SKIP$' "$stat_file" 2>/dev/null || true)
    fail_c=$(grep -c '^FAIL$' "$stat_file" 2>/dev/null || true)
    TOTAL_OK=$((TOTAL_OK + ${ok_c:-0}))
    TOTAL_SKIP=$((TOTAL_SKIP + ${skip_c:-0}))
    TOTAL_FAIL=$((TOTAL_FAIL + ${fail_c:-0}))
    report_progress "running" "Done: $dir"
  fi
  rm -f "$list_file" "$stat_file"
  log "  → $n files found in $dir"
}

# ── Upload a JSON blob ────────────────────────────────────────────────────────
# Args: <category> <json_array_or_object_string>
upload_json() {
  local cat="$1" data="$2"
  [ -z "$data" ] || [ "$data" = "null" ] || [ "$data" = "[]" ] && {
    warn "$cat: nothing to upload (empty)"; return; }
  local tmpfile resp
  tmpfile=$(mktemp) || { err "$cat JSON upload failed: mktemp failed"; TOTAL_FAIL=$((TOTAL_FAIL+1)); return; }
  printf '{"category":"%s","data":%s}' "$cat" "$data" > "$tmpfile"
  resp=$(curl -s -L \
    -H "Content-Type: application/json" \
    -H "ngrok-skip-browser-warning: true" \
    ${TOKEN:+-H "X-Backup-Token: $TOKEN"} \
    --data-binary "@$tmpfile" \
    --connect-timeout 15 \
    --max-time 120 \
    "$JSON_URL" 2>&1)
  rm -f "$tmpfile"
  if echo "$resp" | grep -q '"ok": *true'; then
    local cnt
    cnt=$(echo "$resp" | grep -o '"count": *[0-9]*' | grep -o '[0-9]*')
    TOTAL_OK=$((TOTAL_OK+1))
    TOTAL_RECORDS=$((TOTAL_RECORDS + ${cnt:-0}))
    ok "$cat → ${cnt:-?} records"
  else
    TOTAL_FAIL=$((TOTAL_FAIL+1))
    err "$cat JSON upload failed: $resp"
  fi
}

# ── Upload a raw file by path (for VCF, TAR, etc.) ───────────────────────────
upload_raw() {
  local f="$1" cat="$2"
  [ ! -f "$f" ] && return
  upload_file "$f" "$cat"
}

# =============================================================================
# PHASE 0 — Preflight
# =============================================================================
title "Preflight"
log "Server   : $SERVER"
log "Token    : ${TOKEN:+SET}${TOKEN:-NOT SET}"
log "Mode     : ${CATEGORY:-FULL (all categories)}"
log "Termux   : $(uname -n 2>/dev/null) / $(uname -m 2>/dev/null)"

HEALTH=$(curl -s -L -H "ngrok-skip-browser-warning: true" \
  --connect-timeout 10 --max-time 15 "${SERVER}/health" 2>&1)
if ! echo "$HEALTH" | grep -q '"status":"ok"'; then
  err "Server not reachable at $SERVER"
  err "→ Make sure the Mac server is running and ngrok is active."
  err "Response: $HEALTH"
  exit 1
fi
ok "Server reachable."

if [ -z "$TOKEN" ]; then
  err "BACKUP_TOKEN is not set!"
  err "→ Sign in to ${SERVER}/login, copy your personal Backup Token,"
  err "  and set BACKUP_TOKEN=\"<your_token>\" in esp32_backup_trigger.ino or Termux."
  exit 1
fi

# =============================================================================
# PHASE 1 — Device info & Installed Apps
# =============================================================================
if should_run DEVICE_INFO MEDIA DATA; then
  title "Device Info"
  log "Collecting full device hardware, OS, memory, storage & battery info…"

  _gp() { getprop "$1" 2>/dev/null | tr -d '\r\n"'; }
  _je() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\r\n'; }

  MFR=$(_gp ro.product.manufacturer)
  BRD=$(_gp ro.product.brand)
  MDL=$(_gp ro.product.model)
  DEV=$(_gp ro.product.device)
  HRD=$(_gp ro.hardware)
  BOARD=$(_gp ro.product.board)
  SOC_MFR=$(_gp ro.soc.manufacturer)
  SOC_MDL=$(_gp ro.soc.model)
  CPU_ABI=$(_gp ro.product.cpu.abi)
  CPU_LIST=$(_gp ro.product.cpu.abilist)
  CPU_CORES=$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo "")
  CPU_ARCH=$(uname -m 2>/dev/null || echo "")

  AOS=$(_gp ro.build.version.release)
  API=$(_gp ro.build.version.sdk)
  SCH=$(_gp ro.build.version.security_patch)
  BLD_ID=$(_gp ro.build.display.id)
  BLD_TYPE=$(_gp ro.build.type)
  FPR=$(_gp ro.build.fingerprint)
  BOOTLDR=$(_gp ro.bootloader)
  BASEBAND=$(_gp gsm.version.baseband)
  KRN=$(uname -r 2>/dev/null || echo "")
  UPTIME_SEC=$(awk '{printf "%d", $1}' /proc/uptime 2>/dev/null || echo "")
  TZ=$(_gp persist.sys.timezone)
  LOCALE=$(_gp persist.sys.locale)
  [ -z "$LOCALE" ] && LOCALE=$(_gp ro.product.locale)
  DPI=$(_gp ro.sf.lcd_density)

  SIM_OP=$(_gp gsm.sim.operator.alpha)
  NET_OP=$(_gp gsm.operator.alpha)
  NET_TYPE=$(_gp gsm.network.type)

  RAM_TOTAL=$(awk '/MemTotal/{printf "%.2f GB", $2/1048576}' /proc/meminfo 2>/dev/null || echo "")
  RAM_AVAIL=$(awk '/MemAvailable/{printf "%.2f GB", $2/1048576}' /proc/meminfo 2>/dev/null || echo "")
  SD_DF=$(df -h /sdcard 2>/dev/null | tail -1 | tr -s ' ')
  SD_TOTAL=$(echo "$SD_DF" | awk '{print $2}')
  SD_USED=$(echo "$SD_DF" | awk '{print $3}')
  SD_FREE=$(echo "$SD_DF" | awk '{print $4}')
  SD_PCT=$(echo "$SD_DF" | awk '{print $5}')

  BAT_JSON="null"
  if command -v termux-battery-status &>/dev/null; then
    _bat_raw=$(termux-battery-status 2>/dev/null | tr '\n' ' ')
    if echo "$_bat_raw" | grep -q '{'; then
      BAT_JSON="$_bat_raw"
    fi
  fi
  if [ "$BAT_JSON" = "null" ]; then
    _bat_dump=$(dumpsys battery 2>/dev/null | grep -E 'level|status|temperature|health' | head -6 | tr '\n' ';' || true)
    [ -n "$_bat_dump" ] && BAT_JSON=$(printf '"%s"' "$(_je "$_bat_dump")")
  fi

  NOW=$(date -Iseconds 2>/dev/null || date)

  DEVICE_INFO=$(printf '[{"manufacturer":"%s","brand":"%s","model":"%s","device":"%s","hardware":"%s","board":"%s","soc_manufacturer":"%s","soc_model":"%s","cpu_abi":"%s","cpu_abilist":"%s","cpu_cores":"%s","cpu_arch":"%s","android_version":"%s","api_level":"%s","security_patch":"%s","build_id":"%s","build_type":"%s","fingerprint":"%s","bootloader":"%s","baseband":"%s","kernel":"%s","uptime_seconds":"%s","timezone":"%s","locale":"%s","screen_density_dpi":"%s","ram_total":"%s","ram_available":"%s","storage_total":"%s","storage_used":"%s","storage_free":"%s","storage_used_pct":"%s","sim_operator":"%s","network_operator":"%s","network_type":"%s","battery":%s,"backup_time":"%s"}]' \
    "$(_je "$MFR")" "$(_je "$BRD")" "$(_je "$MDL")" "$(_je "$DEV")" \
    "$(_je "$HRD")" "$(_je "$BOARD")" "$(_je "$SOC_MFR")" "$(_je "$SOC_MDL")" \
    "$(_je "$CPU_ABI")" "$(_je "$CPU_LIST")" "$(_je "$CPU_CORES")" "$(_je "$CPU_ARCH")" \
    "$(_je "$AOS")" "$(_je "$API")" "$(_je "$SCH")" "$(_je "$BLD_ID")" \
    "$(_je "$BLD_TYPE")" "$(_je "$FPR")" "$(_je "$BOOTLDR")" "$(_je "$BASEBAND")" \
    "$(_je "$KRN")" "$(_je "$UPTIME_SEC")" "$(_je "$TZ")" "$(_je "$LOCALE")" "$(_je "$DPI")" \
    "$(_je "$RAM_TOTAL")" "$(_je "$RAM_AVAIL")" \
    "$(_je "$SD_TOTAL")" "$(_je "$SD_USED")" "$(_je "$SD_FREE")" "$(_je "$SD_PCT")" \
    "$(_je "$SIM_OP")" "$(_je "$NET_OP")" "$(_je "$NET_TYPE")" \
    "$BAT_JSON" "$(_je "$NOW")")
  upload_json "device_info" "$DEVICE_INFO"
fi

if should_run APPS MEDIA DATA; then
  title "Installed Apps"
  log "Collecting installed packages list…"
  PKG_JSON=$(pm list packages -3 -i 2>/dev/null \
    | sed 's/^package://' \
    | awk '{
        split($0,a," ");
        pkg=a[1]; inst="";
        for(i=2;i<=length(a);i++){
          if(a[i] ~ /^installer=/){ gsub("installer=","",a[i]); inst=a[i] }
        }
        printf "{\"package\":\"%s\",\"installer\":\"%s\"},", pkg, inst
      }' \
    | sed 's/,$//' \
    | sed 's/^/[/' | sed 's/$/]/')
  [ -z "$PKG_JSON" ] || [ "$PKG_JSON" = "[]" ] && PKG_JSON='[{"note":"pm list returned empty"}]'
  upload_json "apps" "$PKG_JSON"
fi

# =============================================================================
# PHASE 2 — Contacts  (CONTACTS / DATA / FULL)
# =============================================================================
if should_run CONTACTS DATA; then
  title "Contacts"
  if command -v termux-contact-list &>/dev/null; then
    log "Fetching contacts via termux-contact-list…"
    CONTACTS_JSON=$(termux-contact-list 2>/dev/null)
    if [ -n "$CONTACTS_JSON" ] && [ "$CONTACTS_JSON" != "null" ] && [ "$CONTACTS_JSON" != "[]" ]; then
      VCF_FILE="/data/data/com.termux/files/home/contacts_backup.vcf"
      if command -v python3 &>/dev/null; then
        CONTACTS_TMP=$(mktemp)
        CLEAN_TMP=$(mktemp)
        printf '%s' "$CONTACTS_JSON" > "$CONTACTS_TMP"
        if python3 -c "
import sys, json, re

with open(sys.argv[1]) as f:
    contacts = json.load(f)

def norm_num(s):
    digits = re.sub(r'\D', '', s or '')
    return digits[-10:] if len(digits) >= 10 else digits

def is_phone_like(s):
    return bool(re.match(r'^\+?[\d\s\-().]{5,}$', (s or '').strip()))

# First pass: collect real names per normalized number
real_names = {}
for c in contacts:
    name = (c.get('name') or '').strip()
    num  = (c.get('number') or '').strip()
    key  = norm_num(num)
    if key and name and not is_phone_like(name):
        real_names.setdefault(key, name)

# Second pass: resolve missing/phone-like names & deduplicate by (name, norm_num)
seen = set()
cleaned = []
for c in contacts:
    name = (c.get('name') or '').strip()
    num  = (c.get('number') or '').strip()
    key  = norm_num(num)
    if not name or is_phone_like(name):
        name = real_names.get(key, 'Unknown')
    dedup_key = (name.lower(), key or num)
    if dedup_key in seen:
        continue
    seen.add(dedup_key)
    cleaned.append({'name': name, 'number': num})

# Sort named contacts first, Unknown at the end
cleaned.sort(key=lambda x: (x['name'] == 'Unknown', x['name'].lower()))

with open(sys.argv[2], 'w') as f:
    json.dump(cleaned, f, ensure_ascii=False)

lines = []
for c in cleaned:
    name = c['name']
    number = c['number']
    lines.append('BEGIN:VCARD')
    lines.append('VERSION:3.0')
    lines.append(f'FN:{name}')
    parts = name.split(' ', 1)
    family = parts[-1] if len(parts) > 1 else ''
    given  = parts[0] if parts else ''
    lines.append(f'N:{family};{given};;;')
    if number:
        lines.append(f'TEL;TYPE=CELL:{number}')
    lines.append('END:VCARD')
    lines.append('')
with open(sys.argv[3], 'w') as f:
    f.write('\r\n'.join(lines))
" "$CONTACTS_TMP" "$CLEAN_TMP" "$VCF_FILE" 2>/dev/null; then
          CONTACTS_JSON=$(cat "$CLEAN_TMP")
        else
          warn "python3 contact cleanup failed — uploading raw contacts JSON."
        fi
        rm -f "$CONTACTS_TMP" "$CLEAN_TMP"
      else
        warn "python3 not installed — skipping contact cleanup & VCF. Run: pkg install python"
      fi

      upload_json "contacts" "$CONTACTS_JSON"

      if [ -s "$VCF_FILE" ]; then
        log "Uploading contacts VCF…"
        upload_raw "$VCF_FILE" "contacts"
      fi
      rm -f "$VCF_FILE"
    else
      warn "termux-contact-list returned empty."
      warn "  Grant Contacts permission: Android Settings → Apps → Termux → Permissions"
    fi
  else
    warn "termux-api not installed. Run: pkg install termux-api"
  fi
fi

# =============================================================================
# PHASES 3-11 — All file-based media + documents
# =============================================================================
IMG=("*.jpg" "*.jpeg" "*.png" "*.webp" "*.heic" "*.heif" "*.gif" "*.bmp" "*.dng" "*.raw" "*.cr2" "*.nef")
VID=("*.mp4" "*.mov" "*.avi" "*.mkv" "*.3gp" "*.m4v" "*.webm" "*.ts" "*.flv" "*.wmv")
AUD=("*.mp3" "*.m4a" "*.wav" "*.flac" "*.aac" "*.ogg" "*.opus" "*.wma" "*.amr" "*.3ga" "*.m4b")
DOC=("*.pdf" "*.doc" "*.docx" "*.xls" "*.xlsx" "*.ppt" "*.pptx" "*.txt" "*.csv" "*.md" "*.epub" "*.mobi")
ARC=("*.zip" "*.tar" "*.gz" "*.7z" "*.rar")
ALL_MEDIA=("${IMG[@]}" "${VID[@]}" "${AUD[@]}" "*.pdf" "*.doc" "*.docx")

# ── Phase 3: Camera / DCIM ───────────────────────────────────────────────────
if should_run DCIM CAMERA PHOTOS MEDIA; then
  title "Photos — Camera Roll"
  upload_dir /sdcard/DCIM/Camera DCIM "${IMG[@]}"
  upload_dir /sdcard/DCIM        DCIM "${IMG[@]}"
fi

# ── Phase 4: Screenshots ─────────────────────────────────────────────────────
if should_run SCREENSHOTS MEDIA; then
  title "Screenshots"
  upload_dir /sdcard/Pictures/Screenshots Screenshots "${IMG[@]}"
  upload_dir /sdcard/DCIM/Screenshots     Screenshots "${IMG[@]}"
fi

# ── Phase 5: Pictures ────────────────────────────────────────────────────────
if should_run PICTURES MEDIA; then
  title "Pictures"
  upload_dir /sdcard/Pictures Pictures "${IMG[@]}"
fi

# ── Phase 6: Videos ──────────────────────────────────────────────────────────
if should_run VIDEOS MOVIES MEDIA; then
  title "Videos"
  upload_dir /sdcard/Movies            Movies "${VID[@]}"
  upload_dir /sdcard/DCIM/Camera       Movies "${VID[@]}"
  upload_dir /sdcard/DCIM/Video        Movies "${VID[@]}"
fi

# ── Phase 7: WhatsApp ────────────────────────────────────────────────────────
if should_run WHATSAPP MEDIA; then
  title "WhatsApp Media"
  upload_dir /sdcard/WhatsApp/Media                              WhatsApp "${ALL_MEDIA[@]}"
  upload_dir "/sdcard/Android/media/com.whatsapp/WhatsApp/Media" WhatsApp "${ALL_MEDIA[@]}"
fi

# ── Phase 8: Telegram ────────────────────────────────────────────────────────
if should_run TELEGRAM MEDIA; then
  title "Telegram Media"
  upload_dir /sdcard/Telegram Telegram "${ALL_MEDIA[@]}"
fi

# ── Phase 9: Downloads ───────────────────────────────────────────────────────
if should_run DOWNLOADS MEDIA; then
  title "Downloads"
  upload_dir /sdcard/Download Downloads "${IMG[@]}" "${VID[@]}" "${AUD[@]}" "${DOC[@]}" "${ARC[@]}" "*.apk"
fi

# ── Phase 10: Documents ──────────────────────────────────────────────────────
if should_run DOCUMENTS MEDIA; then
  title "Documents"
  upload_dir /sdcard/Documents Documents "${DOC[@]}" "${ARC[@]}"
fi

# ── Phase 11: Audio / Music ──────────────────────────────────────────────────
if should_run AUDIO MUSIC MEDIA; then
  title "Audio / Music"
  upload_dir /sdcard/Music         Audio "${AUD[@]}"
  upload_dir /sdcard/Recordings    Audio "${AUD[@]}"
  upload_dir /sdcard/Audiobooks    Audio "${AUD[@]}"
  upload_dir /sdcard/Podcasts      Audio "${AUD[@]}"
  upload_dir /sdcard/Ringtones     Audio "${AUD[@]}"
  upload_dir /sdcard/Notifications Audio "${AUD[@]}"
  upload_dir /sdcard/Alarms        Audio "${AUD[@]}"
  upload_dir /sdcard/Download      Audio "${AUD[@]}"
fi

# =============================================================================
# PHASE 12 — APK packages
# =============================================================================
if should_run APKS MEDIA; then
  title "APK Packages"
  log "Extracting APKs for all third-party apps…"
  APK_TMP="/data/data/com.termux/files/home/apk_tmp"
  mkdir -p "$APK_TMP"
  APK_COUNT=0 APK_FAIL=0

  while IFS= read -r line; do
    PKG=$(echo "$line" | sed 's/^package://')
    APK_PATH=$(pm path "$PKG" 2>/dev/null | sed 's/^package://')
    [ -z "$APK_PATH" ] && { APK_FAIL=$((APK_FAIL+1)); continue; }
    # Copy base.apk to a named file
    DEST="$APK_TMP/${PKG}.apk"
    cp "$APK_PATH" "$DEST" 2>/dev/null && {
      upload_file "$DEST" "APKs"
      rm -f "$DEST"
      APK_COUNT=$((APK_COUNT+1))
    } || APK_FAIL=$((APK_FAIL+1))
  done < <(pm list packages -3 2>/dev/null | sed 's/^package://')

  rm -rf "$APK_TMP"
  log "APKs done: $APK_COUNT backed up, $APK_FAIL failed"
fi

# =============================================================================
# PHASE 13 — SMS  (SMS / DATA / FULL)
# =============================================================================
if should_run SMS DATA; then
  title "SMS Messages"
  if command -v termux-sms-list &>/dev/null; then
    log "Fetching SMS inbox…"
    INBOX=$(termux-sms-list -t inbox -l 10000 2>/dev/null)
    log "Fetching SMS sent…"
    SENT=$(termux-sms-list -t sent  -l 10000 2>/dev/null)

    # Merge two JSON arrays safely
    if [ -n "$INBOX" ] && [ "$INBOX" != "null" ] && [ "$INBOX" != "[]" ] && \
       [ -n "$SENT"  ] && [ "$SENT"  != "null" ] && [ "$SENT"  != "[]" ]; then
      local_inbox_tmp=$(mktemp)
      local_sent_tmp=$(mktemp)
      printf '%s' "$INBOX" > "$local_inbox_tmp"
      printf '%s' "$SENT"  > "$local_sent_tmp"
      SMS_ALL=$(python3 -c "
import sys, json
with open(sys.argv[1]) as f1, open(sys.argv[2]) as f2:
    print(json.dumps(json.load(f1) + json.load(f2)))
" "$local_inbox_tmp" "$local_sent_tmp" 2>/dev/null || echo "$INBOX")
      rm -f "$local_inbox_tmp" "$local_sent_tmp"
    elif [ -n "$INBOX" ] && [ "$INBOX" != "null" ]; then
      SMS_ALL="$INBOX"
    elif [ -n "$SENT" ] && [ "$SENT" != "null" ]; then
      SMS_ALL="$SENT"
    else
      SMS_ALL="[]"
    fi
    upload_json "sms" "$SMS_ALL"
  else
    warn "termux-api not installed — SMS skipped. Run: pkg install termux-api"
  fi
fi

# =============================================================================
# PHASE 14 — Call logs  (CALL_LOGS / CALLS / DATA / FULL)
# =============================================================================
if should_run CALL_LOGS CALLS DATA; then
  title "Call Logs"
  if command -v termux-call-log &>/dev/null; then
    log "Fetching call log…"
    CALLS=$(termux-call-log -l 5000 2>/dev/null)
    upload_json "call_logs" "$CALLS"
  else
    warn "termux-api not installed — call log skipped. Run: pkg install termux-api"
  fi
fi

# =============================================================================
# PHASE 15 — Alarms & Clock  (ALARMS_CLOCK / DATA / FULL)
# =============================================================================
if should_run ALARMS_CLOCK DATA; then
  title "Alarms & Clock"
  log "Collecting alarm & clock configurations…"
  TZ_VAL=$(getprop persist.sys.timezone 2>/dev/null | tr -d '"' || true)
  NOW_VAL=$(date -Iseconds 2>/dev/null || date)

  if command -v python3 &>/dev/null; then
    ALARMS_JSON=$(python3 -c "
import os, sys, json, shutil, subprocess

def run_cmd(cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return p.stdout or ''
    except Exception:
        return ''

settings_bin = shutil.which('settings') or '/system/bin/settings'
dumpsys_bin  = shutil.which('dumpsys')  or '/system/bin/dumpsys'

def filter_settings(ns):
    out = {}
    for line in run_cmd([settings_bin, 'list', ns]).splitlines():
        if '=' in line:
            k, _, v = line.partition('=')
            kl = k.strip().lower()
            if any(w in kl for w in ('alarm', 'clock', 'time', 'snooze', 'timer')):
                out[k.strip()] = v.strip()
    return out

alarm_dump = [
    l.strip() for l in run_cmd([dumpsys_bin, 'alarm']).splitlines()
    if any(w in l.lower() for w in ('next alarm', 'alarmclock', 'alarm_alert', 'rtc_wakeup'))
][:40]

alarm_files = []
for d in ('/sdcard/Alarms', '/sdcard/Notifications'):
    if os.path.isdir(d):
        for fn in sorted(os.listdir(d)):
            if not fn.startswith('.'):
                alarm_files.append(os.path.join(d, fn))

payload = [{
    'timezone': sys.argv[1],
    'local_time': sys.argv[2],
    'system_settings': filter_settings('system'),
    'global_settings': filter_settings('global'),
    'dumpsys_summary': alarm_dump,
    'alarm_audio_files': alarm_files,
}]
print(json.dumps(payload, ensure_ascii=False))
" "$TZ_VAL" "$NOW_VAL" 2>/dev/null || true)
  fi

  if [ -z "${ALARMS_JSON:-}" ]; then
    # Pure bash/awk fallback when python3 is not installed
    _json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
    _alarm_files_json=$(
      for d in /sdcard/Alarms /sdcard/Notifications; do
        [ -d "$d" ] || continue
        for f in "$d"/*; do
          [ -f "$f" ] && printf '"%s",' "$(_json_escape "$f")"
        done
      done | sed 's/,$//'
    )
    _sys_json=$( (/system/bin/settings list system 2>/dev/null || settings list system 2>/dev/null || true) \
      | grep -iE 'alarm|clock|time|snooze|timer' \
      | awk -F= 'NF>=2{gsub(/\\/,"\\\\",$1); gsub(/"/,"\\\"",$1); v=$0; sub(/^[^=]*=/,"",v); gsub(/\\/,"\\\\",v); gsub(/"/,"\\\"",v); printf "\"%s\":\"%s\",", $1, v}' \
      | sed 's/,$//' )
    _glb_json=$( (/system/bin/settings list global 2>/dev/null || settings list global 2>/dev/null || true) \
      | grep -iE 'alarm|clock|time|snooze|timer' \
      | awk -F= 'NF>=2{gsub(/\\/,"\\\\",$1); gsub(/"/,"\\\"",$1); v=$0; sub(/^[^=]*=/,"",v); gsub(/\\/,"\\\\",v); gsub(/"/,"\\\"",v); printf "\"%s\":\"%s\",", $1, v}' \
      | sed 's/,$//' )
    ALARMS_JSON=$(printf '[{"timezone":"%s","local_time":"%s","system_settings":{%s},"global_settings":{%s},"alarm_audio_files":[%s],"note":"Individual Clock app alarms are sandboxed by Android without root/ADB."}]' \
      "$(_json_escape "$TZ_VAL")" "$(_json_escape "$NOW_VAL")" "$_sys_json" "$_glb_json" "$_alarm_files_json")
  fi

  upload_json "alarms_clock" "$ALARMS_JSON"

  # Also back up custom alarm ringtones if AUDIO/RINGTONES wasn't already selected
  if ! should_run AUDIO MUSIC RINGTONES MEDIA; then
    upload_dir /sdcard/Alarms Audio "${AUD[@]}"
  fi
fi

# =============================================================================
# PHASE 16 — Wallpapers  (WALLPAPERS / MEDIA / FULL)
# =============================================================================
if should_run WALLPAPERS MEDIA; then
  title "Wallpapers"
  upload_dir /sdcard/Wallpapers          Wallpapers "${IMG[@]}"
  upload_dir /sdcard/Pictures/Wallpapers Wallpapers "${IMG[@]}"
fi

# =============================================================================
# PHASE 17 — Ringtones  (RINGTONES / MEDIA / FULL)
# =============================================================================
if should_run RINGTONES MEDIA; then
  title "Ringtones"
  upload_dir /sdcard/Ringtones     Ringtones "${AUD[@]}"
  upload_dir /sdcard/Notifications Ringtones "${AUD[@]}"
fi

# =============================================================================
# PHASE 18 — Archives  (ARCHIVES / MEDIA / FULL)
# =============================================================================
if should_run ARCHIVES MEDIA; then
  title "Archives"
  upload_dir /sdcard/Download  Archives "${ARC[@]}"
  upload_dir /sdcard/Documents Archives "${ARC[@]}"
fi

# =============================================================================
# PHASE 19 — E-Books  (EBOOKS / MEDIA / FULL)
# =============================================================================
if should_run EBOOKS MEDIA; then
  title "E-Books"
  EBOOK_EXT=("*.epub" "*.mobi" "*.azw3" "*.fb2" "*.djvu" "*.pdf")
  upload_dir /sdcard/Books     Ebooks "${EBOOK_EXT[@]}"
  upload_dir /sdcard/eBooks    Ebooks "${EBOOK_EXT[@]}"
  upload_dir /sdcard/Download  Ebooks "*.epub" "*.mobi" "*.azw3" "*.fb2" "*.djvu"
  upload_dir /sdcard/Documents Ebooks "*.epub" "*.mobi" "*.azw3" "*.fb2" "*.djvu"
fi

# =============================================================================
# PHASE 20 — Photo & Video Recovery  (RECOVERY / MEDIA / FULL)
# =============================================================================
if should_run RECOVERY MEDIA; then
  title "Photo & Video Recovery"
  log "Scanning trashed, hidden, thumbnail, and status media…"

  # Helper to route recovered files into Recovery_Photos vs Recovery_Videos
  upload_recovery_file() {
    local rf="$1"
    case "${rf,,}" in
      *.mp4|*.mov|*.avi|*.mkv|*.3gp|*.m4v|*.webm|*.ts|*.flv|*.wmv)
        upload_file "$rf" "Recovery_Videos" ;;
      *)
        upload_file "$rf" "Recovery_Photos" ;;
    esac
  }

  # 1. Android Scoped Storage trash (.trashed-*) across /sdcard
  RECOV_EXTS=("${IMG[@]}" "${VID[@]}")
  FIND_EXT_ARGS=("(")
  _ri=0
  for ext in "${RECOV_EXTS[@]}"; do
    [ $_ri -gt 0 ] && FIND_EXT_ARGS+=("-o")
    FIND_EXT_ARGS+=("-iname" "$ext")
    _ri=$((_ri+1))
  done
  FIND_EXT_ARGS+=(")")

  _trashed_cnt=0
  while IFS= read -r -d '' f; do
    upload_recovery_file "$f"
    _trashed_cnt=$((_trashed_cnt+1))
  done < <(find /sdcard -maxdepth 12 -type f -name ".trashed-*" "${FIND_EXT_ARGS[@]}" -print0 2>/dev/null)
  log "  → $_trashed_cnt .trashed-* files scanned"

  # 2. Trash / Recycle Bin / Thumbnail / WhatsApp Statuses folders
  RECOV_DIRS=(
    "/sdcard/.Trash"
    "/sdcard/.trash"
    "/sdcard/.Recycle"
    "/sdcard/DCIM/.Trash"
    "/sdcard/Pictures/.Trash"
    "/sdcard/Movies/.Trash"
    "/sdcard/.thumbnails"
    "/sdcard/DCIM/.thumbnails"
    "/sdcard/Pictures/.thumbnails"
    "/sdcard/Movies/.thumbnails"
    "/sdcard/WhatsApp/Media/.Statuses"
    "/sdcard/Android/media/com.whatsapp/WhatsApp/Media/.Statuses"
    "/sdcard/Android/media/com.whatsapp/WhatsApp/Media/.Links"
    "/sdcard/Android/media/com.whatsapp/WhatsApp/.Shared"
  )
  for rd in "${RECOV_DIRS[@]}"; do
    [ -d "$rd" ] || continue
    upload_dir "$rd" "Recovery_Photos" "${IMG[@]}"
    upload_dir "$rd" "Recovery_Videos" "${VID[@]}"
  done
fi

# =============================================================================
# DONE
# =============================================================================
title "BACKUP COMPLETE"
report_progress "done" "Completed"
printf "${GREEN}  ✓ Uploaded : ${TOTAL_OK}${NC}"
[ "$TOTAL_RECORDS" -gt 0 ] && printf "  (${TOTAL_RECORDS} records)"
printf "\n"
printf "${YELLOW}  ↩ Skipped  : ${TOTAL_SKIP}${NC}  (duplicates)\n"
printf "${RED}  ✗ Failed   : ${TOTAL_FAIL}${NC}\n"
echo ""
echo "  Dashboard : ${SERVER}/"
echo "  Gallery   : ${SERVER}/files"
echo "  Report    : ${SERVER}/report"
echo "  ZIP all   : ${SERVER}/download/zip"
echo ""
log "All done."
