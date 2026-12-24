/**
 * web/server.js — Full PixelVault Node.js Web Vault for GoDaddy (afforise.com)
 * ============================================================================
 * Zero external npm dependencies. Mirrors the exact Monochrome SaaS UI,
 * dark/light theme, sidebar, and features of the PixelVault Python vault:
 *   - /login, /signup, /logout       (Split-screen auth + isolated per-user vault)
 *   - /                              (Overview dashboard, KPIs, live progress, activity)
 *   - /viewer                        (Data Explorer, lightbox, players, JSON table)
 *   - /files                         (Media & Recovery Gallery)
 *   - /map & /api/exif               (Pure Node.js JPEG EXIF/GPS extractor + Leaflet map)
 *   - /analytics & /api/analytics    (SMS & Call Log analytics + top contacts)
 *   - /carve & /api/carve            (Raw JPEG/PNG signature carving to recovery/photos/)
 *   - /restore                       (Manual .vcf/APK/ZIP restore + local ADB guide)
 *   - /adb                           (ADB USB Backup info + local mode launcher note)
 *   - /report                        (HTML Audit Report + ?format=json)
 *   - /download/zip                  (Pure Node.js ZIP builder, full or per-category)
 *   - /upload, /upload/json          (SHA-256 verified, deduplicated, contact cleanup + .vcf)
 *   - /api/progress, /api/status     (Live upload progress streaming)
 *   - /payloads/<file>, /apk/<file>  (Serves esp32/client/backup.sh & APKs)
 *   - /health                        (GoDaddy health check)
 */

'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const url = require('url');

// ── Configuration ─────────────────────────────────────────────────────────────
const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '0.0.0.0';
const BASE_DIR = path.resolve(__dirname, '..');
const BACKUP_DIR = path.resolve(process.env.BACKUP_DIR || path.join(BASE_DIR, 'backups'));
const PAYLOAD_DIR = path.join(BASE_DIR, 'esp32', 'client');
const APK_DIR = path.join(BASE_DIR, 'esp32', 'client', 'apk');
const USERS_FILE = path.join(__dirname, 'users.json');
const SECRET_FILE = path.join(__dirname, '.secret_key');
const PUBLIC_URL = (process.env.PUBLIC_URL || '').replace(/\/+$/, '');
const MAX_FILE_BYTES = 500 * 1024 * 1024;

const THEME = JSON.parse(fs.readFileSync(path.join(__dirname, 'ui_theme.json'), 'utf8'));

const FILE_CATEGORY_DIRS = {
  DCIM: 'camera_dcim', Pictures: 'pictures', Screenshots: 'screenshots',
  Wallpapers: 'wallpapers', Movies: 'videos', Audio: 'audio',
  Ringtones: 'ringtones', WhatsApp: 'whatsapp', Telegram: 'telegram',
  Downloads: 'downloads', Documents: 'documents', Archives: 'archives',
  Ebooks: 'ebooks', Other: 'other', contacts: 'contacts', APKs: 'apks',
  Recovery: 'recovery', Recovery_Photos: 'recovery/photos',
  Recovery_Videos: 'recovery/videos', Activity_Logs: 'activity_logs',
};

const JSON_CATEGORY_DIRS = {
  contacts: 'contacts', sms: 'sms', mms: 'sms', call_logs: 'call_logs',
  device_info: 'device_info', alarms_clock: 'alarms_clock', apps: 'apps',
  activity_logs: 'activity_logs', app_usage_events: 'activity_logs',
};

const ALL_SUBDIRS = Array.from(new Set([
  ...Object.values(FILE_CATEGORY_DIRS),
  ...Object.values(JSON_CATEGORY_DIRS),
]));

const VIEWER_SECTIONS = [
  ['Media', ['camera_dcim', 'pictures', 'screenshots', 'wallpapers', 'videos', 'whatsapp', 'telegram']],
  ['Recovery', ['recovery/photos', 'recovery/videos', 'recovery']],
  ['Personal Data', ['contacts', 'sms', 'call_logs', 'alarms_clock', 'device_info', 'apps', 'activity_logs']],
  ['Files & Audio', ['audio', 'ringtones', 'downloads', 'documents', 'archives', 'ebooks', 'apks', 'other']],
];

const ALLOWED_EXTS = new Set([
  '.jpg', '.jpeg', '.png', '.webp', '.heic', '.heif', '.gif', '.bmp', '.tiff', '.tif', '.dng', '.raw', '.cr2', '.nef',
  '.mp4', '.mov', '.avi', '.mkv', '.3gp', '.m4v', '.webm', '.ts', '.flv',
  '.mp3', '.m4a', '.wav', '.flac', '.aac', '.ogg', '.opus', '.wma', '.amr', '.3ga', '.m4b',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.csv', '.md', '.json', '.xml', '.vcf',
  '.zip', '.tar', '.gz', '.7z', '.rar', '.azw3', '.fb2', '.djvu', '.obf', '.mbtiles', '.apk', '.xapk',
]);

const MIME_MAP = {
  '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp',
  '.gif': 'image/gif', '.bmp': 'image/bmp', '.heic': 'image/heic', '.tiff': 'image/tiff', '.tif': 'image/tiff',
  '.mp4': 'video/mp4', '.mov': 'video/quicktime', '.webm': 'video/webm', '.3gp': 'video/3gpp', '.m4v': 'video/x-m4v',
  '.mp3': 'audio/mpeg', '.m4a': 'audio/mp4', '.wav': 'audio/wav', '.ogg': 'audio/ogg', '.opus': 'audio/opus',
  '.json': 'application/json; charset=utf-8', '.txt': 'text/plain; charset=utf-8', '.sh': 'text/plain; charset=utf-8',
  '.pdf': 'application/pdf', '.vcf': 'text/vcard', '.apk': 'application/vnd.android.package-archive',
};

fs.mkdirSync(path.join(BACKUP_DIR, 'users'), { recursive: true });
fs.mkdirSync(path.join(BACKUP_DIR, 'reports'), { recursive: true });
fs.mkdirSync(path.dirname(USERS_FILE), { recursive: true });

// ── Secret Key ────────────────────────────────────────────────────────────────
let SECRET_KEY = process.env.SECRET_KEY || '';
if (!SECRET_KEY) {
  if (fs.existsSync(SECRET_FILE)) {
    SECRET_KEY = fs.readFileSync(SECRET_FILE, 'utf8').trim();
  } else {
    SECRET_KEY = crypto.randomBytes(32).toString('hex');
    try { fs.writeFileSync(SECRET_FILE, SECRET_KEY, 'utf8'); } catch (_) {}
  }
}

// ── Users, Auth & Sessions ────────────────────────────────────────────────────
function loadUsers() {
  try {
    if (!fs.existsSync(USERS_FILE)) return {};
    const d = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
    return d && typeof d === 'object' ? d : {};
  } catch (_) { return {}; }
}

function saveUsers(users) {
  const tmp = USERS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(users, null, 2), 'utf8');
  fs.renameSync(tmp, USERS_FILE);
}

function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return `nodescrypt:${salt}:${crypto.scryptSync(pw, salt, 64).toString('hex')}`;
}

function verifyPassword(stored, pw) {
  if (!stored || !pw || !stored.startsWith('nodescrypt:')) return false;
  const [, salt, hash] = stored.split(':');
  if (!salt || !hash) return false;
  const derived = crypto.scryptSync(pw, salt, 64);
  const expected = Buffer.from(hash, 'hex');
  return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
}

function signSession(username, userId) {
  const payload = Buffer.from(JSON.stringify({ u: username, id: userId, t: Date.now() })).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET_KEY).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function parseSession(cookieHeader) {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() !== 'pv_session') continue;
    const v = part.slice(idx + 1).trim();
    const dot = v.indexOf('.');
    if (dot === -1) return null;
    const payload = v.slice(0, dot), sig = v.slice(dot + 1);
    const expected = crypto.createHmac('sha256', SECRET_KEY).update(payload).digest('base64url');
    if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    try {
      const obj = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
      const info = loadUsers()[obj.u];
      if (info && info.user_id === obj.id) return { username: obj.u, ...info };
    } catch (_) {}
  }
  return null;
}

function findUserByToken(token) {
  if (!token) return null;
  for (const [username, info] of Object.entries(loadUsers())) {
    const bt = info.backup_token || '';
    if (bt && bt.length === token.length && crypto.timingSafeEqual(Buffer.from(bt), Buffer.from(token))) {
      return { username, ...info };
    }
  }
  return null;
}

function userRoot(userId) {
  const root = path.resolve(BACKUP_DIR, 'users', userId);
  fs.mkdirSync(path.join(root, 'reports'), { recursive: true });
  return root;
}

// ── Utilities & Audit Logging ─────────────────────────────────────────────────
function safeName(name) {
  return path.basename(String(name || 'file')).replace(/[^\w.\-]/g, '_').replace(/^\.+/, '') || 'file';
}

function esc(s) {
  return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function tsStamp() {
  const d = new Date(), p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}_${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

function sendJson(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}

function sendHtml(res, status, html, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders });
  res.end(html);
}

function redirect(res, loc, extraHeaders = {}) {
  res.writeHead(302, { Location: loc, ...extraHeaders });
  res.end();
}

function appendActivity(root, userId, username, action, detail = '') {
  const line = JSON.stringify({ timestamp: new Date().toISOString(), user_id: userId, username, action, detail }) + '\n';
  const ap = path.join(root, 'reports', 'activity.jsonl');
  fs.mkdirSync(path.dirname(ap), { recursive: true });
  fs.appendFileSync(ap, line, 'utf8');
  const gap = path.join(BACKUP_DIR, 'reports', 'activity.jsonl');
  if (path.resolve(gap) !== path.resolve(ap)) fs.appendFileSync(gap, line, 'utf8');
}

function loadActivity(root, limit = 20) {
  const ap = path.join(root, 'reports', 'activity.jsonl');
  if (!fs.existsSync(ap)) return [];
  try {
    const lines = fs.readFileSync(ap, 'utf8').split(/\r?\n/).filter(Boolean).slice(-200).reverse();
    const out = [];
    for (const ln of lines) {
      try { out.push(JSON.parse(ln)); } catch (_) {}
      if (out.length >= limit) break;
    }
    return out;
  } catch (_) { return []; }
}

function loadManifest(root) {
  const mp = path.join(root, 'reports', 'sha256_manifest.txt');
  const idx = new Map();
  if (!fs.existsSync(mp)) return idx;
  for (const ln of fs.readFileSync(mp, 'utf8').split(/\r?\n/)) {
    const t = ln.trim();
    if (!t || t.startsWith('#')) continue;
    const parts = t.split(/\s+/, 2);
    if (parts.length === 2) idx.set(parts[0], parts[1]);
  }
  return idx;
}

function appendManifest(root, sha, relPath) {
  const mp = path.join(root, 'reports', 'sha256_manifest.txt');
  fs.mkdirSync(path.dirname(mp), { recursive: true });
  fs.appendFileSync(mp, `${sha}  ${relPath}\n`, 'utf8');
  const gmp = path.join(BACKUP_DIR, 'reports', 'sha256_manifest.txt');
  if (path.resolve(gmp) !== path.resolve(mp)) fs.appendFileSync(gmp, `${sha}  ${path.basename(root)}/${relPath}\n`, 'utf8');
}

function appendCsv(root, row) {
  const cols = ['timestamp', 'original_name', 'saved_name', 'category', 'size_bytes', 'orig_size', 'sha256', 'client_mtime', 'orig_path'];
  const csvEsc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const line = cols.map((k) => csvEsc(row[k])).join(',') + '\n';
  for (const cp of [path.join(root, 'reports', 'acquisition_report.csv'), path.join(BACKUP_DIR, 'reports', 'acquisition_report.csv')]) {
    fs.mkdirSync(path.dirname(cp), { recursive: true });
    if (!fs.existsSync(cp)) fs.writeFileSync(cp, cols.join(',') + '\n', 'utf8');
    fs.appendFileSync(cp, line, 'utf8');
  }
}

function collectGroups(root) {
  const groups = {};
  let totalFiles = 0, totalBytes = 0;
  for (const sub of ALL_SUBDIRS) {
    const d = path.join(root, sub);
    if (!fs.existsSync(d)) {
      groups[sub] = { count: 0, size_bytes: 0, size_mb: 0, files: [], last_upload: null };
      continue;
    }
    const entries = fs.readdirSync(d, { withFileTypes: true }).filter((e) => e.isFile());
    let sz = 0, latest = 0;
    const names = [];
    for (const e of entries) {
      const st = fs.statSync(path.join(d, e.name));
      sz += st.size;
      if (st.mtimeMs > latest) latest = st.mtimeMs;
      names.push(e.name);
    }
    names.sort().reverse();
    groups[sub] = {
      count: entries.length, size_bytes: sz,
      size_mb: Math.round((sz / 1048576) * 100) / 100,
      files: names.slice(0, 10),
      last_upload: latest ? new Date(latest).toISOString().slice(0, 19).replace('T', ' ') : null,
    };
    totalFiles += entries.length;
    totalBytes += sz;
  }
  return { groups, totalFiles, totalMb: Math.round((totalBytes / 1048576) * 10) / 10, totalBytes };
}

function readBodyBuffer(req, maxBytes = MAX_FILE_BYTES + 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) { reject(new Error('Payload too large')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function parseMultipart(buffer, contentType) {
  const m = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(contentType || '');
  if (!m) return { fields: {}, file: null };
  const boundary = Buffer.from(`--${m[1] || m[2]}`);
  const fields = {};
  let file = null;
  let start = buffer.indexOf(boundary);
  while (start !== -1) {
    start += boundary.length;
    if (buffer[start] === 45 && buffer[start + 1] === 45) break;
    if (buffer[start] === 13 && buffer[start + 1] === 10) start += 2;
    const next = buffer.indexOf(boundary, start);
    if (next === -1) break;
    const part = buffer.subarray(start, next - 2);
    const hdrEnd = part.indexOf(Buffer.from('\r\n\r\n'));
    if (hdrEnd !== -1) {
      const hdrText = part.subarray(0, hdrEnd).toString('utf8');
      const body = part.subarray(hdrEnd + 4);
      const nameM = /name="([^"]+)"/i.exec(hdrText);
      const fileM = /filename="([^"]*)"/i.exec(hdrText);
      if (nameM) {
        if (fileM) file = { field: nameM[1], filename: fileM[1], data: body };
        else fields[nameM[1]] = body.toString('utf8');
      }
    }
    start = next;
  }
  return { fields, file };
}

function cleanContacts(data) {
  const norm = (s) => { const d = String(s || '').replace(/\D/g, ''); return d.length >= 10 ? d.slice(-10) : d; };
  const phoneLike = (s) => /^\+?[\d\s\-().]{5,}$/.test(String(s || '').trim());
  const names = {};
  for (const c of data) {
    if (!c || typeof c !== 'object') continue;
    const n = String(c.name || '').trim(), k = norm(c.number);
    if (k && n && !phoneLike(n) && !names[k]) names[k] = n;
  }
  const seen = new Set(), out = [];
  for (const c of data) {
    if (!c || typeof c !== 'object') continue;
    let n = String(c.name || '').trim();
    const num = String(c.number || '').trim(), k = norm(num);
    if (!n || phoneLike(n)) n = names[k] || 'Unknown';
    const dk = `${n.toLowerCase()}|${k || num}`;
    if (seen.has(dk)) continue;
    seen.add(dk);
    out.push({ name: n, number: num });
  }
  out.sort((a, b) => (a.name === 'Unknown') - (b.name === 'Unknown') || a.name.localeCompare(b.name));
  return out;
}

function writeVcf(contacts, dest) {
  const lines = [];
  for (const c of contacts) {
    const name = c.name || 'Unknown';
    const parts = name.split(' ');
    lines.push('BEGIN:VCARD', 'VERSION:3.0', `FN:${name}`, `N:${parts.slice(1).join(' ')};${parts[0] || ''};;;`);
    if (c.number) lines.push(`TEL;TYPE=CELL:${c.number}`);
    lines.push('END:VCARD', '');
  }
  fs.writeFileSync(dest, lines.join('\r\n'), 'utf8');
}

// ── Pure Node.js ZIP Builder (STORE method, zero dependencies) ────────────────
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let j = 0; j < 8; j++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function buildZipBuffer(files) {
  const localParts = [], centralParts = [];
  let offset = 0;
  for (const { name, data } of files) {
    const nameBuf = Buffer.from(name.replace(/\\/g, '/'), 'utf8');
    const crc = crc32(data);
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0); lfh.writeUInt16LE(20, 4); lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(data.length, 18); lfh.writeUInt32LE(data.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    localParts.push(lfh, nameBuf, data);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0); cdh.writeUInt16LE(20, 4); cdh.writeUInt16LE(20, 6);
    cdh.writeUInt32LE(crc, 16); cdh.writeUInt32LE(data.length, 20); cdh.writeUInt32LE(data.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28); cdh.writeUInt32LE(offset, 42);
    centralParts.push(cdh, nameBuf);

    offset += lfh.length + nameBuf.length + data.length;
  }
  const cdSize = centralParts.reduce((a, b) => a + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10); eocd.writeUInt32LE(cdSize, 12); eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, ...centralParts, eocd]);
}

function walkFiles(dir, baseRoot) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const fp = path.join(dir, ent.name);
    if (ent.name === 'reports') continue;
    if (ent.isDirectory()) out.push(...walkFiles(fp, baseRoot));
    else if (ent.isFile()) out.push({ name: path.relative(baseRoot, fp), data: fs.readFileSync(fp) });
  }
  return out;
}

// ── Pure Node.js JPEG EXIF & GPS Parser ───────────────────────────────────────
function parseJpegExif(buf) {
  const out = { camera: '', taken_at: '', lat: null, lon: null };
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) return out;
  let off = 2;
  while (off + 4 < buf.length && buf[off] === 0xff) {
    const marker = buf[off + 1];
    const len = buf.readUInt16BE(off + 2);
    if (marker === 0xe1 && buf.subarray(off + 4, off + 10).toString('ascii') === 'Exif\0\0') {
      const tiff = buf.subarray(off + 10, off + 2 + len);
      if (tiff.length < 8) break;
      const le = tiff.subarray(0, 2).toString('ascii') === 'II';
      const u16 = (o) => le ? tiff.readUInt16LE(o) : tiff.readUInt16BE(o);
      const u32 = (o) => le ? tiff.readUInt32LE(o) : tiff.readUInt32BE(o);
      const readStr = (valOff, cnt) => {
        const s = cnt <= 4 ? valOff : u32(valOff);
        return s + cnt <= tiff.length ? tiff.subarray(s, s + cnt).toString('ascii').replace(/\0+$/, '').trim() : '';
      };
      const readRat3 = (valOff) => {
        const p = u32(valOff);
        if (p + 24 > tiff.length) return null;
        const r = (i) => { const den = u32(p + i * 8 + 4); return den ? u32(p + i * 8) / den : 0; };
        return r(0) + r(1) / 60 + r(2) / 3600;
      };
      const ifd0 = u32(4);
      let make = '', model = '', gpsOff = 0, exifOff = 0;
      const parseIfd = (start, cb) => {
        if (!start || start + 2 > tiff.length) return;
        const n = u16(start);
        for (let i = 0; i < n; i++) {
          const e = start + 2 + i * 12;
          if (e + 12 > tiff.length) break;
          cb(u16(e), u16(e + 2), u32(e + 4), e + 8);
        }
      };
      parseIfd(ifd0, (tag, type, cnt, vo) => {
        if (tag === 0x010f) make = readStr(vo, cnt);
        if (tag === 0x0110) model = readStr(vo, cnt);
        if (tag === 0x0132 && !out.taken_at) out.taken_at = readStr(vo, cnt).replace(/^(\d{4}):(\d{2}):(\d{2})/, '$1-$2-$3');
        if (tag === 0x8769) exifOff = u32(vo);
        if (tag === 0x8825) gpsOff = u32(vo);
      });
      out.camera = `${make} ${model}`.trim();
      if (exifOff) {
        parseIfd(exifOff, (tag, type, cnt, vo) => {
          if (tag === 0x9003) out.taken_at = readStr(vo, cnt).replace(/^(\d{4}):(\d{2}):(\d{2})/, '$1-$2-$3');
        });
      }
      if (gpsOff) {
        let lat = null, lon = null, latRef = 'N', lonRef = 'E';
        parseIfd(gpsOff, (tag, type, cnt, vo) => {
          if (tag === 1) latRef = readStr(vo, cnt).toUpperCase() || 'N';
          if (tag === 2) lat = readRat3(vo);
          if (tag === 3) lonRef = readStr(vo, cnt).toUpperCase() || 'E';
          if (tag === 4) lon = readRat3(vo);
        });
        if (lat !== null && lon !== null) {
          if (latRef === 'S') lat = -lat;
          if (lonRef === 'W') lon = -lon;
          if (!(lat === 0 && lon === 0) && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180) {
            out.lat = Math.round(lat * 1e6) / 1e6;
            out.lon = Math.round(lon * 1e6) / 1e6;
          }
        }
      }
      break;
    }
    off += 2 + len;
  }
  return out;
}

// ── Exact Monochrome SaaS Layout Shell (mirrors OLD/server/server.py) ─────────
function renderSidebar(nav, user, groups, grandCount) {
  const quick = ['camera_dcim', 'contacts', 'sms', 'call_logs', 'whatsapp', 'recovery/photos'].map((ch) => `
    <a class="sb-link" href="/viewer?category=${encodeURIComponent(ch)}">
      <span class="sb-link-l"><span style="text-transform:capitalize">${esc(ch.replace(/_/g, ' ').replace(/\//g, ' · '))}</span></span>
      <span class="sb-pill">${(groups[ch] && groups[ch].count) || 0}</span>
    </a>`).join('');

  return `<aside id="appSidebar" class="app-sidebar">
    <div class="sb-brand">
      <a class="brand" href="/">
        <div class="brand-mark"><svg class="icon" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/></svg></div>
        <span>PixelVault</span>
      </a>
      <span class="status-pill"><span class="pulse-dot"></span>Live</span>
    </div>
    <div class="sb-scroll">
      <div class="sb-sec">Workspace</div>
      <a class="sb-link ${nav === 'overview' ? 'active' : ''}" href="/"><span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/></svg><span>Overview</span></span></a>
      <a class="sb-link ${nav === 'adb' ? 'active' : ''}" href="/adb"><span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M12 18h.01"/><path d="M12 2v4"/><path d="M9 6h6"/></svg><span>ADB USB Backup</span></span></a>
      <a class="sb-link ${nav === 'explorer' ? 'active' : ''}" href="/viewer"><span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg><span>Data Explorer</span></span><span class="sb-pill">${grandCount}</span></a>
      <a class="sb-link ${nav === 'gallery' ? 'active' : ''}" href="/files"><span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><rect width="18" height="18" x="3" y="3" rx="2" ry="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg><span>Media Gallery</span></span></a>
      <a class="sb-link ${nav === 'report' ? 'active' : ''}" href="/report"><span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><polyline points="14 2 14 8 20 8"/></svg><span>Audit Report</span></span></a>
      <a class="sb-link ${nav === 'map' ? 'active' : ''}" href="/map"><span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><path d="M20 10c0 6-8 12-8 12s-8-6-8-12a8 8 0 0 1 16 0Z"/><circle cx="12" cy="10" r="3"/></svg><span>EXIF &amp; GPS Map</span></span></a>
      <a class="sb-link ${nav === 'analytics' ? 'active' : ''}" href="/analytics"><span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><path d="M3 3v18h18"/><path d="m19 9-5 5-4-4-3 3"/></svg><span>Comms Analytics</span></span></a>
      <a class="sb-link ${nav === 'carve' ? 'active' : ''}" href="/carve"><span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/></svg><span>Raw Image Carver</span></span></a>
      <a class="sb-link ${nav === 'restore' ? 'active' : ''}" href="/restore"><span class="sb-link-l"><svg class="icon" viewBox="0 0 24 24"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/></svg><span>Restore Vault</span></span></a>
      <div class="sb-sec">Quick Channels</div>
      ${quick}
    </div>
    <div class="sb-foot">
      <div class="sb-user"><div class="u-name">${esc(user.username)}</div><div class="u-id">${esc(user.user_id)}</div></div>
      <a class="btn btn-ghost btn-icon" href="/logout" data-tooltip="Sign out"><svg class="icon" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/></svg></a>
    </div>
  </aside>`;
}

function wrapPage({ title, crumb, nav, user, groups, grandCount, extraHead = '', extraCss = '', topbarRight = '', bodyHtml, script = '' }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>${THEME.head}<title>${esc(title)} · PixelVault</title>${extraHead}<style>${THEME.css}\n${extraCss}</style></head>
<body>
<div id="sbBackdrop" class="sb-backdrop" onclick="toggleAppSidebar()"></div>
<div class="app-shell">
  ${renderSidebar(nav, user, groups, grandCount)}
  <div class="app-main">
    <header class="topbar">
      <div class="topbar-left">
        <button type="button" class="btn btn-secondary btn-icon sb-toggle" onclick="toggleAppSidebar()" aria-label="Toggle menu">
          <svg class="icon" viewBox="0 0 24 24"><line x1="3" x2="21" y1="6" y2="6"/><line x1="3" x2="21" y1="12" y2="12"/><line x1="3" x2="21" y1="18" y2="18"/></svg>
        </button>
        <div class="crumb"><span>PixelVault</span><span>/</span><strong>${esc(crumb)}</strong></div>
      </div>
      <div class="topbar-right">${THEME.theme_btn}${topbarRight}</div>
    </header>
    <main class="app-content">${bodyHtml}</main>
  </div>
</div>
<div id="pvToast" class="toast"></div>
<script>${THEME.script}\n${script}</script>
</body></html>`;
}

function renderAuth(mode, error = '') {
  const isSignup = mode === 'signup';
  return `<!DOCTYPE html><html lang="en"><head>${THEME.head}
<title>${isSignup ? 'Create Vault' : 'Sign In'} · PixelVault</title>
<style>${THEME.css}
.auth-split{display:grid;grid-template-columns:1fr 1fr;min-height:100vh;width:100%}
.auth-hero{background:var(--bg-subtle);border-right:1px solid var(--border);padding:40px 48px;display:flex;flex-direction:column;justify-content:space-between;background-image:radial-gradient(var(--grid-dot) 1px,transparent 1px);background-size:24px 24px}
.hero-badge{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;border:1px solid var(--border);background:var(--surface);font-size:.72rem;font-weight:500;color:var(--text-secondary);margin-bottom:20px}
.auth-hero h2{font-size:2.1rem;font-weight:700;letter-spacing:-0.03em;line-height:1.15;margin-bottom:14px}
.auth-hero p{font-size:.94rem;color:var(--text-secondary);line-height:1.6}
.hero-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:28px}
.hero-stat{padding:14px;border:1px solid var(--border);border-radius:var(--radius-md);background:var(--surface)}
.hero-stat .k{font-size:.72rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:.04em}
.hero-stat .v{font-size:.9rem;font-weight:600;margin-top:4px}
.auth-pane{display:flex;align-items:center;justify-content:center;padding:40px 24px;position:relative}
.auth-theme{position:absolute;top:24px;right:24px}
.auth-card{width:100%;max-width:380px}
.auth-card h1{font-size:1.5rem;font-weight:700;letter-spacing:-0.02em;margin-bottom:6px}
.auth-card .sub{font-size:.86rem;color:var(--text-secondary);margin-bottom:24px}
.fld{margin-bottom:16px}
.fld label{display:block;font-size:.8rem;font-weight:500;margin-bottom:6px}
.fld input{width:100%}
.err-box{padding:10px 12px;border-radius:var(--radius-sm);border:1px solid var(--border-strong);background:var(--bg-muted);font-size:.8rem;margin-bottom:16px}
.switch{margin-top:18px;font-size:.82rem;color:var(--text-secondary);text-align:center}
.switch a{color:var(--text);font-weight:600;text-decoration:underline;margin-left:4px}
@media(max-width:860px){.auth-split{grid-template-columns:1fr}.auth-hero{display:none}}
</style></head><body>
<div class="auth-split">
  <aside class="auth-hero">
    <a class="brand" href="/login"><div class="brand-mark"><svg class="icon" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/></svg></div><span>PixelVault</span></a>
    <div style="max-width:460px">
      <div class="hero-badge"><span class="pulse-dot"></span>Isolated Android Backup &amp; Recovery</div>
      <h2>Every device artifact, verified and isolated.</h2>
      <p>Automated ESP32 BLE HID, Termux &amp; USB ADB acquisition with SHA-256 verification, EXIF/GPS mapping, call/SMS analytics, and raw media recovery.</p>
      <div class="hero-grid">
        <div class="hero-stat"><div class="k">Verification</div><div class="v">SHA-256 Manifest</div></div>
        <div class="hero-stat"><div class="k">Storage</div><div class="v">Per-User Isolated</div></div>
        <div class="hero-stat"><div class="k">Categories</div><div class="v">22 Organized Types</div></div>
        <div class="hero-stat"><div class="k">Domain</div><div class="v">afforise.com</div></div>
      </div>
    </div>
    <div style="font-size:.76rem;color:var(--text-muted)">Authorized Security Research &amp; Personal Backup Suite</div>
  </aside>
  <section class="auth-pane">
    <div class="auth-theme">${THEME.theme_btn}</div>
    <div class="auth-card">
      <h1>${isSignup ? 'Create your vault' : 'Welcome back'}</h1>
      <p class="sub">${isSignup ? 'Provision an isolated backup workspace with a personal token.' : 'Sign in to access your private Android backup & recovery vault.'}</p>
      ${error ? `<div class="err-box">${esc(error)}</div>` : ''}
      <form method="POST" action="${isSignup ? '/signup' : '/login'}">
        <div class="fld"><label>Username</label><input class="input" name="username" type="text" required autocomplete="username" placeholder="e.g. darshak"></div>
        <div class="fld"><label>Password</label><input class="input" name="password" type="password" required autocomplete="${isSignup ? 'new-password' : 'current-password'}" placeholder="Min 6 characters"></div>
        <button class="btn btn-primary" style="width:100%;height:38px" type="submit">${isSignup ? 'Create Vault' : 'Sign In'}</button>
      </form>
      <div class="switch">${isSignup ? '<span>Already have a vault?</span><a href="/login">Sign in</a>' : '<span>New operator?</span><a href="/signup">Create account</a>'}</div>
    </div>
  </section>
</div>
<script>${THEME.script}</script></body></html>`;
}

function getBaseUrl(req) {
  if (PUBLIC_URL) return PUBLIC_URL;
  const proto = String(req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim();
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || 'afforise.com').split(',')[0].trim();
  return `${proto}://${host}`;
}

// ── HTTP Server ───────────────────────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  try {
    const parsed = url.parse(req.url, true);
    const pathname = decodeURIComponent(parsed.pathname || '/');
    const method = req.method || 'GET';

    // Public health probe
    if (pathname === '/health') {
      return sendJson(res, 200, { status: 'ok', runtime: 'node', max_file_mb: 500 });
    }

    // Serve Termux payload & APKs
    if (method === 'GET' && pathname.startsWith('/payloads/')) {
      const fn = safeName(pathname.slice('/payloads/'.length));
      const fp = path.join(PAYLOAD_DIR, fn);
      if (!fs.existsSync(fp)) return sendJson(res, 404, { error: 'Not found' });
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      return fs.createReadStream(fp).pipe(res);
    }
    if (method === 'GET' && pathname.startsWith('/apk/')) {
      const fn = safeName(pathname.slice('/apk/'.length));
      const fp = path.join(APK_DIR, fn);
      if (!fs.existsSync(fp)) return sendJson(res, 404, { error: 'Not found' });
      res.writeHead(200, { 'Content-Type': 'application/vnd.android.package-archive', 'Content-Disposition': `attachment; filename="${fn}"` });
      return fs.createReadStream(fp).pipe(res);
    }

    // Auth routes
    if (pathname === '/login') {
      if (method === 'GET') return sendHtml(res, 200, renderAuth('login'));
      if (method === 'POST') {
        const params = new URLSearchParams((await readBodyBuffer(req, 65536)).toString('utf8'));
        const u = (params.get('username') || '').trim().toLowerCase(), p = params.get('password') || '';
        const info = loadUsers()[u];
        if (info && verifyPassword(info.password_hash, p)) {
          appendActivity(userRoot(info.user_id), info.user_id, u, 'login', 'Signed in (web)');
          return redirect(res, '/', { 'Set-Cookie': `pv_session=${signSession(u, info.user_id)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800` });
        }
        return sendHtml(res, 200, renderAuth('login', 'Invalid username or password.'));
      }
    }
    if (pathname === '/signup') {
      if (method === 'GET') return sendHtml(res, 200, renderAuth('signup'));
      if (method === 'POST') {
        const params = new URLSearchParams((await readBodyBuffer(req, 65536)).toString('utf8'));
        const u = (params.get('username') || '').trim().toLowerCase(), p = params.get('password') || '';
        if (!/^[a-z0-9_-]{3,32}$/.test(u)) return sendHtml(res, 200, renderAuth('signup', 'Username must be 3-32 chars (a-z, 0-9, _, -).'));
        if (p.length < 6) return sendHtml(res, 200, renderAuth('signup', 'Password must be at least 6 characters.'));
        const users = loadUsers();
        if (users[u]) return sendHtml(res, 200, renderAuth('signup', 'Username already exists.'));
        const uid = 'u_' + crypto.randomBytes(6).toString('hex');
        users[u] = { user_id: uid, password_hash: hashPassword(p), backup_token: crypto.randomBytes(18).toString('base64url'), created_at: new Date().toISOString() };
        saveUsers(users);
        appendActivity(userRoot(uid), uid, u, 'signup', 'Provisioned isolated vault');
        return redirect(res, '/', { 'Set-Cookie': `pv_session=${signSession(u, uid)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800` });
      }
    }
    if (pathname === '/logout') return redirect(res, '/login', { 'Set-Cookie': 'pv_session=; HttpOnly; Path=/; Max-Age=0' });

    // Token-authenticated upload endpoints
    if (method === 'POST' && (pathname === '/upload' || pathname === '/upload/json' || pathname === '/api/progress')) {
      const tok = String(req.headers['x-backup-token'] || '').trim();
      const user = findUserByToken(tok);
      if (!user) return sendJson(res, 401, { ok: false, error: 'Unauthorized — valid X-Backup-Token required' });
      const root = userRoot(user.user_id);

      if (pathname === '/api/progress') {
        const body = JSON.parse((await readBodyBuffer(req, 65536)).toString('utf8') || '{}');
        fs.writeFileSync(path.join(root, 'reports', 'live_status.json'), JSON.stringify({
          status: String(body.status || 'running'), phase: String(body.phase || ''),
          current_file: String(body.current_file || ''),
          uploaded: parseInt(body.uploaded || 0, 10) || 0,
          skipped: parseInt(body.skipped || 0, 10) || 0,
          failed: parseInt(body.failed || 0, 10) || 0,
          updated_at: new Date().toISOString(),
        }));
        return sendJson(res, 200, { ok: true });
      }

      if (pathname === '/upload/json') {
        const body = JSON.parse((await readBodyBuffer(req, 50 * 1024 * 1024)).toString('utf8') || '{}');
        const category = String(body.category || '').trim().toLowerCase();
        if (!category || body.data === undefined) return sendJson(res, 400, { ok: false, error: 'Missing category or data' });
        let data = body.data;
        if (category === 'contacts' && Array.isArray(data)) data = cleanContacts(data);
        const subdir = JSON_CATEGORY_DIRS[category] || 'other';
        const ts = tsStamp(), fname = `${category}_${ts}.json`;
        const dest = path.join(root, subdir, fname);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        const payload = { category, device: body.device || 'unknown', received_at: new Date().toISOString(), count: Array.isArray(data) ? data.length : 1, data };
        const content = JSON.stringify(payload, null, 2);
        fs.writeFileSync(dest, content, 'utf8');
        if (category === 'contacts' && Array.isArray(data) && data.length) writeVcf(data, path.join(root, subdir, `contacts_${ts}.vcf`));
        const sha = crypto.createHash('sha256').update(content).digest('hex');
        appendManifest(root, sha, `${subdir}/${fname}`);
        appendActivity(root, user.user_id, user.username, 'upload_json', `${subdir}/${fname} (${payload.count} records)`);
        return sendJson(res, 200, { ok: true, saved: fname, category: subdir, count: payload.count, sha256: sha });
      }

      const rawBuf = await readBodyBuffer(req);
      const { fields, file } = parseMultipart(rawBuf, req.headers['content-type'] || '');
      if (!file || !file.filename) return sendJson(res, 400, { ok: false, error: 'Missing file' });
      const clientSha = String(fields.sha256 || '').trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(clientSha)) return sendJson(res, 400, { ok: false, error: 'Invalid sha256' });
      const ext = path.extname(file.filename).toLowerCase();
      if (!ALLOWED_EXTS.has(ext)) return sendJson(res, 415, { ok: false, error: `Unsupported extension: ${ext}` });
      const manifest = loadManifest(root);
      if (manifest.has(clientSha)) return sendJson(res, 200, { ok: true, duplicate: true, saved: manifest.get(clientSha) });
      const serverSha = crypto.createHash('sha256').update(file.data).digest('hex');
      if (serverSha !== clientSha) return sendJson(res, 422, { ok: false, error: 'SHA-256 mismatch' });
      const subdir = FILE_CATEGORY_DIRS[String(fields.category || 'Other').trim()] || 'other';
      const ts = tsStamp(), stored = `${ts}_${crypto.randomBytes(4).toString('hex')}_${safeName(file.filename)}`;
      const dest = path.join(root, subdir, stored);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, file.data);
      appendManifest(root, serverSha, `${subdir}/${stored}`);
      appendCsv(root, {
        timestamp: ts, original_name: safeName(file.filename), saved_name: stored, category: subdir,
        size_bytes: file.data.length, orig_size: fields.orig_size || file.data.length,
        sha256: serverSha, client_mtime: fields.mtime || '', orig_path: fields.orig_path || '',
      });
      appendActivity(root, user.user_id, user.username, 'upload_file', `${subdir}/${stored} (${Math.round(file.data.length / 1024)} KB)`);
      return sendJson(res, 200, { ok: true, saved: stored, category: subdir, sha256: serverSha });
    }

    // Session-protected routes
    const user = parseSession(req.headers.cookie || '');
    if (!user) {
      if (pathname.startsWith('/api/')) return sendJson(res, 401, { ok: false, error: 'Unauthorized' });
      return redirect(res, '/login');
    }
    const root = userRoot(user.user_id);
    const { groups, totalFiles, totalMb } = collectGroups(root);

    if (method === 'POST' && pathname === '/account/rotate-token') {
      const users = loadUsers();
      if (users[user.username]) {
        users[user.username].backup_token = crypto.randomBytes(18).toString('base64url');
        saveUsers(users);
        appendActivity(root, user.user_id, user.username, 'rotate_token', 'Rotated X-Backup-Token');
      }
      return redirect(res, '/');
    }

    if (method === 'POST' && pathname === '/account/delete-all') {
      if (fs.existsSync(root)) fs.rmSync(root, { recursive: true, force: true });
      fs.mkdirSync(path.join(root, 'reports'), { recursive: true });
      appendActivity(root, user.user_id, user.username, 'delete_all', 'Purged all user vault data');
      return redirect(res, '/?deleted=1');
    }

    if (pathname === '/api/me') return sendJson(res, 200, { username: user.username, user_id: user.user_id });

    if (pathname === '/api/status') {
      const sp = path.join(root, 'reports', 'live_status.json');
      if (!fs.existsSync(sp)) return sendJson(res, 200, { status: 'idle', active: false });
      try {
        const d = JSON.parse(fs.readFileSync(sp, 'utf8'));
        d.active = d.status === 'running' && (Date.now() - Date.parse(d.updated_at || '')) / 1000 < 120;
        return sendJson(res, 200, d);
      } catch (_) { return sendJson(res, 200, { status: 'idle', active: false }); }
    }

    if (pathname === '/download/zip') {
      const sub = String(parsed.query.category || '').trim();
      if (sub && (sub.includes('..') || sub.startsWith('/'))) return sendJson(res, 400, { error: 'Bad path' });
      const targetDir = sub ? path.resolve(root, sub) : root;
      if (!targetDir.startsWith(root)) return sendJson(res, 403, { error: 'Forbidden' });
      const files = walkFiles(targetDir, root);
      const zipBuf = buildZipBuffer(files);
      const zname = sub ? `${user.username}_${sub.replace(/\//g, '_')}.zip` : `${user.username}_backup_${tsStamp()}.zip`;
      appendActivity(root, user.user_id, user.username, 'download_zip', sub || 'all');
      res.writeHead(200, { 'Content-Type': 'application/zip', 'Content-Disposition': `attachment; filename="${zname}"` });
      return res.end(zipBuf);
    }

    if (pathname.startsWith('/download/')) {
      const rel = pathname.slice('/download/'.length);
      if (rel.includes('..') || rel.startsWith('/')) return sendJson(res, 400, { error: 'Bad path' });
      const target = path.resolve(root, rel);
      if (!target.startsWith(root + path.sep) || !fs.existsSync(target) || !fs.statSync(target).isFile()) {
        return sendJson(res, 404, { error: 'Not found' });
      }
      const ext = path.extname(target).toLowerCase();
      res.writeHead(200, { 'Content-Type': MIME_MAP[ext] || 'application/octet-stream', 'Content-Disposition': `attachment; filename="${path.basename(target)}"` });
      return fs.createReadStream(target).pipe(res);
    }

    if (pathname.startsWith('/api/preview/')) {
      const rel = pathname.slice('/api/preview/'.length);
      const target = path.resolve(root, rel);
      if (!target.startsWith(root + path.sep) || !fs.existsSync(target)) return sendJson(res, 404, { error: 'Not found' });
      const txt = fs.readFileSync(target, 'utf8');
      if (target.endsWith('.json')) { try { return sendJson(res, 200, JSON.parse(txt)); } catch (_) {} }
      return sendJson(res, 200, { text: txt.slice(0, 50000) });
    }

    // EXIF API
    if (pathname === '/api/exif') {
      const items = [];
      for (const sub of ['camera_dcim', 'pictures', 'screenshots', 'wallpapers', 'whatsapp', 'telegram', 'recovery/photos']) {
        const d = path.join(root, sub);
        if (!fs.existsSync(d)) continue;
        for (const fn of fs.readdirSync(d).sort().reverse()) {
          const ext = path.extname(fn).toLowerCase();
          if (!['.jpg', '.jpeg', '.png', '.webp'].includes(ext)) continue;
          const fp = path.join(d, fn);
          const st = fs.statSync(fp);
          if (!st.isFile()) continue;
          const exif = (ext === '.jpg' || ext === '.jpeg') ? parseJpegExif(fs.readFileSync(fp)) : { camera: '', taken_at: '', lat: null, lon: null };
          items.push({
            category: sub, name: fn, url: `/download/${sub}/${fn}`,
            camera: exif.camera, taken_at: exif.taken_at || st.mtime.toISOString().slice(0, 19).replace('T', ' '),
            lat: exif.lat, lon: exif.lon, resolution: '',
          });
          if (items.length >= 400) break;
        }
        if (items.length >= 400) break;
      }
      items.sort((a, b) => (a.lat === null) - (b.lat === null));
      return sendJson(res, 200, { items, with_gps: items.filter((i) => i.lat !== null).length });
    }

    // Analytics API
    if (pathname === '/api/analytics') {
      const latest = (sub) => {
        const d = path.join(root, sub);
        if (!fs.existsSync(d)) return [];
        const js = fs.readdirSync(d).filter((f) => f.endsWith('.json')).sort().reverse();
        if (!js.length) return [];
        try { return JSON.parse(fs.readFileSync(path.join(d, js[0]), 'utf8')).data || []; } catch (_) { return []; }
      };
      const nameMap = {};
      for (const c of latest('contacts')) {
        const k = String(c.number || '').replace(/\D/g, '').slice(-10);
        if (k && c.name && c.name !== 'Unknown') nameMap[k] = c.name;
      }
      const smsOut = latest('sms').map((s) => {
        const addr = String(s.address || s.number || ''), k = addr.replace(/\D/g, '').slice(-10);
        return { kind: 'sms', number: addr, name: nameMap[k] || '', direction: String(s.type || 'sms').toLowerCase(), date: String(s.received || s.date || ''), body: String(s.body || ''), duration: 0 };
      });
      const callsOut = latest('call_logs').map((c) => {
        const num = String(c.phone_number || c.number || ''), k = num.replace(/\D/g, '').slice(-10);
        const dur = parseInt(c.duration || '0', 10) || 0;
        return { kind: 'call', number: num, name: String(c.name || nameMap[k] || ''), direction: String(c.type || 'call').toLowerCase(), date: String(c.date || ''), body: `Duration: ${dur}s`, duration: dur };
      });
      const freq = {};
      for (const r of [...smsOut, ...callsOut]) {
        const k = r.number.replace(/\D/g, '').slice(-10) || r.number || 'unknown';
        freq[k] = freq[k] || { number: r.number, name: r.name, sms: 0, calls: 0, duration: 0 };
        if (r.kind === 'sms') freq[k].sms++; else { freq[k].calls++; freq[k].duration += r.duration; }
      }
      const top = Object.values(freq).sort((a, b) => (b.sms + b.calls) - (a.sms + a.calls)).slice(0, 15);
      return sendJson(res, 200, { sms_count: smsOut.length, calls_count: callsOut.length, total_call_seconds: callsOut.reduce((a, b) => a + b.duration, 0), top_contacts: top, records: [...smsOut, ...callsOut].slice(0, 1500) });
    }

    // Raw Image Carving API
    if (method === 'POST' && pathname === '/api/carve') {
      const rawBuf = await readBodyBuffer(req, 150 * 1024 * 1024);
      const { file } = parseMultipart(rawBuf, req.headers['content-type'] || '');
      const data = file ? file.data : rawBuf;
      const carved = [], manifest = loadManifest(root), ts = tsStamp();
      const saveCarved = (blob, ext) => {
        if (blob.length < 1024 || blob.length > 50 * 1024 * 1024) return;
        const sha = crypto.createHash('sha256').update(blob).digest('hex');
        if (manifest.has(sha)) return;
        const fn = `carved_${ts}_${crypto.randomBytes(3).toString('hex')}.${ext}`;
        const dest = path.join(root, 'recovery/photos', fn);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, blob);
        manifest.set(sha, `recovery/photos/${fn}`);
        appendManifest(root, sha, `recovery/photos/${fn}`);
        carved.push({ name: fn, size_kb: Math.round(blob.length / 102.4) / 10, sha256: sha });
      };
      const jpgStart = Buffer.from([0xff, 0xd8, 0xff]), jpgEnd = Buffer.from([0xff, 0xd9]);
      let pos = 0;
      while (carved.length < 200) {
        const s = data.indexOf(jpgStart, pos); if (s === -1) break;
        const e = data.indexOf(jpgEnd, s + 3); if (e === -1 || e - s > 20 * 1024 * 1024) { pos = s + 3; continue; }
        saveCarved(data.subarray(s, e + 2), 'jpg'); pos = e + 2;
      }
      const pngStart = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), pngEnd = Buffer.from([0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);
      pos = 0;
      while (carved.length < 250) {
        const s = data.indexOf(pngStart, pos); if (s === -1) break;
        const e = data.indexOf(pngEnd, s + 8); if (e === -1 || e - s > 20 * 1024 * 1024) { pos = s + 8; continue; }
        saveCarved(data.subarray(s, e + pngEnd.length), 'png'); pos = e + pngEnd.length;
      }
      appendActivity(root, user.user_id, user.username, 'raw_carve', `${carved.length} carved`);
      return sendJson(res, 200, { ok: true, count: carved.length, carved });
    }

    // Report (HTML or JSON)
    if (pathname === '/report') {
      const manifest = loadManifest(root);
      const rep = { user: user.username, user_id: user.user_id, generated: new Date().toISOString().slice(0, 19).replace('T', ' '), totals: { files: totalFiles, size_mb: totalMb, known_hashes: manifest.size, active_categories: Object.values(groups).filter((g) => g.count > 0).length, categories: ALL_SUBDIRS.length }, categories: groups };
      const wantsHtml = parsed.query.format !== 'json' && String(req.headers.accept || '').includes('text/html');
      if (!wantsHtml) return sendJson(res, 200, rep);
      const act = loadActivity(root, 20);
      const rowsHtml = Object.entries(groups).map(([sub, info]) => `<tr><td style="text-transform:capitalize">${esc(sub.replace(/_/g, ' '))}</td><td class="tabular">${info.count}</td><td class="tabular">${info.size_mb} MB</td><td class="mono">${esc(info.last_upload || '—')}</td><td>${info.count ? `<a href="/viewer?category=${encodeURIComponent(sub)}">Open</a>` : ''}</td></tr>`).join('');
      const actHtml = act.length ? `<section class="panel"><div class="panel-head"><div class="panel-title">Recent activity</div></div><table class="data-table" style="margin-top:12px"><thead><tr><th>Time</th><th>Event</th><th>Detail</th></tr></thead><tbody>${act.map((ev) => `<tr><td class="mono">${esc(String(ev.timestamp || '').slice(0, 19).replace('T', ' '))}</td><td class="mono">${esc(ev.action)}</td><td class="wrap">${esc(ev.detail)}</td></tr>`).join('')}</tbody></table></section>` : '';
      return sendHtml(res, 200, wrapPage({
        title: 'Audit Report', crumb: 'Audit Report', nav: 'report', user, groups, grandCount: totalFiles,
        topbarRight: `<a class="btn btn-secondary" href="/report?format=json">JSON</a>`,
        bodyHtml: `<div class="page-head"><div><h1>Acquisition audit</h1><p>Integrity summary for ${esc(user.username)} · generated ${esc(rep.generated)}</p></div></div>
          <section class="stats" style="display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:18px">
            <div class="stat"><div class="stat-lbl">Artifacts</div><div class="stat-val tabular">${rep.totals.files}</div></div>
            <div class="stat"><div class="stat-lbl">Storage</div><div class="stat-val tabular">${rep.totals.size_mb} MB</div></div>
            <div class="stat"><div class="stat-lbl">SHA-256 hashes</div><div class="stat-val tabular">${rep.totals.known_hashes}</div></div>
            <div class="stat"><div class="stat-lbl">Active categories</div><div class="stat-val tabular">${rep.totals.active_categories} / ${rep.totals.categories}</div></div>
          </section>
          <section class="panel" style="margin-bottom:18px"><div class="panel-head"><div class="panel-title">Categories</div></div><table class="data-table" style="margin-top:12px"><thead><tr><th>Category</th><th>Files</th><th>Size</th><th>Last upload</th><th></th></tr></thead><tbody>${rowsHtml}</tbody></table></section>${actHtml}`,
      }));
    }

    // Viewer (/viewer)
    if (pathname === '/viewer') {
      const selected = String(parsed.query.category || 'camera_dcim');
      const d = path.join(root, selected);
      const files = fs.existsSync(d) ? fs.readdirSync(d).map((name) => {
        const fp = path.join(d, name), st = fs.statSync(fp);
        return st.isFile() ? { name, ext: path.extname(name).toLowerCase().slice(1), size_kb: Math.round(st.size / 102.4) / 10, mtime: st.mtimeMs } : null;
      }).filter(Boolean).sort((a, b) => b.mtime - a.mtime) : [];
      const sideLinks = VIEWER_SECTIONS.map(([title, dirs]) => `<div class="side-sec">${esc(title)}</div>` + dirs.map((sub) => `<a class="side-link ${sub === selected ? 'active' : ''}" href="/viewer?category=${encodeURIComponent(sub)}"><span>${esc(sub.replace(/_/g, ' '))}</span><span class="pill">${(groups[sub] && groups[sub].count) || 0}</span></a>`).join('')).join('');
      const cards = files.length ? files.map((it) => {
        let prev = `<div style="height:130px;display:flex;align-items:center;justify-content:center;font-size:1.8rem;background:var(--bg-muted)">📄</div>`;
        if (['jpg', 'jpeg', 'png', 'webp', 'gif', 'bmp', 'heic'].includes(it.ext)) prev = `<img src="/download/${esc(selected)}/${esc(it.name)}" loading="lazy" onclick="openImg('/download/${esc(selected)}/${esc(it.name)}')" style="width:100%;height:130px;object-fit:cover;cursor:pointer;display:block">`;
        else if (['mp4', 'mov', 'webm', '3gp', 'm4v'].includes(it.ext)) prev = `<video controls preload="metadata" style="width:100%;height:130px;background:#09090b;display:block"><source src="/download/${esc(selected)}/${esc(it.name)}"></video>`;
        else if (['mp3', 'm4a', 'wav', 'ogg', 'opus'].includes(it.ext)) prev = `<div style="padding:18px 8px;background:var(--bg-subtle)"><audio controls preload="none" style="width:100%"><source src="/download/${esc(selected)}/${esc(it.name)}"></audio></div>`;
        else if (it.ext === 'json') prev = `<div onclick="loadJson('${esc(selected)}/${esc(it.name)}')" style="height:110px;display:flex;flex-direction:column;align-items:center;justify-content:center;background:var(--bg-subtle);cursor:pointer;font-size:.76rem;font-weight:600">📋 Click to view records</div>`;
        return `<div class="v-card" data-name="${esc(it.name.toLowerCase())}">${prev}<div style="padding:8px 10px;font-size:.72rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" class="mono">${esc(it.name)}</div><div style="display:flex;justify-content:space-between;padding:0 10px 8px;font-size:.72rem"><span style="color:var(--text-muted)">${it.size_kb} KB</span><a href="/download/${esc(selected)}/${esc(it.name)}" download>Download</a></div></div>`;
      }).join('') : `<div style="grid-column:1/-1;padding:40px;text-align:center;color:var(--text-muted);border:1px dashed var(--border-strong);border-radius:var(--radius-lg)">No files in <strong>${esc(selected)}</strong> yet.</div>`;
      return sendHtml(res, 200, wrapPage({
        title: 'Data Explorer', crumb: 'Data Explorer', nav: 'explorer', user, groups, grandCount: totalFiles,
        extraCss: `.v-shell{display:grid;grid-template-columns:220px minmax(0,1fr);gap:18px}.v-side{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-lg);padding:12px;height:fit-content}.side-sec{font-size:.66rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--text-muted);margin:10px 8px 4px}.side-link{display:flex;justify-content:space-between;align-items:center;padding:6px 8px;border-radius:var(--radius-sm);font-size:.78rem;color:var(--text-secondary)}.side-link:hover{background:var(--bg-muted);color:var(--text)}.side-link.active{background:var(--accent);color:var(--accent-fg);font-weight:600}.pill{font-family:var(--font-mono);font-size:.68rem;opacity:.8}.v-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:12px}.v-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-md);overflow:hidden}@media(max-width:860px){.v-shell{grid-template-columns:1fr}}`,
        topbarRight: `<a class="btn btn-primary" href="/download/zip?category=${encodeURIComponent(selected)}">Category ZIP</a>`,
        bodyHtml: `<div class="v-shell"><aside class="v-side">${sideLinks}</aside><div><div class="page-head"><div><h1>${esc(selected.replace(/_/g, ' '))}</h1><p>${files.length} artifact(s) · /${esc(selected)}</p></div><input id="vf" class="input" placeholder="Filter filenames…" oninput="document.querySelectorAll('.v-card').forEach(c=>c.style.display=c.dataset.name.includes(this.value.toLowerCase())?'':'none')" style="width:230px"></div><div class="v-grid">${cards}</div><div id="jv" class="panel" style="display:none;margin-top:16px;overflow-x:auto"></div></div></div><div id="imgMod" class="modal" onclick="this.classList.remove('open')"><img id="imgModSrc" style="max-width:92vw;max-height:86vh;border-radius:8px"></div>`,
        script: `function openImg(s){document.getElementById('imgModSrc').src=s;document.getElementById('imgMod').classList.add('open');}async function loadJson(p){const b=document.getElementById('jv');b.style.display='block';b.innerHTML='Loading…';const r=await fetch('/api/preview/'+encodeURI(p));const d=await r.json();const rows=Array.isArray(d.data)?d.data:[d];if(!rows.length||typeof rows[0]!=='object'){b.innerHTML='<pre class="mono" style="font-size:.75rem">'+JSON.stringify(d,null,2)+'</pre>';return;}const cols=[...new Set(rows.slice(0,40).flatMap(x=>Object.keys(x||{})))].slice(0,8);b.innerHTML='<div style="display:flex;justify-content:space-between;margin-bottom:8px"><strong>'+p+' ('+rows.length+')</strong><button class="btn btn-sm btn-secondary" onclick="document.getElementById(\\'jv\\').style.display=\\'none\\'">Close</button></div><table class="data-table"><thead><tr>'+cols.map(c=>'<th>'+c+'</th>').join('')+'</tr></thead><tbody>'+rows.slice(0,400).map(x=>'<tr>'+cols.map(c=>'<td>'+String((x&&x[c])??'').replace(/</g,'&lt;').slice(0,120)+'</td>').join('')+'</tr>').join('')+'</tbody></table>';b.scrollIntoView({behavior:'smooth'});}`,
      }));
    }

    // Gallery (/files)
    if (pathname === '/files') {
      const imgs = [];
      for (const d of ['camera_dcim', 'pictures', 'screenshots', 'wallpapers', 'whatsapp', 'telegram', 'recovery/photos']) {
        for (const fn of ((groups[d] && groups[d].files) || [])) {
          if (/\.(jpe?g|png|webp|gif|bmp)$/i.test(fn)) imgs.push({ d, fn });
        }
      }
      const grid = imgs.length ? imgs.map(({ d, fn }) => `<div class="panel" style="padding:8px"><a href="/download/${esc(d)}/${esc(fn)}" target="_blank"><img src="/download/${esc(d)}/${esc(fn)}" loading="lazy" style="width:100%;height:160px;object-fit:cover;border-radius:6px;display:block"></a><div class="mono" style="font-size:.7rem;margin-top:6px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(fn)}</div></div>`).join('') : `<div class="panel" style="grid-column:1/-1;text-align:center;color:var(--text-muted);padding:40px">No photos received yet.</div>`;
      return sendHtml(res, 200, wrapPage({
        title: 'Media Gallery', crumb: 'Media Gallery', nav: 'gallery', user, groups, grandCount: totalFiles,
        extraCss: `.mg-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:12px}`,
        bodyHtml: `<div class="page-head"><div><h1>Media Gallery</h1><p>${imgs.length} recent photo(s) across camera, messaging &amp; recovery.</p></div></div><div class="mg-grid">${grid}</div>`,
      }));
    }

    // EXIF & GPS Map (/map)
    if (pathname === '/map') {
      return sendHtml(res, 200, wrapPage({
        title: 'EXIF & GPS Map', crumb: 'EXIF & GPS Map', nav: 'map', user, groups, grandCount: totalFiles,
        extraHead: `<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"><script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>`,
        extraCss: `.map-stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}#map{height:430px;border-radius:var(--radius-md);border:1px solid var(--border);z-index:1;background:var(--bg-muted)}.exif-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(225px,1fr));gap:12px;margin-top:14px}.exif-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-md);overflow:hidden}@media(max-width:760px){.map-stats{grid-template-columns:repeat(2,minmax(0,1fr))}}`,
        bodyHtml: `<div class="page-head"><div><h1>EXIF Metadata &amp; GPS Map</h1><p id="gs">Scanning photos…</p></div><div class="seg-ctrl"><button class="seg-btn active" id="ba" onclick="sf('all')">All Photos</button><button class="seg-btn" id="bg" onclick="sf('gps')">GPS Tagged Only</button></div></div>
          <section class="map-stats"><div class="stat"><div class="stat-lbl">Photos Scanned</div><div id="eT" class="stat-val tabular">0</div></div><div class="stat"><div class="stat-lbl">GPS Tagged</div><div id="eG" class="stat-val tabular" style="color:#059669">0</div></div><div class="stat"><div class="stat-lbl">Camera Models</div><div id="eC" class="stat-val tabular">0</div></div><div class="stat"><div class="stat-lbl">Without GPS</div><div id="eN" class="stat-val tabular">0</div></div></section>
          <section class="panel"><div id="map"></div></section><div id="eg" class="exif-grid"></div>`,
        script: `let ITEMS=[],F='all',M=null;function sf(m){F=m;ba.classList.toggle('active',m==='all');bg.classList.toggle('active',m==='gps');rr();}function rr(){const s=F==='gps'?ITEMS.filter(i=>i.lat!==null):ITEMS;eg.innerHTML=s.length?s.map(i=>'<div class="exif-card"><a href="'+i.url+'" target="_blank"><img src="'+i.url+'" loading="lazy" style="width:100%;height:145px;object-fit:cover;display:block"></a><div style="padding:10px;font-size:.73rem"><div style="font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">'+i.name+'</div><div style="color:var(--text-muted)">'+(i.camera||'Unknown camera')+'</div><div class="mono" style="color:var(--text-muted)">'+i.taken_at+'</div><div class="mono" style="margin-top:4px">'+(i.lat!==null?(i.lat+', '+i.lon):'No GPS tag')+'</div></div></div>').join(''):'<div class="panel" style="grid-column:1/-1;text-align:center;color:var(--text-muted);padding:32px">No matching photos found.</div>';}(async()=>{const d=await(await fetch('/api/exif')).json();ITEMS=d.items||[];const gc=d.with_gps||0;eT.innerText=ITEMS.length;eG.innerText=gc;eC.innerText=new Set(ITEMS.map(x=>x.camera).filter(Boolean)).size;eN.innerText=Math.max(0,ITEMS.length-gc);gs.innerText=ITEMS.length+' photo(s) indexed · '+gc+' plotted on map.';if(typeof L!=='undefined'){M=L.map('map').setView([20.5937,78.9629],4);L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',{maxZoom:19,attribution:'© OpenStreetMap'}).addTo(M);const b=[];for(const i of ITEMS){if(i.lat!==null){b.push([i.lat,i.lon]);L.marker([i.lat,i.lon]).addTo(M).bindPopup('<b>'+i.name+'</b><br>'+i.taken_at);}}if(b.length)M.fitBounds(b,{padding:[30,30]});}rr();})();`,
      }));
    }

    // Comms Analytics (/analytics)
    if (pathname === '/analytics') {
      return sendHtml(res, 200, wrapPage({
        title: 'Comms Analytics', crumb: 'Comms Analytics', nav: 'analytics', user, groups, grandCount: totalFiles,
        extraCss: `.a-stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}@media(max-width:760px){.a-stats{grid-template-columns:repeat(2,minmax(0,1fr))}}`,
        bodyHtml: `<div class="page-head"><div><h1>SMS &amp; Call Log Analytics</h1><p>Filter communications by number, contact name, type, or duration.</p></div></div>
          <section class="a-stats"><div class="stat"><div class="stat-lbl">Total SMS</div><div id="aS" class="stat-val tabular">0</div></div><div class="stat"><div class="stat-lbl">Total Calls</div><div id="aC" class="stat-val tabular">0</div></div><div class="stat"><div class="stat-lbl">Call Duration</div><div id="aD" class="stat-val tabular">0m</div></div><div class="stat"><div class="stat-lbl">Top Contacts</div><div id="aT" class="stat-val tabular">0</div></div></section>
          <section class="panel" style="margin-bottom:14px"><div class="panel-title" style="margin-bottom:8px">Top Contacted Numbers</div><div id="tl" style="display:flex;gap:8px;flex-wrap:wrap"></div></section>
          <section class="panel"><div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px"><input id="qn" class="input" placeholder="Search number, name, or message…" oninput="ar()" style="flex:1;min-width:200px"><select id="qk" class="input" onchange="ar()"><option value="">All</option><option value="sms">SMS only</option><option value="call">Calls only</option></select><input id="qd" class="input" type="number" min="0" placeholder="Min duration (s)" oninput="ar()" style="width:150px"></div><div style="overflow-x:auto"><table class="data-table"><thead><tr><th>Kind</th><th>Direction</th><th>Number</th><th>Date</th><th>Details</th></tr></thead><tbody id="tb"></tbody></table></div></section>`,
        script: `let R=[];function ar(){const q=qn.value.toLowerCase(),k=qk.value,md=parseInt(qd.value||'0',10);tb.innerHTML=R.filter(r=>(!k||r.kind===k)&&r.duration>=md&&(!q||(r.number+' '+r.name+' '+r.body).toLowerCase().includes(q))).slice(0,400).map(r=>'<tr><td class="mono">'+r.kind.toUpperCase()+'</td><td class="mono">'+r.direction+'</td><td><strong>'+r.name+'</strong> <span class="mono">'+r.number+'</span></td><td class="mono">'+r.date+'</td><td class="wrap">'+r.body.replace(/</g,'&lt;').slice(0,120)+'</td></tr>').join('')||'<tr><td colspan="5">No matching records.</td></tr>';}(async()=>{const d=await(await fetch('/api/analytics')).json();aS.innerText=d.sms_count||0;aC.innerText=d.calls_count||0;aD.innerText=Math.round((d.total_call_seconds||0)/60)+'m';aT.innerText=(d.top_contacts||[]).length;tl.innerHTML=(d.top_contacts||[]).map(t=>'<button class="btn btn-secondary btn-sm" onclick="qn.value=\\''+(t.number||'').replace(/'/g,'')+'\\';ar()">'+(t.name||t.number)+' ('+(t.sms+t.calls)+')</button>').join('');R=d.records||[];ar();})();`,
      }));
    }

    // Raw Image Carver (/carve)
    if (pathname === '/carve') {
      return sendHtml(res, 200, wrapPage({
        title: 'Raw Image Carver', crumb: 'Raw Image Carver', nav: 'carve', user, groups, grandCount: totalFiles,
        bodyHtml: `<div class="page-head"><div><h1>Raw Storage / SD Image Carver</h1><p>Upload a raw <code>.img</code>, <code>.dd</code>, or <code>.raw</code> dump (up to 150 MB) to carve deleted JPEG &amp; PNG photos into <code>recovery/photos/</code>.</p></div></div>
          <section class="panel"><form id="cf" onsubmit="rc(event)" style="display:flex;gap:10px;flex-wrap:wrap;align-items:center"><input type="file" name="file" required class="input" style="padding-top:6px"><button type="submit" class="btn btn-primary">Start File Carving</button></form><div id="co" style="margin-top:14px;font-size:.84rem"></div></section>`,
        script: `async function rc(e){e.preventDefault();co.innerText='Scanning binary signatures…';const d=await(await fetch('/api/carve',{method:'POST',body:new FormData(cf)})).json();co.innerHTML=d.ok?('<strong>Carved '+d.count+' file(s)</strong> into <code>recovery/photos/</code>. <a href="/viewer?category=recovery/photos" style="text-decoration:underline">Open Recovery Viewer →</a>'):('Error: '+d.error);}`,
      }));
    }

    // Restore Vault (/restore)
    if (pathname === '/restore') {
      const cdir = path.join(root, 'contacts'), adir = path.join(root, 'apks');
      const vcfs = fs.existsSync(cdir) ? fs.readdirSync(cdir).filter((f) => f.endsWith('.vcf')).sort().reverse() : [];
      const apks = fs.existsSync(adir) ? fs.readdirSync(adir).filter((f) => f.endsWith('.apk')).sort() : [];
      return sendHtml(res, 200, wrapPage({
        title: 'Restore Vault', crumb: 'Restore Vault', nav: 'restore', user, groups, grandCount: totalFiles,
        extraCss: `.rs-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin-top:14px}@media(max-width:960px){.rs-grid{grid-template-columns:1fr}}`,
        bodyHtml: `<div class="page-head"><div><h1>Restore Contacts, APKs &amp; Media</h1><p>Download verified backup artifacts or run wired USB restore locally via <code>cd adb && ./start.sh</code>.</p></div></div>
          <div class="panel" style="margin-bottom:14px;font-size:.82rem;color:var(--text-secondary)"><strong>Cloud Hosting Note:</strong> Direct USB ADB restore requires a physical USB cable plugged into your computer. To restore directly over USB, run <code>cd adb && ./start.sh</code> on your laptop and open <code>http://localhost:8019/restore</code>.</div>
          <div class="rs-grid">
            <section class="panel"><div class="panel-title">Contacts (.vcf)</div><p style="font-size:.8rem;color:var(--text-muted);margin:8px 0 12px">${vcfs.length} card(s) available.</p>${vcfs.length ? `<a class="btn btn-primary" href="/download/contacts/${esc(vcfs[0])}" download>Download Latest .vcf</a>` : '<span style="font-size:.8rem;color:var(--text-muted)">No .vcf yet.</span>'}</section>
            <section class="panel"><div class="panel-title">APK Packages</div><p style="font-size:.8rem;color:var(--text-muted);margin:8px 0 12px">${apks.length} package(s) archived.</p>${apks.length ? `<a class="btn btn-primary" href="/download/zip?category=apks">Download APKs (ZIP)</a>` : '<span style="font-size:.8rem;color:var(--text-muted)">No APKs yet.</span>'}</section>
            <section class="panel"><div class="panel-title">Full Vault Archive</div><p style="font-size:.8rem;color:var(--text-muted);margin:8px 0 12px">${totalFiles} total artifact(s) (${totalMb} MB).</p><a class="btn btn-primary" href="/download/zip">Download Full ZIP</a></section>
          </div>`,
      }));
    }

    // ADB USB Backup info page (/adb)
    if (pathname === '/adb') {
      return sendHtml(res, 200, wrapPage({
        title: 'ADB USB Backup', crumb: 'ADB USB Backup', nav: 'adb', user, groups, grandCount: totalFiles,
        bodyHtml: `<div class="page-head"><div><h1>ADB Wired USB Backup</h1><p>Direct USB acquisition for all 22 categories (including full stored Android logs).</p></div></div>
          <section class="panel">
            <div class="panel-title" style="margin-bottom:8px">Running on Cloud Node.js Hosting (afforise.com)</div>
            <p style="font-size:.86rem;color:var(--text-secondary);line-height:1.6;margin-bottom:14px">Because this web vault is hosted online on GoDaddy, it cannot detect a USB cable plugged into your laptop. For <strong>wireless backups</strong> use your ESP32 or Termux command on <a href="/" style="text-decoration:underline">Overview</a>. For <strong>wired USB ADB backups &amp; restores</strong>, run the local ADB suite on your computer:</p>
            <pre class="mono" style="background:var(--bg-subtle);border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px;font-size:.8rem">cd adb\n./start.sh\n# Open http://localhost:8019/adb</pre>
          </section>`,
      }));
    }

    // Overview Dashboard (/)
    const baseUrl = getBaseUrl(req);
    const cmd = `SERVER_URL="${baseUrl}" BACKUP_TOKEN="${user.backup_token}" bash <(curl -fsSL "${baseUrl}/payloads/backup.sh") --menu`;
    const activeCats = Object.values(groups).filter((g) => g.count > 0).length;
    const act = loadActivity(root, 12);
    const catCards = Object.entries(groups).map(([sub, info]) => {
      const rec = info.files.slice(0, 3).map((f) => `<li class="mono" style="list-style:none;font-size:.7rem;color:var(--text-muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(f)}</li>`).join('');
      return `<div class="panel" style="padding:16px;display:flex;flex-direction:column;gap:8px"><div style="display:flex;justify-content:space-between;align-items:center"><strong style="font-size:.86rem;text-transform:capitalize">${esc(sub.replace(/_/g, ' '))}</strong><span class="mono" style="font-size:.72rem;color:var(--text-muted)">${info.size_mb} MB</span></div><div style="font-size:1.5rem;font-weight:700" class="tabular">${info.count}</div>${rec ? `<ul style="border-top:1px solid var(--border);padding-top:6px">${rec}</ul>` : ''}<div style="display:flex;justify-content:space-between;margin-top:auto;padding-top:8px;border-top:1px solid var(--border);font-size:.75rem"><a href="/viewer?category=${encodeURIComponent(sub)}" style="font-weight:600">Inspect →</a>${info.count ? `<a href="/download/zip?category=${encodeURIComponent(sub)}">ZIP</a>` : ''}</div></div>`;
    }).join('');
    const actTable = act.length ? `<section class="panel" style="margin-top:18px"><div class="panel-title" style="margin-bottom:10px">Recent Vault Activity</div><table class="data-table"><thead><tr><th>Timestamp</th><th>Event</th><th>Details</th></tr></thead><tbody>${act.map((ev) => `<tr><td class="mono">${esc(String(ev.timestamp || '').slice(0, 19).replace('T', ' '))} UTC</td><td class="mono">${esc(ev.action)}</td><td class="wrap">${esc(ev.detail)}</td></tr>`).join('')}</tbody></table></section>` : '';

    return sendHtml(res, 200, wrapPage({
      title: 'Overview', crumb: 'Overview', nav: 'overview', user, groups, grandCount: totalFiles,
      extraCss: `.o-stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}.o-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(225px,1fr));gap:12px}@media(max-width:900px){.o-stats{grid-template-columns:repeat(2,minmax(0,1fr))}}`,
      topbarRight: `<a class="btn btn-secondary" href="/download/zip">Export ZIP</a>`,
      bodyHtml: `<div class="page-head"><div><h1>Security &amp; Backup Overview</h1><p>Isolated endpoint acquisition, SHA-256 verification, and forensic recovery vault.</p></div><span class="sync-pill"><span class="pulse-dot"></span><span>Session live</span></span></div>
        ${parsed.query.deleted === '1' ? `<div class="panel" style="margin-bottom:14px;border-color:var(--border-strong)">All backed-up artifacts for <strong>${esc(user.username)}</strong> have been permanently purged.</div>` : ''}
        <div id="lp" class="panel" style="display:none;margin-bottom:14px"><div style="display:flex;justify-content:space-between;font-size:.82rem;font-weight:600"><span id="lpT">Backup running…</span><span id="lpS" class="mono"></span></div><div id="lpF" class="mono" style="font-size:.73rem;color:var(--text-muted);margin-top:4px"></div></div>
        <section class="o-stats">
          <div class="stat"><div class="stat-lbl">Vault Identity</div><div class="stat-val" style="font-size:1.25rem">${esc(user.username)}</div><div class="mono" style="font-size:.7rem;color:var(--text-muted)">${esc(user.user_id)}</div></div>
          <div class="stat"><div class="stat-lbl">Total Artifacts</div><div class="stat-val tabular">${totalFiles}</div></div>
          <div class="stat"><div class="stat-lbl">Storage Used</div><div class="stat-val tabular">${totalMb} MB</div></div>
          <div class="stat"><div class="stat-lbl">Active Categories</div><div class="stat-val tabular">${activeCats}</div></div>
        </section>
        <section class="panel" style="margin-bottom:18px">
          <div class="panel-title" style="margin-bottom:6px">Termux Quick-Backup Command</div>
          <p style="font-size:.78rem;color:var(--text-muted);margin-bottom:10px">Run in Termux on Android, or set <code>BACKUP_TOKEN="${esc(user.backup_token)}"</code> in <code>esp32/esp32_backup_trigger.ino</code>.</p>
          <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
            <code id="cmd" class="mono" style="flex:1;min-width:240px;background:var(--bg-subtle);border:1px solid var(--border);border-radius:var(--radius-sm);padding:9px 11px;font-size:.75rem;overflow-x:auto;white-space:nowrap">${esc(cmd)}</code>
            <button class="btn btn-primary" onclick="navigator.clipboard.writeText(document.getElementById('cmd').innerText);showToast('Command copied!')">Copy</button>
            <form method="POST" action="/account/rotate-token"><button class="btn btn-secondary" type="submit">Rotate Token</button></form>
            <form method="POST" action="/account/delete-all" onsubmit="return confirm('Permanently delete all vault data?')"><button class="btn btn-secondary" type="submit">Purge All</button></form>
          </div>
        </section>
        <div class="o-grid">${catCards}</div>${actTable}`,
      script: `async function pls(){try{const d=await(await fetch('/api/status')).json();if(d.active){lp.style.display='block';lpT.innerText='Live Backup · '+(d.phase||'Running');lpS.innerText='Uploaded: '+d.uploaded+' · Skipped: '+d.skipped+' · Failed: '+d.failed;lpF.innerText=d.current_file||'Scanning…';}else{lp.style.display='none';}}catch(e){}}pls();setInterval(pls,2500);`,
    }));
  } catch (err) {
    console.error('Server error:', err);
    if (!res.headersSent) sendJson(res, 500, { ok: false, error: 'Internal server error' });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`PixelVault Node.js server listening on http://${HOST}:${PORT}`);
});
