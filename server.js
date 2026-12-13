'use strict';

/*
 * Murzila Accounts — сервис аккаунтов.
 * Без внешних зависимостей: только Node.js 18+.
 * Запуск: node server.js  (порт 7300)
 *
 * Безопасность:
 *  - пароли: scrypt + соль на пользователя;
 *  - сессии: случайный токен, хранится на диске, отзывается;
 *  - 2FA: TOTP (RFC 6238), 10 одноразовых резервных кодов (хранятся хешами);
 *  - ограничение попыток входа.
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = Number(process.env.MURZILA_ACCOUNTS_PORT || 7300);
const HOST = process.env.MURZILA_ACCOUNTS_HOST || '0.0.0.0';
const ROOT = __dirname;
const DATA = path.join(ROOT, 'data');
const PUBLIC = path.join(ROOT, 'public');
const USERS = path.join(DATA, 'users.json');
const SESSIONS = path.join(DATA, 'sessions.json');
const AUDIT = path.join(DATA, 'audit.log');

fs.mkdirSync(DATA, { recursive: true });

function readJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}
function writeJson(file, value) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2));
  fs.renameSync(tmp, file);
}

let users = readJson(USERS, []);
let sessions = readJson(SESSIONS, {});

function saveUsers() { writeJson(USERS, users); }
function saveSessions() { writeJson(SESSIONS, sessions); }

function audit(event, data) {
  const line = JSON.stringify({ at: new Date().toISOString(), event, ...data }) + '\n';
  try { fs.appendFileSync(AUDIT, line); } catch {}
}

function id() { return crypto.randomBytes(12).toString('hex'); }
function now() { return new Date().toISOString(); }

function normalizeEmail(email) { return String(email || '').trim().toLowerCase(); }
function validEmail(email) { return /^[^\s@]+@[^\s@]+\.[a-zA-Zа-яА-Я]{2,}$/.test(email); }

function hashPassword(password, salt) {
  const s = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, s, 64).toString('hex');
  return { salt: s, hash };
}

function verifyPassword(password, user) {
  if (!user || !user.passHash || !user.passSalt) return false;
  const { hash } = hashPassword(password, user.passSalt);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(user.passHash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/* ---------- TOTP ---------- */

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0, value = 0; const out = [];
  for (const c of clean) {
    const v = B32.indexOf(c);
    if (v < 0) continue;
    value = (value << 5) | v; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function totp(secret, step) {
  const key = base32Decode(secret);
  const counter = Math.floor((step ?? Date.now() / 1000) / 30);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const mac = crypto.createHmac('sha1', key).update(buf).digest();
  const off = mac[mac.length - 1] & 15;
  const code = ((mac[off] & 127) << 24 | mac[off + 1] << 16 | mac[off + 2] << 8 | mac[off + 3]) % 1e6;
  return String(code).padStart(6, '0');
}
function verifyTotp(secret, code, window = 1) {
  const c = String(code || '').replace(/\D/g, '');
  if (c.length !== 6) return false;
  const nowStep = Date.now() / 1000;
  for (let i = -window; i <= window; i++) {
    if (totp(secret, nowStep + i * 30) === c) return true;
  }
  return false;
}
function newSecret() { return base32Encode(crypto.randomBytes(20)); }

/* ---------- резервные коды ---------- */

function newBackupCodes(n = 10) {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const list = [];
  for (let i = 0; i < n; i++) {
    let s = '';
    for (let j = 0; j < 8; j++) s += alphabet[crypto.randomInt(alphabet.length)];
    list.push(s.slice(0, 4) + '-' + s.slice(4));
  }
  return list;
}
function hashCode(code) {
  return crypto.createHash('sha256').update(String(code).replace(/[^A-Z0-9]/gi, '').toUpperCase()).digest('hex');
}

/* ---------- сессии и попытки ---------- */

const CHALLENGES = new Map();       // challenge -> { userId, expires }
const ATTEMPTS = new Map();         // key -> { count, until }

function newSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions[token] = { userId, createdAt: now(), seenAt: now() };
  saveSessions();
  return token;
}
function sessionUser(req) {
  const h = req.headers['authorization'] || '';
  const token = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
  const s = token && sessions[token];
  if (!s) return null;
  const u = users.find(x => x.id === s.userId);
  if (!u) return null;
  s.seenAt = now();
  return { user: u, token };
}
function dropSession(token) {
  if (sessions[token]) { delete sessions[token]; saveSessions(); }
}

function tooMany(key) {
  const a = ATTEMPTS.get(key);
  if (!a) return false;
  if (a.until < Date.now()) { ATTEMPTS.delete(key); return false; }
  return a.count >= 8;
}
function failAttempt(key) {
  const a = ATTEMPTS.get(key) || { count: 0, until: 0 };
  a.count++;
  a.until = Date.now() + 10 * 60 * 1000;
  ATTEMPTS.set(key, a);
}
function clearAttempts(key) { ATTEMPTS.delete(key); }

function publicUser(u) {
  return {
    id: u.id,
    firstName: u.firstName,
    lastName: u.lastName || '',
    email: u.email,
    createdAt: u.createdAt,
    twoFactor: !!(u.twoFactor && u.twoFactor.enabled),
    backupCodesLeft: (u.twoFactor && u.twoFactor.backupHashes || []).length
  };
}

/* ---------- HTTP ---------- */

function send(res, status, body, headers = {}) {
  const data = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': typeof body === 'object' && !Buffer.isBuffer(body) ? 'application/json; charset=utf-8' : 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...headers
  });
  res.end(data);
}

function cors(req, res) {
  const origin = req.headers.origin || '';
  const allowed = /^https:\/\/tprimeluc\.github\.io$/.test(origin)
    || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)
    || origin === '';
  res.setHeader('Access-Control-Allow-Origin', allowed ? (origin || '*') : 'null');
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
  res.setHeader('Access-Control-Max-Age', '86400');
  return allowed;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > 64 * 1024) { reject(new Error('body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch { reject(new Error('bad json')); }
    });
    req.on('error', reject);
  });
}

function otpauth(u, secret) {
  const label = encodeURIComponent('Murzila:' + u.email);
  const issuer = encodeURIComponent('Murzila Accounts');
  return `otpauth://totp/${label}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon'
};

function serveStatic(req, res, pathname) {
  let rel = pathname === '/' ? '/index.html' : pathname;
  rel = decodeURIComponent(rel);
  const file = path.join(PUBLIC, rel.replace(/^\/+/, ''));
  if (!file.startsWith(PUBLIC)) return send(res, 403, 'forbidden');
  fs.readFile(file, (err, data) => {
    if (err) return send(res, 404, 'not found');
    send(res, 200, data, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' });
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const p = url.pathname;

  if (!cors(req, res)) return send(res, 403, { error: 'origin' });
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

  try {
    /* ---- служебное ---- */
    if (req.method === 'GET' && p === '/api/health') {
      return send(res, 200, { status: 'ok', service: 'Murzila Accounts', version: '1.0.0', users: users.length });
    }

    /* ---- занятость почты ---- */
    if (req.method === 'POST' && p === '/api/check-email') {
      const b = await readBody(req);
      const email = normalizeEmail(b.email);
      if (!validEmail(email)) return send(res, 200, { available: false, error: 'Некорректная почта.' });
      const busy = users.some(u => u.email === email);
      return send(res, 200, { available: !busy, error: busy ? 'Эта почта уже занята.' : '' });
    }

    /* ---- регистрация ---- */
    if (req.method === 'POST' && p === '/api/register') {
      const ip = req.socket.remoteAddress || '?';
      if (tooMany('reg:' + ip)) return send(res, 429, { error: 'Слишком много попыток. Подождите 10 минут.' });
      const b = await readBody(req);
      const firstName = String(b.firstName || '').trim();
      const lastName = String(b.lastName || '').trim();
      const email = normalizeEmail(b.email);
      const password = String(b.password || '');

      if (firstName.length < 2 || firstName.length > 40) return send(res, 400, { error: 'Имя: от 2 до 40 символов.' });
      if (lastName.length > 40) return send(res, 400, { error: 'Фамилия: до 40 символов.' });
      if (!validEmail(email)) return send(res, 400, { error: 'Введите корректную почту.' });
      if (password.length < 8) return send(res, 400, { error: 'Пароль: минимум 8 символов.' });
      if (password.length > 200) return send(res, 400, { error: 'Пароль слишком длинный.' });
      if (users.some(u => u.email === email)) { failAttempt('reg:' + ip); return send(res, 409, { error: 'Эта почта уже занята.' }); }

      const { salt, hash } = hashPassword(password);
      const u = {
        id: id(), firstName, lastName, email,
        passSalt: salt, passHash: hash,
        createdAt: now(),
        twoFactor: { enabled: false, secret: null, backupHashes: [] }
      };
      users.push(u); saveUsers();
      const token = newSession(u.id);
      audit('register', { userId: u.id, email });
      return send(res, 201, { token, user: publicUser(u) });
    }

    /* ---- вход ---- */
    if (req.method === 'POST' && p === '/api/login') {
      const b = await readBody(req);
      const email = normalizeEmail(b.email);
      const password = String(b.password || '');
      const ip = req.socket.remoteAddress || '?';
      const key = 'login:' + ip + ':' + email;
      if (tooMany(key)) return send(res, 429, { error: 'Слишком много попыток. Подождите 10 минут.' });

      const u = users.find(x => x.email === email);
      if (!u || !verifyPassword(password, u)) {
        failAttempt(key);
        audit('login_fail', { email, ip });
        return send(res, 401, { error: 'Неверная почта или пароль.' });
      }
      clearAttempts(key);

      if (u.twoFactor && u.twoFactor.enabled) {
        const challenge = crypto.randomBytes(24).toString('hex');
        const approvalCode = String(crypto.randomInt(100000, 1000000));
        CHALLENGES.set(challenge, {
          userId: u.id, expires: Date.now() + 5 * 60 * 1000,
          approvalCode, approved: false, used: false,
          ip, at: now()
        });
        audit('login_2fa_challenge', { userId: u.id });
        return send(res, 200, { twoFactor: true, challenge, approvalCode, expiresIn: 300 });
      }

      const token = newSession(u.id);
      audit('login', { userId: u.id });
      return send(res, 200, { token, user: publicUser(u) });
    }

    /* ---- второй фактор при входе ---- */
    if (req.method === 'POST' && p === '/api/login/2fa') {
      const b = await readBody(req);
      const ip = req.socket.remoteAddress || '?';
      const key = '2fa:' + ip + ':' + String(b.challenge || '');
      if (tooMany(key)) return send(res, 429, { error: 'Слишком много попыток. Войдите заново.' });
      const ch = CHALLENGES.get(String(b.challenge || ''));
      if (!ch || ch.expires < Date.now()) return send(res, 400, { error: 'Код устарел. Войдите заново.' });
      const u = users.find(x => x.id === ch.userId);
      if (!u) return send(res, 400, { error: 'Аккаунт не найден.' });

      const code = String(b.code || '').trim();
      const isBackup = /\D/.test(code) || code.replace(/\D/g, '').length !== 6;
      let ok = false;

      if (!isBackup) ok = verifyTotp(u.twoFactor.secret, code);
      if (!ok) {
        const h = hashCode(code);
        const i = (u.twoFactor.backupHashes || []).indexOf(h);
        if (i >= 0) { u.twoFactor.backupHashes.splice(i, 1); saveUsers(); ok = true; audit('backup_code_used', { userId: u.id }); }
      }
      if (!ok) { failAttempt(key); audit('login_2fa_fail', { userId: u.id }); return send(res, 401, { error: 'Неверный код.' }); }

      clearAttempts(key);
      CHALLENGES.delete(String(b.challenge));
      const token = newSession(u.id);
      audit('login_2fa', { userId: u.id });
      return send(res, 200, { token, user: publicUser(u) });
    }

    /* ---- статус подтверждения в приложении ---- */
    if (req.method === 'GET' && p === '/api/login/2fa/status') {
      const chId = String(url.searchParams.get('challenge') || '');
      const ch = CHALLENGES.get(chId);
      if (!ch) return send(res, 200, { status: 'expired' });
      if (ch.expires < Date.now()) { CHALLENGES.delete(chId); return send(res, 200, { status: 'expired' }); }
      if (!ch.approved) return send(res, 200, { status: 'pending' });
      if (ch.used) return send(res, 200, { status: 'expired' });
      ch.used = true;
      const uu = users.find(x => x.id === ch.userId);
      if (!uu) return send(res, 200, { status: 'expired' });
      const token = newSession(uu.id);
      audit('login_2fa_approved', { userId: uu.id, ip: ch.ip });
      CHALLENGES.delete(chId);
      return send(res, 200, { status: 'approved', token, user: publicUser(uu) });
    }

    /* ---- всё ниже требует входа ---- */
    const auth = sessionUser(req);
    if (!auth && p.startsWith('/api/')) return send(res, 401, { error: 'Нужен вход.' });
    const u = auth && auth.user;

    if (req.method === 'GET' && p === '/api/me') {
      return send(res, 200, { user: publicUser(u) });
    }

    if (req.method === 'GET' && p === '/api/approvals') {
      const list = [];
      for (const [chId, ch] of CHALLENGES.entries()) {
        if (ch.userId !== u.id || ch.expires < Date.now()) continue;
        list.push({ challenge: chId, code: ch.approvalCode, at: ch.at, ip: ch.ip, approved: !!ch.approved });
      }
      return send(res, 200, { approvals: list });
    }

    if (req.method === 'POST' && p.startsWith('/api/approvals/')) {
      const parts = p.split('/');
      const chId = parts[3] || '';
      const action = parts[4] || '';
      const ch = CHALLENGES.get(chId);
      if (!ch || ch.userId !== u.id || ch.expires < Date.now())
        return send(res, 404, { error: 'Запрос не найден или устарел.' });
      if (action === 'approve') {
        ch.approved = true;
        audit('approval_confirm', { userId: u.id, challenge: chId });
        return send(res, 200, { ok: true });
      }
      if (action === 'deny') {
        CHALLENGES.delete(chId);
        audit('approval_deny', { userId: u.id, challenge: chId });
        return send(res, 200, { ok: true });
      }
      return send(res, 400, { error: 'Неизвестное действие.' });
    }

    if (req.method === 'POST' && p === '/api/logout') {
      dropSession(auth.token);
      return send(res, 200, { ok: true });
    }

    /* ---- настройка 2FA ---- */
    if (req.method === 'POST' && p === '/api/2fa/setup') {
      if (u.twoFactor.enabled) return send(res, 400, { error: '2FA уже включена.' });
      const secret = newSecret();
      const codes = newBackupCodes(10);
      u.twoFactor.pending = {
        secret,
        backupHashes: codes.map(hashCode),
        createdAt: now()
      };
      saveUsers();
      audit('2fa_setup_started', { userId: u.id });
      return send(res, 200, { secret, otpauth: otpauth(u, secret), backupCodes: codes });
    }

    if (req.method === 'POST' && p === '/api/2fa/enable') {
      const b = await readBody(req);
      const pending = u.twoFactor.pending;
      if (!pending) return send(res, 400, { error: 'Сначала начните настройку 2FA.' });
      if (!verifyTotp(pending.secret, b.code)) return send(res, 400, { error: 'Неверный код. Проверьте время на телефоне.' });
      u.twoFactor.enabled = true;
      u.twoFactor.secret = pending.secret;
      u.twoFactor.backupHashes = pending.backupHashes;
      delete u.twoFactor.pending;
      saveUsers();
      audit('2fa_enabled', { userId: u.id });
      return send(res, 200, { ok: true, user: publicUser(u) });
    }

    if (req.method === 'POST' && p === '/api/2fa/disable') {
      const b = await readBody(req);
      if (!u.twoFactor.enabled) return send(res, 400, { error: '2FA не включена.' });
      if (!verifyPassword(String(b.password || ''), u)) return send(res, 401, { error: 'Неверный пароль.' });
      if (!verifyTotp(u.twoFactor.secret, b.code)) return send(res, 401, { error: 'Неверный код.' });
      u.twoFactor = { enabled: false, secret: null, backupHashes: [] };
      saveUsers();
      audit('2fa_disabled', { userId: u.id });
      return send(res, 200, { ok: true, user: publicUser(u) });
    }

    if (req.method === 'POST' && p === '/api/2fa/backup-codes') {
      const b = await readBody(req);
      if (!u.twoFactor.enabled) return send(res, 400, { error: '2FA не включена.' });
      if (!verifyPassword(String(b.password || ''), u)) return send(res, 401, { error: 'Неверный пароль.' });
      const codes = newBackupCodes(10);
      u.twoFactor.backupHashes = codes.map(hashCode);
      saveUsers();
      audit('backup_codes_regenerated', { userId: u.id });
      return send(res, 200, { backupCodes: codes, user: publicUser(u) });
    }

    if (req.method === 'POST' && p === '/api/password') {
      const b = await readBody(req);
      if (!verifyPassword(String(b.current || ''), u)) return send(res, 401, { error: 'Неверный текущий пароль.' });
      const next = String(b.next || '');
      if (next.length < 8) return send(res, 400, { error: 'Новый пароль: минимум 8 символов.' });
      const { salt, hash } = hashPassword(next);
      u.passSalt = salt; u.passHash = hash;
      saveUsers();
      for (const t of Object.keys(sessions)) if (sessions[t].userId === u.id && t !== auth.token) delete sessions[t];
      saveSessions();
      audit('password_changed', { userId: u.id });
      return send(res, 200, { ok: true });
    }

    /* ---- статика ---- */
    if (req.method === 'GET') return serveStatic(req, res, p);
    return send(res, 404, { error: 'not found' });
  } catch (e) {
    audit('error', { message: String(e && e.message || e), path: p });
    return send(res, 400, { error: 'Некорректный запрос.' });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Murzila Accounts: http://localhost:${PORT}`);
});
