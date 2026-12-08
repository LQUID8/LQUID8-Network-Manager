'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./db');

const COOKIE_NAME = 'lquid8_netmgr_token';
const TOKEN_TTL = '7d';
const MAX_FAILED_ATTEMPTS = 10;
const LOCKOUT_MS = 15 * 60 * 1000;
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

const loginAttempts = new Map();
const remoteClients = new Map();
const revokedClientKeys = new Map();

function detectClientLabel(userAgent, method) {
  const ua = String(userAgent || '').toLowerCase();
  if (ua.includes('okhttp') || ua.includes('lquid8') || ua.includes('android')) return 'Android App';
  if (ua.includes('iphone') || ua.includes('ipad') || ua.includes('ios')) return 'iOS / Mobile';
  if (ua.includes('edg/')) return 'Web Browser (Edge)';
  if (ua.includes('chrome/') && !ua.includes('edg/')) return 'Web Browser (Chrome)';
  if (ua.includes('firefox/')) return 'Web Browser (Firefox)';
  if (ua.includes('safari/') && !ua.includes('chrome/')) return 'Web Browser (Safari)';
  if (ua.includes('mozilla/')) return 'Web Browser';
  if (method === 'api_token') return 'API Token Client';
  return 'Remote Client';
}

function getRemoteClientKey(req, user, method) {
  const ip = getClientIp(req);
  const label = detectClientLabel(req?.headers?.['user-agent'], method);
  return crypto.createHash('sha1').update(`${user.id}|${user.username}|${ip}|${label}|${method}`).digest('hex').slice(0, 16);
}

function recordRemoteClient(req, user, method = 'session') {
  if (!req || !user) return;
  const key = getRemoteClientKey(req, user, method);
  const revAt = revokedClientKeys.get(key);
  if (revAt && (Date.now() - revAt) < 10 * 60 * 1000) {
    return false;
  }
  const now = Date.now();
  const ip = getClientIp(req);
  const ua = String(req.headers?.['user-agent'] || '').slice(0, 140);
  const label = detectClientLabel(ua, method);
  const existing = remoteClients.get(key);
  remoteClients.set(key, {
    key,
    user_id: user.id,
    username: user.username,
    role: user.role === 'admin' ? 'admin' : 'viewer',
    ip,
    client_label: label,
    user_agent: ua,
    auth_method: method,
    first_seen: existing ? existing.first_seen : now,
    last_seen: now
  });
  return true;
}

function listRemoteClients(windowMs = 24 * 60 * 60 * 1000) {
  const cutoff = Date.now() - windowMs;
  const active = [];
  for (const [k, v] of remoteClients.entries()) {
    if (v.last_seen < cutoff) {
      remoteClients.delete(k);
      continue;
    }
    active.push(v);
  }
  active.sort((a, b) => b.last_seen - a.last_seen);
  const adminCount = active.filter((c) => c.role === 'admin').length;
  const standardCount = active.filter((c) => c.role !== 'admin').length;
  return {
    clients: active,
    activeCount: active.length,
    adminCount,
    standardCount
  };
}

function revokeRemoteClient(key) {
  const clean = String(key || '').trim();
  if (!clean) return false;
  const existed = remoteClients.delete(clean);
  revokedClientKeys.set(clean, Date.now());
  return existed;
}

function generateTotpSecret(bytes = 20) {
  const buf = crypto.randomBytes(bytes);
  let bits = '';
  for (const b of buf) bits += b.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i < bits.length; i += 5) {
    const chunk = bits.slice(i, i + 5).padEnd(5, '0');
    out += BASE32_ALPHABET[parseInt(chunk, 2)];
  }
  return out;
}

function base32ToBuffer(base32) {
  const clean = String(base32 || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx >= 0) bits += idx.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

function computeTotpCode(secret, stepOffset = 0, nowMs = Date.now()) {
  const key = base32ToBuffer(secret);
  const counter = Math.floor(nowMs / 1000 / 30) + stepOffset;
  const msg = Buffer.alloc(8);
  msg.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  msg.writeUInt32BE(counter >>> 0, 4);
  const hmac = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24)
    | ((hmac[offset + 1] & 0xff) << 16)
    | ((hmac[offset + 2] & 0xff) << 8)
    | (hmac[offset + 3] & 0xff);
  return String(code % 1000000).padStart(6, '0');
}

function verifyTotpCode(secret, inputCode, nowMs = Date.now()) {
  const clean = String(inputCode || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean) || !secret) return false;
  for (const offset of [-1, 0, 1]) {
    if (computeTotpCode(secret, offset, nowMs) === clean) return true;
  }
  return false;
}

function buildOtpAuthUri(username, secret) {
  const issuer = encodeURIComponent('LQUID8 Network Manager');
  const label = encodeURIComponent(`LQUID8 Network Manager:${username}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
}

function getClientIp(req) {
  return String(req?.headers?.['x-forwarded-for'] || req?.socket?.remoteAddress || 'unknown').split(',')[0].trim();
}

function getJwtSecret() {
  if (process.env.JWT_SECRET && process.env.JWT_SECRET.length >= 16) {
    return process.env.JWT_SECRET;
  }
  const { configDir } = db.getPaths();
  const secretFile = path.join(configDir, 'jwt.secret');
  if (fs.existsSync(secretFile)) {
    const val = fs.readFileSync(secretFile, 'utf8').trim();
    if (val.length >= 32) return val;
  }
  const secret = crypto.randomBytes(48).toString('hex');
  fs.mkdirSync(configDir, { recursive: true });
  fs.writeFileSync(secretFile, secret, { mode: 0o600 });
  return secret;
}

function isSetupRequired() {
  const row = db.getDb().prepare(`SELECT COUNT(*) AS cnt FROM users`).get();
  return Number(row?.cnt || 0) === 0;
}

function checkLockout(ip) {
  const rec = loginAttempts.get(ip);
  if (!rec) return null;
  if (rec.lockedUntil && Date.now() < rec.lockedUntil) {
    const mins = Math.ceil((rec.lockedUntil - Date.now()) / 60000);
    return `Too many failed login attempts. Try again in ${mins} minute${mins === 1 ? '' : 's'}.`;
  }
  if (rec.lockedUntil && Date.now() >= rec.lockedUntil) {
    loginAttempts.delete(ip);
  }
  return null;
}

function recordFailedAttempt(ip) {
  const rec = loginAttempts.get(ip) || { count: 0, lockedUntil: 0 };
  rec.count += 1;
  if (rec.count >= MAX_FAILED_ATTEMPTS) {
    rec.lockedUntil = Date.now() + LOCKOUT_MS;
  }
  loginAttempts.set(ip, rec);
  return rec;
}

function clearAttempts(ip) {
  if (ip) loginAttempts.delete(ip);
  else loginAttempts.clear();
}

function signSessionToken(user) {
  return jwt.sign(
    { sub: user.id, username: user.username, role: user.role },
    getJwtSecret(),
    { expiresIn: TOKEN_TTL }
  );
}

function setAuthCookie(res, token) {
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: '/'
  });
}

function clearAuthCookie(res) {
  res.clearCookie(COOKIE_NAME, { path: '/' });
}

function createUser({ username, password, role = 'admin' }) {
  const cleanUser = String(username || '').trim();
  const cleanPass = String(password || '');
  if (cleanUser.length < 3 || cleanUser.length > 32) {
    throw new Error('Username must be between 3 and 32 characters.');
  }
  if (!/^[a-zA-Z0-9._-]+$/.test(cleanUser)) {
    throw new Error('Username may only contain letters, numbers, dots, underscores, and hyphens.');
  }
  if (cleanPass.length < 6) {
    throw new Error('Password must be at least 6 characters.');
  }
  const cleanRole = role === 'viewer' ? 'viewer' : 'admin';
  const hash = bcrypt.hashSync(cleanPass, 10);
  const res = db.getDb()
    .prepare(`INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)`)
    .run(cleanUser, hash, cleanRole, Date.now());
  return { id: Number(res.lastInsertRowid), username: cleanUser, role: cleanRole };
}

function authenticateUser(username, password) {
  const cleanUser = String(username || '').trim();
  const cleanPass = String(password || '');
  const row = db.getDb().prepare(`SELECT * FROM users WHERE lower(username) = lower(?)`).get(cleanUser);
  if (!row) return null;
  if (!bcrypt.compareSync(cleanPass, row.password_hash)) return null;
  return {
    id: row.id,
    username: row.username,
    role: row.role,
    created_at: row.created_at,
    totp_enabled: Boolean(row.totp_enabled),
    totp_secret: row.totp_secret || ''
  };
}

function getUserTotpStatus(userId) {
  const row = db.getDb().prepare(`SELECT id, username, totp_enabled FROM users WHERE id = ?`).get(Number(userId));
  return row ? { id: row.id, username: row.username, totp_enabled: Boolean(row.totp_enabled) } : null;
}

function enableUserTotp(userId, secret, code) {
  if (!verifyTotpCode(secret, code)) {
    throw new Error('Invalid 6-digit authenticator code.');
  }
  db.getDb().prepare(`UPDATE users SET totp_enabled = 1, totp_secret = ? WHERE id = ?`).run(String(secret), Number(userId));
  return true;
}

function disableUserTotp(userId) {
  db.getDb().prepare(`UPDATE users SET totp_enabled = 0, totp_secret = '' WHERE id = ?`).run(Number(userId));
  return true;
}

function changeUserPassword(userId, currentPassword, newPassword) {
  const row = db.getDb().prepare(`SELECT * FROM users WHERE id = ?`).get(Number(userId));
  if (!row) throw new Error('User not found.');
  if (!bcrypt.compareSync(String(currentPassword || ''), row.password_hash)) {
    throw new Error('Current password is incorrect.');
  }
  if (String(newPassword || '').length < 6) {
    throw new Error('New password must be at least 6 characters.');
  }
  const hash = bcrypt.hashSync(String(newPassword), 10);
  db.getDb().prepare(`UPDATE users SET password_hash = ? WHERE id = ?`).run(hash, row.id);
  return true;
}

function listUsers() {
  return db.getDb().prepare(`SELECT id, username, role, totp_enabled, created_at FROM users ORDER BY id ASC`).all().map((u) => ({
    ...u,
    totp_enabled: Boolean(u.totp_enabled)
  }));
}

function deleteUser(id, actingUserId) {
  if (Number(id) === Number(actingUserId)) {
    throw new Error('Cannot delete your own active account.');
  }
  const res = db.getDb().prepare(`DELETE FROM users WHERE id = ?`).run(Number(id));
  for (const [k, v] of remoteClients.entries()) {
    if (Number(v.user_id) === Number(id)) remoteClients.delete(k);
  }
  return Number(res.changes) > 0;
}

function updateUserRole(id, role, actingUserId) {
  if (Number(id) === Number(actingUserId)) {
    throw new Error('Cannot change your own active role.');
  }
  const cleanRole = role === 'admin' ? 'admin' : 'viewer';
  const res = db.getDb().prepare(`UPDATE users SET role = ? WHERE id = ?`).run(cleanRole, Number(id));
  if (Number(res.changes) === 0) return null;
  for (const v of remoteClients.values()) {
    if (Number(v.user_id) === Number(id)) v.role = cleanRole;
  }
  return db.getDb().prepare(`SELECT id, username, role, totp_enabled, created_at FROM users WHERE id = ?`).get(Number(id));
}

function hashToken(raw) {
  return crypto.createHash('sha256').update(String(raw)).digest('hex');
}

function createApiToken(name) {
  const cleanName = String(name || '').trim() || 'API Token';
  const raw = 'lq8_' + crypto.randomBytes(24).toString('hex');
  const id = crypto.randomUUID();
  const tokenHash = hashToken(raw);
  const prefix = raw.slice(0, 10);
  const now = Date.now();
  db.getDb()
    .prepare(`INSERT INTO api_tokens (id, name, token_hash, prefix, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, NULL)`)
    .run(id, cleanName, tokenHash, prefix, now);
  return { id, name: cleanName, prefix, token: raw, created_at: now };
}

function listApiTokens() {
  return db.getDb().prepare(`SELECT id, name, prefix, created_at, last_used_at FROM api_tokens ORDER BY created_at DESC`).all();
}

function deleteApiToken(id) {
  const res = db.getDb().prepare(`DELETE FROM api_tokens WHERE id = ?`).run(String(id));
  return Number(res.changes) > 0;
}

function verifyApiToken(rawToken) {
  const tokenHash = hashToken(rawToken);
  const row = db.getDb().prepare(`SELECT id, name, prefix FROM api_tokens WHERE token_hash = ?`).get(tokenHash);
  if (!row) return null;
  db.getDb().prepare(`UPDATE api_tokens SET last_used_at = ? WHERE id = ?`).run(Date.now(), row.id);
  return { id: row.id, username: `token:${row.name}`, role: 'admin', tokenId: row.id };
}

function authenticatePasswordOnly(password) {
  const cleanPass = String(password || '');
  if (!cleanPass) return null;
  const admins = db.getDb().prepare(`SELECT * FROM users WHERE role = 'admin' ORDER BY id ASC`).all();
  for (const row of admins) {
    if (bcrypt.compareSync(cleanPass, row.password_hash)) {
      return { id: row.id, username: row.username, role: row.role, created_at: row.created_at };
    }
  }
  return null;
}

function authenticateRequest(req) {
  const resolveSessionUser = (payload) => {
    const dbUser = db.getDb().prepare(`SELECT id, username, role FROM users WHERE id = ?`).get(Number(payload.sub));
    const user = dbUser
      ? { id: dbUser.id, username: dbUser.username, role: dbUser.role }
      : { id: payload.sub, username: payload.username, role: payload.role };
    if (recordRemoteClient(req, user, 'session') === false) return null;
    return user;
  };

  const sidToken = req.headers?.['x-ftl-sid'] || req.headers?.sid || req.query?.sid;
  if (sidToken) {
    const cleanSid = String(sidToken).trim();
    if (cleanSid.startsWith('lq8_')) {
      const apiUser = verifyApiToken(cleanSid);
      if (apiUser) {
        if (recordRemoteClient(req, apiUser, 'api_token') === false) return null;
        return apiUser;
      }
    }
    try {
      const payload = jwt.verify(cleanSid, getJwtSecret());
      return resolveSessionUser(payload);
    } catch {
      return null;
    }
  }

  const authHeader = String(req.headers?.authorization || '');
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token.startsWith('lq8_')) {
      const apiUser = verifyApiToken(token);
      if (apiUser) {
        if (recordRemoteClient(req, apiUser, 'api_token') === false) return null;
        return apiUser;
      }
    }
    try {
      const payload = jwt.verify(token, getJwtSecret());
      return resolveSessionUser(payload);
    } catch {
      return null;
    }
  }

  const cookieToken = req.cookies?.[COOKIE_NAME];
  if (cookieToken) {
    try {
      const payload = jwt.verify(cookieToken, getJwtSecret());
      return resolveSessionUser(payload);
    } catch {
      return null;
    }
  }

  // Optional query token for SSE EventSource when cookies aren't used
  if (req.query?.token && String(req.query.token).startsWith('lq8_')) {
    const apiUser = verifyApiToken(String(req.query.token));
    if (apiUser) {
      if (recordRemoteClient(req, apiUser, 'api_token') === false) return null;
      return apiUser;
    }
  }

  return null;
}

function requireAuth(req, res, next) {
  if (isSetupRequired()) {
    return res.status(401).json({ error: 'Initial setup required', setupRequired: true });
  }
  const user = authenticateRequest(req);
  if (!user) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Administrator privileges required' });
  }
  next();
}

module.exports = {
  COOKIE_NAME,
  getClientIp,
  isSetupRequired,
  checkLockout,
  recordFailedAttempt,
  clearAttempts,
  signSessionToken,
  setAuthCookie,
  clearAuthCookie,
  createUser,
  authenticateUser,
  authenticatePasswordOnly,
  changeUserPassword,
  listUsers,
  deleteUser,
  updateUserRole,
  createApiToken,
  listApiTokens,
  deleteApiToken,
  verifyApiToken,
  authenticateRequest,
  requireAuth,
  requireAdmin,
  recordRemoteClient,
  listRemoteClients,
  revokeRemoteClient,
  generateTotpSecret,
  computeTotpCode,
  verifyTotpCode,
  buildOtpAuthUri,
  getUserTotpStatus,
  enableUserTotp,
  disableUserTotp
};
