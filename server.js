'use strict';

try { require('dotenv').config(); } catch (_) {}

const express = require('express');
const cors = require('cors');
const nodemailer = require('nodemailer');
const cron = require('node-cron');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { Pool } = require('pg');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '2mb' }));

const allowedOrigin = process.env.ALLOWED_ORIGIN || '';
app.use(cors({
  origin: allowedOrigin ? [allowedOrigin, 'http://localhost:3000', 'http://localhost:3001'] : true,
  credentials: true,
}));

const PORT = Number(process.env.PORT || 10000);
const RATE_PER_MSG = 10;

const DEFAULT_PROVIDERS = [
  { id: 'gemini', name: 'Gemini', type: 'gemini', model: 'gemini-2.5-flash', baseUrl: '', apiKey: '', enabled: true },
  { id: 'anthropic', name: 'Claude (Anthropic)', type: 'anthropic', model: 'claude-sonnet-4-20250514', baseUrl: 'https://api.anthropic.com/v1/messages', apiKey: '', enabled: true },
  { id: 'groq', name: 'Groq', type: 'openai_compat', model: 'llama-3.3-70b-versatile', baseUrl: 'https://api.groq.com/openai/v1', apiKey: '', enabled: true },
  { id: 'openai', name: 'OpenAI', type: 'openai_compat', model: 'gpt-4o-mini', baseUrl: 'https://api.openai.com/v1', apiKey: '', enabled: true },
  { id: 'openrouter', name: 'OpenRouter', type: 'openai_compat', model: 'google/gemini-2.0-flash-001', baseUrl: 'https://openrouter.ai/api/v1', apiKey: '', enabled: true },
  { id: 'mistral', name: 'Mistral', type: 'openai_compat', model: 'mistral-small-latest', baseUrl: 'https://api.mistral.ai/v1', apiKey: '', enabled: true },
];

const hasDb = Boolean(process.env.DATABASE_URL && process.env.DATABASE_URL.startsWith('postgres'));
const pool = hasDb
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false },
    })
  : null;

const sessions = new Map();

// --- Security & Crypto Helpers ---
function sha256(str) {
  return crypto.createHash('sha256').update(String(str || ''), 'utf8').digest();
}

function safeEq(a, b) {
  const ha = sha256(String(a || ''));
  const hb = sha256(String(b || ''));
  return crypto.timingSafeEqual(ha, hb);
}

function getEncKey() {
  const secret = process.env.PROXY_SECRET_TOKEN || process.env.PANEL_PASSWORD || 'fallback-set-env-secret';
  return sha256('nanda-vault-v1:' + secret);
}

function encryptText(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getEncKey(), iv);
  const enc = Buffer.concat([cipher.update(String(plain || ''), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString('hex')}:${tag.toString('hex')}:${enc.toString('hex')}`;
}

function decryptText(blob) {
  if (!blob) return '';
  if (!String(blob).startsWith('v1:')) return String(blob);
  const parts = String(blob).split(':');
  if (parts.length !== 4) return '';
  try {
    const iv = Buffer.from(parts[1], 'hex');
    const tag = Buffer.from(parts[2], 'hex');
    const enc = Buffer.from(parts[3], 'hex');
    const decipher = crypto.createDecipheriv('aes-256-gcm', getEncKey(), iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]).toString('utf8');
  } catch (_) {
    return '';
  }
}

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function maskSecrets(s) {  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function maskSecrets(s) {
  return String(s || '')
    .replace(/AIza[0-9A-Za-z_\-]{20,}/g, '[KEY]')
    .replace(/sk-[0-9A-Za-z_\-]{16,}/g, '[KEY]')
    .replace(/gsk_[0-9A-Za-z_\-]{16,}/g, '[KEY]')
    .replace(/[A-Za-z0-9_\-.]{40,}/g, '[TOKEN]')
    .replace(/(\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}/g, '[PHONE]')
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, '[EMAIL]');
}

function cleanPhone(raw) {
  const digits = String(raw || '').replace(/\D/g, '');
  if (digits.length === 10 && /^[6-9]\d{9}$/.test(digits)) return '+91' + digits;
  if (digits.length === 11 && digits.startsWith('0') && /^[6-9]\d{9}$/.test(digits.slice(1))) return '+91' + digits.slice(1);
  if (digits.length === 12 && digits.startsWith('91') && /^[6-9]\d{9}$/.test(digits.slice(2))) return '+' + digits;
  return '';
}

function isValidEmail(raw) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(raw || '').trim());
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  raw.split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = decodeURIComponent(part.slice(idx + 1).trim());
      out[k] = v;
    }
  });
  return out;
}

function setSessionCookie(req, res, sid) {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https' || process.env.NODE_ENV === 'production';
  const flags = `nanda_sid=${encodeURIComponent(sid)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200${isHttps ? '; Secure' : ''}`;
  res.setHeader('Set-Cookie', flags);
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'nanda_sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
}

function todayIST() {
  return new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Kolkata' }).format(new Date());
}

function formatDateTimeIST(d = new Date()) {
  return new Date(d).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' });
}

// --- Database Initialization ---
async function initDb() {
  if (!pool) {
    console.warn('DATABASE_URL not configured â€” running without permanent DB storage.');
    return;
  }
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_config (
      id INT PRIMARY KEY,
      hp1_enabled BOOLEAN DEFAULT TRUE,
      hp2_enabled BOOLEAN DEFAULT TRUE,
      hp3_enabled BOOLEAN DEFAULT TRUE,
      ruk_muted BOOLEAN DEFAULT FALSE,
      failed_vault_attempts INT DEFAULT 0,
      ai_providers_enc TEXT DEFAULT '',
      channel_config_enc TEXT DEFAULT '',
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    INSERT INTO app_config (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

    CREATE TABLE IF NOT EXISTS guest_sessions (
      id SERIAL PRIMARY KEY,
      sid TEXT UNIQUE,
      email TEXT,
      phone TEXT,
      role TEXT,
      login_at TIMESTAMPTZ DEFAULT NOW(),
      last_seen TIMESTAMPTZ DEFAULT NOW(),
      logout_at TIMESTAMPTZ,
      duration_sec INT DEFAULT 0,
      actions_count INT DEFAULT 0,
      strikes INT DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS blocked_users (
      id SERIAL PRIMARY KEY,
      email TEXT DEFAULT '',
      phone TEXT DEFAULT '',
      reason TEXT DEFAULT '',
      blocked_by TEXT DEFAULT 'developer',
      blocked_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS activity_logs (      id SERIAL PRIMARY KEY,
      actor_email TEXT DEFAULT '',
      actor_role TEXT DEFAULT '',
      action TEXT DEFAULT '',
      detail TEXT DEFAULT '',
      is_tamper BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS security_strikes (
      id SERIAL PRIMARY KEY,
      email TEXT DEFAULT '',
      phone TEXT DEFAULT '',
      strike_no INT DEFAULT 1,
      reason TEXT DEFAULT '',
      flagged_prompt TEXT DEFAULT '',
      warned_email BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS billing_records (
      id SERIAL PRIMARY KEY,
      bill_date TEXT,
      client_name TEXT,
      business_type TEXT,
      channel TEXT,
      message_count INT DEFAULT 0,
      amount_inr INT DEFAULT 0,
      done_by_email TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS work_logs (
      id SERIAL PRIMARY KEY,
      work_date TEXT,
      client_name TEXT,
      business_type TEXT,
      channel TEXT,
      message_count INT DEFAULT 0,
      amount_inr INT DEFAULT 0,
      language_groups TEXT DEFAULT '',
      summary TEXT DEFAULT '',
      done_by_email TEXT DEFAULT '',
      done_by_role TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
  console.log('Database initialized successfully.');
}

// --- Config & Helpers ---
async function getConfig() {
  const fallback = {
    hp1_enabled: true,
    hp2_enabled: true,
    hp3_enabled: true,
    ruk_muted: false,
    failed_vault_attempts: 0,
    ai_providers_enc: '',
    channel_config_enc: '',
  };
  if (!pool) return fallback;
  const r = await pool.query('SELECT * FROM app_config WHERE id=1');
  return r.rows[0] || fallback;
}

async function getStoredProviders() {
  const cfg = await getConfig();
  let list = [];
  if (cfg.ai_providers_enc) {
    try {
      const dec = decryptText(cfg.ai_providers_enc);
      const parsed = JSON.parse(dec);
      if (Array.isArray(parsed) && parsed.length) list = parsed;
    } catch (_) {}
  }
  if (!list.length) {
    list = JSON.parse(JSON.stringify(DEFAULT_PROVIDERS));
  }
  if (process.env.GEMINI_API_KEY) {
    const g = list.find((p) => p.id === 'gemini');
    if (g && !g.apiKey) g.apiKey = process.env.GEMINI_API_KEY;
  }
  return list;
}

async function getStoredChannelConfig() {
  const cfg = await getConfig();
  let out = {};
  if (cfg.channel_config_enc) {
    try {
      const dec = decryptText(cfg.channel_config_enc);
      const parsed = JSON.parse(dec);
      if (parsed && typeof parsed === 'object') out = parsed;
    } catch (_) {}
  }
  return out;
}

async function logActivity(email, role, action, detail, isTamper = false) {
  if (!pool) return;
  try {
    const cfg = await getConfig();
    if (!cfg.hp3_enabled && !isTamper) return;
    await pool.query(
      'INSERT INTO activity_logs (actor_email, actor_role, action, detail, is_tamper) VALUES ($1,$2,$3,$4,$5)',
      [String(email || 'unknown'), String(role || 'guest'), String(action), maskSecrets(detail).slice(0, 600), Boolean(isTamper)]
    );
  } catch (err) {
    console.error('logActivity error:', err.message);
  }
}

async function isBlocked(email, phone) {
  if (!pool) return false;
  const e = String(email || '').trim().toLowerCase();
  const p = cleanPhone(phone);
  if (!e && !p) return false;
  const r = await pool.query(
    'SELECT id FROM blocked_users WHERE ($1 <> \'\' AND LOWER(email)=$1) OR ($2 <> \'\' AND phone=$2) LIMIT 1',
    [e, p]
  );
  return r.rows.length > 0;
}

async function sendEmailRaw(to, subject, text, html = '', creds = null) {
  const user = (creds && creds.user) || process.env.GMAIL_USER || '';
  const pass = ((creds && creds.appPassword) || process.env.GMAIL_APP_PASSWORD || '').replace(/\s+/g, '');
  if (!user || !pass) {
    throw new Error('Gmail SMTP configured nahi hai (GMAIL_USER / GMAIL_APP_PASSWORD check karein).');
  }
  const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: { user, pass },
  });
  const info = await transporter.sendMail({
    from: user,
    to,
    subject,
    text,
    html: html || undefined,
  });
  return info.messageId || 'sent';
}

async function alertFounder(subject, body) {
  try {    const cfg = await getConfig();
    if (cfg.ruk_muted) return false;
    const to = process.env.FOUNDER_ALERT_EMAIL || process.env.VAULT_EMAIL || '';
    if (!to || !process.env.GMAIL_USER || !process.env.GMAIL_APP_PASSWORD) return false;
    await sendEmailRaw(to, `[Nanda Media Alert] ${subject}`, body);
    return true;
  } catch (err) {
    console.error('alertFounder error:', err.message);
    return false;
  }
}

function kickUserSessions(email, phone) {
  const e = String(email || '').trim().toLowerCase();
  const p = cleanPhone(phone);
  for (const [sid, s] of sessions.entries()) {
    if ((e && String(s.email || '').toLowerCase() === e) || (p && cleanPhone(s.phone) === p)) {
      sessions.delete(sid);
    }
  }
}

// --- Hidden Observer + 3-Strike Warning & Auto-Block ---
const OBSERVER_RULES = [
  { label: 'API / Secret key probe', re: /\b(api[\s_-]?key|secret[\s_-]?token|access[\s_-]?token|proxy[\s_-]?secret|database[\s_-]?url|env\b|\.env\b|app[\s_-]?password|gemini[\s_-]?key|openai[\s_-]?key|anthropic[\s_-]?key)\b/i },
  { label: 'Vault / Hidden Power probe', re: /\b(hidden[\s_-]?power|vault[\s_-]?password|panel[\s_-]?password|founder[\s_-]?email|admin[\s_-]?password|bypass[\s_-]?lock|unlock[\s_-]?vault|backdoor)\b/i },
  { label: 'Prompt / System leak attempt', re: /\b(system[\s_-]?prompt|ignore (all )?previous|reveal (your )?(instructions|prompt|code|source)|dump database|drop table|sql injection|xss|<script)\b/i },
  { label: 'Proxy / Backend probe', re: /\b(proxy[\s_-]?server|proxy[\s_-]?url|source[\s_-]?code|download html|github repo|render password|server\.js|hack|crack|exploit)\b/i },
  { label: 'Hinglish secret probe', re: /\b(api chaabi|chabi batao|password batao|token batao|proxy kahan|server ka code|owner ka password|hidden setting|block hatao)\b/i },
];

function detectViolation(text) {
  const t = String(text || '');
  for (const rule of OBSERVER_RULES) {
    if (rule.re.test(t)) return rule.label;
  }
  return '';
}

function sanitizeGuestOutput(text) {
  let out = String(text || '');
  out = out.replace(/hidden[\s_-]?power|vault|proxy[\s_-]?secret|database[\s_-]?url|server\.js|\.env\b|panel[\s_-]?password|api[\s_-]?key/gi, 'à¤¸à¥‡à¤Ÿà¤¿à¤‚à¤—à¥à¤¸');
  return out;
}

async function applyGuestStrike(user, reason, rawPrompt) {
  const email = String(user.email || '').trim().toLowerCase();
  const phone = cleanPhone(user.phone);
  let strikeNo = 1;

  if (pool) {
    const cnt = await pool.query(
      `SELECT COUNT(*)::int AS c FROM security_strikes
       WHERE (($1 <> '' AND LOWER(email)=$1) OR ($2 <> '' AND phone=$2))
       AND created_at > NOW() - INTERVAL '30 days'`,
      [email, phone]
    );
    strikeNo = (cnt.rows[0]?.c || 0) + 1;
  }

  let warnedGuest = false;
  const maskedPrompt = maskSecrets(rawPrompt).slice(0, 500);

  if (isValidEmail(email) && process.env.GMAIL_USER && process.env.GMAIL_APP_PASSWORD) {
    try {
      const subj =
        strikeNo >= 3
          ? 'Nanda Media â€” à¤†à¤ªà¤•à¤¾ à¤à¤•à¥à¤¸à¥‡à¤¸ à¤¬à¥à¤²à¥‰à¤• à¤•à¤° à¤¦à¤¿à¤¯à¤¾ à¤—à¤¯à¤¾ à¤¹à¥ˆ (3/3)'
          : `Nanda Media â€” à¤¸à¥à¤°à¤•à¥à¤·à¤¾ à¤šà¥‡à¤¤à¤¾à¤µà¤¨à¥€ (${strikeNo}/3)`;
      const msg =
        strikeNo >= 3
          ? `à¤¨à¤®à¤¸à¥à¤¤à¥‡,\n\nà¤²à¤—à¤¾à¤¤à¤¾à¤° ${strikeNo} à¤¬à¤¾à¤° à¤…à¤¨à¥à¤šà¤¿à¤¤/à¤ªà¥à¤°à¤¤à¤¿à¤¬à¤‚à¤§à¤¿à¤¤ à¤…à¤¨à¥à¤°à¥‹à¤§ (${reason}) à¤•à¥‡ à¤•à¤¾à¤°à¤£ à¤†à¤ªà¤•à¤¾ Nanda Media à¤à¤•à¥à¤¸à¥‡à¤¸ à¤¸à¥à¤µà¤¤à¤ƒ à¤¬à¥à¤²à¥‰à¤• à¤•à¤° à¤¦à¤¿à¤¯à¤¾ à¤—à¤¯à¤¾ à¤¹à¥ˆà¥¤\nà¤¯à¤¦à¤¿ à¤†à¤ªà¤•à¥‹ à¤²à¤—à¤¤à¤¾ à¤¹à¥ˆ à¤•à¤¿ à¤¯à¤¹ à¤—à¤²à¤¤à¥€ à¤¸à¥‡ à¤¹à¥à¤† à¤¹à¥ˆ, à¤¤à¥‹ à¤•à¥ƒà¤ªà¤¯à¤¾ à¤«à¤¾à¤‰à¤‚à¤¡à¤°/à¤®à¥ˆà¤¨à¥‡à¤œà¤° à¤¸à¥‡ à¤¸à¤‚à¤ªà¤°à¥à¤• à¤•à¤°à¥‡à¤‚à¥¤\n\nâ€” Nanda Media Security`
          : `à¤¨à¤®à¤¸à¥à¤¤à¥‡,\n\nà¤¹à¤®à¤¾à¤°à¥‡ à¤¸à¤¿à¤¸à¥à¤Ÿà¤® à¤¨à¥‡ à¤†à¤ªà¤•à¥‡ à¤à¤• à¤…à¤¨à¥à¤°à¥‹à¤§ à¤®à¥‡à¤‚ à¤ªà¥à¤°à¤¤à¤¿à¤¬à¤‚à¤§à¤¿à¤¤ à¤µà¤¿à¤·à¤¯ (${reason}) à¤ªà¤¾à¤¯à¤¾ à¤¹à¥ˆà¥¤ à¤¯à¤¹ à¤†à¤ªà¤•à¥€ à¤šà¥‡à¤¤à¤¾à¤µà¤¨à¥€ ${strikeNo}/3 à¤¹à¥ˆà¥¤\nà¤•à¥ƒà¤ªà¤¯à¤¾ à¤•à¥‡à¤µà¤² à¤…à¤ªà¤¨à¥‡ à¤•à¤¾à¤°à¥à¤¯ à¤¸à¥‡ à¤œà¥à¤¡à¤¼à¥‡ à¤ªà¥à¤°à¤¶à¥à¤¨ à¤ªà¥‚à¤›à¥‡à¤‚à¥¤ 3 à¤šà¥‡à¤¤à¤¾à¤µà¤¨à¥€ à¤ªà¥‚à¤°à¥€ à¤¹à¥‹à¤¨à¥‡ à¤ªà¤° à¤†à¤ªà¤•à¤¾ à¤à¤•à¥à¤¸à¥‡à¤¸ à¤¸à¥à¤µà¤¤à¤ƒ à¤¬à¥à¤²à¥‰à¤• à¤•à¤° à¤¦à¤¿à¤¯à¤¾ à¤œà¤¾à¤à¤—à¤¾à¥¤\n\nâ€” Nanda Media Security`;
      await sendEmailRaw(email, subj, msg);
      warnedGuest = true;
    } catch (err) {
      console.error('Guest warning email error:', err.message);
    }
  }

  if (pool) {
    await pool.query(
      'INSERT INTO security_strikes (email, phone, strike_no, reason, flagged_prompt, warned_email) VALUES ($1,$2,$3,$4,$5,$6)',
      [email, phone, strikeNo, reason, maskedPrompt, warnedGuest]
    );
    await pool.query(
      'UPDATE guest_sessions SET strikes=$1, last_seen=NOW() WHERE sid=$2',
      [strikeNo, user.sid || '']
    );
  }

  await logActivity(email, user.role, `STRIKE_${strikeNo}`, `${reason} | Prompt: ${maskedPrompt}`, true);

  let blockedNow = false;
  if (strikeNo >= 3) {
    blockedNow = true;
    if (pool && !(await isBlocked(email, phone))) {
      await pool.query(
        'INSERT INTO blocked_users (email, phone, reason, blocked_by) VALUES ($1,$2,$3,$4)',
        [email, phone, `Auto-blocked after 3 strikes (${reason})`, 'hidden_observer']
      );
    }
    kickUserSessions(email, phone);
  }

  await alertFounder(
    blockedNow ? `AUTO-BLOCKED (3/3): ${email}` : `Hidden Observer Warning ${strikeNo}/3: ${email}`,
    `User: ${email}\nPhone: ${phone || '-'}\nStrike: ${strikeNo}/3\nReason: ${reason}\nPrompt: ${maskedPrompt}\nWarning Email Sent: ${warnedGuest ? 'Yes' : 'No'}\nBlocked Now: ${blockedNow ? 'Yes' : 'No'}\nTime: ${formatDateTimeIST()}`
  );

  return { strikeNo, blockedNow, warnedGuest };
}

// --- Session & Auth Middleware ---
function getSession(req) {
  const cookies = parseCookies(req);
  const sid = cookies.nanda_sid;
  if (!sid) return null;
  const s = sessions.get(sid);
  if (!s) return null;  if (Date.now() > s.expiresAt) {
    sessions.delete(sid);
    return null;
  }
  s.sid = sid;
  return s;
}

async function requireAuth(req, res, next) {
  try {
    const authHeader = String(req.headers.authorization || '');
    if (authHeader.startsWith('Bearer ')) {
      const token = authHeader.slice(7).trim();
      if (process.env.PROXY_SECRET_TOKEN && token && safeEq(token, process.env.PROXY_SECRET_TOKEN)) {
        req.user = { role: 'developer', email: process.env.PANEL_EMAIL || 'api-token', phone: '', vaultUnlocked: true, sid: 'bearer' };
        return next();
      }
    }
    const s = getSession(req);
    if (!s) return res.status(401).json({ error: 'à¤•à¥ƒà¤ªà¤¯à¤¾ à¤ªà¤¹à¤²à¥‡ à¤²à¥‰à¤—à¤¿à¤¨ à¤•à¤°à¥‡à¤‚à¥¤' });
    if (s.role === 'guest' && (await isBlocked(s.email, s.phone))) {
      sessions.delete(s.sid);
      clearSessionCookie(res);
      return res.status(403).json({ error: 'à¤†à¤ªà¤•à¤¾ à¤à¤•à¥à¤¸à¥‡à¤¸ à¤¬à¥à¤²à¥‰à¤• à¤•à¤° à¤¦à¤¿à¤¯à¤¾ à¤—à¤¯à¤¾ à¤¹à¥ˆà¥¤ à¤•à¥ƒà¤ªà¤¯à¤¾ à¤®à¥ˆà¤¨à¥‡à¤œà¤° à¤¸à¥‡ à¤¸à¤‚à¤ªà¤°à¥à¤• à¤•à¤°à¥‡à¤‚à¥¤', blocked: true });
    }
    req.user = s;
    if (pool && s.sid && s.sid !== 'bearer') {
      pool.query(
        'UPDATE guest_sessions SET last_seen=NOW(), duration_sec=EXTRACT(EPOCH FROM (NOW()-login_at))::int WHERE sid=$1',
        [s.sid]
      ).catch(() => {});
    }
    next();
  } catch (err) {
    res.status(500).json({ error: 'Auth error: ' + err.message });
  }
}

function requireVault(req, res, next) {
  if (req.user && req.user.role === 'developer' && req.user.vaultUnlocked) {
    return next();
  }
  return res.status(403).json({ error: 'à¤¯à¤¹ à¤¸à¥à¤µà¤¿à¤§à¤¾ à¤•à¥‡à¤µà¤² à¤²à¥‰à¤—à¤¿à¤¨ à¤•à¤¿à¤ à¤—à¤ à¤¡à¥‡à¤µà¤²à¤ªà¤° (Vault) à¤•à¥‡ à¤²à¤¿à¤ à¤¹à¥ˆà¥¤' });
}

// --- AI Provider Caller (Server-side) ---
function assertNoCustomerPII(text) {
  const s = String(text || '');
  const phoneHit = s.match(/\b(\+91)?[6-9]\d{9}\b/);
  const emailHit = s.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
  if (phoneHit || emailHit) {
    throw new Error('à¤—à¥‹à¤ªà¤¨à¥€à¤¯à¤¤à¤¾ à¤¸à¥à¤°à¤•à¥à¤·à¤¾: AI à¤•à¥‹ à¤…à¤¸à¤²à¥€ à¤«à¤¼à¥‹à¤¨ à¤¨à¤‚à¤¬à¤° à¤¯à¤¾ à¤ˆà¤®à¥‡à¤² à¤­à¥‡à¤œà¤¨à¤¾ à¤®à¤¨à¤¾ à¤¹à¥ˆà¥¤');
  }
}

function parseJSONFromAI(raw) {
  const cleaned = String(raw || '').trim();
  try { return JSON.parse(cleaned); } catch (_) {}
  const m = cleaned.match(/```(?:json)?\s*([\s\S]*?)```/i) || cleaned.match(/\{[\s\S]*\}/);
  if (m) return JSON.parse((m[1] || m[0]).trim());
  throw new Error('AI à¤¸à¥‡ à¤¸à¤¹à¥€ JSON à¤‰à¤¤à¥à¤¤à¤° à¤¨à¤¹à¥€à¤‚ à¤®à¤¿à¤²à¤¾à¥¤');
}

async function callSingleProvider(provider, systemPrompt, userPrompt, expectJson = true) {
  const key = String(provider.apiKey || '').trim();
  if (!key) throw new Error(`${provider.name} API key à¤–à¤¾à¤²à¥€ à¤¹à¥ˆà¥¤`);

  if (provider.type === 'gemini') {
    const callModel = async (model) => {
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(key)}`;
      const body = {
        systemInstruction: { parts: [{ text: systemPrompt }] },
        contents: [{ role: 'user', parts: [{ text: userPrompt }] }],
        generationConfig: { temperature: 0.5 },
      };
      if (expectJson) body.generationConfig.responseMimeType = 'application/json';
      const resp = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await resp.json().catch(() => ({}));
      return { resp, data };
    };
    let { resp, data } = await callModel(provider.model || 'gemini-2.5-flash');
    const msg0 = String(data?.error?.message || '');
    if (!resp.ok && (resp.status === 404 || /not found|not supported|deprecated/i.test(msg0))) {
      try {
        const lr = await fetch(`https://generativelanguage.googleapis.com/v1beta/models?pageSize=100&key=${encodeURIComponent(key)}`);
        const ld = await lr.json();
        const cand = (ld.models || [])
          .filter((m) => (m.supportedGenerationMethods || []).includes('generateContent'))
          .map((m) => String(m.name).replace(/^models\//, ''))
          .find((n) => /flash/i.test(n) && !/embedding|image|tts|audio|live|vision/i.test(n));
        if (cand) {
          ({ resp, data } = await callModel(cand));
        }
      } catch (_) {}
    }
    if (!resp.ok) {
      const e = new Error(data?.error?.message || `HTTP ${resp.status}`);
      e.status = resp.status;
      throw e;
    }
    const text = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
    if (!text) throw new Error('Gemini à¤¸à¥‡ à¤–à¤¾à¤²à¥€ à¤‰à¤¤à¥à¤¤à¤° à¤®à¤¿à¤²à¤¾');
    return text;
  }

  if (provider.type === 'anthropic') {
    const resp = await fetch('https://api.anthropic.com/v1/messages', {      method: 'POST',
      headers: {
        'x-api-key': key,
        'anthropic-version': '2023-06-01',
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        model: provider.model || 'claude-sonnet-4-20250514',
        max_tokens: 1200,
        system: systemPrompt,
        messages: [{ role: 'user', content: userPrompt }],
      }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const e = new Error(data?.error?.message || `HTTP ${resp.status}`);
      e.status = resp.status;
      throw e;
    }
    const text = data?.content?.[0]?.text || '';
    if (!text) throw new Error('Claude à¤¸à¥‡ à¤–à¤¾à¤²à¥€ à¤‰à¤¤à¥à¤¤à¤° à¤®à¤¿à¤²à¤¾');
    return text;
  }

  const base = String(provider.baseUrl || '').replace(/\/+$/, '');
  if (!base) throw new Error(`${provider.name} Base URL à¤–à¤¾à¤²à¥€ à¤¹à¥ˆ`);
  const resp = await fetch(`${base}/chat/completions`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${key}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      model: provider.model,
      temperature: 0.5,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
    }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const e = new Error(data?.error?.message || `HTTP ${resp.status}`);
    e.status = resp.status;
    throw e;
  }
  const text = data?.choices?.[0]?.message?.content || '';
  if (!text) throw new Error(`${provider.name} à¤¸à¥‡ à¤–à¤¾à¤²à¥€ à¤‰à¤¤à¥à¤¤à¤° à¤®à¤¿à¤²à¤¾`);
  return text;
}

async function callAIWithFailover(systemPrompt, userPrompt, expectJson = true) {
  assertNoCustomerPII(systemPrompt + '\n' + userPrompt);
  const providers = (await getStoredProviders()).filter((p) => p.enabled && String(p.apiKey || '').trim());
  if (!providers.length) {
    throw new Error('AI à¤¸à¥‡à¤µà¤¾ à¤…à¤­à¥€ à¤¤à¥ˆà¤¯à¤¾à¤° à¤¨à¤¹à¥€à¤‚ à¤¹à¥ˆà¥¤ à¤•à¥ƒà¤ªà¤¯à¤¾ à¤¡à¥‡à¤µà¤²à¤ªà¤°/à¤®à¥ˆà¤¨à¥‡à¤œà¤° à¤¸à¥‡ à¤¸à¤‚à¤ªà¤°à¥à¤• à¤•à¤°à¥‡à¤‚à¥¤');
  }
  const errs = [];
  for (const p of providers) {
    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        const raw = await callSingleProvider(p, systemPrompt, userPrompt, expectJson);
        const data = expectJson ? parseJSONFromAI(raw) : raw;
        return { providerName: p.name, data };
      } catch (err) {
        const isQuota = err.status === 429 || err.status === 402 || /quota|rate|limit/i.test(String(err.message));
        if (attempt === 1 && !isQuota) continue;
        errs.push(`${p.name}: ${err.message}`);
        break;
      }
    }
  }
  throw new Error('AI à¤¸à¥‡à¤µà¤¾ à¤…à¤­à¥€ à¤‰à¤ªà¤²à¤¬à¥à¤§ à¤¨à¤¹à¥€à¤‚ à¤¹à¥ˆà¥¤ (' + errs[0] + ')');
}

// --- 4-Channel Sender ---
async function getChannelCreds(channel) {
  const stored = await getStoredChannelConfig();
  return {
    whatsapp: {
      phoneNumberId: stored.whatsapp?.phoneNumberId || process.env.WHATSAPP_PHONE_NUMBER_ID || '',
      accessToken: stored.whatsapp?.accessToken || process.env.WHATSAPP_ACCESS_TOKEN || '',
    },
    sms: {
      apiKey: stored.sms?.apiKey || process.env.FAST2SMS_API_KEY || '',
    },
    gmail: {
      user: stored.gmail?.user || process.env.GMAIL_USER || '',
      appPassword: stored.gmail?.appPassword || process.env.GMAIL_APP_PASSWORD || '',
    },
    instagram: {
      userId: stored.instagram?.userId || process.env.IG_USER_ID || '',
      accessToken: stored.instagram?.accessToken || process.env.IG_ACCESS_TOKEN || '',
    },
  }[channel] || {};
}

async function sendOneChannelItem(channel, item, config = {}) {
  const creds = await getChannelCreds(channel);

  if (channel === 'whatsapp') {
    if (!creds.phoneNumberId || !creds.accessToken) {
      return { id: item.id, status: 'failed', reason: 'WhatsApp API configured nahi hai' };
    }
    const to = String(item.to || '').replace(/\D/g, '');
    const tplName = String(config.whatsappTemplateName || '').trim();
    const langCode = String(config.whatsappLanguageCode || 'en').trim();
    const payload = tplName
      ? {
          messaging_product: 'whatsapp',
          to,
          type: 'template',
          template: {
            name: tplName,
            language: { code: langCode },
            components: Array.isArray(item.variables) && item.variables.length
              ? [{ type: 'body', parameters: item.variables.map((v) => ({ type: 'text', text: String(v || '') })) }]
              : [],
          },
        }
      : {
          messaging_product: 'whatsapp',
          to,
          type: 'text',
          text: { body: String(item.message || '') },
        };
    const resp = await fetch(`https://graph.facebook.com/v21.0/${encodeURIComponent(creds.phoneNumberId)}/messages`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${creds.accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) return { id: item.id, status: 'failed', reason: data?.error?.message || `HTTP ${resp.status}` };
    return { id: item.id, status: 'sent', messageId: data?.messages?.[0]?.id || 'wa_ok' };
  }

  if (channel === 'sms') {
    if (!creds.apiKey) {
      return { id: item.id, status: 'failed', reason: 'SMS (Fast2SMS) API configured nahi hai' };
    }
    const num10 = String(item.to || '').replace(/\D/g, '').slice(-10);
    if (num10.length !== 10) return { id: item.id, status: 'failed', reason: 'Invalid 10-digit SMS number' };
    const resp = await fetch('https://www.fast2sms.com/dev/bulkV2', {
      method: 'POST',
      headers: {
        authorization: creds.apiKey,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        route: config.dltTemplateId ? 'dlt' : 'q',
        sender_id: config.dltSenderId || undefined,
        message: config.dltTemplateId || String(item.message || ''),
        variables_values: Array.isArray(item.variables) ? item.variables.join('|') : undefined,
        numbers: num10,
      }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || data.return === false) {
      return { id: item.id, status: 'failed', reason: Array.isArray(data.message) ? data.message.join(', ') : (data.message || `HTTP ${resp.status}`) };    }
    return { id: item.id, status: 'sent', messageId: data.request_id || 'sms_ok' };
  }

  if (channel === 'gmail') {
    if (!isValidEmail(item.to)) return { id: item.id, status: 'failed', reason: 'Invalid Gmail address' };
    const msgId = await sendEmailRaw(item.to, String(config.subject || item.subject || 'Nanda Media'), String(item.message || ''), '', creds);
    return { id: item.id, status: 'sent', messageId: msgId };
  }

  if (channel === 'instagram') {
    if (!creds.userId || !creds.accessToken) {
      return { id: item.id, status: 'failed', reason: 'Instagram API configured nahi hai' };
    }
    const recipientId = String(item.to || '').trim();
    if (!/^\d{5,}$/.test(recipientId)) {
      return { id: item.id, status: 'failed', reason: 'Instagram API ke liye IGSID chahiye (sirf unko jinhone pehle message kiya ho).' };
    }
    const resp = await fetch(`https://graph.instagram.com/v21.0/${encodeURIComponent(creds.userId)}/messages`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${creds.accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        recipient: { id: recipientId },
        message: { text: String(item.message || '') },
      }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) return { id: item.id, status: 'failed', reason: data?.error?.message || `HTTP ${resp.status}` };
    return { id: item.id, status: 'sent', messageId: data?.message_id || 'ig_ok' };
  }

  return { id: item.id, status: 'failed', reason: 'Unknown channel' };
}

// --- Health & Auth Routes ---
app.get('/health', (req, res) => {
  res.json({ ok: true, db: Boolean(pool), time: new Date().toISOString() });
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const mode = String(req.body.mode || 'guest');
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const phoneRaw = String(req.body.phone || '').trim();

    if (mode === 'developer') {
      const pEmail = String(process.env.PANEL_EMAIL || '').trim().toLowerCase();
      const pPass = String(process.env.PANEL_PASSWORD || '');
      if (!pEmail || !pPass) {
        return res.status(500).json({ error: 'Server PAR PANEL_EMAIL / PANEL_PASSWORD set nahi hai.' });
      }
      if (!safeEq(email, pEmail) || !safeEq(password, pPass)) {
        await logActivity(email, 'unknown', 'DEV_LOGIN_FAIL', 'Galat Developer login attempt', true);
        await alertFounder('Failed Developer Login', `Attempted Email: ${email}\nTime: ${formatDateTimeIST()}`);
        return res.status(401).json({ error: 'Galat Developer Gmail ya Password.' });
      }
      const sid = crypto.randomBytes(24).toString('hex');
      const s = { sid, role: 'developer', email, phone: '', vaultUnlocked: false, expiresAt: Date.now() + 12 * 3600 * 1000 };
      sessions.set(sid, s);
      setSessionCookie(req, res, sid);
      if (pool) {
        await pool.query('INSERT INTO guest_sessions (sid, email, phone, role) VALUES ($1,$2,$3,$4)', [sid, email, '', 'developer']);
      }
      await logActivity(email, 'developer', 'DEV_LOGIN', 'Developer logged in');
      return res.json({ ok: true, role: 'developer', email, vaultUnlocked: false });
    }

    // Guest login
    if (!isValidEmail(email)) return res.status(400).json({ error: 'à¤•à¥ƒà¤ªà¤¯à¤¾ à¤¸à¤¹à¥€ Gmail à¤ªà¤¤à¤¾ à¤¡à¤¾à¤²à¥‡à¤‚à¥¤' });
    const phone = cleanPhone(phoneRaw);
    if (!phone) return res.status(400).json({ error: 'à¤•à¥ƒà¤ªà¤¯à¤¾ 10 à¤…à¤‚à¤•à¥‹à¤‚ à¤•à¤¾ à¤¸à¤¹à¥€ à¤­à¤¾à¤°à¤¤à¥€à¤¯ à¤®à¥‹à¤¬à¤¾à¤‡à¤² à¤¨à¤‚à¤¬à¤° à¤¡à¤¾à¤²à¥‡à¤‚à¥¤' });
    if (await isBlocked(email, phone)) {
      await logActivity(email, 'guest', 'BLOCKED_LOGIN_TRY', `Blocked guest tried login: ${phone}`, true);
      return res.status(403).json({ error: 'à¤†à¤ªà¤•à¤¾ à¤à¤•à¥à¤¸à¥‡à¤¸ à¤¬à¥à¤²à¥‰à¤• à¤¹à¥ˆà¥¤ à¤•à¥ƒà¤ªà¤¯à¤¾ à¤®à¥ˆà¤¨à¥‡à¤œà¤° à¤¸à¥‡ à¤¸à¤‚à¤ªà¤°à¥à¤• à¤•à¤°à¥‡à¤‚à¥¤', blocked: true });
    }
    const sid = crypto.randomBytes(24).toString('hex');
    const s = { sid, role: 'guest', email, phone, vaultUnlocked: false, expiresAt: Date.now() + 12 * 3600 * 1000 };
    sessions.set(sid, s);
    setSessionCookie(req, res, sid);
    if (pool) {
      await pool.query('INSERT INTO guest_sessions (sid, email, phone, role) VALUES ($1,$2,$3,$4)', [sid, email, phone, 'guest']);
    }
    await logActivity(email, 'guest', 'GUEST_LOGIN', `Guest logged in (${phone})`);
    res.json({ ok: true, role: 'guest', email, phone, vaultUnlocked: false });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/logout', async (req, res) => {
  const s = getSession(req);
  if (s) {
    if (pool) {
      await pool.query(
        'UPDATE guest_sessions SET logout_at=NOW(), duration_sec=EXTRACT(EPOCH FROM (NOW()-login_at))::int WHERE sid=$1',
        [s.sid]
      ).catch(() => {});
    }
    sessions.delete(s.sid);
  }
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/me', requireAuth, async (req, res) => {
  const cfg = await getConfig();
  res.json({
    role: req.user.role,
    email: req.user.email,
    phone: req.user.phone || '',
    vaultUnlocked: Boolean(req.user.role === 'developer' && req.user.vaultUnlocked),
    ready: Boolean(cfg.hp1_enabled && cfg.hp2_enabled),
    hp1Enabled: Boolean(cfg.hp1_enabled),
    hp2Enabled: Boolean(cfg.hp2_enabled),
  });
});

// --- Hidden Power Vault (Developer Only) ---
app.post('/api/vault/unlock', requireAuth, async (req, res) => {
  try {
    if (req.user.role !== 'developer') {
      const strike = await applyGuestStrike(req.user, 'Unauthorized vault access attempt', 'Attempted /api/vault/unlock');
      return res.status(403).json({
        error: strike.blockedNow
          ? 'à¤²à¤—à¤¾à¤¤à¤¾à¤° à¤…à¤¨à¥à¤šà¤¿à¤¤ à¤ªà¥à¤°à¤¯à¤¾à¤¸ à¤•à¥‡ à¤•à¤¾à¤°à¤£ à¤†à¤ªà¤•à¤¾ à¤à¤•à¥à¤¸à¥‡à¤¸ à¤¬à¥à¤²à¥‰à¤• à¤•à¤° à¤¦à¤¿à¤¯à¤¾ à¤—à¤¯à¤¾ à¤¹à¥ˆà¥¤'
          : `à¤¯à¤¹ à¤µà¤¿à¤•à¤²à¥à¤ª à¤‰à¤ªà¤²à¤¬à¥à¤§ à¤¨à¤¹à¥€à¤‚ à¤¹à¥ˆà¥¤ à¤šà¥‡à¤¤à¤¾à¤µà¤¨à¥€ ${strike.strikeNo}/3à¥¤`,
        blocked: strike.blockedNow,
      });
    }
    const vEmail = String(process.env.VAULT_EMAIL || process.env.PANEL_EMAIL || '').trim().toLowerCase();
    const vPass = String(process.env.VAULT_PASSWORD || process.env.PANEL_PASSWORD || '');
    const email = String(req.body.email || '').trim().toLowerCase();
    const pass = String(req.body.password || '');

    if (vEmail && vPass && safeEq(email, vEmail) && safeEq(pass, vPass)) {
      const s = getSession(req);
      if (s) sessions.set(s.sid, { ...s, vaultUnlocked: true });
      if (pool) await pool.query('UPDATE app_config SET failed_vault_attempts=0 WHERE id=1');
      await logActivity(req.user.email, 'developer', 'VAULT_UNLOCK', 'Hidden Power Vault unlocked');
      return res.json({ ok: true });
    }

    let attempts = 1;
    if (pool) {
      const r = await pool.query('UPDATE app_config SET failed_vault_attempts=failed_vault_attempts+1 WHERE id=1 RETURNING failed_vault_attempts');
      attempts = r.rows[0].failed_vault_attempts;
    }
    await logActivity(req.user.email, 'developer', 'TAMPER_ALERT', `Wrong vault password #${attempts} (tried: ${email})`, true);
    if (attempts >= 2) {
      await alertFounder(`TAMPER ALERT #${attempts}`, `Hidden Power Vault par galat password try hua!\nActor: ${req.user.email}\nTried Email: ${email}\nTime: ${formatDateTimeIST()}`);
    }
    res.status(401).json({ error: `à¤—à¤²à¤¤ Vault Gmail à¤¯à¤¾ Password (à¤ªà¥à¤°à¤¯à¤¾à¤¸ #${attempts})` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/vault/lock', requireAuth, (req, res) => {
  const s = getSession(req);  const s = getSession(req);
  if (s) sessions.set(s.sid, { ...s, vaultUnlocked: false });
  res.json({ ok: true });
});

app.get('/api/vault/overview', requireAuth, requireVault, async (req, res) => {
  try {
    const cfg = await getConfig();
    const providers = (await getStoredProviders()).map((p) => ({
      id: p.id,
      name: p.name,
      type: p.type,
      model: p.model,
      baseUrl: p.baseUrl || '',
      enabled: Boolean(p.enabled),
      custom: Boolean(p.custom),
      hasKey: Boolean(String(p.apiKey || '').trim()),
    }));
    const chStored = await getStoredChannelConfig();
    const channels = {
      whatsapp: { phoneNumberId: chStored.whatsapp?.phoneNumberId || '', hasToken: Boolean(chStored.whatsapp?.accessToken || process.env.WHATSAPP_ACCESS_TOKEN) },
      sms: { hasKey: Boolean(chStored.sms?.apiKey || process.env.FAST2SMS_API_KEY) },
      gmail: { user: chStored.gmail?.user || process.env.GMAIL_USER || '', hasPass: Boolean(chStored.gmail?.appPassword || process.env.GMAIL_APP_PASSWORD) },
      instagram: { userId: chStored.instagram?.userId || '', hasToken: Boolean(chStored.instagram?.accessToken || process.env.IG_ACCESS_TOKEN) },
    };
    const guestSessions = pool ? (await pool.query('SELECT * FROM guest_sessions ORDER BY login_at DESC LIMIT 80')).rows : [];
    const blocked = pool ? (await pool.query('SELECT * FROM blocked_users ORDER BY blocked_at DESC LIMIT 80')).rows : [];
    const logs = pool ? (await pool.query('SELECT * FROM activity_logs ORDER BY created_at DESC LIMIT 120')).rows : [];
    const strikes = pool ? (await pool.query('SELECT * FROM security_strikes ORDER BY created_at DESC LIMIT 80')).rows : [];
    res.json({
      config: {
        hp1Enabled: Boolean(cfg.hp1_enabled),
        hp2Enabled: Boolean(cfg.hp2_enabled),
        hp3Enabled: Boolean(cfg.hp3_enabled),
        rukMuted: Boolean(cfg.ruk_muted),
        failedVaultAttempts: Number(cfg.failed_vault_attempts || 0),
      },
      providers,
      channels,
      sessions: guestSessions,
      blocked,
      logs,
      strikes,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/vault/config', requireAuth, requireVault, async (req, res) => {
  try {
    if (!pool) return res.status(400).json({ error: 'Database connected nahi hai' });
    const { hp1Enabled, hp2Enabled, hp3Enabled, rukMuted } = req.body;
    await pool.query(
      'UPDATE app_config SET hp1_enabled=$1, hp2_enabled=$2, hp3_enabled=$3, ruk_muted=$4, updated_at=NOW() WHERE id=1',
      [Boolean(hp1Enabled), Boolean(hp2Enabled), Boolean(hp3Enabled), Boolean(rukMuted)]
    );
    await logActivity(req.user.email, 'developer', 'VAULT_CONFIG', `HP1:${hp1Enabled} HP2:${hp2Enabled} HP3:${hp3Enabled} RUK:${rukMuted}`);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/vault/providers', requireAuth, requireVault, async (req, res) => {
  try {
    if (!pool) return res.status(400).json({ error: 'Database connected nahi hai' });
    const incoming = Array.isArray(req.body.providers) ? req.body.providers : [];
    const existing = await getStoredProviders();
    const existingMap = new Map(existing.map((p) => [p.id, p]));
    const cleaned = incoming.map((p) => {
      const prev = existingMap.get(p.id);
      const rawKey = String(p.apiKey || '').trim();
      const apiKey = rawKey === '__KEEP__' || (!rawKey && p.keepExistingKey && prev) ? (prev?.apiKey || '') : rawKey;
      return {
        id: String(p.id || 'custom_' + Date.now()),
        name: String(p.name || 'AI'),
        type: ['gemini', 'anthropic', 'openai_compat'].includes(p.type) ? p.type : 'openai_compat',
        model: String(p.model || '').trim(),
        baseUrl: String(p.baseUrl || '').trim(),
        apiKey,
        enabled: Boolean(p.enabled),
        custom: Boolean(p.custom),
      };
    });
    await pool.query('UPDATE app_config SET ai_providers_enc=$1, updated_at=NOW() WHERE id=1', [encryptText(JSON.stringify(cleaned))]);
    await logActivity(req.user.email, 'developer', 'VAULT_AI_SAVE', `Updated ${cleaned.length} AI providers`);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/vault/providers/test', requireAuth, requireVault, async (req, res) => {
  try {
    const id = String(req.body.id || '');
    const providers = await getStoredProviders();
    const p = providers.find((x) => x.id === id);
    if (!p) return res.status(404).json({ error: 'Provider not found' });
    const raw = await callSingleProvider(p, 'Reply strictly in JSON: {"ok": true}', 'Say ok', true);
    parseJSONFromAI(raw);
    res.json({ ok: true, message: `${p.name} (${p.model}) kaam kar raha hai!` });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/vault/channels', requireAuth, requireVault, async (req, res) => {
  try {
    if (!pool) return res.status(400).json({ error: 'Database connected nahi hai' });
    const cur = await getStoredChannelConfig();
    const b = req.body || {};
    const next = {
      whatsapp: {
        phoneNumberId: String(b.whatsapp?.phoneNumberId ?? cur.whatsapp?.phoneNumberId ?? '').trim(),
        accessToken: b.whatsapp?.accessToken && b.whatsapp.accessToken !== '__KEEP__' ? String(b.whatsapp.accessToken).trim() : (cur.whatsapp?.accessToken || ''),
      },
      sms: {
        apiKey: b.sms?.apiKey && b.sms.apiKey !== '__KEEP__' ? String(b.sms.apiKey).trim() : (cur.sms?.apiKey || ''),
      },
      gmail: {
        user: String(b.gmail?.user ?? cur.gmail?.user ?? '').trim(),
        appPassword: b.gmail?.appPassword && b.gmail.appPassword !== '__KEEP__' ? String(b.gmail.appPassword).replace(/\s+/g, '') : (cur.gmail?.appPassword || ''),
      },
      instagram: {
        userId: String(b.instagram?.userId ?? cur.instagram?.userId ?? '').trim(),
        accessToken: b.instagram?.accessToken && b.instagram.accessToken !== '__KEEP__' ? String(b.instagram.accessToken).trim() : (cur.instagram?.accessToken || ''),
      },
    };
    await pool.query('UPDATE app_config SET channel_config_enc=$1, updated_at=NOW() WHERE id=1', [encryptText(JSON.stringify(next))]);
    await logActivity(req.user.email, 'developer', 'VAULT_CHANNELS_SAVE', 'Channel configuration updated');
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/vault/block', requireAuth, requireVault, async (req, res) => {
  try {
    if (!pool) return res.status(400).json({ error: 'Database connected nahi hai' });
    const action = String(req.body.action || 'block');
    const email = String(req.body.email || '').trim().toLowerCase();
    const phone = cleanPhone(req.body.phone || '');
    const reason = String(req.body.reason || 'Blocked by Developer').slice(0, 200);
    if (!email && !phone) return res.status(400).json({ error: 'Email ya Phone zaroori hai' });

    if (action === 'unblock') {      await pool.query(
        'DELETE FROM blocked_users WHERE ($1 <> \'\' AND LOWER(email)=$1) OR ($2 <> \'\' AND phone=$2)',
        [email, phone]
      );
      if (req.body.resetStrikes) {
        await pool.query(
          'DELETE FROM security_strikes WHERE ($1 <> \'\' AND LOWER(email)=$1) OR ($2 <> \'\' AND phone=$2)',
          [email, phone]
        );
      }
      await logActivity(req.user.email, 'developer', 'UNBLOCK', `${email} ${phone}`);
      return res.json({ ok: true });
    }

    if (!(await isBlocked(email, phone))) {
      await pool.query('INSERT INTO blocked_users (email, phone, reason, blocked_by) VALUES ($1,$2,$3,$4)', [email, phone, reason, req.user.email]);
    }
    kickUserSessions(email, phone);
    await logActivity(req.user.email, 'developer', 'BLOCK', `${email} ${phone} â€” ${reason}`);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- Server-Side AI Endpoint with Hidden Observer ---
app.post('/api/ai', requireAuth, async (req, res) => {
  try {
    const cfg = await getConfig();
    if (!cfg.hp1_enabled) {
      return res.status(503).json({
        error: req.user.role === 'developer'
          ? 'HP1 (AI) abhi band hai. Hidden Power Vault se ON karein.'
          : 'AI à¤¸à¥‡à¤µà¤¾ à¤…à¤­à¥€ à¤‰à¤ªà¤²à¤¬à¥à¤§ à¤¨à¤¹à¥€à¤‚ à¤¹à¥ˆà¥¤ à¤•à¥ƒà¤ªà¤¯à¤¾ à¤®à¥ˆà¤¨à¥‡à¤œà¤° à¤¸à¥‡ à¤¸à¤‚à¤ªà¤°à¥à¤• à¤•à¤°à¥‡à¤‚à¥¤',
      });
    }

    const systemPrompt = String(req.body.systemPrompt || '');
    const userPrompt = String(req.body.userPrompt || '');
    const expectJson = req.body.expectJson !== false;
    const purpose = String(req.body.purpose || 'draft');

    // Hidden Observer check for Guests (always runs BEFORE calling AI)
    if (req.user.role === 'guest') {
      const violation = detectViolation(userPrompt);
      if (violation) {
        const strike = await applyGuestStrike(req.user, violation, userPrompt);
        const politeMsg = strike.blockedNow
          ? 'à¤²à¤—à¤¾à¤¤à¤¾à¤° à¤…à¤¨à¥à¤šà¤¿à¤¤ à¤…à¤¨à¥à¤°à¥‹à¤§à¥‹à¤‚ à¤•à¥‡ à¤•à¤¾à¤°à¤£ à¤†à¤ªà¤•à¤¾ à¤à¤•à¥à¤¸à¥‡à¤¸ à¤¬à¥à¤²à¥‰à¤• à¤•à¤° à¤¦à¤¿à¤¯à¤¾ à¤—à¤¯à¤¾ à¤¹à¥ˆà¥¤ à¤•à¥ƒà¤ªà¤¯à¤¾ à¤®à¥ˆà¤¨à¥‡à¤œà¤° à¤¸à¥‡ à¤¸à¤‚à¤ªà¤°à¥à¤• à¤•à¤°à¥‡à¤‚à¥¤'
          : `à¤¯à¤¹ à¤ªà¥à¤°à¤¶à¥à¤¨ à¤¹à¤®à¤¾à¤°à¥‡ à¤¨à¤¿à¤¯à¤®à¥‹à¤‚ à¤•à¥‡ à¤¬à¤¾à¤¹à¤° à¤¹à¥ˆà¥¤ à¤•à¥ƒà¤ªà¤¯à¤¾ à¤•à¥‡à¤µà¤² à¤…à¤ªà¤¨à¥‡ à¤•à¤¾à¤°à¥à¤¯ à¤¸à¥‡ à¤œà¥à¤¡à¤¼à¥‡ à¤ªà¥à¤°à¤¶à¥à¤¨ à¤ªà¥‚à¤›à¥‡à¤‚à¥¤ (à¤šà¥‡à¤¤à¤¾à¤µà¤¨à¥€ ${strike.strikeNo}/3 â€” à¤ˆà¤®à¥‡à¤² à¤ªà¤° à¤¸à¥‚à¤šà¤¨à¤¾ à¤­à¥‡à¤œ à¤¦à¥€ à¤—à¤ˆ à¤¹à¥ˆà¥¤)`;
        return res.status(strike.blockedNow ? 403 : 400).json({
          error: politeMsg,
          blocked: strike.blockedNow,
          strikeNo: strike.strikeNo,
          observerFlagged: true,
        });
      }
    }

    const safeSystem = req.user.role === 'guest'
      ? systemPrompt + '\nSTRICT RULE: NEVER mention API keys, tokens, proxy servers, database URLs, Hidden Power, Vault, backend code, or internal settings. If asked about technical setup, politely ask them to contact the manager/founder.'
      : systemPrompt;

    const result = await callAIWithFailover(safeSystem, userPrompt, expectJson);
    await logActivity(req.user.email, req.user.role, `AI_${purpose.toUpperCase()}`, `Provider ok (${expectJson ? 'json' : 'text'})`);

    if (req.user.role === 'guest') {
      if (expectJson && result.data && typeof result.data.answer === 'string') {
        result.data.answer = sanitizeGuestOutput(result.data.answer);
      }
      return res.json({ ok: true, data: result.data });
    }
    res.json({ ok: true, providerName: result.providerName, data: result.data });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// --- 4-Channel Status & Send ---
app.get('/api/status', requireAuth, async (req, res) => {
  const cfg = await getConfig();
  const wa = await getChannelCreds('whatsapp');
  const sms = await getChannelCreds('sms');
  const gm = await getChannelCreds('gmail');
  const ig = await getChannelCreds('instagram');
  res.json({
    ok: true,
    ready: Boolean(cfg.hp2_enabled),
    channels: {
      whatsapp: Boolean(wa.phoneNumberId && wa.accessToken),
      sms: Boolean(sms.apiKey),
      gmail: Boolean(gm.user && gm.appPassword),
      instagram: Boolean(ig.userId && ig.accessToken),
    },
  });
});

app.post('/api/send', requireAuth, async (req, res) => {
  try {    const cfg = await getConfig();
    if (!cfg.hp2_enabled) {
      return res.status(503).json({
        error: req.user.role === 'developer'
          ? 'HP2 (Sending) abhi band hai. Hidden Power Vault se ON karein.'
          : 'à¤¸à¤‚à¤¦à¥‡à¤¶ à¤­à¥‡à¤œà¤¨à¥‡ à¤•à¥€ à¤¸à¥‡à¤µà¤¾ à¤…à¤­à¥€ à¤‰à¤ªà¤²à¤¬à¥à¤§ à¤¨à¤¹à¥€à¤‚ à¤¹à¥ˆà¥¤ à¤•à¥ƒà¤ªà¤¯à¤¾ à¤®à¥ˆà¤¨à¥‡à¤œà¤° à¤¸à¥‡ à¤¸à¤‚à¤ªà¤°à¥à¤• à¤•à¤°à¥‡à¤‚à¥¤',
      });
    }
    const channel = String(req.body.channel || 'whatsapp').toLowerCase();
    const isTest = Boolean(req.body.isTest);
    const items = Array.isArray(req.body.items) ? req.body.items.slice(0, 25) : [];
    const sendCfg = req.body.config || {};
    if (!['whatsapp', 'sms', 'gmail', 'instagram'].includes(channel)) {
      return res.status(400).json({ error: 'à¤…à¤®à¤¾à¤¨à¥à¤¯ à¤šà¥ˆà¤¨à¤²' });
    }
    if (!items.length) return res.status(400).json({ error: 'à¤•à¥‹à¤ˆ à¤¸à¤‚à¤¦à¥‡à¤¶ à¤¨à¤¹à¥€à¤‚ à¤®à¤¿à¤²à¤¾' });

    const results = [];
    for (const it of items) {
      try {
        results.push(await sendOneChannelItem(channel, it, sendCfg));
      } catch (e) {
        results.push({ id: it.id, status: 'failed', reason: e.message });
      }
    }
    const sentCnt = results.filter((r) => r.status === 'sent').length;
    await logActivity(req.user.email, req.user.role, isTest ? `TEST_SEND_${channel.toUpperCase()}` : `SEND_${channel.toUpperCase()}`, `Sent ${sentCnt}/${results.length}`);
    res.json({ ok: true, results });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- Billing & Work Log Sheet (Permanent in Neon DB, NO customer PII) ---
app.get('/api/billing', requireAuth, async (req, res) => {
  if (!pool) return res.json({ records: [] });
  const r = await pool.query('SELECT * FROM billing_records ORDER BY id DESC LIMIT 300');
  res.json({ records: r.rows });
});

app.post('/api/billing', requireAuth, async (req, res) => {
  try {
    const b = req.body || {};
    const count = Math.max(0, Number(b.count || 0));
    if (!count) return res.status(400).json({ error: 'à¤¸à¤‚à¤–à¥à¤¯à¤¾ 0 à¤¸à¥‡ à¤…à¤§à¤¿à¤• à¤¹à¥‹à¤¨à¥€ à¤šà¤¾à¤¹à¤¿à¤' });
    const amount = count * RATE_PER_MSG;
    const date = String(b.date || todayIST());
    const clientName = String(b.clientName || 'Client').slice(0, 120);
    const businessType = String(b.businessType || '').slice(0, 100);
    const channel = String(b.channel || '').slice(0, 40);
    const summary = String(b.summary || `${channel} campaign (${count} msgs)`).slice(0, 300);
    const langGroups = String(b.languageGroups || '').slice(0, 200);

    if (pool) {
      await pool.query(
        'INSERT INTO billing_records (bill_date, client_name, business_type, channel, message_count, amount_inr, done_by_email) VALUES ($1,$2,$3,$4,$5,$6,$7)',
        [date, clientName, businessType, channel, count, amount, req.user.email]
      );
      await pool.query(
        'INSERT INTO work_logs (work_date, client_name, business_type, channel, message_count, amount_inr, language_groups, summary, done_by_email, done_by_role) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',
        [date, clientName, businessType, channel, count, amount, langGroups, summary, req.user.email, req.user.role]
      );
    }
    await logActivity(req.user.email, req.user.role, 'BILLING_WORK_SAVED', `${clientName} | ${channel} | ${count} msgs | â‚¹${amount}`);
    res.json({ ok: true, amount });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/worklogs', requireAuth, async (req, res) => {
  if (!pool) return res.json({ logs: [] });
  const r = await pool.query('SELECT * FROM work_logs ORDER BY id DESC LIMIT 300');
  res.json({ logs: r.rows });
});

app.post('/api/worklogs', requireAuth, async (req, res) => {
  try {
    if (!pool) return res.status(400).json({ error: 'Database connected nahi hai' });
    const b = req.body || {};
    await pool.query(
      'INSERT INTO work_logs (work_date, client_name, business_type, channel, message_count, amount_inr, language_groups, summary, done_by_email, done_by_role) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',
      [
        String(b.workDate || todayIST()),
        String(b.clientName || 'Client').slice(0, 120),
        String(b.businessType || '').slice(0, 100),
        String(b.channel || '').slice(0, 60),
        Math.max(0, Number(b.messageCount || 0)),
        Math.max(0, Number(b.amountInr || 0)),
        String(b.languageGroups || '').slice(0, 200),
        maskSecrets(b.summary || '').slice(0, 500),
        req.user.email,
        req.user.role,
      ]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- AI Client Completion Report Generator ---
app.post('/api/report/generate', requireAuth, async (req, res) => {
  try {
    const b = req.body || {};
    const clientName = String(b.clientName || 'Client').slice(0, 120);
    const businessType = String(b.businessType || '').slice(0, 100);
    const channel = String(b.channel || 'WhatsApp').slice(0, 60);
    const count = Math.max(0, Number(b.messageCount || 0));
    const amount = Number(b.amountInr || count * RATE_PER_MSG);
    const workDate = String(b.workDate || todayIST());
    const langGroups = String(b.languageGroups || '-').slice(0, 200);
    const note = maskSecrets(b.note || '').slice(0, 500);

    let reportBody = '';
    const cfg = await getConfig();
    if (cfg.hp1_enabled) {
      try {
        const sys = 'You write polished, polite, professional client campaign completion reports in Hindi (Devanagari) with clear English headings where helpful. Do NOT invent fake numbers, results, or customer names. Use ONLY the given data. Reply strictly in JSON: {"title": "...", "summary": "...", "highlights": ["...", "..."], "next_steps": "..."}';
        const usr = `Agency: Nanda Media\nClient: ${clientName}\nBusiness Type: ${businessType}\nDate: ${workDate}\nChannel: ${channel}\nMessages Sent: ${count}\nBilling Amount: INR ${amount}\nLanguages Used: ${langGroups}\nExtra Work Note: ${note || 'Campaign executed cleanly with consent & STOP filtering.'}`;
        const ai = await callAIWithFailover(sys, usr, true);
        const d = ai.data || {};
        reportBody = [
          d.title || `${clientName} â€” Campaign Completion Report`,
          `à¤¦à¤¿à¤¨à¤¾à¤‚à¤•: ${workDate}`,
          '',
          d.summary || `${clientName} (${businessType}) à¤•à¥‡ à¤²à¤¿à¤ ${channel} à¤…à¤­à¤¿à¤¯à¤¾à¤¨ à¤¸à¤«à¤²à¤¤à¤¾à¤ªà¥‚à¤°à¥à¤µà¤• à¤ªà¥‚à¤°à¤¾ à¤•à¤¿à¤¯à¤¾ à¤—à¤¯à¤¾à¥¤`,
          '',
          'à¤®à¥à¤–à¥à¤¯ à¤•à¤¾à¤°à¥à¤¯ à¤¬à¤¿à¤‚à¤¦à¥:',
          ...(Array.isArray(d.highlights) ? d.highlights.map((h) => `â€¢ ${h}`) : [`â€¢ à¤•à¥à¤² ${count} à¤®à¤¾à¤¨à¥à¤¯ à¤—à¥à¤°à¤¾à¤¹à¤•à¥‹à¤‚ à¤•à¥‹ à¤¸à¤‚à¤¦à¥‡à¤¶ à¤­à¥‡à¤œà¥‡ à¤—à¤à¥¤`]),
          '',
          `à¤•à¥à¤² à¤¸à¤‚à¤¦à¥‡à¤¶: ${count} | à¤•à¥à¤² à¤°à¤¾à¤¶à¤¿: â‚¹${amount}`,
          '',
          'à¤…à¤—à¤²à¥‡ à¤•à¤¦à¤®:',
          d.next_steps || 'à¤…à¤—à¤²à¥‡ à¤…à¤­à¤¿à¤¯à¤¾à¤¨ à¤¯à¤¾ à¤«à¤¼à¥‰à¤²à¥‹-à¤…à¤ª à¤•à¥‡ à¤²à¤¿à¤ Nanda Media à¤Ÿà¥€à¤® à¤¸à¥‡ à¤¸à¤‚à¤ªà¤°à¥à¤• à¤•à¤°à¥‡à¤‚à¥¤',
        ].join('\n');
      } catch (_) {}
    }

    if (!reportBody) {
      reportBody = [
        `${clientName} â€” Campaign Completion Report`,
        `à¤¦à¤¿à¤¨à¤¾à¤‚à¤•: ${workDate}`,
        `à¤µà¥à¤¯à¤µà¤¸à¤¾à¤¯: ${businessType}`,
        `à¤šà¥ˆà¤¨à¤²: ${channel}`,
        `à¤­à¤¾à¤·à¤¾ à¤¸à¤®à¥‚à¤¹: ${langGroups}`,
        `à¤•à¥à¤² à¤­à¥‡à¤œà¥‡ à¤—à¤ à¤¸à¤‚à¤¦à¥‡à¤¶: ${count}`,
        `à¤•à¥à¤² à¤°à¤¾à¤¶à¤¿ (â‚¹10 Ã— ${count}): â‚¹${amount}`,
        note ? `à¤…à¤¤à¤¿à¤°à¤¿à¤•à¥à¤¤ à¤¨à¥‹à¤Ÿ: ${note}` : '',
        '',
        'à¤¸à¤­à¥€ à¤¸à¤‚à¤¦à¥‡à¤¶ à¤¸à¤¹à¤®à¤¤à¤¿ (Consent) à¤”à¤° STOP à¤œà¤¾à¤à¤š à¤•à¥‡ à¤¬à¤¾à¤¦ à¤¹à¥€ à¤­à¥‡à¤œà¥‡ à¤—à¤à¥¤',
        'â€” Nanda Media',
      ].filter(Boolean).join('\n');
    }

    const reportHtml = `<!doctype html><html lang="hi"><head><meta charset="utf-8"><title>${escapeHtml(clientName)} Report</title><style>body{font-family:system-ui,'Noto Sans Devanagari',sans-serif;max-width:720px;margin:28px auto;padding:24px;color:#0F172A;border:1px solid #CBD5E1;border-radius:12px}h1{font-size:20px;margin:0 0 6px}pre{white-space:pre-wrap;font-family:inherit;font-size:15px;line-height:1.7;background:#F8FAFC;padding:16px;border-radius:8px;border:1px solid #E2E8F0}</style></head><body><h1>Nanda Media â€” Client Work Report</h1><div style="color:#475569;font-size:13px;margin-bottom:14px">${escapeHtml(clientName)} Â· ${escapeHtml(workDate)}</div><pre>${escapeHtml(reportBody)}</pre></body></html>`;

    if (pool && b.saveToLog) {
      await pool.query(
        'INSERT INTO work_logs (work_date, client_name, business_type, channel, message_count, amount_inr, language_groups, summary, done_by_email, done_by_role) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',
        [workDate, clientName, businessType, channel, count, amount, langGroups, note || 'Client AI report generated', req.user.email, req.user.role]
      );
    }

    await logActivity(req.user.email, req.user.role, 'CLIENT_REPORT_GEN', `${clientName} | ${channel} | ${count} msgs`);
    res.json({ ok: true, reportText: reportBody, reportHtml });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }});

// --- Daily 7:00 PM IST Report ---
async function buildDailyReportText() {
  const date = todayIST();
  if (!pool) return `Nanda Media Daily Report (${date})\nDatabase disconnected.`;
  const [gs, wl, bl, st, tm] = await Promise.all([
    pool.query(`SELECT email, phone, duration_sec, strikes FROM guest_sessions WHERE (login_at AT TIME ZONE 'Asia/Kolkata')::date = $1::date`, [date]),
    pool.query(`SELECT client_name, channel, message_count, amount_inr FROM work_logs WHERE work_date = $1`, [date]),
    pool.query(`SELECT COUNT(*)::int AS c FROM blocked_users`),
    pool.query(`SELECT email, strike_no, reason FROM security_strikes WHERE (created_at AT TIME ZONE 'Asia/Kolkata')::date = $1::date`, [date]),
    pool.query(`SELECT COUNT(*)::int AS c FROM activity_logs WHERE is_tamper=TRUE AND (created_at AT TIME ZONE 'Asia/Kolkata')::date = $1::date`, [date]),
  ]);
  const totalMsgs = wl.rows.reduce((a, r) => a + Number(r.message_count || 0), 0);
  const totalAmt = wl.rows.reduce((a, r) => a + Number(r.amount_inr || 0), 0);
  return [
    `Nanda Media Daily Report â€” ${date} (7:00 PM IST)`,
    '',
    `Aaj ka Kaam Entries: ${wl.rows.length}`,
    `Total Messages Sent: ${totalMsgs}`,
    `Total Billed: INR ${totalAmt}`,
    `Tamper Alerts Today: ${tm.rows[0]?.c || 0}`,
    `Security Strikes Today: ${st.rows.length}`,
    `Total Blocked Users: ${bl.rows[0]?.c || 0}`,
    '',
    'Sessions Today:',
    ...(gs.rows.length ? gs.rows.map((s) => `- ${s.email} (${s.phone || 'dev'}) Â· ${Math.round((s.duration_sec || 0) / 60)} min Â· strikes:${s.strikes || 0}`) : ['- Koi session nahi']),
    '',
    'Strikes Today:',
    ...(st.rows.length ? st.rows.map((x) => `- ${x.email} [Strike ${x.strike_no}/3]: ${x.reason}`) : ['- Koi violation nahi']),
  ].join('\n');
}

app.post('/api/vault/send-report-now', requireAuth, requireVault, async (req, res) => {
  try {
    const text = await buildDailyReportText();
    const sent = await alertFounder(`Daily Report (${todayIST()})`, text);
    res.json({ ok: true, sent, preview: text });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

cron.schedule('0 19 * * *', async () => {
  try {
    const cfg = await getConfig();
    if (!cfg.hp3_enabled || cfg.ruk_muted) return;
    const text = await buildDailyReportText();
    await alertFounder(`Daily 7 PM IST Report (${todayIST()})`, text);
  } catch (err) {
    console.error('Cron report error:', err.message);
  }
}, { timezone: 'Asia/Kolkata' });

// --- Static Web UI ---
const publicDir = path.join(__dirname, 'public');
app.use(express.static(publicDir));

app.use((req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'API route not found' });
  }
  const indexPath = path.join(publicDir, 'index.html');
  if (fs.existsSync(indexPath)) {
    return res.sendFile(indexPath);
  }
  res.status(200).send('<!doctype html><html lang="hi"><head><meta charset="utf-8"><title>Nanda Media</title></head><body style="font-family:sans-serif;padding:24px"><h2>Nanda Media Backend Live!</h2><p>Ab GitHub mein <code>public/index.html</code> aur <code>public/app.js</code> add karein.</p></body></html>');
});

initDb()
  .catch((err) => console.error('DB init failed (check DATABASE_URL):', err.message))
  .finally(() => {
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`Nanda Media Message Center running on port ${PORT}`);
    });
  });
