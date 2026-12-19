require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const nodemailer = require('nodemailer');
const cron = require('node-cron');
const { Pool } = require('pg');

const app = express();
app.set('trust proxy', 1);
app.use(cors({ origin: process.env.ALLOWED_ORIGIN ? process.env.ALLOWED_ORIGIN.split(',') : true, credentials: true }));
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: false }));

// --- Database (Postgres: Neon / Supabase / Render Postgres) ---
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PG_SSL_DISABLE === 'true' ? false : { rejectUnauthorized: false }
});

async function initDb() {
  if (!process.env.DATABASE_URL) { console.warn('DATABASE_URL missing — DB features disabled'); return; }
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_config (
      id INT PRIMARY KEY DEFAULT 1,
      hp1 BOOLEAN NOT NULL DEFAULT FALSE,
      hp2 BOOLEAN NOT NULL DEFAULT FALSE,
      hp3 BOOLEAN NOT NULL DEFAULT TRUE,
      alerts_muted BOOLEAN NOT NULL DEFAULT FALSE,
      failed_vault_attempts INT NOT NULL DEFAULT 0
    );
    INSERT INTO app_config (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
    CREATE TABLE IF NOT EXISTS guest_sessions (
      id SERIAL PRIMARY KEY,
      role TEXT NOT NULL,
      email TEXT NOT NULL,
      phone TEXT NOT NULL DEFAULT '',
      login_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      logout_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS blocked_users (
      id SERIAL PRIMARY KEY,
      email TEXT NOT NULL DEFAULT '',
      phone TEXT NOT NULL DEFAULT '',
      reason TEXT NOT NULL DEFAULT 'Blocked by Founder',
      blocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS activity_logs (
      id SERIAL PRIMARY KEY,
      actor_email TEXT NOT NULL,
      actor_role TEXT NOT NULL,
      action TEXT NOT NULL,
      details TEXT NOT NULL,
      is_tamper BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

// --- Security helpers (Zero hardcoded secrets) ---
const sha = (v) => crypto.createHash('sha256').update(String(v || '')).digest();
const safeEq = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));
const ok = (v) => Boolean(v && String(v).trim());
const sessions = new Map();
const loginFails = new Map();

function isValidEmail(e) { return /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(String(e || '').trim()); }
function cleanIndianPhone(raw) {
  const d = String(raw || '').replace(/\D/g, '');
  if (d.length === 10 && /^[6-9]/.test(d)) return '+91' + d;
  if (d.length === 11 && d.startsWith('0') && /^[6-9]/.test(d[1])) return '+91' + d.slice(1);
  if (d.length === 12 && d.startsWith('91') && /^[6-9]/.test(d[2])) return '+' + d;
  return null;
}
function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function getSession(req) {
  const sid = parseCookies(req).nanda_sid;
  const s = sid && sessions.get(sid);
  if (s && s.exp > Date.now()) return { sid, ...s };
  if (sid) sessions.delete(sid);
  return null;
}
function setCookie(res, sid) {
  const sec = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `nanda_sid=${sid}; Path=/; HttpOnly; SameSite=Lax${sec}`);
}
function requireAuth(req, res, next) {
  const s = getSession(req);
  if (s) { req.user = s; return next(); }
  const secret = process.env.PROXY_SECRET_TOKEN || '';
  const provided = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (secret && provided && safeEq(provided, secret)) {
    req.user = { role: 'developer', email: 'api-client', vaultUnlocked: false };
    return next();
  }
  return res.status(401).json({ error: 'Unauthorized' });
}
function requireVault(req, res, next) {
  if (req.user && req.user.vaultUnlocked) return next();
  return res.status(403).json({ error: 'Hidden Power Vault locked' });
}

async function getConfig() {
  if (!process.env.DATABASE_URL) return { hp1: false, hp2: false, hp3: true, alerts_muted: false, failed_vault_attempts: 0 };
  const r = await pool.query('SELECT * FROM app_config WHERE id = 1');
  return r.rows[0] || { hp1: false, hp2: false, hp3: true, alerts_muted: false, failed_vault_attempts: 0 };
}
async function logActivity(email, role, action, details, isTamper = false) {
  if (!process.env.DATABASE_URL) return;
  const cfg = await getConfig();
  if (!cfg.hp3 && !isTamper) return;
  await pool.query(
    'INSERT INTO activity_logs (actor_email, actor_role, action, details, is_tamper) VALUES ($1,$2,$3,$4,$5)',
    [String(email || 'unknown'), String(role || 'UNKNOWN'), String(action), String(details).slice(0, 400), Boolean(isTamper)]
  );
}
async function sendMail(to, subject, text) {
  const user = process.env.GMAIL_USER;
  const pass = process.env.GMAIL_APP_PASSWORD;
  if (!ok(user) || !ok(pass) || !ok(to)) return false;
  const transporter = nodemailer.createTransport({ service: 'gmail', auth: { user, pass } });
  await transporter.sendMail({ from: user, to, subject, text });
  return true;
}
async function alertFounder(subject, text, force = false) {
  const cfg = await getConfig();
  if (!force && cfg.alerts_muted) return false;
  const to = process.env.FOUNDER_ALERT_EMAIL || process.env.PANEL_EMAIL || process.env.GMAIL_USER;
  try { return await sendMail(to, subject, text); } catch { return false; }
}
async function isBlocked(email, phone) {
  if (!process.env.DATABASE_URL) return false;
  const r = await pool.query(
    'SELECT 1 FROM blocked_users WHERE (email <> \'\' AND LOWER(email) = LOWER($1)) OR (phone <> \'\' AND phone = $2) LIMIT 1',
    [String(email || ''), String(phone || '')]
  );
  return r.rowCount > 0;
}

// --- 4 Channels (WhatsApp, Gmail, Instagram, SMS) ---
async function sendWhatsApp(item) {
  const phoneId = process.env.WHATSAPP_PHONE_NUMBER_ID;
  const token = process.env.WHATSAPP_ACCESS_TOKEN;
  if (!phoneId || !token) throw new Error('WhatsApp keys missing');
  const to = String(item.to || '').replace(/\D/g, '');
  const r = await fetch(`https://graph.facebook.com/v20.0/${phoneId}/messages`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ messaging_product: 'whatsapp', to, type: 'text', text: { body: item.message || '' } })
  });
  if (!r.ok) throw new Error(`WhatsApp HTTP ${r.status}`);
}async function sendGmail(item) {
  if (!isValidEmail(item.to)) throw new Error('Invalid email');
  const sent = await sendMail(item.to, item.subject || 'Nanda Media', item.message || '');
  if (!sent) throw new Error('Gmail SMTP missing');
}
async function sendInstagram(item) {
  if (!['dm', 'comment', 'story_reply'].includes(item.igEvent) || Number(item.igHoursAgo) > 24) {
    throw new Error('Blocked by Meta 24h rule');
  }
  const igId = process.env.INSTAGRAM_USER_ID;
  const token = process.env.INSTAGRAM_ACCESS_TOKEN;
  if (!igId || !token) throw new Error('Instagram keys missing');
  const r = await fetch(`https://graph.facebook.com/v20.0/${igId}/messages`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ recipient: { id: item.to }, message: { text: item.message || '' } })
  });
  if (!r.ok) throw new Error(`Instagram HTTP ${r.status}`);
}
async function sendSms(item) {
  const apiKey = process.env.FAST2SMS_API_KEY;
  if (!apiKey) throw new Error('Fast2SMS key missing');
  const num = String(item.to || '').replace(/\D/g, '').slice(-10);
  if (num.length !== 10) throw new Error('Invalid Indian number');
  const r = await fetch('https://www.fast2sms.com/dev/bulkV2', {
    method: 'POST',
    headers: { authorization: apiKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({ route: 'q', message: item.message || '', numbers: num })
  });
  if (!r.ok) throw new Error(`SMS HTTP ${r.status}`);
}

// --- Auth Endpoints ---
app.post('/api/login/developer', async (req, res) => {
  const ip = req.ip || 'ip';
  const rec = loginFails.get(ip) || { count: 0, until: 0 };
  if (rec.until > Date.now()) return res.status(429).json({ error: 'Too many tries. Wait 15 min.' });
  const envEmail = (process.env.PANEL_EMAIL || '').trim().toLowerCase();
  const envPass = process.env.PANEL_PASSWORD || '';
  if (!envEmail || !envPass) return res.status(503).json({ error: 'Set PANEL_EMAIL & PANEL_PASSWORD in Render Env.' });
  const email = String(req.body.email || '').trim().toLowerCase();
  const pass = String(req.body.password || '');
  if (safeEq(email, envEmail) && safeEq(pass, envPass)) {
    loginFails.delete(ip);
    let dbId = null;
    if (process.env.DATABASE_URL) {
      const r = await pool.query('INSERT INTO guest_sessions (role, email) VALUES ($1,$2) RETURNING id', ['developer', email]);
      dbId = r.rows[0].id;
    }const sid = crypto.randomBytes(32).toString('hex');
    sessions.set(sid, { role: 'developer', email, phone: '', dbId, vaultUnlocked: false, exp: Date.now() + 12 * 3600 * 1000 });
    setCookie(res, sid);
    await logActivity(email, 'developer', 'DEV_LOGIN', 'Developer logged in');
    return res.json({ ok: true, role: 'developer', email });
  }
  rec.count += 1; if (rec.count >= 5) rec.until = Date.now() + 15 * 60 * 1000;
  loginFails.set(ip, rec);
  await logActivity(email, 'UNKNOWN', 'DEV_LOGIN_FAIL', 'Wrong developer credentials', true);
  res.status(401).json({ error: 'Galat Email ya Password' });
});

app.post('/api/login/guest', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const phone = cleanIndianPhone(req.body.phone);
  if (!isValidEmail(email)) return res.status(400).json({ error: 'Valid Gmail ID daalein.' });
  if (!phone) return res.status(400).json({ error: 'Valid 10-digit Indian phone number daalein.' });
  if (await isBlocked(email, phone)) {
    await logActivity(email, 'guest', 'BLOCKED_LOGIN_ATTEMPT', `Blocked guest tried login: ${phone}`, true);
    await alertFounder('BLOCKED GUEST ATTEMPT', `Blocked user tried login: ${email} | ${phone}`);
    return res.status(403).json({ error: 'Yeh Gmail ya Phone Number founder dwara BLOCK hai.' });
  }
  let dbId = null;
  if (process.env.DATABASE_URL) {
    const r = await pool.query('INSERT INTO guest_sessions (role, email, phone) VALUES ($1,$2,$3) RETURNING id', ['guest', email, phone]);
    dbId = r.rows[0].id;
  }
  const sid = crypto.randomBytes(32).toString('hex');
  sessions.set(sid, { role: 'guest', email, phone, dbId, vaultUnlocked: false, exp: Date.now() + 12 * 3600 * 1000 });
  setCookie(res, sid);
  await logActivity(email, 'guest', 'GUEST_LOGIN', `Phone: ${phone}`);
  await alertFounder('NEW GUEST LOGIN', `Guest entered website:\nEmail: ${email}\nPhone: ${phone}`);
  res.json({ ok: true, role: 'guest', email, phone });
});

app.post('/api/logout', async (req, res) => {
  const s = getSession(req);
  if (s) {
    if (s.dbId && process.env.DATABASE_URL) {
      await pool.query('UPDATE guest_sessions SET last_seen=NOW(), logout_at=NOW() WHERE id=$1', [s.dbId]);
    }
    sessions.delete(s.sid);
  }
  res.setHeader('Set-Cookie', 'nanda_sid=; Path=/; Max-Age=0');
  res.json({ ok: true });
});

app.get('/api/me', requireAuth, async (req, res) => {
  if (req.user.dbId && process.env.DATABASE_URL) {
    pool.query('UPDATE guest_sessions SET last_seen=NOW() WHERE id=$1', [req.user.dbId]).catch(() => {});
  }
  const cfg = await getConfig();
  res.json({
    role: req.user.role, email: req.user.email, phone: req.user.phone || '',
    vaultUnlocked: Boolean(req.user.vaultUnlocked),
    ready: Boolean(cfg.hp1 && cfg.hp2)
  });
});

// --- Hidden Power Vault ---
app.post('/api/vault/unlock', requireAuth, async (req, res) => {
  const vEmail = (process.env.VAULT_EMAIL || process.env.PANEL_EMAIL || '').trim().toLowerCase();
  const vPass = process.env.VAULT_PASSWORD || process.env.PANEL_PASSWORD || '';
  const email = String(req.body.email || '').trim().toLowerCase();
  const pass = String(req.body.password || '');
  if (vEmail && vPass && safeEq(email, vEmail) && safeEq(pass, vPass)) {
    const s = getSession(req);
    if (s) sessions.set(s.sid, { ...s, vaultUnlocked: true });
    if (process.env.DATABASE_URL) await pool.query('UPDATE app_config SET failed_vault_attempts=0 WHERE id=1');
    await logActivity(req.user.email, req.user.role, 'VAULT_UNLOCK', 'Hidden Power Vault unlocked');
    return res.json({ ok: true });
  }
  let attempts = 1;
  if (process.env.DATABASE_URL) {
    const r = await pool.query('UPDATE app_config SET failed_vault_attempts=failed_vault_attempts+1 WHERE id=1 RETURNING failed_vault_attempts');
    attempts = r.rows[0].failed_vault_attempts;
  }
  await logActivity(req.user.email, req.user.role, 'TAMPER_ALERT', `Wrong vault password #${attempts} (tried: ${email})`, true);
  if (attempts >= 2) {
    await alertFounder(`TAMPER ALERT #${attempts}`, `Hidden Power Vault par galat password try hua!\nActor: ${req.user.email}\nTried Email: ${email}`);
  }
  res.status(401).json({ error: `Galat Gmail ya Password (Attempt #${attempts})` });
});

app.post('/api/vault/lock', requireAuth, (req, res) => {
  const s = getSession(req);
  if (s) sessions.set(s.sid, { ...s, vaultUnlocked: false });
  res.json({ ok: true });
});

app.get('/api/vault/data', requireAuth, requireVault, async (req, res) => {
  const cfg = await getConfig();
  const sess = process.env.DATABASE_URL ? (await pool.query('SELECT * FROM guest_sessions ORDER BY login_at DESC LIMIT 100')).rows : [];
  const blk = process.env.DATABASE_URL ? (await pool.query('SELECT * FROM blocked_users ORDER BY blocked_at DESC')).rows : [];
  const logs = process.env.DATABASE_URL ? (await pool.query('SELECT * FROM activity_logs ORDER BY created_at DESC LIMIT 150')).rows : [];
  res.json({
    config: cfg,
    channels: {
      whatsapp: ok(process.env.WHATSAPP_PHONE_NUMBER_ID) && ok(process.env.WHATSAPP_ACCESS_TOKEN),
      gmail: ok(process.env.GMAIL_USER) && ok(process.env.GMAIL_APP_PASSWORD),
      instagram: ok(process.env.INSTAGRAM_USER_ID) && ok(process.env.INSTAGRAM_ACCESS_TOKEN),
      sms: ok(process.env.FAST2SMS_API_KEY)
    },
    sessions: sess, blocked: blk, logs
  });
});

app.post('/api/vault/config', requireAuth, requireVault, async (req, res) => {
  const { hp1, hp2, hp3, alerts_muted, resetAttempts } = req.body || {};
  await pool.query(    `UPDATE app_config SET
      hp1=COALESCE($1,hp1), hp2=COALESCE($2,hp2), hp3=COALESCE($3,hp3),
      alerts_muted=COALESCE($4,alerts_muted),
      failed_vault_attempts=CASE WHEN $5 THEN 0 ELSE failed_vault_attempts END
     WHERE id=1`,
    [hp1, hp2, hp3, alerts_muted, Boolean(resetAttempts)]
  );
  res.json({ ok: true, config: await getConfig() });
});

app.post('/api/vault/block', requireAuth, requireVault, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const phone = cleanIndianPhone(req.body.phone) || String(req.body.phone || '').trim();
  if (!email && !phone) return res.status(400).json({ error: 'Email or phone required' });
  await pool.query('INSERT INTO blocked_users (email, phone, reason) VALUES ($1,$2,$3)', [email, phone, String(req.body.reason || 'Blocked by Founder')]);
  // Kick active sessions immediately
  for (const [sid, s] of sessions.entries()) {
    if ((email && s.email === email) || (phone && s.phone === phone)) sessions.delete(sid);
  }
  await logActivity(req.user.email, req.user.role, 'USER_BLOCKED', `${email} / ${phone}`);
  res.json({ ok: true });
});

app.delete('/api/vault/block/:id', requireAuth, requireVault, async (req, res) => {
  await pool.query('DELETE FROM blocked_users WHERE id=$1', [Number(req.params.id)]);
  res.json({ ok: true });
});

// --- Status, 4-Channel Send, AI Secrecy Helper & Daily 7:00 PM IST Report ---
app.get('/api/status', requireAuth, async (req, res) => {
  const cfg = await getConfig();
  if (req.user.role !== 'developer') return res.json({ ok: true, ready: Boolean(cfg.hp1 && cfg.hp2) });
  res.json({
    ok: true, ready: Boolean(cfg.hp1 && cfg.hp2),
    details: {
      whatsapp: { on: ok(process.env.WHATSAPP_PHONE_NUMBER_ID) && ok(process.env.WHATSAPP_ACCESS_TOKEN) },
      gmail: { on: ok(process.env.GMAIL_USER) && ok(process.env.GMAIL_APP_PASSWORD) },
      instagram: { on: ok(process.env.INSTAGRAM_USER_ID) && ok(process.env.INSTAGRAM_ACCESS_TOKEN) },
      sms: { on: ok(process.env.FAST2SMS_API_KEY) }
    }
  });
});

app.post('/api/send', requireAuth, async (req, res) => {
  const cfg = await getConfig();
  if (req.user.role !== 'developer' && !(cfg.hp1 && cfg.hp2)) {
    return res.status(403).json({ error: 'Please enable Hidden Power 1, 2 — apne founder se baat karein.' });
  }
  const { channel, items = [], isTest = false } = req.body || {};
  const results = [];
  for (const item of items) {
    try {
      if (channel === 'whatsapp') await sendWhatsApp(item);
      else if (channel === 'gmail') await sendGmail(item);
      else if (channel === 'instagram') await sendInstagram(item);
      else if (channel === 'sms') await sendSms(item);
      else throw new Error(`Unsupported channel: ${channel}`);
      results.push({ id: item.id, status: 'sent', reason: 'Gaya ✓' });
    } catch (err) {
      results.push({ id: item.id, status: 'failed', reason: req.user.role === 'developer' ? err.message : 'Failed — founder se baat karein' });
    }
  }await logActivity(req.user.email, req.user.role, isTest ? 'SELF_TEST' : 'BATCH_SEND', `${channel}: ${results.length} item(s)`);
  res.json({ ok: true, results });
});

app.post('/api/help', requireAuth, (req, res) => {
  const q = String(req.body.question || '');
  const sensitive = /api|proxy|server|hidden|power|password|pass|token|secret|key|code|kaise kaam|kese kam|vault|backend|chori/i.test(q);
  if (req.user.role !== 'developer') {
    return res.json({
      reply: sensitive
        ? 'Is baare mein adhik jankari ke liye kripya apne founder ya manager se sampark karein.'
        : 'Aap WhatsApp, Gmail, Instagram aur SMS — charon channels par message bhej aur test kar sakte hain. Koi samasya ho to apne founder ya manager se sampark karein.'
    });
  }
  res.json({ reply: 'Developer Mode: Settings > Hidden Power Vault unlock karke HP1, HP2, HP3, Blocklist, RUK aur 7:00 PM Report manage karein.' });
});

async function sendDailyReport(force = false) {
  const cfg = await getConfig();
  if (!cfg.hp3 && !force) return;
  const g = process.env.DATABASE_URL ? (await pool.query("SELECT COUNT(*)::int AS c FROM guest_sessions WHERE role='guest'")).rows[0].c : 0;
  const t = process.env.DATABASE_URL ? (await pool.query('SELECT COUNT(*)::int AS c FROM activity_logs WHERE is_tamper=true')).rows[0].c : 0;
  const l = process.env.DATABASE_URL ? (await pool.query('SELECT COUNT(*)::int AS c FROM activity_logs')).rows[0].c : 0;
  const b = process.env.DATABASE_URL ? (await pool.query('SELECT COUNT(*)::int AS c FROM blocked_users')).rows[0].c : 0;
  const summary = `Nanda Media 7:00 PM IST Daily Report\nGuests: ${g}\nActivity Logs: ${l}\nTamper Alerts: ${t}\nBlocked Users: ${b}`;
  await logActivity('scheduler@server', 'SYSTEM', 'DAILY_REPORT_7PM', summary);
  await alertFounder('Nanda Media — 7:00 PM Daily Report', summary, force);
}
app.post('/api/vault/report-now', requireAuth, requireVault, async (req, res) => {
  await sendDailyReport(true);
  res.json({ ok: true });
});
cron.schedule('0 19 * * *', () => sendDailyReport(false), { timezone: 'Asia/Kolkata' });

// --- Built-in Safe Website UI (Zero secrets in browser HTML) ---
app.get('/', (req, res) => {
  res.type('html').send(WEB_UI_HTML);
});

const WEB_UI_HTML = `<!doctype html>
<html lang="hi"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nanda Media — Private Panel</title>
<style>
  :root{--bg:#f8fafc;--card:#fff;--bd:#e2e8f0;--ink:#0f172a;--mut:#475569;--p:#1e40af;--ok:#15803d;--bad:#b91c1c;--warn:#b45309}
  *{box-sizing:border-box}body{margin:0;font-family:system-ui;background:var(--bg);color:var(--ink);font-size:14px}
  .hide{display:none!important}.wrap{max-width:820px;margin:0 auto;padding:14px}
  .bar{background:var(--ink);color:#fff;padding:14px;border-radius:12px;margin-bottom:12px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:16px;margin-bottom:12px;display:flex;flex-direction:column;gap:8px}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.grid{display:grid;grid-template-columns:1fr 1fr;gap:8px}@media(max-width:600px){.grid{grid-template-columns:1fr}}
  input,textarea,select{width:100%;padding:10px;border:1px solid #cbd5e1;border-radius:8px;font:inherit}
  button{min-height:42px;padding:8px 14px;border-radius:8px;border:0;font:inherit;font-weight:600;cursor:pointer;background:var(--p);color:#fff}
  button.sec{background:#fff;color:var(--ink);border:1px solid #cbd5e1}button.bad{background:var(--bad)}button.ok{background:var(--ok)}
  .chip{background:#f1f5f9;color:var(--ink);border:1px solid var(--bd);min-height:36px;padding:6px 12px}.chip.on{background:#eff6ff;color:var(--p);border-color:#93c5fd}
  .note{padding:10px;border-radius:8px;font-size:13px}.n-bad{background:#fef2f2;color:#7f1d1d}.n-ok{background:#f0fdf4;color:#14532d}.n-warn{background:#fffbeb;color:#78350f}
  .item{background:#f1f5f9;border-radius:8px;padding:10px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
  .sub{color:var(--mut);font-size:12px}.sw{display:flex;justify-content:space-between;align-items:center;gap:8px}.sw input{width:20px;height:20px}
</style></head><body>
<div id="loginBox" class="wrap" style="max-width:430px;padding-top:34px">
  <div class="bar"><div><strong>Nanda Media</strong><div class="sub" style="color:#cbd5e1">Private 4-Channel System</div></div></div>
  <div class="row" style="margin-bottom:10px">
    <button id="lgGuest" class="chip on" style="flex:1" onclick="tabLogin('g')">Guest Login</button>
    <button id="lgDev" class="chip" style="flex:1" onclick="tabLogin('d')">Developer</button>
  </div><div id="authMsg" class="note n-bad hide"></div>
  <div id="gCard" class="card"><h3>Guest Sign-Up / Login</h3>
    <input id="gEmail" type="email" placeholder="Valid Gmail ID"><input id="gPhone" type="tel" placeholder="10-digit Indian mobile">
    <button onclick="loginGuest()">Verify & Enter</button></div>
  <div id="dCard" class="card hide"><h3>Developer Login</h3>
    <input id="dEmail" type="email" placeholder="nanda.media.official@gmail.com"><input id="dPass" type="password" placeholder="Password">
    <button onclick="loginDev()">Developer Login</button></div>
</div>

<div id="appBox" class="wrap hide">
  <div class="bar"><div><strong>Nanda Media</strong><div id="topStatus" class="sub" style="color:#cbd5e1"></div></div>
    <button class="sec" style="min-height:36px" onclick="doLogout()">Logout</button></div>
  <div id="msgBar" class="note hide"></div>
  <div class="row" style="margin-bottom:12px">
    <button id="tSend" class="chip on" onclick="showTab('send')">4-Channel Board</button>
    <button id="tHelp" class="chip" onclick="showTab('help')">AI Assistant</button>
    <button id="tSet" class="chip" onclick="showTab('set')">Settings</button>
  </div>

  <div id="pSend">
    <div class="card"><h3>Test Send (All 4 Channels)</h3>
      <div class="row" id="chChips"></div>
      <input id="testTo" placeholder="Mobile / Email / @handle">
      <input id="testSubj" placeholder="Subject (Gmail ke liye)">
      <textarea id="testBody" placeholder="Namaste! Yeh test message hai."></textarea>
      <div class="row">
        <button class="ok" style="flex:1" onclick="sendTestServer()">Test Send (Server)</button>
        <button class="sec" style="flex:1" onclick="sendTestDirect()">Direct App Test</button>
      </div>
    </div>
  </div>

  <div id="pHelp" class="hide">
    <div class="card"><h3>Nanda AI Assistant</h3>
      <div id="chatLog" style="display:flex;flex-direction:column;gap:6px"></div>
      <div class="row"><input id="chatQ" placeholder="Apna sawal likhein..." style="flex:1"><button onclick="askHelp()">Send</button></div>
    </div>
  </div>

  <div id="pSet" class="hide">
    <div id="guestLockNote" class="note n-warn hide"><strong>Please enable Hidden Power 1, 2</strong> — is samasya ke liye apne founder se baat karein.</div>
    <div id="vLocked" class="card"><h3>Hidden Power Vault (Locked)</h3>
      <div id="vErr" class="note n-bad hide"></div>
      <input id="vEmail" type="email" placeholder="parihardeepaksingh449@gmail.com">
      <input id="vPass" type="password" placeholder="Vault Password">
      <button onclick="unlockVault()">Unlock Hidden Power</button></div>
    <div id="vOpen" class="hide">
      <div class="note n-ok row" style="justify-content:space-between"><span><strong>Vault Unlocked</strong></span><button class="sec" style="min-height:34px" onclick="lockVault()">Lock</button></div>
      <div class="card">
        <div class="sw"><strong>Hidden Power 1 (Channel APIs)</strong><input id="hp1" type="checkbox" onchange="saveCfg()"></div>
        <div class="sw"><strong>Hidden Power 2 (Server & Alerts)</strong><input id="hp2" type="checkbox" onchange="saveCfg()"></div>
        <div class="sw"><strong>Hidden Power 3 (Watcher & 7 PM Report)</strong><input id="hp3" type="checkbox" onchange="saveCfg()"></div>
        <div class="sw"><strong>RUK Mode (Mute Alert Emails)</strong><input id="ruk" type="checkbox" onchange="saveCfg()"></div>
        <div id="chReady" class="sub"></div>
        <div class="row">
          <button class="sec" onclick="sendReportNow()">Send 7:00 PM Report Now</button>
          <button class="sec" onclick="resetAttempts()">Reset Tamper Count</button>
        </div>
      </div>
      <div class="card"><h3>Login Sessions</h3><div id="sessList"></div></div>
      <div class="card"><h3>Block / Unblock Users</h3>
        <div class="grid"><input id="blkE" placeholder="Email"><input id="blkP" placeholder="Phone"></div>
        <button class="bad" onclick="blockManual()">Block User</button>
        <div id="blkList"></div>
      </div>
      <div class="card"><h3>Activity & Tamper Logs</h3><div id="logList"></div></div>
    </div>
  </div>
</div>

<script>const CHS=['whatsapp','gmail','instagram','sms'];
let me=null, selCh='whatsapp';
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function msg(t,c='n-ok'){const b=$('msgBar');b.className='note '+c;b.textContent=t;b.classList.remove('hide');setTimeout(()=>b.classList.add('hide'),6000)}
function tabLogin(t){$('lgGuest').classList.toggle('on',t==='g');$('lgDev').classList.toggle('on',t==='d');$('gCard').classList.toggle('hide',t!=='g');$('dCard').classList.toggle('hide',t!=='d');$('authMsg').classList.add('hide')}
function showTab(t){['send','help','set'].forEach(x=>{$('p'+x[0].toUpperCase()+x.slice(1)).classList.toggle('hide',x!==t);$('t'+x[0].toUpperCase()+x.slice(1)).classList.toggle('on',x===t)});if(t==='set'&&me?.vaultUnlocked)loadVault()}
function renderChips(){$('chChips').innerHTML=CHS.map(c=>'<button class="chip '+(c===selCh?'on':'')+'" onclick="selCh=\\''+c+'\\';renderChips()">'+c.toUpperCase()+'</button>').join('')}
async function api(url,opt){const r=await fetch(url,{headers:{'Content-Type':'application/json'},...opt});const j=await r.json().catch(()=>({}));return {ok:r.ok,status:r.status,j}}
async function checkMe(){const r=await api('/api/me');if(r.ok){me=r.j;$('loginBox').classList.add('hide');$('appBox').classList.remove('hide');$('topStatus').textContent=me.role==='developer'?'Developer Mode':(me.ready?'Protected Session Active':'Please enable Hidden Power 1, 2 — apne founder se baat karein');$('guestLockNote').classList.toggle('hide',me.role==='developer'||me.ready);$('vLocked').classList.toggle('hide',me.vaultUnlocked);$('vOpen').classList.toggle('hide',!me.vaultUnlocked);renderChips();if(me.vaultUnlocked)loadVault()}else{$('loginBox').classList.remove('hide');$('appBox').classList.add('hide')}}
async function loginGuest(){const r=await api('/api/login/guest',{method:'POST',body:JSON.stringify({email:$('gEmail').value,phone:$('gPhone').value})});if(!r.ok){$('authMsg').textContent=r.j.error||'Failed';$('authMsg').classList.remove('hide');return}checkMe()}
async function loginDev(){const r=await api('/api/login/developer',{method:'POST',body:JSON.stringify({email:$('dEmail').value,password:$('dPass').value})});if(!r.ok){$('authMsg').textContent=r.j.error||'Failed';$('authMsg').classList.remove('hide');return}$('dPass').value='';checkMe()}
async function doLogout(){await api('/api/logout',{method:'POST'});me=null;checkMe()}
async function sendTestServer(){const item={id:'t_'+Date.now(),to:$('testTo').value.trim(),subject:$('testSubj').value,message:$('testBody').value||'Test message',igEvent:'dm',igHoursAgo:1};const r=await api('/api/send',{method:'POST',body:JSON.stringify({channel:selCh,isTest:true,items:[item]})});if(!r.ok)return msg(r.j.error||'Blocked','n-warn');const res=r.j.results?.[0];msg(res?.status==='sent'?selCh.toUpperCase()+' Sent ✓':(res?.reason||'Failed'),res?.status==='sent'?'n-ok':'n-bad')}
function sendTestDirect(){const to=$('testTo').value.trim(),m=$('testBody').value||'Test message',s=$('testSubj').value||'Nanda Media';if(!to)return msg('Target daalein','n-warn');navigator.clipboard?.writeText(m).catch(()=>{});if(selCh==='whatsapp')window.open('https://wa.me/'+encodeURIComponent(to.replace(/\\D/g,'').replace(/^(\\d{10})$/,'91$1'))+'?text='+encodeURIComponent(m),'_blank');else if(selCh==='sms')location.href='smsto:'+encodeURIComponent(to)+'?body='+encodeURIComponent(m);else if(selCh==='gmail')location.href='mailto:'+encodeURIComponent(to)+'?subject='+encodeURIComponent(s)+'&body='+encodeURIComponent(m);else window.open('https://instagram.com/'+encodeURIComponent(to.replace(/^@/,'')),'_blank');msg('Direct app opened ✓','n-ok')}
async function askHelp(){const q=$('chatQ').value.trim();if(!q)return;$('chatQ').value='';const r=await api('/api/help',{method:'POST',body:JSON.stringify({question:q})});$('chatLog').innerHTML+='<div class="item" style="background:#eff6ff">'+esc(q)+'</div><div class="item">'+esc(r.j.reply||'')+'</div>'}
async function unlockVault(){const r=await api('/api/vault/unlock',{method:'POST',body:JSON.stringify({email:$('vEmail').value,password:$('vPass').value})});$('vPass').value='';if(!r.ok){$('vErr').textContent=r.j.error||'Failed';$('vErr').classList.remove('hide');return}$('vErr').classList.add('hide');checkMe()}
async function lockVault(){await api('/api/vault/lock',{method:'POST'});checkMe()}
async function loadVault(){const r=await api('/api/vault/data');if(!r.ok)return;const d=r.j;$('hp1').checked=d.config.hp1;$('hp2').checked=d.config.hp2;$('hp3').checked=d.config.hp3;$('ruk').checked=d.config.alerts_muted;$('chReady').textContent='Keys Ready → WA:'+d.channels.whatsapp+' | Gmail:'+d.channels.gmail+' | IG:'+d.channels.instagram+' | SMS:'+d.channels.sms+' | Tamper tries: '+d.config.failed_vault_attempts;
$('sessList').innerHTML=d.sessions.map(s=>'<div class="item"><div><strong>'+esc(s.email)+'</strong> ('+esc(s.role)+')<div class="sub">'+esc(s.phone)+' · '+Math.max(0,Math.round((new Date(s.logout_at||s.last_seen)-new Date(s.login_at))/60000))+' min</div></div>'+(s.role==='guest'?'<button class="bad" style="min-height:34px" onclick="blk(\\''+esc(s.email)+'\\',\\''+esc(s.phone)+'\\')">Block</button>':'')+'</div>').join('')||'<div class="sub">No sessions</div>';
$('blkList').innerHTML=d.blocked.map(b=>'<div class="item"><span style="color:#b91c1c">'+esc([b.email,b.phone].filter(Boolean).join(' · '))+'</span><button class="sec" style="min-height:32px" onclick="unblk('+b.id+')">Unblock</button></div>').join('');
$('logList').innerHTML=d.logs.map(l=>'<div class="item" style="'+(l.is_tamper?'background:#fef2f2;color:#b91c1c':'')+'"><div><strong>'+esc(l.action)+'</strong> · '+esc(l.actor_email)+'<div class="sub">'+esc(l.details)+'</div></div></div>').join('')}
async function saveCfg(){await api('/api/vault/config',{method:'POST',body:JSON.stringify({hp1:$('hp1').checked,hp2:$('hp2').checked,hp3:$('hp3').checked,alerts_muted:$('ruk').checked})});msg('Saved ✓','n-ok');checkMe()}
async function resetAttempts(){await api('/api/vault/config',{method:'POST',body:JSON.stringify({resetAttempts:true})});loadVault()}
async function blk(e,p){await api('/api/vault/block',{method:'POST',body:JSON.stringify({email:e,phone:p})});msg('Blocked ✓','n-ok');loadVault()}
async function blockManual(){await blk($('blkE').value,$('blkP').value);$('blkE').value='';$('blkP').value=''}
async function unblk(id){await api('/api/vault/block/'+id,{method:'DELETE'});loadVault()}
async function sendReportNow(){await api('/api/vault/report-now',{method:'POST'});msg('7:00 PM summary report sent ✓','n-ok');loadVault()}
checkMe();
</script></body></html>`;

const port = Number(process.env.PORT || 3001);
initDb().finally(() => app.listen(port, () => console.log('Nanda Media Web running on port ' + port)));
