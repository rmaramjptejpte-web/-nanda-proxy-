require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const nodemailer = require('nodemailer');

const app = express();
app.use(cors({ origin: process.env.ALLOWED_ORIGIN || '*' }));
app.use(express.json({ limit: '5mb' }));

function requireAuth(req, res, next) {
  const secret = process.env.PROXY_SECRET_TOKEN || '';
  if (!secret) return res.status(503).json({ error: 'PROXY_SECRET_TOKEN missing in .env' });
  const provided = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const a = Buffer.from(provided);
  const b = Buffer.from(secret);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  next();
}

const ok = (v) => Boolean(v && String(v).trim());

app.get('/api/status', requireAuth, (req, res) => {
  res.json({
    ok: true,
    details: {
      whatsapp: { on: ok(process.env.WHATSAPP_PHONE_NUMBER_ID) && ok(process.env.WHATSAPP_ACCESS_TOKEN), reason: 'Missing WhatsApp keys' },
      gmail: { on: ok(process.env.GMAIL_USER) && ok(process.env.GMAIL_APP_PASSWORD), reason: 'Missing Gmail App Password' },
      instagram: { on: ok(process.env.INSTAGRAM_USER_ID) && ok(process.env.INSTAGRAM_ACCESS_TOKEN), reason: 'Missing Instagram keys' },
      sms: { on: ok(process.env.FAST2SMS_API_KEY), reason: 'Missing Fast2SMS key' }
    }
  });
});

async function sendWhatsApp(item, creds, waTemplate) {
  const phoneId = creds.phoneNumberId || process.env.WHATSAPP_PHONE_NUMBER_ID;
  const token = creds.accessToken || process.env.WHATSAPP_ACCESS_TOKEN;
  if (!phoneId || !token) throw new Error('WhatsApp keys missing');
  const to = String(item.to || '').replace(/\D/g, '');
  const body = waTemplate
    ? { messaging_product: 'whatsapp', to, type: 'template', template: { name: waTemplate, language: { code: 'en_US' } } }
    : { messaging_product: 'whatsapp', to, type: 'text', text: { body: item.message || '' } };
  const r = await fetch(`https://graph.facebook.com/v20.0/${phoneId}/messages`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  if (!r.ok) throw new Error(`WhatsApp HTTP ${r.status}`);
}

async function sendGmail(item, creds) {
  const user = creds.user || process.env.GMAIL_USER;
  const pass = creds.appPassword || process.env.GMAIL_APP_PASSWORD;
  if (!user || !pass) throw new Error('Gmail credentials missing');
  const transporter = nodemailer.createTransport({ service: 'gmail', auth: { user, pass } });
  await transporter.sendMail({ from: user, to: item.to, subject: item.subject || 'Nanda Media', text: item.message || '' });
}

async function sendInstagram(item, creds) {
  if (!['dm', 'comment', 'story_reply'].includes(item.igEvent) || Number(item.igHoursAgo) > 24) {
    throw new Error('Blocked by Meta 24h rule');
  }
  const igId = creds.userId || process.env.INSTAGRAM_USER_ID;
  const token = creds.accessToken || process.env.INSTAGRAM_ACCESS_TOKEN;
  if (!igId || !token) throw new Error('Instagram keys missing');
  const r = await fetch(`https://graph.facebook.com/v20.0/${igId}/messages`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ recipient: { id: item.to }, message: { text: item.message || '' } })
  });
  if (!r.ok) throw new Error(`Instagram HTTP ${r.status}`);
}

async function sendSms(item, creds) {
  const apiKey = creds.apiKey || process.env.FAST2SMS_API_KEY;
  if (!apiKey) throw new Error('SMS API key missing');
  const num = String(item.to || '').replace(/\D/g, '').slice(-10);
  const r = await fetch('https://www.fast2sms.com/dev/bulkV2', {
    method: 'POST',
    headers: { authorization: apiKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({ route: 'q', message: item.message || '', numbers: num })
  });
  if (!r.ok) throw new Error(`SMS HTTP ${r.status}`);
}

app.post('/api/send', requireAuth, async (req, res) => {
  const { channel, items = [], config = {} } = req.body || {};
  const creds = config.creds || {};
  const results = [];
  for (const item of items) {
    try {
      if (channel === 'whatsapp') await sendWhatsApp(item, creds, config.whatsappTemplateName);
      else if (channel === 'gmail') await sendGmail(item, creds);
      else if (channel === 'instagram') await sendInstagram(item, creds);
      else if (channel === 'sms') await sendSms(item, creds);
      else throw new Error(`Unsupported channel: ${channel}`);
      results.push({ id: item.id, status: 'sent', reason: 'Gaya' });
    } catch (err) {
      results.push({ id: item.id, status: 'failed', reason: err.message });
    }
  }
  res.json({ ok: true, results });
});

app.post('/api/notify-team', requireAuth, async (req, res) => {
  const { username, message, reel } = req.body || {};
  const sentTo = [];
  try {
    if (ok(process.env.GMAIL_USER) && ok(process.env.GMAIL_APP_PASSWORD)) {
      const target = String(username || '').includes('@') ? username : process.env.GMAIL_USER;
      await sendGmail({ to: target, subject: `Nanda Alert: ${reel || 'Update'}`, message: String(message || '') }, {});
      sentTo.push('gmail');
    }
    if (ok(process.env.TELEGRAM_BOT_TOKEN) && ok(process.env.TELEGRAM_CHAT_ID)) {
      await fetch(`https://api.telegram.org/bot${process.env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chat_id: process.env.TELEGRAM_CHAT_ID, text: `${reel || 'Alert'}\n${message || ''}` })
      });
      sentTo.push('telegram');
    }
    res.json({ ok: true, sentTo });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.listen(Number(process.env.PORT || 3001), () => console.log('Nanda 4-Channel Proxy running'));
