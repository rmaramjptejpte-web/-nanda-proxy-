const express = require('express');
const cors = require('cors');
const axios = require('axios');

const app = express();
// Render apna PORT khud deta hai; local pe 3001 chalega
const PORT = process.env.PORT || 3001;
const GRAPH_VERSION = 'v21.0';

// Optional: BOT ke /api/* ke liye secret token (Render > Environment me daalo)
const PROXY_SECRET_TOKEN = process.env.PROXY_SECRET_TOKEN || '';

app.use(cors()); // CORS ON: kisi bhi HTML se connect ho sakta hai
app.use(express.json());

// 1) Health check
app.get('/', (req, res) => {
  res.send('Nanda Media Proxy Chal Raha Hai!');
});

// Number ko sirf digits me badlo (+91 98765-43210 -> 919876543210)
const cleanNumber = (n) => String(n || '').replace(/\D/g, '');

// WhatsApp ko message bhejne ka common function
async function sendWhatsApp({ to, message, phoneId, token, templateName, languageCode, variables }) {
  const url = `https://graph.facebook.com/${GRAPH_VERSION}/${phoneId}/messages`;

  let body;
  if (templateName) {
    body = {
      messaging_product: 'whatsapp',
      to: cleanNumber(to),
      type: 'template',
      template: {
        name: templateName,
        language: { code: languageCode || 'en' },
        ...(variables && variables.length
          ? {
              components: [
                {
                  type: 'body',
                  parameters: variables.map((v) => ({ type: 'text', text: String(v) })),
                },
              ],
            }
          : {}),
      },
    };
  } else {
    body = {
      messaging_product: 'whatsapp',
      to: cleanNumber(to),
      type: 'text',
      text: { body: message },
    };
  }

  const r = await axios.post(url, body, {
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    timeout: 20000,
  });
  return r.data;
}

const errText = (err) =>
  (err.response && err.response.data && err.response.data.error && err.response.data.error.message) ||
  err.message;

// 2) Simple send API  ->  { to, message, phoneId, token }
app.post('/send', async (req, res) => {
  const { to, message, phoneId, token } = req.body || {};
  if (!to || !message || !phoneId || !token) {
    return res.status(400).json({ success: false, error: 'to, message, phoneId aur token chahiye' });
  }
  try {
    const data = await sendWhatsApp({ to, message, phoneId, token });
    res.json({ success: true, data });
  } catch (err) {
    res.status(err.response ? err.response.status : 500).json({
      success: false,
      error: errText(err),
      details: err.response ? err.response.data : null,
    });
  }
});

// ---- Neeche wale 2 routes aapke Nanda Media BOT (index.html) ke liye hain ----
const checkAuth = (req, res, next) => {
  if (!PROXY_SECRET_TOKEN) return next();
  if (req.headers.authorization === `Bearer ${PROXY_SECRET_TOKEN}`) return next();
  res.status(401).json({ error: 'Galat PROXY_SECRET_TOKEN' });
};

// BOT ka "प्रॉक्सी कनेक्शन जाँचें" button isse check karta hai
app.get('/api/status', checkAuth, (req, res) => {
  res.json({ ok: true, channels: { whatsapp: true } });
});

// BOT batch me messages yahan bhejta hai
app.post('/api/send', checkAuth, async (req, res) => {
  const { channel, items = [], config = {} } = req.body || {};
  if (channel !== 'whatsapp') {
    return res.status(400).json({ error: 'Abhi sirf whatsapp channel chalta hai' });
  }
  const creds = config.creds || {};
  if (!creds.phoneNumberId || !creds.accessToken) {
    return res.status(400).json({ error: 'WhatsApp Phone Number ID aur Access Token BOT me daalo' });
  }

  const results = [];
  for (const it of items) {
    try {
      const data = await sendWhatsApp({
        to: it.to,
        message: it.message,
        phoneId: creds.phoneNumberId,
        token: creds.accessToken,
        templateName: config.whatsappTemplateName,
        languageCode: config.whatsappLanguageCode,
        variables: it.variables,
      });
      results.push({
        id: it.id,
        status: 'sent',
        messageId: data.messages && data.messages[0] ? data.messages[0].id : '',
      });
    } catch (err) {
      results.push({ id: it.id, status: 'failed', reason: errText(err) });
    }
  }
  res.json({ results });
});

app.listen(PORT, () => {
  console.log(`Nanda Media Proxy port ${PORT} pe chal raha hai`);
});
  
