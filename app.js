// Vercel serverless function: verifies Telegram login, then talks to the bot's webhook.
const crypto = require('crypto');
const ACTIONS = ['bots', 'select', 'get', 'set_desc', 'set_welcome', 'set_buttons'];

function verify(initData, token) {
  if (!initData || !token) return null;
  const p = new URLSearchParams(initData);
  const hash = p.get('hash');
  if (!hash) return null;
  p.delete('hash');
  const str = [...p.entries()].map(([k, v]) => k + '=' + v).sort().join('\n');
  const key = crypto.createHmac('sha256', 'WebAppData').update(token).digest();
  const calc = crypto.createHmac('sha256', key).update(str).digest('hex');
  const a = Buffer.from(calc), b = Buffer.from(hash);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  if (Date.now() / 1000 - Number(p.get('auth_date')) > 86400) return null;
  try { return JSON.parse(p.get('user')); } catch { return null; }
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'POST only' });
  const { BOT_TOKEN, TBC_WEBHOOK_URL, MINI_SECRET } = process.env;
  if (!BOT_TOKEN || !TBC_WEBHOOK_URL || !MINI_SECRET)
    return res.status(500).json({ ok: false, error: 'Server env vars missing' });

  const { initData, action, payload } = req.body || {};
  const user = verify(initData, BOT_TOKEN);
  if (!user) return res.status(401).json({ ok: false, error: 'Telegram login failed. Reopen from the bot.' });
  if (!ACTIONS.includes(action)) return res.status(400).json({ ok: false, error: 'Unknown action' });

  const body = JSON.stringify({ uid: String(user.id), action, payload: payload || {} });
  const sig = crypto.createHmac('sha256', MINI_SECRET).update(body).digest('hex');
  try {
    const r = await fetch(TBC_WEBHOOK_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Sig': sig },
      body,
    });
    const text = await r.text();
    try { return res.status(200).json(JSON.parse(text)); }
    catch { return res.status(502).json({ ok: false, error: 'Bot returned an invalid reply' }); }
  } catch (e) {
    return res.status(502).json({ ok: false, error: 'Bot is unreachable' });
  }
};
