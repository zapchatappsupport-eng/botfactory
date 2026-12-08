// Vercel serverless function: verifies Telegram login, then talks to the bot's webhook.
const crypto = require('crypto');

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

const STYLE = { def: 'default', blue: 'primary', green: 'success', red: 'danger' };
const COLOR = { default: 'def', primary: 'blue', success: 'green', danger: 'red' };
const DEFAULT_WELCOME = 'Hello! 👋';

async function callBot(uid, action, payload = {}) {
  const body = JSON.stringify({ uid, action, payload });
  const sig = crypto.createHmac('sha256', process.env.MINI_SECRET).update(body).digest('hex');
  const r = await fetch(process.env.TBC_WEBHOOK_URL, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Sig': sig }, body,
  });
  let data;
  try { data = JSON.parse(await r.text()); } catch { throw new Error('Bot ka reply galat aaya'); }
  if (data && data.result && typeof data.result.ok === 'boolean') data = data.result;
  const seen = JSON.stringify(data).slice(0, 160);
  if (data && data.ok === true && ((action === 'bots' && !Array.isArray(data.bots)) || (action === 'get' && !data.data)))
    throw new Error('Webhook reply: ' + seen);
  if (!data || data.ok !== true) throw new Error((data && data.error) || 'Bot error');
  return data;
}

function toApp(id, username, d) {
  let n = 0;
  const inline = (d.buttons || []).map(row => row.map(b => ({
    id: ++n, text: b.text, type: b.kind === 'url' ? 'url' : 'reply', value: b.value, color: COLOR[b.style] || 'def',
  })));
  const startMsg = d.welcome;
  const used = !!(d.description || inline.length || d.welcome !== DEFAULT_WELCOME);
  return {
    id, name: username, user: '@' + username, key: '', users: 0, today: 0,
    config: { desc: d.description, imgURL: '', media: null, startMsg, kb: { inline, reply: [] }, step2Done: used, kbReady: used },
  };
}

const getBot = async (uid, id, username) => toApp(id, username, (await callBot(uid, 'get', { bid: id })).data);

async function save(uid, p) {
  const bid = String(p.botId);
  const now = (await callBot(uid, 'get', { bid })).data;
  const desc = String(p.description || '').trim();
  const welcome = String(p.startMessage || '').trim();
  const buttons = ((p.keyboards && p.keyboards.inline_keyboard) || []).map(row => row.map(b => ({
    text: String(b.text || '').trim(), kind: b.type === 'url' ? 'url' : 'text',
    value: String(b.value || '').trim(), style: STYLE[b.color] || 'default',
  }))).filter(row => row.length);
  if (desc !== now.description) await callBot(uid, 'set_desc', { bid, text: desc });
  if (welcome && welcome !== now.welcome) await callBot(uid, 'set_welcome', { bid, text: welcome });
  if (JSON.stringify(buttons) !== JSON.stringify(now.buttons.map(row => row.map(b => ({ text: b.text, kind: b.kind, value: b.value, style: b.style })))))
    await callBot(uid, 'set_buttons', { bid, buttons });
}

const sha = v => crypto.createHash('sha256').update(v).digest('hex').slice(0, 32);
const sign = v => crypto.createHmac('sha256', process.env.MINI_SECRET).update('session:' + v).digest('hex');
function readSession(t) {
  const [data, mac] = String(t || '').split('.');
  if (!data || !mac) return null;
  const a = Buffer.from(sign(data)), b = Buffer.from(mac);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  const s = JSON.parse(Buffer.from(data, 'base64url').toString());
  return s.exp > Date.now() ? s : null;
}

function makeToken(user, ms, ticket) {
  const data = Buffer.from(JSON.stringify({ id: user.id, user, exp: Date.now() + ms, ticket })).toString('base64url');
  return data + '.' + sign(data);
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const { BOT_TOKEN, TBC_WEBHOOK_URL, MINI_SECRET } = process.env;
  if (!BOT_TOKEN || !TBC_WEBHOOK_URL || !MINI_SECRET)
    return res.status(500).json({ ok: false, error: 'Server env vars missing' });
  const route = req.query.route;
  const p = req.body || {};
  try {
    if (route === 'login-exchange' && req.method === 'POST') {
      const t = readSession(p.ticket);
      if (!t || !t.ticket) return res.status(400).json({ ok: false, error: 'Login link expired' });
      return res.json({ ok: true, session: makeToken(t.user, 7 * 86400000, false), user: t.user });
    }
  } catch (e) {
    return res.status(502).json({ ok: false, error: e.message });
  }
  const tgLogin = verify(req.headers['x-telegram-init-data'], BOT_TOKEN);
  const web = readSession(req.headers['x-session']);
  const user = tgLogin || (web && !web.ticket ? web : null);
  if (!user) return res.status(401).json({ ok: false, error: 'Login fail. Bot se dobara kholo' });
  const uid = String(user.id);
  try {
    if (route === 'login-approve' && req.method === 'POST') {
      if (!tgLogin) return res.status(400).json({ ok: false, error: 'Open from Telegram' });
      const u = { id: tgLogin.id, first_name: tgLogin.first_name, last_name: tgLogin.last_name, username: tgLogin.username };
      return res.json({ ok: true, ticket: makeToken(u, 60000, true) });
    }
    if (route === 'bots' && req.method === 'GET') {
      const list = (await callBot(uid, 'bots')).bots;
      return res.json({ ok: true, bots: await Promise.all(list.map(b => getBot(uid, b.id, b.username))) });
    }
    if (route === 'bots' && req.method === 'POST') {
      const r = await callBot(uid, 'add_bot', { token: p.token });
      return res.json({ ok: true, bot: toApp(r.id, r.username, { description: '', welcome: DEFAULT_WELCOME, buttons: [] }) });
    }
    if (route === 'save-intro' && req.method === 'POST') {
      await save(uid, p);
      return res.json({ ok: true });
    }
    if (route === 'delete-bot') return res.status(400).json({ ok: false, error: 'Delete abhi app se nahi hota' });
    return res.status(404).json({ ok: false, error: 'Unknown route' });
  } catch (e) {
    return res.status(502).json({ ok: false, error: e.message });
  }
};
module.exports.config = { maxDuration: 60 };
