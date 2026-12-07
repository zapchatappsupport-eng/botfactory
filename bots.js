import { verifyTelegramInitData } from "./_auth.js";

const TELEBOT_API_URL = process.env.TELEBOT_API_URL || "https://api.telebotcreator.com/v1";
const TELEBOT_API_KEY = process.env.TELEBOT_API_KEY || "";
const BOT_TOKEN = process.env.BOT_TOKEN || "";

export default async function handler(req, res) {
  const initData = req.headers["x-telegram-init-data"] || "";
  const user = BOT_TOKEN ? verifyTelegramInitData(initData, BOT_TOKEN) : { id: "demo" };
  if (BOT_TOKEN && !user) {
    return res.status(401).json({ error: "Invalid Telegram session" });
  }

  if (req.method === "GET") {
    try {
      if (!TELEBOT_API_KEY) {
        return res.status(200).json({ bots: [] });
      }
      const r = await fetch(`${TELEBOT_API_URL}/bots?user_id=${encodeURIComponent(user.id)}`, {
        headers: { Authorization: `Bearer ${TELEBOT_API_KEY}` }
      });
      const data = await r.json();
      const bots = (data.bots || []).map(b => ({
        id: String(b.id),
        name: b.name,
        user: b.username ? (b.username.startsWith("@") ? b.username : "@" + b.username) : "@bot",
        key: b.token || "",
        users: Number(b.users || 0),
        today: Number(b.today || 0),
        photo: b.username ? `https://t.me/i/userpic/320/${b.username.replace(/^@/, "")}.jpg` : "",
        config: b.config || null
      }));
      res.setHeader("Cache-Control", "s-maxage=30, stale-while-revalidate=60");
      return res.status(200).json({ user, bots });
    } catch (err) {
      return res.status(500).json({ error: "Failed to load bots" });
    }
  }

  if (req.method === "POST") {
    try {
      const r = await fetch(`${TELEBOT_API_URL}/bots`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${TELEBOT_API_KEY}`
        },
        body: JSON.stringify({ ...req.body, user_id: user.id })
      });
      const data = await r.json();
      return res.status(r.status).json(data);
    } catch {
      return res.status(500).json({ error: "Failed to create bot" });
    }
  }

  return res.status(405).json({ error: "Method not allowed" });
}
