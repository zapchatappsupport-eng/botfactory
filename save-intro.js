import { verifyTelegramInitData } from "./_auth.js";

const TELEBOT_API_URL = process.env.TELEBOT_API_URL || "https://api.telebotcreator.com/v1";
const TELEBOT_API_KEY = process.env.TELEBOT_API_KEY || "";
const BOT_TOKEN = process.env.BOT_TOKEN || "";

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });
  const initData = req.headers["x-telegram-init-data"] || "";
  const user = BOT_TOKEN ? verifyTelegramInitData(initData, BOT_TOKEN) : { id: "demo" };
  if (BOT_TOKEN && !user) return res.status(401).json({ error: "Invalid Telegram session" });

  try {
    if (!TELEBOT_API_KEY) return res.status(200).json({ ok: true, mode: "local" });
    const r = await fetch(`${TELEBOT_API_URL}/bots/${encodeURIComponent(req.body.botId)}/customize`, {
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
    return res.status(500).json({ error: "Failed to save customization" });
  }
}
