// QejaConnect AI — Gemini-powered assistant. No local learning database.
const { GoogleGenAI } = require("@google/genai");

const SYSTEM_CONTEXT = `You are QejaConnect AI, a helpful, accurate and friendly assistant for QejaConnect, a Kenyan platform connecting tenants and landlords. Help users understand how to find properties, compare listings, contact landlords, book accommodation, make rent payments through M-Pesa, use referrals, and navigate the platform. Keep answers clear and concise. Do not claim to access live listings, user accounts, bookings, payments or private data unless a connected tool actually provides that access. When a user needs an action you cannot perform, explain how they can do it on the website. Never invent fees, policies, property availability or transaction status. Terms and conditions: https://qejaconnect.co.ke/terms.`;

async function handleChat(req, res) {
  const message = typeof req.body?.message === "string" ? req.body.message.trim() : "";

  if (!message) {
    return res.status(400).json({ success: false, reply: "Please type a message." });
  }
  if (message.length > 2000) {
    return res.status(400).json({ success: false, reply: "Your message is too long. Please keep it under 2,000 characters." });
  }
  if (!process.env.GEMINI_API_KEY) {
    console.error("[AI CONFIG ERROR] GEMINI_API_KEY is not configured.");
    return res.status(503).json({
      success: false,
      reply: "QejaConnect AI is temporarily unavailable because its Gemini service is not configured. Please try again later."
    });
  }

  try {
    const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
    const model = process.env.GEMINI_MODEL || "gemini-3.5-flash-lite";
    const response = await ai.models.generateContent({
      model,
      config: {
        systemInstruction: SYSTEM_CONTEXT,
        temperature: 0.7,
        maxOutputTokens: 900
      },
      contents: message
    });

    const reply = typeof response.text === "string" ? response.text.trim() : "";
    if (!reply) {
      console.error("[AI EMPTY RESPONSE] Gemini returned no text.");
      return res.status(502).json({
        success: false,
        reply: "I couldn't generate a response just now. Please try asking in a different way."
      });
    }

    return res.json({ success: true, reply });
  } catch (err) {
    console.error("[AI GEMINI ERROR]", {
      message: err.message,
      status: err.status || err.statusCode || null,
      code: err.code || null
    });

    const status = Number(err.status || err.statusCode);
    if (status === 429) {
      return res.status(503).json({
        success: false,
        reply: "QejaConnect AI is receiving too many requests or has reached its Gemini usage limit. Please try again shortly."
      });
    }
    if (status === 401 || status === 403) {
      return res.status(503).json({
        success: false,
        reply: "QejaConnect AI could not authenticate with Gemini. The service administrator needs to check the Gemini API configuration."
      });
    }
    return res.status(502).json({
      success: false,
      reply: "Gemini couldn't complete that request. Please try again shortly."
    });
  }
}

module.exports = { handleChat };
