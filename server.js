require("dotenv").config();
const express     = require("express");
const mysql       = require("mysql2");
const crypto = require("crypto");
const cors        = require("cors");
const bcrypt      = require("bcrypt");
const { v4: uuidv4 } = require('uuid');
const jwt         = require("jsonwebtoken");
const multer      = require("multer");
const streamifier = require("streamifier");
const cloudinary  = require("cloudinary").v2;
const axios       = require("axios");
const webpush     = require("web-push");
const helmet      = require("helmet");
const rateLimit   = require("express-rate-limit");
const { z }       = require("zod");
const { OAuth2Client } = require('google-auth-library');

const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} = require("@simplewebauthn/server");

const SALT_ROUNDS = 12;

const router = express.Router();
const app    = express();

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key:    process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET,
});

webpush.setVapidDetails(
  process.env.VAPID_SUBJECT,
  process.env.VAPID_PUBLIC_KEY,
  process.env.VAPID_PRIVATE_KEY
);

// Google OAuth2 client (verify ID tokens issued by Google Sign-In)
const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

// =========================
// MIDDLEWARE
// =========================
app.use(helmet());

const allowedOrigins = ["https://qejaconnect.co.ke", "https://www.qejaconnect.co.ke", "http://localhost:3000", "http://localhost:5173", "https://eliyasande65-lang.github.io"];

app.use(
  cors({
    origin: (origin, callback) => {
      console.log("Incoming request origin:", origin);
      if (!origin || allowedOrigins.includes(origin)) {
        callback(null, true);
      } else {
        callback(new Error("Not allowed by CORS: " + origin));
      }
    },
    credentials: true,
  })
);

app.use(express.json());

const loginLimiter = rateLimit({
  windowMs:        15 * 60 * 1000,
  max:             5,
  message:         { success: false, message: "Too many login attempts. Try again in 15 minutes." },
  standardHeaders: true,
  legacyHeaders:   false,
});

const signupLimiter = rateLimit({
  windowMs:        60 * 60 * 1000,
  max:             5,
  message:         { success: false, message: "Too many sign-ups from this IP. Try again later." },
  standardHeaders: true,
  legacyHeaders:   false,
});

const otpSendLimiter = rateLimit({
  windowMs:        60 * 60 * 1000,
  max:             10,
  message:         { success: false, message: "Too many code requests. Try again later." },
  standardHeaders: true,
  legacyHeaders:   false,
});

const otpVerifyLimiter = rateLimit({
  windowMs:        15 * 60 * 1000,
  max:             20,
  message:         { success: false, message: "Too many attempts. Try again in a few minutes." },
  standardHeaders: true,
  legacyHeaders:   false,
});

const generalLimiter = rateLimit({
  windowMs:        15 * 60 * 1000,
  max:             100,
  standardHeaders: true,
  legacyHeaders:   false,
});

// The public SEO pages (/p, /u, /sitemap.xml) are read-only and, when served
// through the qejaconnect.co.ke proxy, every visitor arrives from Cloudflare's
// addresses — so they skip the per-IP limiter (otherwise ~100 page loads per
// 15 minutes would block everyone at once).
app.use((req, res, next) => {
  if (req.path.startsWith("/p/") || req.path.startsWith("/u/") || req.path === "/sitemap.xml") return next();
  return generalLimiter(req, res, next);
});

// =========================
// VALIDATION SCHEMAS
// =========================
const loginSchema = z.object({
  email:    z.string().email("Invalid email"),
  password: z.string().min(6, "Password too short").max(100),
});

const signupSchema = z.object({
  fullname:      z.string().min(2).max(80),
  email:         z.string().email("Invalid email"),
  phone:         z.string().min(9).max(15),
  password:      z.string().min(6).max(100),
  referral_code: z.string().max(20).optional(),
});

const sendOtpSchema = z.object({
  email:   z.string().email("Invalid email").max(255),
  purpose: z.enum(["signup"]).default("signup"),
});

const verifyEmailSchema = z.object({
  email: z.string().email("Invalid email").max(255),
  otp:   z.string().regex(/^\d{6}$/, "Enter the 6-digit code."),
});

const messageSchema = z.object({
  message: z.string().min(1).max(2000),
});

const sendMessageSchema = z.object({
  conversation_id: z.coerce.number().int().positive(),
  landlord_id:     z.coerce.number().int().positive(),
  tenant_id:       z.coerce.number().int().positive(),
  sender_role:     z.enum(["landlord", "tenant"]),
  message:         z.string().min(1).max(2000),
});

const interestedSchema = z.object({
  landlord_id: z.coerce.number().int().positive(),
  tenant_id:   z.coerce.number().int().positive(),
  message:     z.string().min(1).max(1000),
});

const validate = (schema) => (req, res, next) => {
  const result = schema.safeParse(req.body);
  if (!result.success) {
    return res.status(400).json({
      success: false,
      message: result.error.issues[0].message,
    });
  }
  req.body = result.data;
  next();
};

// =========================
// DB POOL
// =========================
const db = mysql.createPool({
  host:               process.env.DB_HOST,
  user:               process.env.DB_USER,
  password:           process.env.DB_PASSWORD,
  database:           process.env.DB_NAME,
  port:               process.env.DB_PORT,
  ssl:                { rejectUnauthorized: false },
  waitForConnections: true,
  connectionLimit:    10,
  queueLimit:         0,
});

const dbPromise = db.promise();

const aiController = require('./aiController');
const aiRoutes      = require('./ai.routes');

aiController.init(dbPromise);
app.use('/ai', aiRoutes);
db.getConnection((err, connection) => {
  if (err) console.log("DB Error:", err.message);
  else {
    console.log("MySQL Pool Connected ✅");
    connection.release();
  }
});

// =========================
// MULTER
// =========================
const storage = multer.memoryStorage();
const upload  = multer({ storage, limits: { fileSize: 5 * 1024 * 1024 } });

// =========================
// AUTH MIDDLEWARE
// =========================
function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ message: "No token" });
  const token = header.split(" ")[1];
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
}

// =========================
// ADMIN MIDDLEWARE
// =========================
function adminAuth(req, res, next) {
  const secret = req.headers["x-admin-secret"];
  if (!secret || secret !== process.env.ADMIN_SECRET) {
    return res.status(403).json({ success: false, message: "Forbidden" });
  }
  next();
}

let subscriptions = [];

// =========================
// ACTIVITY LOGGING & PRESENCE HELPERS
// =========================

// Records a single action in the activity feed.
// action examples: "login", "signup", "messaged_landlord", "booked_property",
// "sent_message", "uploaded_property", "renewed_listing", "paid_rent",
// "requested_extension", "updated_profile_pic"
async function logActivity(userId, role, action, details = null, req = null) {
  try {
    const ip = req ? (req.headers["x-forwarded-for"] || req.socket.remoteAddress) : null;
    const ua = req ? req.headers["user-agent"] : null;
    await dbPromise.query(
      `INSERT INTO activity_logs (user_id, role, action, details, ip_address, user_agent)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [userId, role, action, details ? JSON.stringify(details) : null, ip, ua]
    );
  } catch (err) {
    console.error("[ACTIVITY LOG]", err.message);
  }
}

// Marks a user as "seen right now" — called on login and on every heartbeat ping.
async function touchPresence(userId, role, req) {
  try {
    const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress;
    const ua = req.headers["user-agent"];
    await dbPromise.query(
      `INSERT INTO user_presence (user_id, role, last_seen_at, login_at, ip_address, user_agent)
       VALUES (?, ?, NOW(), NOW(), ?, ?)
       ON DUPLICATE KEY UPDATE
         last_seen_at = NOW(),
         ip_address   = VALUES(ip_address),
         user_agent   = VALUES(user_agent)`,
      [userId, role, ip, ua]
    );
  } catch (err) {
    console.error("[PRESENCE]", err.message);
  }
}

// =========================
// ROOT
// =========================
app.get("/", (req, res) => {
  res.json({ message: "QejaConnect API running 🚀" });
});

app.get("/db-test", async (req, res) => {
  try {
    const [rows] = await dbPromise.query({
      sql: `SELECT DATABASE() AS db, COUNT(*) AS tables_found
            FROM information_schema.tables WHERE table_schema = DATABASE()`,
      timeout: 8000,
    });
    res.json(rows[0]);
  } catch (err) {
    console.error("[DB TEST]", err.code, err.message);
    res.status(500).json({ error: err.code || err.message });
  }
});
/* =========================================================
   ACCOUNT DELETION + APPEAL SYSTEM
   Requires the `account_deletions` table — see account-deletions.sql
   ========================================================= */

// Shared helper used by both the admin-initiated deletion route and the
// self-service "delete my own account" route below. Looks up the account,
// records it in account_deletions (with a one-time appeal token), deletes
// the row from users/landlords, and emails the account holder.
async function deleteAccountAndNotify(role, id, reason) {
  if (!["tenant", "landlord"].includes(role)) {
    return { ok: false, status: 400, message: "role must be 'tenant' or 'landlord'" };
  }

  const table = role === "tenant" ? "users" : "landlords";

  const [rows] = await dbPromise.query(
    `SELECT id, fullname, email, display_id FROM ${table} WHERE id = ?`,
    [id]
  );
  if (!rows.length) {
    return { ok: false, status: 404, message: "Account not found." };
  }
  const account = rows[0];

  // Random, unguessable token used in the appeal link — doesn't depend
  // on the (now-deleted) account existing anywhere else.
  const appealToken = crypto.randomBytes(24).toString("hex");

  await dbPromise.query(
    `INSERT INTO account_deletions
       (user_id, role, fullname, email, display_id, reason, appeal_token, status)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'deleted')`,
    [account.id, role, account.fullname, account.email, account.display_id, reason, appealToken]
  );

  await dbPromise.query(`DELETE FROM ${table} WHERE id = ?`, [id]);

  const appealUrl = `https://eliyasande65-lang.github.io/QejaConnect/appeal.html?token=${appealToken}`;

  try {
    await resend.emails.send({
      from: "QejaConnect <info@qejaconnect.co.ke>",
      to: account.email,
      subject: "Your QejaConnect account has been deleted",
      text:
        `Hi ${account.fullname},\n\n` +
        `Your QejaConnect account (${account.display_id}) has been deleted.\n\n` +
        `Reason given:\n${reason}\n\n` +
        `If you believe this was a mistake, you can appeal this decision here:\n${appealUrl}\n\n` +
        `This link is unique to your account and can be used once.\n\n` +
        `The QejaConnect Team`,
    });
  } catch (mailErr) {
    // Deletion already happened — don't fail the request over email,
    // just log it so it can be resent manually if needed.
    console.error("[ACCOUNT DELETE EMAIL]", mailErr.message);
  }

  return { ok: true, role, account, appealUrl };
}


// Keep a list of open SSE connections so we can push click events live
let sseClients = [];

// Frontend page opens this to receive real-time "someone clicked" updates
router.get('/click-events', (req, res) => {
  res.set({
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });
  res.flushHeaders();

  sseClients.push(res);

  req.on('close', () => {
    sseClients = sseClients.filter((client) => client !== res);
  });
});

function broadcastClick(data) {
  sseClients.forEach((client) => client.write(`data: ${JSON.stringify(data)}\n\n`));
}

// Send the email
router.post('/send-email', async (req, res) => {
  const { to, subject, message } = req.body;

  if (!to || !subject || !message) {
    return res.status(400).json({ error: 'to, subject, and message are required' });
  }

  const trackingId = uuidv4();
  const baseUrl = process.env.BACKEND_URL || 'https://qeja-backend-azkf.onrender.com';
  const learnMoreUrl = `${baseUrl}/track-click/${trackingId}`;

  try {
    await dbPromise.query(
      `INSERT INTO email_clicks (id, recipient_email, subject) VALUES (?, ?, ?)`,
      [trackingId, to, subject]
    );

    const html = `
      <div style="font-family: Arial, sans-serif; max-width: 480px; margin: 0 auto;">
      <img src="qejaconnect.co.ke/kon.jpg" style="width:90%;height:100px;">
        <h2 style="color:#1a1a1a;">${subject}</h2>
        <p style="color:#444; line-height:1.5;">${message}</p>
        <div style="margin-top: 24px;">
          <a href="${learnMoreUrl}"
             style="background-color:blue; color:#ffffff; padding:12px 24px;
                    border-radius:6px; text-decoration:none; font-weight:bold;
                    display:inline-block;">
            Redeem Points
          </a>
        </div>
        <p style="color:#999; font-size:12px; margin-top:32px;">
          Earn from being our user💸 🎉 
        </p>
      </div>
    `;

    await resend.emails.send({
      from: 'KONAMI PAY<noreply@qejaconnect.co.ke>',
      to,
      subject,
      html,
    });

    res.json({ success: true, trackingId });
  } catch (err) {
    console.error('Send email error:', err);
    res.status(500).json({ error: 'Failed to send email' });
  }
});

// The Learn More button points here. Logs the click, notifies the open
// sender page over SSE, then redirects the recipient to the real site.
router.get('/track-click/:id', async (req, res) => {
  const { id } = req.params;

  try {
    const [rows] = await dbPromise.query(
      `SELECT recipient_email, subject, clicked_at FROM email_clicks WHERE id = ?`,
      [id]
    );

    if (rows.length && !rows[0].clicked_at) {
      await dbPromise.query(`UPDATE email_clicks SET clicked_at = NOW() WHERE id = ?`, [id]);

      broadcastClick({
        id,
        recipient_email: rows[0].recipient_email,
        subject: rows[0].subject,
        clicked_at: new Date().toISOString(),
      });
    }
  } catch (err) {
    console.error('Track click error:', err);
  }

  res.redirect('https://eliyasande65-lang.github.io/eliya/connami');
});

module.exports = router;
// Node.js Express Proxy Example (run on your own serv
/*const { createProxyMiddleware } = require('http-proxy-middleware');


app.use('/api', createProxyMiddleware({
    target: 'https://target-api.com',
    changeOrigin: true,
    onProxyReq: (proxyReq, req, res) => {
        // Strip identifying headers
        proxyReq.removeHeader('origin');
        proxyReq.removeHeader('referer');
        proxyReq.removeHeader('x-forwarded-for');
    }
}));*/

app.get('/api/extract', async (req, res) => {
    const targetUrl = req.query.url;
    if (!targetUrl) {
        return res.status(400).json({ error: 'Missing "url" query parameter.' });
    }

    try {
        const fetch = (await import('node-fetch')).default; // or use global fetch if Node 18+
        const response = await fetch(targetUrl, {
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
        });

        if (!response.ok) {
            throw new Error(`Target returned HTTP ${response.status}`);
        }

        const html = await response.text();
        res.send(html);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// =========================
// ADMIN: DELETE ACCOUNT (tenant or landlord) + notify + appeal link
// =========================
app.delete("/admin/accounts/:role/:id", adminAuth, async (req, res) => {
  const { role, id } = req.params;
  const { reason } = req.body;

  if (!["tenant", "landlord"].includes(role)) {
    return res.status(400).json({ success: false, message: "role must be 'tenant' or 'landlord'" });
  }
  if (!reason || !reason.trim()) {
    return res.status(400).json({ success: false, message: "A reason for deletion is required." });
  }

  try {
    const result = await deleteAccountAndNotify(role, id, reason.trim());
    if (!result.ok) {
      return res.status(result.status).json({ success: false, message: result.message });
    }
    res.json({ success: true, message: `${role === "tenant" ? "Tenant" : "Landlord"} account deleted and notified.` });
  } catch (err) {
    console.error("[ADMIN DELETE ACCOUNT]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// SELF-SERVICE: DELETE MY OWN ACCOUNT
// Lets a logged-in tenant or landlord delete their own account. Reuses the
// same account_deletions + appeal-link flow as the admin route above, so a
// user who changes their mind can still appeal.
// =========================
app.delete("/account", auth, async (req, res) => {
  const { reason } = req.body || {};

  try {
    const result = await deleteAccountAndNotify(
      req.user.role,
      req.user.id,
      reason && reason.trim() ? reason.trim() : "Account deleted by user request."
    );
    if (!result.ok) {
      return res.status(result.status).json({ success: false, message: result.message });
    }
    res.json({ success: true, message: "Your account has been deleted." });
  } catch (err) {
    console.error("[SELF DELETE ACCOUNT]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// PUBLIC: SUBMIT AN APPEAL
// =========================
app.post("/appeal/:token", generalLimiter, async (req, res) => {
  const { token } = req.params;
  const { message } = req.body;

  if (!message || !message.trim()) {
    return res.status(400).json({ success: false, message: "Please explain why you're appealing." });
  }
  if (message.trim().length > 3000) {
    return res.status(400).json({ success: false, message: "Message is too long." });
  }

  try {
    const [rows] = await dbPromise.query(
      `SELECT id, status FROM account_deletions WHERE appeal_token = ? LIMIT 1`,
      [token]
    );
    if (!rows.length) {
      return res.status(404).json({ success: false, message: "This appeal link is invalid or has expired." });
    }
    if (rows[0].status !== "deleted") {
      return res.status(409).json({ success: false, message: "An appeal has already been submitted for this account." });
    }

    await dbPromise.query(
      `UPDATE account_deletions
       SET status = 'appealed', appeal_message = ?, appealed_at = NOW()
       WHERE appeal_token = ?`,
      [message.trim(), token]
    );

    res.json({ success: true, message: "Your appeal has been submitted. We'll review it and get back to you by email." });
  } catch (err) {
    console.error("[APPEAL SUBMIT]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// Lets the appeal page confirm the token is valid before showing the form
// (and show whose account it is, without leaking anything sensitive).
app.get("/appeal/:token", generalLimiter, async (req, res) => {
  try {
    const [rows] = await dbPromise.query(
      `SELECT fullname, display_id, reason, status FROM account_deletions WHERE appeal_token = ? LIMIT 1`,
      [req.params.token]
    );
    if (!rows.length) {
      return res.status(404).json({ success: false, message: "This appeal link is invalid or has expired." });
    }
    const { fullname, display_id, reason, status } = rows[0];
    res.json({ success: true, fullname, display_id, reason, status });
  } catch (err) {
    console.error("[APPEAL LOOKUP]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// ADMIN: LIST DELETIONS / APPEALS
// =========================
app.get("/admin/account-deletions", adminAuth, async (req, res) => {
  try {
    const status = req.query.status; // 'deleted' | 'appealed' | 'resolved'
    let where = "";
    let params = [];
    if (status && ["deleted", "appealed", "resolved"].includes(status)) {
      where = "WHERE status = ?";
      params = [status];
    }

    const [rows] = await dbPromise.query(
      `SELECT id, user_id, role, fullname, email, display_id, reason,
              appeal_message, admin_note, status, created_at, appealed_at
       FROM account_deletions
       ${where}
       ORDER BY created_at DESC`,
      params
    );
    res.json({ success: true, deletions: rows });
  } catch (err) {
    console.error("[ADMIN DELETIONS LIST]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// ADMIN: RESOLVE AN APPEAL (mark reviewed, add a note)
// =========================
app.patch("/admin/account-deletions/:id/resolve", adminAuth, async (req, res) => {
  const { admin_note } = req.body;
  try {
    const [result] = await dbPromise.query(
      `UPDATE account_deletions SET status = 'resolved', admin_note = ? WHERE id = ?`,
      [admin_note ? String(admin_note).trim().slice(0, 2000) : null, req.params.id]
    );
    if (!result.affectedRows) {
      return res.status(404).json({ success: false, message: "Record not found." });
    }
    res.json({ success: true, message: "Marked as resolved." });
  } catch (err) {
    console.error("[ADMIN RESOLVE APPEAL]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// EMAIL OTP (signup verification)
// =========================
// Codes are 6 digits, valid for 10 minutes, stored only as an HMAC hash, and
// limited to 5 wrong guesses, 1 send per 30s and 5 sends per hour per email.
const OTP_TTL_MS              = 10 * 60 * 1000;
const OTP_RESEND_COOLDOWN_MS  = 30 * 1000;
const OTP_SEND_WINDOW_MS      = 60 * 60 * 1000;
const OTP_MAX_SENDS_PER_HOUR  = 5;
const OTP_MAX_ATTEMPTS        = 5;

// Idempotent: creates the OTP table and an email_verified column on users and
// landlords. Existing rows default to 1 (verified) so current users are not
// locked out; only new email sign-ups are inserted with 0.
async function ensureOtpSchema() {
  await dbPromise.query(`
    CREATE TABLE IF NOT EXISTS email_otps (
      email        VARCHAR(255) NOT NULL,
      role         VARCHAR(10)  NOT NULL,
      code_hash    CHAR(64)     NOT NULL,
      expires_at   BIGINT       NOT NULL,
      attempts     INT          NOT NULL DEFAULT 0,
      send_count   INT          NOT NULL DEFAULT 1,
      window_start BIGINT       NOT NULL,
      last_sent_at BIGINT       NOT NULL,
      PRIMARY KEY (email, role)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);

  for (const table of ["users", "landlords"]) {
    const [cols] = await dbPromise.query(
      `SELECT COUNT(*) AS c FROM information_schema.COLUMNS
       WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = 'email_verified'`,
      [table]
    );
    if (!cols[0].c) {
      await dbPromise.query(
        `ALTER TABLE ${table} ADD COLUMN email_verified TINYINT(1) NOT NULL DEFAULT 1`
      );
    }
  }
}

const otpSchemaReady = ensureOtpSchema()
  .then(() => true)
  .catch((err) => {
    console.error("[OTP SCHEMA]", err.message);
    return false;
  });

const OTP_UNAVAILABLE = {
  success: false,
  message: "Verification service is unavailable. Please try again shortly.",
};

function otpHash(email, code) {
  return crypto
    .createHmac("sha256", process.env.JWT_SECRET)
    .update(`${email}:${code}`)
    .digest("hex");
}

function otpHashesMatch(a, b) {
  const ba = Buffer.from(String(a), "hex");
  const bb = Buffer.from(String(b), "hex");
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function escapeOtpHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
}

async function sendOtpEmail(email, fullname, code) {
  const firstName = String(fullname || "").trim().split(/\s+/)[0] || "there";
  const { error } = await resend.emails.send({
    from:    "QejaConnect <info@qejaconnect.co.ke>",
    to:      email,
    subject: `${code} is your QejaConnect verification code`,
    text:
      `Hi ${firstName},\n\n` +
      `Your QejaConnect verification code is: ${code}\n\n` +
      `It expires in 10 minutes. If you didn't create a QejaConnect account, you can ignore this email.\n\n` +
      `The QejaConnect Team`,
    html:
      `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:480px;margin:auto;padding:24px;color:#1a1535">` +
      `<h2 style="margin:0 0 12px">Verify your email</h2>` +
      `<p>Hi ${escapeOtpHtml(firstName)}, use this code to finish creating your QejaConnect account:</p>` +
      `<p style="font-size:32px;font-weight:700;letter-spacing:8px;margin:20px 0">${code}</p>` +
      `<p style="color:#555">This code expires in 10 minutes. If you didn't sign up, you can ignore this email.</p>` +
      `</div>`,
  });
  // Resend returns { error } instead of throwing for API-level failures
  if (error) throw new Error(error.message || "Email provider error");
}

// Generates a code, stores its hash and emails it.
// Returns { ok: true } or { ok: false, reason: "cooldown" | "limit" | "send_failed" }.
async function issueEmailOtp(rawEmail, role, fullname) {
  const email = String(rawEmail).trim().toLowerCase();
  const now   = Date.now();

  const [rows] = await dbPromise.query(
    "SELECT * FROM email_otps WHERE email = ? AND role = ?",
    [email, role]
  );
  const prev = rows[0];

  let sendCount   = 1;
  let windowStart = now;
  if (prev) {
    if (now - Number(prev.last_sent_at) < OTP_RESEND_COOLDOWN_MS) {
      return { ok: false, reason: "cooldown" };
    }
    if (now - Number(prev.window_start) < OTP_SEND_WINDOW_MS) {
      if (prev.send_count >= OTP_MAX_SENDS_PER_HOUR) return { ok: false, reason: "limit" };
      sendCount   = prev.send_count + 1;
      windowStart = Number(prev.window_start);
    }
  }

  const code = String(crypto.randomInt(0, 1000000)).padStart(6, "0");

  await dbPromise.query(
    `INSERT INTO email_otps
       (email, role, code_hash, expires_at, attempts, send_count, window_start, last_sent_at)
     VALUES (?, ?, ?, ?, 0, ?, ?, ?)
     ON DUPLICATE KEY UPDATE
       code_hash = VALUES(code_hash), expires_at = VALUES(expires_at), attempts = 0,
       send_count = VALUES(send_count), window_start = VALUES(window_start),
       last_sent_at = VALUES(last_sent_at)`,
    [email, role, otpHash(email, code), now + OTP_TTL_MS, sendCount, windowStart, now]
  );

  try {
    await sendOtpEmail(email, fullname, code);
  } catch (mailErr) {
    console.error("[OTP EMAIL]", mailErr.message);
    await dbPromise.query("DELETE FROM email_otps WHERE email = ? AND role = ?", [email, role]);
    return { ok: false, reason: "send_failed" };
  }
  return { ok: true };
}

// POST /auth/send-otp  { email, purpose: "signup" }  — resend a code
app.post("/auth/send-otp", otpSendLimiter, validate(sendOtpSchema), async (req, res) => {
  const email = req.body.email.trim().toLowerCase();
  try {
    if (!(await otpSchemaReady)) return res.status(503).json(OTP_UNAVAILABLE);

    const [tenants]   = await dbPromise.query(
      "SELECT fullname FROM users WHERE email = ? AND email_verified = 0 LIMIT 1", [email]);
    const [landlords] = await dbPromise.query(
      "SELECT fullname FROM landlords WHERE email = ? AND email_verified = 0 LIMIT 1", [email]);

    const targets = [];
    if (tenants.length)   targets.push(["tenant",   tenants[0].fullname]);
    if (landlords.length) targets.push(["landlord", landlords[0].fullname]);

    for (const [role, fullname] of targets) {
      const r = await issueEmailOtp(email, role, fullname);
      if (!r.ok && (r.reason === "cooldown" || r.reason === "limit")) {
        return res.status(429).json({
          success: false,
          message: r.reason === "cooldown"
            ? "Please wait a few seconds before requesting another code."
            : "Too many codes requested. Please try again in an hour.",
        });
      }
      if (!r.ok) {
        return res.status(502).json({ success: false, message: "Could not send the code. Please try again." });
      }
    }

    // Same response whether or not an unverified account exists (no account enumeration)
    res.json({ success: true, message: "If an unverified account exists for this email, a new code has been sent." });
  } catch (err) {
    console.error("[SEND OTP]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// POST /auth/verify-email  { email, otp }
app.post("/auth/verify-email", otpVerifyLimiter, validate(verifyEmailSchema), async (req, res) => {
  const email = req.body.email.trim().toLowerCase();
  const now   = Date.now();
  try {
    if (!(await otpSchemaReady)) return res.status(503).json(OTP_UNAVAILABLE);

    const [rows] = await dbPromise.query("SELECT * FROM email_otps WHERE email = ?", [email]);
    const expected = otpHash(email, req.body.otp);

    let matched = null;
    let lockedOut = false;
    for (const row of rows) {
      if (now > Number(row.expires_at)) continue;
      if (row.attempts >= OTP_MAX_ATTEMPTS) { lockedOut = true; continue; }
      if (otpHashesMatch(row.code_hash, expected)) { matched = row; break; }
    }

    if (!matched) {
      await dbPromise.query(
        "UPDATE email_otps SET attempts = attempts + 1 WHERE email = ? AND expires_at > ?",
        [email, now]
      );
      return res.status(400).json({
        success: false,
        message: lockedOut
          ? "Too many incorrect attempts. Please request a new code."
          : "Incorrect or expired code.",
      });
    }

    const table = matched.role === "landlord" ? "landlords" : "users";
    await dbPromise.query(`UPDATE ${table} SET email_verified = 1 WHERE email = ?`, [email]);
    await dbPromise.query("DELETE FROM email_otps WHERE email = ? AND role = ?", [email, matched.role]);

    res.json({ success: true, message: "Email verified" });
  } catch (err) {
    console.error("[VERIFY EMAIL]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// SIGNUP
// =========================
app.post("/signup", signupLimiter, validate(signupSchema), async (req, res) => {
  const { fullname, phone, password, referral_code } = req.body;
  const email = req.body.email.trim().toLowerCase();

  if (!/^(\+254|0)[71]\d{8}$/.test(phone)) {
    return res.status(400).json({ success: false, message: "Invalid phone number format" });
  }

  try {
    if (!(await otpSchemaReady)) return res.status(503).json(OTP_UNAVAILABLE);

    let referredBy = null;

    if (referral_code && referral_code.trim()) {
      const [refRows] = await dbPromise.query(
        `SELECT id, referral_code FROM users WHERE referral_code = ?`,
        [referral_code.trim().toUpperCase()]
      );
      if (refRows.length) referredBy = refRows[0].referral_code;
    }

    const hashed    = await bcrypt.hash(password, SALT_ROUNDS);
    const displayId = await getNextDisplayId("users", "QT");

    // email_verified starts at 0 until the emailed code is confirmed
    const [result] = await dbPromise.query(
      `INSERT INTO users (fullname, email, phone, password, referred_by, display_id, email_verified)
       VALUES (?, ?, ?, ?, ?, ?, 0)`,
      [fullname, email, phone, hashed, referredBy, displayId]
    );

    const myCode = `REF${1000 + result.insertId}`;
    await dbPromise.query(
      `UPDATE users SET referral_code = ? WHERE id = ?`,
      [myCode, result.insertId]
    );

    const otp = await issueEmailOtp(email, "tenant", fullname);

    res.json({
      success: true,
      message: otp.ok
        ? "User created. A verification code has been sent to your email."
        : "User created, but we couldn't send the verification code. Please tap Resend code.",
      tenant_id: displayId,
      requires_verification: true,
      email_sent: otp.ok,
    });
  } catch (err) {
    if (err.code === "ER_DUP_ENTRY") {
      // Email already registered but never verified: send a fresh code instead of
      // dead-ending the person. Stored details are NOT overwritten.
      try {
        const [existing] = await dbPromise.query(
          "SELECT fullname FROM users WHERE email = ? AND email_verified = 0 LIMIT 1",
          [email]
        );
        if (existing.length) {
          const otp = await issueEmailOtp(email, "tenant", existing[0].fullname);
          return res.json({
            success: true,
            message: "This email is already registered but not verified. We've sent a new code.",
            requires_verification: true,
            email_sent: otp.ok,
          });
        }
      } catch (lookupErr) {
        console.error("[SIGNUP DUP LOOKUP]", lookupErr.message);
      }
      return res.status(409).json({ success: false, message: "Email already registered" });
    }
    console.error("[SIGNUP]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// LOGIN
// =========================
app.post("/login", loginLimiter, validate(loginSchema), async (req, res) => {
  const { email, password } = req.body;

  try {
    const [users] = await dbPromise.query(
      "SELECT * FROM users WHERE email = ?",
      [email]
    );

    if (users.length > 0) {
      const user  = users[0];
      const valid = await bcrypt.compare(password, user.password);
      if (!valid) {
        return res.status(401).json({ success: false, message: "Wrong password" });
      }
      if (Number(user.email_verified) === 0) {
        await issueEmailOtp(user.email, "tenant", user.fullname).catch(() => {});
        return res.status(403).json({
          success: false,
          needs_verification: true,
          email: user.email,
          message: "Your email isn't verified yet. We've sent a new code to your inbox. Enter it on the sign-up page using the same email.",
        });
      }
      const token = jwt.sign(
        { id: user.id, role: "tenant" },
        process.env.JWT_SECRET,
        { expiresIn: "1d" }
      );
      const { password: _pw, ...safeUser } = user;
      await touchPresence(user.id, "tenant", req);
      await logActivity(user.id, "tenant", "login", null, req);
      return res.json({ success: true, role: "tenant", token, user: safeUser });
    }

    const [landlords] = await dbPromise.query(
      "SELECT * FROM landlords WHERE email = ?",
      [email]
    );

    if (landlords.length === 0) {
      return res.status(401).json({ success: false, message: "User not found" });
    }

    const landlord = landlords[0];
    const valid    = await bcrypt.compare(password, landlord.password);
    if (!valid) {
      return res.status(401).json({ success: false, message: "Wrong password" });
    }
    if (Number(landlord.email_verified) === 0) {
      await issueEmailOtp(landlord.email, "landlord", landlord.fullname).catch(() => {});
      return res.status(403).json({
        success: false,
        needs_verification: true,
        email: landlord.email,
        message: "Your email isn't verified yet. We've sent a new code to your inbox. Enter it on the host sign-up page using the same email.",
      });
    }

    const token = jwt.sign(
      { id: landlord.id, role: "landlord" },
      process.env.JWT_SECRET,
      { expiresIn: "1d" }
    );
    const { password: _pw, ...safeLandlord } = landlord;
    await touchPresence(landlord.id, "landlord", req);
    await logActivity(landlord.id, "landlord", "login", null, req);
    res.json({ success: true, role: "landlord", token, user: safeLandlord });
  } catch (err) {
    console.error("[LOGIN ERROR]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// GOOGLE LOGIN
// =========================
app.post("/login/google", async (req, res) => {
  try {
    const { idToken } = req.body;
    if (!idToken) {
      return res.status(400).json({ success: false, message: "idToken is required" });
    }

    // Verify token
    const ticket = await googleClient.verifyIdToken({
      idToken,
      audience: process.env.GOOGLE_CLIENT_ID,
    });
    const payload = ticket.getPayload(); // { sub, email, email_verified, name, picture, ... }

    if (!payload || !payload.email) {
      return res.status(400).json({ success: false, message: "Invalid Google token" });
    }
    if (!payload.email_verified) {
      // optional: require verified email
      return res.status(403).json({ success: false, message: "Google email not verified" });
    }

    const email = payload.email.toLowerCase();
    const fullname = payload.name || "Google User";
    const profile_pic = payload.picture || null;

    // Find existing user (tenant) first
    const [users] = await dbPromise.query("SELECT * FROM users WHERE email = ? LIMIT 1", [email]);

    let user;
    if (users.length) {
      user = users[0];

      // Older Google accounts were created without a referral code: backfill it.
      if (!user.referral_code) {
        user.referral_code = `REF${1000 + user.id}`;
        await dbPromise.query("UPDATE users SET referral_code = ? WHERE id = ?", [user.referral_code, user.id]);
      }

      // Google has already verified this email, so an unverified email sign-up
      // using the same address can be marked verified.
      if (Number(user.email_verified) === 0) {
        await dbPromise.query("UPDATE users SET email_verified = 1 WHERE id = ?", [user.id]);
        await dbPromise.query("DELETE FROM email_otps WHERE email = ? AND role = 'tenant'", [email]).catch(() => {});
        user.email_verified = 1;
      }
    } else {
      // Create a new tenant account and give it its own referral code
      // (same REF<1000+id> format as email sign-up)
      const displayId = await getNextDisplayId("users", "QT");
      const [result] = await dbPromise.query(
        `INSERT INTO users (fullname, email, phone, profile_pic, display_id)
         VALUES (?, ?, ?, ?, ?)`,
        [fullname, email, null, profile_pic, displayId]
      );
      await dbPromise.query(
        "UPDATE users SET referral_code = ? WHERE id = ?",
        [`REF${1000 + result.insertId}`, result.insertId]
      );
      const [newRows] = await dbPromise.query("SELECT * FROM users WHERE id = ?", [result.insertId]);
      user = newRows[0];
    }

    // Sign JWT
    const token = jwt.sign({ id: user.id, role: "tenant" }, process.env.JWT_SECRET, { expiresIn: "1d" });

    // Optionally touch presence / log activity like normal login
    await touchPresence(user.id, "tenant", req);
    await logActivity(user.id, "tenant", "google_login", null, req);

    const { password: _pw, ...safeUser } = user;
    return res.json({ success: true, role: "tenant", token, user: safeUser });
  } catch (err) {
    console.error("[GOOGLE LOGIN]", err.message);
    res.status(401).json({ success: false, message: "Google sign-in failed" });
  }
});

// =========================
// ACTIVITY HEARTBEAT
// =========================
app.post("/activity/heartbeat", auth, async (req, res) => {
  await touchPresence(req.user.id, req.user.role, req);
  res.json({ success: true });
});

// =========================
// REFERRALS
// =========================
router.get("/referrals/:id", auth, async (req, res) => {
  try {
    const [userRows] = await dbPromise.query(
      `SELECT referral_code FROM users WHERE id = ?`,
      [req.params.id]
    );
    if (!userRows.length) return res.json({ success: false, message: "User not found" });

    const referral_code = userRows[0].referral_code;

    const [earnings] = await dbPromise.query(
      `SELECT re.id, re.rent_amount, re.reward_amount, re.status, re.paid_at, re.created_at,
              u.fullname AS referred_name
       FROM referral_earnings re
       JOIN users u ON re.referred_id = u.id
       WHERE re.referrer_id = ?
       ORDER BY re.created_at DESC`,
      [req.params.id]
    );

    const totalEarned  = earnings.reduce((sum, e) => sum + parseFloat(e.reward_amount), 0);
    const totalPaid    = earnings
      .filter((e) => e.status === "paid")
      .reduce((sum, e) => sum + parseFloat(e.reward_amount), 0);
    const totalPending = totalEarned - totalPaid;

    res.json({ success: true, referral_code, totalEarned, totalPaid, totalPending, earnings });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// ADMIN: LIST / SEARCH TENANTS
// =========================
router.get("/admin/tenants", adminAuth, async (req, res) => {
  try {
    const page   = Math.max(1, parseInt(req.query.page)  || 1);
    const limit  = Math.min(100, parseInt(req.query.limit) || 20);
    const offset = (page - 1) * limit;
    const search = (req.query.search || "").trim();

    let where  = "";
    let params = [];

    if (search) {
      where  = `WHERE fullname LIKE ? OR email LIKE ? OR phone LIKE ? OR display_id LIKE ?`;
      params = [`%${search}%`, `%${search}%`, `%${search}%`, `%${search}%`];
    }

    const [countRows] = await dbPromise.query(
      `SELECT COUNT(*) AS total FROM users ${where}`,
      params
    );
    const total = countRows[0].total;

    const [rows] = await dbPromise.query(
      `SELECT id, display_id, fullname, email, phone, profile_pic, created_at
       FROM users ${where}
       ORDER BY created_at DESC
       LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );

    res.json({ success: true, total, page, limit, tenants: rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// ADMIN: EMAIL A TENANT
// =========================
const { Resend } = require("resend");
const resend = new Resend(process.env.RESEND_API_KEY);

router.post("/admin/tenants/:id/email", adminAuth, async (req, res) => {
  try {
    const { subject, message } = req.body;
    if (!subject || !message) {
      return res.status(400).json({ success: false, message: "Subject and message required" });
    }

    const [rows] = await dbPromise.query(
      `SELECT email, fullname FROM users WHERE id = ?`,
      [req.params.id]
    );
    if (!rows.length) {
      return res.status(404).json({ success: false, message: "Tenant not found" });
    }

    await resend.emails.send({
      from:    "QejaConnect <info@qejaconnect.co.ke>",
      to:      rows[0].email,
      subject,
      text:    message,
    });

    res.json({ success: true, message: `Email sent to ${rows[0].fullname}` });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Failed to send email" });
  }
});

// =========================
// PUSH NOTIFICATIONS
// =========================
app.post("/subscribe", (req, res) => {
  subscriptions.push(req.body);
  res.status(201).json({ success: true, message: "Subscribed" });
});

app.post("/send-push", auth, async (req, res) => {
  const payload = JSON.stringify({
    title: "🏠 New Property Added",
    body:  "Check out the latest listing on QejaConnect!",
    url:   "/QejaConnect/welcome.html",
  });
  try {
    await Promise.all(subscriptions.map((sub) => webpush.sendNotification(sub, payload)));
    res.json({ success: true, message: "Notifications sent" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

/* =========================================================
   SEO PAGES
   Public, server-rendered pages for every property (/p/:id-slug)
   and every platform update (/u/:id-slug), plus sitemap.xml and
   robots.txt. Each page carries its own <title>, meta description,
   canonical URL, Open Graph / Twitter tags and JSON-LD so search
   engines and WhatsApp/Facebook previews can read it without
   running any JavaScript.

   Optional env vars:
     SITE_URL       front-end origin   (default https://qejaconnect.co.ke)
     PAGE_BASE_URL  origin that serves these pages — the API host
                    unless you proxy /p, /u and /sitemap.xml from your
                    main domain (default https://qeja-backend-azkf.onrender.com)
   ========================================================= */
const SITE_URL      = (process.env.SITE_URL || "https://qejaconnect.co.ke").replace(/\/+$/, "");
const PAGE_BASE_URL = (process.env.PAGE_BASE_URL || "https://qeja-backend-azkf.onrender.com").replace(/\/+$/, "");
const BOT_UA        = /bot|crawl|spider|slurp|preview|facebookexternalhit|whatsapp|headless|lighthouse|curl|wget/i;

function escHtml(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function jsonLd(obj) { return JSON.stringify(obj).replace(/</g, "\\u003c"); }
function plainText(s) { return String(s == null ? "" : s).replace(/\s+/g, " ").trim(); }
function slugify(s) {
  return String(s == null ? "" : s)
    .toLowerCase().normalize("NFKD").replace(/[̀-ͯ]/g, "")
    .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 70).replace(/-+$/g, "");
}
function truncateText(s, max) {
  const t = plainText(s);
  if (t.length <= max) return t;
  const cut = t.slice(0, max - 1);
  const sp  = cut.lastIndexOf(" ");
  return (sp > max * 0.6 ? cut.slice(0, sp) : cut).replace(/[\s,.;:–-]+$/, "") + "…";
}
function safeHttpUrl(u) {
  const s = String(u == null ? "" : u).trim();
  return /^https?:\/\//i.test(s) ? s : "";
}
function formatKsh(v) {
  if (v == null || v === "") return "";
  const n = Number(String(v).replace(/[^0-9.]/g, ""));
  return Number.isFinite(n) && n > 0 ? n.toLocaleString("en-KE") : plainText(v);
}
function parseFeatures(f) {
  if (Array.isArray(f)) return f.map(plainText).filter(Boolean);
  if (typeof f === "string" && f.trim()) {
    try {
      const parsed = JSON.parse(f);
      if (Array.isArray(parsed)) return parsed.map(plainText).filter(Boolean);
    } catch { /* not JSON — treat as comma list */ }
    return f.split(",").map(plainText).filter(Boolean);
  }
  return [];
}

// Path pieces: /p/12-2-bedroom-house-juja  and  /u/5-scheduled-maintenance
function propertyPath(p) { return `/p/${p.id}-${slugify(`${p.title || ""} ${p.location || ""}`) || "property"}`; }
function propertyPageUrl(p) { return PAGE_BASE_URL + propertyPath(p); }
function updatePath(u) { return `/u/${u.id}-${slugify(u.title) || "update"}`; }
function updatePageUrl(u) { return PAGE_BASE_URL + updatePath(u); }

function isListingLive(p) {
  return Number(p.landlord_verified) === 1 &&
    (!p.listing_expires_at || new Date(p.listing_expires_at) > new Date());
}

function propertySeoTitle(p) {
  const title = plainText(p.title) || "Property for rent";
  const loc   = plainText(p.location);
  const inLoc = loc && !title.toLowerCase().includes(loc.toLowerCase()) ? ` in ${loc}` : "";
  const desc  = truncateText(p.description, 35);
  return `${title}${inLoc}${desc ? " – " + desc : ""} | QejaConnect`;
}
function propertySeoDescription(p) {
  const type  = plainText(p.type) || "House";
  const loc   = plainText(p.location);
  const price = formatKsh(p.price);
  const intro = `${type} for rent${loc ? " in " + loc : ""}${price ? " at Ksh " + price + " per month" : ""}.`;
  return truncateText(`${intro} ${truncateText(p.description, 95)} Verified listing on QejaConnect.`, 160);
}

// Page views are counted per property per day. Bots/link-preview fetchers and
// owner previews (?preview=1) are skipped so the landlord's numbers stay honest.
async function ensureSeoSchema() {
  await dbPromise.query(`
    CREATE TABLE IF NOT EXISTS property_views (
      property_id INT  NOT NULL,
      view_date   DATE NOT NULL,
      views       INT  NOT NULL DEFAULT 0,
      PRIMARY KEY (property_id, view_date)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);
}
ensureSeoSchema().catch((err) => console.error("[SEO SCHEMA]", err.message));

function recordPropertyView(propertyId, req) {
  if (req.query.preview) return;
  if (BOT_UA.test(req.headers["user-agent"] || "")) return;
  dbPromise
    .query(
      `INSERT INTO property_views (property_id, view_date, views) VALUES (?, CURDATE(), 1)
       ON DUPLICATE KEY UPDATE views = views + 1`,
      [propertyId]
    )
    .catch((err) => console.error("[PROPERTY VIEW]", err.message));
}

const SEO_CSS = `
*{box-sizing:border-box}body{margin:0;font-family:Arial,Helvetica,sans-serif;background:#f4f4f4;color:#222;line-height:1.6}
a{color:indigo}.top{background:#1a1535;padding:14px 20px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px}
.top a{color:#fff;text-decoration:none}.top .brand{font-size:1.25rem;font-weight:700}.top nav a{font-size:14px;opacity:.9}
.wrap{max-width:920px;margin:0 auto;padding:18px 16px 40px}.crumbs{font-size:13px;color:#666;margin-bottom:12px}.crumbs a{text-decoration:none}
article,.card{background:#fff;border-radius:16px;box-shadow:0 0 10px rgba(0,0,0,.08);overflow:hidden}
.hero{display:block;width:100%;aspect-ratio:3/2;max-height:480px;object-fit:cover;background:#ddd}
.in{padding:20px 22px 24px}.badges{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px}
.badge{background:#eef2ff;color:#4f46e5;font-size:11px;font-weight:700;padding:4px 12px;border-radius:20px;text-transform:uppercase;letter-spacing:.5px}
.badge.ok{background:#d1fae5;color:#065f46;text-transform:none}
h1{color:indigo;font-size:1.55rem;margin:6px 0 8px;line-height:1.25}h2{color:indigo;font-size:1.1rem;margin:22px 0 8px}
.price{color:darkviolet;font-size:1.5rem;font-weight:700;margin:4px 0}.price small{font-size:.9rem;color:#666;font-weight:400}
.loc{color:#555;margin:4px 0 14px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:14px 0}
.grid div{background:#f8fafc;border-radius:8px;padding:10px;font-size:13px}.grid b{display:block;color:#888;font-size:11px;text-transform:uppercase;letter-spacing:.4px}
.desc{white-space:normal;word-wrap:break-word}.feat{display:flex;flex-wrap:wrap;gap:8px;padding:0;margin:0;list-style:none}
.feat li{background:#eee;padding:6px 12px;border-radius:20px;font-size:13px}
.owner{margin:18px 0;background:#f8fafc;border-radius:10px;padding:12px 14px;font-size:14px}
.cta{display:flex;gap:10px;flex-wrap:wrap;margin-top:18px}
.btn{display:inline-block;padding:13px 20px;border-radius:12px;border:none;font-size:14px;font-weight:700;cursor:pointer;text-decoration:none;text-align:center;font-family:inherit}
.btn.primary{background:#1a1535;color:#fff}.btn.alt{background:#4f46e5;color:#fff}.btn.map{background:#1a73e8;color:#fff}.btn.ghost{background:#fff;color:#1a1535;border:1px solid #1a1535}
.btn:hover{opacity:.88}.rel{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:14px}
.rel a{display:block;text-decoration:none;color:#222}.rel img{width:100%;height:120px;object-fit:cover;display:block}
.rel .b{padding:10px 12px;font-size:13px}.rel .b strong{display:block;color:indigo}
footer{background:#1b1b1b;color:#ccc;text-align:center;padding:28px 16px;font-size:13px}footer a{color:#a78bfa;margin:0 8px;text-decoration:none}
@media(max-width:520px){h1{font-size:1.25rem}.in{padding:16px}}
`;

function renderSeoShell({ title, description, canonical, robots, image, ogType, keywords, schema, nonce, body, script }) {
  return `<!DOCTYPE html>
<html lang="en-KE">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>${escHtml(title)}</title>
<meta name="description" content="${escHtml(description)}">
${keywords ? `<meta name="keywords" content="${escHtml(keywords)}">` : ""}
<meta name="robots" content="${robots}">
<link rel="canonical" href="${escHtml(canonical)}">
<meta name="theme-color" content="#1a1535">
<meta name="geo.region" content="KE">
<meta property="og:type" content="${ogType || "website"}">
<meta property="og:site_name" content="QejaConnect">
<meta property="og:locale" content="en_KE">
<meta property="og:title" content="${escHtml(title)}">
<meta property="og:description" content="${escHtml(description)}">
<meta property="og:url" content="${escHtml(canonical)}">
${image ? `<meta property="og:image" content="${escHtml(image)}">` : ""}
<meta name="twitter:card" content="${image ? "summary_large_image" : "summary"}">
<meta name="twitter:title" content="${escHtml(title)}">
<meta name="twitter:description" content="${escHtml(description)}">
${image ? `<meta name="twitter:image" content="${escHtml(image)}">` : ""}
<link rel="icon" href="${SITE_URL}/logo.jpg">
${schema ? `<script type="application/ld+json">${jsonLd(schema)}</script>` : ""}
<style>${SEO_CSS}</style>
</head>
<body>
<header class="top"><a class="brand" href="${SITE_URL}/home.html">Qeja Connect</a><nav><a href="${SITE_URL}/home.html">Browse all houses</a></nav></header>
${body}
<footer>
<div>© 2026 Qeja Connect Kenya Ltd.</div>
<div style="margin-top:8px"><a href="${SITE_URL}/home.html">Home</a><a href="${SITE_URL}/privacy_policy.html">Privacy</a><a href="${SITE_URL}/terms.html">Terms</a></div>
</footer>
${script ? `<script nonce="${nonce}">${script}</script>` : ""}
</body>
</html>`;
}

function sendSeoPage(res, nonce, status, html) {
  res.status(status);
  res.set({
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "public, max-age=60",
    // These pages are the only ones that need inline styles/scripts and remote
    // (Cloudinary) images, so the relaxed policy is scoped to them alone.
    "Content-Security-Policy":
      `default-src 'self'; img-src * data:; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; ` +
      `base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
  });
  res.send(html);
}

function sendSeoGone(res, status, heading, message) {
  const nonce = crypto.randomBytes(16).toString("base64");
  const body = `<main class="wrap"><div class="card"><div class="in">
<h1>${escHtml(heading)}</h1><p>${escHtml(message)}</p>
<div class="cta"><a class="btn primary" href="${SITE_URL}/home.html">Browse available houses</a></div></div></div></main>`;
  sendSeoPage(res, nonce, status, renderSeoShell({
    title: `${heading} | QejaConnect`,
    description: message,
    canonical: `${SITE_URL}/home.html`,
    robots: "noindex, follow",
    nonce, body,
  }));
}

// ── /p/:id-slug  — one page per property ──────────────────────
app.get("/p/:slug", async (req, res) => {
  const id = parseInt(req.params.slug, 10);
  if (!Number.isInteger(id) || id <= 0) return sendSeoGone(res, 404, "Property not found", "We couldn't find that property.");

  try {
    const [rows] = await dbPromise.query(
      `SELECT p.*, l.fullname AS landlord_name, l.verified AS landlord_verified
       FROM properties p LEFT JOIN landlords l ON p.landlord_id = l.id
       WHERE p.id = ? LIMIT 1`,
      [id]
    );
    if (!rows.length) return sendSeoGone(res, 404, "Property not found", "We couldn't find that property.");

    const p = rows[0];
    if (!isListingLive(p)) {
      return sendSeoGone(res, 410, "This listing is no longer available", "The landlord has not renewed this listing. Browse other available houses on QejaConnect.");
    }

    // One canonical URL per property — old/partial slugs redirect to it.
    const wanted = propertyPath(p);
    if (req.path !== wanted) {
      const qs = req.url.includes("?") ? req.url.slice(req.url.indexOf("?")) : "";
      return res.redirect(301, wanted + qs);
    }

    recordPropertyView(p.id, req);

    const canonical = PAGE_BASE_URL + wanted;
    const title     = plainText(p.title) || "Property for rent";
    const loc       = plainText(p.location);
    const type      = plainText(p.type) || "House";
    const price     = formatKsh(p.price);
    const priceNum  = Number(String(p.price == null ? "" : p.price).replace(/[^0-9.]/g, ""));
    const seoTitle  = propertySeoTitle(p);
    const seoDesc   = propertySeoDescription(p);
    const features  = parseFeatures(p.features);
    const h1        = loc && !title.toLowerCase().includes(loc.toLowerCase()) ? `${title} in ${loc}` : title;
    const mapUrl    = safeHttpUrl(p.maps_url);

    const details = [
      ["Type", type],
      p.bedrooms   ? ["Bedrooms",  p.bedrooms]  : null,
      p.bathrooms  ? ["Bathrooms", p.bathrooms] : null,
      p.floor      ? ["Floor",     p.floor]     : null,
      p.size       ? ["Size",      p.size]      : null,
      p.deposit    ? ["Deposit",   "Ksh " + formatKsh(p.deposit)] : null,
      p.available_from ? ["Available from", String(p.available_from).slice(0, 10)] : null,
    ].filter(Boolean);

    let related = [];
    if (loc) {
      const [relRows] = await dbPromise.query(
        `SELECT p.id, p.title, p.location, p.price, p.image_url
         FROM properties p LEFT JOIN landlords l ON p.landlord_id = l.id
         WHERE p.id <> ? AND p.location = ? AND l.verified = 1
           AND (p.listing_expires_at IS NULL OR p.listing_expires_at > NOW())
         ORDER BY p.id DESC LIMIT 6`,
        [p.id, p.location]
      );
      related = relRows;
    }

    const homeLink = `${SITE_URL}/home.html?property=${p.id}`;
    const locLink  = loc ? `${SITE_URL}/home.html?location=${encodeURIComponent(loc)}` : `${SITE_URL}/home.html`;

    const schema = {
      "@context": "https://schema.org",
      "@graph": [
        {
          "@type": "BreadcrumbList",
          itemListElement: [
            { "@type": "ListItem", position: 1, name: "Home", item: `${SITE_URL}/home.html` },
            { "@type": "ListItem", position: 2, name: loc ? `${type} for rent in ${loc}` : "Properties", item: locLink },
            { "@type": "ListItem", position: 3, name: title, item: canonical },
          ],
        },
        {
          "@type": "Product",
          "@id": canonical + "#listing",
          name: h1,
          description: truncateText(p.description, 300) || seoDesc,
          category: `${type} for rent`,
          url: canonical,
          image: p.image_url ? [p.image_url] : undefined,
          brand: { "@type": "Organization", name: "QejaConnect" },
          offers: Number.isFinite(priceNum) && priceNum > 0 ? {
            "@type": "Offer",
            url: canonical,
            price: priceNum,
            priceCurrency: "KES",
            availability: "https://schema.org/InStock",
            priceSpecification: { "@type": "UnitPriceSpecification", price: priceNum, priceCurrency: "KES", unitCode: "MON" },
          } : undefined,
          areaServed: loc ? { "@type": "Place", name: loc, address: { "@type": "PostalAddress", addressLocality: loc, addressCountry: "KE" } } : undefined,
        },
      ],
    };

    const nonce = crypto.randomBytes(16).toString("base64");
    const body = `
<main class="wrap">
<nav class="crumbs" aria-label="Breadcrumb"><a href="${SITE_URL}/home.html">Home</a> › ${loc ? `<a href="${escHtml(locLink)}">${escHtml(loc)}</a> › ` : ""}<span>${escHtml(title)}</span></nav>
<article class="card">
${p.image_url ? `<img class="hero" src="${escHtml(p.image_url)}" alt="${escHtml(h1)}" fetchpriority="high">` : ""}
<div class="in">
<div class="badges"><span class="badge">${escHtml(type)}</span><span class="badge ok">Verified landlord</span></div>
<h1>${escHtml(h1)}</h1>
${price ? `<p class="price">Ksh ${escHtml(price)} <small>/ month</small></p>` : ""}
${loc ? `<p class="loc">📍 ${escHtml(loc)}</p>` : ""}
<div class="grid">${details.map(([k, v]) => `<div><b>${escHtml(k)}</b>${escHtml(v)}</div>`).join("")}</div>
<h2>About this ${escHtml(type.toLowerCase())}${loc ? " in " + escHtml(loc) : ""}</h2>
<p class="desc">${escHtml(String(p.description || "No description provided.")).replace(/\r?\n/g, "<br>")}</p>
${features.length ? `<h2>Features</h2><ul class="feat">${features.map((f) => `<li>${escHtml(f)}</li>`).join("")}</ul>` : ""}
<div class="owner">Posted by <a href="${SITE_URL}/landlord-profile.html?id=${p.landlord_id}&amp;who=${encodeURIComponent(p.landlord_name || "")}">${escHtml(p.landlord_name || "Landlord")}</a></div>
<div class="cta">
<a class="btn primary" href="${escHtml(homeLink)}">Message landlord or book</a>
${mapUrl ? `<a class="btn map" href="${escHtml(mapUrl)}" target="_blank" rel="noopener">View map</a>` : ""}
<button class="btn ghost" id="shareBtn" type="button" data-url="${escHtml(canonical)}" data-title="${escHtml(seoTitle)}">Share</button>
</div>
</div>
</article>
${related.length ? `<h2 style="margin-top:28px">More houses in ${escHtml(loc)}</h2>
<div class="rel">${related.map((r) => `<div class="card"><a href="${escHtml(propertyPath(r))}">${r.image_url ? `<img src="${escHtml(r.image_url)}" alt="${escHtml(r.title)} in ${escHtml(r.location)}" loading="lazy">` : ""}<div class="b"><strong>${escHtml(r.title)}</strong>Ksh ${escHtml(formatKsh(r.price))}</div></a></div>`).join("")}</div>` : ""}
</main>`;

    const script = `
var b=document.getElementById('shareBtn');
if(b){b.addEventListener('click',function(){
  var url=b.getAttribute('data-url'),t=b.getAttribute('data-title');
  if(navigator.share){navigator.share({title:t,url:url}).catch(function(){});return;}
  if(navigator.clipboard){navigator.clipboard.writeText(url).then(function(){b.textContent='Link copied ✓';});}
  else{window.prompt('Copy this link',url);}
});}`;

    sendSeoPage(res, nonce, 200, renderSeoShell({
      title: seoTitle,
      description: seoDesc,
      canonical,
      robots: "index, follow, max-image-preview:large",
      image: p.image_url,
      ogType: "product",
      keywords: [type + " for rent in " + loc, title, loc && "houses for rent in " + loc, "QejaConnect"].filter(Boolean).join(", "),
      schema, nonce, body, script,
    }));
  } catch (err) {
    console.error("[PROPERTY PAGE]", err.message);
    sendSeoGone(res, 500, "Something went wrong", "Please try again in a moment.");
  }
});

// ── /u/:id-slug  — one page per platform update ────────────────
app.get("/u/:slug", async (req, res) => {
  const id = parseInt(req.params.slug, 10);
  if (!Number.isInteger(id) || id <= 0) return sendSeoGone(res, 404, "Update not found", "We couldn't find that update.");

  try {
    const [rows] = await dbPromise.query(
      `SELECT id, title, body, type, image_url, cta_url, cta_label, created_at FROM updates WHERE id = ? LIMIT 1`,
      [id]
    );
    if (!rows.length) return sendSeoGone(res, 404, "Update not found", "We couldn't find that update.");

    const u = rows[0];
    const wanted = updatePath(u);
    if (req.path !== wanted) return res.redirect(301, wanted);

    const canonical = PAGE_BASE_URL + wanted;
    const title     = plainText(u.title);
    const label     = plainText(u.type) ? plainText(u.type).charAt(0).toUpperCase() + plainText(u.type).slice(1) : "Announcement";
    const desc      = truncateText(u.body, 155);
    const dateStr   = new Date(u.created_at).toLocaleDateString("en-KE", { day: "numeric", month: "long", year: "numeric" });
    const ctaUrl    = safeHttpUrl(u.cta_url);

    const schema = {
      "@context": "https://schema.org",
      "@type": "Article",
      headline: truncateText(title, 110),
      description: desc,
      image: u.image_url ? [u.image_url] : undefined,
      datePublished: new Date(u.created_at).toISOString(),
      mainEntityOfPage: canonical,
      author: { "@type": "Organization", name: "QejaConnect" },
      publisher: { "@type": "Organization", name: "QejaConnect", logo: { "@type": "ImageObject", url: `${SITE_URL}/logo-512.png` } },
    };

    const nonce = crypto.randomBytes(16).toString("base64");
    const body = `
<main class="wrap">
<nav class="crumbs" aria-label="Breadcrumb"><a href="${SITE_URL}/home.html">Home</a> › <span>Platform updates</span></nav>
<article class="card">
${u.image_url ? `<img class="hero" src="${escHtml(u.image_url)}" alt="${escHtml(title)}" fetchpriority="high">` : ""}
<div class="in">
<div class="badges"><span class="badge">${escHtml(label)}</span><span style="font-size:13px;color:#888">${escHtml(dateStr)}</span></div>
<h1>${escHtml(title)}</h1>
<p class="desc">${escHtml(String(u.body || "")).replace(/\r?\n/g, "<br>")}</p>
<div class="cta">
${ctaUrl ? `<a class="btn alt" href="${escHtml(ctaUrl)}" target="_blank" rel="noopener">${escHtml(u.cta_label || "Learn more")}</a>` : ""}
<a class="btn primary" href="${SITE_URL}/home.html">Browse houses</a>
</div>
</div>
</article>
</main>`;

    sendSeoPage(res, nonce, 200, renderSeoShell({
      title: `${title} | QejaConnect Updates`,
      description: desc || title,
      canonical,
      robots: "index, follow, max-image-preview:large",
      image: u.image_url,
      ogType: "article",
      schema, nonce, body,
    }));
  } catch (err) {
    console.error("[UPDATE PAGE]", err.message);
    sendSeoGone(res, 500, "Something went wrong", "Please try again in a moment.");
  }
});

// ── sitemap.xml + robots.txt ───────────────────────────────────
app.get("/sitemap.xml", async (req, res) => {
  try {
    const [props] = await dbPromise.query(
      `SELECT p.id, p.title, p.location, p.created_at
       FROM properties p LEFT JOIN landlords l ON p.landlord_id = l.id
       WHERE l.verified = 1 AND (p.listing_expires_at IS NULL OR p.listing_expires_at > NOW())
       ORDER BY p.id DESC LIMIT 5000`
    );
    const [ups] = await dbPromise.query(`SELECT id, title, created_at FROM updates ORDER BY created_at DESC LIMIT 500`);

    const lastmod = (d) => (d ? `<lastmod>${new Date(d).toISOString().slice(0, 10)}</lastmod>` : "");
    const urls = [
      `<url><loc>${escHtml(SITE_URL + "/home.html")}</loc><changefreq>daily</changefreq><priority>1.0</priority></url>`,
      ...props.map((p) => `<url><loc>${escHtml(propertyPageUrl(p))}</loc>${lastmod(p.created_at)}<changefreq>weekly</changefreq><priority>0.8</priority></url>`),
      ...ups.map((u) => `<url><loc>${escHtml(updatePageUrl(u))}</loc>${lastmod(u.created_at)}<changefreq>monthly</changefreq><priority>0.4</priority></url>`),
    ];
    res.set({ "Content-Type": "application/xml; charset=utf-8", "Cache-Control": "public, max-age=3600" });
    res.send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join("\n")}\n</urlset>`);
  } catch (err) {
    console.error("[SITEMAP]", err.message);
    res.status(500).type("text/plain").send("Sitemap unavailable");
  }
});

app.get("/robots.txt", (req, res) => {
  res.type("text/plain").send(
    `User-agent: *\nAllow: /p/\nAllow: /u/\nAllow: /sitemap.xml\nDisallow: /\n\nSitemap: ${PAGE_BASE_URL}/sitemap.xml\n`
  );
});

// ── Landlord: views per property for the last N days ───────────
app.get("/landlord-property-views/:landlordId", auth, async (req, res) => {
  if (req.user.role !== "landlord" || String(req.user.id) !== String(req.params.landlordId)) {
    return res.status(403).json({ success: false, message: "Forbidden" });
  }
  const days = Math.min(Math.max(parseInt(req.query.days, 10) || 7, 1), 90);

  try {
    const [[t]] = await dbPromise.query(`SELECT DATE_FORMAT(CURDATE(), '%Y-%m-%d') AS today`);
    const [rows] = await dbPromise.query(
      `SELECT v.property_id, DATE_FORMAT(v.view_date, '%Y-%m-%d') AS d, v.views
       FROM property_views v
       JOIN properties p ON p.id = v.property_id
       WHERE p.landlord_id = ? AND v.view_date > DATE_SUB(CURDATE(), INTERVAL ? DAY)`,
      [req.user.id, days]
    );

    // oldest → newest, always `days` entries, so the client can draw bars directly
    const base  = new Date(t.today + "T00:00:00Z");
    const dates = [];
    for (let i = days - 1; i >= 0; i--) {
      dates.push(new Date(base.getTime() - i * 86400000).toISOString().slice(0, 10));
    }

    const views = {};
    for (const r of rows) {
      const entry = views[r.property_id] || (views[r.property_id] = { total: 0, daily: dates.map(() => 0) });
      const idx = dates.indexOf(r.d);
      if (idx >= 0) { entry.daily[idx] += r.views; entry.total += r.views; }
    }
    res.json({ success: true, days, dates, views });
  } catch (err) {
    console.error("[PROPERTY VIEWS]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// GET ALL PROPERTIES
// =========================
app.get("/properties", (req, res) => {
  const sql = `
    SELECT p.*, l.fullname AS landlord_name
    FROM properties p
    LEFT JOIN landlords l ON p.landlord_id = l.id
    WHERE l.verified = 1
      AND (p.listing_expires_at IS NULL OR p.listing_expires_at > NOW())
    ORDER BY p.id DESC
  `;
  db.query(sql, (err, results) => {
    if (err) return res.status(500).json({ success: false, message: "Server error" });
    // page_url = the property's own SEO page (/p/:id-slug)
    res.json({ success: true, properties: results.map((r) => ({ ...r, page_url: propertyPageUrl(r) })) });
  });
});

//renew 
// =========================
// RENEW PROPERTY LISTING (PAID — KSh 95 per unit)
// ─ Renewal now requires proof of M-Pesa payment before the listing
//   is reactivated. The client sends the mpesa_transaction_id from a
//   completed /mpesa/stk-push flow; we verify it belongs to this
//   landlord and is 'completed' in mpesa_payments (same pattern used
//   by /upload-property), then extend listing_expires_at by 30 days
//   and mark the payment as 'used' so it can't be replayed.
// =========================
app.patch("/renew-property/:id", auth, async (req, res) => {
  if (req.user.role !== "landlord") {
    return res.status(403).json({ success: false, message: "Only landlords can renew listings." });
  }

  const { mpesa_transaction_id } = req.body;
  if (!mpesa_transaction_id) {
    return res.status(400).json({
      success: false,
      message: "Payment verification required. Please complete M-Pesa payment first.",
    });
  }

  try {
    const [rows] = await dbPromise.query(
      `SELECT id, landlord_id FROM properties WHERE id = ?`,
      [req.params.id]
    );
    if (!rows.length) {
      return res.status(404).json({ success: false, message: "Property not found." });
    }
    if (rows[0].landlord_id !== req.user.id) {
      return res.status(403).json({ success: false, message: "Not your property." });
    }

    const [payRows] = await dbPromise.query(
      `SELECT id FROM mpesa_payments
       WHERE transaction_id=? AND landlord_id=? AND status='completed' LIMIT 1`,
      [mpesa_transaction_id, req.user.id]
    );
    if (payRows.length === 0) {
      return res.status(402).json({
        success: false,
        message: "Payment not verified. Please complete M-Pesa payment first.",
      });
    }

    const newExpiry = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
    await dbPromise.query(
      `UPDATE properties SET listing_expires_at = ? WHERE id = ?`,
      [newExpiry, req.params.id]
    );

    await dbPromise.query(
      `UPDATE mpesa_payments SET status='used' WHERE transaction_id=?`,
      [mpesa_transaction_id]
    );
    await logActivity(req.user.id, "landlord", "renewed_listing", { property_id: req.params.id }, req);
    res.json({ success: true, message: "Listing renewed", listing_expires_at: newExpiry });
  } catch (err) {
    console.error("[RENEW PROPERTY]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// GET PROPERTIES BY LANDLORD ID
// =========================
app.get("/landlord-properties/:id", auth, (req, res) => {
  const sql = `
    SELECT id, title, price, location, type, units, listing_expires_at, created_at
    FROM properties
    WHERE landlord_id = ?
    ORDER BY id DESC
  `;
  db.query(sql, [req.params.id], (err, results) => {
    if (err) return res.status(500).json({ success: false, message: "Server error" });
    res.json({ success: true, properties: results.map((r) => ({ ...r, page_url: propertyPageUrl(r) })) });
  });
});

// =========================
// GET ALL LANDLORDS (public)
// =========================
app.get("/landlords", (req, res) => {
  const sql = `
    SELECT id, fullname, email, town, county, profile_pic, property_name
    FROM landlords
    WHERE verified = 1
    ORDER BY id DESC
  `;
  db.query(sql, (err, results) => {
    if (err) return res.status(500).json({ success: false, message: "Server error" });
    res.json({ success: true, landlords: results });
  });
});

// =========================
// GET SINGLE LANDLORD (public)
// =========================
app.get("/landlords/:id", (req, res) => {
  const sql = `
    SELECT id, fullname, email, phone, town, county,
           profile_pic, property_name, property_type, units, description
    FROM landlords
    WHERE id = ? AND verified = 1
  `;
  db.query(sql, [req.params.id], (err, results) => {
    if (err) return res.status(500).json({ success: false, message: "Server error" });
    if (results.length === 0) {
      return res.status(404).json({ success: false, message: "Landlord not found" });
    }
    res.json({ success: true, landlord: results[0] });
  });
});

// =========================
// INTERESTED -> START CHAT
// =========================
app.post("/interested", auth, validate(interestedSchema), async (req, res) => {
  const { landlord_id, tenant_id, message } = req.body;

  try {
    const [landlordRows] = await dbPromise.query(
      `SELECT fullname FROM landlords WHERE id = ?`,
      [landlord_id]
    );
    const landlord_name = landlordRows[0]?.fullname || "Landlord";

    const [existing] = await dbPromise.query(
      `SELECT * FROM conversations WHERE landlord_id = ? AND tenant_id = ?`,
      [landlord_id, tenant_id]
    );

    if (existing.length > 0) {
      const conversation_id = existing[0].id;
      await dbPromise.query(
        `INSERT INTO chats (conversation_id, landlord_id, tenant_id, sender_role, message)
         VALUES (?, ?, ?, 'tenant', ?)`,
        [conversation_id, landlord_id, tenant_id, message]
      );
      await logActivity(tenant_id, "tenant", "messaged_landlord", { landlord_id, landlord_name }, req);
      return res.json({ success: true, message: "Chat started", conversation_id, landlord_name });
    }

    const [result] = await dbPromise.query(
      `INSERT INTO conversations (landlord_id, tenant_id) VALUES (?, ?)`,
      [landlord_id, tenant_id]
    );
    const conversation_id = result.insertId;
    await dbPromise.query(
      `INSERT INTO chats (conversation_id, landlord_id, tenant_id, sender_role, message)
       VALUES (?, ?, ?, 'tenant', ?)`,
      [conversation_id, landlord_id, tenant_id, message]
    );
    await logActivity(tenant_id, "tenant", "messaged_landlord", { landlord_id, landlord_name }, req);
    return res.json({ success: true, message: "Chat started", conversation_id, landlord_name });
  } catch (err) {
    console.error("[INTERESTED]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// LANDLORD CHATS
// =========================
app.get("/landlord-chats/:id", auth, (req, res) => {
  const sql = `
    SELECT
      conversations.id AS conversation_id,
      users.id AS tenant_id,
      users.fullname,
      users.email,
      (SELECT message FROM chats
       WHERE conversation_id = conversations.id
       ORDER BY id DESC LIMIT 1) AS last_message
    FROM conversations
    JOIN users ON conversations.tenant_id = users.id
    WHERE conversations.landlord_id = ?
    ORDER BY conversations.id DESC
  `;
  db.query(sql, [req.params.id], (err, results) => {
    if (err) return res.status(500).json({ success: false, message: "Server error" });
    res.json({ success: true, chats: results });
  });
});

// =========================
// TENANT CHATS
// =========================
app.get("/tenant-chats/:id", auth, (req, res) => {
  const sql = `
    SELECT
      conversations.id AS conversation_id,
      landlords.id AS landlord_id,
      landlords.fullname,
      landlords.email,
      (SELECT message FROM chats
       WHERE conversation_id = conversations.id
       ORDER BY id DESC LIMIT 1) AS last_message
    FROM conversations
    JOIN landlords ON conversations.landlord_id = landlords.id
    WHERE conversations.tenant_id = ?
    ORDER BY conversations.id DESC
  `;
  db.query(sql, [req.params.id], (err, results) => {
    if (err) return res.status(500).json({ success: false, message: "Server error" });
    res.json({ success: true, chats: results });
  });
});

// =========================
// SEND MESSAGE
// =========================
app.post("/send-message", auth, validate(sendMessageSchema), (req, res) => {
  const { conversation_id, landlord_id, tenant_id, sender_role, message } = req.body;

  const checkSql = `
    SELECT * FROM conversations
    WHERE id = ? AND (landlord_id = ? OR tenant_id = ?)
  `;
  db.query(checkSql, [conversation_id, req.user.id, req.user.id], (err, rows) => {
    if (err) return res.status(500).json({ success: false, message: "Server error" });
    if (rows.length === 0) {
      return res.status(403).json({ success: false, message: "Not your conversation" });
    }

    db.query(
      `INSERT INTO chats (conversation_id, landlord_id, tenant_id, sender_role, message)
       VALUES (?, ?, ?, ?, ?)`,
      [conversation_id, landlord_id, tenant_id, sender_role, message],
      async (err2) => {
        if (err2) return res.status(500).json({ success: false, message: "Server error" });
        await logActivity(req.user.id, req.user.role, "sent_message", { conversation_id }, req);
        res.json({ success: true, message: "Message sent" });
      }
    );
  });
});

// =========================
// CONTACT MESSAGE
// =========================
app.post("/contact", auth, validate(messageSchema), (req, res) => {
  const { message }   = req.body;
  const sender_id     = req.user.id;
  const sender_role   = req.user.role;

  db.query(
    `INSERT INTO contact_messages (sender_id, sender_role, message) VALUES (?, ?, ?)`,
    [sender_id, sender_role, message],
    (err) => {
      if (err) return res.status(500).json({ success: false, message: "Server error" });
      res.json({ success: true, message: "Message sent to support" });
    }
  );
});

// =========================
// GET MESSAGES IN A CONVERSATION
// =========================
app.get("/messages/:conversation_id", auth, (req, res) => {
  const conversation_id = req.params.conversation_id;
  const user_id         = req.user.id;

  db.query(
    `SELECT * FROM conversations WHERE id = ? AND (landlord_id = ? OR tenant_id = ?)`,
    [conversation_id, user_id, user_id],
    (err, result) => {
      if (err) return res.status(500).json({ success: false, message: "Server error" });
      if (result.length === 0) {
        return res.status(403).json({ success: false, message: "Not allowed to access this chat" });
      }

      db.query(
        `SELECT * FROM chats WHERE conversation_id = ? ORDER BY id ASC`,
        [conversation_id],
        (err2, messages) => {
          if (err2) return res.status(500).json({ success: false, message: "Server error" });
          const conv = result[0];
          res.json({
            success: true,
            messages,
            landlord_id: conv.landlord_id,
            tenant_id:   conv.tenant_id,
          });
        }
      );
    }
  );
});

// =========================
// UPLOAD LANDLORD PROFILE PIC
// =========================
app.post("/upload-profile-pic", auth, upload.single("image"), (req, res) => {
  if (!req.file) return res.status(400).json({ success: false, message: "No image uploaded" });
  if (req.user.role !== "landlord") {
    return res.status(403).json({ success: false, message: "Landlords only" });
  }

  const uploadStream = cloudinary.uploader.upload_stream(
    { folder: "qejaconnect_profiles" },
    (err, result) => {
      if (err) return res.status(500).json({ success: false, message: "Upload failed" });
      db.query(
        `UPDATE landlords SET profile_pic = ? WHERE id = ?`,
        [result.secure_url, req.user.id],
        (err2) => {
          if (err2) return res.status(500).json({ success: false, message: "Server error" });
          res.json({ success: true, image: result.secure_url });
        }
      );
    }
  );
  streamifier.createReadStream(req.file.buffer).pipe(uploadStream);
});

// =========================
// DISPLAY ID GENERATOR
// =========================
async function getNextDisplayId(table, prefix) {
  const [rows] = await dbPromise.query(
    `SELECT display_id FROM ${table}
     WHERE display_id IS NOT NULL
     ORDER BY id DESC LIMIT 1`
  );

  let nextNum = 1;
  if (rows.length && rows[0].display_id) {
    const match = rows[0].display_id.match(/\d+$/);
    if (match) nextNum = parseInt(match[0], 10) + 1;
  }
  return `${prefix}${String(nextNum).padStart(3, "0")}`;
}

// =========================
// REGISTER LANDLORD
// =========================
app.post(
  "/register-landlord",
  signupLimiter,
  upload.fields([
    { name: "profile_pic", maxCount: 1 },
    { name: "id_photo",    maxCount: 1 },
  ]),
  async (req, res) => {
    try {
      const {
        fullname, email: rawEmail, phone, id, kra, county,
        town, property, type, units, description, password,
      } = req.body;
      const email = String(rawEmail || "").trim().toLowerCase();

      if (!(await otpSchemaReady)) return res.status(503).json(OTP_UNAVAILABLE);

      const profileFile = req.files?.["profile_pic"]?.[0];
      const idFile      = req.files?.["id_photo"]?.[0];

      if (!profileFile) return res.status(400).json({ success: false, message: "Profile image required" });
      if (!idFile)      return res.status(400).json({ success: false, message: "National ID photo required" });
      if (!fullname || !email || !password) {
        return res.status(400).json({ success: false, message: "fullname, email and password are required" });
      }

      const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);
      const displayId      = await getNextDisplayId("landlords", "QL");

      function uploadToCloudinary(buffer, folder) {
        return new Promise((resolve, reject) => {
          const stream = cloudinary.uploader.upload_stream({ folder }, (err, result) => {
            if (err) return reject(err);
            resolve(result.secure_url);
          });
          streamifier.createReadStream(buffer).pipe(stream);
        });
      }

      const [profile_pic_url, id_photo_url] = await Promise.all([
        uploadToCloudinary(profileFile.buffer, "qejaconnect_profiles"),
        uploadToCloudinary(idFile.buffer,      "qejaconnect_ids"),
      ]);

      const sql = `
        INSERT INTO landlords
          (fullname, email, phone, national_id, kra_pin, county, town,
           property_name, property_type, units, description,
           profile_pic, id_photo, password, verified, display_id, email_verified)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0)
      `;

      db.query(
        sql,
        [
          fullname, email, phone, id, kra, county, town,
          property, type, units, description,
          profile_pic_url, id_photo_url, hashedPassword, displayId,
        ],
        async (err2) => {
          try {
            if (err2) {
              if (err2.code === "ER_DUP_ENTRY") {
                // Registered earlier but never verified: send a fresh code instead of
                // dead-ending. Stored details are NOT overwritten.
                const [existing] = await dbPromise.query(
                  "SELECT fullname FROM landlords WHERE email = ? AND email_verified = 0 LIMIT 1",
                  [email]
                );
                if (existing.length) {
                  const otp = await issueEmailOtp(email, "landlord", existing[0].fullname);
                  return res.json({
                    success: true,
                    message: "This email is already registered but not verified. We've sent a new code.",
                    requires_verification: true,
                    email_sent: otp.ok,
                  });
                }
                return res.status(409).json({ success: false, message: "Email already registered" });
              }
              console.error("[REGISTER LANDLORD INSERT]", err2.message);
              return res.status(500).json({ success: false, message: "Server error" });
            }

            const otp = await issueEmailOtp(email, "landlord", fullname);
            res.json({
              success: true,
              message: "Landlord registered",
              landlord_id: displayId,
              requires_verification: true,
              email_sent: otp.ok,
            });
          } catch (cbErr) {
            console.error("[REGISTER LANDLORD]", cbErr.message);
            res.status(500).json({ success: false, message: "Server error" });
          }
        }
      );
    } catch (err) {
      console.error("[REGISTER LANDLORD]", err.message);
      res.status(500).json({ success: false, message: "Server error" });
    }
  }
);

// =========================
// ADMIN: ONLINE USERS / PRESENCE / ACTIVITY LOGS
// =========================

// Who is online RIGHT NOW (seen in the last 2 minutes)
router.get("/admin/online-users", adminAuth, async (req, res) => {
  try {
    const [rows] = await dbPromise.query(
      `SELECT up.user_id, up.role, up.last_seen_at, up.login_at, up.ip_address,
              CASE WHEN up.role='tenant'   THEN u.fullname
                   WHEN up.role='landlord' THEN l.fullname END AS fullname,
              CASE WHEN up.role='tenant'   THEN u.email
                   WHEN up.role='landlord' THEN l.email   END AS email
       FROM user_presence up
       LEFT JOIN users     u ON up.role='tenant'   AND up.user_id=u.id
       LEFT JOIN landlords l ON up.role='landlord' AND up.user_id=l.id
       WHERE up.last_seen_at > (NOW() - INTERVAL 2 MINUTE)
       ORDER BY up.last_seen_at DESC`
    );
    res.json({ success: true, online: rows });
  } catch (err) {
    console.error("[ADMIN ONLINE USERS]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// Everyone's last-seen time, whether online now or not (for "last active" column)
router.get("/admin/presence", adminAuth, async (req, res) => {
  try {
    const [rows] = await dbPromise.query(
      `SELECT up.user_id, up.role, up.last_seen_at, up.login_at, up.ip_address,
              CASE WHEN up.role='tenant'   THEN u.fullname
                   WHEN up.role='landlord' THEN l.fullname END AS fullname,
              CASE WHEN up.role='tenant'   THEN u.email
                   WHEN up.role='landlord' THEN l.email   END AS email
       FROM user_presence up
       LEFT JOIN users     u ON up.role='tenant'   AND up.user_id=u.id
       LEFT JOIN landlords l ON up.role='landlord' AND up.user_id=l.id
       ORDER BY up.last_seen_at DESC`
    );
    res.json({ success: true, presence: rows });
  } catch (err) {
    console.error("[ADMIN PRESENCE]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// Activity log with filters (user, role, action, date range, name search) + pagination
router.get("/admin/activity-logs", adminAuth, async (req, res) => {
  try {
    const page   = Math.max(1, parseInt(req.query.page)  || 1);
    const limit  = Math.min(100, parseInt(req.query.limit) || 30);
    const offset = (page - 1) * limit;

    const where  = [];
    const params = [];

    if (req.query.user_id) { where.push("al.user_id = ?");     params.push(req.query.user_id); }
    if (req.query.role)    { where.push("al.role = ?");        params.push(req.query.role); }
    if (req.query.action)  { where.push("al.action = ?");      params.push(req.query.action); }
    if (req.query.from)    { where.push("al.created_at >= ?"); params.push(req.query.from); }
    if (req.query.to)      { where.push("al.created_at <= ?"); params.push(req.query.to); }
    if (req.query.search) {
      where.push("(u.fullname LIKE ? OR l.fullname LIKE ?)");
      params.push(`%${req.query.search}%`, `%${req.query.search}%`);
    }

    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";

    const [countRows] = await dbPromise.query(
      `SELECT COUNT(*) AS total
       FROM activity_logs al
       LEFT JOIN users     u ON al.role='tenant'   AND al.user_id=u.id
       LEFT JOIN landlords l ON al.role='landlord' AND al.user_id=l.id
       ${whereSql}`,
      params
    );

    const [rows] = await dbPromise.query(
      `SELECT al.id, al.user_id, al.role, al.action, al.details, al.ip_address, al.created_at,
              CASE WHEN al.role='tenant'   THEN u.fullname
                   WHEN al.role='landlord' THEN l.fullname END AS fullname
       FROM activity_logs al
       LEFT JOIN users     u ON al.role='tenant'   AND al.user_id=u.id
       LEFT JOIN landlords l ON al.role='landlord' AND al.user_id=l.id
       ${whereSql}
       ORDER BY al.created_at DESC
       LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );

    res.json({ success: true, total: countRows[0].total, page, limit, logs: rows });
  } catch (err) {
    console.error("[ADMIN ACTIVITY LOGS]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// ADMIN: LIST ALL LANDLORDS
// ─ Respects ?verified= filter so the admin panel can show pending,
//   approved, rejected, or ALL landlords. Also returns every column
//   the admin card needs plus proper pagination via total / limit.
// =========================
app.get("/admin/landlords", adminAuth, async (req, res) => {
  try {
    const page   = Math.max(1, parseInt(req.query.page)  || 1);
    const limit  = Math.min(100, parseInt(req.query.limit) || 20);
    const offset = (page - 1) * limit;

    // Build WHERE clause based on ?verified= query param
    // Accepted values: 0 (pending), 1 (approved), -1 (rejected)
    // Omit (or pass all=1) to get every landlord regardless of status.
    let where  = "";
    let params = [];

    const verifiedParam = req.query.verified;
    if (verifiedParam !== undefined && verifiedParam !== "") {
      const v = parseInt(verifiedParam, 10);
      if (!isNaN(v) && [-1, 0, 1].includes(v)) {
        where  = "WHERE verified = ?";
        params = [v];
      }
    }

    // Total count (for pagination)
    const [countRows] = await dbPromise.query(
      `SELECT COUNT(*) AS total FROM landlords ${where}`,
      params
    );
    const total = countRows[0].total;

    // Full row for admin cards
    const [landlords] = await dbPromise.query(
      `SELECT id, display_id, fullname, email, phone,
              national_id, kra_pin, county, town,
              property_name, property_type, units, description,
              profile_pic, id_photo, verified, created_at
       FROM landlords
       ${where}
       ORDER BY created_at DESC
       LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );

    res.json({ success: true, total, page, limit, landlords });
  } catch (err) {
    console.error("[ADMIN LANDLORDS]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// ADMIN: APPROVE / REJECT LANDLORD
// =========================
app.patch("/admin/landlords/:id/verify", adminAuth, (req, res) => {
  const { id }     = req.params;
  const { action } = req.body;

  if (!["approve", "reject"].includes(action)) {
    return res.status(400).json({
      success: false,
      message: 'action must be "approve" or "reject"',
    });
  }

  const verified = action === "approve" ? 1 : -1;

  db.query(
    "UPDATE landlords SET verified = ? WHERE id = ?",
    [verified, id],
    (err) => {
      if (err) return res.status(500).json({ success: false, message: "Server error" });
      res.json({ success: true, message: `Landlord ${action}d` });
    }
  );
});

// =========================
// ADMIN: LANDLORD RENT OVERVIEW
// (used by admin-landlord.html — separate from the verification list)
// =========================
app.get("/admin/landlords-overview", adminAuth, async (req, res) => {
  try {
    const [landlords] = await dbPromise.query(`
      SELECT id, display_id, fullname, email, phone
      FROM landlords
      WHERE verified = 1
      ORDER BY created_at DESC
    `);

    const enriched = await Promise.all(
      landlords.map(async (ll) => {
        const [tenancies] = await dbPromise.query(
          `SELECT ten.id, ten.start_date, ten.duration_months, ten.rent_amount,
                  p.title AS property_title,
                  u.fullname AS tenant_name, u.phone AS tenant_phone
           FROM tenancies ten
           JOIN properties p ON ten.property_id = p.id
           JOIN users u      ON ten.tenant_id   = u.id
           WHERE ten.landlord_id = ? AND ten.status = 'active'`,
          [ll.id]
        );

        let paid_count = 0, overdue_count = 0, total_collected = 0;
        const now = new Date();

        for (const t of tenancies) {
          const [payments] = await dbPromise.query(
            `SELECT month_index, month_number, amount, mpesa_ref
             FROM rent_payments WHERE tenancy_id = ? AND status = 'paid'`,
            [t.id]
          );

          t.payments       = payments;
          paid_count      += payments.length;
          total_collected += payments.reduce((s, p) => s + Number(p.amount || 0), 0);

          const start = new Date(t.start_date);
          for (let i = 0; i < (t.duration_months || 12); i++) {
            const due = new Date(start);
            due.setMonth(due.getMonth() + i);
            due.setDate(1);
            if (due <= now) {
              const wasPaid = payments.some(
                (p) => p.month_index === i || p.month_number === i + 1
              );
              if (!wasPaid) overdue_count++;
            }
          }
        }

        return { ...ll, tenancies, paid_count, overdue_count, total_collected };
      })
    );

    res.json({ success: true, landlords: enriched });
  } catch (err) {
    console.error("[ADMIN LANDLORDS OVERVIEW]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// M-PESA
// =========================
async function getMpesaToken() {
  const credentials = Buffer.from(
    `${process.env.MPESA_CONSUMER_KEY}:${process.env.MPESA_CONSUMER_SECRET}`
  ).toString("base64");

  const { data } = await axios.get(
    "https://sandbox.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials",
    { headers: { Authorization: `Basic ${credentials}` } }
  );
  return data.access_token;
}

function getMpesaPassword(timestamp) {
  return Buffer.from(
    `${process.env.MPESA_SHORTCODE}${process.env.MPESA_PASSKEY}${timestamp}`
  ).toString("base64");
}

function getTimestamp() {
  return new Date()
    .toLocaleString("en-KE", { timeZone: "Africa/Nairobi" })
    .replace(/[^0-9]/g, "")
    .replace(
      /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})$/,
      "20$3$2$1$4$5$6"
    );
}

app.post("/mpesa/stk-push", auth, async (req, res) => {
  let { phone, amount, description } = req.body;

  phone = String(phone).replace(/^\+/, "").replace(/^0/, "254");

  if (!/^2547\d{8}$|^2541\d{8}$/.test(phone)) {
    return res.status(400).json({ success: false, message: "Invalid phone number format" });
  }
  if (!amount || isNaN(amount) || amount < 1) {
    return res.status(400).json({ success: false, message: "Invalid amount" });
  }

  try {
    const token     = await getMpesaToken();
    const timestamp = getTimestamp();
    const password  = getMpesaPassword(timestamp);
    const shortcode = process.env.MPESA_SHORTCODE;

    const { data } = await axios.post(
      "https://sandbox.safaricom.co.ke/mpesa/stkpush/v1/processrequest",
      {
        BusinessShortCode: shortcode,
        Password:          password,
        Timestamp:         timestamp,
        TransactionType:   "CustomerPayBillOnline",
        Amount:            Math.ceil(amount),
        PartyA:            phone,
        PartyB:            shortcode,
        PhoneNumber:       phone,
        CallBackURL:       process.env.MPESA_CALLBACK_URL,
        AccountReference:  "QejaConnect",
        TransactionDesc:   description || "Property listing fee",
      },
      { headers: { Authorization: `Bearer ${token}` } }
    );

    if (data.ResponseCode !== "0") {
      return res
        .status(400)
        .json({ success: false, message: data.ResponseDescription || "STK push failed" });
    }

    db.query(
      `INSERT INTO mpesa_payments (checkout_request_id, landlord_id, phone, amount, status, created_at)
       VALUES (?, ?, ?, ?, 'pending', NOW())`,
      [data.CheckoutRequestID, req.user.id, phone, amount],
      (err) => {
        if (err) console.error("DB insert mpesa_payments:", err.message);
      }
    );

    return res.json({
      success:           true,
      CheckoutRequestID: data.CheckoutRequestID,
      message:           "STK push sent successfully",
    });
  } catch (err) {
    console.error("[STK PUSH]", err.response?.data || err.message);
    return res
      .status(500)
      .json({ success: false, message: "Could not initiate M-Pesa payment. Try again." });
  }
});

app.post("/mpesa/callback", (req, res) => {
  res.json({ ResultCode: 0, ResultDesc: "Accepted" });

  try {
    const body    = req.body?.Body?.stkCallback;
    const checkId = body?.CheckoutRequestID;
    const code    = body?.ResultCode;
    if (!checkId) return;

    if (code === 0) {
      const items   = body?.CallbackMetadata?.Item || [];
      const receipt = items.find((i) => i.Name === "MpesaReceiptNumber")?.Value || null;
      const amount  = items.find((i) => i.Name === "Amount")?.Value           || null;
      const phone   = items.find((i) => i.Name === "PhoneNumber")?.Value      || null;

      db.query(
        `UPDATE mpesa_payments
         SET status='completed', transaction_id=?, amount=COALESCE(?,amount),
             phone=COALESCE(?,phone), paid_at=NOW()
         WHERE checkout_request_id=?`,
        [receipt, amount, phone, checkId],
        (err) => {
          if (err) console.error("Callback update (success):", err.message);
        }
      );
    } else {
      db.query(
        `UPDATE mpesa_payments SET status='failed', result_desc=? WHERE checkout_request_id=?`,
        [body?.ResultDesc || "Failed", checkId],
        (err) => {
          if (err) console.error("Callback update (fail):", err.message);
        }
      );
    }
  } catch (err) {
    console.error("Callback parsing error:", err.message);
  }
});

app.post("/mpesa/check-payment", auth, (req, res) => {
  const { checkoutRequestId } = req.body;
  if (!checkoutRequestId) {
    return res.status(400).json({ success: false, message: "checkoutRequestId required" });
  }

  db.query(
    `SELECT status, transaction_id, result_desc FROM mpesa_payments
     WHERE checkout_request_id = ? LIMIT 1`,
    [checkoutRequestId],
    (err, rows) => {
      if (err) return res.status(500).json({ success: false, message: "Server error" });
      if (rows.length === 0) return res.json({ success: true, status: "pending" });
      const { status, transaction_id, result_desc } = rows[0];
      res.json({
        success:        true,
        status,
        transaction_id: transaction_id || null,
        message:        result_desc    || null,
      });
    }
  );
});

// =========================
// UPLOAD PROPERTY
// =========================
app.post("/upload-property", auth, upload.single("image"), (req, res) => {
  if (req.user.role !== "landlord") {
    return res.status(403).json({ success: false, message: "Only landlords can list properties." });
  }

  const {
    landlord_id, title, price, location,
    description, type, maps_url,
    mpesa_transaction_id, listing_expires_at,
  } = req.body;

  if (!req.file) return res.status(400).json({ success: false, message: "Image required" });

  if (parseInt(landlord_id) !== req.user.id) {
    return res.status(403).json({ success: false, message: "Forbidden" });
  }

  // Helper to perform the actual upload and DB insert. If a
  // mpesa_transaction_id is provided, we'll mark the payment as used.
  function performUpload(transactionId) {
    const uploadStream = cloudinary.uploader.upload_stream(
      { folder: "qejaconnect" },
      (err, result) => {
        if (err) return res.status(500).json({ success: false, message: "Upload failed" });

        const expiresAt = listing_expires_at
          ? new Date(listing_expires_at)
          : new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);

        db.query(
          `INSERT INTO properties
             (landlord_id, title, price, location, description, type,
              image_url, maps_url, listing_expires_at, mpesa_transaction_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            landlord_id, title, price, location, description, type,
            result.secure_url, maps_url || null, expiresAt, transactionId || null,
          ],
          async (err2) => {
            if (err2) return res.status(500).json({ success: false, message: "Server error" });
            if (transactionId) {
              db.query(`UPDATE mpesa_payments SET status='used' WHERE transaction_id=?`, [transactionId]);
            }
            await logActivity(parseInt(landlord_id), "landlord", "uploaded_property", { title }, req);
            res.json({ success: true, message: "Property uploaded", image_url: result.secure_url });
          }
        );
      }
    );
    streamifier.createReadStream(req.file.buffer).pipe(uploadStream);
  }

  // If a mpesa_transaction_id was provided, verify it first. Otherwise
  // allow free uploads (no payment verification required).
  if (mpesa_transaction_id && String(mpesa_transaction_id).trim() !== "") {
    db.query(
      `SELECT id FROM mpesa_payments
       WHERE transaction_id=? AND landlord_id=? AND status='completed' LIMIT 1`,
      [mpesa_transaction_id, landlord_id],
      (verifyErr, verifyRows) => {
        if (verifyErr) return res.status(500).json({ success: false, message: "Server error" });
        if (verifyRows.length === 0) {
          return res.status(402).json({
            success: false,
            message: "Payment not verified. Please complete M-Pesa payment first.",
          });
        }
        performUpload(mpesa_transaction_id);
      }
    );
  } else {
    // No payment provided — proceed with free upload.
    performUpload(null);
  }
});

// =========================
// TENANCY EXTENSION
// =========================
app.get("/landlord/extension-requests/:landlordId", auth, async (req, res) => {
  try {
    const [rows] = await dbPromise.query(
      `SELECT er.*, p.title AS property_title, p.location, t.rent_amount, t.duration_months,
              t.start_date, u.fullname AS tenant_name, u.phone AS tenant_phone
       FROM tenancy_extension_requests er
       JOIN tenancies t  ON t.id = er.tenancy_id
       JOIN properties p ON p.id = t.property_id
       JOIN users u      ON u.id = er.tenant_id
       WHERE er.landlord_id = ?
       ORDER BY er.created_at DESC`,
      [req.params.landlordId]
    );
    res.json({ success: true, data: rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error." });
  }
});

app.post("/tenancy/extension-request", auth, async (req, res) => {
  const { tenancy_id, landlord_id, tenant_id, extra_months, message } = req.body;

  if (!tenancy_id || !landlord_id || !tenant_id || !extra_months || extra_months < 1) {
    return res.status(400).json({ success: false, message: "Missing or invalid fields." });
  }

  try {
    const [result] = await dbPromise.query(
      `INSERT INTO tenancy_extension_requests
       (tenancy_id, landlord_id, tenant_id, extra_months, message)
       VALUES (?, ?, ?, ?, ?)`,
      [tenancy_id, landlord_id, tenant_id, extra_months, message || null]
    );
    await logActivity(tenant_id, "tenant", "requested_extension", { tenancy_id, extra_months }, req);
    res.json({ success: true, request_id: result.insertId });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error." });
  }
});

app.post("/tenancy/extension-request/:id/respond", auth, async (req, res) => {
  const { id }     = req.params;
  const { action } = req.body;

  if (!["approve", "decline"].includes(action)) {
    return res.status(400).json({ success: false, message: "Invalid action." });
  }

  const conn = await dbPromise.getConnection();
  try {
    await conn.beginTransaction();

    const [[reqRow]] = await conn.query(
      `SELECT * FROM tenancy_extension_requests WHERE id = ? AND status = 'pending'`,
      [id]
    );
    if (!reqRow) {
      await conn.rollback();
      conn.release();
      return res
        .status(404)
        .json({ success: false, message: "Request not found or already handled." });
    }

    if (action === "approve") {
      await conn.query(
        `UPDATE tenancies SET duration_months = duration_months + ? WHERE id = ?`,
        [reqRow.extra_months, reqRow.tenancy_id]
      );
    }

    await conn.query(
      `UPDATE tenancy_extension_requests
       SET status = ?, responded_at = NOW() WHERE id = ?`,
      [action === "approve" ? "approved" : "declined", id]
    );

    await conn.commit();
    res.json({ success: true });
  } catch (err) {
    await conn.rollback();
    console.error(err);
    res.status(500).json({ success: false, message: "Server error." });
  } finally {
    conn.release();
  }
});

// =========================
// WEBAUTHN – FINGERPRINT LOGIN
// =========================
const RP_NAME = "QejaConnect";
const RP_ID   = "eliyasande65-lang.github.io";
const ORIGIN  = "https://eliyasande65-lang.github.io";

const challenges = new Map();

setInterval(() => {
  const now = Date.now();
  for (const [key, val] of challenges.entries()) {
    if (now > val.expires) challenges.delete(key);
  }
}, 10 * 60 * 1000);

app.post("/auth/webauthn/register/start", async (req, res) => {
  try {
    const { userId, userName, userEmail } = req.body;
    const options = await generateRegistrationOptions({
      rpName:    RP_NAME,
      rpID:      RP_ID,
      userID:    new TextEncoder().encode(String(userId)),
      userName:  userEmail,
      userDisplayName: userName,
      authenticatorSelection: {
        authenticatorAttachment: "platform",
        userVerification:        "required",
        residentKey:             "preferred",
      },
    });
    challenges.set(String(userId), {
      challenge: options.challenge,
      expires:   Date.now() + 5 * 60 * 1000,
    });
    res.json(options);
  } catch (err) {
    console.error("[WebAuthn register/start]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

app.post("/auth/webauthn/register/finish", async (req, res) => {
  try {
    const { userId, credential } = req.body;
    const entry = challenges.get(String(userId));
    if (!entry || Date.now() > entry.expires) {
      return res.status(400).json({ success: false, message: "Challenge expired. Try again." });
    }

    const { verified, registrationInfo } = await verifyRegistrationResponse({
      response:          credential,
      expectedChallenge: entry.challenge,
      expectedOrigin:    ORIGIN,
      expectedRPID:      RP_ID,
    });

    if (!verified) {
      return res.status(400).json({ success: false, message: "Verification failed" });
    }

    db.query(
      `INSERT INTO webauthn_credentials (user_id, credential_id, public_key, counter)
       VALUES (?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         credential_id=VALUES(credential_id),
         public_key=VALUES(public_key),
         counter=VALUES(counter)`,
      [
        parseInt(userId),
        Buffer.from(registrationInfo.credential.id, "base64url").toString("base64"),
        Buffer.from(registrationInfo.credential.publicKey),
        registrationInfo.credential.counter ?? 0,
      ],
      (err) => {
        if (err) {
          console.error("[WebAuthn DB save]", err.message);
          return res.status(500).json({ success: false, message: "Server error" });
        }
        challenges.delete(String(userId));
        res.json({ success: true });
      }
    );
  } catch (err) {
    console.error("[WebAuthn register/finish]", err.message);
    res.status(400).json({ success: false, message: "Server error" });
  }
});

app.post("/auth/webauthn/login/start", (req, res) => {
  const { userId } = req.body;
  db.query(
    "SELECT * FROM webauthn_credentials WHERE user_id = ?",
    [parseInt(userId)],
    async (err, rows) => {
      if (err) return res.status(500).json({ success: false, message: "Server error" });
      if (rows.length === 0) {
        return res.status(404).json({ success: false, message: "No fingerprint registered" });
      }

      try {
        const credIdBase64url = Buffer.from(rows[0].credential_id, "base64").toString("base64url");
        const options = await generateAuthenticationOptions({
          rpID:             RP_ID,
          userVerification: "required",
          allowCredentials: [{ id: credIdBase64url, type: "public-key" }],
        });
        challenges.set(String(userId), {
          challenge: options.challenge,
          expires:   Date.now() + 5 * 60 * 1000,
        });
        res.json(options);
      } catch (err2) {
        console.error("[WebAuthn login/start]", err2.message);
        res.status(500).json({ success: false, message: "Server error" });
      }
    }
  );
});

app.post("/auth/webauthn/login/finish", (req, res) => {
  const { userId, credential } = req.body;
  const entry = challenges.get(String(userId));
  if (!entry || Date.now() > entry.expires) {
    return res.status(400).json({ success: false, message: "Challenge expired. Try again." });
  }

  db.query(
    "SELECT * FROM webauthn_credentials WHERE user_id = ?",
    [parseInt(userId)],
    async (err, rows) => {
      if (err) return res.status(500).json({ success: false, message: "Server error" });
      if (rows.length === 0) {
        return res.status(404).json({ success: false, message: "Credential not found" });
      }

      try {
        const cred = rows[0];
        const { verified, authenticationInfo } = await verifyAuthenticationResponse({
          response:          credential,
          expectedChallenge: entry.challenge,
          expectedOrigin:    ORIGIN,
          expectedRPID:      RP_ID,
          authenticator: {
            credentialID:        new Uint8Array(Buffer.from(cred.credential_id, "base64")),
            credentialPublicKey: new Uint8Array(cred.public_key),
            counter:             cred.counter,
          },
        });

        if (!verified) {
          return res.status(401).json({ success: false, message: "Fingerprint verification failed" });
        }

        db.query(
          "UPDATE webauthn_credentials SET counter=? WHERE user_id=?",
          [authenticationInfo.newCounter, parseInt(userId)]
        );
        challenges.delete(String(userId));

        db.query("SELECT * FROM users WHERE id=?", [parseInt(userId)], (err2, users) => {
          if (err2) return res.status(500).json({ success: false, message: "Server error" });

          if (users.length > 0) {
            const user  = users[0];
            const token = jwt.sign(
              { id: user.id, role: "tenant" },
              process.env.JWT_SECRET,
              { expiresIn: "1d" }
            );
            const { password: _pw, ...safeUser } = user;
            return res.json({ success: true, role: "tenant", token, user: safeUser });
          }

          db.query("SELECT * FROM landlords WHERE id=?", [parseInt(userId)], (err3, landlords) => {
            if (err3) return res.status(500).json({ success: false, message: "Server error" });
            if (landlords.length === 0) {
              return res.status(404).json({ success: false, message: "User not found" });
            }
            const landlord = landlords[0];
            const token    = jwt.sign(
              { id: landlord.id, role: "landlord" },
              process.env.JWT_SECRET,
              { expiresIn: "1d" }
            );
            const { password: _pw, ...safeLandlord } = landlord;
            res.json({ success: true, role: "landlord", token, user: safeLandlord });
          });
        });
      } catch (err) {
        console.error("[WebAuthn login/finish]", err.message);
        res.status(400).json({ success: false, message: "Server error" });
      }
    }
  );
});

// =========================
// UPDATE PHONE
// =========================
app.patch("/update-phone", auth, (req, res) => {
  const { phone } = req.body;
  if (!phone) return res.status(400).json({ success: false, message: "Phone number required" });
  if (req.user.role !== "landlord") {
    return res.status(403).json({ success: false, message: "Only landlords can update phone" });
  }

  db.query("UPDATE landlords SET phone=? WHERE id=?", [phone, req.user.id], (err) => {
    if (err) return res.status(500).json({ success: false, message: "Server error" });
    res.json({ success: true, message: "Phone updated" });
  });
});

app.patch("/update-tenant-phone", auth, (req, res) => {
  const { phone } = req.body;
  if (!phone) return res.status(400).json({ success: false, message: "Phone number required" });
  if (req.user.role !== "tenant") {
    return res.status(403).json({ success: false, message: "Tenants only" });
  }

  db.query("UPDATE users SET phone=? WHERE id=?", [phone, req.user.id], (err) => {
    if (err) return res.status(500).json({ success: false, message: "Server error" });
    res.json({ success: true, message: "Phone updated" });
  });
});

// =========================
// UPLOAD TENANT PROFILE PIC
// =========================
app.post("/upload-tenant-pic", auth, upload.single("image"), (req, res) => {
  if (!req.file) return res.status(400).json({ success: false, message: "No image uploaded" });
  if (req.user.role !== "tenant") {
    return res.status(403).json({ success: false, message: "Tenants only" });
  }

  const uploadStream = cloudinary.uploader.upload_stream(
    { folder: "qejaconnect_profiles" },
    (err, result) => {
      if (err) return res.status(500).json({ success: false, message: "Upload failed" });
      db.query("UPDATE users SET profile_pic=? WHERE id=?", [result.secure_url, req.user.id], (err2) => {
        if (err2) return res.status(500).json({ success: false, message: "Server error" });
        res.json({ success: true, image: result.secure_url });
      });
    }
  );
  streamifier.createReadStream(req.file.buffer).pipe(uploadStream);
});

// =========================
// ADMIN: CONTACT MESSAGES
// =========================
app.get("/admin/messages", adminAuth, (req, res) => {
  const page    = Math.max(1, parseInt(req.query.page)  || 1);
  const limit   = Math.min(100, parseInt(req.query.limit) || 20);
  const offset  = (page - 1) * limit;
  const replied = req.query.replied;

  let where  = "";
  let params = [];

  if (replied === "0") where = "WHERE cm.reply IS NULL";
  else if (replied === "1") where = "WHERE cm.reply IS NOT NULL";

  const countSql = `SELECT COUNT(*) AS total FROM contact_messages cm ${where}`;
  const dataSql  = `
    SELECT cm.id, cm.sender_id, cm.sender_role, cm.message, cm.reply,
           cm.replied_at, cm.created_at,
           CASE WHEN cm.sender_role='tenant'   THEN u.fullname
                WHEN cm.sender_role='landlord' THEN l.fullname ELSE 'Unknown' END AS sender_name,
           CASE WHEN cm.sender_role='tenant'   THEN u.email
                WHEN cm.sender_role='landlord' THEN l.email   ELSE NULL END AS sender_email
    FROM contact_messages cm
    LEFT JOIN users     u ON cm.sender_role='tenant'   AND cm.sender_id=u.id
    LEFT JOIN landlords l ON cm.sender_role='landlord' AND cm.sender_id=l.id
    ${where}
    ORDER BY cm.created_at DESC
    LIMIT ? OFFSET ?
  `;

  db.query(countSql, params, (err, countRows) => {
    if (err) return res.status(500).json({ success: false, message: "Server error" });
    db.query(dataSql, [...params, limit, offset], (err2, rows) => {
      if (err2) return res.status(500).json({ success: false, message: "Server error" });
      res.json({ success: true, total: countRows[0].total, page, limit, messages: rows });
    });
  });
});

app.post("/admin/messages/:id/reply", adminAuth, (req, res) => {
  const { reply } = req.body;
  if (!reply || !reply.trim()) {
    return res.status(400).json({ success: false, message: "Reply text is required" });
  }
  db.query(
    `UPDATE contact_messages SET reply=?, replied_at=NOW() WHERE id=?`,
    [reply.trim(), req.params.id],
    (err, result) => {
      if (err) return res.status(500).json({ success: false, message: "Server error" });
      if (result.affectedRows === 0) {
        return res.status(404).json({ success: false, message: "Message not found" });
      }
      res.json({ success: true, message: "Reply sent" });
    }
  );
});

app.get("/my-messages", auth, (req, res) => {
  db.query(
    `SELECT id, message, reply, replied_at, created_at
     FROM contact_messages
     WHERE sender_id=? AND sender_role=?
     ORDER BY created_at DESC`,
    [req.user.id, req.user.role],
    (err, rows) => {
      if (err) return res.status(500).json({ success: false, message: "Server error" });
      res.json({ success: true, messages: rows });
    }
  );
});

// =========================
// UPDATES
// =========================
app.get("/updates", (req, res) => {
  db.query(
    `SELECT id, title, body, type, image_url, cta_url, cta_label, created_at
     FROM updates ORDER BY created_at DESC LIMIT 50`,
    (err, rows) => {
      if (err) return res.status(500).json({ success: false, message: "Server error" });
      // page_url = the update's own SEO page (/u/:id-slug)
      res.json({ success: true, updates: rows.map((u) => ({ ...u, page_url: updatePageUrl(u) })) });
    }
  );
});

app.post("/admin/updates", adminAuth, upload.single("image"), async (req, res) => {
  const { title, body, type, cta_url, cta_label } = req.body;
  if (!title || !body) {
    return res.status(400).json({ success: false, message: "title and body are required" });
  }

  const validTypes = ["announcement", "maintenance", "alert", "feature", "promotion"];
  const updateType = validTypes.includes(type) ? type : "announcement";

  try {
    let image_url = null;
    if (req.file) {
      image_url = await new Promise((resolve, reject) => {
        const stream = cloudinary.uploader.upload_stream(
          { folder: "qejaconnect_updates" },
          (err, result) => {
            if (err) return reject(err);
            resolve(result.secure_url);
          }
        );
        streamifier.createReadStream(req.file.buffer).pipe(stream);
      });
    }

    db.query(
      `INSERT INTO updates (title, body, type, image_url, cta_url, cta_label)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [title.trim(), body.trim(), updateType, image_url, cta_url || null, cta_label || null],
      (err, result) => {
        if (err) return res.status(500).json({ success: false, message: "Server error" });
        res.json({ success: true, message: "Update published", id: result.insertId });
      }
    );
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

app.delete("/admin/updates/:id", adminAuth, (req, res) => {
  db.query("DELETE FROM updates WHERE id=?", [req.params.id], (err, result) => {
    if (err) return res.status(500).json({ success: false, message: "Server error" });
    if (result.affectedRows === 0) {
      return res.status(404).json({ success: false, message: "Update not found" });
    }
    res.json({ success: true, message: "Update deleted" });
  });
});

// =========================
// BOOKINGS
// =========================
router.post("/bookings", auth, async (req, res) => {
  try {
    const { tenant_id, landlord_id, property_id, message } = req.body;
    if (!tenant_id || !landlord_id || !property_id) {
      return res.json({ success: false, message: "Missing required fields" });
    }

    const [existing] = await dbPromise.query(
      `SELECT id FROM bookings WHERE tenant_id=? AND property_id=? AND status='pending'`,
      [tenant_id, property_id]
    );
    if (existing.length) {
      return res.json({
        success: false,
        message: "You already have a pending booking for this property.",
      });
    }

    const [result] = await dbPromise.query(
      `INSERT INTO bookings (tenant_id, landlord_id, property_id, message) VALUES (?, ?, ?, ?)`,
      [tenant_id, landlord_id, property_id, message || "I would like to book this property."]
    );
    await logActivity(tenant_id, "tenant", "booked_property", { landlord_id, property_id }, req);
    res.json({ success: true, booking_id: result.insertId });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

router.get("/bookings/tenant/:id", auth, async (req, res) => {
  try {
    const [rows] = await dbPromise.query(
      `SELECT b.*, p.title, p.location, p.price, p.image_url, p.description, p.type,
              l.fullname AS landlord_name, l.phone AS landlord_phone
       FROM bookings b
       JOIN properties p ON b.property_id=p.id
       JOIN landlords  l ON b.landlord_id=l.id
       WHERE b.tenant_id=?
       ORDER BY b.created_at DESC`,
      [req.params.id]
    );
    res.json({ success: true, bookings: rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

router.get("/landlord/interests/:id", auth, async (req, res) => {
  try {
    const [rows] = await dbPromise.query(
      `SELECT b.*, p.title AS property_title, p.location, p.price, p.image_url,
              t.fullname AS tenant_name, t.email AS tenant_email,
              ten.id AS tenancy_id, ten.rent_amount, ten.start_date
       FROM bookings b
       JOIN properties p  ON b.property_id=p.id
       JOIN users      t  ON b.tenant_id=t.id
       LEFT JOIN tenancies ten ON ten.booking_id=b.id
       WHERE b.landlord_id=?
       ORDER BY b.created_at DESC`,
      [req.params.id]
    );
    res.json({ success: true, data: rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

router.post("/bookings/:id/approve", auth, async (req, res) => {
  try {
    await dbPromise.query(
      `UPDATE bookings SET status='approved' WHERE id=? AND landlord_id=?`,
      [req.params.id, req.body.landlord_id]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ success: false, message: "Server error" });
  }
});

router.post("/bookings/:id/reject", auth, async (req, res) => {
  try {
    await dbPromise.query(
      `UPDATE bookings SET status='rejected' WHERE id=? AND landlord_id=?`,
      [req.params.id, req.body.landlord_id]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ success: false, message: "Server error" });
  }
});

router.post("/bookings/:id/cancel", auth, async (req, res) => {
  try {
    await dbPromise.query(
      `UPDATE bookings SET status='rejected' WHERE id=? AND status='pending'`,
      [req.params.id]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// WITHDRAWALS
// =========================
app.get("/admin/withdrawals", adminAuth, async (req, res) => {
  try {
    const status     = req.query.status || "pending";
    const statuses   = status.split(",");
    const placeholders = statuses.map(() => "?").join(",");

    const [rows] = await db.promise().query(
      `SELECT wr.*, l.fullname AS landlord_name, l.email AS landlord_email, l.phone AS landlord_phone
       FROM withdrawal_requests wr
       LEFT JOIN landlords l ON wr.landlord_id = l.id
       WHERE wr.status IN (${placeholders})
       ORDER BY wr.created_at DESC`,
      statuses
    );
    res.json({ success: true, withdrawals: rows });
  } catch (err) {
    console.error("Withdrawals fetch error:", err);
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post("/admin/withdrawals/:id/mark-paid", adminAuth, async (req, res) => {
  try {
    await db.promise().query(
      `UPDATE withdrawal_requests SET status='paid', paid_at=NOW() WHERE id=?`,
      [req.params.id]
    );
    res.json({ success: true, message: "Withdrawal marked as paid" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post("/admin/withdrawals/:id/reject", adminAuth, async (req, res) => {
  try {
    const { admin_note } = req.body;
    await db.promise().query(
      `UPDATE withdrawal_requests SET status='rejected', admin_note=? WHERE id=?`,
      [admin_note || null, req.params.id]
    );
    res.json({ success: true, message: "Withdrawal rejected" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post("/admin/withdrawals/:id/note", adminAuth, async (req, res) => {
  try {
    const { admin_note } = req.body;
    await db.promise().query(
      `UPDATE withdrawal_requests SET admin_note=? WHERE id=?`,
      [admin_note, req.params.id]
    );
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post("/withdrawals/request", auth, async (req, res) => {
  try {
    if (req.user.role !== "landlord") {
      return res.status(403).json({ success: false, message: "Only landlords can request withdrawals." });
    }
    const { amount, method, phone, account_name, bank_details, note } = req.body;
    const [result] = await db.promise().query(
      `INSERT INTO withdrawal_requests
         (landlord_id, amount, method, phone, account_name, bank_details, note)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [req.user.id, amount, method, phone, account_name, bank_details, note]
    );
    res.json({ success: true, id: result.insertId });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: err.message });
  }
});

app.get("/withdrawals/landlord/:landlordId", auth, async (req, res) => {
  try {
    if (req.user.role !== "landlord" || req.user.id !== parseInt(req.params.landlordId)) {
      return res.status(403).json({ success: false, message: "Forbidden" });
    }
    const [rows] = await db.promise().query(
      `SELECT * FROM withdrawal_requests WHERE landlord_id = ? ORDER BY created_at DESC`,
      [req.params.landlordId]
    );
    res.json({ success: true, withdrawals: rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: err.message });
  }
});

// =========================
// TENANCIES
// =========================
router.post("/tenancy/start", auth, async (req, res) => {
  try {
    const {
      booking_id, landlord_id, tenant_id, property_id,
      rent_amount, start_date, duration_months,
    } = req.body;

    if (!booking_id || !rent_amount || !start_date) {
      return res.json({ success: false, message: "Missing fields" });
    }

    const [existing] = await dbPromise.query(
      `SELECT id FROM tenancies WHERE booking_id=?`,
      [booking_id]
    );
    if (existing.length) {
      return res.json({
        success: false,
        message: "Tenancy session already started for this booking.",
      });
    }

    const [result] = await dbPromise.query(
      `INSERT INTO tenancies
         (booking_id, tenant_id, landlord_id, property_id,
          rent_amount, start_date, duration_months)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [booking_id, tenant_id, landlord_id, property_id,
       rent_amount, start_date, duration_months || 30]
    );

    await dbPromise.query(`UPDATE bookings SET status='active' WHERE id=?`, [booking_id]);
    res.json({ success: true, tenancy_id: result.insertId });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

router.get("/tenancy/tenant/:id", auth, async (req, res) => {
  try {
    const [rows] = await dbPromise.query(
      `SELECT ten.*, p.title AS property_title, p.location, p.image_url,
              l.fullname AS landlord_name, l.phone AS landlord_phone,
              t.fullname AS tenant_name
       FROM tenancies ten
       JOIN properties p ON ten.property_id=p.id
       JOIN landlords  l ON ten.landlord_id=l.id
       JOIN users      t ON ten.tenant_id=t.id
       WHERE ten.tenant_id=? AND ten.status='active'
       LIMIT 1`,
      [req.params.id]
    );
    if (!rows.length) return res.json({ success: false, message: "No active tenancy" });

    const [payments] = await dbPromise.query(
      `SELECT * FROM rent_payments WHERE tenancy_id=? ORDER BY month_index ASC`,
      [rows[0].id]
    );
    rows[0].payments = payments;
    res.json({ success: true, tenancy: rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

router.get("/tenancy/landlord/:id", auth, async (req, res) => {
  try {
    const [rows] = await dbPromise.query(
      `SELECT ten.*, p.title AS property_title, p.location,
              t.fullname AS tenant_name, t.email AS tenant_email
       FROM tenancies ten
       JOIN properties p ON ten.property_id=p.id
       JOIN users      t ON ten.tenant_id=t.id
       WHERE ten.landlord_id=?
       ORDER BY ten.created_at DESC`,
      [req.params.id]
    );
    res.json({ success: true, tenancies: rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

router.post("/tenancy/payment-confirm", auth, async (req, res) => {
  try {
    const { tenancy_id, landlord_id, tenant_id, month_index, mpesa_ref, amount } = req.body;

    await dbPromise.query(
      `INSERT INTO rent_payments
         (tenancy_id, tenant_id, landlord_id,
          month_index, month_number, amount, mpesa_ref, status, paid_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'paid', NOW())
       ON DUPLICATE KEY UPDATE mpesa_ref=VALUES(mpesa_ref), status='paid', paid_at=NOW()`,
      [tenancy_id, tenant_id, landlord_id, month_index, month_index + 1, amount, mpesa_ref]
    );

    const [paymentRows] = await dbPromise.query(
      `SELECT id FROM rent_payments WHERE tenancy_id=? AND month_index=?`,
      [tenancy_id, month_index]
    );
    const rent_payment_id = paymentRows[0]?.id;

    const [tenantRows] = await dbPromise.query(
      `SELECT referred_by FROM users WHERE id=?`,
      [tenant_id]
    );
    const referredByCode = tenantRows[0]?.referred_by;

    if (referredByCode && rent_payment_id) {
      const [referrerRows] = await dbPromise.query(
        `SELECT id FROM users WHERE referral_code=?`,
        [referredByCode]
      );
      if (referrerRows.length) {
        const referrer_id  = referrerRows[0].id;
        const rewardAmount = (parseFloat(amount) * 0.01).toFixed(2);
        await dbPromise.query(
          `INSERT INTO referral_earnings
             (referrer_id, referred_id, tenancy_id, rent_payment_id,
              month_index, rent_amount, reward_amount, status)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')
           ON DUPLICATE KEY UPDATE reward_amount=VALUES(reward_amount)`,
          [referrer_id, tenant_id, tenancy_id, rent_payment_id, month_index, amount, rewardAmount]
        );
      }
    }
    await logActivity(tenant_id, "tenant", "paid_rent", { tenancy_id, month_index, amount }, req);
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// =========================
// PAYMENTS (landlord side)
// =========================
router.get("/landlord/payments/:id", auth, async (req, res) => {
  try {
    const [rows] = await dbPromise.query(
      `SELECT rp.*, t.fullname AS tenant_name,
              p.title AS property_title, p.location
       FROM rent_payments rp
       JOIN users      t   ON rp.tenant_id=t.id
       JOIN tenancies  ten ON rp.tenancy_id=ten.id
       JOIN properties p   ON ten.property_id=p.id
       WHERE rp.landlord_id=?
       ORDER BY rp.paid_at DESC`,
      [req.params.id]
    );
    res.json({ success: true, payments: rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

router.post("/payments/:id/confirm", auth, async (req, res) => {
  try {
    await dbPromise.query(
      `UPDATE rent_payments SET landlord_confirmed=1 WHERE id=? AND landlord_id=?`,
      [req.params.id, req.body.landlord_id]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ success: false, message: "Server error" });
  }
});

router.get("/mpesa/status/:checkoutRequestId", auth, async (req, res) => {
  try {
    const [rows] = await dbPromise.query(
      `SELECT status, transaction_id, amount, phone, result_desc
       FROM mpesa_payments WHERE checkout_request_id=? LIMIT 1`,
      [req.params.checkoutRequestId]
    );
    if (!rows.length) return res.json({ status: "pending" });
    const r = rows[0];

    if (r.status === "completed" || r.status === "used") {
      return res.json({
        status: "completed",
        paid:   true,
        mpesa_ref:             r.transaction_id,
        MpesaReceiptNumber:    r.transaction_id,
      });
    }
    if (r.status === "failed") return res.json({ status: "failed", message: r.result_desc });
    return res.json({ status: "pending" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ status: "pending" });
  }
});

// =========================
// ADMIN: REFERRALS
// =========================
router.get("/admin/referrals", adminAuth, async (req, res) => {
  try {
    const page   = Math.max(1, parseInt(req.query.page)  || 1);
    const limit  = Math.min(100, parseInt(req.query.limit) || 20);
    const offset = (page - 1) * limit;
    const status = req.query.status;
    const search = (req.query.search || "").trim();

    const where  = [];
    const params = [];

    if (status === "pending" || status === "paid") {
      where.push("re.status=?");
      params.push(status);
    }
    if (search) {
      where.push(
        "(referrer.fullname LIKE ? OR referrer.email LIKE ? OR referrer.referral_code LIKE ? OR referred.fullname LIKE ?)"
      );
      params.push(`%${search}%`, `%${search}%`, `%${search}%`, `%${search}%`);
    }

    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";

    const [countRows] = await dbPromise.query(
      `SELECT COUNT(*) AS total FROM referral_earnings re
       JOIN users referrer ON re.referrer_id=referrer.id
       JOIN users referred ON re.referred_id=referred.id ${whereSql}`,
      params
    );

    const [rows] = await dbPromise.query(
      `SELECT re.id, re.tenancy_id, re.month_index, re.rent_amount, re.reward_amount,
              re.status, re.paid_at, re.created_at,
              referrer.id AS referrer_id, referrer.fullname AS referrer_name,
              referrer.email AS referrer_email, referrer.phone AS referrer_phone,
              referrer.referral_code,
              referred.id AS referred_id, referred.fullname AS referred_name,
              referred.email AS referred_email
       FROM referral_earnings re
       JOIN users referrer ON re.referrer_id=referrer.id
       JOIN users referred ON re.referred_id=referred.id
       ${whereSql}
       ORDER BY re.created_at DESC
       LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );

    const [summaryRows] = await dbPromise.query(
      `SELECT
         COALESCE(SUM(re.reward_amount),0) AS totalReward,
         COALESCE(SUM(CASE WHEN re.status='paid'    THEN re.reward_amount ELSE 0 END),0) AS totalPaid,
         COALESCE(SUM(CASE WHEN re.status='pending' THEN re.reward_amount ELSE 0 END),0) AS totalPending,
         COUNT(DISTINCT re.referrer_id) AS activeReferrers
       FROM referral_earnings re
       JOIN users referrer ON re.referrer_id=referrer.id
       JOIN users referred ON re.referred_id=referred.id ${whereSql}`,
      params
    );

    res.json({
      success: true,
      total:   countRows[0].total,
      page,
      limit,
      summary: summaryRows[0],
      referrals: rows,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

router.patch("/admin/referrals/:id/pay", adminAuth, async (req, res) => {
  try {
    const [result] = await dbPromise.query(
      `UPDATE referral_earnings SET status='paid', paid_at=NOW()
       WHERE id=? AND status='pending'`,
      [req.params.id]
    );
    if (result.affectedRows === 0) {
      return res.status(404).json({ success: false, message: "Earning not found or already paid" });
    }
    res.json({ success: true, message: "Marked as paid" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

router.get("/admin/referrals/leaderboard", adminAuth, async (req, res) => {
  try {
    const limit = Math.min(100, parseInt(req.query.limit) || 20);
    const [rows] = await dbPromise.query(
      `SELECT u.id, u.fullname, u.email, u.phone, u.referral_code,
              COUNT(re.id) AS referral_count,
              COALESCE(SUM(re.reward_amount),0) AS totalEarned,
              COALESCE(SUM(CASE WHEN re.status='paid'    THEN re.reward_amount ELSE 0 END),0) AS totalPaid,
              COALESCE(SUM(CASE WHEN re.status='pending' THEN re.reward_amount ELSE 0 END),0) AS totalPending
       FROM users u
       JOIN referral_earnings re ON re.referrer_id=u.id
       GROUP BY u.id
       ORDER BY totalEarned DESC
       LIMIT ?`,
      [limit]
    );
    res.json({ success: true, leaderboard: rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// ---------------------------------------------------------
// GET /property-chat/landlord/:landlordId/groups
// Lists every property this landlord owns as a "group", with
// live member/post counts and last-activity timestamp — powers
// my-groups.html.
// ---------------------------------------------------------
router.get("/property-chat/landlord/:landlordId/groups", auth, async (req, res) => {
  try {
    if (req.user.role !== "landlord" || req.user.id !== parseInt(req.params.landlordId)) {
      return res.status(403).json({ success: false, message: "Forbidden." });
    }

    const [rows] = await dbPromise.query(
      `SELECT
         p.id AS property_id,
         COALESCE(p.group_name, p.title) AS group_name,
         (SELECT COUNT(*) FROM tenancies t
            WHERE t.property_id = p.id AND t.status = 'active') AS member_count,
         (SELECT COUNT(*) FROM property_chat_posts pcp
            WHERE pcp.property_id = p.id AND pcp.deleted_at IS NULL) AS post_count,
         (SELECT MAX(pcp.created_at) FROM property_chat_posts pcp
            WHERE pcp.property_id = p.id AND pcp.deleted_at IS NULL) AS last_activity
       FROM properties p
       WHERE p.landlord_id = ?
       ORDER BY p.id DESC`,
      [req.params.landlordId]
    );

    res.json({ success: true, groups: rows });
  } catch (err) {
    console.error("[LANDLORD GROUPS]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// ---------------------------------------------------------
// PATCH /property-chat/:propertyId/group-name
// Landlord renames their own group chat. Blank value resets
// to the property's title.
// ---------------------------------------------------------
router.patch("/property-chat/:propertyId/group-name", auth, async (req, res) => {
  try {
    if (req.user.role !== "landlord") {
      return res.status(403).json({ success: false, message: "Only landlords can rename groups." });
    }

    const [rows] = await dbPromise.query(
      `SELECT id, title, landlord_id FROM properties WHERE id = ?`,
      [req.params.propertyId]
    );
    if (!rows.length) return res.status(404).json({ success: false, message: "Property not found." });
    if (rows[0].landlord_id !== req.user.id) {
      return res.status(403).json({ success: false, message: "Not your property." });
    }

    const trimmed = (req.body.group_name || "").trim();
    const newName = trimmed || null; // null falls back to COALESCE(title) on read

    await dbPromise.query(
      `UPDATE properties SET group_name = ? WHERE id = ?`,
      [newName, req.params.propertyId]
    );

    res.json({ success: true, group_name: newName || rows[0].title });
  } catch (err) {
    console.error("[GROUP RENAME]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});
//PROPERTIES GROUP CHAT
// ---------------------------------------------------------
async function getPropertyChatAccess(propertyId, user) {
  const [propRows] = await dbPromise.query(
    `SELECT id, title, landlord_id FROM properties WHERE id = ?`,
    [propertyId]
  );
  if (!propRows.length) return { property: null, isMember: false, isOwner: false };

  const property = propRows[0];

  if (user.role === "landlord") {
    const isOwner = property.landlord_id === user.id;
    return { property, isMember: isOwner, isOwner };
  }

  // tenant: must have an active tenancy on this property
  const [tenRows] = await dbPromise.query(
    `SELECT id FROM tenancies WHERE property_id = ? AND tenant_id = ? AND status = 'active' LIMIT 1`,
    [propertyId, user.id]
  );
  return { property, isMember: tenRows.length > 0, isOwner: false };
}

// Reusable middleware: attaches req.propertyChat = { property, isOwner }
// and blocks anyone who isn't a member.
function requirePropertyChatMember(req, res, next) {
  const propertyId = req.params.propertyId;
  getPropertyChatAccess(propertyId, req.user)
    .then(({ property, isMember, isOwner }) => {
      if (!property) {
        return res.status(404).json({ success: false, message: "Property not found." });
      }
      if (!isMember) {
        return res.status(403).json({ success: false, message: "You're not part of this group." });
      }
      req.propertyChat = { property, isOwner };
      next();
    })
    .catch((err) => {
      console.error("[PROPERTY CHAT ACCESS]", err.message);
      res.status(500).json({ success: false, message: "Server error" });
    });
}

// Turn a flat list of rows into top-level posts with nested `replies`.
function buildThread(rows) {
  const byId = new Map();
  rows.forEach((r) => byId.set(r.id, { ...r, replies: [] }));

  const top = [];
  rows.forEach((r) => {
    const node = byId.get(r.id);
    if (r.parent_id && byId.has(r.parent_id)) {
      byId.get(r.parent_id).replies.push(node);
    } else {
      top.push(node);
    }
  });

  // Announcements first, then newest-first for everything else.
  top.sort((a, b) => {
    if (a.is_announcement !== b.is_announcement) return b.is_announcement - a.is_announcement;
    return new Date(b.created_at) - new Date(a.created_at);
  });
  top.forEach((p) => p.replies.sort((a, b) => new Date(a.created_at) - new Date(b.created_at)));

  return top;
}

// ---------------------------------------------------------
// GET meta — who am I in this group, and basic property info
// ---------------------------------------------------------
router.get("/property-chat/:propertyId/meta", auth, async (req, res) => {
  try {
    const { property, isMember, isOwner } = await getPropertyChatAccess(req.params.propertyId, req.user);
    if (!property) return res.status(404).json({ success: false, message: "Property not found." });
    if (!isMember) return res.status(403).json({ success: false, message: "You're not part of this group." });
    res.json({ success: true, property, isOwner });
  } catch (err) {
    console.error("[PROPERTY CHAT META]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// ---------------------------------------------------------
// GET posts (threaded, with reaction counts + my reaction)
// ---------------------------------------------------------
router.get("/property-chat/:propertyId/posts", auth, requirePropertyChatMember, async (req, res) => {
  try {
    const propertyId = req.params.propertyId;

    const [rows] = await dbPromise.query(
      `SELECT
         pcp.id, pcp.parent_id, pcp.user_id, pcp.user_role,
         pcp.content, pcp.is_announcement,
         pcp.created_at, pcp.updated_at, pcp.deleted_at,
         CASE WHEN pcp.user_role='tenant' THEN u.fullname ELSE l.fullname END AS author_name,
         CASE WHEN pcp.user_role='tenant' THEN u.profile_pic ELSE l.profile_pic END AS author_pic
       FROM property_chat_posts pcp
       LEFT JOIN users     u ON pcp.user_role='tenant'   AND pcp.user_id=u.id
       LEFT JOIN landlords l ON pcp.user_role='landlord' AND pcp.user_id=l.id
       WHERE pcp.property_id = ?
       ORDER BY pcp.created_at ASC`,
      [propertyId]
    );

    const postIds = rows.map((r) => r.id);
    let reactionsByPost = {};
    let myReactionByPost = {};

    if (postIds.length) {
      const placeholders = postIds.map(() => "?").join(",");

      const [reactionRows] = await dbPromise.query(
        `SELECT post_id, reaction, COUNT(*) AS count
         FROM property_chat_reactions
         WHERE post_id IN (${placeholders})
         GROUP BY post_id, reaction`,
        postIds
      );
      reactionRows.forEach((r) => {
        if (!reactionsByPost[r.post_id]) reactionsByPost[r.post_id] = {};
        reactionsByPost[r.post_id][r.reaction] = r.count;
      });

      const [mine] = await dbPromise.query(
        `SELECT post_id, reaction FROM property_chat_reactions
         WHERE post_id IN (${placeholders}) AND user_id = ? AND user_role = ?`,
        [...postIds, req.user.id, req.user.role]
      );
      mine.forEach((r) => { myReactionByPost[r.post_id] = r.reaction; });
    }

    // Soft-deleted posts still occupy their spot in the thread (so replies
    // aren't orphaned) but their content is replaced client-side too;
    // we scrub it here as a backend guarantee.
    const shaped = rows.map((r) => ({
      id: r.id,
      parent_id: r.parent_id,
      user_id: r.user_id,
      user_role: r.user_role,
      author_name: r.author_name || "Unknown",
      author_pic: r.author_pic || null,
      content: r.deleted_at ? null : r.content,
      is_deleted: !!r.deleted_at,
      is_announcement: !!r.is_announcement,
      created_at: r.created_at,
      updated_at: r.updated_at,
      is_mine: r.user_id === req.user.id && r.user_role === req.user.role,
      reactions: reactionsByPost[r.id] || {},
      my_reaction: myReactionByPost[r.id] || null,
    }));

    res.json({ success: true, isOwner: req.propertyChat.isOwner, posts: buildThread(shaped) });
  } catch (err) {
    console.error("[PROPERTY CHAT POSTS]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// ---------------------------------------------------------
// POST a new post / reply / announcement
// ---------------------------------------------------------
router.post("/property-chat/:propertyId/posts", auth, requirePropertyChatMember, async (req, res) => {
  try {
    const { content, parent_id, is_announcement } = req.body;
    const propertyId = req.params.propertyId;

    if (!content || !content.trim()) {
      return res.status(400).json({ success: false, message: "Message can't be empty." });
    }
    if (content.length > 2000) {
      return res.status(400).json({ success: false, message: "Message is too long." });
    }

    const wantsAnnouncement = !!is_announcement && req.propertyChat.isOwner;

    if (parent_id) {
      const [parentRows] = await dbPromise.query(
        `SELECT id FROM property_chat_posts WHERE id = ? AND property_id = ?`,
        [parent_id, propertyId]
      );
      if (!parentRows.length) {
        return res.status(400).json({ success: false, message: "Original post not found." });
      }
    }

    const [result] = await dbPromise.query(
      `INSERT INTO property_chat_posts
         (property_id, user_id, user_role, parent_id, content, is_announcement)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [propertyId, req.user.id, req.user.role, parent_id || null, content.trim(), wantsAnnouncement ? 1 : 0]
    );

    if (typeof logActivity === "function") {
      await logActivity(
        req.user.id, req.user.role,
        wantsAnnouncement ? "posted_group_announcement" : "posted_group_message",
        { property_id: propertyId, post_id: result.insertId },
        req
      );
    }

    res.json({ success: true, post_id: result.insertId });
  } catch (err) {
    console.error("[PROPERTY CHAT POST]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// ---------------------------------------------------------
// PATCH — edit your own post/reply
// ---------------------------------------------------------
router.patch("/property-chat/:propertyId/posts/:postId", auth, requirePropertyChatMember, async (req, res) => {
  try {
    const { content } = req.body;
    if (!content || !content.trim()) {
      return res.status(400).json({ success: false, message: "Message can't be empty." });
    }

    const [rows] = await dbPromise.query(
      `SELECT * FROM property_chat_posts WHERE id = ? AND property_id = ?`,
      [req.params.postId, req.params.propertyId]
    );
    if (!rows.length) return res.status(404).json({ success: false, message: "Post not found." });
    const post = rows[0];

    if (post.deleted_at) {
      return res.status(400).json({ success: false, message: "Can't edit a deleted post." });
    }
    if (post.user_id !== req.user.id || post.user_role !== req.user.role) {
      return res.status(403).json({ success: false, message: "You can only edit your own posts." });
    }

    await dbPromise.query(
      `UPDATE property_chat_posts SET content = ?, updated_at = NOW() WHERE id = ?`,
      [content.trim(), post.id]
    );
    res.json({ success: true });
  } catch (err) {
    console.error("[PROPERTY CHAT EDIT]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// ---------------------------------------------------------
// DELETE — remove your own post, OR (if you're the landlord
// who owns this property) remove anyone's post in your group.
// ---------------------------------------------------------
router.delete("/property-chat/:propertyId/posts/:postId", auth, requirePropertyChatMember, async (req, res) => {
  try {
    const [rows] = await dbPromise.query(
      `SELECT * FROM property_chat_posts WHERE id = ? AND property_id = ?`,
      [req.params.postId, req.params.propertyId]
    );
    if (!rows.length) return res.status(404).json({ success: false, message: "Post not found." });
    const post = rows[0];

    const isAuthor = post.user_id === req.user.id && post.user_role === req.user.role;
    const canModerate = req.propertyChat.isOwner;

    if (!isAuthor && !canModerate) {
      return res.status(403).json({ success: false, message: "You can't delete this post." });
    }

    await dbPromise.query(
      `UPDATE property_chat_posts SET deleted_at = NOW(), deleted_by_role = ? WHERE id = ?`,
      [req.user.role, post.id]
    );

    if (typeof logActivity === "function" && canModerate && !isAuthor) {
      await logActivity(
        req.user.id, req.user.role, "removed_group_post",
        { property_id: req.params.propertyId, post_id: post.id },
        req
      );
    }

    res.json({ success: true });
  } catch (err) {
    console.error("[PROPERTY CHAT DELETE]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// ---------------------------------------------------------
// POST react — tap an emoji; same emoji again removes it,
// a different emoji swaps your previous reaction for it.
// ---------------------------------------------------------
router.post("/property-chat/:propertyId/posts/:postId/react", auth, requirePropertyChatMember, async (req, res) => {
  try {
    const { reaction } = req.body;
    const allowed = ["👍", "❤️", "😂", "😮", "😢"];
    if (!allowed.includes(reaction)) {
      return res.status(400).json({ success: false, message: "Unsupported reaction." });
    }

    const [postRows] = await dbPromise.query(
      `SELECT id FROM property_chat_posts WHERE id = ? AND property_id = ? AND deleted_at IS NULL`,
      [req.params.postId, req.params.propertyId]
    );
    if (!postRows.length) return res.status(404).json({ success: false, message: "Post not found." });

    const [existing] = await dbPromise.query(
      `SELECT reaction FROM property_chat_reactions WHERE post_id = ? AND user_id = ? AND user_role = ?`,
      [req.params.postId, req.user.id, req.user.role]
    );

    if (existing.length && existing[0].reaction === reaction) {
      await dbPromise.query(
        `DELETE FROM property_chat_reactions WHERE post_id = ? AND user_id = ? AND user_role = ?`,
        [req.params.postId, req.user.id, req.user.role]
      );
      return res.json({ success: true, my_reaction: null });
    }

    await dbPromise.query(
      `INSERT INTO property_chat_reactions (post_id, user_id, user_role, reaction)
       VALUES (?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE reaction = VALUES(reaction)`,
      [req.params.postId, req.user.id, req.user.role, reaction]
    );
    res.json({ success: true, my_reaction: reaction });
  } catch (err) {
    console.error("[PROPERTY CHAT REACT]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

/* =========================================================
   ADMIN — search/browse any group by id or name, read-only.
   Admin never appears as a group member and can't post here;
   this is strictly an oversight/support view.
   ========================================================= */

// GET /admin/property-chat/groups?search=... — list groups (properties)
router.get("/admin/property-chat/groups", adminAuth, async (req, res) => {
  try {
    const search = (req.query.search || "").trim();
    let where  = "";
    let params = [];

    if (search) {
      if (/^\d+$/.test(search)) {
        where  = "WHERE p.id = ?";
        params = [search];
      } else {
        where  = "WHERE p.title LIKE ? OR l.fullname LIKE ? OR p.location LIKE ?";
        params = [`%${search}%`, `%${search}%`, `%${search}%`];
      }
    }

    const [rows] = await dbPromise.query(
      `SELECT p.id AS property_id, p.title, p.location, l.id AS landlord_id, l.fullname AS landlord_name,
              (SELECT COUNT(*) FROM tenancies t WHERE t.property_id = p.id AND t.status='active') AS member_count,
              (SELECT COUNT(*) FROM property_chat_posts pcp WHERE pcp.property_id = p.id AND pcp.deleted_at IS NULL) AS post_count
       FROM properties p
       LEFT JOIN landlords l ON p.landlord_id = l.id
       ${where}
       ORDER BY p.id DESC
       LIMIT 50`,
      params
    );

    res.json({ success: true, groups: rows });
  } catch (err) {
    console.error("[ADMIN PROPERTY CHAT GROUPS]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// GET /admin/property-chat/:propertyId/posts — read the full thread,
// including soft-deleted posts (marked accordingly) for moderation review.
router.get("/admin/property-chat/:propertyId/posts", adminAuth, async (req, res) => {
  try {
    const propertyId = req.params.propertyId;

    const [propRows] = await dbPromise.query(
      `SELECT p.id, p.title, p.location, l.fullname AS landlord_name
       FROM properties p LEFT JOIN landlords l ON p.landlord_id = l.id
       WHERE p.id = ?`,
      [propertyId]
    );
    if (!propRows.length) return res.status(404).json({ success: false, message: "Property not found." });

    const [rows] = await dbPromise.query(
      `SELECT
         pcp.id, pcp.parent_id, pcp.user_id, pcp.user_role,
         pcp.content, pcp.is_announcement,
         pcp.created_at, pcp.updated_at, pcp.deleted_at, pcp.deleted_by_role,
         CASE WHEN pcp.user_role='tenant' THEN u.fullname ELSE l.fullname END AS author_name
       FROM property_chat_posts pcp
       LEFT JOIN users     u ON pcp.user_role='tenant'   AND pcp.user_id=u.id
       LEFT JOIN landlords l ON pcp.user_role='landlord' AND pcp.user_id=l.id
       WHERE pcp.property_id = ?
       ORDER BY pcp.created_at ASC`,
      [propertyId]
    );

    const shaped = rows.map((r) => ({
      id: r.id,
      parent_id: r.parent_id,
      author_name: r.author_name || "Unknown",
      user_role: r.user_role,
      content: r.content,               // admin sees real content even if deleted, for moderation
      is_deleted: !!r.deleted_at,
      deleted_by_role: r.deleted_by_role,
      is_announcement: !!r.is_announcement,
      created_at: r.created_at,
      updated_at: r.updated_at,
    }));

    res.json({ success: true, property: propRows[0], posts: buildThread(shaped) });
  } catch (err) {
    console.error("[ADMIN PROPERTY CHAT POSTS]", err.message);
    res.status(500).json({ success: false, message: "Server error" });
  }
});


/*
 * SOFT INNOVATIONS API ROUTES
 * Frontend base API:
 *   https://qeja-backend-azkf.onrender.com
 *
 * Routes intentionally use /soft/* so they do not collide with existing
 * QejaConnect routes such as POST /contact.
 */

const softOrderSchema = z.object({
  name: z.string().trim().min(2).max(100),
  email: z.string().email().max(150),
  service: z.string().trim().min(2).max(80).optional(),
  website_type: z.string().trim().max(120).optional(),
  description: z.string().trim().min(5).max(5000).optional(),
  inclusions: z.string().trim().max(5000).optional(),
  plan: z.string().trim().max(100).optional(),
  estimated_price: z.coerce.number().min(0).max(100000000).optional(),
  storage: z.array(z.string().max(30)).max(10).optional()
}).refine(data => data.description || data.website_type || data.service, {
  message: "Please describe the service or project you need."
});

const softContactSchema = z.object({
  name: z.string().trim().min(2).max(100),
  email: z.string().email().max(150),
  message: z.string().trim().min(5).max(5000)
});

const softTrackSchema = z.string().trim().min(3).max(40).regex(/^SI-[A-Z0-9-]+$/i, "Invalid project ID");

// ---------------------------------------------------------
// POST /soft/contact
// Public contact form used by Soft Innovations.
// ---------------------------------------------------------
app.post("/soft/contact", generalLimiter, validate(softContactSchema), async (req, res) => {
  try {
    const { name, email, message } = req.body;

    const [result] = await dbPromise.query(
      `INSERT INTO soft_contact_messages (name, email, message)
       VALUES (?, ?, ?)`,
      [name, email, message]
    );

    res.status(201).json({
      success: true,
      message: "Message received successfully.",
      id: result.insertId
    });
  } catch (err) {
    console.error("[SOFT CONTACT]", err.message);
    res.status(500).json({ success: false, message: "Could not send your message." });
  }
});

// ---------------------------------------------------------
// POST /soft/orders
// Public project/order request.
// Generates a human-friendly ID such as SI-1042.
// ---------------------------------------------------------
app.post("/soft/orders", generalLimiter, validate(softOrderSchema), async (req, res) => {
  try {
    const {
      name, email, service = null, website_type = null,
      description = null, inclusions = null, plan = null,
      estimated_price = 0, storage = []
    } = req.body;

    const storageJson = JSON.stringify(storage || []);

    const [result] = await dbPromise.query(
      `INSERT INTO soft_orders
       (customer_name, customer_email, service, website_type, description,
        inclusions, plan_name, estimated_price, storage_options, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'received')`,
      [name, email, service, website_type, description, inclusions,
       plan, estimated_price, storageJson]
    );

    const orderId = `SI-${1000 + result.insertId}`;

    await dbPromise.query(
      `UPDATE soft_orders SET order_code=? WHERE id=?`,
      [orderId, result.insertId]
    );

    res.status(201).json({
      success: true,
      message: "Project request received successfully.",
      order_id: orderId,
      id: result.insertId,
      status: "received"
    });
  } catch (err) {
    console.error("[SOFT ORDER]", err.message);
    res.status(500).json({ success: false, message: "Could not create the project request." });
  }
});

// ---------------------------------------------------------
// GET /soft/orders/:orderCode
// Public project tracking.
// Only exposes safe customer-facing fields.
// ---------------------------------------------------------
app.get("/soft/orders/:orderCode", generalLimiter, async (req, res) => {
  try {
    const orderCode = String(req.params.orderCode).trim().toUpperCase();
    const parsed = softTrackSchema.safeParse(orderCode);

    if (!parsed.success) {
      return res.status(400).json({ success: false, message: "Invalid project ID." });
    }

    const [rows] = await dbPromise.query(
      `SELECT order_code, customer_name, service, website_type, plan_name,
              status, customer_message, created_at, updated_at
       FROM soft_orders
       WHERE order_code=?
       LIMIT 1`,
      [orderCode]
    );

    if (!rows.length) {
      return res.status(404).json({ success: false, message: "Project not found." });
    }

    const project = rows[0];
    res.json({
      success: true,
      order_id: project.order_code,
      project_name: project.website_type || project.service || "Soft Innovations Project",
      status: project.status,
      message: project.customer_message || statusMessage(project.status),
      service: project.service,
      plan: project.plan_name,
      created_at: project.created_at,
      updated_at: project.updated_at
    });
  } catch (err) {
    console.error("[SOFT TRACK]", err.message);
    res.status(500).json({ success: false, message: "Could not retrieve project status." });
  }
});

function statusMessage(status) {
  const messages = {
    received: "Your project request has been received and is awaiting review.",
    reviewing: "Your project is being reviewed and scoped.",
    quoted: "Your project has been reviewed and a quotation is being prepared.",
    approved: "Your project has been approved and is ready for development.",
    development: "Development is currently in progress.",
    testing: "Your project is currently being tested and refined.",
    ready: "Your project is ready for delivery or launch.",
    completed: "Your project has been completed.",
    cancelled: "This project request has been cancelled."
  };
  return messages[status] || "Your project status is being updated.";
}

// ---------------------------------------------------------
// ADMIN: GET /admin/soft/orders
// ---------------------------------------------------------
app.get("/admin/soft/orders", adminAuth, async (req, res) => {
  try {
    const page = Math.max(1, parseInt(req.query.page) || 1);
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit) || 20));
    const offset = (page - 1) * limit;
    const status = String(req.query.status || "").trim();
    const search = String(req.query.search || "").trim();

    const conditions = [];
    const params = [];

    if (status) {
      conditions.push("status=?");
      params.push(status);
    }
    if (search) {
      conditions.push("(order_code LIKE ? OR customer_name LIKE ? OR customer_email LIKE ? OR website_type LIKE ?)");
      const q = `%${search}%`;
      params.push(q, q, q, q);
    }

    const where = conditions.length ? `WHERE ${conditions.join(" AND ")}` : "";

    const [countRows] = await dbPromise.query(
      `SELECT COUNT(*) AS total FROM soft_orders ${where}`,
      params
    );

    const [orders] = await dbPromise.query(
      `SELECT id, order_code, customer_name, customer_email, service,
              website_type, plan_name, estimated_price, status,
              created_at, updated_at
       FROM soft_orders
       ${where}
       ORDER BY created_at DESC
       LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );

    res.json({
      success: true,
      total: countRows[0].total,
      page,
      limit,
      orders
    });
  } catch (err) {
    console.error("[ADMIN SOFT ORDERS]", err.message);
    res.status(500).json({ success: false, message: "Could not load Soft Innovations orders." });
  }
});

// ---------------------------------------------------------
// ADMIN: PATCH /admin/soft/orders/:id/status
// ---------------------------------------------------------
app.patch("/admin/soft/orders/:id/status", adminAuth, async (req, res) => {
  try {
    const validStatuses = [
      "received", "reviewing", "quoted", "approved",
      "development", "testing", "ready", "completed", "cancelled"
    ];

    const status = String(req.body.status || "").trim();
    const customerMessage = req.body.customer_message
      ? String(req.body.customer_message).trim().slice(0, 2000)
      : null;

    if (!validStatuses.includes(status)) {
      return res.status(400).json({
        success: false,
        message: `Invalid status. Allowed: ${validStatuses.join(", ")}`
      });
    }

    const [result] = await dbPromise.query(
      `UPDATE soft_orders
       SET status=?, customer_message=COALESCE(?, customer_message), updated_at=NOW()
       WHERE id=?`,
      [status, customerMessage, req.params.id]
    );

    if (!result.affectedRows) {
      return res.status(404).json({ success: false, message: "Project not found." });
    }

    res.json({ success: true, message: "Project status updated.", status });
  } catch (err) {
    console.error("[ADMIN SOFT ORDER STATUS]", err.message);
    res.status(500).json({ success: false, message: "Could not update project status." });
  }
});

// ---------------------------------------------------------
// ADMIN: GET /admin/soft/contact-messages
// ---------------------------------------------------------
app.get("/admin/soft/contact-messages", adminAuth, async (req, res) => {
  try {
    const [messages] = await dbPromise.query(
      `SELECT id, name, email, message, reply, replied_at, created_at
       FROM soft_contact_messages
       ORDER BY created_at DESC
       LIMIT 100`
    );
    res.json({ success: true, messages });
  } catch (err) {
    console.error("[ADMIN SOFT CONTACT]", err.message);
    res.status(500).json({ success: false, message: "Could not load messages." });
  }
});

// ---------------------------------------------------------
// ADMIN: POST /admin/soft/contact-messages/:id/reply
// ---------------------------------------------------------
app.post("/admin/soft/contact-messages/:id/reply", adminAuth, async (req, res) => {
  try {
    const reply = String(req.body.reply || "").trim();
    if (!reply) return res.status(400).json({ success: false, message: "Reply is required." });

    const [result] = await dbPromise.query(
      `UPDATE soft_contact_messages
       SET reply=?, replied_at=NOW()
       WHERE id=?`,
      [reply.slice(0, 5000), req.params.id]
    );

    if (!result.affectedRows) {
      return res.status(404).json({ success: false, message: "Message not found." });
    }

    res.json({ success: true, message: "Reply saved." });
  } catch (err) {
    console.error("[ADMIN SOFT CONTACT REPLY]", err.message);
    res.status(500).json({ success: false, message: "Could not save reply." });
  }
});


// =========================
// MOUNT ROUTER & ERROR HANDLER
// =========================
app.use(router);

app.use((err, req, res, next) => {
  console.error("[UNHANDLED ERROR]", err.message);
  res
    .status(err.status || 500)
    .json({ success: false, message: "Something went wrong. Please try again." });
});

// =========================
// START SERVER
// =========================
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT} 🚀`);
});
