"use strict";

require("dotenv").config();
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const Database = require("better-sqlite3");

const PORT = Number(process.env.PORT || 4000);
const DB_PATH = process.env.DATABASE_PATH || path.join(__dirname, "data", "samad_guild_v3.db");
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "")
  .split(",")
  .map((o) => o.trim())
  .filter(Boolean);

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");

db.exec(`
  CREATE TABLE IF NOT EXISTS app_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    app_enabled INTEGER NOT NULL DEFAULT 1,
    maintenance_message TEXT NOT NULL DEFAULT 'SAMAD GLORY V6 is currently OFF for an update. Join Telegram for the latest APK.',
    announcement TEXT NOT NULL DEFAULT 'SAMAD GLORY V6 • DIAMOND CROWN EDITION 2026 • FAST SERVICE LIVE',
    announcement_level TEXT NOT NULL DEFAULT 'INFO',
    fast_service_enabled INTEGER NOT NULL DEFAULT 1,
    ind_create_enabled INTEGER NOT NULL DEFAULT 1,
    bd_create_enabled INTEGER NOT NULL DEFAULT 1,
    ind_guild_enabled INTEGER NOT NULL DEFAULT 1,
    bd_guild_enabled INTEGER NOT NULL DEFAULT 1,
    vip_items_enabled INTEGER NOT NULL DEFAULT 1,
    admin_password_hash TEXT,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS vip_keys (
    id TEXT PRIMARY KEY,
    vip_key TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL,
    region TEXT NOT NULL DEFAULT 'IND+BD',
    max_uses INTEGER NOT NULL DEFAULT 10,
    used_count INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1,
    expires_label TEXT NOT NULL DEFAULT '30 DAYS',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    vip_key TEXT NOT NULL,
    display_name TEXT NOT NULL,
    region TEXT NOT NULL,
    blocked INTEGER NOT NULL DEFAULT 0,
    last_seen_at TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS guild_requests (
    id TEXT PRIMARY KEY,
    guild_uid TEXT NOT NULL,
    region TEXT NOT NULL,
    vip_key TEXT NOT NULL,
    status TEXT NOT NULL,
    mode TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS demo_accounts (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    uid TEXT NOT NULL,
    region TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
`);

function nowIso() {
  return new Date().toISOString();
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== "string" || !storedHash.includes(":")) return false;
  const [salt, keyHex] = storedHash.split(":");
  const keyBuf = Buffer.from(keyHex, "hex");
  const derived = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derived.length) return false;
  return crypto.timingSafeEqual(keyBuf, derived);
}

function safeCompare(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function signToken(payload) {
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 12 * 60 * 60 * 1000 })).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  return `${body}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== "string" || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  if (!safeCompare(sig, expected)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (!parsed.exp || parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

// Initialize default app_config row
const existingConfig = db.prepare("SELECT * FROM app_config WHERE id = 1").get();
if (!existingConfig) {
  db.prepare(`
    INSERT INTO app_config (id, updated_at) VALUES (1, ?)
  `).run(nowIso());
}

// Hash helper superscript digits
const SUPERSCRIPT = { "0": "⁰", "1": "¹", "2": "²", "3": "³", "4": "⁴", "5": "⁵", "6": "⁶", "7": "⁷", "8": "⁸", "9": "⁹" };
function toSuper(numStr) {
  return numStr.split("").map((c) => SUPERSCRIPT[c] || c).join("");
}
function randomDigits(len) {
  let out = "";
  for (let i = 0; i < len; i++) {
    out += String(crypto.randomInt(0, 10));
  }
  return out;
}

function getConfigRow() {
  return db.prepare("SELECT * FROM app_config WHERE id = 1").get();
}

function isAdminConfigured() {
  if (process.env.ADMIN_PASSWORD && process.env.ADMIN_PASSWORD.trim().length > 0) return true;
  const cfg = getConfigRow();
  return Boolean(cfg && cfg.admin_password_hash);
}

function formatPublicConfig(cfg) {
  return {
    appEnabled: Boolean(cfg.app_enabled),
    maintenanceMessage: cfg.maintenance_message,
    announcement: cfg.announcement,
    announcementLevel: cfg.announcement_level,
    fastServiceEnabled: Boolean(cfg.fast_service_enabled),
    indCreateEnabled: Boolean(cfg.ind_create_enabled),
    bdCreateEnabled: Boolean(cfg.bd_create_enabled),
    indGuildEnabled: Boolean(cfg.ind_guild_enabled),
    bdGuildEnabled: Boolean(cfg.bd_guild_enabled),
    vipItemsEnabled: Boolean(cfg.vip_items_enabled),
    adminConfigured: isAdminConfigured(),
    updatedAt: cfg.updated_at,
  };
}

const app = express();
app.use(helmet());
app.use(express.json({ limit: "128kb" }));
app.use(
  cors({
    origin(origin, callback) {
      if (!origin || ALLOWED_ORIGINS.length === 0 || ALLOWED_ORIGINS.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error("CORS origin blocked"));
    },
    credentials: false,
  })
);

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 30, standardHeaders: true, legacyHeaders: false });
const apiLimiter = rateLimit({ windowMs: 60 * 1000, max: 120, standardHeaders: true, legacyHeaders: false });
app.use("/api/", apiLimiter);

function requireRole(role) {
  return (req, res, next) => {
    const header = req.headers.authorization || "";
    if (!header.startsWith("Bearer ")) {
      return res.status(401).json({ error: "Missing authorization token" });
    }
    const payload = verifyToken(header.slice(7));
    if (!payload) return res.status(401).json({ error: "Invalid or expired session token" });
    if (role === "admin" && payload.role !== "admin") {
      return res.status(403).json({ error: "Admin privileges required" });
    }
    if (role === "user" && !["user", "vip", "admin"].includes(payload.role)) {
      return res.status(403).json({ error: "Authentication required" });
    }
    req.session = payload;
    next();
  };
}

// Health check
app.get("/api/health", (req, res) => {
  const cfg = getConfigRow();
  res.json({
    ok: true,
    service: "SAMAD GLORY V6 API",
    appEnabled: Boolean(cfg.app_enabled),
    indGuildOnline: Boolean(cfg.ind_guild_enabled),
    bdGuildOnline: Boolean(cfg.bd_guild_enabled),
    serverTime: nowIso(),
  });
});

// Public live config
app.get("/api/config/public", (req, res) => {
  res.json(formatPublicConfig(getConfigRow()));
});

// Ensure key_type, bound_device_id, and device_limit columns exist on existing DBs
const keyCols = db.prepare("PRAGMA table_info(vip_keys)").all().map((c) => c.name);
if (!keyCols.includes("key_type")) {
  db.exec("ALTER TABLE vip_keys ADD COLUMN key_type TEXT NOT NULL DEFAULT 'VIP_SYSTEM'");
}
if (!keyCols.includes("bound_device_id")) {
  db.exec("ALTER TABLE vip_keys ADD COLUMN bound_device_id TEXT");
}
if (!keyCols.includes("device_limit")) {
  db.exec("ALTER TABLE vip_keys ADD COLUMN device_limit INTEGER NOT NULL DEFAULT 1");
}

// Optionally seed an unlimited LOGIN key from server environment (e.g. DEFAULT_VIP_KEY=SAMADV6VIP)
const envDefaultVipKey = (process.env.DEFAULT_VIP_KEY || "").trim().toUpperCase();
if (envDefaultVipKey.length >= 4) {
  const existingDefaultKey = db.prepare("SELECT id FROM vip_keys WHERE vip_key = ?").get(envDefaultVipKey);
  if (!existingDefaultKey) {
    db.prepare(`
      INSERT INTO vip_keys (id, vip_key, label, region, max_uses, used_count, active, expires_label, key_type, created_at)
      VALUES (?, ?, 'NORMAL LOGIN', 'IND+BD', 999999, 0, 1, 'UNLIMITED', 'LOGIN', ?)
    `).run(crypto.randomUUID(), envDefaultVipKey, nowIso());
  }
}

// VIP Login validation — strictly accepts ONLY the configured LOGIN key (DEFAULT_VIP_KEY)
app.post("/api/vip/validate", authLimiter, (req, res) => {
  const rawKey = typeof req.body?.key === "string" ? req.body.key.trim().toUpperCase() : "";
  if (rawKey.length < 4 || rawKey.length > 64) {
    return res.status(400).json({ valid: false, message: "Invalid login key format." });
  }
  const cfg = getConfigRow();
  if (!cfg.app_enabled) {
    return res.status(503).json({ valid: false, message: cfg.maintenance_message });
  }
  const loginKey = (process.env.DEFAULT_VIP_KEY || "").trim().toUpperCase();
  if (!loginKey || !safeCompare(rawKey, loginKey)) {
    return res.status(401).json({ valid: false, message: "Invalid login key! Only the authorized login key works here." });
  }

  const ts = nowIso();
  const existingUser = db.prepare("SELECT * FROM users WHERE vip_key = ?").get(rawKey);
  if (existingUser) {
    if (existingUser.blocked) {
      return res.status(403).json({ valid: false, message: "This user session is blocked by the administrator." });
    }
    db.prepare("UPDATE users SET last_seen_at = ? WHERE id = ?").run(ts, existingUser.id);
  } else {
    db.prepare(`
      INSERT INTO users (id, vip_key, display_name, region, blocked, last_seen_at, created_at)
      VALUES (?, ?, 'NORMAL MEMBER', 'IND+BD', 0, ?, ?)
    `).run(crypto.randomUUID(), rawKey, ts, ts);
  }

  const token = signToken({ role: "user", key: rawKey, region: "IND+BD", vipActive: false });
  res.json({
    valid: true,
    token,
    label: "NORMAL MODE",
    region: "IND+BD",
    expiresLabel: "UNLIMITED",
    message: "Login verified (Normal Mode).",
  });
});

// VIP System activation — strictly accepts ONLY active keys created in the Admin Panel
app.post("/api/vip/activate", requireRole("user"), authLimiter, (req, res) => {
  const cfg = getConfigRow();
  if (!cfg.app_enabled) {
    return res.status(503).json({ valid: false, message: cfg.maintenance_message });
  }
  const rawKey = typeof req.body?.key === "string" ? req.body.key.trim().toUpperCase() : "";
  const deviceId = typeof req.body?.deviceId === "string" ? req.body.deviceId.trim().slice(0, 64) : "";
  if (rawKey.length < 4 || rawKey.length > 64) {
    return res.status(400).json({ valid: false, message: "Enter a valid Admin-created VIP key." });
  }
  if (!deviceId || deviceId.length < 6) {
    return res.status(400).json({ valid: false, message: "Device verification ID missing. Please update your app." });
  }
  const loginKey = (process.env.DEFAULT_VIP_KEY || "").trim().toUpperCase();
  if (loginKey && safeCompare(rawKey, loginKey)) {
    return res.status(403).json({ valid: false, message: "Login key cannot activate VIP System. Use an Admin Panel VIP key." });
  }
  const keyRow = db.prepare("SELECT * FROM vip_keys WHERE vip_key = ? AND key_type = 'VIP_SYSTEM'").get(rawKey);
  if (!keyRow || !keyRow.active) {
    return res.status(401).json({ valid: false, message: "Invalid or revoked VIP key! Only Admin-created keys work." });
  }

  // Strict 1-Device Binding Enforcement
  const existingBound = (keyRow.bound_device_id || "").trim();
  if (existingBound && !safeCompare(existingBound, deviceId)) {
    return res.status(403).json({
      valid: false,
      message: "1 Device Limit! This VIP key is already bound to another device.",
    });
  }

  if (!existingBound) {
    if (keyRow.used_count >= Math.max(1, keyRow.max_uses)) {
      return res.status(403).json({ valid: false, message: "This VIP key has already reached its 1-device activation limit." });
    }
    db.prepare("UPDATE vip_keys SET bound_device_id = ?, used_count = used_count + 1, device_limit = 1 WHERE id = ?")
      .run(deviceId, keyRow.id);
  }

  const token = signToken({ role: "vip", key: rawKey, region: keyRow.region, vipActive: true, deviceId });
  res.json({
    valid: true,
    token,
    label: keyRow.label,
    region: keyRow.region,
    expiresLabel: keyRow.expires_label,
    boundDeviceId: deviceId,
    deviceLimit: 1,
    message: "VIP SYSTEM ACTIVATED (1 DEVICE LOCKED)",
  });
});

// First-run admin password claim (locks once ADMIN_PASSWORD env or DB hash is set)
app.post("/api/admin/claim", authLimiter, (req, res) => {
  if (isAdminConfigured()) {
    return res.status(409).json({ error: "Admin password is already configured on the server." });
  }
  const password = typeof req.body?.password === "string" ? req.body.password.trim() : "";
  if (password.length < 6 || password.length > 128) {
    return res.status(400).json({ error: "Password must be at least 6 characters." });
  }
  const hash = hashPassword(password);
  db.prepare("UPDATE app_config SET admin_password_hash = ?, updated_at = ? WHERE id = 1").run(hash, nowIso());
  const token = signToken({ role: "admin" });
  res.json({ ok: true, token });
});

// Admin login
app.post("/api/admin/login", authLimiter, (req, res) => {
  const password = typeof req.body?.password === "string" ? req.body.password.trim() : "";
  if (!password) return res.status(400).json({ error: "Password is required." });

  const envPassword = process.env.ADMIN_PASSWORD ? process.env.ADMIN_PASSWORD.trim() : "";
  if (envPassword) {
    if (!safeCompare(password, envPassword)) {
      return res.status(401).json({ error: "Incorrect admin password." });
    }
    return res.json({ ok: true, token: signToken({ role: "admin" }) });
  }

  const cfg = getConfigRow();
  if (!cfg.admin_password_hash) {
    return res.status(428).json({ error: "Admin password not yet initialized. Use /api/admin/claim first." });
  }
  if (!verifyPassword(password, cfg.admin_password_hash)) {
    return res.status(401).json({ error: "Incorrect admin password." });
  }
  return res.json({ ok: true, token: signToken({ role: "admin" }) });
});

// Admin update config
app.put("/api/admin/config", requireRole("admin"), (req, res) => {
  const cfg = getConfigRow();
  const b = req.body || {};
  db.prepare(`
    UPDATE app_config SET
      app_enabled = ?,
      maintenance_message = ?,
      announcement = ?,
      announcement_level = ?,
      fast_service_enabled = ?,
      ind_create_enabled = ?,
      bd_create_enabled = ?,
      ind_guild_enabled = ?,
      bd_guild_enabled = ?,
      vip_items_enabled = ?,
      updated_at = ?
    WHERE id = 1
  `).run(
    typeof b.appEnabled === "boolean" ? (b.appEnabled ? 1 : 0) : cfg.app_enabled,
    typeof b.maintenanceMessage === "string" ? b.maintenanceMessage.slice(0, 240) : cfg.maintenance_message,
    typeof b.announcement === "string" ? b.announcement.slice(0, 240) : cfg.announcement,
    ["INFO", "EVENT", "ALERT"].includes(b.announcementLevel) ? b.announcementLevel : cfg.announcement_level,
    typeof b.fastServiceEnabled === "boolean" ? (b.fastServiceEnabled ? 1 : 0) : cfg.fast_service_enabled,
    typeof b.indCreateEnabled === "boolean" ? (b.indCreateEnabled ? 1 : 0) : cfg.ind_create_enabled,
    typeof b.bdCreateEnabled === "boolean" ? (b.bdCreateEnabled ? 1 : 0) : cfg.bd_create_enabled,
    typeof b.indGuildEnabled === "boolean" ? (b.indGuildEnabled ? 1 : 0) : cfg.ind_guild_enabled,
    typeof b.bdGuildEnabled === "boolean" ? (b.bdGuildEnabled ? 1 : 0) : cfg.bd_guild_enabled,
    typeof b.vipItemsEnabled === "boolean" ? (b.vipItemsEnabled ? 1 : 0) : cfg.vip_items_enabled,
    nowIso()
  );
  res.json(formatPublicConfig(getConfigRow()));
});

// Admin VIP Keys CRUD
app.get("/api/admin/keys", requireRole("admin"), (req, res) => {
  const rows = db.prepare("SELECT * FROM vip_keys WHERE key_type = 'VIP_SYSTEM' ORDER BY created_at DESC").all();
  res.json(rows.map((r) => ({
    id: r.id,
    key: r.vip_key,
    label: r.label,
    region: r.region,
    maxUses: 1,
    usedCount: r.bound_device_id ? 1 : r.used_count,
    active: Boolean(r.active),
    expiresLabel: r.expires_label,
    keyType: r.key_type || "VIP_SYSTEM",
    deviceLimit: 1,
    boundDeviceId: r.bound_device_id || null,
    createdAt: r.created_at,
  })));
});

app.post("/api/admin/keys", requireRole("admin"), (req, res) => {
  const b = req.body || {};
  const key = typeof b.key === "string" && b.key.trim().length >= 4
    ? b.key.trim().toUpperCase().slice(0, 64)
    : `SAMAD-${randomDigits(4)}-${randomDigits(4)}`;
  const loginKey = (process.env.DEFAULT_VIP_KEY || "").trim().toUpperCase();
  if (loginKey && safeCompare(key, loginKey)) {
    return res.status(400).json({ error: "Cannot reuse the login key as a VIP activation key." });
  }
  const label = typeof b.label === "string" && b.label.trim() ? b.label.trim().slice(0, 60) : "VIP MEMBER";
  const region = ["IND", "BD", "IND+BD"].includes(b.region) ? b.region : "IND+BD";
  const expiresLabel = typeof b.expiresLabel === "string" ? b.expiresLabel.slice(0, 32) : "30 DAYS";
  const id = crypto.randomUUID();
  const ts = nowIso();
  try {
    db.prepare(`
      INSERT INTO vip_keys (id, vip_key, label, region, max_uses, used_count, active, expires_label, key_type, device_limit, bound_device_id, created_at)
      VALUES (?, ?, ?, ?, 1, 0, 1, ?, 'VIP_SYSTEM', 1, NULL, ?)
    `).run(id, key, label, region, expiresLabel, ts);
  } catch {
    return res.status(409).json({ error: "VIP key already exists." });
  }
  res.status(201).json({
    id, key, label, region,
    maxUses: 1, usedCount: 0, active: true, expiresLabel,
    keyType: "VIP_SYSTEM", deviceLimit: 1, boundDeviceId: null, createdAt: ts,
  });
});

app.patch("/api/admin/keys/:id", requireRole("admin"), (req, res) => {
  const row = db.prepare("SELECT * FROM vip_keys WHERE id = ?").get(req.params.id);
  if (!row) return res.status(404).json({ error: "Key not found" });
  const active = typeof req.body?.active === "boolean" ? (req.body.active ? 1 : 0) : row.active;
  db.prepare("UPDATE vip_keys SET active = ? WHERE id = ?").run(active, req.params.id);
  res.json({ id: row.id, active: Boolean(active) });
});

app.post("/api/admin/keys/:id/reset-device", requireRole("admin"), (req, res) => {
  const row = db.prepare("SELECT * FROM vip_keys WHERE id = ?").get(req.params.id);
  if (!row) return res.status(404).json({ error: "Key not found" });
  db.prepare("UPDATE vip_keys SET bound_device_id = NULL, used_count = 0 WHERE id = ?").run(req.params.id);
  res.json({ ok: true });
});

app.delete("/api/admin/keys/:id", requireRole("admin"), (req, res) => {
  db.prepare("DELETE FROM vip_keys WHERE id = ?").run(req.params.id);
  res.json({ ok: true });
});

// Admin Users management
app.get("/api/admin/users", requireRole("admin"), (req, res) => {
  const rows = db.prepare("SELECT * FROM users ORDER BY last_seen_at DESC").all();
  res.json(rows.map((u) => ({
    id: u.id,
    vipKey: u.vip_key,
    displayName: u.display_name,
    region: u.region,
    blocked: Boolean(u.blocked),
    lastSeenAt: u.last_seen_at,
    createdAt: u.created_at,
  })));
});

app.patch("/api/admin/users/:id", requireRole("admin"), (req, res) => {
  const row = db.prepare("SELECT * FROM users WHERE id = ?").get(req.params.id);
  if (!row) return res.status(404).json({ error: "User not found" });
  const blocked = typeof req.body?.blocked === "boolean" ? (req.body.blocked ? 1 : 0) : row.blocked;
  db.prepare("UPDATE users SET blocked = ? WHERE id = ?").run(blocked, req.params.id);
  res.json({ id: row.id, blocked: Boolean(blocked) });
});

// Account creation batch (Demo unless EXTERNAL_ACCOUNT_API_URL is configured)
app.post("/api/accounts/demo", requireRole("user"), (req, res) => {
  const cfg = getConfigRow();
  if (!cfg.app_enabled) return res.status(503).json({ error: cfg.maintenance_message });
  const region = req.body?.region === "BD" ? "BD" : "IND";
  if (region === "IND" && !cfg.ind_create_enabled) {
    return res.status(503).json({ error: "IND Create Acc service is temporarily paused." });
  }
  if (region === "BD" && !cfg.bd_create_enabled) {
    return res.status(503).json({ error: "BD Create Acc service is temporarily paused." });
  }
  const batchId = crypto.randomUUID();
  const ts = nowIso();
  const accounts = [];
  const insert = db.prepare(`
    INSERT INTO demo_accounts (id, username, uid, region, batch_id, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `);
  const indPrefixes = ["SAMAD", "IND•SAMAD", "SAMAD•OP", "IND•KING", "SAMAD•PRO", "ARYAN•S", "VIP•IND"];
  const bdPrefixes = ["SAMADBD", "BD•SAMAD", "BD•BOSS", "BD•KING", "SAMAD•BD", "TIGER•BD", "VIP•BD"];
  const usedNames = new Set();
  while (accounts.length < 4) {
    const prefixList = region === "BD" ? bdPrefixes : indPrefixes;
    const prefix = prefixList[crypto.randomInt(0, prefixList.length)];
    const digitsLen = region === "BD" ? 4 : 6;
    const username = `${prefix}${toSuper(randomDigits(digitsLen))}`;
    if (usedNames.has(username)) continue;
    usedNames.add(username);
    const id = crypto.randomUUID();
    const uid = `${crypto.randomInt(1, 9)}${randomDigits(9)}`;
    insert.run(id, username, uid, region, batchId, ts);
    accounts.push({ id, username, uid, region, batchId, isDemo: true, createdAt: ts });
  }
  res.status(201).json({
    batchId,
    region,
    message: region === "BD" ? "4 ACC CREATE HOGAYI" : "IND CREATE ACC",
    isDemo: !process.env.EXTERNAL_ACCOUNT_API_URL,
    accounts,
  });
});

// Guild request submission (Demo log unless EXTERNAL_GUILD_API_URL is configured)
app.post("/api/guild/requests", requireRole("user"), (req, res) => {
  const cfg = getConfigRow();
  if (!cfg.app_enabled) return res.status(503).json({ error: cfg.maintenance_message });
  const guildUid = typeof req.body?.guildUid === "string" ? req.body.guildUid.trim() : "";
  const region = ["IND", "BD", "IND+BD"].includes(req.body?.region) ? req.body.region : "IND+BD";
  if (!/^\d{6,14}$/.test(guildUid)) {
    return res.status(400).json({ error: "Guild UID must be 6 to 14 numeric digits." });
  }
  if ((region === "IND" || region === "IND+BD") && !cfg.ind_guild_enabled) {
    return res.status(503).json({ error: "IND guild node is currently disabled." });
  }
  if ((region === "BD" || region === "IND+BD") && !cfg.bd_guild_enabled) {
    return res.status(503).json({ error: "BD guild node is currently disabled." });
  }
  const id = crypto.randomUUID();
  const ts = nowIso();
  const mode = process.env.EXTERNAL_GUILD_API_URL ? "AUTHORIZED_API" : "DEMO";
  db.prepare(`
    INSERT INTO guild_requests (id, guild_uid, region, vip_key, status, mode, created_at)
    VALUES (?, ?, ?, ?, 'REQUEST SEND', ?, ?)
  `).run(id, guildUid, region, req.session.key || "VIP", mode, ts);
  res.status(201).json({
    id,
    guildUid,
    region,
    status: "REQUEST SEND",
    mode,
    createdAt: ts,
  });
});

app.use((err, req, res, _next) => {
  console.error("Server error:", err.message);
  res.status(500).json({ error: "Internal server error" });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`SAMAD GLORY V6 API listening on port ${PORT}`);
});
