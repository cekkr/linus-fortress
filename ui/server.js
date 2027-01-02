import crypto from "crypto";
import express from "express";
import path from "path";
import os from "os";
import { fileURLToPath } from "url";
import fs from "fs";
import fsPromises from "fs/promises";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { createAppRegistry } from "./app-manifests.js";
import { acceptTerminalStream, routeUpgrades } from "./terminal-stream.js";

let fetchFn;
let dispatcher;

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const loadModules = createAppRegistry(path.join(__dirname, "apps"));

function loadEnvFileSync(filePath, force = false) {
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) {
        continue;
      }
      const idx = trimmed.indexOf("=");
      if (idx <= 0) {
        continue;
      }
      const key = trimmed.slice(0, idx).trim();
      let value = trimmed.slice(idx + 1).trim();
      if (
        (value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'"))
      ) {
        value = value.slice(1, -1);
      }
      value = value.replace(/\\n/g, "\n");
      if (force || process.env[key] === undefined) {
        process.env[key] = value;
      }
    }
  } catch (err) {
    if (err && err.code !== "ENOENT") {
      console.warn(`Failed to load env file ${filePath}:`, err.message);
    }
  }
}

const envPath = process.env.FORTRESS_UI_ENV_FILE || path.join(__dirname, ".env.local");
loadEnvFileSync(envPath, false);
if (process.env.FORTRESS_UI_ENV_FILE === undefined) {
  const altEnv = path.join(process.cwd(), ".env.local");
  if (altEnv !== envPath) {
    loadEnvFileSync(altEnv, false);
  }
}

const HOST = process.env.FORTRESS_UI_HOST || "127.0.0.1";
const PORT = Number.parseInt(process.env.FORTRESS_UI_PORT || "8090", 10);
if (HOST === "127.0.0.1") {
  console.warn(
    "FORTRESS_UI_HOST resolved to 127.0.0.1. If you expected a different host, ensure .env.local is loaded or unset FORTRESS_UI_HOST."
  );
}
const API_URL = process.env.FORTRESS_API_URL || "https://127.0.0.1:8443";
const API_KEY = process.env.FORTRESS_UI_API_KEY || "";
const USER_TOKEN = process.env.FORTRESS_UI_USER_TOKEN || "";
const INSECURE_TLS = /^(1|true|yes)$/i.test(process.env.FORTRESS_UI_INSECURE_TLS || "");
const SESSION_TTL_SECONDS = Number.parseInt(process.env.FORTRESS_UI_SESSION_TTL || "43200", 10);
const SESSION_COOKIE = process.env.FORTRESS_UI_SESSION_COOKIE || "fortress_session";
const COOKIE_SECURE = /^(1|true|yes)$/i.test(process.env.FORTRESS_UI_COOKIE_SECURE || "");
const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
const defaultAdminDir = isRoot ? "/var/lib/fortress" : path.join(os.homedir(), ".fortress-ui");
const ADMIN_DB = process.env.FORTRESS_UI_ADMIN_DB || path.join(defaultAdminDir, "ui_admins.json");
const ADMIN_AUDIT_LOG =
  process.env.FORTRESS_UI_ADMIN_AUDIT_LOG || path.join(defaultAdminDir, "ui_admin_audit.log");
const ADMIN_SESSION_TTL_SECONDS = Number.parseInt(process.env.FORTRESS_UI_ADMIN_SESSION_TTL || "43200", 10);
const ADMIN_SESSION_COOKIE = process.env.FORTRESS_UI_ADMIN_SESSION_COOKIE || "fortress_admin_session";
const ADMIN_ENABLED = !/^(0|false|no)$/i.test(process.env.FORTRESS_UI_ADMIN_ENABLED || "1");
const ADMIN_LOCKOUT_THRESHOLD = Number.parseInt(process.env.FORTRESS_UI_LOCKOUT_THRESHOLD || "5", 10);
const ADMIN_LOCKOUT_MINUTES = Number.parseInt(process.env.FORTRESS_UI_LOCKOUT_MINUTES || "15", 10);
const PASSWORD_MIN_LENGTH = Number.parseInt(process.env.FORTRESS_UI_PASSWORD_MIN_LENGTH || "12", 10);
const TOTP_ISSUER = process.env.FORTRESS_UI_TOTP_ISSUER || "Fortress UI";
const TOTP_WINDOW = Number.parseInt(process.env.FORTRESS_UI_TOTP_WINDOW || "1", 10);
const TOTP_STEP_SECONDS = 30;
const TOTP_DIGITS = 6;
const RECOVERY_CODE_COUNT = 10;
const ADMIN_AUDIT_MAX_BYTES = 128 * 1024;
const ADMIN_AUDIT_MAX_EVENTS = 30;
const ADMIN_AUDIT_ACTIONS = new Set([
  "bootstrap", "login", "logout", "create_user", "update_user", "delete_user",
  "totp_enroll", "totp_verify", "totp_disable", "recovery_codes_rotate", "mfa_reset",
  "revoke_session", "revoke_other_sessions",
]);
const DEBUG_ENABLED = !/^(0|false|no)$/i.test(process.env.FORTRESS_DEBUG || "1");

const sessions = new Map();
const adminSessions = new Map();
let adminStoreWrites = Promise.resolve();
const apiIdentityCache = {
  checkedAt: 0,
  value: null,
};

async function ensureReadableStream() {
  if (globalThis.ReadableStream) {
    return;
  }
  try {
    const webStreams = await import("stream/web");
    if (webStreams.ReadableStream) {
      globalThis.ReadableStream = webStreams.ReadableStream;
      return;
    }
  } catch (err) {
    // Fall through to polyfill.
  }
  try {
    const polyfill = await import("web-streams-polyfill/ponyfill/es2018");
    if (polyfill.ReadableStream) {
      globalThis.ReadableStream = polyfill.ReadableStream;
      return;
    }
  } catch (err) {
    // Fall through to error.
  }
  console.error("ReadableStream is not available. Upgrade Node.js (>=18 recommended) or install stream/web support.");
  process.exit(1);
}

async function initHttpClient() {
  await ensureReadableStream();
  const undici = await import("undici");
  fetchFn = undici.fetch;
  if (INSECURE_TLS) {
    const agent = new undici.Agent({
      connect: {
        rejectUnauthorized: false,
      },
    });
    dispatcher = agent;
  }
}

async function detectApiIdentity() {
  const now = Date.now();
  if (apiIdentityCache.value && now - apiIdentityCache.checkedAt < 60_000) {
    return apiIdentityCache.value;
  }
  if (!fetchFn) {
    return null;
  }
  const options = {
    method: "GET",
    headers: { Accept: "application/json" },
  };
  if (dispatcher) {
    options.dispatcher = dispatcher;
  }
  try {
    const response = await fetchFn(new URL("/1.0", API_URL), options);
    const text = await response.text();
    let payload = null;
    if (text) {
      try {
        payload = JSON.parse(text);
      } catch (err) {
        payload = null;
      }
    }
    const metadata = payload && typeof payload === "object" ? payload.metadata : null;
    const extensions = metadata && Array.isArray(metadata.api_extensions) ? metadata.api_extensions : [];
    const serverName =
      metadata && typeof metadata === "object" && typeof metadata.server_name === "string"
        ? metadata.server_name.toLowerCase()
        : "";
    if (extensions.length > 20 || serverName.includes("lxd")) {
      const identity = {
        kind: "lxd",
        detail:
          "FORTRESS_API_URL appears to target an LXD daemon (detected /1.0 metadata), not Linus Fortress API.",
      };
      apiIdentityCache.value = identity;
      apiIdentityCache.checkedAt = now;
      return identity;
    }
  } catch (err) {
    // Ignore probe failures and keep the original request error.
  }
  apiIdentityCache.value = null;
  apiIdentityCache.checkedAt = now;
  return null;
}

const app = express();
app.disable("x-powered-by");
app.use("/api", (req, res, next) => {
  res.set("Cache-Control", "no-store");
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) {
    next();
    return;
  }
  const fetchSite = req.get("Sec-Fetch-Site");
  // Browsers without Fetch Metadata must send a header that requires CORS preflight.
  const denied = fetchSite !== undefined ? fetchSite !== "same-origin" :
    req.get("Origin") !== undefined && req.get("X-Fortress-UI-Request") !== "1";
  if (denied) {
    res.status(403).json({ error: "UI API changes require a same-origin request." });
    return;
  }
  next();
});
app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use("/vendor/xterm/lib", express.static(path.join(__dirname, "node_modules", "xterm", "lib")));
app.use("/vendor/xterm/css", express.static(path.join(__dirname, "node_modules", "xterm", "css")));
app.use("/api", async (req, res, next) => {
  if (req.path.toLowerCase().startsWith("/admin/")) {
    next();
    return;
  }
  if (!ADMIN_ENABLED) {
    next();
    return;
  }
  if (req.path.toLowerCase() === "/health") {
    next();
    return;
  }
  try {
    const authorized = await ensureAdminAuthorized(req, res);
    if (!authorized) {
      return;
    }
    next();
  } catch (err) {
    res.status(500).json({ error: "Admin guard failed" });
  }
});

function buildHeaders() {
  const headers = {
    Accept: "application/json",
  };
  return headers;
}

function parseTypedToken(raw) {
  if (!raw || typeof raw !== "string") {
    return { type: null, token: "" };
  }
  const value = raw.trim();
  if (!value || !value.includes(":")) {
    return { type: null, token: value };
  }
  const [prefix, ...rest] = value.split(":");
  const token = rest.join(":").trim();
  const normalized = prefix.trim().toLowerCase();
  if (!token) {
    return { type: null, token: value };
  }
  if (["api-key", "api_key", "master", "master-key", "master_key", "api"].includes(normalized)) {
    return { type: "api-key", token };
  }
  if (["user-token", "user_token", "user", "delegated", "token"].includes(normalized)) {
    return { type: "user-token", token };
  }
  return { type: null, token: value };
}

function authHeaders(tokenOverride) {
  const headers = buildHeaders();
  if (tokenOverride) {
    const parsed = parseTypedToken(tokenOverride);
    if (parsed.type === "api-key") {
      headers["X-API-Key"] = parsed.token;
    } else {
      headers["X-User-Token"] = parsed.token || tokenOverride;
    }
  } else if (API_KEY) {
    headers["X-API-Key"] = API_KEY;
  } else if (USER_TOKEN) {
    headers["X-User-Token"] = USER_TOKEN;
  }
  return headers;
}

function parseCookies(cookieHeader) {
  const cookies = Object.create(null);
  if (!cookieHeader) {
    return cookies;
  }
  const pairs = cookieHeader.split(";");
  for (const pair of pairs) {
    const [rawKey, ...rest] = pair.split("=");
    const key = rawKey ? rawKey.trim() : "";
    if (!key) {
      continue;
    }
    try {
      cookies[key] = decodeURIComponent(rest.join("=").trim());
    } catch {
      // Ignore malformed cookie values from other applications on the same origin.
    }
  }
  return cookies;
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(text) {
  if (!text) {
    return Buffer.alloc(0);
  }
  const cleaned = text.toUpperCase().replace(/=+$/g, "").replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of cleaned) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index === -1) {
      continue;
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function generateTotpSecret() {
  return base32Encode(crypto.randomBytes(20));
}

function totpForCounter(secret, counter) {
  const key = base32Decode(secret);
  const buffer = Buffer.alloc(8);
  const high = Math.floor(counter / 0x100000000);
  const low = counter >>> 0;
  buffer.writeUInt32BE(high, 0);
  buffer.writeUInt32BE(low, 4);
  const hmac = crypto.createHmac("sha1", key).update(buffer).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = (hmac.readUInt32BE(offset) & 0x7fffffff) % 10 ** TOTP_DIGITS;
  return code.toString().padStart(TOTP_DIGITS, "0");
}

function verifyTotp(code, secret, lastStep) {
  if (!secret) {
    return { ok: false, error: "TOTP not initialized." };
  }
  const trimmed = (code || "").replace(/\s+/g, "");
  if (!trimmed) {
    return { ok: false, error: "TOTP required." };
  }
  if (!/^\d{6}$/.test(trimmed)) {
    return { ok: false, error: "Invalid TOTP code." };
  }
  const window = Number.isFinite(TOTP_WINDOW) ? TOTP_WINDOW : 1;
  const now = Date.now();
  const counter = Math.floor(now / 1000 / TOTP_STEP_SECONDS);
  for (let offset = -window; offset <= window; offset += 1) {
    const step = counter + offset;
    if (step < 0) {
      continue;
    }
    const candidate = totpForCounter(secret, step);
    if (candidate === trimmed) {
      if (Number.isFinite(lastStep) && step <= lastStep) {
        return { ok: false, error: "TOTP code already used." };
      }
      return { ok: true, step };
    }
  }
  return { ok: false, error: "Invalid TOTP code." };
}

function buildOtpAuthUrl(username, secret) {
  const label = encodeURIComponent(`${TOTP_ISSUER}:${username}`);
  const issuer = encodeURIComponent(TOTP_ISSUER);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${issuer}&digits=${TOTP_DIGITS}&period=${TOTP_STEP_SECONDS}`;
}

function recoveryCodeHash(code) {
  const normalized = code.toUpperCase().replaceAll("-", "");
  if (!/^[0-9A-F]{24}$/.test(normalized)) {
    return null;
  }
  return crypto.createHash("sha256").update(normalized).digest("hex");
}

function issueRecoveryCodes(record) {
  const codes = Array.from({ length: RECOVERY_CODE_COUNT }, () =>
    crypto.randomBytes(12).toString("hex").toUpperCase().match(/.{6}/g).join("-")
  );
  record.recovery_code_hashes = codes.map(recoveryCodeHash);
  return codes;
}

function recoveryCodeIndex(record, code) {
  const digest = recoveryCodeHash(code);
  return digest ? record.recovery_code_hashes?.indexOf(digest) ?? -1 : -1;
}

function clearAdminMfa(record) {
  record.totp_enabled = false;
  record.totp_secret = null;
  record.totp_pending = null;
  record.totp_last_step = null;
  delete record.recovery_code_hashes;
}

function createSession(req, token, credential) {
  const { adminSession } = req;
  clearSession(req);
  if (adminSession?.tokenSessionId) {
    sessions.delete(adminSession.tokenSessionId);
  }
  const id = crypto.randomBytes(24).toString("hex");
  const ttl = Number.isFinite(SESSION_TTL_SECONDS) && SESSION_TTL_SECONDS > 0 ? SESSION_TTL_SECONDS : 0;
  const expiresAt = ttl ? Date.now() + ttl * 1000 : null;
  sessions.set(id, { token, expiresAt, credential, adminSession });
  if (adminSession) {
    adminSession.tokenSessionId = id;
  }
  return id;
}

function sessionExpired(session) {
  return session.expiresAt !== null && session.expiresAt <= Date.now();
}

function getSession(req) {
  const cookies = parseCookies(req.headers.cookie);
  const sessionId = cookies[SESSION_COOKIE];
  if (!sessionId) {
    return null;
  }
  const session = sessions.get(sessionId);
  if (!session) {
    return null;
  }
  if (sessionExpired(session)) {
    sessions.delete(sessionId);
    return null;
  }
  return session.adminSession === req.adminSession ? session : null;
}

function getSessionToken(req) {
  return getSession(req)?.token || "";
}

function clearSession(req) {
  if (getSession(req)) {
    sessions.delete(parseCookies(req.headers.cookie)[SESSION_COOKIE]);
  }
}

function setSessionCookie(res, sessionId) {
  const ttl = Number.isFinite(SESSION_TTL_SECONDS) && SESSION_TTL_SECONDS > 0 ? SESSION_TTL_SECONDS : 0;
  let cookie = `${SESSION_COOKIE}=${sessionId}; Path=/; HttpOnly; SameSite=Lax`;
  if (ttl) {
    cookie += `; Max-Age=${ttl}`;
  }
  if (COOKIE_SECURE) {
    cookie += "; Secure";
  }
  res.append("Set-Cookie", cookie);
}

function clearSessionCookie(res) {
  let cookie = `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
  if (COOKIE_SECURE) {
    cookie += "; Secure";
  }
  res.append("Set-Cookie", cookie);
}

async function loadAdminStore() {
  try {
    const raw = await fsPromises.readFile(ADMIN_DB, "utf8");
    const parsed = JSON.parse(raw);
    if (!parsed?.users || typeof parsed.users !== "object" || Array.isArray(parsed.users) ||
        Object.entries(parsed.users).some(([username, record]) => record?.username !== username)) {
      throw new Error("Invalid admin store.");
    }
    return parsed;
  } catch (err) {
    if (err.code === "ENOENT") {
      try {
        const empty = { users: {} };
        await saveAdminStore(empty, { initialize: true });
        return empty;
      } catch (writeErr) {
        if (writeErr.code === "EEXIST") {
          return loadAdminStore();
        }
        console.warn("Failed to initialize admin DB:", writeErr.code || "unknown");
        return { users: {}, _error: `Unable to initialize admin store at ${ADMIN_DB}.` };
      }
    }
    console.warn("Failed to read admin DB:", err.code || "invalid data");
    return { users: {}, _error: `Unable to read admin store at ${ADMIN_DB}.` };
  }
}

async function saveAdminStore(store, { initialize = false } = {}) {
  const dir = path.dirname(ADMIN_DB);
  await fsPromises.mkdir(dir, { recursive: true, mode: 0o700 });
  const staging = await fsPromises.mkdtemp(path.join(dir, ".ui-admin-"));
  const file = path.join(staging, "store");
  try {
    const handle = await fsPromises.open(file, "wx", 0o600);
    try {
      await handle.writeFile(JSON.stringify(store, null, 2));
      await handle.sync();
    } finally {
      await handle.close();
    }
    if (initialize) {
      await fsPromises.link(file, ADMIN_DB);
    } else {
      await fsPromises.rename(file, ADMIN_DB);
    }
  } finally {
    await fsPromises.rm(staging, { recursive: true, force: true });
  }
}

async function logAdminEvent(event) {
  const entry = { ...event, timestamp: new Date().toISOString() };
  const dir = path.dirname(ADMIN_AUDIT_LOG);
  try {
    await fsPromises.mkdir(dir, { recursive: true, mode: 0o700 });
    await fsPromises.appendFile(ADMIN_AUDIT_LOG, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
  } catch (err) {
    console.warn("Failed to append admin audit event:", err.code || "unknown", JSON.stringify(entry));
  }
}

function buildAdminAuditContext(req) {
  return {
    ip: req.ip,
    user_agent: auditText(req.headers["user-agent"], 300),
  };
}

function auditText(value, limit) {
  return typeof value === "string" ? value.slice(0, limit) || null : null;
}

async function readAdminAudit(users) {
  let file;
  try {
    file = await fsPromises.open(ADMIN_AUDIT_LOG, "r");
  } catch (err) {
    if (err.code === "ENOENT") return [];
    throw err;
  }
  try {
    const { size } = await file.stat();
    if (!size) return [];
    const start = Math.max(0, size - ADMIN_AUDIT_MAX_BYTES);
    const buffer = Buffer.alloc(size - start);
    const { bytesRead } = await file.read(buffer, 0, buffer.length, start);
    const lines = buffer.subarray(0, bytesRead).toString("utf8").split("\n");
    // The byte window can start mid-record or end during a concurrent append.
    lines.pop();
    if (start) lines.shift();
    const events = [];
    for (const line of lines.reverse()) {
      let event;
      try {
        event = JSON.parse(line);
      } catch {
        continue;
      }
      if (!ADMIN_AUDIT_ACTIONS.has(event?.action) || !["success", "error"].includes(event.status) ||
          typeof event.timestamp !== "string" || !Number.isFinite(Date.parse(event.timestamp))) {
        continue;
      }
      const username = auditText(event.username, 128);
      const unknownLogin = event.action === "login" && event.status === "error" &&
        (typeof event.username !== "string" || !Object.hasOwn(users, event.username));
      events.push({
        action: event.action,
        status: event.status,
        timestamp: new Date(event.timestamp).toISOString(),
        username: unknownLogin ? null : username,
        actor: auditText(event.actor, 128),
        ip: auditText(event.ip, 64),
        user_agent: auditText(event.user_agent, 300),
        revoked: Number.isSafeInteger(event.revoked) && event.revoked >= 0 ? event.revoked : null,
      });
      if (events.length === ADMIN_AUDIT_MAX_EVENTS) break;
    }
    return events;
  } finally {
    await file.close();
  }
}

function passwordPolicyErrors(password) {
  const errors = [];
  if (!password || password.length < PASSWORD_MIN_LENGTH) {
    errors.push(`min_length:${PASSWORD_MIN_LENGTH}`);
  }
  if (!/[a-z]/.test(password || "")) {
    errors.push("lowercase_required");
  }
  if (!/[A-Z]/.test(password || "")) {
    errors.push("uppercase_required");
  }
  if (!/[0-9]/.test(password || "")) {
    errors.push("digit_required");
  }
  return errors;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const iterations = 200000;
  const hash = crypto.pbkdf2Sync(password, salt, iterations, 32, "sha256");
  return {
    salt: salt.toString("hex"),
    hash: hash.toString("hex"),
    iterations,
    digest: "sha256",
  };
}

function verifyPassword(password, record) {
  if (!record || !record.hash || !record.salt) {
    return false;
  }
  const salt = Buffer.from(record.salt, "hex");
  const hash = crypto.pbkdf2Sync(password, salt, record.iterations || 200000, 32, record.digest || "sha256");
  const stored = Buffer.from(record.hash, "hex");
  if (stored.length !== hash.length) {
    return false;
  }
  return crypto.timingSafeEqual(stored, hash);
}

function createAdminSession(req, username) {
  pruneAdminSessions();
  const id = crypto.randomBytes(24).toString("hex");
  const ttl = Number.isFinite(ADMIN_SESSION_TTL_SECONDS) && ADMIN_SESSION_TTL_SECONDS > 0 ? ADMIN_SESSION_TTL_SECONDS : 0;
  const createdAt = Date.now();
  const expiresAt = ttl ? createdAt + ttl * 1000 : null;
  adminSessions.set(id, {
    reference: crypto.randomUUID(), username, createdAt, expiresAt, ...buildAdminAuditContext(req),
  });
  return id;
}

function getAdminSession(req, users) {
  const cookies = parseCookies(req.headers.cookie);
  const sessionId = cookies[ADMIN_SESSION_COOKIE];
  if (!sessionId) {
    return null;
  }
  const session = adminSessions.get(sessionId);
  if (!session) {
    return null;
  }
  if (sessionExpired(session) ||
      !Object.hasOwn(users, session.username) || users[session.username].enabled === false) {
    removeAdminSession(sessionId, session);
    return null;
  }
  return session;
}

function removeAdminSession(id, session) {
  adminSessions.delete(id);
  session.revoked = true;
  sessions.delete(session.tokenSessionId);
}

function pruneAdminSessions() {
  for (const [id, session] of adminSessions) {
    if (sessionExpired(session)) {
      removeAdminSession(id, session);
    }
  }
}

function revokeAdminSessions(username, except) {
  let revoked = 0;
  for (const [id, session] of adminSessions) {
    if (session.username === username && session !== except) {
      removeAdminSession(id, session);
      revoked += 1;
    }
  }
  return revoked;
}

function clearAdminSession(req) {
  const id = parseCookies(req.headers.cookie)[ADMIN_SESSION_COOKIE];
  const session = adminSessions.get(id);
  if (session) {
    removeAdminSession(id, session);
  }
  return session;
}

function setAdminSessionCookie(res, sessionId) {
  const ttl = Number.isFinite(ADMIN_SESSION_TTL_SECONDS) && ADMIN_SESSION_TTL_SECONDS > 0 ? ADMIN_SESSION_TTL_SECONDS : 0;
  let cookie = `${ADMIN_SESSION_COOKIE}=${sessionId}; Path=/; HttpOnly; SameSite=Lax`;
  if (ttl) {
    cookie += `; Max-Age=${ttl}`;
  }
  if (COOKIE_SECURE) {
    cookie += "; Secure";
  }
  res.setHeader("Set-Cookie", cookie);
}

function clearAdminSessionCookie(res) {
  let cookie = `${ADMIN_SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
  if (COOKIE_SECURE) {
    cookie += "; Secure";
  }
  res.setHeader("Set-Cookie", cookie);
}

async function ensureAdminAuthorized(req, res) {
  const store = await loadAdminStore();
  if (store._error) {
    res.status(500).json({ error: store._error, admin_db: ADMIN_DB });
    return false;
  }
  const users = store.users || {};
  if (Object.keys(users).length === 0) {
    const tokenSession = Boolean(getSessionToken(req));
    if (req.path === "/session" || tokenSession) {
      return true;
    }
    res.status(403).json({
      error: `UI admin bootstrap required. Create the first admin for this UI server (store: ${ADMIN_DB}).`,
      admin_db: ADMIN_DB,
    });
    return false;
  }
  const session = getAdminSession(req, users);
  if (!session) {
    res.status(401).json({ error: "Admin session required." });
    return false;
  }
  req.adminSession = session;
  return true;
}

/** Repeat the admin gate for a connection that outlives its request. */
async function isAdminCurrent(req) {
  const { users, _error: error } = await loadAdminStore();
  if (error) return false;
  return Object.keys(users).length === 0
    ? !req.adminSession && Boolean(getSessionToken(req))
    : Boolean(req.adminSession) && getAdminSession(req, users) === req.adminSession;
}

function resolveAuthMode(req) {
  if (getSessionToken(req)) {
    return "session";
  }
  if (API_KEY) {
    return "api_key";
  }
  if (USER_TOKEN) {
    return "user_token";
  }
  return "none";
}

async function fortressRequest(method, apiPath, body, tokenOverride, { download = false, signal, onResponse } = {}) {
  const url = new URL(apiPath, API_URL);
  const headers = authHeaders(tokenOverride);
  if (body) {
    headers["Content-Type"] = "application/json";
  }
  const options = {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
    signal,
  };
  if (dispatcher) {
    options.dispatcher = dispatcher;
  }
  if (!fetchFn) {
    throw new Error("HTTP client not initialized");
  }
  let response;
  try {
    response = await fetchFn(url, options);
  } catch (err) {
    const hint =
      (err && err.message && err.message.toLowerCase().includes("certificate")) ||
      (err && err.code && String(err.code).toUpperCase().includes("CERT"))
        ? " Check FORTRESS_UI_INSECURE_TLS=1 if the API uses self-signed TLS."
        : "";
    const error = new Error(`Fortress API unreachable: ${err.message || err}.${hint}`);
    error.status = 502;
    error.cause = err;
    throw error;
  }
  onResponse?.(response);
  if (download && response.ok) {
    return response;
  }
  const text = await response.text();
  let payload = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch (err) {
      payload = text;
    }
  }
  if (!response.ok) {
    const detail =
      payload && typeof payload === "object"
        ? payload.error ||
          payload.detail ||
          payload.message ||
          (typeof payload.details === "string" ? payload.details : "")
        : typeof payload === "string"
        ? payload
        : response.statusText;
    let resolvedDetail = (typeof detail === "object" ? detail.message : detail) ||
      `Fortress API request failed (${response.status})`;
    if (response.status === 404 || response.status === 405) {
      const identity = await detectApiIdentity();
      if (identity && identity.kind === "lxd") {
        resolvedDetail = `${resolvedDetail} ${identity.detail} If LXD and Fortress share :8443 on different hosts, ensure FORTRESS_API_URL points to the Fortress host/IP.`;
      }
    }
    const error = new Error(resolvedDetail);
    error.status = response.status;
    error.payload = payload;
    error.method = method;
    error.apiPath = apiPath;
    if (payload && typeof payload === "object" && payload.debug) {
      error.debug = payload.debug;
    }
    throw error;
  }
  return payload;
}

function normalizeIps(state) {
  const ips = new Set();
  const network = state && state.network && typeof state.network === "object" ? state.network : null;
  if (!network) {
    return [];
  }
  for (const iface of Object.values(network)) {
    const addresses = iface && Array.isArray(iface.addresses) ? iface.addresses : [];
    for (const address of addresses) {
      if (address.family === "inet" && address.address) {
        ips.add(address.address);
      }
    }
  }
  return Array.from(ips);
}

const STACK_KEYS = ["user.lizard.stack", "user.fortress.stack", "user.stack"];
const SERVICES_KEYS = ["user.lizard.services", "user.fortress.services", "user.services"];

function readConfigValue(config, expandedConfig, keys) {
  for (const key of keys) {
    if (config && typeof config[key] === "string" && config[key].trim()) {
      return config[key].trim();
    }
    if (expandedConfig && typeof expandedConfig[key] === "string" && expandedConfig[key].trim()) {
      return expandedConfig[key].trim();
    }
  }
  return null;
}

function parseServiceList(value) {
  if (!value) {
    return [];
  }
  return value
    .split(",")
    .map((entry) => entry.trim().toLowerCase())
    .filter(Boolean);
}

function resolveContainerStack(name, config, expandedConfig) {
  const value = readConfigValue(config, expandedConfig, STACK_KEYS);
  if (value) {
    return value.toLowerCase();
  }
  if (name && name.toLowerCase().includes("lamp")) {
    return "lamp";
  }
  return null;
}

function resolveContainerServices(config, expandedConfig) {
  const value = readConfigValue(config, expandedConfig, SERVICES_KEYS);
  return parseServiceList(value);
}

function normalizeContainer(raw) {
  const status = raw.status || (raw.state ? raw.state.status : "unknown") || "unknown";
  const ips = normalizeIps(raw.state || {});
  const config = raw.config && typeof raw.config === "object" ? raw.config : {};
  const expandedConfig = raw.expanded_config && typeof raw.expanded_config === "object" ? raw.expanded_config : {};
  const stack = resolveContainerStack(raw.name, config, expandedConfig);
  const services = resolveContainerServices(config, expandedConfig);
  return {
    name: raw.name,
    status,
    type: raw.type || "container",
    ips,
    ip: ips[0] || null,
    architecture: raw.architecture || null,
    stack,
    services,
  };
}

function readExpiry(value) {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value))) return null;
  return new Date(value).toISOString();
}

function readCredential(payload) {
  const credential = payload?.credential;
  if (credential?.type !== "delegated" && credential?.type !== "master") return undefined;
  return {
    type: credential.type,
    expires_at: readExpiry(credential.expires_at),
    can_list_tokens: credential.can_list_tokens === true,
    can_read_upgrade_history: credential.can_read_upgrade_history === true,
    can_read_proxy_inventory: credential.can_read_proxy_inventory === true,
    can_read_shared_mounts: credential.can_read_shared_mounts === true,
    can_manage_shared_mounts: credential.can_manage_shared_mounts === true,
    can_read_container_accounts: credential.can_read_container_accounts === true,
    can_manage_container_accounts: credential.can_manage_container_accounts === true,
    can_read_terminal_recordings: credential.can_read_terminal_recordings === true,
    package_inventory: ["containers", "host_and_containers"].includes(credential.package_inventory)
      ? credential.package_inventory : "none",
  };
}

function containersFromStatus(payload) {
  let containers = [];
  if (payload && Array.isArray(payload.containers)) {
    containers = payload.containers;
  } else if (payload && typeof payload.containers === "string") {
    try {
      const parsed = JSON.parse(payload.containers);
      containers = Array.isArray(parsed) ? parsed : [];
    } catch (err) {
      containers = [];
    }
  }
  return containers.map(normalizeContainer).sort((a, b) => a.name.localeCompare(b.name));
}

function fortressRequestFor(req, method, apiPath, body, { clientResponse, ...options } = {}) {
  const token = getSessionToken(req);
  return fortressRequest(method, apiPath, body, token, {
    ...options,
    onResponse: clientResponse ? (upstream) => {
      const requestId = upstream.headers.get("x-fortress-request-id");
      if (requestId) clientResponse.setHeader("X-Fortress-Request-ID", requestId);
    } : undefined,
  });
}

function buildAppGraph(modules, containers) {
  const rootModule = modules.find((module) => module.root);
  const rootId = rootModule ? rootModule.id : "home";
  const nodes = [];
  if (rootModule) {
    nodes.push({
      ...rootModule,
      parent: null,
      type: "root",
    });
  } else {
    nodes.push({
      id: rootId,
      title: "Control Deck",
      description: "Lizard control deck for fortress operations.",
      icon: "compass",
      parent: null,
      type: "root",
      order: 0,
    });
  }

  const containerTemplate = modules.find((module) => module.template === "container");
  const containerModules = modules
    .filter((module) => module.scope === "container" && module.template !== "container")
    .sort((a, b) => (a.order || 0) - (b.order || 0));

  for (const module of modules) {
    if (module.root || module.template || module.scope === "container") {
      continue;
    }
    nodes.push({
      ...module,
      type: module.type || "app",
      parent: module.parent || rootId,
    });
  }

  if (containerTemplate) {
    for (const container of containers) {
      const containerId = `container:${container.name}`;
      nodes.push({
        id: containerId,
        title: container.name,
        description: containerTemplate.description || "Container handle",
        icon: containerTemplate.icon || "crate",
        parent: containerTemplate.parent || "containers",
        type: "container",
        actions: containerTemplate.actions || [],
        order: containerTemplate.order || 10,
        context: {
          container: container.name,
        },
        meta: container,
      });

      for (const module of containerModules) {
        const moduleStack = module.stack ? String(module.stack).toLowerCase() : null;
        if (moduleStack && moduleStack !== container.stack) {
          continue;
        }
        const containerServices = Array.isArray(container.services) ? container.services : [];
        const serviceInstalled = module.service ? containerServices.includes(module.service) : null;
        const resolvedBadge = module.service && !serviceInstalled ? module.install_badge || "Install" : module.badge;
        const resolvedParent = module.parent ? `${containerId}:${module.parent}` : containerId;
        nodes.push({
          ...module,
          id: `${containerId}:${module.id}`,
          parent: resolvedParent,
          type: module.type || "container-app",
          badge: resolvedBadge,
          context: {
            container: container.name,
          },
          meta: {
            ...container,
            service: module.service || null,
            service_installed: serviceInstalled,
          },
        });
      }
    }
  }

  return { rootId, nodes };
}

function asyncHandler(handler) {
  return async (req, res) => {
    try {
      await handler(req, res);
    } catch (err) {
      if (res.destroyed || res.headersSent) {
        return;
      }
      const status = err.status || 500;
      const payload = {
        error: err.message || "Request failed",
        details: err.payload || null,
      };
      if (DEBUG_ENABLED) {
        const cause = err.cause;
        let causeInfo = null;
        if (cause) {
          if (typeof cause === "object") {
            causeInfo = {
              name: cause.name,
              message: cause.message,
              stack: cause.stack,
              code: cause.code,
            };
          } else {
            causeInfo = cause;
          }
        }
        payload.debug = {
          name: err.name,
          message: err.message,
          stack: err.stack,
          code: err.code,
          cause: causeInfo,
        };
      }
      res.status(status).json(payload);
    }
  };
}

function sanitizeAdminUser(user) {
  return {
    username: user.username,
    enabled: user.enabled !== false,
    locked_until: user.locked_until || null,
    last_login: user.last_login || null,
    totp_enabled: user.totp_enabled === true,
    totp_pending: Boolean(user.totp_pending),
    recovery_codes_remaining: user.recovery_code_hashes?.length || 0,
    created_at: user.created_at || null,
    updated_at: user.updated_at || null,
  };
}

function adminInput(req, field) {
  const value = req.body?.[field];
  return typeof value === "string" ? value : "";
}

function adminRecord(users, username) {
  return Object.hasOwn(users, username) ? users[username] : null;
}

function adminRoute(handler, { sessionRequired = true, write = true } = {}) {
  const run = async (req, res) => {
    const store = await loadAdminStore();
    if (store._error) {
      res.status(500).json({ error: store._error, admin_db: ADMIN_DB });
      return;
    }
    const session = getAdminSession(req, store.users);
    if (sessionRequired && !session) {
      res.status(401).json({ error: "Admin session required." });
      return;
    }
    await handler(req, res, store, session);
  };
  return asyncHandler(async (req, res) => {
    if (!write) {
      await run(req, res);
      return;
    }
    // Serialize the entire read, check and write within the UI server process.
    const mutation = adminStoreWrites.then(() => run(req, res));
    adminStoreWrites = mutation.catch(() => {});
    await mutation;
  });
}

function auditAdmin(req, action, username, status, extra = {}) {
  return logAdminEvent({ action, username, status, ...extra, ...buildAdminAuditContext(req) });
}

function newAdmin(username, password) {
  const now = new Date().toISOString();
  const record = {
    username,
    password: hashPassword(password),
    enabled: true,
    failed_attempts: 0,
    locked_until: null,
    created_at: now,
    updated_at: now,
  };
  clearAdminMfa(record);
  return record;
}

function adminLocked(record) {
  return Date.parse(record.locked_until) > Date.now();
}

async function rejectAdminProof(req, res, store, record, { action, username, error, actor }) {
  const locked = record && adminLocked(record);
  if (record && !locked) {
    record.failed_attempts = (record.failed_attempts || 0) + 1;
    if (record.failed_attempts >= ADMIN_LOCKOUT_THRESHOLD) {
      record.locked_until = new Date(Date.now() + ADMIN_LOCKOUT_MINUTES * 60_000).toISOString();
      record.failed_attempts = 0;
    }
    record.updated_at = new Date().toISOString();
    await saveAdminStore(store);
  }
  await auditAdmin(req, action, username, "error", actor ? { actor } : {});
  res.status(locked ? 429 : 403).json({ error: locked ? "Account locked. Try later." : error });
}

function resetAdminLockout(record) {
  record.failed_attempts = 0;
  record.locked_until = null;
  record.updated_at = new Date().toISOString();
}

app.get("/api/admin/session", asyncHandler(async (req, res) => {
  const store = await loadAdminStore();
  if (store._error) {
    res.json({ active: false, bootstrap_required: false, error: store._error, admin_db: ADMIN_DB });
    return;
  }
  const users = store.users;
  const bootstrap = Object.keys(users).length === 0;
  const tokenSession = bootstrap && Boolean(getSessionToken(req));
  const session = getAdminSession(req, users);
  res.json({
    active: Boolean(session) || tokenSession,
    username: session?.username || null,
    bootstrap_required: bootstrap,
    token_session: tokenSession,
    admin_db: ADMIN_DB,
  });
}));

function createAdmin(req, res, store) {
  const username = adminInput(req, "username").trim();
  const password = adminInput(req, "password");
  const errors = passwordPolicyErrors(password);
  if (!username || errors.length) {
    const error = username ? `Password policy failed: ${errors.join(",")}` : "Username is required.";
    res.status(400).json({ error });
    return null;
  }
  if (adminRecord(store.users, username)) {
    res.status(409).json({ error: "Admin already exists." });
    return null;
  }
  const record = newAdmin(username, password);
  // A computed property also preserves legacy admin names that match Object prototype keys.
  store.users = { ...store.users, [username]: record };
  return record;
}

app.post("/api/admin/bootstrap", adminRoute(async (req, res, store) => {
  if (Object.keys(store.users).length) {
    res.status(409).json({ error: "Admin already initialized." });
    return;
  }
  const record = createAdmin(req, res, store);
  if (!record) {
    return;
  }
  await saveAdminStore(store);
  for (const [id, session] of adminSessions) {
    removeAdminSession(id, session);
  }
  if (ADMIN_ENABLED) {
    sessions.clear();
  }
  await auditAdmin(req, "bootstrap", record.username, "success");
  res.json({ message: "Admin bootstrap complete", user: sanitizeAdminUser(record) });
}, { sessionRequired: false }));

app.post("/api/admin/login", adminRoute(async (req, res, store) => {
  const username = adminInput(req, "username").trim();
  const password = adminInput(req, "password");
  const totp = adminInput(req, "totp").trim();
  const recoveryCode = adminInput(req, "recovery_code").trim();
  const record = adminRecord(store.users, username);
  const proof = { action: "login", username: record ? username : null, error: "Invalid credentials." };
  if (!record || record.enabled === false || adminLocked(record) || !verifyPassword(password, record.password)) {
    await rejectAdminProof(req, res, store, record?.enabled === false ? null : record, proof);
    return;
  }
  let mfaMethod;
  if (record.totp_enabled) {
    if (recoveryCode) {
      const index = recoveryCodeIndex(record, recoveryCode);
      if (totp || index < 0) {
        proof.error = "Invalid recovery code.";
        await rejectAdminProof(req, res, store, record, proof);
        return;
      }
      record.recovery_code_hashes.splice(index, 1);
      mfaMethod = "recovery_code";
    } else {
      const result = verifyTotp(totp, record.totp_secret, record.totp_last_step);
      if (!result.ok) {
        proof.error = result.error;
        await rejectAdminProof(req, res, store, record, proof);
        return;
      }
      record.totp_last_step = result.step;
      mfaMethod = "totp";
    }
  } else if (recoveryCode) {
    await rejectAdminProof(req, res, store, record, { ...proof, error: "Invalid recovery code." });
    return;
  }
  resetAdminLockout(record);
  record.last_login = record.updated_at;
  await saveAdminStore(store);
  if (mfaMethod === "recovery_code") {
    revokeAdminSessions(username);
  }
  clearAdminSession(req);
  setAdminSessionCookie(res, createAdminSession(req, username));
  if (ADMIN_ENABLED) {
    clearSession(req);
    clearSessionCookie(res);
  }
  await auditAdmin(req, "login", username, "success", { mfa: Boolean(mfaMethod), mfa_method: mfaMethod });
  res.json({ message: "Admin session established.", username });
}, { sessionRequired: false }));

app.post("/api/admin/logout", asyncHandler(async (req, res) => {
  const session = clearAdminSession(req);
  clearAdminSessionCookie(res);
  if (ADMIN_ENABLED) {
    clearSession(req);
    clearSessionCookie(res);
  }
  if (session && !sessionExpired(session)) {
    await auditAdmin(req, "logout", session.username, "success");
  }
  res.json({ message: "Admin session cleared." });
}));

app.get("/api/admin/sessions", adminRoute(async (req, res, store, current) => {
  pruneAdminSessions();
  const sessions = Array.from(adminSessions.values()).reverse()
    .filter((session) => session.username === current.username)
    .map((session) => ({
      reference: session.reference,
      current: session === current,
      created_at: new Date(session.createdAt).toISOString(),
      expires_at: session.expiresAt === null ? null : new Date(session.expiresAt).toISOString(),
      ip: session.ip,
      user_agent: session.user_agent,
    }));
  sessions.sort((left, right) => Number(right.current) - Number(left.current));
  res.json({ sessions });
}, { write: false }));

app.delete("/api/admin/sessions/others", adminRoute(async (req, res, store, current) => {
  pruneAdminSessions();
  const revoked = revokeAdminSessions(current.username, current);
  await auditAdmin(req, "revoke_other_sessions", current.username, "success", { revoked });
  res.json({ revoked });
}));

app.delete("/api/admin/sessions/:reference", adminRoute(async (req, res, store, current) => {
  pruneAdminSessions();
  for (const [id, session] of adminSessions) {
    if (session.reference === req.params.reference && session.username === current.username && session !== current) {
      removeAdminSession(id, session);
      await auditAdmin(req, "revoke_session", current.username, "success", { revoked: 1 });
      res.json({ revoked: 1 });
      return;
    }
  }
  await auditAdmin(req, "revoke_session", current.username, "error", { revoked: 0 });
  res.status(404).json({ error: "Other session no longer available." });
}));

app.get("/api/admin/audit", adminRoute(async (req, res, store) => {
  try {
    const events = await readAdminAudit(store.users);
    res.json({ events });
  } catch (err) {
    console.warn("Failed to read admin audit log:", err.code || "unknown");
    res.status(500).json({ error: "Unable to read admin activity." });
  }
}, { write: false }));

app.post("/api/admin/totp/enroll", adminRoute(async (req, res, store, session) => {
  const username = session.username;
  const requested = adminInput(req, "username").trim();
  const record = store.users[username];
  if (requested && requested !== username) {
    res.status(403).json({ error: "TOTP enrollment is limited to your own account." });
    return;
  }
  if (record.totp_enabled) {
    res.status(409).json({ error: "TOTP already enabled." });
    return;
  }
  const secret = generateTotpSecret();
  record.totp_pending = secret;
  record.updated_at = new Date().toISOString();
  await saveAdminStore(store);
  await auditAdmin(req, "totp_enroll", username, "success");
  res.json({ message: "TOTP enrollment started.", secret, otpauth_url: buildOtpAuthUrl(username, secret) });
}));

app.post("/api/admin/totp/verify", adminRoute(async (req, res, store, session) => {
  const username = session.username;
  const record = store.users[username];
  if (!record.totp_pending || record.totp_enabled) {
    res.status(409).json({ error: "No pending TOTP enrollment." });
    return;
  }
  const result = verifyTotp(adminInput(req, "code"), record.totp_pending, record.totp_last_step);
  if (adminLocked(record) || !result.ok) {
    await rejectAdminProof(req, res, store, record, {
      action: "totp_verify", username, error: result.error,
    });
    return;
  }
  record.totp_secret = record.totp_pending;
  record.totp_pending = null;
  record.totp_enabled = true;
  record.totp_last_step = result.step;
  resetAdminLockout(record);
  const recoveryCodes = issueRecoveryCodes(record);
  await saveAdminStore(store);
  revokeAdminSessions(username, session);
  await auditAdmin(req, "totp_verify", username, "success");
  res.json({ message: "TOTP enabled.", user: sanitizeAdminUser(record), recovery_codes: recoveryCodes });
}));

function adminTotpProof(req, record, { passwordRequired = true } = {}) {
  if (adminLocked(record)) {
    return { ok: false };
  }
  if (passwordRequired && !verifyPassword(adminInput(req, "password"), record.password)) {
    return { ok: false, error: "Invalid credentials." };
  }
  return verifyTotp(adminInput(req, "code"), record.totp_secret, record.totp_last_step);
}

app.post("/api/admin/totp/recovery-codes", adminRoute(async (req, res, store, session) => {
  const username = session.username;
  const record = store.users[username];
  if (!record.totp_enabled) {
    res.status(409).json({ error: "TOTP not enabled." });
    return;
  }
  const action = "recovery_codes_rotate";
  const result = adminTotpProof(req, record);
  if (!result.ok) {
    await rejectAdminProof(req, res, store, record, { action, username, error: result.error });
    return;
  }
  record.totp_last_step = result.step;
  resetAdminLockout(record);
  const recoveryCodes = issueRecoveryCodes(record);
  await saveAdminStore(store);
  await auditAdmin(req, action, username, "success");
  res.json({ message: "Recovery codes replaced.", user: sanitizeAdminUser(record), recovery_codes: recoveryCodes });
}));

app.post("/api/admin/totp/disable", adminRoute(async (req, res, store, session) => {
  const username = session.username;
  const record = store.users[username];
  if (!record.totp_enabled || !record.totp_secret) {
    res.status(409).json({ error: "TOTP not enabled." });
    return;
  }
  const action = "totp_disable";
  const recoveryCode = adminInput(req, "recovery_code").trim();
  const result = recoveryCode
    ? {
        ok: !adminLocked(record) && !adminInput(req, "code").trim() &&
          verifyPassword(adminInput(req, "password"), record.password) && recoveryCodeIndex(record, recoveryCode) >= 0,
        error: "Invalid password or recovery code.",
      }
    : adminTotpProof(req, record, { passwordRequired: false });
  if (!result.ok) {
    await rejectAdminProof(req, res, store, record, { action, username, error: result.error });
    return;
  }
  clearAdminMfa(record);
  resetAdminLockout(record);
  await saveAdminStore(store);
  revokeAdminSessions(username, session);
  await auditAdmin(req, action, username, "success", { mfa_method: recoveryCode ? "recovery_code" : "totp" });
  res.json({ message: "TOTP disabled.", user: sanitizeAdminUser(record) });
}));

app.post("/api/admin/users/:username/mfa-reset", adminRoute(async (req, res, store, session) => {
  const username = req.params.username;
  const actor = session.username;
  const operator = store.users[actor];
  const target = adminRecord(store.users, username);
  const action = "mfa_reset";
  if (username === actor || !operator.totp_enabled || !target?.totp_enabled) {
    const status = !target ? 404 : username === actor || !operator.totp_enabled ? 403 : 409;
    await auditAdmin(req, action, username, "error", { actor });
    res.status(status).json({ error: "MFA reset requires another admin with TOTP enabled and a target with active TOTP." });
    return;
  }
  const result = adminTotpProof(req, operator);
  if (!result.ok) {
    await rejectAdminProof(req, res, store, operator, { action, username, error: result.error, actor });
    return;
  }
  operator.totp_last_step = result.step;
  resetAdminLockout(operator);
  clearAdminMfa(target);
  target.updated_at = operator.updated_at;
  await saveAdminStore(store);
  revokeAdminSessions(username);
  await auditAdmin(req, action, username, "success", { actor });
  res.json({ message: "MFA reset and admin sessions revoked.", user: sanitizeAdminUser(target) });
}));

app.get("/api/admin/users", adminRoute(async (req, res, store) => {
  res.json({ users: Object.values(store.users).map(sanitizeAdminUser) });
}, { write: false }));

app.post("/api/admin/users", adminRoute(async (req, res, store) => {
  const record = createAdmin(req, res, store);
  if (!record) {
    return;
  }
  await saveAdminStore(store);
  await auditAdmin(req, "create_user", record.username, "success");
  res.json({ message: "Admin user created", user: sanitizeAdminUser(record) });
}));

function isLastEnabledAdmin(users, username) {
  return !Object.values(users).some((record) => record.username !== username && record.enabled !== false);
}

app.put("/api/admin/users/:username", adminRoute(async (req, res, store) => {
  const record = adminRecord(store.users, req.params.username);
  if (!record) {
    res.status(404).json({ error: "Admin not found." });
    return;
  }
  const enabled = req.body?.enabled;
  if (enabled === false && isLastEnabledAdmin(store.users, record.username)) {
    res.status(409).json({ error: "Keep at least one enabled admin." });
    return;
  }
  const password = adminInput(req, "password");
  if (password) {
    const errors = passwordPolicyErrors(password);
    if (errors.length) {
      res.status(400).json({ error: `Password policy failed: ${errors.join(",")}` });
      return;
    }
    record.password = hashPassword(password);
  }
  if (typeof enabled === "boolean") {
    record.enabled = enabled;
  }
  if (req.body?.unlock) {
    resetAdminLockout(record);
  }
  record.updated_at = new Date().toISOString();
  await saveAdminStore(store);
  if (password || enabled === false) {
    revokeAdminSessions(record.username);
  }
  await auditAdmin(req, "update_user", record.username, "success");
  res.json({ message: "Admin updated", user: sanitizeAdminUser(record) });
}));

app.delete("/api/admin/users/:username", adminRoute(async (req, res, store) => {
  const username = req.params.username;
  if (!adminRecord(store.users, username)) {
    res.status(404).json({ error: "Admin not found." });
    return;
  }
  if (isLastEnabledAdmin(store.users, username)) {
    res.status(409).json({ error: "Keep at least one enabled admin." });
    return;
  }
  delete store.users[username];
  await saveAdminStore(store);
  revokeAdminSessions(username);
  await auditAdmin(req, "delete_user", username, "success");
  res.json({ message: "Admin removed." });
}));

app.get(
  "/api/health",
  asyncHandler(async (req, res) => {
    // Health is public. Describe a paired token session only when both cookies match.
    if (ADMIN_ENABLED) {
      const id = parseCookies(req.headers.cookie)[ADMIN_SESSION_COOKIE];
      const session = adminSessions.get(id);
      if (session && !sessionExpired(session)) {
        req.adminSession = session;
      }
    }
    res.json({
      status: "ok",
      ui: {
        host: HOST,
        port: PORT,
      },
      fortress: {
        api_url: API_URL,
        insecure_tls: INSECURE_TLS,
        auth_mode: resolveAuthMode(req),
      },
    });
  })
);

app.get(
  "/api/session",
  asyncHandler(async (req, res) => {
    const mode = resolveAuthMode(req);
    const session = getSession(req);
    res.json({
      active: mode !== "none",
      mode,
      session: Boolean(session),
      credential: session?.credential,
    });
  })
);

app.post(
  "/api/session",
  asyncHandler(async (req, res) => {
    const token = req.body && typeof req.body.token === "string" ? req.body.token.trim() : "";
    const userToken =
      req.body && typeof req.body.user_token === "string" ? req.body.user_token.trim() : "";
    const resolvedToken = userToken || token;
    if (!resolvedToken) {
      res.status(400).json({ error: "Missing delegated token." });
      return;
    }
    const status = await fortressRequest("GET", "/status", null, resolvedToken);
    if (req.adminSession && (req.adminSession.revoked || sessionExpired(req.adminSession))) {
      res.status(401).json({ error: "Admin session required." });
      return;
    }
    const sessionId = createSession(req, resolvedToken, readCredential(status));
    setSessionCookie(res, sessionId);
    res.json({ message: "Session established." });
  })
);

app.delete(
  "/api/session",
  asyncHandler(async (req, res) => {
    clearSession(req);
    clearSessionCookie(res);
    res.json({ message: "Session cleared." });
  })
);

app.get(
  "/api/apps",
  asyncHandler(async (req, res) => {
    let containers = [];
    let fortressStatus = "ok";
    let fortressError = null;
    let credential;
    try {
      const session = getSession(req);
      const status = await fortressRequest("GET", "/status", null, session?.token);
      containers = containersFromStatus(status);
      credential = readCredential(status);
      if (session) session.credential = credential;
    } catch (err) {
      fortressStatus = "error";
      fortressError = err.message;
    }
    const { modules, status: manifestStatus } = await loadModules();
    const { rootId, nodes } = buildAppGraph(modules, containers);
    res.json({
      rootId,
      nodes,
      containers,
      credential,
      manifest_status: manifestStatus,
      fortress: {
        status: fortressStatus,
        error: fortressError,
      },
      timestamp: new Date().toISOString(),
    });
  })
);

app.get(
  "/api/containers",
  asyncHandler(async (req, res) => {
    const status = await fortressRequest("GET", "/status", null, getSessionToken(req));
    res.json({ containers: containersFromStatus(status) });
  })
);

app.get(
  "/api/tokens/expiry",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", "/api-users?expiry_summary=true", null, { clientResponse: res });
    const users = Array.isArray(payload?.users) ? payload.users : [];
    res.json({
      users: users.map((user) => ({
        username: typeof user?.username === "string" ? user.username : "api-user",
        token_id: typeof user?.token_id === "string" && /^ftu_[0-9a-f]{32}$/u.test(user.token_id) ? user.token_id : null,
        token_hint: typeof user?.token_hint === "string" && /^(?:\*{3}|.{4}\.\.\..{4})$/u.test(user.token_hint) ? user.token_hint : null,
        expires_at: readExpiry(user?.expires_at),
        expired: user?.expired === true,
      })),
    });
  })
);

app.get(
  "/api/containers/images/popular",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", "/containers/images/popular", null, { clientResponse: res });
    res.json(payload);
  })
);

app.post(
  "/api/containers/images/popular",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/containers/images/popular", req.body || {});
    res.json(payload);
  })
);

app.post(
  "/api/containers/images/popular/remove",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/containers/images/popular/remove", req.body || {});
    res.json(payload);
  })
);

app.post(
  "/api/containers",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/container/create", req.body || {});
    res.json(payload);
  })
);

app.delete(
  "/api/containers/:name",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "DELETE", `/containers/${encodeURIComponent(req.params.name)}`);
    res.json(payload);
  })
);

app.post(
  "/api/containers/:name/access",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/access/external/open", {
      container_name: req.params.name,
      service: req.body && req.body.service ? req.body.service : "ssh",
      host_port: req.body && req.body.host_port ? req.body.host_port : undefined,
      connect_port: req.body && req.body.connect_port ? req.body.connect_port : undefined,
      bind_address: req.body && req.body.bind_address ? req.body.bind_address : "0.0.0.0",
      connect_address: req.body && req.body.connect_address ? req.body.connect_address : undefined,
      connect_interface: req.body && req.body.connect_interface ? req.body.connect_interface : undefined,
    });
    res.json(payload);
  })
);

app.post(
  "/api/containers/:name/backup",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(
      req, "POST", `/backup/${encodeURIComponent(req.params.name)}`, null, { clientResponse: res }
    );
    res.json(payload);
  })
);

app.post(
  "/api/containers/:name/probe",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/containers/probe", {
      container_name: req.params.name,
      services: req.body && req.body.services ? req.body.services : undefined,
      update_labels: Boolean(req.body && req.body.update_labels),
    });
    res.json(payload);
  })
);

app.post(
  "/api/containers/:name/start",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/containers/start", {
      container_name: req.params.name,
      force: Boolean(req.body && req.body.force),
    });
    res.json(payload);
  })
);

app.post(
  "/api/containers/:name/stop",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/containers/stop", {
      container_name: req.params.name,
      force: Boolean(req.body && req.body.force),
    });
    res.json(payload);
  })
);

app.post(
  "/api/containers/:name/restart",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/containers/restart", {
      container_name: req.params.name,
      force: Boolean(req.body && req.body.force),
    });
    res.json(payload);
  })
);

app.get(
  "/api/containers/:name/snapshots",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/containers/${encodeURIComponent(req.params.name)}/snapshots`);
    res.json(payload);
  })
);

app.post(
  "/api/containers/:name/snapshot",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/containers/snapshot", {
      container_name: req.params.name,
      snapshot_name: req.body && req.body.snapshot_name,
      stateful: Boolean(req.body && req.body.stateful),
    });
    res.json(payload);
  })
);

app.post(
  "/api/containers/:name/snapshots/:snapshot/restore",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/containers/snapshots/restore", {
      container_name: req.params.name,
      snapshot_name: req.params.snapshot,
      stateful: Boolean(req.body && req.body.stateful),
    });
    res.json(payload);
  })
);

app.delete(
  "/api/containers/:name/snapshots/:snapshot",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(
      req,
      "DELETE",
      `/containers/${encodeURIComponent(req.params.name)}/snapshots/${encodeURIComponent(req.params.snapshot)}`
    );
    res.json(payload);
  })
);

app.post(
  "/api/containers/:name/exec",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/containers/exec", {
      container_name: req.params.name,
      command: req.body && Array.isArray(req.body.command) ? req.body.command : [],
      user: req.body && req.body.user,
      workdir: req.body && req.body.workdir,
      environment: req.body && req.body.environment,
    });
    res.json(payload);
  })
);

app.post(
  "/api/terminal/sessions",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/terminal/sessions", req.body || {});
    res.json(payload);
  })
);

app.get(
  "/api/terminal/sessions/:sessionId/output",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(
      req,
      "GET",
      `/terminal/sessions/${encodeURIComponent(req.params.sessionId)}/output`
    );
    res.json(payload);
  })
);

app.get(
  "/api/terminal/sessions/:sessionId/stream",
  asyncHandler(async (req, res) => {
    const session = getSession(req);
    const isCurrent = () => !req.adminSession?.revoked && getSession(req) === session;
    const url = new URL(`/terminal/sessions/${encodeURIComponent(req.params.sessionId)}/stream`, API_URL);
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    await acceptTerminalStream(req, res, {
      url, headers: authHeaders(session?.token), insecureTls: INSECURE_TLS, isCurrent,
      isAuthorized: async () => isCurrent() && (!ADMIN_ENABLED || await isAdminCurrent(req)),
    });
  })
);

app.post(
  "/api/terminal/sessions/:sessionId/input",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(
      req,
      "POST",
      `/terminal/sessions/${encodeURIComponent(req.params.sessionId)}/input`,
      req.body || {}
    );
    res.json(payload);
  })
);

app.post(
  "/api/terminal/sessions/:sessionId/resize",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(
      req,
      "POST",
      `/terminal/sessions/${encodeURIComponent(req.params.sessionId)}/resize`,
      req.body || {}
    );
    res.json(payload);
  })
);

app.delete(
  "/api/terminal/sessions/:sessionId",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(
      req,
      "DELETE",
      `/terminal/sessions/${encodeURIComponent(req.params.sessionId)}`
    );
    res.json(payload);
  })
);

app.get(
  "/api/terminal/recordings",
  asyncHandler(async (req, res) => {
    const query = new URLSearchParams();
    for (const name of ["container_name", "limit"]) {
      if (typeof req.query[name] === "string") query.set(name, req.query[name]);
    }
    res.json(await fortressRequestFor(
      req, "GET", `/terminal/recordings${query.size ? `?${query}` : ""}`, null, { clientResponse: res }
    ));
  })
);

app.get(
  "/api/terminal/recordings/:recordingId/cast",
  asyncHandler(async (req, res) => {
    const controller = new AbortController();
    res.once("close", () => controller.abort());
    const upstream = await fortressRequestFor(
      req, "GET", `/terminal/recordings/${encodeURIComponent(req.params.recordingId)}/cast`, null,
      { download: true, signal: controller.signal, clientResponse: res }
    );
    res.attachment(`${req.params.recordingId}.cast`);
    res.set({ "Content-Type": "application/x-asciicast", "X-Content-Type-Options": "nosniff" });
    await pipeline(Readable.fromWeb(upstream.body), res);
  })
);

app.get(
  "/api/containers/:name/logs",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/containers/${encodeURIComponent(req.params.name)}/logs`);
    res.json(payload);
  })
);

app.get(
  "/api/sites",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", "/sites");
    res.json(payload);
  })
);

app.get(
  "/api/sites/:site_id",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/sites/${encodeURIComponent(req.params.site_id)}`);
    res.json(payload);
  })
);

app.get(
  "/api/sites/:site_id/backups",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/sites/${encodeURIComponent(req.params.site_id)}/backups`);
    res.json(payload);
  })
);

app.get(
  "/api/sites/:site_id/tls/status",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/sites/${encodeURIComponent(req.params.site_id)}/tls/status`);
    res.json(payload);
  })
);

app.post(
  "/api/sites",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/sites", req.body || {});
    res.json(payload);
  })
);

app.put(
  "/api/sites/:site_id",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "PUT", `/sites/${encodeURIComponent(req.params.site_id)}`, req.body || {});
    res.json(payload);
  })
);

app.delete(
  "/api/sites/:site_id",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "DELETE", `/sites/${encodeURIComponent(req.params.site_id)}`);
    res.json(payload);
  })
);

app.post(
  "/api/sites/:site_id/deploy",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", `/sites/${encodeURIComponent(req.params.site_id)}/deploy`, req.body || {});
    res.json(payload);
  })
);

app.post(
  "/api/sites/:site_id/backup",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", `/sites/${encodeURIComponent(req.params.site_id)}/backup`, req.body || {});
    res.json(payload);
  })
);

app.get(
  "/api/sites/:site_id/rollback/plan",
  asyncHandler(async (req, res) => {
    const query = new URLSearchParams();
    for (const key of ["backup_id", "restart_services"]) {
      if (req.query[key] === undefined) continue;
      if (typeof req.query[key] !== "string") return res.status(400).json({ error: `Invalid ${key} parameter` });
      query.set(key, req.query[key]);
    }
    const route = `/sites/${encodeURIComponent(req.params.site_id)}/rollback/plan?${query}`;
    const payload = await fortressRequestFor(req, "GET", route, undefined, { clientResponse: res });
    res.json(payload);
  })
);

app.post(
  "/api/sites/:site_id/rollback",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", `/sites/${encodeURIComponent(req.params.site_id)}/rollback`, req.body || {}, { clientResponse: res });
    res.json(payload);
  })
);

app.get(
  "/api/sites/:site_id/recovery",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/sites/${encodeURIComponent(req.params.site_id)}/recovery`, undefined, { clientResponse: res });
    res.json(payload);
  })
);

app.post(
  "/api/sites/:site_id/recovery",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", `/sites/${encodeURIComponent(req.params.site_id)}/recovery`, req.body || {}, { clientResponse: res });
    res.json(payload);
  })
);

app.post(
  "/api/sites/:site_id/services/restart",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(
      req,
      "POST",
      `/sites/${encodeURIComponent(req.params.site_id)}/services/restart`,
      req.body || {}
    );
    res.json(payload);
  })
);

app.get(
  "/api/sites/:site_id/logs",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/sites/${encodeURIComponent(req.params.site_id)}/logs`);
    res.json(payload);
  })
);

app.get(
  "/api/sites/:site_id/health",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/sites/${encodeURIComponent(req.params.site_id)}/health`, undefined, { clientResponse: res });
    res.json(payload);
  })
);

app.get(
  "/api/packages/installed",
  asyncHandler(async (req, res) => {
    const query = new URLSearchParams();
    for (const key of ["container_name", "search", "offset", "limit"]) {
      if (req.query[key] === undefined) continue;
      if (typeof req.query[key] !== "string") {
        return res.status(400).json({ error: `Invalid ${key} parameter` });
      }
      query.set(key, req.query[key]);
    }
    const payload = await fortressRequestFor(req, "GET", `/packages/installed?${query}`, undefined, { clientResponse: res });
    res.json(payload);
  })
);

app.post(
  "/api/packages/install",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/packages/install", req.body || {});
    res.json(payload);
  })
);

app.post(
  "/api/packages/remove",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/packages/remove", req.body || {});
    res.json(payload);
  })
);

app.post(
  "/api/packages/update",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/packages/update", req.body || {});
    res.json(payload);
  })
);

app.get(
  "/api/backup/list",
  asyncHandler(async (req, res) => {
    const query = typeof req.query.container === "string" ? `?container=${encodeURIComponent(req.query.container)}` : "";
    const payload = await fortressRequestFor(req, "GET", `/backup/list${query}`);
    res.json(payload);
  })
);

app.get(
  "/api/backup/download/:filename",
  asyncHandler(async (req, res) => {
    const controller = new AbortController();
    res.once("close", () => controller.abort());
    const upstream = await fortressRequestFor(
      req, "GET", `/backup/download/${encodeURIComponent(req.params.filename)}`, null,
      { download: true, signal: controller.signal, clientResponse: res }
    );
    res.attachment(req.params.filename);
    res.set({
      "Content-Type": "application/octet-stream",
      "X-Content-Type-Options": "nosniff",
    });
    await pipeline(Readable.fromWeb(upstream.body), res);
  })
);

app.post(
  "/api/backup/restore/:filename",
  asyncHandler(async (req, res) => {
    const query = new URLSearchParams();
    if (req.body?.dry_run === true) query.set("dry_run", "true");
    if (typeof req.body?.container_name === "string") query.set("container_name", req.body.container_name);
    const parameters = query.toString();
    const suffix = parameters ? `?${parameters}` : "";
    const payload = await fortressRequestFor(
      req, "POST", `/backup/restore/${encodeURIComponent(req.params.filename)}${suffix}`, null, { clientResponse: res }
    );
    res.json(payload);
  })
);

app.get(
  "/api/migrations/status",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", "/migrations/status");
    res.json(payload);
  })
);

app.post(
  "/api/system/upgrade",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/system/upgrade", req.body || {}, { clientResponse: res });
    res.json(payload);
  })
);

app.get(
  "/api/system/upgrade/history",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", "/system/upgrade/history", undefined, { clientResponse: res });
    res.json(payload);
  })
);

app.post(
  "/api/system/update-reload",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/system/update-reload", req.body || {});
    res.json(payload);
  })
);

app.get(
  "/api/containers/:name/proxies",
  asyncHandler(async (req, res) => {
    const path = `/containers/${encodeURIComponent(req.params.name)}/proxies`;
    const payload = await fortressRequestFor(req, "GET", path, undefined, { clientResponse: res });
    res.json(payload);
  })
);

app.get(
  "/api/containers/:name/mounts",
  asyncHandler(async (req, res) => {
    const path = `/containers/${encodeURIComponent(req.params.name)}/mounts`;
    const payload = await fortressRequestFor(req, "GET", path, undefined, { clientResponse: res });
    res.json(payload);
  })
);

for (const path of [
  "/access/external/open",
  "/access/external/close",
  "/containers/connect/tcp",
  "/containers/connect/tcp/remove",
  "/containers/connect/share",
  "/containers/connect/share/remove",
  "/containers/expose",
]) {
  app.post(`/api${path}`, asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", path, req.body || {}, { clientResponse: res });
    res.json(payload);
  }));
}

app.get(
  "/api/containers/:name/accounts",
  asyncHandler(async (req, res) => {
    const path = `/containers/${encodeURIComponent(req.params.name)}/accounts`;
    const payload = await fortressRequestFor(req, "GET", path, undefined, { clientResponse: res });
    res.json(payload);
  })
);

for (const [method, path] of [
  ["POST", "/container/users/create"],
  ["POST", "/container/users/password"],
  ["POST", "/container/users/groups"],
  ["DELETE", "/container/users"],
  ["POST", "/container/groups"],
  ["DELETE", "/container/groups"],
]) {
  app[method.toLowerCase()](`/api${path}`, asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, method, path, req.body || {}, { clientResponse: res });
    res.json(payload);
  }));
}

app.get(
  "/api/recipes",
  asyncHandler(async (req, res) => {
    const target = req.query.container_name;
    if (target !== undefined && typeof target !== "string") {
      return res.status(400).json({ error: "Invalid container_name parameter" });
    }
    const query = target === undefined ? "" : `?container_name=${encodeURIComponent(target)}`;
    const payload = await fortressRequestFor(req, "GET", `/recipes${query}`);
    res.json(payload);
  })
);

app.get(
  "/api/recipes/health-history",
  asyncHandler(async (req, res) => {
    const qs = req.url.includes("?") ? req.url.slice(req.url.indexOf("?")) : "";
    const payload = await fortressRequestFor(req, "GET", `/recipes/health-history${qs}`);
    res.json(payload);
  })
);

app.get(
  "/api/recipes/:name",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/recipes/${encodeURIComponent(req.params.name)}`);
    res.json(payload);
  })
);

app.post(
  "/api/recipes",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/recipes", req.body || {});
    res.json(payload);
  })
);

app.post(
  "/api/recipes/seed",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/recipes/seed", req.body || {});
    res.json(payload);
  })
);

app.post(
  "/api/recipes/plan",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/recipes/plan", req.body || {}, { clientResponse: res });
    res.json(payload);
  })
);

app.post(
  "/api/recipes/apply",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/recipes/apply", req.body || {}, { clientResponse: res });
    res.json(payload);
  })
);

app.get(
  "/api/routing",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", "/routing");
    res.json(payload);
  })
);

app.post(
  "/api/routing",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/routing/add", req.body || {});
    res.json(payload);
  })
);

app.post(
  "/api/routing/refresh",
  asyncHandler(async (req, res) => {
    const domain = (req.query && req.query.domain) || (req.body && req.body.domain);
    const apiPath = domain ? `/routing/refresh?domain=${encodeURIComponent(domain)}` : "/routing/refresh";
    const payload = await fortressRequestFor(req, "POST", apiPath);
    res.json(payload);
  })
);

app.delete(
  "/api/routing/:domain",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "DELETE", `/routing/${encodeURIComponent(req.params.domain)}`);
    res.json(payload);
  })
);

app.get(
  "/api/monitoring/resources",
  asyncHandler(async (req, res) => {
    const qs = req.url.includes("?") ? req.url.slice(req.url.indexOf("?")) : "";
    const apiPath = `/monitoring/resources${qs}`;
    const payload = await fortressRequestFor(req, "GET", apiPath);
    res.json(payload);
  })
);

app.get(
  "/api/firewall/status",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", "/firewall/status", null, { clientResponse: res });
    res.json(payload);
  })
);

app.get(
  "/api/firewall/rules",
  asyncHandler(async (req, res) => {
    const qs = req.url.includes("?") ? req.url.slice(req.url.indexOf("?")) : "";
    const payload = await fortressRequestFor(req, "GET", `/firewall/rules${qs}`);
    res.json(payload);
  })
);

app.post(
  "/api/firewall/rules/diff",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/firewall/rules/diff", req.body || {});
    res.json(payload);
  })
);

app.post(
  "/api/firewall/open",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/firewall/open", req.body || {});
    res.json(payload);
  })
);

app.post(
  "/api/firewall/close",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/firewall/close", req.body || {});
    res.json(payload);
  })
);

app.get(
  "/api/vms",
  asyncHandler(async (req, res) => {
    const query = typeof req.query.include_validation === "string"
      ? `?include_validation=${encodeURIComponent(req.query.include_validation)}`
      : "";
    const payload = await fortressRequestFor(req, "GET", `/vms${query}`);
    res.json(payload);
  })
);

app.get(
  "/api/vms/:name",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/vms/${encodeURIComponent(req.params.name)}`);
    res.json(payload);
  })
);

app.post(
  "/api/vms/:name/start",
  asyncHandler(async (req, res) => {
    const { message } = await fortressRequestFor(req, "POST", `/vms/${encodeURIComponent(req.params.name)}/start`,
      { headless: true, use_iso: req.body?.use_iso === true }, { clientResponse: res });
    res.json({ message });
  })
);

app.post(
  "/api/vms/:name/stop",
  asyncHandler(async (req, res) => {
    const { message } = await fortressRequestFor(req, "POST", `/vms/${encodeURIComponent(req.params.name)}/stop`,
      { force: false }, { clientResponse: res });
    res.json({ message });
  })
);

app.get(
  "/api/vms/:name/status",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/vms/${encodeURIComponent(req.params.name)}/status`, null, { clientResponse: res });
    res.json(payload);
  })
);

app.get(
  "/api/vms/:name/snapshots",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/vms/${encodeURIComponent(req.params.name)}/snapshots`);
    res.json(payload);
  })
);

app.post(
  "/api/vms/:name/snapshots",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(
      req, "POST", `/vms/${encodeURIComponent(req.params.name)}/snapshots`, req.body || {}, { clientResponse: res }
    );
    res.json(payload);
  })
);

app.post(
  "/api/vms/:name/snapshots/:snapshot/restore",
  asyncHandler(async (req, res) => {
    const query = req.query.live === "true" ? "?live=true" : "";
    const payload = await fortressRequestFor(
      req,
      "POST",
      `/vms/${encodeURIComponent(req.params.name)}/snapshots/${encodeURIComponent(req.params.snapshot)}/restore${query}`,
      req.body || {},
      { clientResponse: res }
    );
    res.json(payload);
  })
);

app.delete(
  "/api/vms/:name/snapshots/:snapshot",
  asyncHandler(async (req, res) => {
    const query = req.query.live === "true" ? "?live=true" : "";
    const payload = await fortressRequestFor(
      req,
      "DELETE",
      `/vms/${encodeURIComponent(req.params.name)}/snapshots/${encodeURIComponent(req.params.snapshot)}${query}`,
      undefined,
      { clientResponse: res }
    );
    res.json(payload);
  })
);

app.get(
  "/api/hosts",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", "/hosts");
    res.json(payload);
  })
);

app.get(
  "/api/hosts/:name",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/hosts/${encodeURIComponent(req.params.name)}`);
    res.json(payload);
  })
);

app.post(
  "/api/hosts",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", "/hosts", req.body || {});
    res.json(payload);
  })
);

app.put(
  "/api/hosts/:name",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "PUT", `/hosts/${encodeURIComponent(req.params.name)}`, req.body || {});
    res.json(payload);
  })
);

app.delete(
  "/api/hosts/:name",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "DELETE", `/hosts/${encodeURIComponent(req.params.name)}`);
    res.json(payload);
  })
);

app.post(
  "/api/hosts/:name/probe",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", `/hosts/${encodeURIComponent(req.params.name)}/probe`, req.body || {});
    res.json(payload);
  })
);

app.post(
  "/api/hosts/:name/provision",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "POST", `/hosts/${encodeURIComponent(req.params.name)}/provision`, req.body || {});
    res.json(payload);
  })
);

app.get(
  "/api/hosts/:name/states",
  asyncHandler(async (req, res) => {
    const payload = await fortressRequestFor(req, "GET", `/hosts/${encodeURIComponent(req.params.name)}/states`);
    res.json(payload);
  })
);

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

async function start() {
  await initHttpClient();
  const listener = app.listen(PORT, HOST, () => {
    console.log(`Lizard UI listening on http://${HOST}:${listener.address().port}`);
  });
  routeUpgrades(listener, app);
}

start().catch((err) => {
  console.error("Failed to start Lizard UI:", err);
  process.exit(1);
});
