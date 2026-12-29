// CLIPPJET production backend — Cloudflare Worker + D1.
// Front (index.html) and Admin (admin.html) are served same-origin from Cloudflare Pages
// and call /api/* on this Worker. All secrets come from Worker secrets (wrangler secret put),
// never from the browser. Coins, tries, plans and payments are decided here, in D1.
import DEFAULT_SETTINGS from "./default-settings.json";

const SESSION_COOKIE = "clippjet_session";
const MAX_JSON_BYTES = 1024 * 1024;
const PBKDF2_ITERATIONS = 100000;
const AUTHZ_TTL_SECONDS = 15 * 60;

const now = () => Math.floor(Date.now() / 1000);
const uid = (prefix = "") =>
  prefix + [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const b64url = (bytes) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

class ApiError extends Error {
  constructor(status, message, extra = {}) { super(message); this.status = status; this.extra = extra; }
}
const fail = (status, message, extra) => { throw new ApiError(status, message, extra); };

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...extraHeaders },
  });
}
const errJson = (status, message, extra = {}) => json({ error: message, ...extra }, status);

async function sha256(text) { return hex(await crypto.subtle.digest("SHA-256", enc.encode(text))); }
async function hmacHex(algorithm, keyText, message) {
  const key = await crypto.subtle.importKey("raw", enc.encode(keyText), { name: "HMAC", hash: algorithm }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
}
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
// NOWPayments signs the IPN body as JSON with keys sorted alphabetically (recursively).
function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map((k) => [k, sortKeys(value[k])]));
  }
  return value;
}
const sortedStringify = (value) => JSON.stringify(sortKeys(value));

function deepMerge(base, override) {
  if (!override || typeof override !== "object" || Array.isArray(override)) return override ?? base;
  const out = { ...base };
  for (const [k, v] of Object.entries(override)) {
    out[k] = v && typeof v === "object" && !Array.isArray(v) && base?.[k] && typeof base[k] === "object" && !Array.isArray(base[k])
      ? deepMerge(base[k], v) : v;
  }
  return out;
}

// ---------- D1 helpers ----------
const one = (env, sql, ...binds) => env.DB.prepare(sql).bind(...binds).first();
const all = async (env, sql, ...binds) => (await env.DB.prepare(sql).bind(...binds).all()).results || [];
const run = (env, sql, ...binds) => env.DB.prepare(sql).bind(...binds).run();

async function getSettings(env) {
  const row = await one(env, "SELECT value FROM settings WHERE key='public'");
  if (!row) return structuredClone(DEFAULT_SETTINGS);
  try { return deepMerge(structuredClone(DEFAULT_SETTINGS), JSON.parse(row.value)); }
  catch { return structuredClone(DEFAULT_SETTINGS); }
}
async function audit(env, actorId, action, target, detail) {
  await run(env, "INSERT INTO audit_log (id, actor_id, action, target, detail, created_at) VALUES (?,?,?,?,?,?)",
    uid("aud_"), actorId || null, action, target || null,
    detail ? JSON.stringify(detail).slice(0, 2000) : null, now());
}

// ---------- Passwords, sessions, CSRF ----------
async function hashPassword(password, saltHex, iterations = PBKDF2_ITERATIONS) {
  const salt = Uint8Array.from(saltHex.match(/.{2}/g).map((h) => parseInt(h, 16)));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256);
  return hex(bits);
}
async function newPasswordRecord(password) {
  const salt = hex(crypto.getRandomValues(new Uint8Array(16)).buffer);
  return { hash: await hashPassword(password, salt), salt, iterations: PBKDF2_ITERATIONS };
}
async function verifyPassword(password, user) {
  const hash = await hashPassword(password, user.password_salt, user.password_iterations);
  return timingSafeEqual(hash, user.password_hash);
}
const csrfFor = (sessionToken) => hmacHex("SHA-256", sessionToken, "clippjet-csrf");

function sessionCookie(token, maxAgeSeconds) {
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
}
function readCookie(request, name) {
  const header = request.headers.get("cookie") || "";
  for (const part of header.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return rest.join("=");
  }
  return null;
}
async function createSession(env, request, user, settings) {
  const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const maxDays = Number(settings.security?.session_max_days || 30);
  const t = now();
  await run(env,
    "INSERT INTO sessions (id, user_id, created_at, last_seen_at, expires_at, ip, user_agent) VALUES (?,?,?,?,?,?,?)",
    await sha256(token), user.id, t, t, t + maxDays * 86400,
    request.headers.get("cf-connecting-ip") || null,
    (request.headers.get("user-agent") || "").slice(0, 300));
  return { token, cookie: sessionCookie(token, maxDays * 86400), csrf: await csrfFor(token) };
}
// Returns { user, token } or null. Enforces absolute expiry and idle auto-logout
// (settings.security.session_idle_minutes, default 2 minutes per CLIPPJET spec).
async function currentUser(env, request, settings) {
  const token = readCookie(request, SESSION_COOKIE);
  if (!token) return null;
  const sessionId = await sha256(token);
  const row = await one(env,
    `SELECT s.last_seen_at, s.expires_at, u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`,
    sessionId);
  if (!row) return null;
  const t = now();
  const idleSeconds = Math.max(30, Number(settings.security?.session_idle_minutes || 2) * 60);
  if (row.expires_at <= t || t - row.last_seen_at > idleSeconds || row.banned) {
    await run(env, "DELETE FROM sessions WHERE id = ?", sessionId);
    return null;
  }
  if (t - row.last_seen_at >= 10) {
    await run(env, "UPDATE sessions SET last_seen_at = ? WHERE id = ?", t, sessionId);
  }
  const { last_seen_at, expires_at, ...user } = row;
  return { user, token };
}
async function requireUser(env, request, settings) {
  const auth = await currentUser(env, request, settings);
  if (!auth) fail(401, "Please sign in to continue.");
  return auth;
}
async function requireAdmin(env, request, settings) {
  const auth = await requireUser(env, request, settings);
  if (auth.user.role !== "admin") fail(403, "Admin access only.");
  return auth;
}
async function requireCsrf(request, auth) {
  const sent = request.headers.get("x-csrf-token") || "";
  if (!timingSafeEqual(sent, await csrfFor(auth.token))) {
    fail(403, "Your session expired. Please refresh the page and try again.");
  }
}

// ---------- User state: plan, coins, free tries ----------
const isPremium = (user) => user.plan_id !== "free" && Number(user.plan_expires_at || 0) > now();

async function expireReservations(env, userId) {
  const stale = await all(env,
    "SELECT id FROM tool_authorizations WHERE user_id=? AND status='reserved' AND expires_at<=?", userId, now());
  for (const row of stale) await releaseAuthorization(env, row.id, "expired");
}
async function triesState(env, user, settings) {
  await expireReservations(env, user.id);
  const limit = Number(settings.free_tries?.count ?? 3);
  const resetSeconds = Number(settings.free_tries?.reset_hours ?? 24) * 3600;
  const rows = await all(env,
    `SELECT created_at FROM free_try_usage
     WHERE user_id=? AND is_bonus=0 AND status IN ('reserved','completed') AND created_at>?
     ORDER BY created_at ASC`, user.id, now() - resetSeconds);
  const used = rows.length;
  const regularLeft = Math.max(0, limit - used);
  const bonus = Number(user.bonus_tries || 0);
  // When regular tries are finished, the next slot frees when the oldest blocking use ages out.
  const resetAt = used >= limit && rows[used - limit] ? rows[used - limit].created_at + resetSeconds : null;
  return {
    limit, used, bonus_tries: bonus,
    left: regularLeft + bonus, regular_left: regularLeft,
    reset_at: resetAt, reset_hours: Number(settings.free_tries?.reset_hours ?? 24),
  };
}
async function reservedCoins(env, userId) {
  const row = await one(env,
    `SELECT COALESCE(SUM(coin_cost),0) AS total FROM tool_authorizations
     WHERE user_id=? AND status='reserved' AND access_type='coin' AND expires_at>?`, userId, now());
  return Number(row?.total || 0);
}
async function publicUser(env, user, settings) {
  const tries = await triesState(env, user, settings);
  const reserved = await reservedCoins(env, user.id);
  return {
    id: user.id, email: user.email, name: user.name, role: user.role,
    plan_id: isPremium(user) ? user.plan_id : "free",
    is_premium: isPremium(user),
    plan_expires_at: user.plan_expires_at || null,
    coins: Number(user.coins || 0),
    coins_available: Math.max(0, Number(user.coins || 0) - reserved),
    coins_expire_at: user.coins_expire_at || null,
    bonus_tries: Number(user.bonus_tries || 0),
    free_tries: tries,
    referral_code: user.referral_code,
    avatar_key: user.avatar_key || null,
    created_at: user.created_at,
  };
}
// Adds/removes coins with a ledger row. `ref` makes the operation idempotent:
// calling twice with the same ref never moves coins twice.
async function adjustCoins(env, userId, delta, reason, ref) {
  if (ref) {
    const existing = await one(env, "SELECT id FROM coin_ledger WHERE ref=?", ref);
    if (existing) return false;
  }
  const user = await one(env, "SELECT coins FROM users WHERE id=?", userId);
  if (!user) fail(404, "User not found.");
  const balance = Number(user.coins) + delta;
  if (balance < 0) fail(402, "Not enough coins.", { code: "insufficient_coins" });
  await run(env, "UPDATE users SET coins=?, updated_at=? WHERE id=?", balance, now(), userId);
  await run(env,
    "INSERT INTO coin_ledger (id, user_id, delta, balance_after, reason, ref, created_at) VALUES (?,?,?,?,?,?,?)",
    uid("led_"), userId, delta, balance, reason, ref || null, now());
  return true;
}

// ---------- Input validation ----------
async function readJson(request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > MAX_JSON_BYTES) fail(413, "Request is too large.");
  const text = await request.text();
  if (text.length > MAX_JSON_BYTES) fail(413, "Request is too large.");
  if (!text) return {};
  try { return JSON.parse(text); } catch { fail(400, "Invalid request data."); }
}
const cleanEmail = (v) => String(v || "").trim().toLowerCase();
function validEmail(email) { return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 254; }
function validPassword(password) {
  if (typeof password !== "string" || password.length < 8) fail(400, "Password must be at least 8 characters.");
  if (password.length > 200) fail(400, "Password is too long.");
}
const cleanText = (v, max = 200) => String(v ?? "").trim().slice(0, max);
const referralCode = () => "CJ" + [...crypto.getRandomValues(new Uint8Array(5))]
  .map((b) => "ABCDEFGHJKMNPQRSTUVWXYZ23456789"[b % 31]).join("");

async function createUser(env, { email, password, name, role = "user" }) {
  const pw = await newPasswordRecord(password);
  const user = {
    id: uid("usr_"), email, name: cleanText(name, 80), role,
    plan_id: "free", plan_expires_at: null, coins: 0, coins_expire_at: null,
    bonus_tries: 0, referral_code: referralCode(), avatar_key: null,
    created_at: now(), updated_at: now(),
  };
  await run(env,
    `INSERT INTO users (id,email,name,password_hash,password_salt,password_iterations,role,plan_id,
       plan_expires_at,coins,coins_expire_at,bonus_tries,referral_code,avatar_key,created_at,updated_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    user.id, email, user.name, pw.hash, pw.salt, pw.iterations, role, "free",
    null, 0, null, 0, user.referral_code, null, user.created_at, user.updated_at);
  return user;
}
async function rewardReferral(env, settings, newUser, code) {
  if (!code) return;
  const referrer = await one(env, "SELECT * FROM users WHERE referral_code=? AND id<>?",
    cleanText(code, 20).toUpperCase(), newUser.id);
  if (!referrer || referrer.banned) return;
  const coins = Number(settings.referral?.coins ?? 5);
  const tries = Number(settings.referral?.bonus_tries ?? 2);
  const inserted = await run(env,
    `INSERT OR IGNORE INTO referrals (id, referrer_id, referred_user_id, coins_awarded, tries_awarded, created_at)
     VALUES (?,?,?,?,?,?)`, uid("ref_"), referrer.id, newUser.id, coins, tries, now());
  if (!inserted.meta?.changes) return; // already rewarded once
  await run(env, "UPDATE users SET referred_by=? WHERE id=?", referrer.id, newUser.id);
  for (const target of [referrer.id, newUser.id]) {
    await adjustCoins(env, target, coins, "referral", `referral:${newUser.id}:${target}`);
    await run(env, "UPDATE users SET bonus_tries=bonus_tries+?, updated_at=? WHERE id=?", tries, now(), target);
  }
}
async function signinGuard(env, email, ip) {
  const row = await one(env,
    `SELECT COUNT(*) AS n FROM login_attempts
     WHERE email=? AND ip IS ? AND success=0 AND created_at>?`, email, ip, now() - 15 * 60);
  if (Number(row?.n || 0) >= 10) fail(429, "Too many sign-in attempts. Please wait 15 minutes and try again.");
}
const recordAttempt = (env, email, ip, success) => run(env,
  "INSERT INTO login_attempts (id,email,ip,success,created_at) VALUES (?,?,?,?,?)",
  uid("att_"), email, ip, success ? 1 : 0, now());

// ---------- Auth routes ----------
async function handleSignup(env, request, settings) {
  if (settings.site?.maintenance_mode) fail(503, settings.site.maintenance_message || "CLIPPJET is under maintenance.");
  if (settings.site?.registration_open === false) fail(403, "Registration is closed right now.");
  const body = await readJson(request);
  const email = cleanEmail(body.email);
  if (!validEmail(email)) fail(400, "Enter a valid email address.");
  validPassword(body.password);
  if (await one(env, "SELECT id FROM users WHERE email=?", email)) {
    fail(409, "An account with this email already exists. Please sign in.");
  }
  const user = await createUser(env, { email, password: body.password, name: body.name });
  await rewardReferral(env, settings, user, body.referral_code || body.referralCode);
  const fresh = await one(env, "SELECT * FROM users WHERE id=?", user.id);
  const session = await createSession(env, request, fresh, settings);
  return json({ user: await publicUser(env, fresh, settings), csrf_token: session.csrf },
    201, { "set-cookie": session.cookie });
}
async function handleSignin(env, request, settings, { adminOnly = false } = {}) {
  const body = await readJson(request);
  const email = cleanEmail(body.email);
  const ip = request.headers.get("cf-connecting-ip") || null;
  if (!validEmail(email) || typeof body.password !== "string") fail(400, "Enter your email and password.");
  await signinGuard(env, email, ip);
  const user = await one(env, "SELECT * FROM users WHERE email=?", email);
  const ok = user && !user.banned && (await verifyPassword(body.password, user));
  await recordAttempt(env, email, ip, !!ok);
  if (!ok) fail(401, user?.banned ? "This account has been suspended." : "Wrong email or password.");
  if (adminOnly && user.role !== "admin") fail(403, "Admin access only.");
  const session = await createSession(env, request, user, settings);
  return json({ user: await publicUser(env, user, settings), csrf_token: session.csrf },
    200, { "set-cookie": session.cookie });
}
async function handleSignout(env, request) {
  const token = readCookie(request, SESSION_COOKIE);
  if (token) await run(env, "DELETE FROM sessions WHERE id=?", await sha256(token));
  return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
}
async function handleForgot(env, request, settings) {
  const body = await readJson(request);
  const email = cleanEmail(body.email);
  const user = validEmail(email) ? await one(env, "SELECT * FROM users WHERE email=?", email) : null;
  if (user && !user.banned) {
    const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
    await run(env, "INSERT INTO password_resets (id,user_id,expires_at,created_at) VALUES (?,?,?,?)",
      await sha256(token), user.id, now() + 3600, now());
    // Email is sent only if you configure Resend; otherwise Admin can reset the password.
    if (env.RESEND_API_KEY && env.EMAIL_FROM && env.PUBLIC_BASE_URL) {
      const link = `${String(env.PUBLIC_BASE_URL).replace(/\/$/, "")}/?reset_token=${token}`;
      await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, "content-type": "application/json" },
        body: JSON.stringify({
          from: env.EMAIL_FROM, to: [user.email], subject: "Reset your CLIPPJET password",
          text: `Reset your CLIPPJET password within 1 hour:\n${link}\nIf you did not ask for this, ignore this email.`,
        }),
      }).catch(() => null);
    }
  }
  return json({ ok: true, message: "If an account exists for this email, a password reset link has been sent." });
}
async function handleReset(env, request) {
  const body = await readJson(request);
  validPassword(body.password || body.new_password);
  const token = String(body.token || "");
  if (!token) fail(400, "Reset link is invalid or expired.");
  const row = await one(env,
    "SELECT * FROM password_resets WHERE id=? AND used_at IS NULL AND expires_at>?", await sha256(token), now());
  if (!row) fail(400, "Reset link is invalid or expired.");
  const pw = await newPasswordRecord(body.password || body.new_password);
  await run(env, "UPDATE users SET password_hash=?,password_salt=?,password_iterations=?,updated_at=? WHERE id=?",
    pw.hash, pw.salt, pw.iterations, now(), row.user_id);
  await run(env, "UPDATE password_resets SET used_at=? WHERE id=?", now(), row.id);
  await run(env, "DELETE FROM sessions WHERE user_id=?", row.user_id);
  return json({ ok: true, message: "Password changed. Please sign in." });
}
// One-time first-admin creation. Guarded by the SETUP_TOKEN secret and only works
// while no admin exists. Remove the SETUP_TOKEN secret after creating your admin.
async function handleSetupAdmin(env, request, settings) {
  if (!env.SETUP_TOKEN) fail(503, "Setup is not enabled. Set the SETUP_TOKEN secret first.");
  const body = await readJson(request);
  const sent = request.headers.get("x-setup-token") || body.setup_token || "";
  if (!timingSafeEqual(String(sent), String(env.SETUP_TOKEN))) fail(403, "Wrong setup token.");
  const existing = await one(env, "SELECT id FROM users WHERE role='admin' LIMIT 1");
  if (existing) fail(409, "An admin already exists. Setup is closed.");
  const email = cleanEmail(body.email);
  if (!validEmail(email)) fail(400, "Enter a valid email address.");
  validPassword(body.password);
  if (await one(env, "SELECT id FROM users WHERE email=?", email)) fail(409, "An account with this email already exists.");
  const user = await createUser(env, { email, password: body.password, name: body.name || "Admin", role: "admin" });
  await audit(env, user.id, "setup.create_admin", user.id, { email });
  const session = await createSession(env, request, user, settings);
  return json({ user: await publicUser(env, user, settings), csrf_token: session.csrf },
    201, { "set-cookie": session.cookie });
}

// ---------- Tool / download authorization ----------
// The front must call authorize before work and complete after success.
// Free tries and coins are only finally consumed on complete; a failed or
// abandoned job releases its reservation, so users never pay for failures.
function findService(settings, serviceId) {
  const service = (settings.services || []).find((s) => s.id === serviceId);
  if (!service) fail(404, "This service was not found.");
  if (!service.enabled) fail(403, "This service is paused right now.", { code: "service_paused" });
  return service;
}
function checkFreeLimits(settings, body) {
  const ft = settings.free_tries || {};
  const quality = String(body.quality || "").toLowerCase();
  const premiumQuality = ["720p", "1080p", "1440p", "2160p", "4k", "original", "hd", "fullhd"].includes(quality);
  const overMinutes = Number(body.duration_seconds || 0) > Number(ft.max_minutes ?? 3) * 60;
  const overSize = Number(body.size_mb || 0) > Number(ft.max_mb ?? 50);
  if (premiumQuality || overMinutes || overSize || body.no_watermark === true || body.bulk === true) {
    fail(402, "This is a Premium option. Upgrade or pay with coins to continue.",
      { code: "premium_required", try_consumed: false });
  }
}
async function authorizeTool(env, user, settings, body) {
  if (settings.site?.maintenance_mode && user.role !== "admin") {
    fail(503, settings.site.maintenance_message || "CLIPPJET is under maintenance.");
  }
  const service = findService(settings, cleanText(body.service_id, 80));
  const premium = isPremium(user);
  const wanted = cleanText(body.payment_method || body.method, 20); // free_try | coin | premium (optional)
  const coinCost = Math.max(0, Math.round(Number(body.coin_cost_override ?? service.coin_cost ?? 0)));
  // Coin cost always comes from Admin settings, except text-to-voice which is per 100 characters.
  const cost = service.id === "text-to-voice"
    ? Math.ceil(Math.max(1, Number(body.characters || body.text_length || 100)) / 100) *
      Number(settings.coin_costs?.voice_per_100_chars ?? service.coin_cost ?? 10)
    : Math.max(0, Math.round(Number(service.coin_cost || 0)));
  void coinCost;

  let accessType = null;
  if (wanted === "premium" || (!wanted && premium && service.access !== "COIN")) {
    if (!premium) fail(402, "This needs Premium.", { code: "premium_required", try_consumed: false });
    accessType = "premium";
  } else if (wanted === "free_try" || (!wanted && service.access === "FREE_TRY" && service.free_eligible)) {
    if (!service.free_eligible || service.access === "PREMIUM") {
      fail(402, "This is not part of the free tries. Upgrade or pay with coins.",
        { code: "premium_required", try_consumed: false });
    }
    checkFreeLimits(settings, body);
    const tries = await triesState(env, user, settings);
    if (tries.left <= 0) {
      fail(402, "Your free tries are finished. Watch an ad, buy coins, upgrade, or wait for the reset.",
        { code: "no_free_tries", reset_at: tries.reset_at, try_consumed: false });
    }
    accessType = "free_try";
  } else {
    // Coin access (also the fallback when free tries are finished).
    if (service.access === "PREMIUM" && !premium && wanted !== "coin") {
      fail(402, "This needs Premium.", { code: "premium_required", try_consumed: false });
    }
    const available = Number(user.coins || 0) - (await reservedCoins(env, user.id));
    if (available < cost) {
      fail(402, "Not enough coins. Buy coins with crypto to continue.",
        { code: "insufficient_coins", coin_cost: cost, coins_available: Math.max(0, available) });
    }
    accessType = "coin";
  }
  const authzId = uid("authz_");
  const t = now();
  await run(env,
    `INSERT INTO tool_authorizations (id,user_id,service_id,access_type,coin_cost,status,metadata,created_at,expires_at)
     VALUES (?,?,?,?,?,'reserved',?,?,?)`,
    authzId, user.id, service.id, accessType, accessType === "coin" ? cost : 0,
    JSON.stringify({ quality: body.quality || null, duration_seconds: body.duration_seconds || null,
      size_mb: body.size_mb || null }).slice(0, 1000),
    t, t + AUTHZ_TTL_SECONDS);
  if (accessType === "free_try") {
    const tries = await triesState(env, user, settings);
    const useBonus = tries.regular_left <= 0 && tries.bonus_tries > 0;
    if (useBonus) {
      await run(env, "UPDATE users SET bonus_tries=bonus_tries-1, updated_at=? WHERE id=? AND bonus_tries>0", t, user.id);
    }
    await run(env,
      `INSERT INTO free_try_usage (id,user_id,service_id,authorization_id,is_bonus,status,created_at)
       VALUES (?,?,?,?,?,'reserved',?)`,
      uid("try_"), user.id, service.id, authzId, useBonus ? 1 : 0, t);
  }
  const fresh = await one(env, "SELECT * FROM users WHERE id=?", user.id);
  return {
    authorization_id: authzId, service_id: service.id, access_type: accessType,
    coin_cost: accessType === "coin" ? cost : 0,
    watermark: accessType === "free_try" && settings.free_tries?.watermark !== false,
    expires_at: t + AUTHZ_TTL_SECONDS,
    user: await publicUser(env, fresh, settings),
  };
}
async function releaseAuthorization(env, authzId, status = "released") {
  const authz = await one(env, "SELECT * FROM tool_authorizations WHERE id=?", authzId);
  if (!authz || authz.status !== "reserved") return authz;
  const usage = await one(env, "SELECT * FROM free_try_usage WHERE authorization_id=?", authzId);
  if (usage?.is_bonus) {
    await run(env, "UPDATE users SET bonus_tries=bonus_tries+1, updated_at=? WHERE id=?", now(), authz.user_id);
  }
  await run(env, "UPDATE free_try_usage SET status='released' WHERE authorization_id=? AND status='reserved'", authzId);
  await run(env, "UPDATE tool_authorizations SET status=? WHERE id=? AND status='reserved'", status, authzId);
  return { ...authz, status };
}
async function completeAuthorization(env, user, authzId, success) {
  const authz = await one(env, "SELECT * FROM tool_authorizations WHERE id=? AND user_id=?", authzId, user.id);
  if (!authz) fail(404, "Authorization not found.");
  if (authz.status === "completed") return { ok: true, already_completed: true, authorization_id: authzId };
  if (authz.status !== "reserved") fail(409, "This authorization is no longer active. Please start again.");
  if (!success) {
    await releaseAuthorization(env, authzId);
    return { ok: true, released: true, authorization_id: authzId };
  }
  if (authz.access_type === "coin" && authz.coin_cost > 0) {
    // Deduct only now, after success. Ledger ref makes a double-complete harmless.
    await adjustCoins(env, user.id, -authz.coin_cost, `tool:${authz.service_id}`, `authz:${authzId}`);
  }
  await run(env,
    "UPDATE free_try_usage SET status='completed', completed_at=? WHERE authorization_id=? AND status='reserved'",
    now(), authzId);
  await run(env,
    "UPDATE tool_authorizations SET status='completed', completed_at=? WHERE id=? AND status='reserved'",
    now(), authzId);
  return { ok: true, authorization_id: authzId, access_type: authz.access_type, coin_cost: authz.coin_cost };
}

// ---------- Downloader extraction proxy ----------
// The extraction provider is yours to choose: set EXTRACTION_API_URL (and
// EXTRACTION_API_KEY if it needs one). Until then this fails clearly with 503 —
// it never invents a download result.
const PLATFORM_HOSTS = [
  "tiktok.com", "instagram.com", "facebook.com", "fb.watch", "pinterest.com", "pin.it",
  "snapchat.com", "x.com", "twitter.com", "youtube.com", "youtu.be", "threads.net",
  "threads.com", "reddit.com", "redd.it",
];
function hostAllowed(hostname) {
  const host = hostname.toLowerCase();
  return PLATFORM_HOSTS.some((allowed) =>
    host === allowed || host.endsWith("." + allowed) ||
    (allowed === "pinterest.com" && /(^|\.)pinterest\.[a-z.]+$/.test(host)));
}
async function handleExtract(env, user, settings, body) {
  if (settings.site?.maintenance_mode && user.role !== "admin") {
    fail(503, settings.site.maintenance_message || "CLIPPJET is under maintenance.");
  }
  let target;
  try { target = new URL(String(body.url || "")); } catch { fail(400, "Paste a valid video link."); }
  if (target.protocol !== "https:" || !hostAllowed(target.hostname)) {
    fail(400, "This link is not from a supported platform.");
  }
  if (body.service_id) findService(settings, cleanText(body.service_id, 80));
  if (!env.EXTRACTION_API_URL) {
    fail(503, "Downloader is not configured yet. The site owner must set EXTRACTION_API_URL.",
      { code: "extraction_not_configured" });
  }
  let upstream;
  try {
    upstream = await fetch(env.EXTRACTION_API_URL, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(env.EXTRACTION_API_KEY
          ? { authorization: `Bearer ${env.EXTRACTION_API_KEY}`, "x-api-key": env.EXTRACTION_API_KEY } : {}),
      },
      body: JSON.stringify({ url: target.toString(), service_id: body.service_id || null }),
    });
  } catch { fail(502, "Could not reach the downloader service. Please try again."); }
  const text = await upstream.text();
  let data;
  try { data = JSON.parse(text); } catch { fail(502, "Downloader service returned an invalid response."); }
  if (!upstream.ok) {
    fail(502, cleanText(data?.error || data?.message || "Could not get this video. Check the link and try again.", 300));
  }
  return data; // provider JSON: title, thumbnail, author, duration, formats, etc.
}

// ---------- NOWPayments (crypto only) ----------
// Price always comes from Admin settings in D1, never from the browser.
// Coins/Premium activate only on a signature-verified IPN with status "finished".
const nowPaymentsBase = (env, settings) =>
  (String(env.NOWPAYMENTS_SANDBOX || "").toLowerCase() === "true" || settings.payments?.sandbox)
    ? "https://api-sandbox.nowpayments.io/v1" : "https://api.nowpayments.io/v1";

async function createInvoice(env, user, settings, body) {
  if (!env.NOWPAYMENTS_API_KEY) {
    fail(503, "Payments are not configured yet. The site owner must set NOWPAYMENTS_API_KEY.",
      { code: "payments_not_configured" });
  }
  const kind = body.kind === "coins" ? "coins" : "plan";
  const itemId = cleanText(body.item_id || body.plan_id || body.pack_id, 80);
  const item = kind === "plan"
    ? (settings.plans || []).find((p) => p.id === itemId && p.enabled !== false)
    : (settings.coin_packs || []).find((p) => p.id === itemId && p.enabled !== false);
  if (!item) fail(404, kind === "plan" ? "Plan not found." : "Coin pack not found.");
  const price = Number(item.price_usd);
  if (!(price > 0)) fail(400, "This item is free and does not need payment.");
  if (price < Number(settings.payments?.minimum_usd || 0)) fail(400, "Amount is below the minimum payment.");
  let payCurrency = cleanText(body.pay_currency || body.currency, 30).toLowerCase() || null;
  if (payCurrency) {
    const allowed = (settings.payments?.currencies || []).some((c) => c.code === payCurrency && c.enabled !== false);
    if (!allowed) fail(400, "This crypto currency is not enabled. Choose another coin or network.");
  }
  const base = String(env.PUBLIC_BASE_URL || "").replace(/\/$/, "");
  if (!base) fail(503, "Payments are not configured yet. The site owner must set PUBLIC_BASE_URL.");
  const orderId = "CJ-" + uid().slice(0, 20).toUpperCase();
  const t = now();
  await run(env,
    `INSERT INTO orders (id,user_id,kind,item_id,amount_usd,status,pay_currency,created_at,updated_at)
     VALUES (?,?,?,?,?,'created',?,?,?)`, orderId, user.id, kind, itemId, price, payCurrency, t, t);
  let res;
  try {
    res = await fetch(`${nowPaymentsBase(env, settings)}/invoice`, {
      method: "POST",
      headers: { "x-api-key": env.NOWPAYMENTS_API_KEY, "content-type": "application/json" },
      body: JSON.stringify({
        price_amount: price, price_currency: "usd", order_id: orderId,
        order_description: `CLIPPJET ${item.name}`,
        ipn_callback_url: `${base}/api/payments/nowpayments/ipn`,
        success_url: `${base}/?payment=success&order_id=${orderId}`,
        cancel_url: `${base}/?payment=cancelled&order_id=${orderId}`,
        ...(payCurrency ? { pay_currency: payCurrency } : {}),
      }),
    });
  } catch {
    await run(env, "UPDATE orders SET status='failed', updated_at=? WHERE id=?", now(), orderId);
    fail(502, "Could not reach NOWPayments. Please try again.");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.invoice_url) {
    await run(env, "UPDATE orders SET status='failed', updated_at=? WHERE id=?", now(), orderId);
    fail(502, cleanText(data?.message || "NOWPayments could not create the invoice. Please try again.", 300));
  }
  await run(env, "UPDATE orders SET invoice_id=?, invoice_url=?, status='waiting', updated_at=? WHERE id=?",
    String(data.id || ""), data.invoice_url, now(), orderId);
  return { order_id: orderId, invoice_id: data.id || null, invoice_url: data.invoice_url,
    amount_usd: price, kind, item_id: itemId, status: "waiting" };
}

// Grants the plan/coins for an order exactly once, whoever calls it first
// (verified IPN or audited Admin manual approve). Returns true if it granted now.
async function activateOrder(env, settings, order) {
  const claim = await run(env,
    "UPDATE orders SET activated_at=?, status='finished', updated_at=? WHERE id=? AND activated_at IS NULL",
    now(), now(), order.id);
  if (!claim.meta?.changes) return false;
  if (order.kind === "plan") {
    const plan = (settings.plans || []).find((p) => p.id === order.item_id);
    if (!plan) fail(500, "Plan in this order no longer exists in settings.");
    const user = await one(env, "SELECT * FROM users WHERE id=?", order.user_id);
    const base = isPremium(user) && user.plan_id === plan.id ? Number(user.plan_expires_at) : now();
    const expires = base + Number(plan.duration_days || 0) * 86400;
    await run(env,
      "UPDATE users SET plan_id=?, plan_expires_at=?, coins_expire_at=?, updated_at=? WHERE id=?",
      plan.id, expires, expires, now(), order.user_id);
    if (Number(plan.bonus_coins) > 0) {
      await adjustCoins(env, order.user_id, Number(plan.bonus_coins), "plan_bonus", `order:${order.id}:bonus`);
    }
  } else {
    const pack = (settings.coin_packs || []).find((p) => p.id === order.item_id);
    if (!pack) fail(500, "Coin pack in this order no longer exists in settings.");
    await adjustCoins(env, order.user_id, Number(pack.coins), "purchase", `order:${order.id}:coins`);
  }
  return true;
}
async function handleIpn(env, request, settings) {
  if (!env.NOWPAYMENTS_IPN_SECRET) fail(503, "IPN secret is not configured.");
  const raw = await request.text();
  if (raw.length > MAX_JSON_BYTES) fail(413, "Request is too large.");
  let payload;
  try { payload = JSON.parse(raw); } catch { fail(400, "Invalid IPN data."); }
  const signature = request.headers.get("x-nowpayments-sig") || "";
  const expected = await hmacHex("SHA-512", env.NOWPAYMENTS_IPN_SECRET, sortedStringify(payload));
  if (!timingSafeEqual(signature.toLowerCase(), expected.toLowerCase())) {
    fail(401, "Invalid IPN signature.");
  }
  const order = await one(env, "SELECT * FROM orders WHERE id=?", String(payload.order_id || ""));
  if (!order) fail(404, "Order not found.");
  const status = cleanText(payload.payment_status, 40) || order.status;
  await run(env,
    `UPDATE orders SET status=?, payment_id=COALESCE(?,payment_id), pay_currency=COALESCE(?,pay_currency),
       actually_paid=COALESCE(?,actually_paid), raw_ipn=?, updated_at=? WHERE id=?`,
    order.activated_at ? "finished" : status,
    payload.payment_id ? String(payload.payment_id) : null,
    payload.pay_currency ? String(payload.pay_currency) : null,
    Number.isFinite(Number(payload.actually_paid)) ? Number(payload.actually_paid) : null,
    raw.slice(0, 8000), now(), order.id);
  let activated = false;
  if (status === "finished") {
    // Amount guard: the invoice was created server-side for amount_usd; refuse a
    // finished IPN that reports a different USD price for this order.
    if (payload.price_amount != null && Math.abs(Number(payload.price_amount) - Number(order.amount_usd)) > 0.01) {
      await audit(env, null, "payment.amount_mismatch", order.id,
        { expected: order.amount_usd, reported: payload.price_amount });
      fail(400, "Payment amount does not match this order.");
    }
    activated = await activateOrder(env, settings, order);
  }
  return json({ ok: true, order_id: order.id, status, activated });
}
const publicOrder = (o) => ({
  order_id: o.id, kind: o.kind, item_id: o.item_id, amount_usd: o.amount_usd,
  status: o.status, invoice_id: o.invoice_id, invoice_url: o.invoice_url,
  payment_id: o.payment_id, pay_currency: o.pay_currency, actually_paid: o.actually_paid,
  activated_at: o.activated_at, created_at: o.created_at, updated_at: o.updated_at,
});

// ---------- Admin ----------
async function adminStats(env) {
  const t = now();
  const scalar = async (sql, ...b) => Number((await one(env, sql, ...b))?.n || 0);
  const byStatus = await all(env, "SELECT status, COUNT(*) AS n FROM orders GROUP BY status");
  return {
    users: await scalar("SELECT COUNT(*) AS n FROM users"),
    admins: await scalar("SELECT COUNT(*) AS n FROM users WHERE role='admin'"),
    banned_users: await scalar("SELECT COUNT(*) AS n FROM users WHERE banned=1"),
    subscribers: await scalar(
      "SELECT COUNT(*) AS n FROM users WHERE plan_id<>'free' AND plan_expires_at>?", t),
    crypto_revenue_usd: Number((await one(env,
      "SELECT COALESCE(SUM(amount_usd),0) AS n FROM orders WHERE activated_at IS NOT NULL"))?.n || 0),
    orders_total: await scalar("SELECT COUNT(*) AS n FROM orders"),
    orders_by_status: Object.fromEntries(byStatus.map((r) => [r.status, Number(r.n)])),
    coins_outstanding: await scalar("SELECT COALESCE(SUM(coins),0) AS n FROM users"),
    coins_spent: await scalar("SELECT COALESCE(-SUM(delta),0) AS n FROM coin_ledger WHERE delta<0"),
    free_tries_used_24h: await scalar(
      "SELECT COUNT(*) AS n FROM free_try_usage WHERE status='completed' AND created_at>?", t - 86400),
    tools_completed: await scalar("SELECT COUNT(*) AS n FROM tool_authorizations WHERE status='completed'"),
    referrals: await scalar("SELECT COUNT(*) AS n FROM referrals"),
    voices: await scalar("SELECT COUNT(*) AS n FROM voices"),
  };
}
function validateSettings(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) fail(400, "Settings must be an object.");
  const s = deepMerge(structuredClone(DEFAULT_SETTINGS), input);
  s.version = 1;
  if (!s.site?.name) s.site.name = "CLIPPJET";
  const checkList = (list, label, priceField) => {
    if (!Array.isArray(list) || !list.length) fail(400, `${label} must be a non-empty list.`);
    const ids = new Set();
    for (const item of list) {
      if (!item?.id || ids.has(item.id)) fail(400, `${label} ids must be present and unique.`);
      ids.add(item.id);
      if (priceField && !(Number(item[priceField]) >= 0)) fail(400, `${label} prices cannot be negative.`);
    }
  };
  checkList(s.plans, "Plans", "price_usd");
  checkList(s.coin_packs, "Coin packs", "price_usd");
  checkList(s.services, "Services");
  for (const service of s.services) {
    if (!["FREE_TRY", "COIN", "PREMIUM"].includes(service.access)) {
      fail(400, `Service ${service.id} access must be FREE_TRY, COIN or PREMIUM.`);
    }
    service.coin_cost = Math.max(0, Math.round(Number(service.coin_cost || 0)));
    service.enabled = service.enabled !== false;
    service.free_eligible = service.free_eligible === true;
  }
  s.free_tries.count = Math.max(0, Math.round(Number(s.free_tries.count ?? 3)));
  s.free_tries.reset_hours = Math.max(1, Number(s.free_tries.reset_hours ?? 24));
  s.security.session_idle_minutes = Math.max(1, Number(s.security.session_idle_minutes ?? 2));
  return s;
}
async function adminSaveSettings(env, admin, body) {
  const settings = validateSettings(body.settings || body);
  await run(env,
    `INSERT INTO settings (key,value,updated_by,updated_at) VALUES ('public',?,?,?)
     ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_by=excluded.updated_by,
       updated_at=excluded.updated_at`,
    JSON.stringify(settings), admin.id, now());
  await audit(env, admin.id, "settings.update", "public", {
    plans: settings.plans.map((p) => [p.id, p.price_usd]),
    free_tries: settings.free_tries.count, maintenance: !!settings.site.maintenance_mode,
  });
  return settings;
}
async function adminListUsers(env, settings, url) {
  const q = cleanText(url.searchParams.get("q") || url.searchParams.get("search"), 100);
  const limit = Math.min(200, Math.max(1, Number(url.searchParams.get("limit") || 50)));
  const offset = Math.max(0, Number(url.searchParams.get("offset") || 0));
  const rows = q
    ? await all(env,
        `SELECT * FROM users WHERE email LIKE ? OR name LIKE ? OR referral_code=?
         ORDER BY created_at DESC LIMIT ? OFFSET ?`, `%${q}%`, `%${q}%`, q.toUpperCase(), limit, offset)
    : await all(env, "SELECT * FROM users ORDER BY created_at DESC LIMIT ? OFFSET ?", limit, offset);
  const users = [];
  for (const row of rows) {
    users.push({ ...(await publicUser(env, row, settings)), banned: !!row.banned,
      referred_by: row.referred_by, updated_at: row.updated_at });
  }
  const total = Number((await one(env, "SELECT COUNT(*) AS n FROM users"))?.n || 0);
  return { users, total, limit, offset };
}
async function adminPatchUser(env, admin, settings, userId, body) {
  const user = await one(env, "SELECT * FROM users WHERE id=?", userId);
  if (!user) fail(404, "User not found.");
  if (body.name != null) await run(env, "UPDATE users SET name=? WHERE id=?", cleanText(body.name, 80), userId);
  if (body.role != null) {
    if (!["user", "admin"].includes(body.role)) fail(400, "Role must be user or admin.");
    if (user.id === admin.id && body.role !== "admin") fail(400, "You cannot remove your own admin access.");
    await run(env, "UPDATE users SET role=? WHERE id=?", body.role, userId);
  }
  if (body.banned != null) {
    if (user.id === admin.id && body.banned) fail(400, "You cannot ban yourself.");
    await run(env, "UPDATE users SET banned=? WHERE id=?", body.banned ? 1 : 0, userId);
    if (body.banned) await run(env, "DELETE FROM sessions WHERE user_id=?", userId);
  }
  if (body.password) {
    validPassword(body.password);
    const pw = await newPasswordRecord(body.password);
    await run(env, "UPDATE users SET password_hash=?,password_salt=?,password_iterations=? WHERE id=?",
      pw.hash, pw.salt, pw.iterations, userId);
    await run(env, "DELETE FROM sessions WHERE user_id=?", userId);
  }
  if (body.plan_id != null) {
    const plan = (settings.plans || []).find((p) => p.id === body.plan_id);
    if (!plan) fail(404, "Plan not found in settings.");
    const days = Number(body.duration_days ?? plan.duration_days ?? 0);
    const expires = plan.id === "free" ? null : now() + days * 86400;
    await run(env, "UPDATE users SET plan_id=?, plan_expires_at=?, coins_expire_at=? WHERE id=?",
      plan.id, expires, expires, userId);
    if (plan.id !== "free" && Number(plan.bonus_coins) > 0 && body.grant_bonus_coins !== false) {
      await adjustCoins(env, userId, Number(plan.bonus_coins), "plan_bonus", `admin-plan:${uid()}`);
    }
  }
  if (body.coins_delta != null || body.add_coins != null) {
    const delta = Math.round(Number(body.coins_delta ?? body.add_coins));
    if (!Number.isFinite(delta) || delta === 0) fail(400, "Enter a coin amount.");
    await adjustCoins(env, userId, delta, "admin_adjust", `admin-coins:${uid()}`);
  }
  if (body.bonus_tries != null) {
    await run(env, "UPDATE users SET bonus_tries=? WHERE id=?",
      Math.max(0, Math.round(Number(body.bonus_tries))), userId);
  }
  if (body.reset_tries) {
    await run(env, "DELETE FROM free_try_usage WHERE user_id=?", userId);
  }
  await run(env, "UPDATE users SET updated_at=? WHERE id=?", now(), userId);
  await audit(env, admin.id, "users.update", userId, { fields: Object.keys(body) });
  const fresh = await one(env, "SELECT * FROM users WHERE id=?", userId);
  return { user: { ...(await publicUser(env, fresh, settings)), banned: !!fresh.banned } };
}
async function adminDeleteUser(env, admin, userId) {
  if (userId === admin.id) fail(400, "You cannot delete your own admin account.");
  const user = await one(env, "SELECT * FROM users WHERE id=?", userId);
  if (!user) fail(404, "User not found.");
  if (user.role === "admin") {
    const admins = Number((await one(env, "SELECT COUNT(*) AS n FROM users WHERE role='admin'"))?.n || 0);
    if (admins <= 1) fail(400, "You cannot delete the last admin.");
  }
  await run(env, "DELETE FROM users WHERE id=?", userId);
  await audit(env, admin.id, "users.delete", userId, { email: user.email });
  return { ok: true };
}

// ---------- Backblaze B2 (fundamental files only) ----------
// Voice samples, profile pictures, logo/admin assets. Never user downloads or
// tool results — those go straight to the user's phone. Secret key stays here.
function b2Config(env) {
  if (!env.B2_KEY_ID || !env.B2_APPLICATION_KEY || !env.B2_BUCKET || !env.B2_ENDPOINT) {
    fail(503, "Storage is not configured yet. The site owner must set the B2 secrets.",
      { code: "b2_not_configured" });
  }
  const endpoint = String(env.B2_ENDPOINT).replace(/\/$/, "");
  const host = new URL(endpoint).hostname;
  const region = env.B2_REGION || host.match(/^s3\.([a-z0-9-]+)\.backblazeb2\.com$/)?.[1] || "us-west-004";
  return { keyId: env.B2_KEY_ID, appKey: env.B2_APPLICATION_KEY, bucket: env.B2_BUCKET, endpoint, host, region };
}
async function hmacBytes(keyBytes, message) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
}
async function b2PresignedUrl(env, method, objectKey, expiresSeconds = 900) {
  const cfg = b2Config(env);
  const t = new Date();
  const amzDate = t.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const scope = `${dateStamp}/${cfg.region}/s3/aws4_request`;
  const canonicalUri = "/" + [cfg.bucket, ...objectKey.split("/")].map(encodeURIComponent).join("/");
  const params = new URLSearchParams({
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": `${cfg.keyId}/${scope}`,
    "X-Amz-Date": amzDate,
    "X-Amz-Expires": String(expiresSeconds),
    "X-Amz-SignedHeaders": "host",
  });
  const canonicalRequest = [method, canonicalUri, params.toString(),
    `host:${cfg.host}\n`, "host", "UNSIGNED-PAYLOAD"].join("\n");
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, await sha256(canonicalRequest)].join("\n");
  let signingKey = await hmacBytes(enc.encode("AWS4" + cfg.appKey), dateStamp);
  signingKey = await hmacBytes(signingKey, cfg.region);
  signingKey = await hmacBytes(signingKey, "s3");
  signingKey = await hmacBytes(signingKey, "aws4_request");
  const signature = hex((await hmacBytes(signingKey, stringToSign)).buffer);
  return `${cfg.endpoint}${canonicalUri}?${params.toString()}&X-Amz-Signature=${signature}`;
}
const B2_KINDS = {
  voice_sample: { prefix: "voice-samples", maxMb: 25, types: ["audio/"] },
  profile_picture: { prefix: "profile-pictures", maxMb: 5, types: ["image/"] },
  logo: { prefix: "site", maxMb: 5, types: ["image/"], adminOnly: true },
  admin_asset: { prefix: "site", maxMb: 25, types: ["image/", "audio/", "video/"], adminOnly: true },
};
function safeFilename(name) {
  return cleanText(name, 120).replace(/[^a-zA-Z0-9._-]/g, "_") || "file";
}
async function handleB2PresignUpload(env, user, body) {
  const kind = B2_KINDS[body.kind];
  if (!kind) fail(400, "This file type cannot be stored. Only voice samples, profile pictures and site assets are stored.");
  if (kind.adminOnly && user.role !== "admin") fail(403, "Admin access only.");
  const contentType = cleanText(body.content_type, 100).toLowerCase();
  if (!kind.types.some((prefix) => contentType.startsWith(prefix))) fail(400, "Wrong file type for this upload.");
  if (Number(body.size_bytes || 0) > kind.maxMb * 1024 * 1024) fail(400, `File is too large. Maximum is ${kind.maxMb}MB.`);
  const owner = kind.adminOnly ? "site" : `users/${user.id}`;
  const key = `${kind.prefix}/${owner}/${uid()}-${safeFilename(body.filename)}`;
  return { upload_url: await b2PresignedUrl(env, "PUT", key), key, method: "PUT",
    headers: { "content-type": contentType }, expires_in: 900 };
}
function assertKeyAccess(user, key) {
  const clean = String(key || "");
  if (!clean || clean.includes("..")) fail(400, "Invalid file key.");
  const own = clean.includes(`/users/${user.id}/`);
  const siteAsset = clean.startsWith("site/") || clean.startsWith("logo/");
  if (user.role !== "admin" && !own && !siteAsset) fail(403, "You cannot access this file.");
  return clean;
}
async function b2DeleteObject(env, key) {
  const url = await b2PresignedUrl(env, "DELETE", key, 300);
  const res = await fetch(url, { method: "DELETE" });
  if (!res.ok && res.status !== 404) fail(502, "Could not delete the stored file. Please try again.");
}

// ---------- Voices + Fish Audio ----------
const publicVoice = (v) => ({ id: v.id, name: v.name, b2_key: v.b2_key,
  fish_voice_id: v.fish_voice_id, cloned: !!v.fish_voice_id, created_at: v.created_at });
async function handleCreateVoice(env, user, body) {
  if (body.consent !== true) fail(400, "Please tick the consent box: this must be your own voice or a voice you have permission to clone.");
  const key = assertKeyAccess(user, body.b2_key);
  if (!key.startsWith("voice-samples/")) fail(400, "Upload the voice sample first, then save the voice.");
  const voice = { id: uid("voice_"), user_id: user.id, name: cleanText(body.name, 80) || "My Voice",
    b2_key: key, fish_voice_id: null, consent_at: now(), created_at: now(), updated_at: now() };
  await run(env,
    `INSERT INTO voices (id,user_id,name,b2_key,fish_voice_id,consent_at,created_at,updated_at)
     VALUES (?,?,?,?,NULL,?,?,?)`,
    voice.id, voice.user_id, voice.name, voice.b2_key, voice.consent_at, voice.created_at, voice.updated_at);
  return { voice: publicVoice(voice) };
}
async function handleDeleteVoice(env, user, voiceId) {
  const voice = await one(env, "SELECT * FROM voices WHERE id=? AND user_id=?", voiceId, user.id);
  if (!voice) fail(404, "Voice not found.");
  if (voice.b2_key) await b2DeleteObject(env, voice.b2_key); // sample leaves B2 with the voice
  await run(env, "DELETE FROM voices WHERE id=?", voiceId);
  return { ok: true };
}
function fishConfig(env) {
  if (!env.FISH_AUDIO_API_KEY) {
    fail(503, "Voice AI is not configured yet. The site owner must set FISH_AUDIO_API_KEY.",
      { code: "fish_not_configured" });
  }
  return { key: env.FISH_AUDIO_API_KEY,
    base: String(env.FISH_AUDIO_API_BASE || "https://api.fish.audio").replace(/\/$/, ""),
    model: env.FISH_AUDIO_MODEL || "s3-pro-free" };
}
// Charges coins for an AI call: uses the front's authorization if one was made,
// otherwise creates one here. Completes on success, releases on failure.
async function withToolCharge(env, user, settings, body, serviceId, extra, work) {
  let authzId = cleanText(body.authorization_id, 80) || null;
  if (authzId) {
    const authz = await one(env, "SELECT * FROM tool_authorizations WHERE id=? AND user_id=?", authzId, user.id);
    if (!authz || authz.service_id !== serviceId || authz.status !== "reserved") {
      fail(409, "This authorization is not active. Please start again.");
    }
  } else {
    const authorized = await authorizeTool(env, user, settings,
      { ...body, service_id: serviceId, payment_method: body.payment_method || "coin", ...extra });
    authzId = authorized.authorization_id;
  }
  try {
    const result = await work();
    await completeAuthorization(env, user, authzId, true);
    return result;
  } catch (error) {
    await releaseAuthorization(env, authzId).catch(() => null);
    throw error;
  }
}
async function handleTextToVoice(env, user, settings, body) {
  const fish = fishConfig(env); // fail before charging if not configured
  const text = String(body.text || "").trim();
  if (!text) fail(400, "Enter the text to speak.");
  const maxChars = Number(settings.limits?.text_to_voice_max_chars || 5000);
  if (text.length > maxChars) fail(400, `Text is too long. Maximum is ${maxChars} characters.`);
  let referenceId = cleanText(body.fish_voice_id, 120) || null;
  if (body.voice_id) {
    const voice = await one(env, "SELECT * FROM voices WHERE id=? AND user_id=?", body.voice_id, user.id);
    if (!voice) fail(404, "Voice not found.");
    if (!voice.fish_voice_id) fail(409, "Clone this voice first, then use it for text to voice.");
    referenceId = voice.fish_voice_id;
  }
  return withToolCharge(env, user, settings, body, "text-to-voice", { characters: text.length }, async () => {
    let res;
    try {
      res = await fetch(`${fish.base}/v1/tts`, {
        method: "POST",
        headers: { authorization: `Bearer ${fish.key}`, "content-type": "application/json", model: fish.model },
        body: JSON.stringify({ text, reference_id: referenceId, format: "mp3" }),
      });
    } catch { fail(502, "Could not reach the voice service. Please try again."); }
    if (!res.ok) {
      const detail = await res.text().catch(() => "");
      fail(502, `Voice service error (${res.status}). ${cleanText(detail, 200)}`);
    }
    return new Response(res.body, { status: 200, headers: {
      "content-type": res.headers.get("content-type") || "audio/mpeg",
      "content-disposition": 'attachment; filename="clippjet-voice.mp3"', "cache-control": "no-store",
    } });
  });
}
async function handleVoiceClone(env, user, settings, body) {
  const fish = fishConfig(env);
  if (body.consent !== true) fail(400, "Please tick the consent box: this must be your own voice or a voice you have permission to clone.");
  let voice = null;
  if (body.voice_id) {
    voice = await one(env, "SELECT * FROM voices WHERE id=? AND user_id=?", body.voice_id, user.id);
    if (!voice) fail(404, "Voice not found.");
  } else if (body.b2_key) {
    voice = (await handleCreateVoice(env, user, body)).voice;
    voice = await one(env, "SELECT * FROM voices WHERE id=?", voice.id);
  } else fail(400, "Upload a voice sample first.");
  return withToolCharge(env, user, settings, body, "voice-clone", {}, async () => {
    const sampleUrl = await b2PresignedUrl(env, "GET", voice.b2_key, 600);
    const sample = await fetch(sampleUrl);
    if (!sample.ok) fail(502, "Could not read your voice sample from storage. Please upload it again.");
    const form = new FormData();
    form.append("title", voice.name);
    form.append("type", "tts");
    form.append("train_mode", "fast");
    form.append("visibility", "private");
    form.append("voices", new Blob([await sample.arrayBuffer()],
      { type: sample.headers.get("content-type") || "audio/mpeg" }), "sample.mp3");
    let res;
    try {
      res = await fetch(`${fish.base}/model`, {
        method: "POST", headers: { authorization: `Bearer ${fish.key}` }, body: form,
      });
    } catch { fail(502, "Could not reach the voice service. Please try again."); }
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !(data._id || data.id)) {
      fail(502, cleanText(data?.message || `Voice clone failed (${res.status}). Please try again.`, 300));
    }
    const fishId = String(data._id || data.id);
    await run(env, "UPDATE voices SET fish_voice_id=?, updated_at=? WHERE id=?", fishId, now(), voice.id);
    const fresh = await one(env, "SELECT * FROM voices WHERE id=?", voice.id);
    return json({ voice: publicVoice(fresh) });
  });
}

// ---------- Router ----------
function integrationsStatus(env, settings) {
  const set = (v) => Boolean(v && String(v).trim());
  return {
    nowpayments_api_key: set(env.NOWPAYMENTS_API_KEY),
    nowpayments_ipn_secret: set(env.NOWPAYMENTS_IPN_SECRET),
    nowpayments_sandbox: String(env.NOWPAYMENTS_SANDBOX || "").toLowerCase() === "true" || !!settings.payments?.sandbox,
    public_base_url: set(env.PUBLIC_BASE_URL),
    b2: set(env.B2_KEY_ID) && set(env.B2_APPLICATION_KEY) && set(env.B2_BUCKET) && set(env.B2_ENDPOINT),
    fish_audio: set(env.FISH_AUDIO_API_KEY),
    extraction_api: set(env.EXTRACTION_API_URL),
    extraction_api_key: set(env.EXTRACTION_API_KEY),
    setup_token_configured: set(env.SETUP_TOKEN),
    email_reset: set(env.RESEND_API_KEY) && set(env.EMAIL_FROM),
  };
}
async function route(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/$/, "") || "/";
  const method = request.method;
  const settings = await getSettings(env);
  const seg = path.split("/").filter(Boolean); // e.g. ["api","admin","users",":id"]

  if (path === "/api/health" && method === "GET") return json({ ok: true, service: "CLIPPJET API" });
  if (path === "/api/settings" && method === "GET") return json({ settings });
  if (path === "/api/setup/admin" && method === "POST") return handleSetupAdmin(env, request, settings);
  if (path === "/api/auth/signup" && method === "POST") return handleSignup(env, request, settings);
  if (path === "/api/auth/signin" && method === "POST") return handleSignin(env, request, settings);
  if (path === "/api/auth/signout" && method === "POST") return handleSignout(env, request);
  if (path === "/api/auth/forgot" && method === "POST") return handleForgot(env, request, settings);
  if (path === "/api/auth/reset" && method === "POST") return handleReset(env, request);
  if (path === "/api/admin/auth/signin" && method === "POST") {
    return handleSignin(env, request, settings, { adminOnly: true });
  }
  if (path === "/api/admin/auth/signout" && method === "POST") return handleSignout(env, request);
  // NOWPayments server-to-server callback: no session, signature-verified inside.
  if (path === "/api/payments/nowpayments/ipn" && method === "POST") return handleIpn(env, request, settings);

  const isAdminRoute = path.startsWith("/api/admin/");
  const auth = isAdminRoute
    ? await requireAdmin(env, request, settings)
    : await requireUser(env, request, settings);
  const user = auth.user;
  if (method !== "GET") await requireCsrf(request, auth);
  const body = method === "GET" || method === "DELETE" ? {} : await readJson(request);
  if (path === "/api/me" && method === "GET") {
    return json({ user: await publicUser(env, user, settings), csrf_token: await csrfFor(auth.token) });
  }
  if (path === "/api/me" && method === "PATCH") {
    if (body.name != null) await run(env, "UPDATE users SET name=?, updated_at=? WHERE id=?",
      cleanText(body.name, 80), now(), user.id);
    if (body.avatar_key != null) await run(env, "UPDATE users SET avatar_key=?, updated_at=? WHERE id=?",
      assertKeyAccess(user, body.avatar_key), now(), user.id);
    const fresh = await one(env, "SELECT * FROM users WHERE id=?", user.id);
    return json({ user: await publicUser(env, fresh, settings) });
  }
  if (path === "/api/tools/authorize" && method === "POST") {
    return json(await authorizeTool(env, user, settings, body));
  }
  if (path === "/api/tools/complete" && method === "POST") {
    const result = await completeAuthorization(env, user,
      cleanText(body.authorization_id, 80), body.success !== false);
    const fresh = await one(env, "SELECT * FROM users WHERE id=?", user.id);
    return json({ ...result, user: await publicUser(env, fresh, settings) });
  }
  if (path === "/api/tools/release" && method === "POST") {
    const authz = await one(env, "SELECT * FROM tool_authorizations WHERE id=? AND user_id=?",
      cleanText(body.authorization_id, 80), user.id);
    if (!authz) fail(404, "Authorization not found.");
    await releaseAuthorization(env, authz.id);
    return json({ ok: true, released: true });
  }
  if (path === "/api/download/extract" && method === "POST") {
    return json(await handleExtract(env, user, settings, body));
  }
  if (path === "/api/payments/nowpayments/invoice" && method === "POST") {
    return json(await createInvoice(env, user, settings, body), 201);
  }
  if (path === "/api/payments" && method === "GET") {
    const rows = await all(env, "SELECT * FROM orders WHERE user_id=? ORDER BY created_at DESC LIMIT 100", user.id);
    return json({ payments: rows.map(publicOrder) });
  }
  if (seg.length === 4 && seg[0] === "api" && seg[1] === "payments" && seg[3] === "status" && method === "GET") {
    const order = await one(env, "SELECT * FROM orders WHERE id=?", seg[2]);
    if (!order || (order.user_id !== user.id && user.role !== "admin")) fail(404, "Order not found.");
    return json({ payment: publicOrder(order) });
  }
  if (path === "/api/storage/b2/presign-upload" && method === "POST") {
    return json(await handleB2PresignUpload(env, user, body));
  }
  if (path === "/api/storage/b2/presign-download" && method === "POST") {
    const key = assertKeyAccess(user, body.key);
    return json({ download_url: await b2PresignedUrl(env, "GET", key), key, expires_in: 900 });
  }
  if (path === "/api/storage/b2/object" && method === "DELETE") {
    const deleteBody = await readJson(request).catch(() => ({}));
    const key = assertKeyAccess(user, deleteBody.key || url.searchParams.get("key"));
    await b2DeleteObject(env, key);
    return json({ ok: true });
  }
  if (path === "/api/voices" && method === "GET") {
    const rows = await all(env, "SELECT * FROM voices WHERE user_id=? ORDER BY created_at DESC", user.id);
    return json({ voices: rows.map(publicVoice) });
  }
  if (path === "/api/voices" && method === "POST") return json(await handleCreateVoice(env, user, body), 201);
  if (seg.length === 3 && seg[0] === "api" && seg[1] === "voices" && method === "DELETE") {
    return json(await handleDeleteVoice(env, user, seg[2]));
  }
  if (path === "/api/ai/text-to-voice" && method === "POST") {
    return handleTextToVoice(env, user, settings, body);
  }
  if (path === "/api/ai/voice-clone" && method === "POST") {
    return handleVoiceClone(env, user, settings, body);
  }
  if (isAdminRoute) {
    if (path === "/api/admin/me" && method === "GET") {
      return json({ user: await publicUser(env, user, settings), csrf_token: await csrfFor(auth.token) });
    }
    if (path === "/api/admin/stats" && method === "GET") return json({ stats: await adminStats(env) });
    if (path === "/api/admin/settings" && method === "GET") return json({ settings });
    if (path === "/api/admin/settings" && (method === "PUT" || method === "POST" || method === "PATCH")) {
      return json({ settings: await adminSaveSettings(env, user, body) });
    }
    if (path === "/api/admin/integrations/status" && method === "GET") {
      return json({ integrations: integrationsStatus(env, settings) });
    }
    if (path === "/api/admin/users" && method === "GET") return json(await adminListUsers(env, settings, url));
    if (path === "/api/admin/users" && method === "POST") {
      const email = cleanEmail(body.email);
      if (!validEmail(email)) fail(400, "Enter a valid email address.");
      validPassword(body.password);
      if (await one(env, "SELECT id FROM users WHERE email=?", email)) fail(409, "An account with this email already exists.");
      const created = await createUser(env, { email, password: body.password, name: body.name,
        role: body.role === "admin" ? "admin" : "user" });
      await audit(env, user.id, "users.create", created.id, { email, role: created.role });
      const patched = (body.plan_id || body.coins_delta || body.add_coins)
        ? await adminPatchUser(env, user, settings, created.id, body)
        : { user: await publicUser(env, created, settings) };
      return json(patched, 201);
    }
    if (seg.length === 4 && seg[2] === "users") {
      const targetId = seg[3];
      if (method === "GET") {
        const target = await one(env, "SELECT * FROM users WHERE id=?", targetId);
        if (!target) fail(404, "User not found.");
        return json({ user: { ...(await publicUser(env, target, settings)), banned: !!target.banned } });
      }
      if (method === "PATCH" || method === "PUT") {
        return json(await adminPatchUser(env, user, settings, targetId, body));
      }
      if (method === "DELETE") return json(await adminDeleteUser(env, user, targetId));
    }
    if (seg.length === 5 && seg[2] === "users" && method === "POST") {
      const targetId = seg[3];
      if (seg[4] === "coins") return json(await adminPatchUser(env, user, settings, targetId,
        { coins_delta: body.coins_delta ?? body.amount ?? body.add_coins }));
      if (seg[4] === "plan") return json(await adminPatchUser(env, user, settings, targetId,
        { plan_id: body.plan_id, duration_days: body.duration_days }));
      if (seg[4] === "reset-tries") return json(await adminPatchUser(env, user, settings, targetId,
        { reset_tries: true }));
      if (seg[4] === "ban") return json(await adminPatchUser(env, user, settings, targetId,
        { banned: body.banned !== false }));
      if (seg[4] === "unban") return json(await adminPatchUser(env, user, settings, targetId,
        { banned: false }));
    }
    if (path === "/api/admin/payments" && method === "GET") {
      const status = cleanText(url.searchParams.get("status"), 40);
      const rows = status
        ? await all(env, "SELECT * FROM orders WHERE status=? ORDER BY created_at DESC LIMIT 200", status)
        : await all(env, "SELECT * FROM orders ORDER BY created_at DESC LIMIT 200");
      return json({ payments: rows.map((o) => ({ ...publicOrder(o), user_id: o.user_id })) });
    }
    if (seg.length === 5 && seg[2] === "payments" && method === "POST") {
      const order = await one(env, "SELECT * FROM orders WHERE id=?", seg[3]);
      if (!order) fail(404, "Order not found.");
      if (seg[4] === "approve") {
        const activated = await activateOrder(env, settings, order);
        await audit(env, user.id, "payments.manual_approve", order.id, { activated });
        const fresh = await one(env, "SELECT * FROM orders WHERE id=?", order.id);
        return json({ payment: { ...publicOrder(fresh), user_id: fresh.user_id }, activated });
      }
      if (seg[4] === "reject") {
        if (order.activated_at) fail(409, "This payment was already activated and cannot be rejected.");
        await run(env, "UPDATE orders SET status='rejected', updated_at=? WHERE id=?", now(), order.id);
        await audit(env, user.id, "payments.manual_reject", order.id, {});
        const fresh = await one(env, "SELECT * FROM orders WHERE id=?", order.id);
        return json({ payment: { ...publicOrder(fresh), user_id: fresh.user_id } });
      }
    }
    if (path === "/api/admin/audit-log" && method === "GET") {
      const rows = await all(env, "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 200");
      return json({ audit_log: rows });
    }
  }
  fail(404, "Not found.");
}

function corsHeaders(request, env) {
  const origin = request.headers.get("origin");
  if (!origin) return {};
  const allowed = env.ALLOWED_ORIGIN ? String(env.ALLOWED_ORIGIN).replace(/\/$/, "") : null;
  const sameOrigin = origin === new URL(request.url).origin;
  if (!sameOrigin && origin !== allowed) return {};
  return {
    "access-control-allow-origin": origin,
    "access-control-allow-credentials": "true",
    "access-control-allow-methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
    "access-control-allow-headers": "content-type,x-csrf-token,x-setup-token",
    vary: "Origin",
  };
}
const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "strict-origin-when-cross-origin",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
};
export default {
  async fetch(request, env) {
    const cors = corsHeaders(request, env);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { ...cors, ...SECURITY_HEADERS } });
    }
    if (!env.DB) return errJson(503, "Database is not configured. Bind D1 as DB in wrangler.toml.");
    let response;
    try {
      response = await route(request, env);
    } catch (error) {
      if (error instanceof ApiError) response = errJson(error.status, error.message, error.extra);
      else response = errJson(500, "Something went wrong. Please try again.");
    }
    const headers = new Headers(response.headers);
    for (const [k, v] of Object.entries({ ...cors, ...SECURITY_HEADERS })) headers.set(k, v);
    return new Response(response.body, { status: response.status, headers });
  },
};
