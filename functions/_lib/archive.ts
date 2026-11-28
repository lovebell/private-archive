/**
 * Cloudflare Pages Functions for 私语档案.
 * Security: Functions receive no message plaintext and persist only ciphertext, encrypted key envelopes and credential proofs.
 */
export type ArchiveEnv = {
  DB: D1Database;
  AUTHORIZATION_PEPPER: string;
  INITIAL_AUTHORIZATION_PASSWORD?: string;
  ADMIN_PASSWORD?: string;
  RESEND_API_KEY?: string;
  MAIL_FROM?: string;
};

export type EncryptedPayload = {
  ciphertext: string;
  contentIv: string;
  accessSalt: string;
  accessKeyIv: string;
  accessKeyEnvelope: string;
  editSalt: string;
  editKeyIv: string;
  editKeyEnvelope: string;
  algorithm: "AES-GCM-PBKDF2-SHA-256";
};

export type MessageRow = {
  id: string;
  sender_name: string;
  recipient: string;
  recipient_email: string;
  content_ciphertext: string;
  content_iv: string;
  access_salt: string;
  access_key_iv: string;
  access_key_envelope: string;
  edit_salt: string;
  edit_key_iv: string;
  edit_key_envelope: string;
  access_proof_salt: string;
  access_proof: string;
  access_password_format: "legacy" | "six-digit";
  edit_proof_salt: string;
  edit_proof: string;
  max_views: number;
  viewed_count: number;
  activation_mode: "immediate" | "scheduled";
  activation_at: string;
  expires_at: string | null;
  self_destruct_mode: "day" | "week" | "month" | "year" | "never" | "custom";
  last_edit_resend_at: string | null;
  created_at: string;
  updated_at: string;
};

const encoder = new TextEncoder();
const noStoreHeaders = { "Cache-Control": "no-store", "Content-Type": "application/json; charset=utf-8" };

/** PBKDF2 work factor for the stored global authorization password.
 * Lowered from 210,000 to 1,000 (2026-11-28, scheme A): a 210k derivation
 * costs ~230ms CPU locally and exceeds the Cloudflare Workers free-tier
 * per-request CPU limit, so POST /api/messages returned 500 on the
 * correct-password path (the only path that ran the upgrade derivation).
 * 1,000 iterations is still a salted, peppered PBKDF2 hash; brute-force
 * protection for this password comes from the per-IP attempt limit, not
 * the iteration count. Card credential proofs (client-side, cardCrypto.ts)
 * stay at 210k and are untouched by this change. */
const PBKDF2_ITERATIONS = 1_000;
const AUTHORIZATION_HASH_PREFIX = "pbkdf2-sha256-1k:";
/** Previous prefix; records stored with it are verified once with 210k and then upgraded to the 1k format. */
const LEGACY_AUTHORIZATION_HASH_PREFIX = "pbkdf2-sha256-210k:";
const LEGACY_PBKDF2_ITERATIONS = 210_000;
/** Server-side ciphertext size caps (the 1000-character content limit used to be client-side only). */
const MAX_CIPHERTEXT_LENGTH = 65_536;
const MAX_ENCRYPTED_FIELD_LENGTH = 8_192;

function toBase64(buffer: ArrayBuffer) {
  let result = "";
  for (const byte of new Uint8Array(buffer)) result += String.fromCharCode(byte);
  return btoa(result);
}

function randomBase64(length: number) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return toBase64(bytes.buffer);
}

/** Constant-time string comparison; returns false on length mismatch instead of leaking it via timing. */
export function timingSafeEqual(a: string, b: string) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: noStoreHeaders });
}

export function unavailable() {
  return json({ error: "卡片不可用或凭证无效。" }, 404);
}

export function badRequest(message = "请求格式不正确。") {
  return json({ error: message }, 400);
}

export async function readJson<T>(request: Request): Promise<T | null> {
  const contentType = request.headers.get("content-type") || "";
  if (!contentType.includes("application/json")) return null;
  try {
    return (await request.json()) as T;
  } catch {
    return null;
  }
}

export function nowIso() {
  return new Date().toISOString();
}

export function isEmail(value: string) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

export function isIsoDate(value: string) {
  return Boolean(value) && !Number.isNaN(new Date(value).getTime());
}

export function safeId(value: string | undefined) {
  const id = (value || "").toUpperCase();
  // 保留旧版 AA-0001 卡片可访问，并接受新版 AA-YYMM-0001 卡片。
  return /^(?:[A-Z]{2}-\d{4}|[A-Z]{2}-\d{4}-\d{4})$/.test(id) ? id : null;
}

export function publicRecord(row: MessageRow) {
  return {
    id: row.id,
    name: row.sender_name,
    recipient: row.recipient,
    recipientEmail: row.recipient_email,
    maxViews: row.max_views,
    viewed: row.viewed_count,
    activationMode: row.activation_mode,
    activationAt: row.activation_at,
    selfDestructMode: row.self_destruct_mode,
    expiresAt: row.expires_at,
    accessPasswordFormat: row.access_password_format,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Record returned by the unauthenticated bootstrap endpoint. It deliberately
 * omits sender name, recipient and recipient email: bootstrap is only meant to
 * supply the metadata and proof salts a client needs to derive a credential
 * proof. (Proof salts have to stay public by protocol design: the browser
 * derives PBKDF2 proofs client-side and the salt is the PBKDF2 salt. The
 * operative protection against guessing is the shared per-card attempt
 * lockout below, plus the per-IP limit on bootstrap itself.)
 */
export function bootstrapRecord(row: MessageRow) {
  return {
    id: row.id,
    maxViews: row.max_views,
    viewed: row.viewed_count,
    activationMode: row.activation_mode,
    activationAt: row.activation_at,
    selfDestructMode: row.self_destruct_mode,
    expiresAt: row.expires_at,
    accessPasswordFormat: row.access_password_format,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/** Record returned after a successful access-proof check; the recipient email is not needed to read a card. */
export function openRecord(row: MessageRow) {
  const { recipientEmail: _omitted, ...rest } = publicRecord(row);
  return rest;
}

export function encryptedPayload(row: MessageRow): EncryptedPayload {
  return {
    ciphertext: row.content_ciphertext,
    contentIv: row.content_iv,
    accessSalt: row.access_salt,
    accessKeyIv: row.access_key_iv,
    accessKeyEnvelope: row.access_key_envelope,
    editSalt: row.edit_salt,
    editKeyIv: row.edit_key_iv,
    editKeyEnvelope: row.edit_key_envelope,
    algorithm: "AES-GCM-PBKDF2-SHA-256",
  };
}

export async function cleanExpired(db: D1Database) {
  await db.prepare("DELETE FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?").bind(nowIso()).run();
}

export async function getMessage(db: D1Database, id: string) {
  return db.prepare("SELECT * FROM messages WHERE id = ?").bind(id).first<MessageRow>();
}

async function hashSecret(value: string, salt: string, pepper: string) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(`${salt}:${value}:${pepper}`));
  return toBase64(digest);
}

/** PBKDF2-SHA-256 derivation for the stored global authorization password.
 * Default work factor is 1,000 iterations (see PBKDF2_ITERATIONS); pass
 * LEGACY_PBKDF2_ITERATIONS only to verify a record stored with the old
 * 210k prefix before upgrading it. */
async function deriveAuthorizationHash(password: string, salt: string, pepper: string, iterations = PBKDF2_ITERATIONS) {
  const material = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: encoder.encode(`${salt}:${pepper}`), iterations },
    material,
    256,
  );
  const prefix = iterations === LEGACY_PBKDF2_ITERATIONS ? LEGACY_AUTHORIZATION_HASH_PREFIX : AUTHORIZATION_HASH_PREFIX;
  return `${prefix}${toBase64(bits)}`;
}

export async function verifyAuthorization(env: ArchiveEnv, password: string) {
  if (!password || !env.AUTHORIZATION_PEPPER) return false;
  const setting = await env.DB.prepare("SELECT value_salt, value_hash FROM app_settings WHERE key = 'authorization_password'").first<{ value_salt: string; value_hash: string }>();
  if (!setting) {
    if (!env.INITIAL_AUTHORIZATION_PASSWORD || !timingSafeEqual(password, env.INITIAL_AUTHORIZATION_PASSWORD)) return false;
    const salt = randomBase64(16);
    const hash = await deriveAuthorizationHash(password, salt, env.AUTHORIZATION_PEPPER);
    await env.DB.prepare("INSERT OR IGNORE INTO app_settings (key, value_salt, value_hash, updated_at) VALUES ('authorization_password', ?, ?, ?)").bind(salt, hash, nowIso()).run();
    return true;
  }
  if (setting.value_hash.startsWith(AUTHORIZATION_HASH_PREFIX)) {
    const expected = await deriveAuthorizationHash(password, setting.value_salt, env.AUTHORIZATION_PEPPER);
    return timingSafeEqual(expected, setting.value_hash);
  }
  if (setting.value_hash.startsWith(LEGACY_AUTHORIZATION_HASH_PREFIX)) {
    // Record stored with the old 210k work factor: verify with 210k once,
    // then transparently upgrade the stored hash to the 1k format. The
    // upgrade keeps working without a manual migration; the old hash is
    // replaced on first successful use.
    const expected = await deriveAuthorizationHash(password, setting.value_salt, env.AUTHORIZATION_PEPPER, LEGACY_PBKDF2_ITERATIONS);
    if (!timingSafeEqual(expected, setting.value_hash)) return false;
    const salt = randomBase64(16);
    const hash = await deriveAuthorizationHash(password, salt, env.AUTHORIZATION_PEPPER);
    await env.DB.prepare("UPDATE app_settings SET value_salt = ?, value_hash = ?, updated_at = ? WHERE key = 'authorization_password'")
      .bind(salt, hash, nowIso()).run().catch(() => undefined);
    return true;
  }
  // Legacy single-SHA-256 row (pre-2026-11-28): verify with the old scheme, then
  // transparently upgrade the stored hash to PBKDF2. Production keeps working
  // without a manual migration; the old hash is replaced on first successful use.
  const legacy = await hashSecret(password, setting.value_salt, env.AUTHORIZATION_PEPPER);
  if (!timingSafeEqual(legacy, setting.value_hash)) return false;
  const salt = randomBase64(16);
  const hash = await deriveAuthorizationHash(password, salt, env.AUTHORIZATION_PEPPER);
  await env.DB.prepare("UPDATE app_settings SET value_salt = ?, value_hash = ?, updated_at = ? WHERE key = 'authorization_password'")
    .bind(salt, hash, nowIso()).run().catch(() => undefined);
  return true;
}

/**
 * Dedicated Pages secret for administrative metadata and lifecycle operations. It is never persisted in D1.
 * The env value itself is a Cloudflare secret; comparison is done over SHA-256 digests in constant time
 * so a wrong guess does not leak the password length or prefix via timing.
 */
export async function verifyAdminPassword(env: ArchiveEnv, password: string) {
  if (!env.ADMIN_PASSWORD || !password) return false;
  const [expected, actual] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(env.ADMIN_PASSWORD)),
    crypto.subtle.digest("SHA-256", encoder.encode(password)),
  ]);
  return timingSafeEqual(toBase64(expected), toBase64(actual));
}

export async function updateAuthorization(env: ArchiveEnv, password: string) {
  const salt = randomBase64(16);
  const hash = await deriveAuthorizationHash(password, salt, env.AUTHORIZATION_PEPPER);
  await env.DB.prepare(
    "INSERT INTO app_settings (key, value_salt, value_hash, updated_at) VALUES ('authorization_password', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value_salt = excluded.value_salt, value_hash = excluded.value_hash, updated_at = excluded.updated_at",
  ).bind(salt, hash, nowIso()).run();
}

export async function nextCardId(db: D1Database) {
  const now = new Date();
  const month = String(now.getUTCMonth() + 1).padStart(2, "0");
  const year = String(now.getUTCFullYear()).slice(-2);
  const monthKey = `${now.getUTCFullYear()}-${month}`;
  const sequence = await db.prepare(
    "INSERT INTO monthly_card_sequences (month_key, last_sequence) VALUES (?, 1) ON CONFLICT(month_key) DO UPDATE SET last_sequence = last_sequence + 1 RETURNING last_sequence",
  ).bind(monthKey).first<{ last_sequence: number }>();
  if (!sequence) throw new Error("Unable to allocate card sequence");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const letters = new Uint8Array(2);
  crypto.getRandomValues(letters);
  return `${alphabet[letters[0] % 26]}${alphabet[letters[1] % 26]}-${year}${month}-${String(sequence.last_sequence).padStart(4, "0")}`;
}

export function isValidEncryptedPayload(value: unknown): value is EncryptedPayload {
  const data = value as Partial<EncryptedPayload>;
  if (data?.algorithm !== "AES-GCM-PBKDF2-SHA-256") return false;
  const keys: Array<keyof EncryptedPayload> = ["ciphertext", "contentIv", "accessSalt", "accessKeyIv", "accessKeyEnvelope", "editSalt", "editKeyIv", "editKeyEnvelope"];
  return keys.every((key) => {
    const field = data[key];
    if (typeof field !== "string" || field.length <= 7) return false;
    const cap = key === "ciphertext" ? MAX_CIPHERTEXT_LENGTH : MAX_ENCRYPTED_FIELD_LENGTH;
    return field.length <= cap;
  });
}

// =============================================================================
// Shared per-card credential-proof attempt limiting.
// One counter per (card, UTC day) in daily_card_access_usage, shared by every
// endpoint that verifies an access proof or an edit proof. Previously only
// open.ts enforced it, so the sibling endpoints were an unlimited oracle.
// =============================================================================

export const DAILY_PROOF_ATTEMPT_LIMIT = 99;
export const CONSECUTIVE_PROOF_FAILURE_LIMIT = 9;
export const PROOF_LOCK_MESSAGE = "已9次连续输错查询密码，当日查询次数已用完。";
export const EDIT_PROOF_LOCK_MESSAGE = "已多次连续输错编辑密码，当日尝试次数已用完。";
export const PROOF_DAILY_LIMIT_MESSAGE = "当日查询次数已用完。";

export function utcDay(iso: string) {
  return iso.slice(0, 10);
}

export function proofLimitUnavailable() {
  return json({ error: "凭证安全限制尚未就绪。请执行 migrations/0004_daily_card_access_limits.sql 后重试。" }, 503);
}

type ProofUsage = { total_attempts: number; consecutive_failures: number; locked_at: string | null };

export type ProofAttemptReservation =
  | { status: "reserved" }
  | { status: "locked" }
  | { status: "daily-limit" }
  | { status: "migration-missing" };

/** Consume one attempt from the shared per-card daily budget before a proof is checked. */
export async function reserveProofAttempt(db: D1Database, cardId: string, day: string): Promise<ProofAttemptReservation> {
  const current = nowIso();
  try {
    const result = await db.prepare(
      "INSERT INTO daily_card_access_usage (card_id, usage_date, total_attempts, consecutive_failures, locked_at, updated_at) VALUES (?, ?, 1, 0, NULL, ?) ON CONFLICT(card_id, usage_date) DO UPDATE SET total_attempts = total_attempts + 1, updated_at = excluded.updated_at WHERE daily_card_access_usage.total_attempts < ? AND daily_card_access_usage.locked_at IS NULL",
    ).bind(cardId, day, current, DAILY_PROOF_ATTEMPT_LIMIT).run();
    if (result.meta.changes) return { status: "reserved" };
  } catch {
    return { status: "migration-missing" };
  }
  const usage = await db.prepare("SELECT total_attempts, consecutive_failures, locked_at FROM daily_card_access_usage WHERE card_id = ? AND usage_date = ?").bind(cardId, day).first<ProofUsage>();
  const locked = Boolean(usage?.locked_at || (usage?.consecutive_failures || 0) >= CONSECUTIVE_PROOF_FAILURE_LIMIT);
  return { status: locked ? "locked" : "daily-limit" };
}

/** Record a failed proof check; locks the card for the rest of the UTC day at 9 consecutive failures. */
export async function recordProofFailure(db: D1Database, cardId: string, day: string) {
  const current = nowIso();
  await db.prepare(
    "UPDATE daily_card_access_usage SET consecutive_failures = consecutive_failures + 1, locked_at = CASE WHEN consecutive_failures + 1 >= ? THEN ? ELSE NULL END, updated_at = ? WHERE card_id = ? AND usage_date = ? AND locked_at IS NULL",
  ).bind(CONSECUTIVE_PROOF_FAILURE_LIMIT, current, current, cardId, day).run();
  const usage = await db.prepare("SELECT consecutive_failures, locked_at FROM daily_card_access_usage WHERE card_id = ? AND usage_date = ?").bind(cardId, day).first<ProofUsage>();
  return {
    locked: Boolean(usage?.locked_at || (usage?.consecutive_failures || 0) >= CONSECUTIVE_PROOF_FAILURE_LIMIT),
    consecutiveFailures: usage?.consecutive_failures || 0,
  };
}

/** A correct proof resets the consecutive-failure counter (daily total is unaffected). */
export async function resetProofFailures(db: D1Database, cardId: string, day: string) {
  await db.prepare("UPDATE daily_card_access_usage SET consecutive_failures = 0, updated_at = ? WHERE card_id = ? AND usage_date = ? AND locked_at IS NULL").bind(nowIso(), cardId, day).run().catch(() => undefined);
}

// =============================================================================
// Per-IP attempt limiting for admin / authorization / bootstrap endpoints.
// Only a SHA-256 hash of (pepper, scope, IP) is stored, never a plaintext IP.
// Requires migrations/0005_ip_attempt_limits.sql; if the table is missing the
// check fails open (previous behaviour) so a missing migration cannot lock
// the owner out of their own deployment.
// =============================================================================

export type IpAttemptOutcome = { allowed: boolean; retryAfterSeconds?: number };

export async function checkIpAttempt(env: ArchiveEnv, scope: string, request: Request, limit: number, windowSeconds: number): Promise<IpAttemptOutcome> {
  const forwarded = request.headers.get("x-forwarded-for") || "";
  const ip = request.headers.get("cf-connecting-ip") || forwarded.split(",")[0]?.trim() || "unknown";
  const pepper = env.AUTHORIZATION_PEPPER || "no-pepper-configured";
  const keyDigest = await crypto.subtle.digest("SHA-256", encoder.encode(`${pepper}:${scope}:${ip}`));
  const key = toBase64(keyDigest);
  const now = Date.now();
  const windowStart = new Date(Math.floor(now / 1000 / windowSeconds) * windowSeconds * 1000).toISOString();
  try {
    const result = await env.DB.prepare(
      "INSERT INTO ip_attempt_limits (ip_key, scope, window_start, attempts, updated_at) VALUES (?, ?, ?, 1, ?) ON CONFLICT(ip_key, scope, window_start) DO UPDATE SET attempts = attempts + 1, updated_at = excluded.updated_at WHERE ip_attempt_limits.attempts < ?",
    ).bind(key, scope, windowStart, new Date(now).toISOString(), limit).run();
    if (result.meta.changes) {
      // Best-effort prune of windows older than 7 days; never blocks the request.
      const cutoff = new Date(now - 7 * 86_400_000).toISOString();
      await env.DB.prepare("DELETE FROM ip_attempt_limits WHERE window_start < ?").bind(cutoff).run().catch(() => undefined);
      return { allowed: true };
    }
  } catch {
    return { allowed: true };
  }
  return { allowed: false, retryAfterSeconds: windowSeconds };
}
