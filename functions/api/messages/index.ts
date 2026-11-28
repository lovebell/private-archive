import { badRequest, checkIpAttempt, cleanExpired, isEmail, isIsoDate, isValidEncryptedPayload, json, nextCardId, nowIso, publicRecord, readJson, type ArchiveEnv, type EncryptedPayload, type MessageRow, verifyAuthorization } from "../../_lib/archive";

type CreatePayload = {
  name?: string;
  recipient?: string;
  recipientEmail?: string;
  encrypted?: EncryptedPayload;
  accessProof?: string;
  accessProofSalt?: string;
  accessPasswordFormat?: "six-digit";
  editProof?: string;
  editProofSalt?: string;
  maxViews?: number;
  activationMode?: "immediate" | "scheduled";
  activationAt?: string;
  selfDestructMode?: "day" | "week" | "month" | "year" | "never" | "custom";
  expiresAt?: string | null;
  authorizationPassword?: string;
};

const allowedDestruct = new Set(["day", "week", "month", "year", "never", "custom"]);

// NOTE: the unauthenticated GET list endpoint was removed (2026-11-28 security
// fix). It returned every card's recipient name and email to any visitor.
// The home page no longer fetches a remote archive index; cards are opened
// by ID via bootstrap, and the counts shown are session-local.
export const onRequestPost: PagesFunction<ArchiveEnv> = async ({ request, env }) => {
  const body = await readJson<CreatePayload>(request);
  const recipientEmail = body?.recipientEmail?.trim() || "";
  if (!body || !isValidEncryptedPayload(body.encrypted) || !body.recipient?.trim() || (recipientEmail && !isEmail(recipientEmail)) || !body.accessProof || !body.accessProofSalt || body.accessPasswordFormat !== "six-digit" || !body.editProof || !body.editProofSalt) return badRequest("编辑凭证接收邮箱仅可填写自己的有效邮箱，或留空。");
  if (!Number.isInteger(body.maxViews) || !body.maxViews || body.maxViews < 1 || body.maxViews > 99) return badRequest("查看次数必须为 1 至 99 之间的整数。");
  if (body.activationMode !== "immediate" && body.activationMode !== "scheduled") return badRequest("生效方式不正确。");
  if (!body.activationAt || !isIsoDate(body.activationAt) || (body.activationMode === "scheduled" && new Date(body.activationAt).getTime() <= Date.now())) return badRequest("生效时间不正确。");
  if (!body.selfDestructMode || !allowedDestruct.has(body.selfDestructMode)) return badRequest("自毁设置不正确。");
  if (body.selfDestructMode === "never" ? body.expiresAt !== null : !body.expiresAt || !isIsoDate(body.expiresAt) || new Date(body.expiresAt).getTime() <= new Date(body.activationAt).getTime()) return badRequest("自毁时间不正确。");
  const ipAttempt = await checkIpAttempt(env, "authorization", request, 20, 900);
  if (!ipAttempt.allowed) return json({ error: "授权尝试过于频繁，请稍后再试。" }, 429);
  if (!(await verifyAuthorization(env, body.authorizationPassword || ""))) return json({ error: "授权密码不正确。" }, 403);

  await cleanExpired(env.DB);
  const id = await nextCardId(env.DB);
  const timestamp = nowIso();
  await env.DB.prepare(`INSERT INTO messages (
    id, sender_name, recipient, recipient_email, content_ciphertext, content_iv, access_salt, access_key_iv, access_key_envelope,
    edit_salt, edit_key_iv, edit_key_envelope, access_proof_salt, access_proof, edit_proof_salt, edit_proof,
    max_views, viewed_count, activation_mode, activation_at, expires_at, self_destruct_mode, access_password_format, created_at, updated_at
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?)`)
    .bind(id, (body.name || "匿名").trim().slice(0, 20), body.recipient.trim().slice(0, 20), recipientEmail.toLowerCase(), body.encrypted.ciphertext, body.encrypted.contentIv, body.encrypted.accessSalt, body.encrypted.accessKeyIv, body.encrypted.accessKeyEnvelope, body.encrypted.editSalt, body.encrypted.editKeyIv, body.encrypted.editKeyEnvelope, body.accessProofSalt, body.accessProof, body.editProofSalt, body.editProof, body.maxViews, body.activationMode, new Date(body.activationAt).toISOString(), body.expiresAt ? new Date(body.expiresAt).toISOString() : null, body.selfDestructMode, body.accessPasswordFormat, timestamp, timestamp)
    .run();
  const row = await env.DB.prepare("SELECT * FROM messages WHERE id = ?").bind(id).first<MessageRow>();
  return json({ card: row ? publicRecord(row) : { id } }, 201);
};
