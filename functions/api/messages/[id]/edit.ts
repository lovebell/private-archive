import { badRequest, cleanExpired, getMessage, isIsoDate, isValidEncryptedPayload, json, nowIso, proofLimitUnavailable, publicRecord, readJson, recordProofFailure, reserveProofAttempt, resetProofFailures, safeId, type ArchiveEnv, type EncryptedPayload, unavailable, utcDay, EDIT_PROOF_LOCK_MESSAGE } from "../../../_lib/archive";
import { auditBestEffort } from "../../../_lib/audit";

type EditPayload = { editProof?: string; encrypted?: EncryptedPayload; maxViews?: number; activationMode?: "immediate" | "scheduled"; activationAt?: string; selfDestructMode?: string; expiresAt?: string | null; accessProof?: string; accessProofSalt?: string; accessPasswordFormat?: "six-digit" };

export const onRequestPost: PagesFunction<ArchiveEnv> = async ({ request, env, params }) => {
  const id = safeId(params.id);
  const body = await readJson<EditPayload>(request);
  if (!id || !body?.editProof || !isValidEncryptedPayload(body.encrypted) || !Number.isInteger(body.maxViews) || !body.maxViews || body.maxViews < 1 || body.maxViews > 99 || (body.activationMode !== "immediate" && body.activationMode !== "scheduled") || !body.activationAt || !isIsoDate(body.activationAt)) {
    if (id) await auditBestEffort(env, { eventType: "edit.save", outcome: "failure", cardId: id, details: { reason: "invalid_request" } });
    return badRequest();
  }
  if (Boolean(body.accessProof) !== Boolean(body.accessProofSalt) || (body.accessProof && body.accessPasswordFormat !== "six-digit")) return badRequest("查询密码更新不完整或格式不正确。");
  if (body.activationMode === "scheduled" && new Date(body.activationAt).getTime() <= Date.now()) return badRequest("生效时间不正确。");
  if (body.expiresAt && (!isIsoDate(body.expiresAt) || new Date(body.expiresAt).getTime() <= new Date(body.activationAt).getTime())) return badRequest("自毁时间不正确。");
  await cleanExpired(env.DB);
  const existing = await getMessage(env.DB, id);
  if (!existing) {
    await auditBestEffort(env, { eventType: "edit.save", outcome: "failure", cardId: id, details: { reason: "unavailable" } });
    return unavailable();
  }
  // Saving an edit only requires the edit proof, so this endpoint consumes
  // from the same shared per-card attempt budget as open.ts (previously
  // unlimited, which allowed guessing the edit credential to rewrite cards).
  const day = utcDay(nowIso());
  const reservation = await reserveProofAttempt(env.DB, id, day);
  if (reservation.status === "migration-missing") return proofLimitUnavailable();
  if (reservation.status !== "reserved") {
    await auditBestEffort(env, { eventType: "edit.save", outcome: "failure", cardId: id, details: { reason: reservation.status === "locked" ? "credential_lockout" : "daily_limit_reached" } });
    return json({ error: reservation.status === "locked" ? EDIT_PROOF_LOCK_MESSAGE : "当日尝试次数已用完。" }, 429);
  }
  if (existing.edit_proof !== body.editProof) {
    const failure = await recordProofFailure(env.DB, id, day);
    await auditBestEffort(env, { eventType: "edit.save", outcome: "failure", cardId: id, details: { reason: failure.locked ? "credential_lockout" : "credential_rejected" } });
    if (failure.locked) return json({ error: EDIT_PROOF_LOCK_MESSAGE }, 429);
    return unavailable();
  }
  await resetProofFailures(env.DB, id, day);
  if (body.maxViews < existing.viewed_count) {
    await auditBestEffort(env, { eventType: "edit.save", outcome: "failure", cardId: id, details: { reason: "credential_rejected" } });
    return unavailable();
  }
  const timestamp = nowIso();
  const result = await env.DB.prepare(`UPDATE messages SET content_ciphertext = ?, content_iv = ?, access_salt = ?, access_key_iv = ?, access_key_envelope = ?, edit_salt = ?, edit_key_iv = ?, edit_key_envelope = ?, access_proof_salt = COALESCE(?, access_proof_salt), access_proof = COALESCE(?, access_proof), access_password_format = CASE WHEN ? IS NOT NULL THEN ? ELSE access_password_format END, max_views = ?, activation_mode = ?, activation_at = ?, expires_at = ?, self_destruct_mode = ?, updated_at = ? WHERE id = ? AND edit_proof = ?`)
    .bind(body.encrypted.ciphertext, body.encrypted.contentIv, body.encrypted.accessSalt, body.encrypted.accessKeyIv, body.encrypted.accessKeyEnvelope, body.encrypted.editSalt, body.encrypted.editKeyIv, body.encrypted.editKeyEnvelope, body.accessProofSalt || null, body.accessProof || null, body.accessProof || null, body.accessPasswordFormat || null, body.maxViews, body.activationMode, new Date(body.activationAt).toISOString(), body.expiresAt ? new Date(body.expiresAt).toISOString() : null, body.selfDestructMode || "never", timestamp, id, body.editProof)
    .run();
  if (!result.meta.changes) {
    await auditBestEffort(env, { eventType: "edit.save", outcome: "failure", cardId: id, details: { reason: "unavailable" } });
    return unavailable();
  }
  const row = await getMessage(env.DB, id);
  await auditBestEffort(env, { eventType: "edit.save", outcome: row ? "success" : "failure", cardId: id, details: row ? undefined : { reason: "unavailable" } });
  return row ? json({ card: publicRecord(row) }) : unavailable();
};
