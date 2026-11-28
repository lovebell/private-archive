import { auditBestEffort } from "../../../_lib/audit";
import { badRequest, cleanExpired, getMessage, json, nowIso, proofLimitUnavailable, readJson, recordProofFailure, reserveProofAttempt, resetProofFailures, safeId, type ArchiveEnv, unavailable, utcDay, PROOF_LOCK_MESSAGE } from "../../../_lib/archive";
import { sendEditPasswordRecovery, type MailDelivery } from "../../../_lib/mail";

type ResetPayload = {
  openProof?: string;
  editSalt?: string;
  editKeyIv?: string;
  editKeyEnvelope?: string;
  editProofSalt?: string;
  editProof?: string;
  deliveryEditPassword?: string;
};

function validMaterial(value: string | undefined, minLength = 8) {
  return typeof value === "string" && value.length >= minLength && value.length <= 4096;
}

export const onRequestPost: PagesFunction<ArchiveEnv> = async ({ request, env, params }) => {
  const id = safeId(params.id);
  const body = await readJson<ResetPayload>(request);
  if (!id || !body?.openProof || !validMaterial(body.editSalt) || !validMaterial(body.editKeyIv) || !validMaterial(body.editKeyEnvelope) || !validMaterial(body.editProofSalt) || !validMaterial(body.editProof) || !body.deliveryEditPassword || !/^\d{4}-\d{2}-\d{2}-\d{2}-\d{2}$/.test(body.deliveryEditPassword)) {
    if (id) await auditBestEffort(env, { eventType: "credential.reset_delivery", outcome: "failure", cardId: id, details: { reason: "invalid_request" } });
    return badRequest();
  }
  await cleanExpired(env.DB);
  const row = await getMessage(env.DB, id);
  if (!row) {
    await auditBestEffort(env, { eventType: "credential.reset_delivery", outcome: "failure", cardId: id, details: { reason: "unavailable" } });
    return unavailable();
  }
  // The access proof authorizes replacing the edit credential, so this
  // endpoint consumes from the same shared per-card attempt budget as
  // open.ts (previously unlimited, which allowed edit takeover by guessing).
  const day = utcDay(nowIso());
  const reservation = await reserveProofAttempt(env.DB, id, day);
  if (reservation.status === "migration-missing") return proofLimitUnavailable();
  if (reservation.status !== "reserved") {
    await auditBestEffort(env, { eventType: "credential.reset_delivery", outcome: "failure", cardId: id, details: { reason: reservation.status === "locked" ? "credential_lockout" : "daily_limit_reached" } });
    return json({ error: reservation.status === "locked" ? PROOF_LOCK_MESSAGE : "当日查询次数已用完。" }, 429);
  }
  if (row.access_proof !== body.openProof) {
    const failure = await recordProofFailure(env.DB, id, day);
    await auditBestEffort(env, { eventType: "credential.reset_delivery", outcome: "failure", cardId: id, details: { reason: failure.locked ? "credential_lockout" : "credential_rejected" } });
    if (failure.locked) return json({ error: PROOF_LOCK_MESSAGE }, 429);
    return unavailable();
  }
  await resetProofFailures(env.DB, id, day);
  if (!row.recipient_email) {
    await auditBestEffort(env, { eventType: "credential.reset_delivery", outcome: "failure", cardId: id, details: { reason: "mail_disabled" } });
    return json({ error: "此卡片未设置编辑凭证的接收邮箱，未更改编辑凭证。" }, 409);
  }

  const timestamp = nowIso();
  await env.DB.prepare(
    `UPDATE messages SET edit_salt = ?, edit_key_iv = ?, edit_key_envelope = ?, edit_proof_salt = ?, edit_proof = ?, last_edit_resend_at = ?, updated_at = ? WHERE id = ? AND access_proof = ?`,
  ).bind(body.editSalt, body.editKeyIv, body.editKeyEnvelope, body.editProofSalt, body.editProof, timestamp, timestamp, id, body.openProof).run();

  const homeUrl = new URL(request.url).origin;
  const mail: MailDelivery = await sendEditPasswordRecovery(env, { to: row.recipient_email, cardId: id, editPassword: body.deliveryEditPassword, homeUrl });
  if (mail.status !== "sent") {
    await env.DB.prepare(
      `UPDATE messages SET edit_salt = ?, edit_key_iv = ?, edit_key_envelope = ?, edit_proof_salt = ?, edit_proof = ?, last_edit_resend_at = ?, updated_at = ? WHERE id = ? AND access_proof = ? AND edit_proof = ?`,
    ).bind(row.edit_salt, row.edit_key_iv, row.edit_key_envelope, row.edit_proof_salt, row.edit_proof, row.last_edit_resend_at, row.updated_at, id, body.openProof, body.editProof).run();
  }
  const failureReason = mail.status === "quota-exhausted" ? "mail_quota_exhausted" : mail.status === "unconfigured" ? "mail_unconfigured" : mail.status === "failed" ? "mail_failed" : undefined;
  await auditBestEffort(env, { eventType: "credential.reset_delivery", outcome: mail.status === "sent" ? "success" : "failure", cardId: id, details: failureReason ? { reason: failureReason } : undefined });
  return json({ mail });
};
