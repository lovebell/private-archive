import { auditBestEffort } from "../../../_lib/audit";
import { cleanExpired, encryptedPayload, getMessage, json, nowIso, proofLimitUnavailable, readJson, recordProofFailure, reserveProofAttempt, resetProofFailures, safeId, type ArchiveEnv, unavailable, utcDay, PROOF_LOCK_MESSAGE } from "../../../_lib/archive";

type RecoveryBootstrapPayload = { openProof?: string };

/** Returns only ciphertext and existing key envelopes after an access-proof check; it never consumes a view. */
export const onRequestPost: PagesFunction<ArchiveEnv> = async ({ request, env, params }) => {
  const id = safeId(params.id);
  const body = await readJson<RecoveryBootstrapPayload>(request);
  if (!id || !body?.openProof) {
    if (id) await auditBestEffort(env, { eventType: "credential.reset_authorize", outcome: "failure", cardId: id, details: { reason: "invalid_request" } });
    return unavailable();
  }
  await cleanExpired(env.DB);
  const row = await getMessage(env.DB, id);
  if (!row) {
    await auditBestEffort(env, { eventType: "credential.reset_authorize", outcome: "failure", cardId: id, details: { reason: "unavailable" } });
    return unavailable();
  }
  // The access proof is verified here too, so this endpoint consumes from the
  // same shared per-card attempt budget as open.ts (previously unlimited).
  const day = utcDay(nowIso());
  const reservation = await reserveProofAttempt(env.DB, id, day);
  if (reservation.status === "migration-missing") return proofLimitUnavailable();
  if (reservation.status !== "reserved") {
    await auditBestEffort(env, { eventType: "credential.reset_authorize", outcome: "failure", cardId: id, details: { reason: reservation.status === "locked" ? "credential_lockout" : "daily_limit_reached" } });
    return json({ error: reservation.status === "locked" ? PROOF_LOCK_MESSAGE : "当日查询次数已用完。" }, 429);
  }
  if (row.access_proof !== body.openProof) {
    const failure = await recordProofFailure(env.DB, id, day);
    await auditBestEffort(env, { eventType: "credential.reset_authorize", outcome: "failure", cardId: id, details: { reason: failure.locked ? "credential_lockout" : "credential_rejected" } });
    if (failure.locked) return json({ error: PROOF_LOCK_MESSAGE }, 429);
    return unavailable();
  }
  await resetProofFailures(env.DB, id, day);
  if (!row.recipient_email) {
    await auditBestEffort(env, { eventType: "credential.reset_authorize", outcome: "failure", cardId: id, details: { reason: "mail_disabled" } });
    return json({ error: "此卡片未设置编辑凭证的接收邮箱，无法通过邮件重置。请使用创建时保存的编辑密码。" }, 409);
  }
  await auditBestEffort(env, { eventType: "credential.reset_authorize", outcome: "success", cardId: id });
  return json({ encrypted: encryptedPayload(row) });
};
