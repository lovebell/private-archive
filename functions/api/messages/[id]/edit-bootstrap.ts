import { cleanExpired, encryptedPayload, getMessage, json, nowIso, proofLimitUnavailable, publicRecord, readJson, recordProofFailure, reserveProofAttempt, resetProofFailures, safeId, type ArchiveEnv, unavailable, utcDay, EDIT_PROOF_LOCK_MESSAGE } from "../../../_lib/archive";
import { auditBestEffort } from "../../../_lib/audit";

export const onRequestPost: PagesFunction<ArchiveEnv> = async ({ request, env, params }) => {
  const id = safeId(params.id);
  const body = await readJson<{ editProof?: string }>(request);
  if (!id || !body?.editProof) {
    if (id) await auditBestEffort(env, { eventType: "edit.verify", outcome: "failure", cardId: id, details: { reason: "invalid_request" } });
    return unavailable();
  }
  await cleanExpired(env.DB);
  const row = await getMessage(env.DB, id);
  if (!row) {
    await auditBestEffort(env, { eventType: "edit.verify", outcome: "failure", cardId: id, details: { reason: "unavailable" } });
    return unavailable();
  }
  // The edit proof is verified here, so this endpoint consumes from the same
  // shared per-card attempt budget as open.ts (previously unlimited).
  const day = utcDay(nowIso());
  const reservation = await reserveProofAttempt(env.DB, id, day);
  if (reservation.status === "migration-missing") return proofLimitUnavailable();
  if (reservation.status !== "reserved") {
    await auditBestEffort(env, { eventType: "edit.verify", outcome: "failure", cardId: id, details: { reason: reservation.status === "locked" ? "credential_lockout" : "daily_limit_reached" } });
    return json({ error: reservation.status === "locked" ? EDIT_PROOF_LOCK_MESSAGE : "当日尝试次数已用完。" }, 429);
  }
  if (row.edit_proof !== body.editProof) {
    const failure = await recordProofFailure(env.DB, id, day);
    await auditBestEffort(env, { eventType: "edit.verify", outcome: "failure", cardId: id, details: { reason: failure.locked ? "credential_lockout" : "credential_rejected" } });
    if (failure.locked) return json({ error: EDIT_PROOF_LOCK_MESSAGE }, 429);
    return unavailable();
  }
  await resetProofFailures(env.DB, id, day);
  await auditBestEffort(env, { eventType: "edit.verify", outcome: "success", cardId: id });
  return json({ card: publicRecord(row), encrypted: encryptedPayload(row) });
};
