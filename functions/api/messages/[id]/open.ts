import { cleanExpired, encryptedPayload, getMessage, json, nowIso, openRecord, proofLimitUnavailable, readJson, recordProofFailure, reserveProofAttempt, resetProofFailures, safeId, type ArchiveEnv, unavailable, utcDay, CONSECUTIVE_PROOF_FAILURE_LIMIT, PROOF_DAILY_LIMIT_MESSAGE, PROOF_LOCK_MESSAGE } from "../../../_lib/archive";
import { auditBestEffort } from "../../../_lib/audit";

const WARNING_FAILURE_LIMIT = 3;
const CREDENTIAL_WARNING_MESSAGE = "已3次连续输错查询密码，请确认查询密码是六位数字。";

function rateLimited(message: string) {
  return json({ error: message }, 429);
}

export const onRequestPost: PagesFunction<ArchiveEnv> = async ({ request, env, params }) => {
  const id = safeId(params.id);
  const body = await readJson<{ openProof?: string }>(request);
  if (!id || !body?.openProof) {
    if (id) await auditBestEffort(env, { eventType: "access.open", outcome: "failure", cardId: id, details: { reason: "invalid_request" } });
    return unavailable();
  }
  await cleanExpired(env.DB);
  const current = nowIso();
  const day = utcDay(current);
  const rowBeforeAttempt = await getMessage(env.DB, id);
  if (!rowBeforeAttempt) {
    await auditBestEffort(env, { eventType: "access.open", outcome: "failure", cardId: id, details: { reason: "unavailable" } });
    return unavailable();
  }

  // Shared per-card attempt budget (daily_card_access_usage): the same
  // counter is now consumed by every endpoint that verifies a proof.
  const reservation = await reserveProofAttempt(env.DB, id, day);
  if (reservation.status === "migration-missing") return proofLimitUnavailable();
  if (reservation.status !== "reserved") {
    const locked = reservation.status === "locked";
    await auditBestEffort(env, { eventType: "access.open", outcome: "failure", cardId: id, details: { reason: locked ? "credential_lockout" : "daily_limit_reached" } });
    return rateLimited(locked ? PROOF_LOCK_MESSAGE : PROOF_DAILY_LIMIT_MESSAGE);
  }

  if (rowBeforeAttempt.access_proof !== body.openProof) {
    const failure = await recordProofFailure(env.DB, id, day);
    await auditBestEffort(env, { eventType: "access.open", outcome: "failure", cardId: id, details: { reason: failure.locked ? "credential_lockout" : "credential_rejected" } });
    if (failure.locked) return rateLimited(PROOF_LOCK_MESSAGE);
    if (rowBeforeAttempt.access_password_format === "six-digit" && failure.consecutiveFailures >= WARNING_FAILURE_LIMIT) return json({ error: CREDENTIAL_WARNING_MESSAGE }, 401);
    return unavailable();
  }
  await resetProofFailures(env.DB, id, day);

  const changed = await env.DB.prepare("UPDATE messages SET viewed_count = viewed_count + 1, updated_at = ? WHERE id = ? AND access_proof = ? AND viewed_count < max_views AND activation_at <= ? AND (expires_at IS NULL OR expires_at > ?)").bind(current, id, body.openProof, current, current).run();
  if (!changed.meta.changes) {
    await auditBestEffort(env, { eventType: "access.open", outcome: "failure", cardId: id, details: { reason: "unavailable" } });
    return unavailable();
  }
  const row = await getMessage(env.DB, id);
  if (!row) {
    await auditBestEffort(env, { eventType: "access.open", outcome: "failure", cardId: id, details: { reason: "unavailable" } });
    return unavailable();
  }
  await auditBestEffort(env, { eventType: "access.open", outcome: "success", cardId: id });
  return json({ card: openRecord(row), encrypted: encryptedPayload(row) });
};
