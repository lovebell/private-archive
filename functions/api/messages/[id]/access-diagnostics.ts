import { cleanExpired, getMessage, json, nowIso, proofLimitUnavailable, readJson, recordProofFailure, reserveProofAttempt, resetProofFailures, safeId, type ArchiveEnv, unavailable, utcDay, EDIT_PROOF_LOCK_MESSAGE, PROOF_LOCK_MESSAGE } from "../../../_lib/archive";

type DiagnosticsPayload = { editProof?: string; accessProof?: string };

export const onRequestPost: PagesFunction<ArchiveEnv> = async ({ request, env, params }) => {
  const id = safeId(params.id);
  const body = await readJson<DiagnosticsPayload>(request);
  if (!id || !body?.editProof || !body.accessProof) return unavailable();
  await cleanExpired(env.DB);
  const row = await getMessage(env.DB, id);
  if (!row) return unavailable();
  // Both proofs are checked here, so this endpoint consumes from the same
  // shared per-card attempt budget as open.ts (previously unlimited, which
  // made the accessProofMatches boolean a free guessing oracle).
  const day = utcDay(nowIso());
  const reservation = await reserveProofAttempt(env.DB, id, day);
  if (reservation.status === "migration-missing") return proofLimitUnavailable();
  if (reservation.status !== "reserved") {
    return json({ error: reservation.status === "locked" ? EDIT_PROOF_LOCK_MESSAGE : "当日尝试次数已用完。" }, 429);
  }
  if (row.edit_proof !== body.editProof) {
    const failure = await recordProofFailure(env.DB, id, day);
    if (failure.locked) return json({ error: EDIT_PROOF_LOCK_MESSAGE }, 429);
    return unavailable();
  }
  if (row.access_proof !== body.accessProof) {
    const failure = await recordProofFailure(env.DB, id, day);
    if (failure.locked) return json({ error: PROOF_LOCK_MESSAGE }, 429);
    const now = nowIso();
    return json({
      accessProofMatches: false,
      activationReady: row.activation_at <= now,
      expired: Boolean(row.expires_at && row.expires_at <= now),
      remainingViews: Math.max(0, row.max_views - row.viewed_count),
      updatedAt: row.updated_at,
      material: {
        accessSaltLength: row.access_salt.length,
        accessKeyIvLength: row.access_key_iv.length,
        accessKeyEnvelopeLength: row.access_key_envelope.length,
        accessProofSaltLength: row.access_proof_salt.length,
      },
    });
  }
  await resetProofFailures(env.DB, id, day);
  const now = nowIso();
  const activationReady = row.activation_at <= now;
  const expired = Boolean(row.expires_at && row.expires_at <= now);
  const remainingViews = Math.max(0, row.max_views - row.viewed_count);
  return json({
    accessProofMatches: true,
    activationReady,
    expired,
    remainingViews,
    updatedAt: row.updated_at,
    material: {
      accessSaltLength: row.access_salt.length,
      accessKeyIvLength: row.access_key_iv.length,
      accessKeyEnvelopeLength: row.access_key_envelope.length,
      accessProofSaltLength: row.access_proof_salt.length,
    },
  });
};
