import { bootstrapRecord, checkIpAttempt, cleanExpired, getMessage, json, safeId, type ArchiveEnv, unavailable } from "../../../_lib/archive";

const BOOTSTRAP_IP_LIMIT = 60;
const BOOTSTRAP_IP_WINDOW_SECONDS = 900;

/**
 * Unauthenticated bootstrap. Returns only the non-sensitive metadata and the
 * proof salts the browser needs to derive a credential proof client-side.
 * Sender name, recipient and recipient email are never returned here.
 * Proof salts stay public by protocol design (see bootstrapRecord); the
 * endpoint is per-IP rate-limited and every proof check behind it shares
 * the per-card daily attempt budget with a 9-failure lockout.
 */
export const onRequestGet: PagesFunction<ArchiveEnv> = async ({ request, env, params }) => {
  const id = safeId(params.id);
  if (!id) return unavailable();
  const ipAttempt = await checkIpAttempt(env, "bootstrap", request, BOOTSTRAP_IP_LIMIT, BOOTSTRAP_IP_WINDOW_SECONDS);
  if (!ipAttempt.allowed) return json({ error: "请求过于频繁，请稍后再试。" }, 429);
  await cleanExpired(env.DB);
  const row = await getMessage(env.DB, id);
  if (!row) return unavailable();
  return json({ card: bootstrapRecord(row), accessProofSalt: row.access_proof_salt, editProofSalt: row.edit_proof_salt });
};
