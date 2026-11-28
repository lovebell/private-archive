import { checkIpAttempt, cleanExpired, json, nowIso, readJson, type ArchiveEnv, verifyAdminPassword } from "../../../_lib/archive";

import { auditBestEffort } from "../../../_lib/audit";

type AdminCardRow = {
  id: string;
  sender_name: string;
  recipient: string;
  recipient_email: string;
  max_views: number;
  viewed_count: number;
  activation_mode: "immediate" | "scheduled";
  activation_at: string;
  expires_at: string | null;
  self_destruct_mode: "day" | "week" | "month" | "year" | "never" | "custom";
  created_at: string;
  updated_at: string;
};

type AdminListPayload = { adminPassword?: string };

export const onRequestPost: PagesFunction<ArchiveEnv> = async ({ request, env }) => {
  const body = await readJson<AdminListPayload>(request);
  const ipAttempt = await checkIpAttempt(env, "admin", request, 10, 900);
  if (!ipAttempt.allowed) return json({ error: "后台尝试过于频繁，请稍后再试。" }, 429);
  if (!(await verifyAdminPassword(env, body?.adminPassword || ""))) {
    await auditBestEffort(env, { eventType: "admin.auth_failed", outcome: "failure", details: { reason: "credential_rejected" } });
    return json({ error: "后台管理密码不正确，或 Pages 尚未设置 ADMIN_PASSWORD。" }, 403);
  }
  await cleanExpired(env.DB);
  const result = await env.DB.prepare(`SELECT id, sender_name, recipient, recipient_email, max_views, viewed_count, activation_mode, activation_at, expires_at, self_destruct_mode, created_at, updated_at FROM messages ORDER BY created_at DESC LIMIT 500`).all<AdminCardRow>();
  const cards = result.results.map((row) => ({
    id: row.id,
    name: row.sender_name,
    recipient: row.recipient,
    recipientEmail: row.recipient_email,
    maxViews: row.max_views,
    viewed: row.viewed_count,
    activationMode: row.activation_mode,
    activationAt: row.activation_at,
    expiresAt: row.expires_at,
    selfDestructMode: row.self_destruct_mode,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  }));
  const now = nowIso();
  await auditBestEffort(env, { eventType: "admin.cards_read", outcome: "success", details: { targetCount: cards.length } });
  return json({
    cards,
    summary: {
      total: cards.length,
      active: cards.filter((card) => card.activationAt <= now && (!card.expiresAt || card.expiresAt > now) && card.viewed < card.maxViews).length,
      scheduled: cards.filter((card) => card.activationAt > now).length,
      exhausted: cards.filter((card) => card.viewed >= card.maxViews).length,
    },
  });
};
