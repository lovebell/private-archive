import { badRequest, checkIpAttempt, cleanExpired, json, nowIso, readJson, safeId, type ArchiveEnv, verifyAdminPassword } from "../../../_lib/archive";

import { auditBestEffort } from "../../../_lib/audit";

type BatchPayload = {
  adminPassword?: string;
  ids?: string[];
  action?: "activate" | "set-max-views" | "delete";
  maxViews?: number;
};

function activationExpiry(mode: string, now: Date) {
  const next = new Date(now);
  if (mode === "day") next.setDate(next.getDate() + 1);
  if (mode === "week") next.setDate(next.getDate() + 7);
  if (mode === "month") next.setMonth(next.getMonth() + 1);
  if (mode === "year") next.setFullYear(next.getFullYear() + 1);
  return ["day", "week", "month", "year"].includes(mode) ? next.toISOString() : null;
}

export const onRequestPost: PagesFunction<ArchiveEnv> = async ({ request, env }) => {
  const body = await readJson<BatchPayload>(request);
  const ipAttempt = await checkIpAttempt(env, "admin", request, 10, 900);
  if (!ipAttempt.allowed) return json({ error: "后台尝试过于频繁，请稍后再试。" }, 429);
  if (!(await verifyAdminPassword(env, body?.adminPassword || ""))) {
    await auditBestEffort(env, { eventType: "admin.auth_failed", outcome: "failure", details: { reason: "credential_rejected" } });
    return json({ error: "后台管理密码不正确，或 Pages 尚未设置 ADMIN_PASSWORD。" }, 403);
  }
  const ids = [...new Set((body?.ids || []).map((value) => safeId(value)).filter((value): value is string => Boolean(value)))].slice(0, 100);
  if (!ids.length || !body?.action) return badRequest("请选择至少一张有效卡片和一项操作。");
  if (body.action === "set-max-views" && (!Number.isInteger(body.maxViews) || !body.maxViews || body.maxViews < 1 || body.maxViews > 99)) return badRequest("查看次数必须为 1 至 99 之间的整数。");
  await cleanExpired(env.DB);
  const placeholders = ids.map(() => "?").join(", ");
  const timestamp = nowIso();
  let affected = 0;
  if (body.action === "delete") {
    const result = await env.DB.prepare(`DELETE FROM messages WHERE id IN (${placeholders})`).bind(...ids).run();
    affected = result.meta.changes || 0;
  } else if (body.action === "set-max-views") {
    const result = await env.DB.prepare(`UPDATE messages SET max_views = CASE WHEN viewed_count <= ? THEN ? ELSE max_views END, updated_at = ? WHERE id IN (${placeholders})`).bind(body.maxViews!, body.maxViews!, timestamp, ...ids).run();
    affected = result.meta.changes || 0;
  } else {
    const activationAt = new Date();
    const result = await env.DB.prepare(`UPDATE messages SET activation_mode = 'immediate', activation_at = ?, expires_at = CASE self_destruct_mode WHEN 'day' THEN ? WHEN 'week' THEN ? WHEN 'month' THEN ? WHEN 'year' THEN ? WHEN 'never' THEN NULL ELSE expires_at END, updated_at = ? WHERE id IN (${placeholders})`).bind(
      activationAt.toISOString(),
      activationExpiry("day", activationAt),
      activationExpiry("week", activationAt),
      activationExpiry("month", activationAt),
      activationExpiry("year", activationAt),
      timestamp,
      ...ids,
    ).run();
    affected = result.meta.changes || 0;
  }
  await auditBestEffort(env, { eventType: "admin.batch", outcome: "success", details: { action: body.action, targetCount: ids.length, affected, ...(body.action === "set-max-views" ? { maxViews: body.maxViews } : {}) } });
  return json({ affected });
};
