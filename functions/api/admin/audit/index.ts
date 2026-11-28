import { auditBestEffort, parseAuditDetails } from "../../../_lib/audit";
import { checkIpAttempt, json, nowIso, readJson, type ArchiveEnv, verifyAdminPassword } from "../../../_lib/archive";

type AuditQuery = { adminPassword?: string; eventType?: string; cursor?: number };
const EVENT_TYPES = new Set(["access.open", "edit.verify", "edit.save", "edit.delete", "credential.reset_authorize", "credential.reset_delivery", "admin.cards_read", "admin.batch", "admin.audit_read", "admin.auth_failed"]);
const RETENTION_DAYS = 90;
const AUDIT_UNAVAILABLE_MESSAGE = "安全审计日志尚未就绪。请在生产 D1 执行 migrations/0003_security_audit_log.sql 后重新部署。";

export const onRequestPost: PagesFunction<ArchiveEnv> = async ({ request, env }) => {
  const body = await readJson<AuditQuery>(request);
  const ipAttempt = await checkIpAttempt(env, "admin", request, 10, 900);
  if (!ipAttempt.allowed) return json({ error: "后台尝试过于频繁，请稍后再试。" }, 429);
  if (!(await verifyAdminPassword(env, body?.adminPassword || ""))) {
    await auditBestEffort(env, { eventType: "admin.auth_failed", outcome: "failure", details: { reason: "credential_rejected" } });
    return json({ error: "后台管理密码不正确，或 Pages 尚未设置 ADMIN_PASSWORD。" }, 403);
  }

  try {
    const cutoff = new Date(Date.now() - RETENTION_DAYS * 86_400_000).toISOString();
    await env.DB.prepare("DELETE FROM security_audit_events WHERE created_at < ?").bind(cutoff).run();
    const eventType = EVENT_TYPES.has(body?.eventType || "") ? body!.eventType! : null;
    const cursor = Number.isInteger(body?.cursor) && (body?.cursor || 0) > 0 ? body!.cursor! : null;
    const clauses = ["1 = 1"];
    const bindings: Array<string | number> = [];
    if (eventType) { clauses.push("event_type = ?"); bindings.push(eventType); }
    if (cursor) { clauses.push("id < ?"); bindings.push(cursor); }
    bindings.push(50);
    const result = await env.DB.prepare(`SELECT id, created_at, event_type, outcome, card_id, details_json FROM security_audit_events WHERE ${clauses.join(" AND ")} ORDER BY id DESC LIMIT ?`).bind(...bindings).all<{ id: number; created_at: string; event_type: string; outcome: "success" | "failure"; card_id: string | null; details_json: string | null }>();
    const events = result.results.map((row) => ({
      id: row.id,
      createdAt: row.created_at,
      eventType: row.event_type,
      outcome: row.outcome,
      cardId: row.card_id,
      details: parseAuditDetails(row.details_json),
    }));
    await auditBestEffort(env, { eventType: "admin.audit_read", outcome: "success", details: { targetCount: events.length } });
    return json({ events, nextCursor: events.length === 50 ? events[events.length - 1].id : null, retainedSince: cutoff, serverTime: nowIso() });
  } catch {
    return json({ error: AUDIT_UNAVAILABLE_MESSAGE }, 503);
  }
};
