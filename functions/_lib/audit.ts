import { nowIso, type ArchiveEnv } from "./archive";

export type AuditEventType =
  | "access.open"
  | "edit.verify"
  | "edit.save"
  | "edit.delete"
  | "credential.reset_authorize"
  | "credential.reset_delivery"
  | "admin.cards_read"
  | "admin.batch"
  | "admin.audit_read"
  | "admin.auth_failed";

export type AuditOutcome = "success" | "failure";

export type SafeAuditDetails = {
  reason?: "invalid_request" | "credential_rejected" | "unavailable" | "daily_limit_reached" | "credential_lockout" | "mail_disabled" | "mail_unconfigured" | "mail_quota_exhausted" | "mail_failed";
  action?: "activate" | "set-max-views" | "delete";
  targetCount?: number;
  affected?: number;
  maxViews?: number;
};

export type AuditEvent = {
  eventType: AuditEventType;
  outcome: AuditOutcome;
  cardId?: string | null;
  details?: SafeAuditDetails;
};

const REASONS = new Set<NonNullable<SafeAuditDetails["reason"]>>(["invalid_request", "credential_rejected", "unavailable", "daily_limit_reached", "credential_lockout", "mail_disabled", "mail_unconfigured", "mail_quota_exhausted", "mail_failed"]);
const ACTIONS = new Set<NonNullable<SafeAuditDetails["action"]>>(["activate", "set-max-views", "delete"]);

function safeCount(value: unknown) {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 99_999 ? value : undefined;
}

/** Returns only allowlisted operational fields; it intentionally drops all unknown JSON keys. */
export function sanitizeAuditDetails(value: unknown): SafeAuditDetails | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const raw = value as Record<string, unknown>;
  const details: SafeAuditDetails = {};
  if (typeof raw.reason === "string" && REASONS.has(raw.reason as NonNullable<SafeAuditDetails["reason"]>)) details.reason = raw.reason as SafeAuditDetails["reason"];
  if (typeof raw.action === "string" && ACTIONS.has(raw.action as NonNullable<SafeAuditDetails["action"]>)) details.action = raw.action as SafeAuditDetails["action"];
  const targetCount = safeCount(raw.targetCount);
  const affected = safeCount(raw.affected);
  const maxViews = safeCount(raw.maxViews);
  if (targetCount !== undefined) details.targetCount = targetCount;
  if (affected !== undefined) details.affected = affected;
  if (maxViews !== undefined) details.maxViews = maxViews;
  return Object.keys(details).length ? details : null;
}

export function parseAuditDetails(raw: string | null) {
  if (!raw) return null;
  try {
    return sanitizeAuditDetails(JSON.parse(raw));
  } catch {
    return null;
  }
}

/** Best-effort audit write. It must never change a card, credential, or access decision if logging fails. */
export async function recordAuditEvent(env: ArchiveEnv, event: AuditEvent) {
  const cleanDetails = sanitizeAuditDetails(event.details);
  const details = cleanDetails ? JSON.stringify(cleanDetails) : null;
  await env.DB.prepare(
    "INSERT INTO security_audit_events (created_at, event_type, outcome, card_id, details_json) VALUES (?, ?, ?, ?, ?)",
  ).bind(nowIso(), event.eventType, event.outcome, event.cardId || null, details).run();
}

export function auditBestEffort(env: ArchiveEnv, event: AuditEvent) {
  return recordAuditEvent(env, event).catch(() => undefined);
}
