/**
 * Production storage adapter for 私语档案.
 * Security: browser sends only ciphertext, wrapped keys and PBKDF2-derived credential proofs; plaintext and passwords never enter this API.
 */
import type { EncryptedCardPayload } from "@/lib/cardCrypto";

export type ActivationMode = "immediate" | "scheduled";
export type SelfDestructMode = "day" | "week" | "month" | "year" | "never" | "custom";

export type RemoteCard = {
  id: string;
  name: string;
  recipient: string;
  recipientEmail: string;
  maxViews: number;
  viewed: number;
  activationMode: ActivationMode;
  activationAt: string;
  selfDestructMode: SelfDestructMode;
  expiresAt: string | null;
  accessPasswordFormat?: "legacy" | "six-digit";
  createdAt: string;
  updatedAt: string;
};

/**
 * Record returned by the unauthenticated bootstrap endpoint: only the
 * non-sensitive metadata and the proof salts needed to derive a credential
 * proof. No sender name, recipient or recipient email.
 */
export type BootstrapCard = {
  id: string;
  maxViews: number;
  viewed: number;
  activationMode: ActivationMode;
  activationAt: string;
  selfDestructMode: SelfDestructMode;
  expiresAt: string | null;
  accessPasswordFormat?: "legacy" | "six-digit";
  createdAt: string;
  updatedAt: string;
};

export type AdminArchiveSummary = { total: number; active: number; scheduled: number; exhausted: number };

export type SecurityAuditEvent = {
  id: number;
  createdAt: string;
  eventType: "access.open" | "edit.verify" | "edit.save" | "edit.delete" | "credential.reset_authorize" | "credential.reset_delivery" | "admin.cards_read" | "admin.batch" | "admin.audit_read" | "admin.auth_failed";
  outcome: "success" | "failure";
  cardId: string | null;
  details: { reason?: string; action?: string; targetCount?: number; affected?: number; maxViews?: number } | null;
};

export type MailDeliveryStatus =
  | { status: "sent"; sentToday: number }
  | { status: "quota-exhausted"; sentToday: number }
  | { status: "unconfigured" }
  | { status: "failed" }
  | { status: "not-requested" };

export type CreateRemoteCard = Omit<RemoteCard, "id" | "viewed" | "createdAt" | "updatedAt"> & {
  encrypted: EncryptedCardPayload;
  accessProof: string;
  accessProofSalt: string;
  accessPasswordFormat: "six-digit";
  editProof: string;
  editProofSalt: string;
  authorizationPassword: string;
};

export class ArchiveApiError extends Error {
  constructor(message: string, public readonly status: number) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    cache: "no-store",
  });
  if (response.status === 204) return undefined as T;
  const payload = (await response.json().catch(() => ({}))) as { error?: string } & T;
  if (!response.ok) throw new ArchiveApiError(payload.error || "卡片不可用或凭证无效。", response.status);
  return payload;
}

export const archiveApi = {
  // NOTE: the unauthenticated GET /api/messages list was removed (2026-11-28
  // security fix); the home page no longer fetches a remote archive index.
  create: async (payload: CreateRemoteCard) => (await request<{ card: RemoteCard }>("/api/messages", { method: "POST", body: JSON.stringify(payload) })).card,
  recoveryBootstrap: (id: string, openProof: string) => request<{ encrypted: EncryptedCardPayload }>(`/api/messages/${encodeURIComponent(id)}/recover-bootstrap`, { method: "POST", body: JSON.stringify({ openProof }) }),
  resetEditPassword: (id: string, payload: { openProof: string; editSalt: string; editKeyIv: string; editKeyEnvelope: string; editProofSalt: string; editProof: string; deliveryEditPassword: string }) => request<{ mail: Exclude<MailDeliveryStatus, { status: "not-requested" }> }>(`/api/messages/${encodeURIComponent(id)}/reset-edit-password`, { method: "POST", body: JSON.stringify(payload) }),
  bootstrap: (id: string) => request<{ card: BootstrapCard; accessProofSalt: string; editProofSalt: string }>(`/api/messages/${encodeURIComponent(id)}/bootstrap`),
  open: (id: string, openProof: string) => request<{ card: RemoteCard; encrypted: EncryptedCardPayload }>(`/api/messages/${encodeURIComponent(id)}/open`, { method: "POST", body: JSON.stringify({ openProof }) }),
  editBootstrap: (id: string, editProof: string) => request<{ card: RemoteCard; encrypted: EncryptedCardPayload }>(`/api/messages/${encodeURIComponent(id)}/edit-bootstrap`, { method: "POST", body: JSON.stringify({ editProof }) }),
  accessDiagnostics: (id: string, payload: { editProof: string; accessProof: string }) => request<{ accessProofMatches: boolean; activationReady: boolean; expired: boolean; remainingViews: number; updatedAt: string; material: { accessSaltLength: number; accessKeyIvLength: number; accessKeyEnvelopeLength: number; accessProofSaltLength: number } }>(`/api/messages/${encodeURIComponent(id)}/access-diagnostics`, { method: "POST", body: JSON.stringify(payload) }),
  edit: (id: string, payload: { editProof: string; encrypted: EncryptedCardPayload; maxViews: number; activationMode: ActivationMode; activationAt: string; selfDestructMode: SelfDestructMode; expiresAt: string | null; accessProof?: string; accessProofSalt?: string; accessPasswordFormat?: "six-digit" }) => request<{ card: RemoteCard }>(`/api/messages/${encodeURIComponent(id)}/edit`, { method: "POST", body: JSON.stringify(payload) }),
  remove: (id: string, editProof: string) => request<void>(`/api/messages/${encodeURIComponent(id)}/delete`, { method: "POST", body: JSON.stringify({ editProof }) }),
  changeAuthorization: (currentPassword: string, newPassword: string) => request<{ updatedAt: string }>("/api/authorization/change", { method: "POST", body: JSON.stringify({ currentPassword, newPassword }) }),
  adminList: (adminPassword: string) => request<{ cards: RemoteCard[]; summary: AdminArchiveSummary }>("/api/admin/cards", { method: "POST", body: JSON.stringify({ adminPassword }) }),
  adminBatch: (payload: { adminPassword: string; ids: string[]; action: "activate" | "set-max-views" | "delete"; maxViews?: number }) => request<{ affected: number }>("/api/admin/cards/batch", { method: "POST", body: JSON.stringify(payload) }),
  adminAudit: (payload: { adminPassword: string; eventType?: string; cursor?: number }) => request<{ events: SecurityAuditEvent[]; nextCursor: number | null; retainedSince: string; serverTime: string }>("/api/admin/audit", { method: "POST", body: JSON.stringify(payload) }),
};

/**
 * Pages production must persist ciphertext through Functions + D1. Local-only mode
 * is reserved for Vite development or an explicit VITE_ARCHIVE_API_ENABLED=false.
 */
const archiveMode = import.meta.env.VITE_ARCHIVE_API_ENABLED;
export const useRemoteArchive = archiveMode === "true" || (!import.meta.env.DEV && archiveMode !== "false");
