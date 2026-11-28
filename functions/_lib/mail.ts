/**
 * Security: delivery payloads never include card plaintext or access passwords.
 * The edit password is accepted only for this one outbound notification and is never logged or persisted.
 */
import type { ArchiveEnv } from "./archive";

export const DAILY_MAIL_LIMIT = 30;

export type MailDelivery =
  | { status: "sent"; sentToday: number }
  | { status: "quota-exhausted"; sentToday: number }
  | { status: "unconfigured" }
  | { status: "failed" };

function escapeHtml(value: string) {
  return value.replace(/[&<>'"]/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" })[character] || character);
}

async function reserveDailyMail(db: D1Database): Promise<number | null> {
  const dayKey = new Date().toISOString().slice(0, 10);
  const timestamp = new Date().toISOString();
  const row = await db.prepare(
    `INSERT INTO daily_email_usage (day_key, sent_count, updated_at) VALUES (?, 1, ?)
     ON CONFLICT(day_key) DO UPDATE SET sent_count = sent_count + 1, updated_at = excluded.updated_at
     WHERE sent_count < ?
     RETURNING sent_count`,
  ).bind(dayKey, timestamp, DAILY_MAIL_LIMIT).first<{ sent_count: number }>();
  return row?.sent_count ?? null;
}

export async function sendEditPasswordRecovery(
  env: ArchiveEnv,
  input: { to: string; cardId: string; editPassword: string; homeUrl: string },
): Promise<MailDelivery> {
  if (!env.RESEND_API_KEY || !env.MAIL_FROM) return { status: "unconfigured" };
  const sentToday = await reserveDailyMail(env.DB);
  if (sentToday === null) return { status: "quota-exhausted", sentToday: DAILY_MAIL_LIMIT };

  const cardId = escapeHtml(input.cardId);
  const homeUrl = escapeHtml(input.homeUrl);
  const editPassword = escapeHtml(input.editPassword);
  const text = `你收到一张新卡片\n\n访问编号：${input.cardId}\n访问地址：${input.homeUrl}\n编辑密码：${input.editPassword}`;
  const html = `<main style="font-family:ui-sans-serif,system-ui,sans-serif;line-height:1.7;color:#1c2822"><h2>你收到一张新卡片</h2><p><strong>访问编号：</strong>${cardId}</p><p><strong>访问地址：</strong><a href="${homeUrl}">${homeUrl}</a></p><p><strong>编辑密码：</strong><code>${editPassword}</code></p></main>`;

  try {
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ from: env.MAIL_FROM, to: [input.to], subject: `私语档案 · ${input.cardId}`, text, html, tags: [{ name: "source", value: "private-archive-recovery" }] }),
    });
    if (!response.ok) return { status: "failed" };
    return { status: "sent", sentToday };
  } catch {
    return { status: "failed" };
  }
}
